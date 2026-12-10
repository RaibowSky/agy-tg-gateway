"""Verification tests for passive idle session compaction and Gemini summarization."""

from __future__ import annotations

import asyncio
import os
import sys

import httpx
from dotenv import load_dotenv

from llm import LLMConfig, interaction_body  # noqa: E402
from compactor import SessionCompactor

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))


def test_warm_cold_boundaries() -> None:
    comp = SessionCompactor(llm=LLMConfig("dummy-key"), idle_minutes=15.0)
    assert not comp.should_compact(), "Empty session must not compact"
    assert "待命" in comp.status_summary()

    comp.record_turn("幫我看一下 bot.py", "已查看 bot.py 並說明流程。")
    base_ts = comp._last_activity_ts
    assert base_ts is not None

    # 14m 59s -> Warm
    t_warm = base_ts + 14 * 60 + 59
    assert not comp.should_compact(now=t_warm), "14m59s should stay Warm"
    assert "Warm" in comp.status_summary(now=t_warm)

    # 15m 01s -> Cold
    t_cold = base_ts + 15 * 60 + 1
    assert comp.should_compact(now=t_cold), "15m01s should become Cold"
    assert "Cold" in comp.status_summary(now=t_cold)

    # Reset clears turns and timer
    comp.reset()
    assert not comp.has_turns
    assert not comp.should_compact(now=t_cold + 1000)

    # seed_summary allows multi-hop continuity
    comp.seed_summary("上次討論決定使用 gemini-3.5-flash-lite 做壓縮交接。")
    assert comp.has_turns

    # Disabled when idle_minutes == 0
    comp_off = SessionCompactor(idle_minutes=0)
    comp_off.record_turn("hi", "hello")
    assert not comp_off.should_compact(now=comp_off._last_activity_ts + 999999)
    assert "停用" in comp_off.status_summary()

    # No key: nothing can judge the new message, so an idle session is simply kept
    comp_nokey = SessionCompactor(idle_minutes=15.0)
    comp_nokey.record_turn("hi", "hello")
    assert not comp_nokey.should_compact(now=comp_nokey._last_activity_ts + 999999)
    assert "GEMINI_API_KEY" in comp_nokey.status_summary()

    print("PASS: test_warm_cold_boundaries")


def test_handoff_prompt_format() -> None:
    prompt = SessionCompactor.build_handoff_prompt("• 主題：調整 bot.py", "幫我把逾時改成 20 分")
    assert "[前情提要" in prompt
    assert "• 主題：調整 bot.py" in prompt
    assert "[使用者新訊息]\n幫我把逾時改成 20 分" in prompt
    print("PASS: test_handoff_prompt_format")


async def test_fallback_on_error() -> None:
    def handler_err(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated outage", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_err)) as client:
        comp = SessionCompactor(llm=LLMConfig("dummy-key"), idle_minutes=15.0, client=client)
        comp.record_turn("幫我查一下 C:/work/project/app.py 的錯誤", "在 app.py 第 42 行少了一個 await。")
        summary = await comp.compact_summary()
        assert "app.py" in summary, f"Fallback summary missing context: {summary}"
    print("PASS: test_fallback_on_error")


async def test_live_compaction() -> None:
    if not LLMConfig.from_env(os.environ).active:
        print("SKIP: test_live_compaction (no GEMINI_API_KEY)")
        return
    comp = SessionCompactor(
        llm=LLMConfig.from_env(os.environ),
        idle_minutes=15.0,
    )
    try:
        comp.record_turn(
            "我們來幫 agy-tg-gateway 加上審批閘門吧",
            "沒問題，已建立 approver.py，第一層使用 gemini-decision-1，第二層使用 gemini-3.5-flash-lite。",
        )
        comp.record_turn(
            "模型可以即時切換嗎？",
            "已在 acp_client.py 與 bot.py 加入 /model 與 /think 指令，支援 8 個模型與 4 段思考深度。",
        )
        comp.record_turn(
            "好，接下來我想做閒置超過 15 分鐘自動壓縮對話交接",
            "已實作 compactor.py，透過 Gemini 摘要前情提要後呼叫 session/new 開啟新對話。",
        )
        summary = await comp.compact_summary()
        assert len(summary.strip()) >= 30, f"Summary unexpectedly short: {summary}"
        assert any(kw in summary for kw in ("approver.py", "bot.py", "acp_client.py", "compactor.py")), (
            f"Summary missed key filenames: {summary}"
        )
        print("  [Live 摘要]\n" + summary)
    finally:
        await comp.close()
    print("PASS: test_live_compaction")


async def test_idle_decision_mocked() -> None:
    import json as _json

    def make(reply: str):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=interaction_body(reply))
        return handler

    cases = [
        ('{"action": "fresh", "summary": "should be dropped"}', "fresh", False),
        ('{"action": "continue", "summary": ""}', "continue", False),
        ('{"action": "compact", "summary": "• 主題：app.py 除錯"}', "compact", True),
        ('```json\n{"action": "CONTINUE"}\n```', "continue", False),
        ('{"action": "delete_everything"}', "compact", True),  # unknown action -> old behaviour
        ("not json at all", "compact", True),
    ]
    for reply, want, has_summary in cases:
        async with httpx.AsyncClient(transport=httpx.MockTransport(make(reply))) as client:
            comp = SessionCompactor(llm=LLMConfig("dummy-key"), idle_minutes=15.0, client=client)
            comp.record_turn("幫我查一下 C:/work/project/app.py 的錯誤", "在 app.py 第 42 行少了一個 await。")
            action, summary = await comp.decide_idle_action("那第 42 行原本長怎樣？")
            assert action == want, f"{reply!r}: got {action}"
            assert bool(summary) == has_summary, f"{reply!r}: summary={summary!r}"

    def handler_err(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated outage", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_err)) as client:
        comp = SessionCompactor(llm=LLMConfig("dummy-key"), idle_minutes=15.0, client=client)
        assert await comp.decide_idle_action("hi") == ("fresh", "")  # nothing to carry over
        comp.record_turn("幫我查一下 C:/work/project/app.py 的錯誤", "在 app.py 第 42 行少了一個 await。")
        action, summary = await comp.decide_idle_action("繼續")
        assert action == "compact" and "app.py" in summary, (action, summary)
    print("PASS: test_idle_decision_mocked")


async def test_live_idle_decision() -> None:
    if not LLMConfig.from_env(os.environ).active:
        print("SKIP: test_live_idle_decision (no GEMINI_API_KEY)")
        return
    article_turn = (
        "[轉傳自：某科技頻道]\n\nhttps://example.com/posts/telegram-serverless 幫我看這篇",
        "這篇在介紹 Telegram Serverless：官方推出的無伺服器託管平台，程式跑在 V8 isolate，內建 sdk（api、db、fetch）。"
        "文中列了三個方案的價格與限制，並有一段部署指令範例。",
    )
    scenarios = [
        ("https://another.example.org/news/gpu-prices 這篇在講什麼", ("fresh",)),
        ("剛剛那篇裡三個方案的價格各是多少？把原文那段部署指令完整貼給我", ("continue",)),
        ("好，那你覺得我適合用它來架 bot 嗎", ("compact", "continue")),
    ]
    for new_msg, accepted in scenarios:
        comp = SessionCompactor(
            llm=LLMConfig.from_env(os.environ),
            idle_minutes=15.0,
        )
        try:
            comp.record_turn(*article_turn)
            action, summary = await comp.decide_idle_action(new_msg)
            print(f"  [Live 判斷] {new_msg[:28]}… -> {action}" + (f" | {summary[:60]}…" if summary else ""))
            assert action in accepted, f"{new_msg!r}: got {action}, expected one of {accepted}"
        finally:
            await comp.close()
    print("PASS: test_live_idle_decision")


async def main() -> int:
    await test_idle_decision_mocked()
    await test_live_idle_decision()
    test_warm_cold_boundaries()
    nokey = SessionCompactor(idle_minutes=15.0)
    nokey.record_turn("hi", "hello")
    assert await nokey.decide_idle_action("new") == ("continue", ""), "no key must keep the session"
    await nokey.close()
    test_handoff_prompt_format()
    await test_fallback_on_error()
    await test_live_compaction()
    print("ALL COMPACTOR TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
