"""Intake behaviour: secret filtering, message batching and queueing, attachments, rate limits."""

from __future__ import annotations

import asyncio
import os
import sys

import httpx

os.environ.setdefault("TELEGRAM_BOT_TOKEN", "1:test")
os.environ.setdefault("ALLOWED_USER_IDS", "1")

import bot  # noqa: E402
from acp_client import agent_environment  # noqa: E402
from bot import Gateway, TelegramAPI, TelegramRateLimit  # noqa: E402
from compactor import SessionCompactor  # noqa: E402

bot.BURST_WAIT_SEC = 0.05  # keep the tests fast


class FakeTG:
    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_message(self, chat_id, text, reply_markup=None, parse_mode=""):
        self.sent.append(text)
        return len(self.sent)

    async def edit_message(self, chat_id, message_id, text, reply_markup=None, parse_mode="", retry=True):
        self.sent.append(text)

    async def edit_markdown(self, chat_id, message_id, markdown, reply_markup=None, retry=True):
        self.sent.append(markdown)

    async def send_markdown(self, chat_id, markdown):
        self.sent.append(markdown)
        return len(self.sent)

    async def download_file(self, file_id, max_bytes):
        return b"img"


class FakeACP:
    cwd = "."
    current_model = "gemini-4-hydrogen"

    def __init__(self) -> None:
        self.prompts: list[tuple[str, int]] = []
        self.gate: asyncio.Event | None = None

    async def prompt(self, text, images=None, timeout=600.0):
        self.prompts.append((text, len(images or [])))
        if self.gate:
            await self.gate.wait()
        return {"stopReason": "end_turn"}

    async def cancel(self):
        pass


def make_gateway() -> Gateway:
    gw = Gateway.__new__(Gateway)
    gw.allowed_users = {1}
    gw.tg, gw.acp = FakeTG(), FakeACP()
    gw.compactor = SessionCompactor(idle_minutes=0)
    gw._turn_lock = asyncio.Lock()
    gw._active_chat_id = None
    gw._active_user_prompt = ""
    gw._pending_handoff = ""
    gw._stream_msg_id = None
    gw._stream_buf = []
    gw._tool_status = ""
    gw._last_edit_ts = 0.0
    gw._pending_perms, gw._pending_perm_meta = {}, {}
    gw._pending_perm_sig, gw._trusted_sigs = {}, set()
    gw._bursts, gw._burst_tasks = {}, {}
    gw._turn_queue = asyncio.Queue()
    gw._busy = False
    gw._worker_task = asyncio.create_task(gw._turn_worker())
    return gw


_next_id = 0


def upd(**fields) -> dict:
    global _next_id
    _next_id += 1
    return {"update_id": _next_id, "message": {"message_id": _next_id, "from": {"id": 1}, "chat": {"id": 7, "type": "private"}, **fields}}


FWD = {"type": "channel", "chat": {"title": "某科技頻道", "username": "techch"}, "message_id": 42}


async def settle(gw: Gateway, seconds: float = 0.3) -> None:
    await asyncio.sleep(seconds)


def test_agent_environment() -> None:
    src = {
        "PATH": "C:/bin", "PATHEXT": ".EXE", "USERPROFILE": "C:/Users/x", "SERVICE_URL": "http://x",
        "TELEGRAM_BOT_TOKEN": "t", "GEMINI_API_KEY": "g", "DB_PASSWORD": "p",
        "GITHUB_PAT": "p", "MY_SECRET": "s", "KEYBOARD_LAYOUT": "us", "MONKEY": "m",
    }
    env = agent_environment(src)
    for name in ("TELEGRAM_BOT_TOKEN", "GEMINI_API_KEY", "DB_PASSWORD", "GITHUB_PAT", "MY_SECRET"):
        assert name not in env, name
    for name in ("PATH", "PATHEXT", "USERPROFILE", "SERVICE_URL", "KEYBOARD_LAYOUT", "MONKEY"):
        assert name in env, name
    env = agent_environment({**src, "AGY_ENV_PASS": "gemini_api_key"})
    assert "GEMINI_API_KEY" in env and "TELEGRAM_BOT_TOKEN" not in env
    print("PASS: test_agent_environment")


async def test_comment_plus_forward_is_one_turn() -> None:
    gw = make_gateway()
    await gw._handle_update(upd(text="這篇你怎麼看"))
    await gw._handle_update(upd(text="貼文內容 A", forward_origin=FWD))
    await settle(gw)
    assert len(gw.acp.prompts) == 1, gw.acp.prompts
    text, _ = gw.acp.prompts[0]
    assert "[我的留言]\n這篇你怎麼看" in text and "[轉傳自：某科技頻道" in text and "貼文內容 A" in text, text
    assert text.index("這篇你怎麼看") < text.index("貼文內容 A")
    assert not any("排入佇列" in m for m in gw.tg.sent)

    # A forwarded album: one header, images collected, caption kept, no "look at the picture" filler
    gw = make_gateway()
    await gw._handle_update(upd(caption="相簿說明", photo=[{"file_id": "a", "width": 9, "height": 9}], forward_origin=FWD, media_group_id="g"))
    await gw._handle_update(upd(photo=[{"file_id": "b", "width": 9, "height": 9}], forward_origin=FWD, media_group_id="g"))
    await settle(gw)
    assert len(gw.acp.prompts) == 1 and gw.acp.prompts[0][1] == 2, gw.acp.prompts
    text = gw.acp.prompts[0][0]
    assert text.count("[轉傳自：") == 1 and "相簿說明" in text and "請看附上的圖片" not in text, text
    print("PASS: test_comment_plus_forward_is_one_turn")


async def test_busy_messages_are_queued_in_order() -> None:
    gw = make_gateway()
    gw.acp.gate = asyncio.Event()
    await gw._handle_update(upd(text="第一篇", forward_origin=FWD))
    await settle(gw)
    assert len(gw.acp.prompts) == 1 and gw._busy
    await gw._handle_update(upd(text="第二篇", forward_origin=FWD))
    await settle(gw)
    await gw._handle_update(upd(text="第三篇", forward_origin=FWD))
    await settle(gw)
    assert len(gw.acp.prompts) == 1, "queued turns must wait for the running one"
    notices = [m for m in gw.tg.sent if "排入佇列" in m]
    assert len(notices) == 2 and "還有 1 個" in notices[0] and "還有 2 個" in notices[1], notices
    assert not any("上一個任務還在執行中" in m for m in gw.tg.sent)

    gw.acp.gate.set()
    await settle(gw)
    assert [p[0].split("\n\n")[-1] for p in gw.acp.prompts] == ["第一篇", "第二篇", "第三篇"], gw.acp.prompts

    # /cancel drops what has not started yet
    gw = make_gateway()
    gw.acp.gate = asyncio.Event()
    await gw._handle_update(upd(text="跑很久的"))
    await settle(gw)
    await gw._handle_update(upd(text="排隊的"))
    await settle(gw)
    await gw._handle_update(upd(text="/cancel"))
    assert any("清掉 1 個排隊中的任務" in m for m in gw.tg.sent), gw.tg.sent
    gw.acp.gate.set()
    await settle(gw)
    assert len(gw.acp.prompts) == 1, gw.acp.prompts
    print("PASS: test_busy_messages_are_queued_in_order")


async def test_unsupported_attachments_are_reported() -> None:
    gw = make_gateway()
    await gw._handle_update(upd(sticker={"file_id": "s"}, forward_origin=FWD))
    await settle(gw)
    assert not gw.acp.prompts, "a sticker-only message has nothing agy can read"
    assert any("只有貼圖" in m and "沒有送出" in m for m in gw.tg.sent), gw.tg.sent

    gw = make_gateway()
    await gw._handle_update(upd(text="配合這張貼圖看", sticker={"file_id": "s"}, forward_origin=FWD))
    await settle(gw)
    assert len(gw.acp.prompts) == 1
    text = gw.acp.prompts[0][0]
    assert "配合這張貼圖看" in text and "未附上：貼圖" in text, text
    assert any("貼圖沒有帶上" in m for m in gw.tg.sent), gw.tg.sent

    gw = make_gateway()
    await gw._handle_update(upd(poll={"id": "p1", "question": "要選哪個？"}))
    await settle(gw)
    assert not gw.acp.prompts and any("投票" in m and "沒有送出" in m for m in gw.tg.sent), gw.tg.sent

    gw = make_gateway()  # an image sent as a file is still an image
    await gw._handle_update(upd(document={"file_id": "d", "file_name": "a.png", "mime_type": "image/png"}))
    await settle(gw)
    assert len(gw.acp.prompts) == 1 and gw.acp.prompts[0][1] == 1 and "請看附上的圖片" in gw.acp.prompts[0][0]
    print("PASS: test_unsupported_attachments_are_reported")


async def test_rate_limit_retry() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] <= 2:
            return httpx.Response(429, json={"ok": False, "error_code": 429, "description": "Too Many Requests",
                                             "parameters": {"retry_after": 0}})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 5}})

    tg = TelegramAPI("1:test")
    await tg.client.aclose()
    tg.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    real_sleep = asyncio.sleep
    bot.asyncio.sleep = lambda s: real_sleep(0)  # do not actually wait
    try:
        assert await tg.send_message(7, "最終回覆") == 5 and calls["n"] == 3  # delivered after two 429s

        calls["n"] = 0
        try:  # streaming previews must fail fast instead of blocking
            await tg.edit_markdown(7, 5, "預覽", retry=False)
            raise AssertionError("expected TelegramRateLimit")
        except TelegramRateLimit as exc:
            assert calls["n"] == 1 and exc.retry_after > 0

        def always_down(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("boom https://api.telegram.org/bot1:test/x", request=request)

        await tg.client.aclose()
        tg.client = httpx.AsyncClient(transport=httpx.MockTransport(always_down))
        try:
            await tg.send_message(7, "x")
            raise AssertionError("expected failure")
        except RuntimeError as exc:
            assert "1:test" not in str(exc), "token must not leak into error text"
    finally:
        bot.asyncio.sleep = real_sleep
        await tg.close()

    gw = make_gateway()  # a rate-limited preview pushes the next preview back
    gw._active_chat_id, gw._stream_msg_id, gw._stream_buf = 7, 1, ["hi"]

    async def limited(*a, **k):
        raise TelegramRateLimit("editMessageText", 30)

    gw.tg.edit_markdown = limited
    await gw._flush_stream(force=True)
    sent_before = len(gw.tg.sent)
    await gw._flush_stream(force=False)
    assert len(gw.tg.sent) == sent_before and gw._last_edit_ts > 0
    print("PASS: test_rate_limit_retry")


async def main() -> int:
    test_agent_environment()
    await test_comment_plus_forward_is_one_turn()
    await test_busy_messages_are_queued_in_order()
    await test_unsupported_attachments_are_reported()
    await test_rate_limit_retry()
    print("ALL INTAKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
