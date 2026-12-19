"""Regression: a summary left pending by /compact must reach agy even after a long idle gap."""

from __future__ import annotations

import asyncio
import os
import time
import sys

os.environ.setdefault("TELEGRAM_BOT_TOKEN", "1:test")
os.environ.setdefault("ALLOWED_USER_IDS", "1")

from bot import Gateway  # noqa: E402
from compactor import SessionCompactor
from llm import LLMConfig  # noqa: E402


class FakeTG:
    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_message(self, chat_id, text, reply_markup=None, parse_mode=""):
        self.sent.append(text)
        self.markup = reply_markup
        return len(self.sent)

    async def edit_message(self, chat_id, message_id, text, reply_markup=None, parse_mode=""):
        self.sent.append(text)

    async def answer_callback(self, callback_query_id, text=""):
        pass

    async def edit_markdown(self, chat_id, message_id, markdown, reply_markup=None, retry=True):
        self.sent.append(markdown)

    async def send_markdown(self, chat_id, markdown):
        self.sent.append(markdown)
        return len(self.sent)


class FakeACP:
    cwd = "."
    current_model = "gemini-4-hydrogen"

    def __init__(self) -> None:
        self.prompts: list[str] = []
        self.new_sessions = 0
        self.cwd = os.getcwd()
        self.session_id = "sid-0"
        self.resumed: list[str] = []
        self.current_model = ""

    async def new_session(self, cwd=None, keep_overrides=False):
        if getattr(self, "down", False):
            raise RuntimeError("agy is down")
        self.new_sessions += 1
        self.session_id = f"sid-{self.new_sessions}"
        return self.session_id

    async def resume_session(self, session_id, cwd=None, keep_overrides=False):
        if session_id in getattr(self, "gone", ()):
            raise RuntimeError(f"ACP error -32603: Failed to read session {session_id}; retry, or load it with session/load")
        if getattr(self, "broken", False):
            raise RuntimeError("ACP error -32601: Method not found")
        self.resumed.append(session_id)
        self.session_id = session_id
        return session_id

    async def prompt(self, text, images=None, timeout=600.0):
        self.prompts.append(text)
        return {"stopReason": "end_turn"}


class Decider(SessionCompactor):
    """Compactor whose idle decision is scripted."""

    def __init__(self, action: str) -> None:
        super().__init__(llm=LLMConfig("dummy-key"), idle_minutes=15.0)
        self._scripted = action
        self.consulted = 0

    async def decide_idle_action(self, new_user_text, topics=()):
        self.consulted += 1
        self.topics_seen = list(topics)
        if self._scripted == "resume":
            return "resume", "0"
        return self._scripted, ("• 重新壓縮的摘要" if self._scripted == "compact" else "")


def make_gateway(compactor: SessionCompactor) -> Gateway:
    gw = Gateway.__new__(Gateway)
    gw.tg, gw.acp, gw.compactor = FakeTG(), FakeACP(), compactor
    gw._turn_lock = asyncio.Lock()
    gw._active_chat_id = None
    gw._active_user_prompt = ""
    gw._pending_handoff = ""
    gw.default_cwd = os.getcwd()
    gw._trusted_sigs = set()
    gw._state_path = ""
    gw._tg_offset = 0
    gw._user_history = []
    gw.allowed_users = {1}
    gw._bursts, gw._burst_tasks, gw._busy = {}, {}, False
    gw._turn_queue = asyncio.Queue()
    gw._stream_msg_id = None
    gw._stream_buf = []
    gw._tool_status = ""
    gw._last_edit_ts = 0.0
    return gw


def make_idle(comp: SessionCompactor) -> None:
    comp._last_activity_ts -= 16 * 60  # 16 minutes ago
    assert comp.should_compact()


async def test_pending_handoff_survives_idle() -> None:
    summary = "• 主題：Telegram Serverless 評估"
    # Whatever the idle decision would say, the pending /compact summary must go out this turn.
    for scripted in ("continue", "fresh", "compact"):
        comp = Decider(scripted)
        gw = make_gateway(comp)
        comp.seed_summary(summary)  # state left behind by /compact
        gw._pending_handoff = summary
        make_idle(comp)

        await gw._handle_user_prompt(1, "剛剛那三個方案的價格是多少？")
        assert len(gw.acp.prompts) == 1 and summary in gw.acp.prompts[0], (scripted, gw.acp.prompts)
        assert "剛剛那三個方案的價格是多少？" in gw.acp.prompts[0]
        assert comp.consulted == 0, f"{scripted}: idle decision ran while a handoff was pending"
        assert gw._pending_handoff == "" and gw.acp.new_sessions == 0

        await gw._handle_user_prompt(1, "謝謝")  # the summary must not be repeated
        assert gw.acp.prompts[1] == "謝謝", gw.acp.prompts[1]
    print("PASS: test_pending_handoff_survives_idle")


async def test_denied_turn_is_not_reported_as_done() -> None:
    """agy ends the turn silently after a denial; the user is told so instead of 'completed'."""
    for mark, want in (("rejected", "你拒絕了這個動作"), ("timeout", "逾時"), ("", "已完成")):
        gw = make_gateway(SessionCompactor(idle_minutes=0))
        real = gw.acp.prompt

        async def prompt(text, images=None, timeout=600.0, mark=mark, gw=gw, real=real):
            gw._turn_denied = mark  # what the permission handler records during the turn
            gw._denied_mark = len(gw._stream_buf) if mark else -1
            return await real(text, images, timeout)

        gw.acp.prompt = prompt
        await gw._handle_user_prompt(1, "建立檔案")
        assert want in gw.tg.sent[-1], (mark, gw.tg.sent[-1])
        assert ("已完成" in gw.tg.sent[-1]) == (mark == ""), gw.tg.sent[-1]
    print("PASS: test_denied_turn_is_not_reported_as_done")


async def test_kept_topics() -> None:
    """A replaced conversation is kept, can be found by keyword, and is resumed as the same agy session."""
    comp = Decider("fresh")
    gw = make_gateway(comp)
    comp.record_turn("幫我分析 sales.csv 的地區營收", "北區最高。", owner="sid-0")
    make_idle(comp)
    await gw._handle_user_prompt(1, "台北明天會下雨嗎")  # judged a new topic -> old one is kept
    assert [t["sid"] for t in gw._topic_list()] == ["sid-0"] and gw.acp.session_id == "sid-1"
    assert gw._topic_list()[0]["title"].startswith("幫我分析 sales.csv")

    assert gw._find_topics("SALES 營收") and not gw._find_topics("sales 天氣")
    await gw._handle_command(1, "/topics 營收")
    markup = gw.tg.markup
    assert markup["inline_keyboard"][0][0]["callback_data"] == "topic:sid-0", markup
    await gw._handle_command(1, "/topics 找不到的字")
    assert "沒有符合" in gw.tg.sent[-1]

    # Pressing the button goes back to sid-0 and keeps the conversation we just left.
    await gw._handle_callback({"id": "c", "from": {"id": 1}, "data": "topic:sid-0",
                               "message": {"chat": {"id": 1, "type": "private"}, "message_id": 5}})
    assert gw.acp.resumed == ["sid-0"] and gw.acp.session_id == "sid-0"
    assert [t["sid"] for t in gw._topic_list()] == ["sid-1"], gw._topic_list()
    assert comp.has_turns and gw._user_history == ["幫我分析 sales.csv 的地區營收"]

    # After an idle gap the model may pick a kept topic: the titles are offered and the session resumed.
    comp._scripted = "resume"
    make_idle(comp)
    await gw._handle_user_prompt(1, "剛剛問的天氣，那後天呢")
    assert comp.topics_seen == ["台北明天會下雨嗎"], comp.topics_seen
    assert gw.acp.resumed == ["sid-0", "sid-1"] and gw.acp.prompts[-1] == "剛剛問的天氣，那後天呢"
    assert [t["sid"] for t in gw._topic_list()] == ["sid-0"]
    # Any other agy error (here: method not supported) leaves the topic in the list.
    gw.acp.broken = True
    make_idle(comp)
    await gw._handle_user_prompt(1, "回到營收那個")
    assert [t["sid"] for t in gw._topic_list()] == ["sid-0"] and gw.acp.session_id == "sid-1"
    gw.acp.broken = False

    # A session agy can no longer bring back is dropped from the list and the current one is kept.
    gw.acp.gone = {"sid-0"}
    make_idle(comp)
    await gw._handle_user_prompt(1, "回到營收那個")
    assert gw.acp.session_id == "sid-1" and gw._topic_list() == [], gw._topic_list()
    assert gw.acp.prompts[-1] == "回到營收那個" and any("沿用原本對話" in s for s in gw.tg.sent[-3:]), gw.tg.sent[-3:]

    # The conversation is only kept once its replacement exists.
    comp.record_turn("目前這個對話", "好。", owner="sid-1")
    gw.acp.down = True
    await gw._handle_command(1, "/new")
    assert gw._topic_list() == [] and gw.acp.session_id == "sid-1", gw._topic_list()
    gw.acp.down = False

    # Turns restored after a restart belong to the session they were exchanged in, not to the
    # fresh one agy starts with; turns with no known session are never kept.
    comp.reset()
    comp.import_state({"turns": [["重啟前的問題", "答"]], "last_activity_epoch": time.time(), "owner": "sid-before"})
    gw.acp.session_id = "sid-after-restart"
    await gw._handle_command(1, "/new")
    assert [t["sid"] for t in gw._topic_list()] == ["sid-before"], gw._topic_list()
    comp.seed_summary("只有摘要，沒有任何一輪發生在目前的 session")
    await gw._handle_command(1, "/new")
    assert [t["sid"] for t in gw._topic_list()] == ["sid-before"]

    # Entries read back from a damaged state file are normalised or dropped.
    clean = Gateway._clean_topic({"sid": "s", "ts": "abc", "turns": [5, ["q", "a"]], "title": 7})
    assert clean["ts"] == 0.0 and clean["turns"] == [["q", "a"]] and clean["title"] == "7"
    assert Gateway._clean_topic({"sid": ""}) is None and Gateway._clean_topic("x") is None
    print("PASS: test_kept_topics")


async def test_idle_branches_without_pending() -> None:
    for action, want_new, want_handoff in (("continue", 0, False), ("fresh", 1, False), ("compact", 1, True)):
        comp = Decider(action)
        gw = make_gateway(comp)
        comp.record_turn("幫我看這篇", "這篇在講 Telegram Serverless。")
        gw._trusted_sigs = {"exec:python"}
        make_idle(comp)
        await gw._handle_user_prompt(1, "新訊息")
        # Trust is dropped only when the task changes: a new topic, not a compaction or a follow-up
        assert gw._trusted_sigs == (set() if action == "fresh" else {"exec:python"}), (action, gw._trusted_sigs)
        assert comp.consulted == 1 and gw.acp.new_sessions == want_new, (action, gw.acp.new_sessions)
        assert ("重新壓縮的摘要" in gw.acp.prompts[0]) == want_handoff, (action, gw.acp.prompts[0])
        assert "新訊息" in gw.acp.prompts[0]
    print("PASS: test_idle_branches_without_pending")


class RestartableACP(FakeACP):
    """FakeACP whose process can be stopped and started, like a real agy update."""

    def __init__(self) -> None:
        super().__init__()
        self.running, self.version, self.starts = True, "1.5.31", 0
        self.available_models = [{"value": "gemini-4-hydrogen", "name": "Gemini Hydrogen"}]
        self.fail_start = False

    @property
    def is_running(self):
        return self.running

    @property
    def agent_info(self):
        return {"agentInfo": {"version": self.version}}

    async def stop(self):
        self.running, self.session_id = False, None

    async def start(self):
        if self.fail_start:
            raise RuntimeError("agy not found")
        self.running, self.starts, self.version = True, self.starts + 1, "1.5.32"
        self.available_models = [*self.available_models, {"value": "gemini-helium", "name": "Gemini Helium"}]
        await self.new_session(self.cwd, keep_overrides=True)


async def test_restart_agent() -> None:
    # A conversation in progress is resumed in the new agy process; new models are listed.
    comp = SessionCompactor(idle_minutes=0)
    gw = make_gateway(comp)
    gw.acp = RestartableACP()
    gw._needs_restart_handoff = False
    comp.record_turn("你好", "嗨", owner="sid-0")
    await gw._handle_command(1, "/restart")
    msg = gw.tg.sent[-1]
    assert gw.acp.starts == 1 and gw.acp.resumed == ["sid-0"] and gw.acp.session_id == "sid-0", gw.acp.resumed
    assert "1.5.31 → 1.5.32" in msg and "接回原本的對話" in msg and "Gemini Helium" in msg, msg
    assert not gw._needs_restart_handoff

    # agy can no longer resume it: the next message gets the hand-over instead of losing context.
    comp = SessionCompactor(idle_minutes=0)
    gw = make_gateway(comp)
    gw.acp = RestartableACP()
    gw.acp.gone = {"sid-0"}
    gw._needs_restart_handoff = False
    comp.record_turn("你好", "嗨", owner="sid-0")
    await gw._handle_command(1, "/restart")
    assert gw._needs_restart_handoff and "前情提要" in gw.tg.sent[-1], gw.tg.sent[-1]

    # Nothing to resume: just a fresh session.
    gw = make_gateway(SessionCompactor(idle_minutes=0))
    gw.acp = RestartableACP()
    gw._needs_restart_handoff = False
    await gw._handle_command(1, "/restart")
    assert gw.acp.resumed == [] and "已開啟新對話" in gw.tg.sent[-1], gw.tg.sent[-1]

    # agy fails to start: say so, do not crash.
    gw = make_gateway(SessionCompactor(idle_minutes=0))
    gw.acp = RestartableACP()
    gw.acp.fail_start = True
    await gw._handle_command(1, "/restart")
    assert "重開 agy 失敗" in gw.tg.sent[-1], gw.tg.sent[-1]

    # /help lists it.
    await gw._handle_command(1, "/help")
    assert "/restart" in gw.tg.sent[-1]
    print("PASS: test_restart_agent")


async def main() -> int:
    await test_restart_agent()
    await test_pending_handoff_survives_idle()
    await test_idle_branches_without_pending()
    await test_kept_topics()
    await test_denied_turn_is_not_reported_as_done()
    print("ALL HANDOFF TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
