"""Offline regression tests for cancellation, restarts, handoffs and Telegram delivery."""

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

with patch("dotenv.load_dotenv", return_value=False):
    from acp_client import ACPClient
    from approver import ApprovalVerdict
    from bot import TelegramAPI
    from test_bot_handoff import Decider, RestartableACP, SessionCompactor, make_gateway, make_idle


class GatewayRegressions(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a, self.b = self.root / "A", self.root / "B"
        self.a.mkdir()
        self.b.mkdir()
        self.enterContext(patch("httpx.AsyncClient", return_value=AsyncMock()))
        self.enterContext(patch("asyncio.create_subprocess_exec", side_effect=AssertionError("offline")))
        self.g = g = make_gateway(SessionCompactor(idle_minutes=0))
        g.default_cwd = str(self.root)
        g.acp.cwd = str(self.a)
        g.acp.cancel = AsyncMock()
        g._pending_perms, g._pending_perm_meta, g._pending_perm_sig = {}, {}, {}
        g.tg.send_document = AsyncMock()
        new_session = g.acp.new_session

        async def switch(cwd, keep_overrides=False):
            sid = await new_session(cwd, keep_overrides)
            g.acp.cwd = cwd
            return sid

        g.acp.new_session = switch

    def fake_process(self):
        c = ACPClient(cwd=str(self.a))
        c._proc = SimpleNamespace(returncode=None, stdin=object())
        c._initialized, c._session_id = True, "session-A"
        self.g.acp = c
        return c

    async def test_cancel_during_download(self):
        g = self.g

        async def download(*args):
            await g._handle_command(1, "/cancel")
            return b"image"

        g.tg.download_file = download
        await g._handle_messages(1, [{"caption": "old task", "photo": [{"file_id": "image"}]}])
        self.assertEqual(g.acp.prompts, [], "cancelled task reached ACP")

    async def test_cancel_during_review(self):
        g = self.g
        g._active_chat_id, g._active_user_prompt = 1, "read notes"

        async def evaluate(ctx):
            await g._handle_command(1, "/cancel")
            return ApprovalVerdict(action="allow_once", stage="llm_review")

        g.approver = SimpleNamespace(evaluate=evaluate)
        reply = await g._on_acp_permission({
            "toolCall": {"title": "read notes", "kind": "read"},
            "options": [{"optionId": "once", "kind": "allow_once"}],
        })
        self.assertEqual(reply["outcome"], "cancelled", "review completed after cancellation")

    def stop_midway(self, command):
        """agy has written half an answer when `command` arrives."""
        g, shown = self.g, []

        async def edit(chat, mid, text, **kwargs):
            shown.append(text)

        async def prompt(text, images=None):
            await g._on_acp_update({"update": {
                "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "half an answer"},
            }})
            await g._handle_command(1, command)
            return {"stopReason": "cancelled"}

        g.tg.edit_message = g.tg.edit_markdown = edit
        g.acp.prompt = prompt
        return shown

    async def test_cancel_keeps_partial_reply(self):
        shown = self.stop_midway("/cancel")
        await self.g._handle_user_prompt(1, "question")
        self.assertIn("half an answer", shown[-1])
        self.assertIn("已取消", shown[-1])
        self.assertEqual(self.g.compactor._turns, [("question", shown[-1])])
        self.assertEqual(self.g.compactor.last_agent_reply, "half an answer")

    async def test_new_keeps_partial_reply_out_of_new_conversation(self):
        shown = self.stop_midway("/new")
        await self.g._handle_user_prompt(1, "question")
        self.assertIn("half an answer", shown[-1])
        self.assertFalse(self.g.compactor.has_turns, "stopped turn leaked into the new conversation")

    async def test_restart_after_unresponsive_prompt(self):
        g = self.g
        c = self.fake_process()
        started = asyncio.Event()

        async def send(payload):
            if payload["method"] == "session/prompt":
                started.set()

        async def start():
            c._initialized, c._session_id = True, "session-B"
            c._proc = SimpleNamespace(returncode=None, stdin=object())

        c._send_json, c.start = send, start
        c._proc.terminate = lambda: None
        c._proc.wait = AsyncMock(return_value=0)
        worker = asyncio.create_task(g._turn_worker())
        try:
            await g._turn_queue.put((1, [{"text": "slow"}]))
            await asyncio.wait_for(started.wait(), timeout=2)
            # Simulate agy ignoring cancellation for all 30 half-second intervals.
            with patch("bot.asyncio.sleep", new=AsyncMock()):
                await g._handle_command(1, "/restart")
            await g._turn_queue.put((1, [{"text": "after restart"}]))
            for _ in range(8):
                await asyncio.sleep(0)
            self.assertFalse(worker.done(), f"worker stopped, queue size {g._turn_queue.qsize()}")
            self.assertTrue(g._turn_queue.empty())
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    async def test_cwd_during_final_reply(self):
        g = self.g
        outbox = self.b / "_outbox"
        outbox.mkdir()
        (outbox / "preexisting.txt").write_text("offline", encoding="utf8")

        async def deliver(*args):
            await g._handle_command(1, "/cwd " + str(self.b))

        g._send_final_text = deliver
        await g._handle_user_prompt(1, "task for A")
        self.assertEqual(g.tg.send_document.await_count, 0, "sent an existing file from folder B")
        if g.acp.cwd == str(self.b):
            self.assertNotIn("task for A", g._user_history)

    async def test_compact_survives_status_send_failure(self):
        g = self.g
        g.compactor.record_turn("first question", "answer", owner="sid-0")
        await g._handle_command(1, "/compact")
        summary = g._pending_handoff
        self.assertTrue(summary)
        with patch.object(g.tg, "send_message", side_effect=RuntimeError("offline")):
            try:
                await g._handle_user_prompt(1, "follow up")
            except RuntimeError:
                pass
        await g._handle_user_prompt(1, "retry")
        self.assertTrue(any(summary in p for p in g.acp.prompts), "handoff was never delivered")

    async def test_idle_resume_keeps_attachment_accessible(self):
        g = self.g
        g.compactor = Decider("resume")
        g.compactor.record_turn("topic A", "reply A", owner="sid-0")
        make_idle(g.compactor)
        g._topics = [dict(sid="sid-B", cwd=str(self.b), title="topic B", turns=[["topic B", "reply B"]])]

        async def resume(sid, cwd):
            g.acp.session_id, g.acp.cwd = sid, cwd

        g.acp.resume_session = resume
        g.tg.download_file = AsyncMock(return_value=b"data")
        doc = dict(file_name="report.csv", file_id="test", file_size=4, mime_type="text/csv")
        await g._handle_messages(1, [{"caption": "topic B", "document": doc}])
        prompt = g.acp.prompts[-1]
        files = list((Path(g.acp.cwd) / "_inbox").glob("*report.csv"))
        self.assertTrue(any(f.name in prompt for f in files), "no matching file in active project inbox")

    async def test_restart_fresh_topic_clears_trust(self):
        g = self.g
        g.compactor = Decider("fresh")
        g.acp = RestartableACP()
        g.acp.cwd, g.acp.gone = str(self.a), {"sid-0"}
        g.compactor.record_turn("topic A", "reply A", owner="sid-0")
        g._trusted_sigs.add("exec:python")
        await g._handle_command(1, "/restart")
        await g._handle_user_prompt(1, "fresh topic")
        self.assertEqual(g._trusted_sigs, set())

    async def test_formatted_reply_preserves_tail(self):
        tg = TelegramAPI("1:fake")
        sent = []

        async def record(method, payload, **kwargs):
            sent.append(payload["text"])
            return {"message_id": 1}

        tg.call = record
        self.g.tg = tg
        await self.g._send_final_text(1, 1, "item & item " * 285 + "END")
        self.assertTrue(sent[-1].endswith("END"), "HTML expansion dropped the end of the reply")
        await tg.send_markdown(1, "item & item " * 285 + "END")
        self.assertTrue(sent[-1].endswith("END"))

    async def test_change_folder_while_sending_preview(self):
        g = self.g
        original = g.tg.send_message

        async def send(chat_id, text, **kwargs):
            if "思考中" in text:
                await g._handle_command(1, "/cwd " + str(self.b))
            return await original(chat_id, text, **kwargs)

        g.tg.send_message = send
        await g._handle_user_prompt(1, "task for A")
        self.assertEqual(Path(g.acp.cwd), self.b)
        self.assertEqual(g.acp.prompts, [])
        self.assertFalse(g.compactor.has_turns)

    async def test_new_session_while_prompt_pending(self):
        g = self.g
        running = asyncio.Event()
        release = asyncio.Event()

        async def prompt(*args):
            running.set()
            await release.wait()
            return {"stopReason": "cancelled"}

        g.acp.prompt = prompt
        work = asyncio.create_task(g._handle_user_prompt(1, "old task"))
        await asyncio.wait_for(running.wait(), 2)
        try:
            await asyncio.wait_for(g._handle_command(1, "/new"), 2)
        finally:
            release.set()
            await work
        self.assertFalse(g.compactor.has_turns)
        self.assertEqual(g._user_history, [])
        self.assertEqual(g.acp.session_id, "sid-1")
        self.assertNotIn("已完成", g.tg.sent[-1])

    async def test_restart_failed_start_keeps_context_for_retry(self):
        g = self.g
        g.acp = RestartableACP()
        g.acp.cwd = str(self.a)
        g.compactor.record_turn("old question", "old reply", owner="sid-0")
        g.acp.fail_start = True
        await g._handle_command(1, "/restart")
        self.assertTrue(g._needs_restart_handoff)
        g.acp.fail_start = False
        await g._handle_user_prompt(1, "continue")
        self.assertIn("old question", g.acp.prompts[-1])
        self.assertEqual(g._topic_list()[0]["sid"], "sid-0")

    async def test_handoff_survives_rpc_failure_once(self):
        g = self.g
        g.compactor.record_turn("old question", "old reply", owner="sid-0")
        await g._handle_command(1, "/compact")
        summary = g._pending_handoff
        with patch.object(g.acp, "prompt", side_effect=RuntimeError("offline")):
            with self.assertLogs("agy.tg", level="ERROR"):
                await g._handle_user_prompt(1, "try")
        self.assertEqual(g._pending_handoff, summary)
        await g._handle_user_prompt(1, "retry")
        await g._handle_user_prompt(1, "later")
        self.assertIn(summary, g.acp.prompts[0])
        self.assertEqual(g.acp.prompts[1], "later")

    async def test_approval_send_failure_cleans_pending(self):
        g = self.g
        g._active_chat_id, g._active_user_prompt = 1, "read notes"
        g.approver = SimpleNamespace(
            evaluate=AsyncMock(return_value=ApprovalVerdict("ask", "manual", explained=False)),
            trusted_read_domains=(), agent_home="",
        )
        with patch.object(g.tg, "send_message", side_effect=RuntimeError("offline")):
            with self.assertRaisesRegex(RuntimeError, "offline"):
                await g._on_acp_permission({
                    "toolCall": {"title": "Read notes", "kind": "read"},
                    "options": [{"optionId": "once", "kind": "allow_once"}],
                })
        self.assertFalse(g._pending_perms or g._pending_perm_meta or g._pending_perm_sig)


if __name__ == "__main__":
    unittest.main(verbosity=2)
