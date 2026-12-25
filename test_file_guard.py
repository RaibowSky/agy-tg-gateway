"""Offline tests for the file guard hook and the Gateway side of it. Never touches the real hooks.json."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import file_guard as fg

with patch("dotenv.load_dotenv", return_value=False):
    from approver import ApprovalContext, PermissionApprover
    from test_bot_handoff import SessionCompactor, make_gateway


class Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ws, self.home = self.root / "ws", self.root / "home"
        self.ws.mkdir()
        self.home.mkdir()
        env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
        self.enterContext(patch.dict(os.environ, env))


class Rules(Base):
    def ask(self, tool, path, key="Path", **extra):
        payload = {"toolCall": {"name": tool, "args": {key: str(path), **extra}},
                   "cwd": str(self.ws), "workspacePaths": [str(self.ws)]}
        return fg.decide(payload)["decision"] == "force_ask"

    def test_paths(self):
        own = self.home / ".gemini"
        cases = [
            ("read_file", self.ws / "notes.txt", False),
            ("write_file", self.ws / "new" / "a.py", False),
            ("read_file", "notes.txt", False),
            ("read_file", self.ws / ".env.example", False),
            ("read_file", "../outside.txt", True),
            ("read_file", self.root / "outside.txt", True),
            ("write_file", self.root / "ws-other" / "a.txt", True),  # shares the name's beginning only
            ("edit_file", self.ws / "sub" / ".." / ".." / "x.txt", True),
            ("read_file", self.ws / ".env", True),
            ("read_file", self.ws / "server.pem", True),
            ("read_file", (self.root / "outside.txt").as_uri(), True),
            ("read_file", (self.ws / "notes.txt").as_uri(), False),
            ("read_file", "~/notes.txt", True),
            # files that make agy or git run commands
            ("write_file", self.ws / ".agents" / "hooks.json", True),
            ("write_file", self.ws / "pkg" / ".git" / "hooks" / "pre-commit", True),
            ("read_file", self.ws / ".agents" / "hooks.json", False),
            # agy's own folders
            ("read_file", own / "antigravity-cli" / "skills" / "a" / "SKILL.md", False),
            ("write_file", own / "antigravity-cli" / "brain" / "id" / "plan.md", False),
            ("write_file", own / "antigravity-cli" / "skills" / "a" / "SKILL.md", True),
            ("write_file", own / "config" / "hooks.json", True),
            ("read_file", own / "antigravity-cli" / "history.jsonl", True),
        ]
        for tool, path, expected in cases:
            self.assertEqual(self.ask(tool, path), expected, (tool, str(path)))

    @unittest.skipUnless(os.name == "nt", "Windows path form")
    def test_slash_before_drive(self):
        self.assertFalse(self.ask("write_file", "/" + (self.ws / "out.txt").as_posix()))
        self.assertTrue(self.ask("write_file", "/" + (self.root / "out.txt").as_posix()))

    def test_other_tools(self):
        self.assertTrue(self.ask("list_dir", self.root, key="DirectoryPath"))
        self.assertTrue(self.ask("some_new_tool", self.root / "x", key="TargetFile"))
        self.assertTrue(self.ask("write_file", "x", key="Unknown"), "a file tool without a readable path must ask")
        self.assertFalse(self.ask("search_web", "https://example.org/a", key="uri"))
        # already gated by a permission request
        self.assertFalse(self.ask("run_command", self.root, key="WorkingDirectory"))
        self.assertFalse(self.ask("mcp_files_read", self.root / "x"))

    def test_protects_itself(self):
        folder = os.path.dirname(os.path.abspath(fg.__file__))
        self.assertTrue(fg.path_problem(fg.__file__, [folder], folder, write=True))
        self.assertFalse(fg.path_problem(fg.__file__, [folder], folder, write=False))

    def test_symlink_out_of_workspace(self):
        (self.root / "out").mkdir()
        try:
            (self.ws / "link").symlink_to(self.root / "out", target_is_directory=True)
        except OSError:
            self.skipTest("symlinks need extra rights on this Windows")
        self.assertTrue(self.ask("read_file", self.ws / "link" / "a.txt"))

    def test_bad_input_still_asks(self):
        for raw in (b"", b"not json", b"[]", b'{"toolCall": 5}', "{\"toolCall\":{\"name\":\"read_file\"}}".encode()):
            res = subprocess.run([sys.executable, "-I", "-S", fg.__file__], input=raw, capture_output=True, timeout=20)
            self.assertEqual((res.returncode, json.loads(res.stdout)["decision"]), (0, "force_ask"), raw)

    def test_gate_blocks_control_files(self):
        gate = PermissionApprover(auto_review=False, client=AsyncMock())
        for name, expected in ((".agents/hooks.json", "block"), ("notes.txt", "neutral")):
            path = str(self.ws / name)
            ctx = ApprovalContext(user_prompt="x", cwd=str(self.ws), title="File " + name, kind="edit",
                                  raw_input={"Path": path, "Content": "x"}, locations=[{"path": path}])
            self.assertEqual(gate._check_hard_rules(ctx)[0], expected, name)


class Install(Base):
    def test_install_check_uninstall(self):
        path = Path(fg.hooks_path())
        self.assertTrue(str(path).startswith(str(self.home)))
        self.assertEqual(fg.check(), "還沒安裝")
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"mine": {"Stop": []}}), encoding="utf-8")
        fg.install()
        self.assertEqual(fg.check(), "")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn("mine", data, "other hooks must survive")
        self.assertEqual(len(list(path.parent.glob("hooks.json.bak-*"))), 1)

        data[fg.HOOK_NAME]["enabled"] = False
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(fg.check(), "被停用了")
        data[fg.HOOK_NAME]["enabled"] = True
        data[fg.HOOK_NAME]["PreToolUse"][0]["hooks"][0]["command"] = "no-such-program-here"
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("不正常", fg.check())

        self.assertTrue(fg.uninstall())
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"mine": {"Stop": []}})

    def test_broken_hooks_file_is_not_overwritten(self):
        path = Path(fg.hooks_path())
        path.parent.mkdir(parents=True)
        path.write_text("{ broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            fg.install()
        self.assertEqual(path.read_text(encoding="utf-8"), "{ broken")
        self.assertIn("檢查失敗", fg.check())


class Tripwire(Base):
    def setUp(self):
        super().setUp()
        self.g = g = make_gateway(SessionCompactor(idle_minutes=0))
        g.acp.cwd = str(self.ws)
        g._active_chat_id = 1
        g._audit_path = ""
        self.sent = []

        async def send(chat, text, **kwargs):
            self.sent.append(text)
            return 1

        g.tg.send_message = send

    async def call(self, call_id, path, asked=False, kind="read"):
        base = {"toolCallId": call_id, "kind": kind, "title": "File", "locations": [{"path": str(path)}]}
        await self.g._on_acp_update({"update": {**base, "sessionUpdate": "tool_call", "status": "in_progress"}})
        if asked:
            self.g._review_permission = AsyncMock(return_value={"outcome": "selected", "optionId": "allow"})
            await self.g._on_acp_permission({"toolCall": {**base, "toolCallId": "child:" + call_id}})
        await self.g._on_acp_update(
            {"update": {"sessionUpdate": "tool_call_update", "toolCallId": call_id, "status": "completed"}}
        )

    async def test_warns_once_when_a_call_was_not_asked(self):
        await self.call("a", self.ws / "notes.txt")
        await self.call("b", self.root / "x.txt", asked=True)
        self.assertEqual(self.sent, [])
        await self.call("c", self.root / "x.txt")
        await self.call("d", self.root / "y.txt", kind="edit")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("沒有先問你", self.sent[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
