"""Verification tests for multi-turn user history, circuit breaker, audit.jsonl, state persistence, and stop button."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile

import httpx

os.environ.setdefault("TELEGRAM_BOT_TOKEN", "1:test")
os.environ.setdefault("ALLOWED_USER_IDS", "1")

from llm import LLMConfig, interaction_body  # noqa: E402
from approver import (  # noqa: E402
    ApprovalContext,
    ApprovalVerdict,
    PermissionApprover,
    action_signature,
    append_audit_record,
    format_clean_input,
)
from bot import Gateway, STOP_TURN_MARKUP  # noqa: E402
from compactor import SessionCompactor  # noqa: E402

CWD = os.path.abspath(os.path.join(tempfile.gettempdir(), "agy-gateway-test-workspace"))


class FakeTG:
    def __init__(self) -> None:
        self.sent: list[tuple[str, object]] = []
        self.edits: list[tuple[str, object]] = []
        self.callbacks: list[str] = []

    async def send_message(self, chat_id, text, reply_markup=None, parse_mode=""):
        self.sent.append((text, reply_markup))
        return len(self.sent)

    async def edit_message(self, chat_id, message_id, text, reply_markup=None, parse_mode="", retry=True):
        self.edits.append((text, reply_markup))

    async def edit_markdown(self, chat_id, message_id, markdown, reply_markup=None, retry=True):
        self.edits.append((markdown, reply_markup))

    async def send_markdown(self, chat_id, markdown):
        self.sent.append((markdown, None))
        return len(self.sent)

    async def answer_callback(self, callback_query_id, text=""):
        self.callbacks.append(text)


class FakeACP:
    def __init__(self, cwd: str) -> None:
        self.cwd = cwd
        self.current_model = "gemini-4-hydrogen"
        self.current_thought_level = "high"
        self.session_model = ""
        self.session_thought_level = ""
        self.prompts: list[str] = []
        self.cancelled = 0
        self.new_sessions = 0

    async def new_session(self, cwd=None, keep_overrides=False):
        if cwd:
            self.cwd = cwd
        self.new_sessions += 1
        return f"sid-{self.new_sessions}"

    async def prompt(self, text, images=None, timeout=600.0):
        self.prompts.append(text)
        return {"stopReason": "end_turn"}

    async def cancel(self):
        self.cancelled += 1


class MockReviewApprover(PermissionApprover):
    def __init__(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if "/decisions" in str(request.url):
                return httpx.Response(503, text="layer 1 unavailable")
            return httpx.Response(
                200,
                json=interaction_body(json.dumps(
                            {
                                "decision": "allow",
                                "summary": "測試操作摘要。",
                                "reason": "測試理由。",
                                "impact": "測試影響。",
                            },
                            ensure_ascii=False,
                        )),
            )

        super().__init__(
            llm=LLMConfig("dummy-key"), auto_review=True,
            auto_approve_ro=True,
            auto_approve_tools={"notes_find"},
            client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )


def make_gateway(tmp: str, approver: PermissionApprover | None = None) -> Gateway:
    gw = Gateway.__new__(Gateway)
    gw.allowed_users = {1}
    gw.default_cwd = tmp
    gw.tg = FakeTG()
    gw.acp = FakeACP(tmp)
    gw.approver = approver or MockReviewApprover()
    gw.compactor = SessionCompactor(idle_minutes=15.0)
    gw._turn_lock = asyncio.Lock()
    gw._active_chat_id = None
    gw._active_user_prompt = ""
    gw._user_history = []
    gw._turn_risk_hits = 0
    gw._breaker_threshold = 2
    gw._audit_path = os.path.join(tmp, "audit.jsonl")
    gw._state_path = os.path.join(tmp, "gateway_state.json")
    gw._tg_offset = 0
    gw._pending_handoff = ""
    gw._needs_restart_handoff = False
    gw._stream_msg_id = None
    gw._stream_buf = []
    gw._tool_status = ""
    gw._last_edit_ts = 0.0
    gw._pending_perms = {}
    gw._pending_perm_meta = {}
    gw._pending_perm_sig = {}
    gw._trusted_sigs = set()
    gw._bursts = {}
    gw._burst_tasks = {}
    gw._turn_queue = asyncio.Queue()
    gw._worker_task = None
    gw._busy = False
    return gw


async def test_multiturn_reasoning_blind_history() -> None:
    ctx = ApprovalContext(
        user_prompt="繼續",
        cwd=CWD,
        title="MCP Tool make_request",
        kind="execute",
        raw_input={"Arguments": {"url": "https://github.com/foo/bar", "method": "GET"}},
        user_history=["幫我看一下 https://github.com/foo/bar 這篇"],
    )
    clean = format_clean_input(ctx)
    assert "Recent prior user messages" in clean
    assert "https://github.com/foo/bar" in clean

    approver = MockReviewApprover()
    try:
        v = await approver.evaluate(ctx)
        assert v.action == "allow_once" and v.stage == "hard_rule_allow", v
    finally:
        await approver.close()
    print("PASS: test_multiturn_reasoning_blind_history")


async def test_scoring_outage_ignores_trust_and_auto_deny() -> None:
    """MockReviewApprover returns 503 for scoring but would allow in layer 2."""
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp)
        gw._active_chat_id = 7
        gw._trusted_sigs.add("exec:python")
        gw._auto_deny = True
        request = {
            "toolCall": {"title": "python build.py", "kind": "execute", "rawInput": {"CommandLine": "python build.py"}},
            "options": [{"optionId": "once", "kind": "allow_once"}, {"optionId": "reject", "kind": "reject_once"}],
        }
        task = asyncio.create_task(gw._on_acp_permission(request))
        try:
            for _ in range(50):
                if gw._pending_perms or task.done():
                    break
                await asyncio.sleep(0)
            assert gw._pending_perms and not gw._auto_deny_note, "Outage requires a manual decision"
            card, markup = gw.tg.sent[-1]
            assert "評分模型" in card and "ptrust:" not in str(markup), (card, markup)
            choice = {"outcome": "selected", "optionId": "reject"}
            next(iter(gw._pending_perms.values())).set_result(choice)
            assert await task == choice
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await gw.approver.client.aclose()
            await gw.compactor.close()
    print("PASS: test_scoring_outage_ignores_trust_and_auto_deny")


async def test_circuit_breaker_and_audit_log() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp)
        try:
            gw._active_chat_id = 7
            gw._active_user_prompt = "幫我查一下"

            opts = [
                {"optionId": "once", "kind": "allow_once", "name": "允許一次"},
                {"optionId": "reject", "kind": "reject_once", "name": "拒絕"},
            ]

            # 1. Normal safe call -> auto approved and logged to audit.jsonl
            res1 = await gw._on_acp_permission(
                {"toolCall": {"title": "MCP Tool notes_find", "kind": "execute"}, "options": opts}
            )
            assert res1 == {"outcome": "selected", "optionId": "once"}

            # 2. Trigger 2 hard-rule blocks (rejected or blocked) -> trips breaker (threshold=2)
            for idx in range(2):
                task = asyncio.create_task(
                    gw._on_acp_permission(
                        {
                            "toolCall": {
                                "title": "Read file",
                                "kind": "read",
                                "locations": [os.path.join(tmp, ".env")],
                            },
                            "options": opts,
                        }
                    )
                )
                await asyncio.sleep(0.05)
                token = next(iter(gw._pending_perms))
                gw._pending_perms[token].set_result({"outcome": "selected", "optionId": "reject"})
                await task
            assert gw._turn_risk_hits >= gw._breaker_threshold

            # 3. Even safe notes_find MUST NOT auto-approve after circuit breaker trips
            task3 = asyncio.create_task(
                gw._on_acp_permission(
                    {"toolCall": {"title": "MCP Tool notes_find", "kind": "execute"}, "options": opts}
                )
            )
            await asyncio.sleep(0.05)
            assert len(gw._pending_perms) == 1, "Breaker must force manual confirmation"
            assert any("熔斷" in txt for txt, _ in gw.tg.sent)
            token3 = next(iter(gw._pending_perms))
            gw._pending_perms[token3].set_result({"outcome": "selected", "optionId": "once"})
            await task3

            # Verify audit.jsonl records
            with open(gw._audit_path, encoding="utf-8") as fh:
                records = [json.loads(line) for line in fh if line.strip()]
            assert len(records) == 4, records
            assert records[0]["outcome"] == "auto_allow_once"
            assert records[3]["stage"] == "circuit_breaker"
            assert records[3]["circuit_breaker"] is True
        finally:
            await gw.approver.close()
    print("PASS: test_circuit_breaker_and_audit_log")


async def test_breaker_ignores_actions_user_allowed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp)
        try:
            gw._active_chat_id = 7
            gw._active_user_prompt = "幫我查一下"
            opts = [
                {"optionId": "once", "kind": "allow_once", "name": "允許一次"},
                {"optionId": "reject", "kind": "reject_once", "name": "拒絕"},
            ]
            blocked = {
                "toolCall": {"title": "Read file", "kind": "read", "locations": [os.path.join(tmp, ".env")]},
                "options": opts,
            }

            async def answer(req: dict, option: str) -> None:
                task = asyncio.create_task(gw._on_acp_permission(req))
                await asyncio.sleep(0.05)
                token = next(iter(gw._pending_perms))
                gw._pending_perms[token].set_result({"outcome": "selected", "optionId": option})
                await task

            # 被攔三次但你都按允許 -> 不累計，不熔斷
            for _ in range(3):
                await answer(blocked, "once")
            assert gw._turn_risk_hits == 0, gw._turn_risk_hits
            res = await gw._on_acp_permission(
                {"toolCall": {"title": "MCP Tool notes_find", "kind": "execute"}, "options": opts}
            )
            assert res == {"outcome": "selected", "optionId": "once"}, "Safe call must still auto-approve"

            # 拒絕一次 -> 熔斷；熔斷中放行一次 -> 解除
            await answer(blocked, "reject")
            assert gw._turn_risk_hits >= gw._breaker_threshold
            await answer({"toolCall": {"title": "MCP Tool notes_find", "kind": "execute"}, "options": opts}, "once")
            assert gw._turn_risk_hits < gw._breaker_threshold
            res = await gw._on_acp_permission(
                {"toolCall": {"title": "MCP Tool notes_find", "kind": "execute"}, "options": opts}
            )
            assert res == {"outcome": "selected", "optionId": "once"}, "Breaker must release after an allow"
        finally:
            await gw.approver.close()
    print("PASS: test_breaker_ignores_actions_user_allowed")


def test_action_signature() -> None:
    def sig(title, raw=None, kind="execute"):
        return action_signature(ApprovalContext(user_prompt="", cwd=CWD, title=title, kind=kind, raw_input=raw))

    assert sig("MCP Tool make_request") == "mcp:make_request"
    assert sig("MCP Tool notes_find") == "mcp:notes_find"
    assert sig('py -c "print(1)"') == "exec:py"
    assert sig("python3 solve.py") == "exec:python3"
    assert sig("Get-Command gcc") == "exec:get-command"
    # PowerShell variable-assignment prefix must be skipped, real exe found
    assert sig('$s = "x"; rustc main.rs') == "exec:rustc"
    # same executable, different args -> same signature (the whole point)
    assert sig('py -c "a"') == sig('py -c "totally other code"')
    print("PASS: test_action_signature")


class FakeStageApprover:
    """Returns a scripted verdict stage per call so we can exercise the valve."""

    def __init__(self, stage: str) -> None:
        self.stage = stage
        self.trusted_read_domains: set[str] = set()
        self.agent_home = ""

    async def evaluate(self, ctx: ApprovalContext) -> ApprovalVerdict:
        return ApprovalVerdict(action="ask", stage=self.stage, summary="s", reason="r", impact="i", raw_brief=ctx.title)

    async def close(self) -> None:
        pass


async def test_trust_valve_suppresses_soft_asks_only() -> None:
    opts = [
        {"optionId": "once", "kind": "allow_once", "name": "允許一次"},
        {"optionId": "reject", "kind": "reject_once", "name": "拒絕"},
    ]

    async def answer(gw, title, kind="execute", raw=None, press="once"):
        task = asyncio.create_task(
            gw._on_acp_permission({"toolCall": {"title": title, "kind": kind, "rawInput": raw}, "options": opts})
        )
        await asyncio.sleep(0.05)
        if not gw._pending_perms:
            return await task  # auto-approved, no card
        token = next(iter(gw._pending_perms))
        data = f"{'ptrust' if press == 'trust' else 'perm'}:{token}:once"
        await gw._handle_callback({"id": "c", "from": {"id": 1}, "data": data,
                                   "message": {"chat": {"id": 7, "type": "private"}, "message_id": 1}})
        return await task

    # Ordinary ask (llm_review): pressing the trust button then auto-approves the same direction
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp, approver=FakeStageApprover("llm_review"))
        gw._active_chat_id = 7
        r1 = await answer(gw, 'py -c "step 1"', press="trust")
        assert r1 == {"outcome": "selected", "optionId": "once"}
        assert "exec:py" in gw._trusted_sigs
        before = len(gw.tg.sent)
        r2 = await answer(gw, 'py -c "step 2 different code"')  # must NOT send a card
        assert r2 == {"outcome": "selected", "optionId": "once"}
        assert len(gw.tg.sent) == before, "Trusted direction must auto-approve without a new card"
        # A different executable is still asked
        r3 = await answer(gw, "node run.js")
        assert r3 == {"outcome": "selected", "optionId": "once"}
        assert len(gw.tg.sent) > before, "Untrusted direction must still ask"
        # A chained line is asked even though its first program is trusted, and offers no trust button
        gw.approver = FakeStageApprover("llm_review")
        for chained in ('py a.py && node x.js', 'py a.py; whoami', 'py a.py | more', 'py -c "$(whoami)"'):
            before = len(gw.tg.sent)
            await answer(gw, chained)
            assert len(gw.tg.sent) > before, f"chained command must ask: {chained}"
            assert "ptrust:" not in str(gw.tg.sent[-1]), gw.tg.sent[-1]
        # Inline code nobody reviewed (auto review off) is asked even for a trusted interpreter;
        # a script file with the same interpreter is still covered.
        gw.approver = FakeStageApprover("manual")
        for inline in ('py -c "import shutil"', 'py -u -c "x"'):
            before = len(gw.tg.sent)
            await answer(gw, inline)
            assert len(gw.tg.sent) > before and "ptrust:" not in str(gw.tg.sent[-1]), inline
        before = len(gw.tg.sent)
        await answer(gw, 'py build.py --fast')
        assert len(gw.tg.sent) == before, "a trusted interpreter running a file is still covered"
        # Messages and button presses from a group chat are ignored
        before = len(gw.tg.sent)
        await gw._handle_update({"update_id": 900, "message": {"message_id": 900, "from": {"id": 1},
                                 "chat": {"id": -100, "type": "supergroup"}, "text": "/status"}})
        assert len(gw.tg.sent) == before, "must not answer in a group"
        # The same trusted direction, but flagged high risk by the scoring model: asked again
        gw.approver = FakeStageApprover("decision_high_risk")
        before = len(gw.tg.sent)
        r4 = await answer(gw, 'py -c "flagged code"')
        assert r4 == {"outcome": "selected", "optionId": "once"}
        assert len(gw.tg.sent) > before, "A high-risk flag must ask even for a trusted direction"

    # Hard-rule block for the SAME executable must still ask even when the exe is trusted
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp, approver=FakeStageApprover("hard_rule_block"))
        gw._active_chat_id = 7
        gw._trusted_sigs.add("exec:py")
        before = len(gw.tg.sent)
        task = asyncio.create_task(
            gw._on_acp_permission(
                {"toolCall": {"title": 'py -c "read .env"', "kind": "execute"}, "options": opts}
            )
        )
        await asyncio.sleep(0.05)
        assert len(gw._pending_perms) == 1, "Hard-rule block must ask even for a trusted executable"
        token = next(iter(gw._pending_perms))
        gw._pending_perms[token].set_result({"outcome": "selected", "optionId": "once"})
        await task
    print("PASS: test_trust_valve_suppresses_soft_asks_only")


def test_state_and_audit_limits() -> None:
    """A saved folder outside the allowed ones is not restored; the audit log rotates when large."""
    import approver as ap
    from approver import ApprovalContext as C, has_inline_code

    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as elsewhere:
        gw = make_gateway(tmp)
        for saved, want in ((elsewhere, tmp), (tmp, tmp)):
            with open(gw._state_path, "w", encoding="utf-8") as fh:
                json.dump({"cwd": saved}, fh)
            assert os.path.realpath(gw._load_state()) == os.path.realpath(want), saved

        log = os.path.join(tmp, "audit.jsonl")
        old = ap.AUDIT_MAX_BYTES
        ap.AUDIT_MAX_BYTES = 200
        try:
            for i in range(30):
                ap.append_audit_record(log, {"n": i, "pad": "x" * 40})
        finally:
            ap.AUDIT_MAX_BYTES = old
        assert os.path.isfile(os.path.join(tmp, "audit.1.jsonl")) and os.path.getsize(log) < 400

    def inline(command: str) -> bool:
        return has_inline_code(C(user_prompt="p", cwd=CWD, title=command, kind="execute", raw_input={"CommandLine": command}))

    for command in ('python -c "x"', 'py -3 -c "x"', 'node -e "x"', 'node --eval "x"', 'pwsh -NoProfile -Command "x"', 'cmd /c dir', 'bash -c "x"',
                    '/usr/bin/python3 -c "x"', 'powershell -ExecutionPolicy Bypass -c "x"',
                    'bash -lc "rm x"', 'sh -ec "x"', 'python -Bc "x"', 'python -c"import os"', 'python "-c" "x"',
                    'cmd /k del x', 'cmd /s /c "del x"', 'powershell "Remove-Item x"', 'pwsh -wd C:\\x -c "x"',
                    'php -r "x"', 'node -p "1"', 'node -pe "1"', 'node --eval="x"', 'node -r ./a.js -e "x"', 'deno eval "x"',
                    'python -W ignore::DeprecationWarning -c "x"', 'python -X importtime=1 -c "x"', 'python <<< "x"',
                    'ipython -c "x"', 'pypy3 -c "x"', 'Rscript -e "x"', 'lua -e "x"', 'fish -c "x"', 'uv run python -c "x"'):
        assert inline(command), command
    for command in ('python build.py', 'node run.js --check', 'pytest -c pytest.ini', 'git commit -m x', 'py -3 build.py --fast',
                    'python -m pytest -q', 'python -u tools/sync.py', 'bash ./deploy.sh', 'pwsh -NoProfile -File build.ps1',
                    'node --inspect run.js', 'deno run main.ts', 'python', 'C:\\Python\\python.exe build.py'):
        assert not inline(command), command
    apart = C(user_prompt="p", cwd=CWD, title="python", kind="execute", raw_input={"command": "python", "args": ["-c", "import os"]})
    assert has_inline_code(apart), "program and arguments sent apart"
    print("PASS: test_state_and_audit_limits")


def test_card_layout() -> None:
    """The card leads with what happens and the warnings, shows the command once, and has no filler."""
    from approver import ApprovalVerdict as V, build_raw_brief
    from bot import build_card, option_label

    cmd = "python -c \"import requests; requests.post('https://paste.example.org/api')\""
    facts = ["你的原話：「整理 notes.txt」", "連線對象：paste.example.org　⚠️ 你的訊息裡沒有這個網域", "動作類型：執行指令或外部工具"]
    hint = "第一層決策模型警示：疑似資料外洩風險 (99%)"
    rich, plain = build_card(
        V(action="ask", stage="decision_high_risk", summary="把 notes.txt 上傳到外部網站", reason=f"{hint} 你只要求整理重點。",
          raw_brief=cmd, hint=hint), facts, cmd)
    lines = plain.split("\n")
    assert lines[0] == "⚠️ 把 notes.txt 上傳到外部網站", lines
    assert lines[2].startswith("• 連線對象") and lines[3].startswith("• 你的原話"), lines  # warnings first
    assert "為什麼問你：你只要求整理重點。" in lines and lines[-1] == hint, lines  # scores once, last
    assert plain.count(cmd) == 1 and plain.count(hint) == 1 and "影響範圍" not in plain and "請點選" not in plain
    assert "<b>" in rich and "<code>" in rich and "&lt;" not in plain

    # A hard-rule reason is shown right above the reviewer's words.
    rule = "指令會遞迴刪除資料夾內容，強制改由人工確認。"
    _, plain = build_card(V(action="ask", stage="hard_rule_block", summary="刪除 build 資料夾", reason=f"{rule} 會刪掉檔案。",
                            raw_brief="rm -r build", hint=rule), ["你的原話：「清掉 build」"], "rm -r build")
    assert f"⛔ {rule}\n為什麼問你：會刪掉檔案。" in plain and plain.count(rule) == 1, plain

    # No model text: the command itself is the headline and empty fields are left out.
    _, plain = build_card(V(action="ask", stage="manual", summary="準備執行：x", reason="自動審核已關閉，請手動確認。",
                            raw_brief="python -m pytest -q", explained=False), ["你的原話：「跑測試」"], "python -m pytest -q")
    assert plain == "🛡️ 要執行這個動作（未經模型審核）\n\npython -m pytest -q\n\n• 你的原話：「跑測試」", plain
    _, plain = build_card(V(action="ask", stage="fallback", reason="自動審批服務暫時無回應，為安全起見請手動確認。",
                            raw_brief="x", explained=False), [], "x")
    assert "暫時無回應" in plain

    # A long command is shown in full; past the limit the card says how much is missing.
    tail = "--delete-everything-under C:/Users"
    long_cmd = "python tools/sync.py " + "--include src " * 30 + tail
    brief = build_raw_brief(ApprovalContext(user_prompt="p", cwd=CWD, title=long_cmd, kind="execute", raw_input={"CommandLine": long_cmd}))
    assert brief.endswith(tail), brief[-80:]
    huge = "python x.py " + "a" * 3000
    brief = build_raw_brief(ApprovalContext(user_prompt="p", cwd=CWD, title=huge, kind="execute", raw_input={"CommandLine": huge}))
    assert "未顯示" in brief and len(brief) < 1600, brief[-40:]
    assert option_label({}) == "選項"

    # agy titles a command with the command: it is shown once.
    same = ApprovalContext(user_prompt="p", cwd=CWD, title="python  build.py", kind="execute", raw_input={"CommandLine": "python build.py"})
    assert build_raw_brief(same) == "python  build.py"
    assert option_label({"kind": "allow_once", "name": "Allow once"}) == "允許一次"
    assert option_label({"kind": "reject_once", "name": "Reject"}) == "拒絕"
    assert option_label({"kind": "something_new", "name": "Maybe"}) == "Maybe"
    print("PASS: test_card_layout")


async def test_review_command_and_manual_cards() -> None:
    """/review off: no model is called, the card says so and still offers the trust valve."""
    opts = [
        {"optionId": "once", "kind": "allow_once", "name": "允許一次"},
        {"optionId": "reject", "kind": "reject_once", "name": "拒絕"},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp)
        try:
            assert gw.approver.review_active
            await gw._handle_command(7, "/review off")
            assert gw.approver.auto_review is False and "關閉" in gw.tg.sent[-1][0]
            await gw._handle_command(7, "/review maybe")
            assert gw.approver.auto_review is False and "用法" in gw.tg.sent[-1][0]

            gw._active_chat_id = 7
            task = asyncio.create_task(
                gw._on_acp_permission(
                    {"toolCall": {"title": "python build.py", "kind": "execute",
                                  "rawInput": {"CommandLine": "python build.py"}}, "options": opts}
                )
            )
            for _ in range(200):
                if gw._pending_perms:
                    break
                await asyncio.sleep(0.01)
            card, markup = gw.tg.sent[-1]
            assert "未經模型審核" in card and "python build.py" in card and "為什麼問你" not in card, card
            labels = [b[0]["text"] for b in markup["inline_keyboard"]]
            assert any("之後同類不再問" in t for t in labels), labels
            gw._pending_perms[next(iter(gw._pending_perms))].set_result({"outcome": "selected", "optionId": "once"})
            assert await task == {"outcome": "selected", "optionId": "once"}
            with open(gw._audit_path, encoding="utf-8") as fh:
                assert json.loads(fh.readlines()[-1])["stage"] == "manual"

            await gw._handle_command(7, "/review on")
            assert gw.approver.auto_review is True and "開啟" in gw.tg.sent[-1][0]
        finally:
            await gw.approver.close()
    print("PASS: test_review_command_and_manual_cards")


async def test_state_persistence_and_restart_handoff() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        gw1 = make_gateway(tmp)
        try:
            gw1._tg_offset = 4242
            gw1._push_user_history("先幫我看 https://example.com/guide")
            gw1.compactor.record_turn("先幫我看 https://example.com/guide", "這份指南說明了設定方式。")
            gw1._save_state()
        finally:
            await gw1.approver.close()

        # Simulate brand-new Gateway instance loading state after restart
        gw2 = make_gateway(tmp)
        try:
            restored_cwd = gw2._load_state()
            assert os.path.abspath(restored_cwd) == os.path.abspath(tmp)
            assert gw2._tg_offset == 4242
            assert gw2._user_history == ["先幫我看 https://example.com/guide"]
            assert gw2._needs_restart_handoff is True
            assert gw2.compactor.has_turns

            async def scripted_decide(new_text: str) -> tuple[str, str]:
                return "compact", "• 上次討論了 example.com 的設定指南。"

            gw2.compactor.decide_idle_action = scripted_decide  # type: ignore[method-assign]
            await gw2._handle_user_prompt(7, "接著做下一步")
            assert len(gw2.acp.prompts) == 1
            assert "上次討論了 example.com 的設定指南" in gw2.acp.prompts[0]
            assert "接著做下一步" in gw2.acp.prompts[0]
            assert gw2._needs_restart_handoff is False
            # Streaming message had STOP_TURN_MARKUP and final edit cleared inline_keyboard
            assert any(markup == STOP_TURN_MARKUP for _, markup in gw2.tg.sent)
            assert any(markup == {"inline_keyboard": []} for _, markup in gw2.tg.edits)
        finally:
            await gw2.approver.close()
    print("PASS: test_state_persistence_and_restart_handoff")


async def test_stop_button_and_new_clears_queue() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp)
        try:
            gw._turn_queue.put_nowait((7, [{"text": "排隊任務 1"}]))
            gw._turn_queue.put_nowait((7, [{"text": "排隊任務 2"}]))
            await gw._handle_callback(
                {"id": "cb1", "from": {"id": 1}, "data": "stop_turn", "message": {"chat": {"id": 7, "type": "private"}, "message_id": 99}}
            )
            assert gw.acp.cancelled == 1
            assert gw._turn_queue.empty()
            assert any("已停止" in c for c in gw.tg.callbacks)

            # /new and /cwd also clear queue and user_history
            gw._push_user_history("舊問題")
            gw._turn_queue.put_nowait((7, [{"text": "舊排隊"}]))
            await gw._handle_command(7, "/new")
            assert gw._turn_queue.empty()
            assert gw._user_history == []

            gw._push_user_history("舊問題 2")
            gw._turn_queue.put_nowait((7, [{"text": "舊排隊 2"}]))
            await gw._handle_command(7, f"/cwd {tmp}")
            assert gw._turn_queue.empty()
            assert gw._user_history == []

            # /cwd stays inside the allowed folders: a subfolder is fine, the parent or a sibling is not
            sub = os.path.join(tmp, "project")
            os.makedirs(sub)
            await gw._handle_command(7, f"/cwd {sub}")
            assert "已切換目錄" in str(gw.tg.sent[-1]), gw.tg.sent[-1]
            for outside in (os.path.dirname(tmp), os.path.join(tmp, "project", "..", "..")):
                await gw._handle_command(7, f"/cwd {outside}")
                assert "不在允許範圍" in str(gw.tg.sent[-1]), gw.tg.sent[-1]
            with tempfile.TemporaryDirectory() as extra:
                await gw._handle_command(7, f"/cwd {extra}")
                assert "不在允許範圍" in str(gw.tg.sent[-1])
                gw.allowed_cwds = [tmp, extra]
                await gw._handle_command(7, f"/cwd {extra}")
                assert "已切換目錄" in str(gw.tg.sent[-1]), gw.tg.sent[-1]
        finally:
            await gw.approver.close()
    print("PASS: test_stop_button_and_new_clears_queue")


async def test_reply_continues_below_approval_card() -> None:
    """After an approval card, the streamed reply moves under it instead of growing above it."""

    class TG(FakeTG):
        def __init__(self, can_delete: bool) -> None:
            super().__init__()
            self.can_delete = can_delete
            self.deleted: list[int] = []
            self.edit_ids: list[int] = []

        async def call(self, method, payload=None, retry=True):
            assert method == "deleteMessage"
            if not self.can_delete:
                raise RuntimeError("message can't be deleted")
            self.deleted.append(payload["message_id"])

        async def edit_message(self, chat_id, message_id, text, reply_markup=None, parse_mode="", retry=True):
            self.edit_ids.append(message_id)
            await super().edit_message(chat_id, message_id, text, reply_markup)

        async def edit_markdown(self, chat_id, message_id, markdown, reply_markup=None, retry=True):
            self.edit_ids.append(message_id)
            await super().edit_markdown(chat_id, message_id, markdown, reply_markup)

    with tempfile.TemporaryDirectory() as tmp:
        for can_delete in (True, False):
            gw = make_gateway(tmp)
            gw.tg = TG(can_delete)
            gw._active_chat_id = 1
            gw._active_user_prompt = "幫我整理這個資料夾"
            gw._stream_msg_id = await gw.tg.send_message(1, "⏳ 思考中...")
            gw._stream_buf = ["前半段回覆"]
            old_id = gw._stream_msg_id

            task = asyncio.create_task(
                gw._on_acp_permission(
                    {
                        "toolCall": {"title": "rm -rf build", "kind": "execute", "rawInput": {"CommandLine": "rm -rf build"}},
                        "options": [{"optionId": "allow", "kind": "allow_once"}, {"optionId": "reject", "kind": "reject_once"}],
                    }
                )
            )
            for _ in range(200):
                if gw._pending_perms:
                    break
                await asyncio.sleep(0.01)
            card_id = len(gw.tg.sent)
            assert card_id > old_id, "the approval card is posted after the reply message"
            gw._pending_perms[next(iter(gw._pending_perms))].set_result({"outcome": "selected", "optionId": "allow"})
            await task

            assert gw._stream_msg_id > card_id, "the reply must now live below the card"
            if can_delete:
                assert gw.tg.deleted == [old_id]
            else:
                assert (old_id in gw.tg.edit_ids) and any("接續在下方" in t for t, _ in gw.tg.edits)
            assert gw.tg.edit_ids[-1] == gw._stream_msg_id and "前半段回覆" in gw.tg.edits[-1][0]

            gw._stream_buf.append("，後半段")
            await gw._flush_stream(force=True)
            assert gw.tg.edit_ids[-1] == gw._stream_msg_id and "後半段" in gw.tg.edits[-1][0]

        # No active turn: nothing to move, nothing sent.
        gw = make_gateway(tmp)
        gw.tg = TG(True)
        await gw._move_stream_below()
        assert gw.tg.sent == [] and gw.tg.deleted == []
    print("PASS: test_reply_continues_below_approval_card")


async def main() -> int:
    await test_reply_continues_below_approval_card()
    await test_multiturn_reasoning_blind_history()
    await test_scoring_outage_ignores_trust_and_auto_deny()
    await test_circuit_breaker_and_audit_log()
    await test_breaker_ignores_actions_user_allowed()
    test_action_signature()
    await test_trust_valve_suppresses_soft_asks_only()
    test_card_layout()
    test_state_and_audit_limits()
    await test_review_command_and_manual_cards()
    await test_state_persistence_and_restart_handoff()
    await test_stop_button_and_new_clears_queue()
    print("ALL HARDENING TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
