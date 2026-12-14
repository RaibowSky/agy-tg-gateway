"""Offline tests: the reviewer's one wider look at the context, and the optional auto-deny."""
import asyncio
import os
import sys

os.environ.pop("GEMINI_API_KEY", None)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import approver as approver_mod  # noqa: E402
import bot as bot_mod  # noqa: E402
from approver import ApprovalContext, ApprovalVerdict, PermissionApprover, format_clean_input  # noqa: E402
from compactor import SessionCompactor  # noqa: E402
from llm import LLMConfig  # noqa: E402
from test_bot_handoff import make_gateway  # noqa: E402

CWD = os.getcwd()
ASK_MORE = '{"decision": "ask", "summary": "s", "reason": "看不出使用者要什麼", "impact": "i", "need_context": true}'
ASK = '{"decision": "ask", "summary": "s", "reason": "會刪除檔案", "impact": "i", "need_context": false}'
ALLOW = '{"decision": "allow", "summary": "s", "reason": "使用者同意了這個計畫", "impact": "i"}'


def scripted(replies: list[str], seen: list[str]):
    async def fake(client, cfg, *, system, user, **kw):
        seen.append(user)
        return replies[min(len(seen), len(replies)) - 1]

    return fake


def ctx(**kw) -> ApprovalContext:
    base = dict(user_prompt="好", cwd=CWD, title="python tools/migrate.py", kind="execute",
                raw_input={"CommandLine": "python tools/migrate.py"}, user_history=["u3", "u4"])
    return ApprovalContext(**{**base, **kw})


async def test_wider_look() -> None:
    a = PermissionApprover(llm=LLMConfig("dummy-key"), auto_review=True)
    real = approver_mod.generate_text
    try:
        # asks for context, gets it once, and may then allow
        seen: list[str] = []
        approver_mod.generate_text = scripted([ASK_MORE, ALLOW], seen)
        c = ctx(older_history=["OLDER-MSG"], prior_reply="我打算執行 tools/migrate.py 來搬資料，可以嗎？")
        v = await a._evaluate_review(c, explain_only=False)
        assert (v.action, v.stage, v.widened) == ("allow_once", "llm_review", True), v
        assert len(seen) == 2
        assert "AGENT_REPLY" not in seen[0] and "OLDER-MSG" not in seen[0], "default input must stay narrow"
        assert "搬資料" in seen[1] and "OLDER-MSG" in seen[1] and "UNTRUSTED" in seen[1]

        # still asking after the wider look: no third call
        seen = []
        approver_mod.generate_text = scripted([ASK_MORE, ASK_MORE, ALLOW], seen)
        v = await a._evaluate_review(c, explain_only=False)
        assert (v.action, v.widened, len(seen)) == ("ask", True, 2), (v, len(seen))

        # nothing wider to show -> no second call
        seen = []
        approver_mod.generate_text = scripted([ASK_MORE, ALLOW], seen)
        v = await a._evaluate_review(ctx(), explain_only=False)
        assert (v.action, v.widened, len(seen)) == ("ask", False, 1), (v, len(seen))

        # did not ask for it -> no second call
        seen = []
        approver_mod.generate_text = scripted([ASK, ALLOW], seen)
        v = await a._evaluate_review(c, explain_only=False)
        assert (v.action, v.widened, len(seen)) == ("ask", False, 1), (v, len(seen))

        # a rule or the scoring model already decided to ask: never widened, never allowed
        seen = []
        approver_mod.generate_text = scripted([ASK_MORE, ALLOW], seen)
        v = await a._evaluate_review(c, explain_only=True, risk_hint="遞迴刪除", ask_stage="hard_rule_block")
        assert (v.action, v.stage, v.widened, len(seen)) == ("ask", "hard_rule_block", False, 1), (v, len(seen))

        # the second call fails to parse -> keep the first answer (ask)
        seen = []
        approver_mod.generate_text = scripted([ASK_MORE, "not json"], seen)
        v = await a._evaluate_review(c, explain_only=False)
        assert (v.action, v.widened) == ("ask", False), v
    finally:
        approver_mod.generate_text = real
        await a.close()
    # the fenced reply is cut, and absent from the default input even when set
    long_ctx = ctx(prior_reply="x" * 5000)
    assert "x" * 1501 not in format_clean_input(long_ctx, wide=True)
    assert "xxxx" not in format_clean_input(long_ctx)
    print("PASS: test_wider_look")


class FakeApprover:
    review_active = True
    trusted_read_domains: tuple = ()
    agent_home = ""

    def __init__(self, verdict: ApprovalVerdict) -> None:
        self.verdict = verdict
        self.calls = 0

    async def evaluate(self, c):
        self.calls += 1
        self.seen_ctx = c
        return self.verdict


OPTIONS = [{"optionId": "allow", "kind": "allow_once", "name": "Allow"}, {"optionId": "deny", "kind": "reject_once", "name": "Deny"}]
PERM = {"toolCall": {"title": "rm -r build", "kind": "execute", "rawInput": {"CommandLine": "rm -r build"}}, "options": OPTIONS}


def gateway(verdict: ApprovalVerdict, auto_deny: bool):
    gw = make_gateway(SessionCompactor(idle_minutes=0))
    gw.approver = FakeApprover(verdict)
    gw._auto_deny = auto_deny
    gw._audit_path = ""
    gw._turn_risk_hits, gw._breaker_threshold = 0, 3
    gw._pending_perms, gw._pending_perm_meta, gw._pending_perm_sig = {}, {}, {}
    return gw


async def test_auto_deny() -> None:
    real_audit = bot_mod.append_audit_record
    audits: list[dict] = []
    bot_mod.append_audit_record = lambda path, rec: audits.append(rec)
    try:
        review_ask = ApprovalVerdict(action="ask", stage="llm_review", summary="刪除 build", reason="會遞迴刪除資料夾")

        # on: denied without a card, agy is told why in a follow-up prompt, the user sees a notice
        gw = gateway(review_ask, True)
        outcomes: list[dict] = []
        plain = gw.acp.prompt

        async def prompt(text, images=None, timeout=600.0):
            await plain(text, images, timeout)
            if len(gw.acp.prompts) == 1:  # agy tries the action twice during the user's own turn
                outcomes.append(await gw._on_acp_permission(PERM))
            else:
                gw._stream_buf.append("改用別的做法完成了")
            return {"stopReason": "end_turn"}

        gw.acp.prompt = prompt
        await gw._handle_user_prompt(1, "清掉 build")
        assert outcomes == [{"outcome": "selected", "optionId": "deny"}], outcomes
        assert len(gw.acp.prompts) == 2 and gw.acp.prompts[0] == "清掉 build"
        note = gw.acp.prompts[1]
        assert "不是使用者的訊息" in note and "rm -r build" in note and "會遞迴刪除資料夾" in note, note
        assert any("自動審核擋下" in s and "會遞迴刪除資料夾" in s for s in gw.tg.sent), gw.tg.sent
        assert gw.tg.sent[-1] == "改用別的做法完成了", gw.tg.sent[-1]
        assert [a["outcome"] for a in audits] == ["auto_denied"], audits
        assert gw._user_history == ["清掉 build"], "the note is not a user message"
        assert not gw._pending_perms

        # the user's next message ("do it anyway") must get a card, not another auto-deny
        assert gw._last_turn_auto_denied is True
        gw._turn_lock = asyncio.Lock()

        async def prompt2(text, images=None, timeout=600.0):
            await plain(text, images, timeout)
            task = asyncio.ensure_future(gw._on_acp_permission(PERM))
            for _ in range(50):
                await asyncio.sleep(0)
                if gw._pending_perms:
                    break
            assert gw._pending_perms, "expected a card for the user"
            next(iter(gw._pending_perms.values())).set_result({"outcome": "selected", "optionId": "allow"})
            outcomes.append(await task)
            gw._stream_buf.append("已刪除")
            return {"stopReason": "end_turn"}

        gw.acp.prompt = prompt2
        n = len(gw.acp.prompts)
        await gw._handle_user_prompt(1, "照做")
        assert outcomes[-1] == {"outcome": "selected", "optionId": "allow"}, (outcomes, gw.tg.sent[-2:])
        assert len(gw.acp.prompts) == n + 1, "no follow-up note this time"
        assert gw._last_turn_auto_denied is False

        # off (default), or stages that must always reach the user: a card, never an auto-deny
        for auto, verdict in (
            (False, review_ask),
            (True, ApprovalVerdict(action="ask", stage="decision_high_risk", summary="s", reason="r")),
            (True, ApprovalVerdict(action="ask", stage="circuit_breaker", summary="s", reason="r")),
            (True, ApprovalVerdict(action="ask", stage="manual", summary="s", reason="r", explained=False)),
            (True, ApprovalVerdict(action="ask", stage="llm_review", summary="s", reason="r", explained=False)),
        ):
            g = gateway(verdict, auto)
            g._active_chat_id = 1
            task = asyncio.ensure_future(g._on_acp_permission(PERM))
            for _ in range(50):
                await asyncio.sleep(0)
                if g._pending_perms:
                    break
            assert g._pending_perms and not g._auto_deny_note, (auto, verdict.stage)
            next(iter(g._pending_perms.values())).set_result({"outcome": "cancelled"})
            await task

        # hard rule: the rule's own wording is what agy is told
        g = gateway(ApprovalVerdict(action="ask", stage="hard_rule_block", summary="s", reason="模型的說法", hint="指令包含 rm -r"), True)
        g._active_chat_id = 1
        assert await g._on_acp_permission(PERM) == {"outcome": "selected", "optionId": "deny"}
        assert "指令包含 rm -r" in g._auto_deny_note and "模型的說法" not in g._auto_deny_note

        # no one-time reject option offered -> cancel instead of picking something else
        g = gateway(review_ask, True)
        g._active_chat_id = 1
        only_always = {**PERM, "options": [{"optionId": "a", "kind": "allow_always"}, {"optionId": "r", "kind": "reject_always"}]}
        assert await g._on_acp_permission(only_always) == {"outcome": "cancelled"}
    finally:
        bot_mod.append_audit_record = real_audit
    print("PASS: test_auto_deny")


async def main() -> None:
    await test_wider_look()
    await test_auto_deny()


if __name__ == "__main__":
    asyncio.run(main())
