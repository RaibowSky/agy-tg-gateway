"""Passive idle-triggered conversation compactor using the configured text model.

Tracks turns in the active ACP session. When the session stays idle past
`idle_minutes` (Cold) and the user sends a new message, summarizes prior turns
through Google AI Studio (no Antigravity quota spent) so the gateway can open a clean
new session with a compact Traditional Chinese handoff context.

Without a GEMINI_API_KEY nothing is sent anywhere: the summary is a plain local excerpt.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Optional, Sequence

import httpx

from llm import LLMConfig, generate_text

logger = logging.getLogger("agy.compactor")

_DECIDE_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["fresh", "compact", "continue"]},
        "summary": {"type": "string"},
    },
    "required": ["action", "summary"],
}

def _decide_schema(with_topics: bool) -> dict[str, Any]:
    if not with_topics:
        return _DECIDE_SCHEMA
    return {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["fresh", "compact", "continue", "resume"]},
            "topic": {"type": "integer"},
            "summary": {"type": "string"},
        },
        "required": ["action", "summary"],
    }


_COMPACT_SYSTEM_PROMPT = (
    "你是對話交接摘要助手。請將以下「使用者」與「AI 助手」的對話紀錄，"
    "濃縮成 200～350 字的繁體中文「前情提要」，提供給下一個全新對話作為背景參考。\n"
    "要求：\n"
    "1. 只用條列重點，包含：目前討論主題、已做出的決定、涉及的檔案路徑或程式/設定、尚未完成或待處理的事項。\n"
    "2. 保留精確的專有名詞、檔案路徑、指令名稱或錯誤關鍵字，不要自行腦補未提到的內容。\n"
    "3. 不要寒暄或加開頭結尾廢話，直接輸出精簡摘要。"
)


_DECIDE_SYSTEM_PROMPT = (
    "你是對話交接判斷助手。使用者隔了一段時間後傳來一則新訊息，請根據「先前對話紀錄」與「新訊息」"
    "決定要怎麼接續，並只輸出嚴格 JSON（不要 Markdown、不要多餘文字）：\n"
    '{"action": "fresh" | "compact" | "continue", "summary": "..."}\n'
    "三種 action 的意義：\n"
    "- fresh：新訊息是全新話題（例如丟來另一篇文章、另一個網址、問不相干的事），先前對話用不到。summary 留空字串。\n"
    "- continue：新訊息在追問先前內容的「細節」，需要原文才能答好（例如先前讀過的文章或網頁原文、"
    "檔案內容、程式碼、數字、逐條內容），光靠摘要會答不出來或答錯。summary 留空字串。\n"
    "- compact：新訊息延續先前話題，但只需要大致脈絡就能接下去。此時 summary 必須是 200～350 字的"
    "繁體中文條列「前情提要」：目前主題、已做的決定、涉及的網址／檔案路徑／指令、未完成事項；"
    "保留精確的專有名詞與網址，不要腦補。\n"
    "判斷不出來時選 compact。"
)

_VALID_ACTIONS = ("fresh", "compact", "continue")

_RESUME_PROMPT = (
    "\n另外有一份「已保留的舊話題」清單。若新訊息明顯是在講其中某一個舊話題（而不是目前這段對話），"
    '就輸出 {"action": "resume", "topic": <清單編號>, "summary": ""}，系統會直接回到那個舊對話。'
    "只有相當確定時才選 resume；不確定就照上面三種判斷。"
)


class SessionCompactor:
    """Tracks conversation turns and summarizes them before a Cold session reset."""

    def __init__(
        self,
        *,
        llm: Optional[LLMConfig] = None,
        idle_minutes: float = 15.0,
        max_turns: int = 20,
        client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        # No key = summaries are plain local excerpts, nothing is sent anywhere.
        self.llm = llm or LLMConfig()
        self.idle_minutes = max(0.0, float(idle_minutes))
        self.max_turns = max(1, int(max_turns))
        self._owns_client = client is None
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0))

        self._turns: list[tuple[str, str]] = []
        self._last_activity_ts: Optional[float] = None
        # Id of the agent session the recorded turns were exchanged in ("" = none of them were).
        self.owner = ""

    @property
    def has_turns(self) -> bool:
        return bool(self._turns)

    # What the agent itself said last, without gateway notices or summaries. Not persisted.
    last_agent_reply: str = ""

    def last_reply(self) -> str:
        """The agent's own words in the most recent turn ("" if none, or after a summary/reset)."""
        return self.last_agent_reply

    def record_turn(
        self, user_text: str, assistant_text: str, owner: str = "", agent_reply: Optional[str] = None
    ) -> None:
        u = (user_text or "").strip()[:1000]
        a = (assistant_text or "").strip()[:1500]
        if not u and not a:
            return
        self.last_agent_reply = a if agent_reply is None else agent_reply.strip()[:1500]
        if owner:
            self.owner = owner
        self._turns.append((u, a))
        if len(self._turns) > self.max_turns:
            self._turns = self._turns[-self.max_turns :]
        self._last_activity_ts = time.monotonic()

    def seed_summary(self, summary: str) -> None:
        text = (summary or "").strip()[:1500]
        if not text:
            return
        self._turns.append(("[前情提要]", text))
        self.last_agent_reply = ""  # a summary is not something the agent said
        if len(self._turns) > self.max_turns:
            self._turns = self._turns[-self.max_turns :]
        self._last_activity_ts = time.monotonic()

    def topic_snapshot(self, keep_turns: int = 6) -> dict[str, Any]:
        """What is needed to list this conversation as a kept topic and to pick it up again."""
        asked = [u for u, _ in self._turns if u and u != "[前情提要]"]
        first = asked[0] if asked else (self._turns[0][1] if self._turns else "")
        title = " ".join(first.split())
        return {
            "title": title[:60] + ("…" if len(title) > 60 else ""),
            "text": " / ".join(" ".join(u.split()) for u in asked)[:600],
            "turns": [list(t) for t in self._turns[-keep_turns:]],
        }

    def reset(self) -> None:
        self.owner = ""
        self.last_agent_reply = ""
        self._turns.clear()
        self._last_activity_ts = None

    def idle_seconds(self, now: Optional[float] = None) -> Optional[float]:
        if self._last_activity_ts is None:
            return None
        current = time.monotonic() if now is None else now
        return max(0.0, current - self._last_activity_ts)

    def should_compact(self, now: Optional[float] = None) -> bool:
        # Without a model there is nothing to judge the new message with, so the session is kept as is.
        if self.idle_minutes <= 0 or not self._turns or not self.llm.active:
            return False
        sec = self.idle_seconds(now)
        if sec is None:
            return False
        return sec >= self.idle_minutes * 60.0

    def status_summary(self, now: Optional[float] = None) -> str:
        if self.idle_minutes <= 0:
            return "停用（永遠沿用同一個 Session）"
        if not self.llm.active:
            return "停用（未填 GEMINI_API_KEY，永遠沿用同一個 Session；可用 /new 或 /compact 手動切換）"
        sec = self.idle_seconds(now)
        if not self._turns or sec is None:
            return f"待命（閒置超過 {self.idle_minutes:g} 分自動壓縮交接）"
        idle_min = int(sec // 60)
        if self.should_compact(now):
            return f"❄️ Cold（已閒置 {idle_min} 分 / 累積 {len(self._turns)} 輪，下則訊息自動壓縮交接）"
        return f"🟢 Warm（已閒置 {idle_min} 分 / 閾值 {self.idle_minutes:g} 分，累積 {len(self._turns)} 輪）"

    def _build_transcript(self, max_chars: int = 12000) -> str:
        blocks: list[str] = []
        total = 0
        for u, a in reversed(self._turns):
            chunk = f"使用者：{u or '(無文字)'}\n助手：{a or '(無文字)'}"
            if blocks and total + len(chunk) + 2 > max_chars:
                break
            blocks.append(chunk)
            total += len(chunk) + 2
        blocks.reverse()
        return "\n\n".join(blocks)

    def _fallback_summary(self) -> str:
        recent = self._turns[-2:]
        lines = []
        for u, a in recent:
            if u == "[前情提要]":
                lines.append(f"• 前次摘要：{a[:200]}")
            else:
                lines.append(f"• 使用者曾問：{u[:140]}")
                if a:
                    lines.append(f"  助手回應重點：{a[:180]}")
        summary = "\n".join(lines).strip()
        return summary[:500] if summary else "（無可用前情摘要）"

    async def compact_summary(self) -> str:
        if not self._turns:
            return ""
        if not self.llm.active:
            return self._fallback_summary()
        try:
            text = await generate_text(
                self.client,
                self.llm,
                system=_COMPACT_SYSTEM_PROMPT,
                user=self._build_transcript(),
                temperature=0.2,
                timeout=25.0,
            )
            return text[:1500]
        except Exception as exc:
            logger.warning("Compactor error (%s: %s); using fallback", type(exc).__name__, str(exc)[:200])
            return self._fallback_summary()

    async def decide_idle_action(self, new_user_text: str, topics: Sequence[str] = ()) -> tuple[str, str]:
        """Decide how to resume after an idle gap.

        Returns (action, summary): "fresh" = new session without context, "continue" = keep the
        existing session untouched, "compact" = new session seeded with `summary`.
        With `topics` (titles of kept earlier conversations) it may also return
        ("resume", "<index into topics>").
        Any failure degrades to "compact" with the plain summarizer, i.e. the previous behaviour.
        """
        if not self._turns:
            return "fresh", ""
        if not self.llm.active:
            return "continue", ""
        try:
            content = await generate_text(
                self.client,
                self.llm,
                system=_DECIDE_SYSTEM_PROMPT + (_RESUME_PROMPT if topics else ""),
                user=(
                    f"[先前對話紀錄]\n{self._build_transcript()}\n\n"
                    + ("[已保留的舊話題]\n" + "\n".join(f"{i}. {t}" for i, t in enumerate(topics, 1)) + "\n\n" if topics else "")
                    + f"[新訊息]\n{(new_user_text or '(無文字，僅圖片)')[:1500]}"
                ),
                json_schema=_decide_schema(bool(topics)),
                temperature=0.0,
                timeout=25.0,
            )
            start, end = content.find("{"), content.rfind("}")
            parsed = json.loads(content[start : end + 1]) if start != -1 and end > start else None
            if not isinstance(parsed, dict):
                raise ValueError("non-JSON decision")
            action = str(parsed.get("action") or "").strip().lower()
            summary = str(parsed.get("summary") or "").strip()[:1500]
            if action == "resume" and topics:
                index = int(parsed.get("topic") or 0) - 1
                if not 0 <= index < len(topics):
                    raise ValueError(f"resume with bad topic {parsed.get('topic')!r}")
                return "resume", str(index)
            if action not in _VALID_ACTIONS:
                raise ValueError(f"unknown action {action!r}")
            if action == "compact" and not summary:
                summary = await self.compact_summary()
            return action, summary if action == "compact" else ""
        except Exception as exc:
            logger.warning("Idle decision failed (%s: %s); compacting as before", type(exc).__name__, exc)
            return "compact", await self.compact_summary()

    def touch(self) -> None:
        """Mark the session as active again (used when an idle session is kept as is)."""
        if self._turns:
            self._last_activity_ts = time.monotonic()

    def export_state(self) -> dict[str, Any]:
        """Serialize turns and wall-clock last activity epoch for restart persistence."""
        sec = self.idle_seconds()
        epoch = (time.time() - sec) if sec is not None else None
        return {
            "turns": [list(t) for t in self._turns],
            "last_activity_epoch": epoch,
            "owner": self.owner,
        }

    def import_state(self, data: Any) -> None:
        """Restore turns and monotonic activity timestamp from persisted state."""
        if not isinstance(data, dict):
            return
        raw_turns = data.get("turns") or []
        restored: list[tuple[str, str]] = []
        if isinstance(raw_turns, list):
            for item in raw_turns:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    restored.append((str(item[0])[:1000], str(item[1])[:1500]))
        self._turns = restored[-self.max_turns :]
        self.owner = str(data.get("owner") or "") if self._turns else ""
        epoch = data.get("last_activity_epoch")
        if isinstance(epoch, (int, float)) and self._turns:
            elapsed = max(0.0, time.time() - float(epoch))
            self._last_activity_ts = time.monotonic() - elapsed
        else:
            self._last_activity_ts = None

    @staticmethod
    def build_handoff_prompt(summary: str, new_user_text: str) -> str:
        return (
            "[前情提要（上次對話已閒置並自動壓縮；僅在下方新訊息延續舊話題時參考，若為全新話題請直接忽略）]\n"
            f"{summary.strip()}\n\n"
            "[使用者新訊息]\n"
            f"{new_user_text}"
        )

    async def close(self) -> None:
        if self._owns_client:
            await self.client.aclose()
