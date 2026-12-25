"""The only file that talks to a model provider. It uses Google AI Studio (Gemini).

Two calls, used by the approval gate and the idle compactor:

  decide()         yes/no questions scored by a decision model (layer 1 of the gate)
  generate_text()  one stateless text/JSON reply (layer 2 review, handoff summaries)

Using another provider: rewrite these two functions and keep their signatures; nothing else
in the gateway knows which provider is behind them. If your provider has no decision model,
set GEMINI_DECISION_MODEL=off (layer 2 then decides alone). Only Gemini has been tested;
anything else is yours to test, including the layer-1 thresholds in approver.py.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

import httpx

# Prices on 2026-12-11, USD per 1M tokens. Both have a free tier.
DEFAULT_TEXT_MODEL = "gemini-3.5-flash-lite"  # $0.30 in / $2.50 out; cheapest text model open to new keys
DEFAULT_DECISION_MODEL = "gemini-decision-1"  # $0.10 in, no output tokens

INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
API_REVISION = "2026-05-20"


@dataclass(frozen=True)
class LLMConfig:
    """Key and models. No key = no model is ever called."""

    api_key: str = ""
    model: str = DEFAULT_TEXT_MODEL
    decision_model: str = DEFAULT_DECISION_MODEL  # "" = skip the scoring layer

    def __post_init__(self) -> None:
        object.__setattr__(self, "api_key", (self.api_key or "").strip())
        object.__setattr__(self, "model", (self.model or "").strip() or DEFAULT_TEXT_MODEL)
        object.__setattr__(self, "decision_model", (self.decision_model or "").strip())

    @property
    def active(self) -> bool:
        return bool(self.api_key)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "LLMConfig":
        decision = (env.get("GEMINI_DECISION_MODEL") or "").strip() or DEFAULT_DECISION_MODEL
        return cls(
            api_key=env.get("GEMINI_API_KEY") or "",
            model=env.get("GEMINI_REVIEW_MODEL") or "",
            decision_model="" if decision.lower() in ("off", "none", "false", "0") else decision,
        )


def interaction_body(text: str) -> dict[str, Any]:
    """Response shape of a completed interaction carrying `text` (handy for tests)."""
    return {"status": "completed", "steps": [{"type": "model_output", "content": [{"type": "text", "text": text}]}]}


def output_text(data: Any) -> str:
    """Text of the last model_output step of an interaction response."""
    if not isinstance(data, dict):
        return ""
    for step in reversed(data.get("steps") or []):
        if isinstance(step, dict) and step.get("type") == "model_output":
            return "".join(
                str(block.get("text") or "")
                for block in (step.get("content") or [])
                if isinstance(block, dict) and block.get("type") == "text"
            ).strip()
    return ""


async def decide(
    client: httpx.AsyncClient,
    cfg: LLMConfig,
    *,
    input_text: str,
    questions: Mapping[str, str],
    timeout: float = 10.0,
) -> dict[str, dict[str, float]]:
    """Ask yes/no questions about `input_text`.

    Returns {name: {"noul": P(yes) in 0..1, "confidence": 0..1}}. Raises on any API error.
    """
    if not (cfg.active and cfg.decision_model):
        raise RuntimeError("no decision model is configured")
    resp = await client.post(
        DECISIONS_URL,
        headers={"x-goog-api-key": cfg.api_key, "Content-Type": "application/json"},
        json={
            "model": cfg.decision_model,
            "input": input_text,
            "questions": {name: {"type": "noul", "instructions": text} for name, text in questions.items()},
        },
        timeout=timeout,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"decisions HTTP {resp.status_code}: {resp.text[:200]}")
    # An incomplete response is a scoring failure, not an uncertain score.
    body = resp.json()
    answers = body.get("answers") if isinstance(body, dict) else None
    result: dict[str, dict[str, float]] = {}
    for name in questions:
        answer = answers.get(name) if isinstance(answers, dict) else None
        if not isinstance(answer, dict):
            raise ValueError(f"Missing decision answer for {name}")
        result[name] = {}
        for field in ("noul", "confidence"):
            value = answer.get(field)
            # Reject booleans, strings and non-finite numbers as well as out-of-range values.
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError(f"Invalid decision answer for {name}.{field}")
            result[name][field] = float(value)
    return result


async def generate_text(
    client: httpx.AsyncClient,
    cfg: LLMConfig,
    *,
    system: str,
    user: str,
    json_schema: Optional[dict[str, Any]] = None,
    temperature: float = 0.0,
    max_output_tokens: int = 1200,
    timeout: float = 25.0,
) -> str:
    """One stateless request. Raises on a missing key, any API error or an empty reply."""
    if not cfg.active:
        raise RuntimeError("GEMINI_API_KEY is not set")
    payload: dict[str, Any] = {
        "model": cfg.model,
        "system_instruction": system,
        "input": user,
        "generation_config": {
            "thinking_level": "minimal",
            "temperature": temperature,
            "max_output_tokens": max_output_tokens,
        },
        "store": False,
    }
    if json_schema is not None:
        payload["response_format"] = {"type": "text", "mime_type": "application/json", "schema": json_schema}
    headers = {"x-goog-api-key": cfg.api_key, "Content-Type": "application/json", "Api-Revision": API_REVISION}
    resp = await client.post(INTERACTIONS_URL, headers=headers, json=payload, timeout=timeout)
    if resp.status_code == 400 and "thinking_level" in resp.text:
        payload["generation_config"].pop("thinking_level", None)  # model without configurable thinking
        resp = await client.post(INTERACTIONS_URL, headers=headers, json=payload, timeout=timeout)
    if resp.status_code >= 400:
        raise RuntimeError(f"interactions HTTP {resp.status_code}: {resp.text[:200]}")
    text = output_text(resp.json())
    if not text:
        raise RuntimeError("the model returned no text")
    return text
