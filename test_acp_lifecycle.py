"""Offline regression cases for session changes and ACP restarts."""

from __future__ import annotations

import asyncio
import os
import tempfile
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from acp_client import ACPClient


def fake_proc() -> SimpleNamespace:
    return SimpleNamespace(
        returncode=None, stdin=object(), terminate=Mock(), wait=AsyncMock(return_value=0),
        stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader(),
    )


def connected(cwd: str) -> ACPClient:
    client = ACPClient(cwd=cwd, model="default-model", session_model="custom", session_thought_level="high")
    client._proc = fake_proc()
    client._initialized = True
    client._session_id = "old"
    client.current_model, client.current_thought_level = "custom", "high"
    client.available_models = [{"value": "custom"}]
    client._agent_info = {"agentCapabilities": {"sessionCapabilities": {"resume": {}}}}
    return client


async def test_failed_switch_keeps_previous_session(cwd: str) -> None:
    c = connected(cwd)
    target = os.path.join(cwd, "new")
    for switch in (lambda: c.new_session(target), lambda: c.resume_session("older", target)):
        for replies in (
            [RuntimeError("unavailable")],
            [{"sessionId": "new", "configOptions": [{"id": "model", "currentValue": "other",
                                                    "options": [{"value": "new-option"}]}]},
             RuntimeError("model unavailable")],
        ):
            c.request = AsyncMock(side_effect=replies)
            try:
                await switch()
            except RuntimeError:
                pass
            else:
                raise AssertionError("failed session switch should have raised")
            assert (c.cwd, c.session_id) == (cwd, "old")
            assert (c.session_model, c.session_thought_level) == ("custom", "high")
            assert (c.current_model, c.current_thought_level) == ("custom", "high")
            assert c.available_models == [{"value": "custom"}]
            c.request = AsyncMock(return_value={})
            await c.prompt("continue")
            assert c.request.await_args.args[1]["sessionId"] == "old"
    print("PASS: test_failed_switch_keeps_previous_session")


async def test_session_overrides(cwd: str) -> None:
    c = connected(cwd)
    c.request = AsyncMock(return_value={})
    await c.resume_session("resumed", cwd, keep_overrides=True)
    # The resumed session reported no current values. Reapply both options.
    assert [call.args[1].get("value") for call in c.request.await_args_list] == [None, "custom", "high"]
    assert (c.current_model, c.current_thought_level) == ("custom", "high")
    assert (c.session_model, c.session_thought_level) == ("custom", "high")
    c.request = AsyncMock(side_effect=[{"sessionId": "new"}, {}])
    await c.new_session(cwd)
    assert (c.session_id, c.current_model, c.current_thought_level) == ("new", "default-model", "")
    assert (c.session_model, c.session_thought_level) == ("", "")
    print("PASS: test_session_overrides")


async def test_start_retries_after_failed_setup(cwd: str) -> None:
    c = ACPClient(cwd=cwd, model="wanted")
    c.request = AsyncMock(side_effect=[
        RuntimeError("handshake failed"),
        {}, RuntimeError("session/new failed"),
        {"sessionId": "a"}, RuntimeError("model not ready"),
        {"sessionId": "b"}, {}, {"stopReason": "end_turn"},
    ])
    with patch.object(c, "_resolve_command", return_value=["dummy", "acp"]), \
            patch("asyncio.create_subprocess_exec", side_effect=[fake_proc(), fake_proc()]) as spawn:
        try:
            for _ in range(3):
                try:
                    await c.prompt("retry")
                except RuntimeError:
                    assert c.session_id is None
                else:
                    raise AssertionError("initialization was expected to fail")
            assert (await c.prompt("retry"))["stopReason"] == "end_turn"
            prompts = [call.args[1]["sessionId"] for call in c.request.await_args_list if call.args[0] == "session/prompt"]
            assert prompts == ["b"] and spawn.await_count == 2
        finally:
            await c.stop()
    print("PASS: test_start_retries_after_failed_setup")


async def test_stop_does_not_cancel_caller(cwd: str) -> None:
    c = connected(cwd)
    sent = asyncio.Event()

    async def send(payload):
        sent.set()

    c._send_json = send

    task = asyncio.create_task(c.prompt("slow"))
    await asyncio.wait_for(sent.wait(), timeout=1)
    await c.stop()
    try:
        await task
    except RuntimeError as exc:
        assert "stopped" in str(exc)
    else:
        raise AssertionError("shutdown should have failed the pending RPC")
    assert not task.cancelled() and not c._pending
    print("PASS: test_stop_does_not_cancel_caller")


async def test_cancel_before_prompt(cwd: str) -> None:
    c = connected(cwd)
    c._session_id = None

    async def start():
        await c.cancel()
        c._session_id = "new"

    c.start = start
    c.request = AsyncMock()
    assert (await c.prompt("stale"))["stopReason"] == "cancelled"
    c.request.assert_not_awaited()
    print("PASS: test_cancel_before_prompt")


async def test_old_session_events(cwd: str) -> None:
    c = connected(cwd)
    c.on_update, c.on_permission, c._send_json = AsyncMock(), AsyncMock(), AsyncMock()
    await c._dispatch_message({"method": "session/update", "params": {"sessionId": "stale"}})
    await c._dispatch_message({"id": 7, "method": "session/request_permission", "params": {"sessionId": "stale"}})
    await asyncio.gather(*c._permission_tasks)
    c.on_update.assert_not_awaited()
    c.on_permission.assert_not_awaited()
    assert c._send_json.await_args.args[0]["result"]["outcome"] == {"outcome": "cancelled"}
    print("PASS: test_old_session_events")


async def test_stop_during_spawn(cwd: str) -> None:
    c = ACPClient(cwd=cwd)
    proc = fake_proc()

    async def spawn(*args, **kwargs):
        await c.stop()
        return proc

    with patch.object(c, "_resolve_command", return_value=["dummy", "acp"]), \
            patch("asyncio.create_subprocess_exec", side_effect=spawn):
        try:
            await c.start()
        except RuntimeError as exc:
            assert "stopped" in str(exc)
        else:
            raise AssertionError("late subprocess should not be adopted by the client")
        proc.terminate.assert_called_once()
        assert not c.is_running and not c.session_id
    print("PASS: test_stop_during_spawn")


async def test_cancel_before_permission_dispatch(cwd: str) -> None:
    c = connected(cwd)
    c.on_permission, c._send_json = AsyncMock(), AsyncMock()
    await c._dispatch_message({"id": 8, "method": "session/request_permission", "params": {"sessionId": "old"}})
    await c.cancel()
    await asyncio.gather(*c._permission_tasks)
    c.on_permission.assert_not_awaited()
    assert c._send_json.await_args.args[0]["result"]["outcome"] == {"outcome": "cancelled"}
    print("PASS: test_cancel_before_permission_dispatch")


async def main() -> None:
    with tempfile.TemporaryDirectory() as cwd:
        await test_failed_switch_keeps_previous_session(cwd)
        await test_session_overrides(cwd)
        await test_start_retries_after_failed_setup(cwd)
        await test_stop_does_not_cancel_caller(cwd)
        await test_cancel_before_prompt(cwd)
        await test_old_session_events(cwd)
        await test_stop_during_spawn(cwd)
        await test_cancel_before_permission_dispatch(cwd)


if __name__ == "__main__":
    asyncio.run(main())
