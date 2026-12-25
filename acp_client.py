"""
Thin, ToS-compliant Agent Client Protocol (ACP) client for Google Antigravity (`agy acp`).

- Spawns the official unmodified `agy acp` binary over stdio (JSON-RPC 2.0, newline-delimited).
- Never reads, copies, or touches OAuth credentials (handled entirely by `agy`).
- Never injects outer system prompts or disables `agy`'s native tools.
- Forwards raw user prompts and streams `session/update` + `session/request_permission` to the UI.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

logger = logging.getLogger("agy.acp")

UpdateCallback = Callable[[dict[str, Any]], Awaitable[None]]
PermissionCallback = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]

# Variables whose name ends in one of these words are secrets of the gateway (bot token, API keys)
# and are not passed on to the agent process. `PATH` is unaffected: the word must be a whole segment.
_SECRET_ENV_RE = re.compile(
    r"(^|_)(TOKEN|TOKENS|SECRET|SECRETS|PASSWORD|PASSWD|PWD|PAT|KEY|KEYS|CREDENTIAL|CREDENTIALS)$", re.I
)


def agent_environment(source: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Environment for the agent: everything except secret-looking variables.

    `AGY_ENV_PASS` (comma-separated names) lets specific variables through, for example
    GEMINI_API_KEY if agy itself is set up to authenticate with an API key.
    """
    env = dict(os.environ if source is None else source)
    keep = {n.strip().upper() for n in env.get("AGY_ENV_PASS", "").split(",") if n.strip()}
    return {k: v for k, v in env.items() if k.upper() in keep or not _SECRET_ENV_RE.search(k)}


@dataclass
class _SessionConfig:
    """Model metadata from one ACP session, staged before a switch is committed."""

    current_mode: str = field(default="default", init=False, repr=False)
    current_model: str = field(default="", init=False, repr=False)
    current_thought_level: str = field(default="", init=False, repr=False)
    available_models: list[dict[str, str]] = field(default_factory=list, init=False, repr=False)
    available_thought_levels: list[dict[str, str]] = field(default_factory=list, init=False, repr=False)

    def _sync_config_options(self, config_options: Any) -> None:
        if not isinstance(config_options, list):
            return
        for item in config_options:
            if not isinstance(item, dict):
                continue
            cid = item.get("id")
            cur = str(item.get("currentValue") or "").strip()
            raw_opts = item.get("options")
            parsed_opts: list[dict[str, str]] = []
            if isinstance(raw_opts, list):
                for opt in raw_opts:
                    if isinstance(opt, dict) and opt.get("value") is not None:
                        val = str(opt["value"])
                        name = str(opt.get("name") or val)
                        parsed_opts.append({"value": val, "name": name})
            if cid == "model":
                if cur:
                    self.current_model = cur
                if parsed_opts:
                    self.available_models = parsed_opts
            elif cid == "thought_level":
                if cur:
                    self.current_thought_level = cur
                if parsed_opts:
                    self.available_thought_levels = parsed_opts


@dataclass
class ACPClient(_SessionConfig):
    agy_cmd: str = "agy"
    cwd: str = field(default_factory=os.getcwd)
    model: str = ""  # model config value to pin on every new session (e.g. "gemini-4-hydrogen")
    mode: str = ""  # ACP session mode to apply to every new session (e.g. "accept-edits")
    thought_level: str = ""  # thinking level config value (e.g. "low", "medium", "high", "xhigh")
    # Per-conversation overrides (set by /model, /think without "global"); dropped on /new.
    session_model: str = ""
    session_thought_level: str = ""
    on_update: Optional[UpdateCallback] = None
    on_permission: Optional[PermissionCallback] = None

    _proc: Optional[asyncio.subprocess.Process] = field(default=None, init=False, repr=False)
    _reader_task: Optional[asyncio.Task] = field(default=None, init=False, repr=False)
    _stderr_task: Optional[asyncio.Task] = field(default=None, init=False, repr=False)
    _next_id: int = field(default=1, init=False, repr=False)
    _pending: dict[int, asyncio.Future] = field(default_factory=dict, init=False, repr=False)
    _write_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _session_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _session_id: Optional[str] = field(default=None, init=False, repr=False)
    _initialized: bool = field(default=False, init=False, repr=False)
    _agent_info: dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    _permission_tasks: set[asyncio.Task] = field(default_factory=set, init=False, repr=False)
    _cancel_seq: int = field(default=0, init=False, repr=False)
    _stop_seq: int = field(default=0, init=False, repr=False)

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    @property
    def session_id(self) -> Optional[str]:
        return self._session_id

    @property
    def agent_info(self) -> dict[str, Any]:
        return self._agent_info

    @property
    def can_resume(self) -> bool:
        caps = (self._agent_info.get("agentCapabilities") or {}) if isinstance(self._agent_info, dict) else {}
        return "resume" in (caps.get("sessionCapabilities") or caps.get("session_capabilities") or {})

    def _resolve_command(self) -> list[str]:
        """Resolve `agy` executable cleanly on Windows, macOS, and Linux."""
        cmd = self.agy_cmd.strip()
        if os.path.isabs(cmd) and os.path.exists(cmd):
            return [cmd, "acp"]

        resolved = shutil.which(cmd)
        if resolved:
            return [resolved, "acp"]

        if sys.platform == "win32":
            for ext in (".exe", ".cmd", ".bat"):
                resolved = shutil.which(cmd + ext)
                if resolved:
                    return [resolved, "acp"]

        raise FileNotFoundError(
            f"找不到 '{cmd}' 執行檔。請確認已安裝 Antigravity CLI，或在 .env 設定 AGY_CMD 完整路徑。"
        )

    async def start(self) -> None:
        # A successful handshake alone does not mean session/new or model setup succeeded.
        async with self._session_lock:
            if not self.is_running or not self._initialized or not self._session_id:
                await self._new_session(self.cwd, keep_overrides=True)

    async def _ensure_initialized(self, cwd: str) -> None:
        if self.is_running and self._initialized:
            return

        await self.stop()

        argv = self._resolve_command()
        logger.info("Starting ACP server: %s (cwd=%s)", argv, cwd)

        # On Windows, .cmd/.bat shims need cmd.exe /c if create_subprocess_exec is used
        if sys.platform == "win32" and argv[0].lower().endswith((".cmd", ".bat")):
            argv = ["cmd.exe", "/c", *argv]

        stop_seq = self._stop_seq
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=agent_environment(),
            limit=16 * 1024 * 1024,  # 16 MB line buffer for large diffs/tool outputs
        )

        if self._stop_seq != stop_seq:
            # stop() can interrupt a slow spawn before there is a process handle to close.
            await self._terminate(proc)
            raise RuntimeError("ACP server stopped during startup")
        self._proc = proc
        self._reader_task = asyncio.create_task(self._read_stdout_loop(), name="acp-stdout")
        self._stderr_task = asyncio.create_task(self._read_stderr_loop(), name="acp-stderr")

        try:
            init_res = await self.request(
                "initialize",
                {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {"name": "agy-tg-gateway", "version": "1.0.0"},
                },
                timeout=60.0,
            )
        except (Exception, asyncio.CancelledError):
            if self._proc is proc:
                await self.stop()
            raise
        if self._proc is not proc or not self.is_running:
            raise RuntimeError("ACP server stopped during initialization")
        self._agent_info = init_res or {}
        self._initialized = True
        logger.info("ACP initialized: %s", self._agent_info)

    async def new_session(self, cwd: Optional[str] = None, keep_overrides: bool = False) -> str:
        """Open a new session. Unless `keep_overrides`, it goes back to the default model/thought level."""
        async with self._session_lock:
            return await self._new_session(cwd, keep_overrides)

    async def _new_session(self, cwd: Optional[str], keep_overrides: bool) -> str:
        target = os.path.abspath(cwd or self.cwd)
        os.makedirs(target, exist_ok=True)
        await self._ensure_initialized(target)
        res = await self.request("session/new", {"cwd": target, "mcpServers": []}, timeout=30.0)
        sid = res.get("sessionId") if isinstance(res, dict) else None
        if not isinstance(sid, str) or not sid.strip():
            raise RuntimeError(f"session/new did not return sessionId: {res}")
        await self._activate_session(sid, target, res, keep_overrides)
        logger.info("ACP session created: %s (cwd=%s)", sid, target)
        return sid

    async def resume_session(self, session_id: str, cwd: Optional[str] = None, keep_overrides: bool = False) -> str:
        """Resume an existing session. By default it uses the configured model/thought level."""
        async with self._session_lock:
            return await self._resume_session(session_id, cwd, keep_overrides)

    async def _resume_session(self, session_id: str, cwd: Optional[str], keep_overrides: bool) -> str:
        if not session_id or not session_id.strip():
            raise ValueError("Missing ACP session id")
        target = os.path.abspath(cwd or self.cwd)
        await self._ensure_initialized(target)
        if not self.can_resume:
            raise RuntimeError("這個版本的 agy 不支援載回舊對話（session/resume）")
        res = await self.request(
            "session/resume",
            {"sessionId": session_id, "cwd": target, "mcpServers": []},
            timeout=30.0,
        )
        await self._activate_session(session_id, target, res if isinstance(res, dict) else {}, keep_overrides)
        logger.info("ACP session resumed: %s (cwd=%s)", session_id, target)
        return session_id

    async def _activate_session(self, sid: str, cwd: str, res: dict[str, Any], keep_overrides: bool) -> None:
        # Keep the old session, cwd and overrides together until the new one is usable.
        # Resume may omit the option lists. Retain the choices but never infer the active
        # model or thinking level from a different conversation.
        proc = self._proc
        cfg = _SessionConfig()
        cfg.available_models = self.available_models
        cfg.available_thought_levels = self.available_thought_levels
        cfg.current_mode = (res.get("modes") or {}).get("currentModeId") or "default"
        cfg.current_model = (res.get("models") or {}).get("currentModelId") or ""
        cfg._sync_config_options(res.get("configOptions"))
        if self.mode and self.mode != cfg.current_mode:
            try:
                await self.request("session/set_mode", {"sessionId": sid, "modeId": self.mode}, timeout=15.0)
                cfg.current_mode = self.mode
            except Exception as exc:
                logger.warning("Could not set session mode %r (staying in %s): %s", self.mode, cfg.current_mode, exc)

        want_model = (self.session_model if keep_overrides else "") or self.model
        if want_model and not cfg.current_model.startswith(want_model):
            # Fail loudly: silently falling back to a pricier default model would burn quota.
            try:
                set_res = await self.request(
                    "session/set_config_option",
                    {"sessionId": sid, "configId": "model", "value": want_model},
                    timeout=15.0,
                )
            except Exception as exc:
                raise RuntimeError(f"無法把模型切到 {want_model}（目前 {cfg.current_model}）：{exc}") from exc
            cfg.current_model = want_model
            if isinstance(set_res, dict):
                cfg._sync_config_options(set_res.get("configOptions"))
            if not cfg.current_model.startswith(want_model):
                raise RuntimeError(f"無法把模型切到 {want_model}（目前 {cfg.current_model}）")

        want_think = (self.session_thought_level if keep_overrides else "") or self.thought_level
        if want_think and want_think != cfg.current_thought_level:
            try:
                think_res = await self.request(
                    "session/set_config_option",
                    {"sessionId": sid, "configId": "thought_level", "value": want_think},
                    timeout=15.0,
                )
                cfg.current_thought_level = want_think
                if isinstance(think_res, dict):
                    cfg._sync_config_options(think_res.get("configOptions"))
            except Exception as exc:
                logger.warning("Could not set thought_level %r (staying in %s): %s", want_think, cfg.current_thought_level, exc)

        if self._proc is not proc or not self.is_running or not self._initialized:
            raise RuntimeError("ACP server stopped during session setup")
        self._session_id, self.cwd = sid, cwd
        self.current_mode, self.current_model = cfg.current_mode, cfg.current_model
        self.current_thought_level = cfg.current_thought_level
        self.available_models, self.available_thought_levels = cfg.available_models, cfg.available_thought_levels
        if not keep_overrides:
            self.session_model = ""
            self.session_thought_level = ""

    async def _ready_session(self) -> str:
        if not self.is_running or not self._initialized or not self._session_id:
            await self.start()
        if not self._session_id:
            raise RuntimeError("ACP session is unavailable")
        return self._session_id

    async def set_model(self, model_value: str, persist: bool = False) -> str:
        """Switch the active session's model. With `persist` it also becomes the default for new sessions."""
        sid = await self._ready_session()
        res = await self.request(
            "session/set_config_option",
            {"sessionId": sid, "configId": "model", "value": model_value},
            timeout=15.0,
        )
        if persist:
            self.model = model_value
            self.session_model = ""
        else:
            self.session_model = model_value
        self.current_model = model_value
        if isinstance(res, dict) and res.get("configOptions"):
            self._sync_config_options(res.get("configOptions"))
        logger.info("ACP session model switched to %s", self.current_model)
        return self.current_model

    async def set_thought_level(self, level_value: str, persist: bool = False) -> str:
        """Switch the active session's thinking level. With `persist` it also becomes the default."""
        sid = await self._ready_session()
        res = await self.request(
            "session/set_config_option",
            {"sessionId": sid, "configId": "thought_level", "value": level_value},
            timeout=15.0,
        )
        if persist:
            self.thought_level = level_value
            self.session_thought_level = ""
        else:
            self.session_thought_level = level_value
        self.current_thought_level = level_value
        if isinstance(res, dict) and res.get("configOptions"):
            self._sync_config_options(res.get("configOptions"))
        logger.info("ACP session thought_level switched to %s", self.current_thought_level)
        return self.current_thought_level

    async def prompt(
        self,
        text: str,
        images: Optional[list[dict[str, str]]] = None,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        """Send a user turn. `images` is a list of {"mimeType", "data"(base64)} blocks."""
        cancel_seq = self._cancel_seq
        sid = await self._ready_session()
        if cancel_seq != self._cancel_seq:  # cancelled during startup, before there was a session to notify
            return {"stopReason": "cancelled"}

        blocks: list[dict[str, Any]] = [{"type": "text", "text": text}]
        for img in images or []:
            blocks.append({"type": "image", "mimeType": img["mimeType"], "data": img["data"]})

        return await self.request(
            "session/prompt",
            {
                "sessionId": sid,
                "prompt": blocks,
            },
            timeout=timeout,
        )

    async def cancel(self) -> None:
        self._cancel_seq += 1
        if not self.is_running or not self._session_id:
            return
        await self.notify("session/cancel", {"sessionId": self._session_id})

    def _fail_pending(self, message: str) -> None:
        # A stopped ACP process is a failed RPC, not a request to cancel the caller's task.
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(RuntimeError(message))
        self._pending.clear()

    async def stop(self) -> None:
        self._stop_seq += 1
        self._initialized = False
        self._session_id = None
        self._fail_pending("ACP server stopped")
        proc, self._proc = self._proc, None
        tasks = [t for t in (self._reader_task, self._stderr_task, *self._permission_tasks) if t is not None]
        self._reader_task = self._stderr_task = None
        self._permission_tasks.clear()
        for task in tasks:
            task.cancel()
        if proc is not None:
            await self._terminate(proc)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    @staticmethod
    async def _terminate(proc: asyncio.subprocess.Process) -> None:
        try:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    proc.kill()
        except ProcessLookupError:
            pass

    async def request(
        self, method: str, params: dict[str, Any], timeout: float = 60.0
    ) -> Any:
        if not self.is_running or self._proc is None or self._proc.stdin is None:
            raise RuntimeError("ACP server is not running")

        req_id = self._next_id
        self._next_id += 1
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[req_id] = fut

        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }
        try:
            await self._send_json(payload)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(req_id, None)
            if fut.done() and not fut.cancelled():
                # Stop may have failed the future while the write itself also failed.
                fut.exception()

    async def notify(self, method: str, params: dict[str, Any]) -> None:
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }
        await self._send_json(payload)

    async def _send_json(self, obj: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise RuntimeError("ACP stdin unavailable")
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        async with self._write_lock:
            if self._proc is not proc:
                raise RuntimeError("ACP server changed before write")
            proc.stdin.write(data)
            await proc.stdin.drain()

    async def _read_stderr_loop(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        try:
            while True:
                line = await self._proc.stderr.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip()
                if text:
                    logger.debug("[agy stderr] %s", text)
        except asyncio.CancelledError:
            pass

    async def _read_stdout_loop(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        try:
            while True:
                line = await proc.stdout.readline()
                if not line or self._proc is not proc:
                    break
                raw = line.decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    logger.debug("[agy non-json] %s", raw[:200])
                    continue

                await self._dispatch_message(msg)
        except asyncio.CancelledError:
            pass
        finally:
            # An old reader must never fail RPCs belonging to a newly started process.
            if self._proc is proc:
                self._initialized = False
                self._fail_pending("ACP server exited unexpectedly")

    async def _dispatch_message(self, msg: dict[str, Any]) -> None:
        # 1. Response to one of our requests
        if "id" in msg and "method" not in msg:
            req_id = msg["id"]
            fut = self._pending.get(req_id)
            if fut and not fut.done():
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    fut.set_exception(
                        RuntimeError(f"ACP error {err.get('code')}: {err.get('message')}")
                    )
                else:
                    fut.set_result(msg.get("result"))
            return

        method = msg.get("method")
        params = msg.get("params") or {}
        sid = params.get("sessionId", self._session_id) if isinstance(params, dict) else None

        # 2. Notification from Agent -> Client (e.g. session/update)
        if "id" not in msg:
            if method == "session/update" and self.on_update and sid and sid == self._session_id:
                try:
                    await self.on_update(params)
                except Exception:
                    logger.exception("Error in on_update callback")
            return

        # 3. Request from Agent -> Client (e.g. session/request_permission)
        req_id = msg["id"]
        if method == "session/request_permission":
            task = asyncio.create_task(self._handle_permission_request(req_id, params, sid, self._cancel_seq))
            self._permission_tasks.add(task)
            task.add_done_callback(self._permission_tasks.discard)
        else:
            # Unsupported client-side capability method
            await self._send_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not supported by thin UI client: {method}",
                    },
                }
            )

    async def _handle_permission_request(
        self, req_id: Any, params: dict[str, Any], sid: Optional[str], cancel_seq: int
    ) -> None:
        proc = self._proc
        response = {"jsonrpc": "2.0", "id": req_id}
        try:
            if self.on_permission and sid and sid == self._session_id and cancel_seq == self._cancel_seq:
                outcome = await self.on_permission(params)
            else:
                outcome = {"outcome": "cancelled"}
            if sid != self._session_id or cancel_seq != self._cancel_seq:
                outcome = {"outcome": "cancelled"}
            response["result"] = {"outcome": outcome}
        except Exception as exc:
            logger.exception("Failed handling permission request")
            response["error"] = {"code": -32000, "message": str(exc)}
        if self._proc is proc:
            try:
                await self._send_json(response)
            except Exception:
                logger.exception("Failed writing permission response")
