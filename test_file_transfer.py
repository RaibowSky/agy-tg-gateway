"""Verification tests for bidirectional file transfer (_inbox/, /file, _outbox/, sendDocument)."""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile

import httpx

os.environ.setdefault("TELEGRAM_BOT_TOKEN", "1:test")
os.environ.setdefault("ALLOWED_USER_IDS", "1")

import bot  # noqa: E402
from bot import Gateway, MAX_FILE_BYTES, MAX_UPLOAD_BYTES, TelegramAPI  # noqa: E402
from compactor import SessionCompactor  # noqa: E402

bot.BURST_WAIT_SEC = 0.05


class FakeTG:
    def __init__(self, payloads: dict[str, bytes] | None = None) -> None:
        self.sent: list[str] = []
        self.docs: list[tuple[str, str]] = []
        self.payloads = payloads or {}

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
        data = self.payloads.get(file_id)
        if data is None or len(data) > max_bytes:
            return None
        return data

    async def send_document(self, chat_id, file_path, caption="", retry=True):
        self.docs.append((file_path, caption))
        return len(self.docs)


class FakeACP:
    def __init__(self, cwd: str, on_prompt=None) -> None:
        self.cwd = cwd
        self.current_model = "gemini-4-hydrogen"
        self.prompts: list[str] = []
        self.on_prompt = on_prompt

    async def prompt(self, text, images=None, timeout=600.0):
        self.prompts.append(text)
        if self.on_prompt:
            self.on_prompt(self.cwd)
        return {"stopReason": "end_turn"}

    async def cancel(self):
        pass


def make_gateway(cwd: str, payloads: dict[str, bytes] | None = None, on_prompt=None) -> Gateway:
    gw = Gateway.__new__(Gateway)
    gw.allowed_users = {1}
    gw.tg = FakeTG(payloads=payloads)
    gw.acp = FakeACP(cwd=cwd, on_prompt=on_prompt)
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
    gw._bursts, gw._burst_tasks = {}, {}
    gw._turn_queue = asyncio.Queue()
    gw._busy = False
    gw._worker_task = asyncio.create_task(gw._turn_worker())
    return gw


_upd_id = 1000


def upd(**fields) -> dict:
    global _upd_id
    _upd_id += 1
    return {"update_id": _upd_id, "message": {"message_id": _upd_id, "from": {"id": 1}, "chat": {"id": 7, "type": "private"}, **fields}}


async def test_receive_documents_and_media() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        payloads = {
            "doc1": b"%PDF-1.4 fake pdf content",
            "aud1": b"ID3 fake mp3",
            "voc1": b"OggS fake voice",
            "vid1": b"\x00\x00\x00\x18ftypmp42",
        }
        gw = make_gateway(tmp, payloads=payloads)
        try:
            await gw._handle_update(upd(caption="請幫我整理重點", document={"file_id": "doc1", "file_name": "report.pdf", "mime_type": "application/pdf", "file_size": len(payloads["doc1"])}))
            await gw._handle_update(upd(audio={"file_id": "aud1", "file_name": "meeting.mp3", "mime_type": "audio/mpeg", "file_size": len(payloads["aud1"])}))
            await gw._handle_update(upd(voice={"file_id": "voc1", "mime_type": "audio/ogg", "file_size": len(payloads["voc1"])}))
            await gw._handle_update(upd(video={"file_id": "vid1", "file_name": "demo.mp4", "mime_type": "video/mp4", "file_size": len(payloads["vid1"])}))
            await asyncio.sleep(0.25)

            assert len(gw.acp.prompts) == 1, gw.acp.prompts
            prompt = gw.acp.prompts[0]
            assert "請幫我整理重點" in prompt
            assert "_inbox/" in prompt
            inbox_dir = os.path.join(tmp, "_inbox")
            saved = sorted(os.listdir(inbox_dir))
            assert len(saved) == 4, saved
            contents = {open(os.path.join(inbox_dir, f), "rb").read() for f in saved}
            assert contents == set(payloads.values())
        finally:
            gw._worker_task.cancel()
    print("PASS: test_receive_documents_and_media")


async def test_inbox_path_traversal_and_dotfile_sanitized() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        payloads = {"f1": b"SECRET=1", "f2": b"# malicious rules"}
        gw = make_gateway(tmp, payloads=payloads)
        try:
            await gw._handle_update(upd(document={"file_id": "f1", "file_name": "../../.env", "mime_type": "text/plain", "file_size": 8}))
            await gw._handle_update(upd(document={"file_id": "f2", "file_name": "..\\GEMINI.md", "mime_type": "text/markdown", "file_size": 17}))
            await asyncio.sleep(0.25)

            assert not os.path.exists(os.path.join(tmp, ".env"))
            assert not os.path.exists(os.path.join(tmp, "GEMINI.md"))
            inbox_dir = os.path.join(tmp, "_inbox")
            saved = os.listdir(inbox_dir)
            assert len(saved) == 2
            assert all(not name.startswith(".") and name != "GEMINI.md" for name in saved), saved
        finally:
            gw._worker_task.cancel()
    print("PASS: test_inbox_path_traversal_and_dotfile_sanitized")


async def test_oversized_or_failed_file_download() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        gw = make_gateway(tmp, payloads={})
        try:
            await gw._handle_update(upd(document={"file_id": "big", "file_name": "huge.zip", "mime_type": "application/zip", "file_size": MAX_FILE_BYTES + 1}))
            await asyncio.sleep(0.2)
            assert not gw.acp.prompts
            assert any("20 MB" in m for m in gw.tg.sent), gw.tg.sent
        finally:
            gw._worker_task.cancel()
    print("PASS: test_oversized_or_failed_file_download")


async def test_file_command_and_security_guards() -> None:
    with tempfile.TemporaryDirectory() as outer:
        cwd = os.path.join(outer, "workspace")
        os.makedirs(cwd, exist_ok=True)
        outside_secret = os.path.join(outer, ".env")
        with open(outside_secret, "w", encoding="utf-8") as fh:
            fh.write("TELEGRAM_BOT_TOKEN=secret\n")
        with open(os.path.join(cwd, "GEMINI.md"), "w", encoding="utf-8") as fh:
            fh.write("# rules\n")
        with open(os.path.join(cwd, "report.txt"), "w", encoding="utf-8") as fh:
            fh.write("hello report\n")
        with open(os.path.join(cwd, "empty.txt"), "wb") as fh:
            pass
        large_path = os.path.join(cwd, "too_big.bin")
        with open(large_path, "wb") as fh:
            fh.truncate(MAX_UPLOAD_BYTES + 10)

        gw = make_gateway(cwd)
        try:
            # No arg lists workspace files (hiding GEMINI.md)
            await gw._handle_command(7, "/file")
            assert any("report.txt" in m and "GEMINI.md" not in m for m in gw.tg.sent), gw.tg.sent

            # Valid file succeeds
            await gw._handle_command(7, "/file report.txt")
            assert len(gw.tg.docs) == 1 and os.path.basename(gw.tg.docs[0][0]) == "report.txt"

            # Path traversal / sensitive / missing / empty / >50MB blocked
            for bad in ("../.env", "GEMINI.md", "missing.txt", "empty.txt", "too_big.bin"):
                gw.tg.sent.clear()
                await gw._handle_command(7, f"/file {bad}")
                assert len(gw.tg.docs) == 1, f"{bad} must not send"
                assert any(m.startswith("❌") for m in gw.tg.sent), (bad, gw.tg.sent)

            # Symlink escape check (skip gracefully if Windows privilege disallows mklink)
            sym_path = os.path.join(cwd, "escape_link.txt")
            try:
                os.symlink(outside_secret, sym_path)
            except OSError:
                sym_path = ""
            if sym_path:
                gw.tg.sent.clear()
                await gw._handle_command(7, "/file escape_link.txt")
                assert len(gw.tg.docs) == 1
                assert any("工作目錄內" in m or "敏感" in m for m in gw.tg.sent), gw.tg.sent
        finally:
            gw._worker_task.cancel()
    print("PASS: test_file_command_and_security_guards")


async def test_outbox_auto_delivery() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        outbox = os.path.join(tmp, "_outbox")
        os.makedirs(outbox, exist_ok=True)
        old_file = os.path.join(outbox, "old.txt")
        with open(old_file, "w", encoding="utf-8") as fh:
            fh.write("already existed")

        def create_outputs(cwd: str) -> None:
            with open(os.path.join(cwd, "_outbox", "summary.csv"), "w", encoding="utf-8") as fh:
                fh.write("a,b\n1,2\n")
            # Sensitive file dropped in _outbox must still be blocked
            with open(os.path.join(cwd, "_outbox", "leak.env"), "w", encoding="utf-8") as fh:
                fh.write("KEY=1\n")

        gw = make_gateway(tmp, on_prompt=create_outputs)
        try:
            await gw._handle_user_prompt(7, "幫我產出 summary.csv")
            assert len(gw.tg.docs) == 1, gw.tg.docs
            assert os.path.basename(gw.tg.docs[0][0]) == "summary.csv"
            assert any("略過傳送 _outbox/leak.env" in m for m in gw.tg.sent), gw.tg.sent
        finally:
            gw._worker_task.cancel()
    print("PASS: test_outbox_auto_delivery")


async def test_send_document_multipart_and_retry() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        fpath = os.path.join(tmp, "hello.txt")
        with open(fpath, "wb") as fh:
            fh.write(b"hello world")

        calls = {"n": 0, "saw_multipart": False}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            ct = request.headers.get("content-type", "")
            if "multipart/form-data" in ct and b"hello world" in request.content:
                calls["saw_multipart"] = True
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    json={"ok": False, "error_code": 429, "description": "Too Many Requests", "parameters": {"retry_after": 0}},
                )
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 88}})

        tg = TelegramAPI("1:secret_token")
        await tg.client.aclose()
        tg.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        real_sleep = asyncio.sleep
        bot.asyncio.sleep = lambda s: real_sleep(0)
        try:
            msg_id = await tg.send_document(7, fpath, caption="test caption")
            assert msg_id == 88 and calls["n"] == 2 and calls["saw_multipart"]

            def down(request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("failed https://api.telegram.org/bot1:secret_token/sendDocument", request=request)

            await tg.client.aclose()
            tg.client = httpx.AsyncClient(transport=httpx.MockTransport(down))
            try:
                await tg.send_document(7, fpath)
                raise AssertionError("expected RuntimeError")
            except RuntimeError as exc:
                assert "1:secret_token" not in str(exc), exc
        finally:
            bot.asyncio.sleep = real_sleep
            await tg.close()
    print("PASS: test_send_document_multipart_and_retry")


async def main() -> int:
    await test_receive_documents_and_media()
    await test_inbox_path_traversal_and_dotfile_sanitized()
    await test_oversized_or_failed_file_download()
    await test_file_command_and_security_guards()
    await test_outbox_auto_delivery()
    await test_send_document_multipart_and_retry()
    print("ALL FILE TRANSFER TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
