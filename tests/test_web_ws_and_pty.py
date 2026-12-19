"""Unit tests for stdlib RFC 6455 WebSocket engine and real POSIX PTY manager."""

from __future__ import annotations

import asyncio
import os
import struct
import unittest

from redmi_ai.web.pty_manager import PtySession, list_terminal_presets
from redmi_ai.web.ws import WebSocketConnection, compute_accept_key


def _encode_client_frame(opcode: int, payload: bytes, mask_key: bytes = b"\x12\x34\x56\x78") -> bytes:
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask_key + masked


class TestWebSocketEngine(unittest.TestCase):
    def test_compute_accept_key_matches_rfc6455_vector(self) -> None:
        self.assertEqual(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )

    def test_recv_masked_text_ping_and_close_over_loopback(self) -> None:
        async def scenario() -> tuple[str | None, bytes]:
            received: list[str | None] = []

            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                ws = WebSocketConnection(reader, writer)
                received.append(await ws.recv_text(timeout=2.0))
                await ws.send_json({"ok": True})
                received.append(await ws.recv_text(timeout=2.0))
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                c_reader, c_writer = await asyncio.open_connection("127.0.0.1", port)
                c_writer.write(_encode_client_frame(0x9, b"hi"))  # ping
                c_writer.write(_encode_client_frame(0x1, b"hola-ws"))  # text
                await c_writer.drain()
                # Read pong + server text frame
                server_bytes = await asyncio.wait_for(c_reader.read(4096), timeout=2.0)
                c_writer.write(_encode_client_frame(0x8, b"\x03\xe8"))  # close 1000
                await c_writer.drain()
                c_writer.close()
                await c_writer.wait_closed()
                await asyncio.sleep(0.05)
            finally:
                server.close()
                await server.wait_closed()
            return received[0], server_bytes

        first_msg, raw_server = asyncio.run(scenario())
        self.assertEqual(first_msg, "hola-ws")
        self.assertIn(b'{"ok": true}', raw_server)


class TestPtyManager(unittest.TestCase):
    def test_list_terminal_presets_detects_installed_tools(self) -> None:
        presets = list_terminal_presets(
            which_fn=lambda cmd: f"/usr/bin/{cmd}" if cmd in {"bash", "opencode"} else None
        )
        by_id = {p["id"]: p for p in presets}
        self.assertTrue(by_id["bash"]["available"])
        self.assertTrue(by_id["opencode"]["available"])
        self.assertFalse(by_id["codex"]["available"])

    def test_pty_session_inherits_android_serial_and_cleans_up(self) -> None:
        session = PtySession.spawn(
            preset="bash",
            serial="REALSERIAL9999",
            command_override=["/bin/bash", "-c", "printf 'SER=%s\\n' \"$ANDROID_SERIAL\"; sleep 0.2"],
        )
        output = b""
        try:
            session.resize(100, 30)
            for _ in range(20):
                chunk = session.read_nonblocking(4096)
                if chunk:
                    output += chunk
                if b"SER=REALSERIAL9999" in output:
                    break
                import time
                time.sleep(0.03)
        finally:
            master_fd = session.master_fd
            session.close()

        self.assertIn(b"SER=REALSERIAL9999", output)
        self.assertFalse(session.is_alive())
        with self.assertRaises(OSError):
            os.fstat(master_fd)

    def test_pty_read_nonblocking_returns_none_after_child_exit(self) -> None:
        import time

        session = PtySession.spawn(
            preset="bash",
            command_override=["/bin/bash", "-c", "echo DONE"],
        )
        try:
            eof_seen = False
            for _ in range(30):
                chunk = session.read_nonblocking(4096)
                if chunk is None:
                    eof_seen = True
                    break
                time.sleep(0.02)
            self.assertTrue(eof_seen)
        finally:
            session.close()


if __name__ == "__main__":
    unittest.main()
