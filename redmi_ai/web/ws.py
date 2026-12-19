"""Pure Python 3.12 stdlib RFC 6455 WebSocket frame reader/writer."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

WS_OP_CONT = 0x0
WS_OP_TEXT = 0x1
WS_OP_BINARY = 0x2
WS_OP_CLOSE = 0x8
WS_OP_PING = 0x9
WS_OP_PONG = 0xA


def compute_accept_key(sec_websocket_key: str) -> str:
    """Compute the RFC 6455 Sec-WebSocket-Accept header value."""
    digest = hashlib.sha1((sec_websocket_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_server_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server-to-client WebSocket frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


class WebSocketConnection:
    """Asyncio RFC 6455 WebSocket connection wrapper."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        max_payload: int = 4 * 1024 * 1024,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.max_payload = max_payload
        self.closed = False
        self._write_lock = asyncio.Lock()

    async def _write_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed or self.writer.is_closing():
            return
        frame = encode_server_frame(opcode, payload)
        async with self._write_lock:
            if self.closed or self.writer.is_closing():
                return
            self.writer.write(frame)
            await self.writer.drain()

    async def send_text(self, text: str) -> None:
        await self._write_frame(WS_OP_TEXT, text.encode("utf-8"))

    async def send_json(self, payload: dict[str, Any]) -> None:
        await self.send_text(json.dumps(payload, ensure_ascii=False))

    async def send_pong(self, payload: bytes = b"") -> None:
        await self._write_frame(WS_OP_PONG, payload[:125])

    async def send_close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        payload = struct.pack("!H", code) + reason.encode("utf-8")[:120]
        try:
            await self._write_frame(WS_OP_CLOSE, payload)
        except OSError:
            pass
        finally:
            self.closed = True

    async def _read_exact(self, n: int, timeout: float | None) -> bytes:
        coro = self.reader.readexactly(n)
        if timeout is not None:
            return await asyncio.wait_for(coro, timeout=timeout)
        return await coro

    async def recv_text(self, timeout: float | None = None) -> str | None:
        """Read next complete text message, answering pings and returning None on close/EOF."""
        fragments: list[bytes] = []
        expecting_continuation = False

        while not self.closed:
            try:
                head = await self._read_exact(2, timeout)
            except (asyncio.IncompleteReadError, ConnectionError, EOFError):
                self.closed = True
                return None

            b1, b2 = head[0], head[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F

            if length == 126:
                ext = await self._read_exact(2, timeout)
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = await self._read_exact(8, timeout)
                length = struct.unpack("!Q", ext)[0]

            if length > self.max_payload:
                await self.send_close(1009, "Message too big")
                return None

            mask_key = await self._read_exact(4, timeout) if masked else b""
            payload = await self._read_exact(length, timeout) if length > 0 else b""
            if masked and payload:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == WS_OP_PING:
                await self.send_pong(payload)
                continue
            if opcode == WS_OP_PONG:
                continue
            if opcode == WS_OP_CLOSE:
                await self.send_close(1000, "")
                return None

            if opcode == WS_OP_TEXT:
                fragments = [payload]
                if fin:
                    return payload.decode("utf-8", errors="replace")
                expecting_continuation = True
            elif opcode == WS_OP_CONT and expecting_continuation:
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")
            else:
                await self.send_close(1003, "Unsupported frame")
                return None

        return None
