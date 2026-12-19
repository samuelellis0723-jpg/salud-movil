"""Integration tests for SaludMovil local 127.0.0.1 HTTP & WebSocket server."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import struct
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbResult, AdbRunner
from redmi_ai.web.server import SaludMovilServer


class _MockServerRunner(AdbRunner):
    def __init__(self) -> None:
        self.disabled: set[str] = set()
        self.uninstalled_user0: set[str] = set()
        self.focus_calls = 0

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        if "tcpip" in args:
            return AdbResult(0, "restarting in TCP mode port: 5555", "")
        if args and args[0] == "connect":
            return AdbResult(0, f"connected to {args[1]}", "")
        if "install" in args:
            return AdbResult(0, "Success", "")
        return AdbResult(0, "ok", "")

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        if command.startswith("getprop "):
            key = command.split(" ", 1)[1]
            props = {
                "ro.product.manufacturer": "Xiaomi",
                "ro.product.brand": "Redmi",
                "ro.product.model": "23100RN82L",
                "ro.product.device": "gale",
                "ro.build.version.release": "14",
                "ro.build.version.sdk": "34",
                "ro.mi.os.version.name": "V816.0.3.0.UGPMIXM",
                "ro.hardware": "mt6768",
            }
            return AdbResult(0, props.get(key, ""), "")
        if command == "cat /proc/meminfo":
            return AdbResult(
                0,
                "MemTotal: 7930880 kB\nMemAvailable: 2048000 kB\nSwapTotal: 4194304 kB\nSwapFree: 3145728 kB\n",
                "",
            )
        if command == "cat /proc/swaps":
            return AdbResult(
                0,
                "Filename\tType\tSize\tUsed\tPriority\n/dev/block/zram0\tpartition\t4194300\t1048576\t-2\n",
                "",
            )
        if command == "dumpsys battery":
            return AdbResult(0, "status: 2\nlevel: 80\ntemperature: 325\n", "")
        if command == "top -n 1 -b":
            return AdbResult(
                0,
                "800%cpu 80%user 0%nice 20%sys 700%idle\n"
                "  PID USER PR NI VIRT RES SHR S[%CPU] %MEM TIME+ ARGS\n"
                " 1566 system 18 -2 1G 200M 100M S 12.5 2.5 1:00 system_server\n",
                "",
            )
        if command == "dumpsys meminfo":
            return AdbResult(0, "Total PSS by process:\n  120,000K: com.miui.msa.global (pid 901)\n", "")
        if command == "pm list packages -s":
            return AdbResult(0, "package:com.android.systemui\npackage:com.miui.msa.global\n", "")
        if command == "pm list packages -3":
            return AdbResult(0, "package:com.example.heavy\n", "")
        if command == "pm list packages -d":
            return AdbResult(0, "\n".join(f"package:{p}" for p in sorted(self.disabled)), "")
        if command == "pm disable-user --user 0 com.miui.msa.global":
            self.disabled.add("com.miui.msa.global")
            return AdbResult(0, "Package com.miui.msa.global new state: disabled-user", "")
        if command == "pm enable com.miui.msa.global":
            self.disabled.discard("com.miui.msa.global")
            return AdbResult(0, "Package com.miui.msa.global new state: enabled", "")
        if command == "dumpsys package com.miui.msa.global":
            if "com.miui.msa.global" in self.uninstalled_user0:
                return AdbResult(0, "Unable to find package: com.miui.msa.global", "")
            enabled_val = "3" if "com.miui.msa.global" in self.disabled else "1"
            return AdbResult(0, f"Package [com.miui.msa.global]\n  User 0: enabled={enabled_val}", "")
        if command == "appops query-op SYSTEM_ALERT_WINDOW allow":
            return AdbResult(0, "com.example.heavy\n", "")
        if command == "settings get secure enabled_accessibility_services":
            return AdbResult(0, "null", "")
        if command == "df -k /data /storage/emulated":
            return AdbResult(0, "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/fuse 1000 500 500 50% /storage/emulated\n", "")
        if command in ("du -sk /sdcard/*", "find -H /sdcard -type f -size +50M"):
            return AdbResult(0, "", "")
        if command.startswith("dumpsys notification"):
            return AdbResult(0, "NotificationRecord(0x1: pkg=com.miui.msa.global user=UserHandle{0})", "")
        if command.startswith("settings get "):
            return AdbResult(0, "null", "")
        if command == "ip -o -4 addr show wlan0":
            return AdbResult(0, "24: wlan0 inet 192.168.1.50/24", "")
        if command == "dumpsys window":
            self.focus_calls += 1
            pkg = "com.miui.home/.launcher.Launcher" if self.focus_calls == 1 else "com.example.heavy/.PopupAdActivity"
            return AdbResult(0, f"  mCurrentFocus=Window{{123 u0 {pkg}}}\n", "")
        if command.startswith("am start "):
            return AdbResult(0, "Starting: Intent { act=android.settings.SETTINGS }", "")
        return AdbResult(0, "", "")

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="REAL_SECRET_9876", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "REAL_SECRET_9876"


def _ws_mask_frame(text: str) -> bytes:
    payload = text.encode("utf-8")
    mask = b"\x01\x02\x03\x04"
    header = bytearray([0x81])
    if len(payload) < 126:
        header.append(0x80 | len(payload))
    else:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", len(payload)))
    return bytes(header) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


async def _ws_read_text_frame(reader: asyncio.StreamReader) -> str:
    head = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=3.0)
    return payload.decode("utf-8")


class TestSaludMovilServer(unittest.TestCase):
    def test_rejects_non_loopback_host(self) -> None:
        with self.assertRaises(ValueError):
            SaludMovilServer(runner=_MockServerRunner(), host="0.0.0.0")

    def test_rest_auth_origin_redaction_actions_and_rollback(self) -> None:
        def _http_call(url: str, *, headers: dict[str, str] | None = None, body: dict | None = None, method: str = "GET") -> tuple[int, dict]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
            try:
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                srv = SaludMovilServer(
                    runner=_MockServerRunner(),
                    port=0,
                    token="secret-test-token",
                    logs_dir=Path(tmp),
                )
                await srv.start()
                try:
                    base = f"http://127.0.0.1:{srv.port}"

                    # Unauthenticated request -> 401
                    code, _ = await asyncio.to_thread(_http_call, f"{base}/api/devices")
                    self.assertEqual(code, 401)

                    # Cross-origin POST -> 403
                    code, _ = await asyncio.to_thread(
                        _http_call,
                        f"{base}/api/actions/preview",
                        headers={
                            "X-SaludMovil-Token": "secret-test-token",
                            "Origin": "https://evil.example",
                            "Content-Type": "application/json",
                        },
                        body={"action": "disable", "package": "com.miui.msa.global"},
                        method="POST",
                    )
                    self.assertEqual(code, 403)

                    # Devices list never exposes raw serial
                    code, dev_data = await asyncio.to_thread(
                        _http_call,
                        f"{base}/api/devices",
                        headers={"X-SaludMovil-Token": "secret-test-token"},
                    )
                    self.assertEqual(code, 200)
                    self.assertNotIn("REAL_SECRET_9876", json.dumps(dev_data))
                    device_id = dev_data["devices"][0]["device_id"]
                    self.assertEqual(dev_data["devices"][0]["serial"], "***9876")

                    # Execute confirmed disable + rollback
                    code, exec_data = await asyncio.to_thread(
                        _http_call,
                        f"{base}/api/actions/execute",
                        headers={
                            "X-SaludMovil-Token": "secret-test-token",
                            "Origin": base,
                            "Content-Type": "application/json",
                        },
                        body={
                            "device_id": device_id,
                            "action": "disable",
                            "package": "com.miui.msa.global",
                            "reason": "Test UI",
                            "confirmed": True,
                        },
                        method="POST",
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(exec_data["status"], "executed")

                    # Rollback
                    code, rb_data = await asyncio.to_thread(
                        _http_call,
                        f"{base}/api/rollback",
                        headers={
                            "X-SaludMovil-Token": "secret-test-token",
                            "Origin": base,
                            "Content-Type": "application/json",
                        },
                        body={
                            "device_id": device_id,
                            "rollback_command": exec_data["rollback_command"],
                            "confirmed": True,
                        },
                        method="POST",
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(rb_data["status"], "executed")
                finally:
                    await srv.stop()

        asyncio.run(scenario())

    def test_websockets_telemetry_ads_watch_and_pty_terminal(self) -> None:
        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                srv = SaludMovilServer(
                    runner=_MockServerRunner(),
                    port=0,
                    token="ws-test-token",
                    logs_dir=Path(tmp),
                    telemetry_interval=0.1,
                )
                await srv.start()
                try:
                    # 1. Telemetry WS
                    key = base64.b64encode(os.urandom(16)).decode("ascii")
                    reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
                    req = (
                        f"GET /ws/telemetry HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{srv.port}\r\n"
                        f"Origin: http://127.0.0.1:{srv.port}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n\r\n"
                    )
                    writer.write(req.encode("ascii"))
                    await writer.drain()
                    handshake = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                    self.assertIn(b"101 Switching Protocols", handshake)
                    writer.write(_ws_mask_frame(json.dumps({"type": "auth", "token": "ws-test-token"})))
                    await writer.drain()
                    first = json.loads(await _ws_read_text_frame(reader))
                    self.assertEqual(first["type"], "auth_ok")
                    second = json.loads(await _ws_read_text_frame(reader))
                    self.assertIn(second["type"], {"telemetry", "devices_changed"})
                    writer.close()
                    await writer.wait_closed()

                    # 2. Terminal PTY WS
                    t_reader, t_writer = await asyncio.open_connection("127.0.0.1", srv.port)
                    t_req = (
                        f"GET /ws/terminal HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{srv.port}\r\n"
                        f"Origin: http://127.0.0.1:{srv.port}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n\r\n"
                    )
                    t_writer.write(t_req.encode("ascii"))
                    await t_writer.drain()
                    await asyncio.wait_for(t_reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                    t_writer.write(_ws_mask_frame(json.dumps({"type": "auth", "token": "ws-test-token"})))
                    await t_writer.drain()
                    _ = json.loads(await _ws_read_text_frame(t_reader))  # auth_ok
                    t_writer.write(_ws_mask_frame(json.dumps({"type": "spawn", "preset": "bash", "cols": 80, "rows": 24})))
                    await t_writer.drain()
                    t_writer.write(_ws_mask_frame(json.dumps({"type": "input", "data": "echo SALUDO_PTY\n"})))
                    await t_writer.drain()
                    collected = ""
                    for _ in range(15):
                        msg = json.loads(await _ws_read_text_frame(t_reader))
                        if msg.get("type") == "output":
                            collected += msg.get("data", "")
                            if "SALUDO_PTY" in collected:
                                break
                    self.assertIn("SALUDO_PTY", collected)
                    t_writer.close()
                    await t_writer.wait_closed()
                finally:
                    await srv.stop()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
