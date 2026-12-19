"""Unit and HTTP endpoint tests for SaludMovil v1.2 Live Monitor (Consumo en vivo)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult, AdbRunner
from redmi_ai.commands.live_monitor import collect_live_monitor
from redmi_ai.web.server import SaludMovilServer


class _MockLiveMonitorRunner(AdbRunner):
    def __init__(self, *, fail_meminfo: bool = False) -> None:
        self.fail_meminfo = fail_meminfo

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="LIVE987654XYZ", state="device", model="Redmi 13C")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return "LIVE987654XYZ"

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(0, "", "")

    def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
        if command == "cat /proc/meminfo":
            return AdbResult(
                0,
                "MemTotal:        8000000 kB\nMemAvailable:    3200000 kB\nSwapTotal:       4000000 kB\nSwapFree:        2400000 kB\n",
                "",
            )
        if command == "cat /proc/swaps":
            return AdbResult(
                0,
                "Filename\tType\tSize\tUsed\tPriority\n/dev/block/zram0\tpartition\t4096000\t1638400\t-2\n",
                "",
            )
        if command == "dumpsys battery":
            return AdbResult(0, "  level: 82\n  temperature: 345\n  status: 2\n", "")
        if command == "dumpsys meminfo":
            if self.fail_meminfo:
                raise AdbError("command_failed", "dumpsys meminfo timeout", "reintenta")
            return AdbResult(
                0,
                (
                    "Total PSS by process:\n"
                    "  307,200K: com.example.userapp (pid 101)\n"
                    "  153,600K: com.android.systemui (pid 102)\n"
                    "   51,200K: /system/bin/surfaceflinger (pid 103)\n"
                ),
                "",
            )
        if command.startswith("top -"):
            return AdbResult(
                0,
                (
                    "Tasks: 120 total,   2 running, 118 sleeping\n"
                    "400%cpu  40%user   0%nice  20%sys 340%idle\n"
                    "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ ARGS\n"
                    "101 u0_a1 20 0 1G 300M 50M S 14.5 3.8 0:12 com.example.userapp\n"
                    "104 u0_a2 20 0 800M 90M 20M S 9.0 1.1 0:04 com.miui.videoplayer\n"
                ),
                "",
            )
        if command == "pm list packages -3":
            return AdbResult(0, "package:com.example.userapp\n", "")
        if command == "pm list packages -s":
            return AdbResult(
                0,
                "package:com.android.systemui\npackage:com.miui.videoplayer\n",
                "",
            )
        return AdbResult(0, "", "")


class TestLiveMonitor(unittest.TestCase):
    def test_collect_live_monitor_merges_ranks_classifies_and_sanitizes(self) -> None:
        runner = _MockLiveMonitorRunner()
        data = collect_live_monitor(runner, "LIVE987654XYZ", limit=50)

        self.assertEqual(data["serial"], "***4XYZ")
        self.assertIn("telemetry", data)
        self.assertIn("ram_breakdown", data)
        self.assertEqual(data["total_processes"], 4)

        procs = data["processes"]
        self.assertEqual(procs[0]["name"], "com.example.userapp")
        self.assertEqual(procs[0]["ram_mb"], 300.0)
        self.assertEqual(procs[0]["cpu_pct"], 14.5)
        self.assertEqual(procs[0]["pid"], 101)
        self.assertTrue(procs[0]["is_user"])
        self.assertFalse(procs[0]["is_protected"])
        self.assertTrue(procs[0]["can_disable"])

        sysui = next(p for p in procs if p["name"] == "com.android.systemui")
        self.assertTrue(sysui["is_system"])
        self.assertTrue(sysui["is_protected"])
        self.assertFalse(sysui["can_disable"])

        native = next(p for p in procs if p["name"] == "/system/bin/surfaceflinger")
        self.assertIsNone(native["package"])
        self.assertTrue(native["is_protected"])
        self.assertFalse(native["can_disable"])

        video = next(p for p in procs if p["name"] == "com.miui.videoplayer")
        self.assertEqual(video["cpu_pct"], 9.0)
        self.assertTrue(video["is_system"])
        self.assertTrue(video["can_disable"])

    def test_collect_live_monitor_degrades_on_partial_failure_and_validates_limit(self) -> None:
        with self.assertRaises(ValueError):
            collect_live_monitor(_MockLiveMonitorRunner(), "LIVE987654XYZ", limit=0)
        with self.assertRaises(ValueError):
            collect_live_monitor(_MockLiveMonitorRunner(), "LIVE987654XYZ", limit=999)

        degraded = collect_live_monitor(
            _MockLiveMonitorRunner(fail_meminfo=True), "LIVE987654XYZ", limit=20
        )
        self.assertGreaterEqual(len(degraded["unavailable"]), 1)
        self.assertGreaterEqual(degraded["total_processes"], 1)

    def test_http_live_monitor_endpoint_auth_and_payload(self) -> None:
        def _get(url: str, token: str | None = None):
            headers = {"X-SaludMovil-Token": token} if token else {}
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                srv = SaludMovilServer(
                    runner=_MockLiveMonitorRunner(),
                    port=0,
                    token="lm-test-token",
                    logs_dir=Path(tmp) / "logs",
                    reports_dir=Path(tmp) / "reports",
                )
                await srv.start()
                try:
                    base = f"http://127.0.0.1:{srv.port}"

                    code_unauth, _ = await asyncio.to_thread(_get, f"{base}/api/live-monitor")
                    self.assertEqual(code_unauth, 401)

                    code_ok, body_ok = await asyncio.to_thread(
                        _get, f"{base}/api/live-monitor?limit=25", "lm-test-token"
                    )
                    self.assertEqual(code_ok, 200)
                    self.assertEqual(body_ok["serial"], "***4XYZ")
                    self.assertEqual(body_ok["total_processes"], 4)
                    self.assertEqual(body_ok["processes"][0]["name"], "com.example.userapp")

                    code_bad, _ = await asyncio.to_thread(
                        _get, f"{base}/api/live-monitor?limit=abc", "lm-test-token"
                    )
                    self.assertEqual(code_bad, 400)
                finally:
                    await srv.stop()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
