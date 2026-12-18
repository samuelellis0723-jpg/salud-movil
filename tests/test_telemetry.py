"""Unit tests for live RAM/ZRAM/CPU/battery telemetry and HyperOS shortcut."""

from __future__ import annotations

import unittest

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult, AdbRunner
from redmi_ai.android.telemetry import (
    LiveTelemetry,
    collect_live_telemetry,
    open_hyperos_memory_extension,
)


class _MockTelemetryRunner(AdbRunner):
    def __init__(self, responses: dict[str, AdbResult | Exception]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        raise NotImplementedError

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        self.calls.append(command)
        item = self.responses.get(command)
        if isinstance(item, Exception):
            raise item
        if item is None:
            return AdbResult(returncode=1, stdout="", stderr=f"unexpected: {command}")
        return item

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="ABC12345", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "ABC12345"


_MEMINFO_SAMPLE = """\
MemTotal:        7930880 kB
MemFree:          412000 kB
MemAvailable:    2048000 kB
SwapTotal:       4194304 kB
SwapFree:        3145728 kB
"""

_SWAPS_SAMPLE = """\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/block/zram0                        partition\t4194300\t\t1048576\t\t-2
"""

_BATTERY_SAMPLE = """\
Current Battery Service state:
  AC powered: false
  USB powered: true
  status: 2
  level: 67
  temperature: 342
"""

_TOP_SAMPLE = """\
Tasks: 412 total,   1 running, 411 sleeping,   0 stopped,   0 zombie
  Mem:  7930880K total,  7518880K used,   412000K free,    12340K buffers
 Swap:  4194300K total,  1048576K used,  3145724K free,  1200000K cached
800%cpu  48%user   0%nice  32%sys 720%idle   0%iow   0%irq   0%sirq   0%host
  PID USER         PR  NI VIRT  RES  SHR S[%CPU] %MEM     TIME+ ARGS
 1566 system       18  -2  14G 350M 200M S 24.0   4.5   1:20.00 system_server
 9123 u0_a120      10   0 1.2G 120M  60M S  8.0   1.5   0:10.00 com.miui.home
"""


class TestLiveTelemetry(unittest.TestCase):
    def test_collect_live_telemetry_parses_ram_zram_battery_and_cpu(self) -> None:
        runner = _MockTelemetryRunner(
            {
                "cat /proc/meminfo": AdbResult(0, _MEMINFO_SAMPLE, ""),
                "cat /proc/swaps": AdbResult(0, _SWAPS_SAMPLE, ""),
                "dumpsys battery": AdbResult(0, _BATTERY_SAMPLE, ""),
                "top -n 1 -b": AdbResult(0, _TOP_SAMPLE, ""),
            }
        )
        snap = collect_live_telemetry(runner, "ABC12345")
        self.assertIsInstance(snap, LiveTelemetry)
        self.assertEqual(snap.battery_level, 67)
        self.assertEqual(snap.battery_status, "Charging")
        self.assertAlmostEqual(snap.battery_temp_c or 0.0, 34.2, places=1)
        self.assertEqual(snap.ram_total_mb, 7745)
        self.assertEqual(snap.ram_available_mb, 2000)
        self.assertEqual(snap.ram_used_mb, 5745)
        self.assertAlmostEqual(snap.ram_used_percent or 0.0, 74.2, places=1)
        self.assertEqual(snap.zram_total_mb, 4096)
        self.assertEqual(snap.zram_used_mb, 1024)
        self.assertEqual(snap.zram_free_mb, 3072)
        self.assertAlmostEqual(snap.zram_used_percent or 0.0, 25.0, places=1)
        self.assertEqual(len(snap.zram_devices), 1)
        self.assertEqual(snap.zram_devices[0]["device"], "/dev/block/zram0")
        self.assertAlmostEqual(snap.cpu_usage_percent or 0.0, 10.0, places=1)
        self.assertEqual(snap.top_cpu[0]["process"], "system_server")
        self.assertEqual(snap.unavailable, {})

    def test_collect_live_telemetry_falls_back_to_meminfo_swap_and_degrades_on_timeout(self) -> None:
        runner = _MockTelemetryRunner(
            {
                "cat /proc/meminfo": AdbResult(0, _MEMINFO_SAMPLE, ""),
                "cat /proc/swaps": AdbResult(1, "", "Permission denied"),
                "dumpsys battery": AdbError("command_failed", "Timeout", "Reintentar"),
                "top -n 1 -b": AdbResult(0, _TOP_SAMPLE, ""),
            }
        )
        snap = collect_live_telemetry(runner, "ABC12345")
        self.assertEqual(snap.zram_total_mb, 4096)
        self.assertEqual(snap.zram_used_mb, 1024)
        self.assertIsNone(snap.battery_level)
        self.assertIn("battery", snap.unavailable)
        self.assertIn("swaps", snap.unavailable)

    def test_collect_live_telemetry_propagates_fatal_transport_error(self) -> None:
        runner = _MockTelemetryRunner(
            {
                "cat /proc/meminfo": AdbError("device_unauthorized", "No autorizado", "Acepta RSA"),
            }
        )
        with self.assertRaises(AdbError) as ctx:
            collect_live_telemetry(runner, "ABC12345")
        self.assertEqual(ctx.exception.code, "device_unauthorized")

    def test_open_hyperos_memory_extension_uses_safe_fallback(self) -> None:
        primary = (
            "am start -n com.android.settings/com.android.settings.SubSettings "
            "-e :settings:show_fragment com.android.settings.MiuiMemoryExtensionSettings"
        )
        fallback = "am start -a android.settings.INTERNAL_STORAGE_SETTINGS"
        runner = _MockTelemetryRunner(
            {
                primary: AdbResult(0, "Error: Activity class does not exist.", ""),
                fallback: AdbResult(0, "Starting: Intent { act=android.settings.INTERNAL_STORAGE_SETTINGS }", ""),
            }
        )
        res = open_hyperos_memory_extension(runner, "ABC12345")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["opened_target"], "internal_storage_settings")


if __name__ == "__main__":
    unittest.main()
