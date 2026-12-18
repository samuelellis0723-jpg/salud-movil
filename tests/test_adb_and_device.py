import subprocess
import unittest
from unittest.mock import patch

from redmi_ai.android.adb import (
    AdbDevice,
    AdbError,
    AdbResult,
    AdbRunner,
    SubprocessAdbRunner,
    parse_adb_devices,
)
from redmi_ai.android.device import DeviceInfo, collect_device_info


class _FakeAdbRunner:
    """In-memory mock AdbRunner for testing device info collection."""

    def __init__(
        self,
        responses: dict[str, AdbResult] | None = None,
        raise_on_shell_command: dict[str, AdbError] | None = None,
    ) -> None:
        self.responses = responses if responses is not None else {}
        self.raise_on_shell_command = raise_on_shell_command or {}
        self.calls: list[tuple[str, str | None]] = []

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(returncode=0, stdout="", stderr="")

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        self.calls.append((command, serial))
        if command in self.raise_on_shell_command:
            raise self.raise_on_shell_command[command]
        return self.responses.get(
            command, AdbResult(returncode=0, stdout="", stderr="")
        )

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="SERIAL12345678", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "SERIAL12345678"


class TestAdbRunner(unittest.TestCase):
    def test_parse_devices_handles_authorized_unauthorized_and_offline(self) -> None:
        raw = "\n".join(
            [
                "List of devices attached",
                "* daemon not running; starting now at tcp:5037",
                "* daemon started successfully",
                "ab12cd34ef99       device usb:1-2 product:gale_global model:23100RN82L device:gale transport_id:1",
                "unauth987654       unauthorized usb:1-3 transport_id:2",
                "offl00112233       offline transport_id:3",
                "",
            ]
        )
        devices = parse_adb_devices(raw)
        self.assertEqual(
            devices,
            [
                AdbDevice(serial="ab12cd34ef99", state="device", model="23100RN82L"),
                AdbDevice(serial="unauth987654", state="unauthorized", model=None),
                AdbDevice(serial="offl00112233", state="offline", model=None),
            ],
        )

    def test_resolve_serial_errors_on_no_device(self) -> None:
        runner = SubprocessAdbRunner()
        with patch.object(runner, "list_devices", return_value=[]):
            with self.assertRaises(AdbError) as ctx:
                runner.resolve_serial()
        self.assertEqual(ctx.exception.code, "no_device")
        self.assertTrue(ctx.exception.hint.strip())

    def test_resolve_serial_errors_on_unauthorized_device(self) -> None:
        runner = SubprocessAdbRunner()
        devices = [AdbDevice(serial="secretserial9988", state="unauthorized", model=None)]
        with patch.object(runner, "list_devices", return_value=devices):
            with self.assertRaises(AdbError) as ctx:
                runner.resolve_serial()
        self.assertEqual(ctx.exception.code, "device_unauthorized")
        self.assertIn("Depuración USB", ctx.exception.hint)
        self.assertNotIn("secretserial9988", str(ctx.exception))

    def test_resolve_serial_errors_on_multiple_devices_with_redacted_serials(self) -> None:
        runner = SubprocessAdbRunner()
        devices = [
            AdbDevice(serial="FULLSERIAL1111ABCD", state="device", model="23100RN82L"),
            AdbDevice(serial="FULLSERIAL2222WXYZ", state="device", model="Pixel_8"),
        ]
        with patch.object(runner, "list_devices", return_value=devices):
            with self.assertRaises(AdbError) as ctx:
                runner.resolve_serial()
        err = ctx.exception
        self.assertEqual(err.code, "multiple_devices")
        self.assertIn("--serial", err.hint)
        self.assertIn("***ABCD", err.hint)
        self.assertIn("***WXYZ", err.hint)
        self.assertNotIn("FULLSERIAL1111ABCD", err.hint)
        self.assertNotIn("FULLSERIAL2222WXYZ", err.hint)
        self.assertNotIn("FULLSERIAL1111ABCD", err.message)
        self.assertNotIn("FULLSERIAL2222WXYZ", err.message)

    def test_resolve_serial_selects_single_or_requested_device(self) -> None:
        runner = SubprocessAdbRunner()
        devices = [
            AdbDevice(serial="DEV1111AAAA", state="device", model="23100RN82L"),
            AdbDevice(serial="DEV2222BBBB", state="device", model="Pixel_8"),
        ]
        with patch.object(runner, "list_devices", return_value=[devices[0]]):
            self.assertEqual(runner.resolve_serial(), "DEV1111AAAA")

        with patch.object(runner, "list_devices", return_value=devices):
            self.assertEqual(runner.resolve_serial("DEV2222BBBB"), "DEV2222BBBB")

            with self.assertRaises(AdbError) as ctx:
                runner.resolve_serial("UNKNOWN9999")
            self.assertEqual(ctx.exception.code, "no_device")

    def test_adb_not_found_raises_structured_adb_error(self) -> None:
        runner = SubprocessAdbRunner(adb_bin="nonexistent-adb-binary-xyz")
        with self.assertRaises(AdbError) as ctx:
            runner.list_devices()
        self.assertEqual(ctx.exception.code, "adb_not_found")
        self.assertTrue(ctx.exception.hint.strip())

    def test_subprocess_timeout_raises_command_failed(self) -> None:
        runner = SubprocessAdbRunner(adb_bin="adb")
        with patch(
            "redmi_ai.android.adb.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["adb", "devices"], timeout=5.0),
        ):
            with self.assertRaises(AdbError) as ctx:
                runner.run(["devices"], timeout=5.0)
        self.assertEqual(ctx.exception.code, "command_failed")
        self.assertTrue(ctx.exception.hint.strip())

    def test_shell_uses_serial_flag_and_implements_protocol(self) -> None:
        runner = SubprocessAdbRunner(adb_bin="adb")
        self.assertIsInstance(runner, AdbRunner)
        fake_proc = subprocess.CompletedProcess(
            args=["adb", "-s", "SER123", "shell", "getprop ro.product.model"],
            returncode=0,
            stdout="23100RN82L\n",
            stderr="",
        )
        with patch("redmi_ai.android.adb.subprocess.run", return_value=fake_proc) as mocked:
            res = runner.shell("getprop ro.product.model", serial="SER123", timeout=10.0)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "23100RN82L\n")
        mocked.assert_called_once_with(
            ["adb", "-s", "SER123", "shell", "getprop ro.product.model"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )


class TestDeviceRecognition(unittest.TestCase):
    def test_collect_device_info_parses_redmi_13c_hyperos_and_handles_partial_failure(self) -> None:
        responses = {
            "getprop ro.product.manufacturer": AdbResult(0, "Xiaomi\n", ""),
            "getprop ro.product.brand": AdbResult(0, "Redmi\n", ""),
            "getprop ro.product.model": AdbResult(0, "23100RN82L\n", ""),
            "getprop ro.product.device": AdbResult(0, "gale\n", ""),
            "getprop ro.build.version.release": AdbResult(0, "14\n", ""),
            "getprop ro.build.version.sdk": AdbResult(0, "34\n", ""),
            "getprop ro.mi.os.version.name": AdbResult(0, "OS1.0\n", ""),
            "getprop ro.miui.ui.version.name": AdbResult(0, "V816\n", ""),
            "getprop ro.build.version.incremental": AdbResult(0, "1.0.3.0.UGPMIXM\n", ""),
            "getprop ro.hardware": AdbResult(0, "mt6768\n", ""),
            "cat /proc/meminfo": AdbResult(
                0,
                "MemTotal:        7812340 kB\nMemFree:          320000 kB\nMemAvailable:    3906170 kB\n",
                "",
            ),
            "dumpsys battery": AdbResult(
                1,
                "",
                "SecurityException: Permission denied",
            ),
            "pm list packages android": AdbResult(0, "package:android\n", ""),
            "dumpsys package com.android.settings": AdbResult(0, "Packages:\n  Package [com.android.settings]\n", ""),
            "dumpsys notification": AdbResult(1, "", "Permission denied"),
            "appops get com.android.settings": AdbResult(0, "No operations.\n", ""),
            "settings get global development_settings_enabled": AdbResult(0, "1\n", ""),
        }
        runner = _FakeAdbRunner(responses)
        info = collect_device_info(runner, serial="SERIAL12345678")

        self.assertIsInstance(info, DeviceInfo)
        self.assertEqual(info.manufacturer, "Xiaomi")
        self.assertEqual(info.brand, "Redmi")
        self.assertEqual(info.model, "23100RN82L")
        self.assertEqual(info.device, "gale")
        self.assertEqual(info.android_version, "14")
        self.assertEqual(info.sdk_int, 34)
        self.assertEqual(info.os_flavor, "HyperOS")
        self.assertEqual(info.os_version, "1.0.3.0.UGPMIXM")
        self.assertEqual(info.hardware, "mt6768")
        self.assertGreater(info.ram_total_mb or 0, 7000)
        self.assertGreater(info.ram_available_mb or 0, 3500)
        self.assertIsNone(info.battery_level)
        self.assertIsNone(info.battery_status)
        self.assertIn("battery", info.unavailable)
        self.assertIn("Permission denied", info.unavailable["battery"])
        self.assertTrue(info.adb_capabilities["pm_list"])
        self.assertTrue(info.adb_capabilities["dumpsys_package"])
        self.assertFalse(info.adb_capabilities["dumpsys_notification"])
        self.assertTrue(info.adb_capabilities["appops"])
        self.assertTrue(info.adb_capabilities["settings"])

    def test_collect_device_info_detects_miui_and_battery(self) -> None:
        responses = {
            "getprop ro.product.manufacturer": AdbResult(0, "Xiaomi\n", ""),
            "getprop ro.product.brand": AdbResult(0, "POCO\n", ""),
            "getprop ro.product.model": AdbResult(0, "2201117PG\n", ""),
            "getprop ro.product.device": AdbResult(0, "fleur\n", ""),
            "getprop ro.build.version.release": AdbResult(0, "13\n", ""),
            "getprop ro.build.version.sdk": AdbResult(0, "33\n", ""),
            "getprop ro.mi.os.version.name": AdbResult(0, "\n", ""),
            "getprop ro.miui.ui.version.name": AdbResult(0, "V14\n", ""),
            "getprop ro.build.version.incremental": AdbResult(0, "V14.0.5.0.TGPMIXM\n", ""),
            "getprop ro.hardware": AdbResult(0, "mt6781\n", ""),
            "cat /proc/meminfo": AdbResult(0, "MemTotal: 6144000 kB\nMemAvailable: 2048000 kB\n", ""),
            "dumpsys battery": AdbResult(0, "Current Battery Service state:\n  status: 2\n  level: 84\n", ""),
        }
        info = collect_device_info(_FakeAdbRunner(responses), serial="SER1")
        self.assertEqual(info.os_flavor, "MIUI")
        self.assertEqual(info.os_version, "V14.0.5.0.TGPMIXM")
        self.assertEqual(info.battery_level, 84)
        self.assertEqual(info.battery_status, "Charging")
        self.assertEqual(info.unavailable, {})

    def test_collect_device_info_detects_generic_android(self) -> None:
        responses = {
            "getprop ro.product.manufacturer": AdbResult(0, "Google\n", ""),
            "getprop ro.product.brand": AdbResult(0, "google\n", ""),
            "getprop ro.product.model": AdbResult(0, "Pixel 8\n", ""),
            "getprop ro.product.device": AdbResult(0, "shiba\n", ""),
            "getprop ro.build.version.release": AdbResult(0, "14\n", ""),
            "getprop ro.build.version.sdk": AdbResult(0, "34\n", ""),
            "getprop ro.mi.os.version.name": AdbResult(0, "", ""),
            "getprop ro.miui.ui.version.name": AdbResult(0, "", ""),
            "getprop ro.build.version.incremental": AdbResult(0, "11223344\n", ""),
            "getprop ro.hardware": AdbResult(0, "shiba\n", ""),
            "cat /proc/meminfo": AdbResult(1, "", "Permission denied"),
            "dumpsys battery": AdbResult(0, "  status: 5\n  level: 100\n", ""),
        }
        info = collect_device_info(_FakeAdbRunner(responses), serial="SER2")
        self.assertEqual(info.os_flavor, "Android")
        self.assertEqual(info.os_version, "14")
        self.assertIsNone(info.ram_total_mb)
        self.assertIn("meminfo", info.unavailable)
        self.assertEqual(info.battery_level, 100)
        self.assertEqual(info.battery_status, "Full")

    def test_dumpsys_permission_denial_and_cant_find_service_with_zero_exit(self) -> None:
        responses = {
            "getprop ro.product.manufacturer": AdbResult(0, "Xiaomi\n", ""),
            "getprop ro.product.model": AdbResult(0, "23100RN82L\n", ""),
            "getprop ro.build.version.release": AdbResult(0, "14\n", ""),
            "getprop ro.build.version.sdk": AdbResult(0, "34\n", ""),
            "getprop ro.mi.os.version.name": AdbResult(0, "OS1.0\n", ""),
            "cat /proc/meminfo": AdbResult(0, "MemTotal: 7812340 kB\n", ""),
            "dumpsys battery": AdbResult(
                0,
                "Permission Denial: can't dump BatteryService from from pid=1234, uid=2000\n",
                "",
            ),
            "dumpsys notification": AdbResult(
                0,
                "Can't find service: notification\n",
                "",
            ),
            "dumpsys package com.android.settings": AdbResult(
                0,
                "\n".join(
                    [
                        "Packages:",
                        "  Package [com.android.settings] (12345):",
                        "    userId=1000",
                        "    pkg=Package{com.android.settings}",
                        "    declared permissions:",
                        "      com.example.TEST: description=permission denied fallback",
                    ]
                ),
                "",
            ),
        }
        info = collect_device_info(_FakeAdbRunner(responses), serial="SER3")
        self.assertIsNone(info.battery_level)
        self.assertIn("battery", info.unavailable)
        self.assertIn("Permission Denial:", info.unavailable["battery"])
        self.assertFalse(info.adb_capabilities["dumpsys_notification"])
        self.assertIn("dumpsys_notification", info.unavailable)
        self.assertIn("Can't find service:", info.unavailable["dumpsys_notification"])
        self.assertTrue(info.adb_capabilities["dumpsys_package"])
        self.assertNotIn("dumpsys_package", info.unavailable)

    def test_collect_device_info_degrades_on_command_failed_and_propagates_transport_errors(
        self,
    ) -> None:
        timeout_err = AdbError(
            code="command_failed",
            message="El comando ADB excedió el tiempo límite de 15.0s.",
            hint="Verifica el cable USB.",
        )
        runner = _FakeAdbRunner(
            responses={
                "getprop ro.product.manufacturer": AdbResult(0, "Xiaomi\n", ""),
                "getprop ro.product.model": AdbResult(0, "23100RN82L\n", ""),
                "dumpsys battery": AdbResult(0, "  level: 75\n  status: 3\n", ""),
            },
            raise_on_shell_command={
                "getprop ro.hardware": timeout_err,
                "cat /proc/meminfo": timeout_err,
                "dumpsys notification": timeout_err,
            },
        )
        info = collect_device_info(runner, serial="SER4")
        self.assertEqual(info.manufacturer, "Xiaomi")
        self.assertEqual(info.model, "23100RN82L")
        self.assertEqual(info.battery_level, 75)
        self.assertIsNone(info.ram_total_mb)
        self.assertFalse(info.adb_capabilities["dumpsys_notification"])
        self.assertIn("ro.hardware", info.unavailable["properties"])
        self.assertIn("tiempo límite", info.unavailable["meminfo"])
        self.assertIn("tiempo límite", info.unavailable["dumpsys_notification"])

        for fatal_code in ("device_unauthorized", "no_device"):
            with self.subTest(fatal_code=fatal_code):
                fatal_runner = _FakeAdbRunner(
                    raise_on_shell_command={
                        "cat /proc/meminfo": AdbError(
                            code=fatal_code,
                            message="Error de transporte",
                            hint="Reconecta.",
                        )
                    }
                )
                with self.assertRaises(AdbError) as ctx:
                    collect_device_info(fatal_runner, serial="SER4")
                self.assertEqual(ctx.exception.code, fatal_code)


if __name__ == "__main__":
    unittest.main()
