"""Unit & HTTP gate tests for Universal Android USB/ADB/Fastboot discovery and Expert OS Flasher."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbResult, AdbRunner
from redmi_ai.android.device import collect_device_info
from redmi_ai.android.fastboot import (
    FastbootDevice,
    FastbootResult,
    FastbootRunner,
    NullFastbootRunner,
    collect_fastboot_info,
    parse_fastboot_devices,
    parse_fastboot_getvar_all,
)
from redmi_ai.android.usb_discovery import (
    discover_all_devices,
    get_usb_debug_steps,
    parse_lsusb_output,
)
from redmi_ai.commands.os_flasher import check_expert_gate, verify_file_sha256
from redmi_ai.web.server import SaludMovilServer

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


class _FakeAdbRunner(AdbRunner):
    def __init__(self, devices: list[AdbDevice] | None = None) -> None:
        self._devices = devices or []
        self.run_calls: list[list[str]] = []

    def list_devices(self) -> list[AdbDevice]:
        return list(self._devices)

    def resolve_serial(self, requested: str | None = None) -> str:
        if requested:
            return requested
        return self._devices[0].serial

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        self.run_calls.append(list(args))
        return AdbResult(0, "ok\n", "")

    def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
        props = {
            "getprop ro.product.manufacturer": "Motorola",
            "getprop ro.product.brand": "motorola",
            "getprop ro.product.model": "MotoG3",
            "getprop ro.product.device": "osprey",
            "getprop ro.build.version.release": "6.0.1",
            "getprop ro.build.version.sdk": "23",
            "getprop ro.hardware": "qcom",
            "getprop ro.board.platform": "msm8916",
            "getprop ro.product.cpu.abi": "armeabi-v7a",
            "getprop ro.build.ab_update": "false",
            "getprop ro.treble.enabled": "false",
            "getprop ro.boot.verifiedbootstate": "orange",
            "getprop ro.boot.flash.locked": "0",
        }
        if command in props:
            return AdbResult(0, f"{props[command]}\n", "")
        if command == "cat /proc/meminfo":
            return AdbResult(0, "MemTotal: 2048000 kB\nMemAvailable: 900000 kB\n", "")
        if command == "dumpsys battery":
            return AdbResult(0, "  level: 78\n  status: 2\n", "")
        return AdbResult(0, "", "")


class _MockFastbootRunner(FastbootRunner):
    def __init__(self, devices: list[FastbootDevice] | None = None) -> None:
        self._devices = devices or []
        self.run_calls: list[list[str]] = []

    def is_available(self) -> bool:
        return True

    def list_devices(self) -> tuple[list[FastbootDevice], str | None]:
        return list(self._devices), None

    def run(self, args: list[str], timeout: float = 15.0) -> FastbootResult:
        self.run_calls.append(list(args))
        if "getvar" in args and "all" in args:
            return FastbootResult(
                0,
                "",
                "(bootloader) product: osprey\n"
                "(bootloader) unlocked: yes\n"
                "(bootloader) secure: no\n"
                "(bootloader) current-slot: a\n"
                "(bootloader) serialno: MOTO123456\n"
                "all: Done!\n",
            )
        return FastbootResult(0, "OKAY [ 0.420s]\n", "")


class TestUniversalUsbAndOsFlasher(unittest.TestCase):
    def test_parse_lsusb_detects_android_vendors_and_ignores_others(self) -> None:
        sample = (
            "Bus 001 Device 002: ID 8087:0024 Intel Corp. Integrated Rate Matching Hub\n"
            "Bus 003 Device 011: ID 22b8:2e82 Motorola PCS XT1541\n"
            "Bus 003 Device 012: ID 2717:ff48 Xiaomi Inc. Mi/Redmi series\n"
            "Bus 003 Device 013: ID 04e8:6860 Samsung Electronics Co., Ltd Galaxy\n"
        )
        devs = parse_lsusb_output(sample)
        self.assertEqual(len(devs), 3)
        self.assertEqual(devs[0].brand, "Motorola")
        self.assertEqual(devs[0].usb_id, "22b8:2e82")
        self.assertIn("XT1541", devs[0].description)
        self.assertEqual(devs[1].brand, "Xiaomi")
        self.assertEqual(devs[2].brand, "Samsung")
        self.assertEqual(len(get_usb_debug_steps("Motorola")), 3)

    def test_fastboot_parsing_getvar_redaction_and_not_found(self) -> None:
        fb_devs = parse_fastboot_devices("ZY2234ABCD\tfastboot\n")
        self.assertEqual(len(fb_devs), 1)
        self.assertEqual(fb_devs[0].serial, "ZY2234ABCD")

        parsed = parse_fastboot_getvar_all("(bootloader) product: gale\n(bootloader) unlocked: no\n")
        self.assertEqual(parsed["product"], "gale")
        self.assertEqual(parsed["unlocked"], "no")

        info = collect_fastboot_info(_MockFastbootRunner(), "MOTO123456", include_sensitive=False)
        self.assertTrue(info["available"])
        self.assertEqual(info["codename"], "osprey")
        self.assertEqual(info["bootloader_state"], "unlocked")
        self.assertEqual(info["vars"]["serialno"], "***3456")

        null_fb = NullFastbootRunner()
        devs, status = null_fb.list_devices()
        self.assertEqual(devs, [])
        self.assertEqual(status, "fastboot_not_found")

    def test_discover_all_devices_surfaces_usb_only_and_fastboot_and_extended_device_info(self) -> None:
        adb = _FakeAdbRunner([])
        fb = _MockFastbootRunner([FastbootDevice("MOTOFAST99")])
        lsusb_out = (
            "Bus 003 Device 011: ID 22b8:2e82 Motorola PCS XT1541\n"
            "Bus 003 Device 012: ID 2717:ff48 Xiaomi Inc. Redmi 13C\n"
        )
        res = discover_all_devices(adb, fb, lsusb_fn=lambda: lsusb_out)
        self.assertEqual(res["fastboot_count"], 1)
        self.assertEqual(res["usb_only_count"], 1)
        self.assertTrue(any(d["transport"] == "fastboot" for d in res["devices"]))
        usb_only = next(d for d in res["devices"] if d["transport"] == "usb_only")
        self.assertEqual(usb_only["state"], "usb_no_adb")
        self.assertEqual(len(usb_only["debug_steps"]), 3)

        info = collect_device_info(_FakeAdbRunner([AdbDevice("MOTO1", "device", "MotoG3")]), "MOTO1")
        self.assertEqual(info.device, "osprey")
        self.assertEqual(info.soc, "msm8916")
        self.assertEqual(info.abi, "armeabi-v7a")
        self.assertFalse(info.ab_partitions)
        self.assertEqual(info.bootloader_state, "unlocked")

    def test_verify_file_sha256_and_expert_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "twrp-osprey.img"
            payload = b"ANDROID!recovery-image-bytes"
            img.write_bytes(payload)
            good_hash = hashlib.sha256(payload).hexdigest()

            ok = verify_file_sha256(img, good_hash)
            self.assertTrue(ok["verified"])
            self.assertEqual(ok["file_type"], "img")

            bad = verify_file_sha256(img, "0" * 64)
            self.assertFalse(bad["verified"])

            bad_ext = Path(tmp) / "notes.txt"
            bad_ext.write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_file_sha256(bad_ext, good_hash)

        self.assertFalse(check_expert_gate(expert_mode=False, confirmed=True, typed_codename="osprey", actual_codename="osprey")[0])
        self.assertFalse(check_expert_gate(expert_mode=True, confirmed=True, typed_codename="gale", actual_codename="osprey")[0])
        self.assertTrue(check_expert_gate(expert_mode=True, confirmed=True, typed_codename="osprey", actual_codename="osprey")[0])

    def test_server_expert_gate_returns_403_and_executes_when_verified(self) -> None:
        def _req(url: str, *, method: str = "GET", token: str, body: dict | None = None) -> tuple[int, dict]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"X-SaludMovil-Token": token}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=4.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                img = Path(tmp) / "recovery.img"
                img_bytes = b"ANDROID!twrp"
                img.write_bytes(img_bytes)
                good_hash = hashlib.sha256(img_bytes).hexdigest()

                adb = _FakeAdbRunner([AdbDevice("MOTO1234", "device", "MotoG3")])
                fb = _MockFastbootRunner([FastbootDevice("MOTO1234")])
                srv = SaludMovilServer(
                    runner=adb,
                    fastboot_runner=fb,
                    lsusb_fn=lambda: "",
                    port=0,
                    logs_dir=Path(tmp) / "logs",
                    reports_dir=Path(tmp) / "reports",
                )
                await srv.start()
                try:
                    base = f"http://127.0.0.1:{srv.port}"

                    # 1. Expert mode disabled -> 403
                    code, _ = await asyncio.to_thread(
                        _req, f"{base}/api/os/compatibility", token=srv.token
                    )
                    self.assertEqual(code, 403)
                    code, _ = await asyncio.to_thread(
                        _req,
                        f"{base}/api/os/flash",
                        method="POST",
                        token=srv.token,
                        body={"action": "flash_recovery", "codename": "osprey", "confirmed": True},
                    )
                    self.assertEqual(code, 403)

                    # 2. Enable expert mode
                    code, tog = await asyncio.to_thread(
                        _req,
                        f"{base}/api/expert/toggle",
                        method="POST",
                        token=srv.token,
                        body={"enabled": True, "confirmed": True},
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(tog["expert_mode"])

                    # 3. Wrong codename -> 403
                    code, _ = await asyncio.to_thread(
                        _req,
                        f"{base}/api/os/flash",
                        method="POST",
                        token=srv.token,
                        body={
                            "action": "flash_recovery",
                            "file_path": str(img),
                            "expected_sha256": good_hash,
                            "codename": "wrong_device",
                            "confirmed": True,
                        },
                    )
                    self.assertEqual(code, 403)

                    # 4. Exact codename + valid SHA256 -> 200 executed
                    code, res = await asyncio.to_thread(
                        _req,
                        f"{base}/api/os/flash",
                        method="POST",
                        token=srv.token,
                        body={
                            "action": "flash_recovery",
                            "file_path": str(img),
                            "expected_sha256": good_hash,
                            "codename": "osprey",
                            "confirmed": True,
                        },
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(res["status"], "executed")
                    self.assertTrue(any("flash" in c and "recovery" in c for c in fb.run_calls))
                finally:
                    await srv.stop()

        asyncio.run(scenario())

    def test_udev_script_exists_and_contains_android_vendors(self) -> None:
        script = _PROJECT_ROOT / "scripts" / "install-android-udev.sh"
        self.assertTrue(script.is_file())
        text = script.read_text(encoding="utf-8")
        for vid in ("22b8", "2717", "04e8", "18d1"):
            self.assertIn(vid, text)
        self.assertIn("51-android.rules", text)


if __name__ == "__main__":
    unittest.main()
