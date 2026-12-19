"""Unit tests for SaludMovil web actions, rollback, optimizer, APK, Wi-Fi ADB, and scrcpy."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbResult, AdbRunner
from redmi_ai.commands.extras import (
    build_optimizer_snapshot,
    execute_confirmed_web_action,
    execute_rollback,
    install_apk,
    launch_scrcpy,
    parse_rollback_command,
    preview_web_action,
    read_audit_history,
    resolve_github_release_apk,
    switch_to_wifi_adb,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.policies import evaluate_package_action


class _MockExtrasRunner(AdbRunner):
    def __init__(self, shell_map=None, run_map=None) -> None:
        self.shell_map = shell_map or {}
        self.run_map = run_map or {}
        self.shell_calls: list[str] = []
        self.run_calls: list[list[str]] = []

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        self.run_calls.append(list(args))
        key = " ".join(args)
        if key in self.run_map:
            val = self.run_map[key]
            return val(args) if callable(val) else val
        for prefix, val in self.run_map.items():
            if key.startswith(prefix):
                return val(args) if callable(val) else val
        return AdbResult(0, "Success", "")

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        self.shell_calls.append(command)
        val = self.shell_map.get(command)
        if callable(val):
            return val(command)
        if val is not None:
            return val
        return AdbResult(0, "", "")

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="ABC12345", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "ABC12345"


class _FakeHttpResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self._pos = 0

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestPoliciesAndWebActions(unittest.TestCase):
    def test_policies_keep_generic_uninstall_blocked_and_allow_granular_actions(self) -> None:
        self.assertFalse(evaluate_package_action("com.example.app", "uninstall").allowed)
        self.assertTrue(evaluate_package_action("com.example.app", "uninstall_user").allowed)
        sys_dec = evaluate_package_action("com.miui.msa.global", "uninstall_system_user0")
        self.assertTrue(sys_dec.allowed)
        self.assertEqual(sys_dec.risk_level, "Alto")
        self.assertFalse(evaluate_package_action("com.android.systemui", "uninstall_user").allowed)
        self.assertFalse(evaluate_package_action("com.android.systemui", "uninstall_system_user0").allowed)
        self.assertTrue(evaluate_package_action("com.miui.msa.global", "install_existing").allowed)
        self.assertTrue(evaluate_package_action("com.example.app", "grant_permission").allowed)

    def test_preview_and_execute_require_confirmation_and_block_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            runner = _MockExtrasRunner()

            blocked_preview = preview_web_action("uninstall_system_user0", "com.android.systemui")
            self.assertFalse(blocked_preview["allowed"])

            blocked_exec = execute_confirmed_web_action(
                runner, "ABC12345", "uninstall_system_user0", "com.android.systemui",
                confirmed=True, audit=audit,
            )
            self.assertEqual(blocked_exec["status"], "blocked_by_policy")
            self.assertEqual(runner.shell_calls, [])

            unconfirmed = execute_confirmed_web_action(
                runner, "ABC12345", "disable", "com.miui.msa.global",
                confirmed=False, audit=audit,
            )
            self.assertEqual(unconfirmed["status"], "confirmation_required")
            self.assertEqual(runner.shell_calls, [])

    def test_execute_system_uninstall_user0_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            state = {"installed": True}

            def handle_dumpsys(_cmd: str) -> AdbResult:
                if state["installed"]:
                    return AdbResult(0, "Package [com.miui.msa.global]\n  User 0: enabled=1", "")
                return AdbResult(0, "Unable to find package: com.miui.msa.global", "")

            def handle_uninstall(_cmd: str) -> AdbResult:
                state["installed"] = False
                return AdbResult(0, "Success", "")

            def handle_install_existing(_cmd: str) -> AdbResult:
                state["installed"] = True
                return AdbResult(0, "Package com.miui.msa.global installed for user: 0", "")

            runner = _MockExtrasRunner(
                shell_map={
                    "dumpsys package com.miui.msa.global": handle_dumpsys,
                    "pm uninstall -k --user 0 com.miui.msa.global": handle_uninstall,
                    "cmd package install-existing com.miui.msa.global": handle_install_existing,
                }
            )

            preview = preview_web_action("uninstall_system_user0", "com.miui.msa.global")
            self.assertTrue(preview["reinforced_warning"])
            self.assertEqual(preview["rollback_command"], "cmd package install-existing com.miui.msa.global")

            res = execute_confirmed_web_action(
                runner, "ABC12345", "uninstall_system_user0", "com.miui.msa.global",
                reason="Quitar MSA", confirmed=True, audit=audit,
            )
            self.assertEqual(res["status"], "executed")
            self.assertEqual(res["rollback_command"], "cmd package install-existing com.miui.msa.global")

            history = read_audit_history(audit)
            self.assertEqual(len(history), 1)
            self.assertTrue(history[0]["can_rollback"])

            rb = execute_rollback(
                runner, "ABC12345", res["rollback_command"], confirmed=True, audit=audit
            )
            self.assertEqual(rb["status"], "executed")
            self.assertTrue(state["installed"])

    def test_parse_rollback_rejects_arbitrary_shell(self) -> None:
        self.assertIsNone(parse_rollback_command("rm -rf /"))
        self.assertIsNone(parse_rollback_command("pm enable com.example.app; id"))
        self.assertIsNone(parse_rollback_command("pm uninstall com.example.app"))
        self.assertEqual(
            parse_rollback_command("pm grant com.example.app android.permission.CAMERA"),
            ("grant_permission", "com.example.app", "android.permission.CAMERA"),
        )
        self.assertEqual(
            parse_rollback_command("appops set com.example.app SYSTEM_ALERT_WINDOW allow"),
            ("grant_overlay", "com.example.app", None),
        )

    def test_revoke_overlay_uses_appops_and_uninstall_user_blocks_system_apps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            overlay_allowed = {"val": True}

            def handle_appops_get(_cmd: str) -> AdbResult:
                return AdbResult(0, "SYSTEM_ALERT_WINDOW: allow" if overlay_allowed["val"] else "SYSTEM_ALERT_WINDOW: deny", "")

            def handle_appops_deny(_cmd: str) -> AdbResult:
                overlay_allowed["val"] = False
                return AdbResult(0, "", "")

            runner = _MockExtrasRunner(
                shell_map={
                    "pm list packages -s": AdbResult(0, "package:com.miui.msa.global\n", ""),
                    "appops get com.example.heavy SYSTEM_ALERT_WINDOW": handle_appops_get,
                    "appops set com.example.heavy SYSTEM_ALERT_WINDOW deny": handle_appops_deny,
                }
            )
            blocked = execute_confirmed_web_action(
                runner, "ABC12345", "uninstall_user", "com.miui.msa.global",
                confirmed=True, audit=audit,
            )
            self.assertEqual(blocked["status"], "blocked_by_policy")

            ov = execute_confirmed_web_action(
                runner, "ABC12345", "revoke_overlay", "com.example.heavy",
                confirmed=True, audit=audit,
            )
            self.assertEqual(ov["status"], "executed")
            self.assertEqual(ov["rollback_command"], "appops set com.example.heavy SYSTEM_ALERT_WINDOW allow")


class TestExtrasApkWifiScrcpyOptimizer(unittest.TestCase):
    def test_resolve_github_release_and_install_apk(self) -> None:
        api_payload = json.dumps(
            {
                "tag_name": "v1.2.3",
                "assets": [
                    {
                        "name": "app-release.apk",
                        "size": 12,
                        "browser_download_url": "https://github.com/org/repo/releases/download/v1.2.3/app-release.apk",
                    }
                ],
            }
        ).encode("utf-8")

        def fake_urlopen(req, timeout=15.0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "api.github.com" in url:
                return _FakeHttpResponse(api_payload)
            return _FakeHttpResponse(b"PK\x03\x04dummyapk")

        resolved = resolve_github_release_apk(
            "https://github.com/org/repo/releases/latest", urlopen_fn=fake_urlopen
        )
        self.assertEqual(resolved["filename"], "app-release.apk")

        with self.assertRaises(ValueError):
            resolve_github_release_apk("http://evil.example.com/app.apk", urlopen_fn=fake_urlopen)

        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            runner = _MockExtrasRunner()
            unconfirmed = install_apk(
                runner, "ABC12345",
                github_url="https://github.com/org/repo/releases/download/v1.2.3/app-release.apk",
                confirmed=False, audit=audit, urlopen_fn=fake_urlopen,
            )
            self.assertEqual(unconfirmed["status"], "confirmation_required")
            self.assertEqual(runner.run_calls, [])

            executed = install_apk(
                runner, "ABC12345",
                github_url="https://github.com/org/repo/releases/download/v1.2.3/app-release.apk",
                confirmed=True, audit=audit, urlopen_fn=fake_urlopen,
            )
            self.assertEqual(executed["status"], "executed")
            self.assertTrue(any(call[:4] == ["-s", "ABC12345", "install", "-r"] for call in runner.run_calls))

    def test_switch_to_wifi_adb_and_scrcpy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            runner = _MockExtrasRunner(
                shell_map={
                    "ip -o -4 addr show wlan0": AdbResult(0, "24: wlan0 inet 192.168.1.45/24 brd 192.168.1.255", ""),
                },
                run_map={
                    "-s ABC12345 tcpip 5555": AdbResult(0, "restarting in TCP mode port: 5555", ""),
                    "connect 192.168.1.45:5555": AdbResult(0, "connected to 192.168.1.45:5555", ""),
                },
            )
            res = switch_to_wifi_adb(runner, "ABC12345", confirmed=True, audit=audit)
            self.assertEqual(res["status"], "executed")
            self.assertEqual(res["target"], "192.168.1.45:5555")

        missing_scrcpy = launch_scrcpy("ABC12345", which_fn=lambda _n: None)
        self.assertEqual(missing_scrcpy["status"], "unavailable")

        launched = []
        ok_scrcpy = launch_scrcpy(
            "ABC12345",
            which_fn=lambda _n: "/usr/bin/scrcpy",
            popen_fn=lambda cmd, **kw: launched.append(cmd) or type("P", (), {"pid": 4321})(),
        )
        self.assertEqual(ok_scrcpy["status"], "ok")
        self.assertEqual(launched[0], ["/usr/bin/scrcpy", "-s", "ABC12345"])

    def test_build_optimizer_snapshot_ranks_bottlenecks_and_protects_critical(self) -> None:
        inspection_data = {
            "apps": {
                "packages": [
                    {"name": "com.miui.msa.global", "is_system": True, "is_enabled": True, "known_ad_related": True, "notes": "MSA"},
                    {"name": "com.android.systemui", "is_system": True, "is_enabled": True, "known_ad_related": False, "notes": ""},
                    {"name": "com.example.heavy", "is_system": False, "is_enabled": True, "known_ad_related": False, "notes": ""},
                ]
            },
            "processes": {
                "top_memory": [{"process": "com.example.heavy", "pid": 100, "pss_mb": 850.0}],
                "top_cpu": [{"process": "com.example.heavy", "pid": 100, "cpu_percent": 32.5}],
            },
            "permissions": {"overlay_packages": ["com.example.heavy"], "accessibility_services": []},
            "ads": {
                "findings": [
                    {"package": "com.miui.msa.global", "confidence": "Alta", "origin": "Xiaomi", "evidence": ["x"], "recommended_action": "disable", "risks": "low"}
                ]
            },
        }
        snap = build_optimizer_snapshot(_MockExtrasRunner(), "ABC12345", inspection_data=inspection_data)
        items = {item["package"]: item for item in snap["items"]}
        self.assertEqual(items["com.android.systemui"]["allowed_actions"], [])
        self.assertTrue(items["com.android.systemui"]["is_protected"])
        self.assertIn("uninstall_system_user0", items["com.miui.msa.global"]["allowed_actions"])
        self.assertIn("uninstall_user", items["com.example.heavy"]["allowed_actions"])
        self.assertIn("revoke_overlay", items["com.example.heavy"]["allowed_actions"])
        self.assertGreater(items["com.example.heavy"]["score"], 0)

    def test_ram_actions_policies_audit_and_rollback(self) -> None:
        class _RamActionsRunner(AdbRunner):
            def __init__(self) -> None:
                self.bg_mode = "allow"
                self.scales = {
                    "window_animation_scale": "1.0",
                    "transition_animation_scale": "1.0",
                    "animator_duration_scale": "1.0",
                }
                self.commands: list[str] = []

            def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
                return AdbResult(0, "", "")

            def list_devices(self) -> list[AdbDevice]:
                return [AdbDevice("ABC12345", "device", "Redmi 13C")]

            def resolve_serial(self, requested: str | None = None) -> str:
                return "ABC12345"

            def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
                self.commands.append(command)
                if command == "appops get com.lemon.lvoverseas RUN_ANY_IN_BACKGROUND":
                    return AdbResult(0, f"RUN_ANY_IN_BACKGROUND: {self.bg_mode}\n", "")
                if command == "appops set com.lemon.lvoverseas RUN_ANY_IN_BACKGROUND ignore":
                    self.bg_mode = "ignore"
                    return AdbResult(0, "", "")
                if command == "appops set com.lemon.lvoverseas RUN_ANY_IN_BACKGROUND allow":
                    self.bg_mode = "allow"
                    return AdbResult(0, "", "")
                if command.startswith("settings get global "):
                    key = command.split()[-1]
                    return AdbResult(0, f"{self.scales.get(key, '1.0')}\n", "")
                if command.startswith("settings put global "):
                    parts = command.split()
                    self.scales[parts[3]] = parts[4]
                    return AdbResult(0, "", "")
                return AdbResult(0, "", "")

        runner = _RamActionsRunner()
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))

            # Protected packages blocked for force_stop and restrict_background
            for act in ("force_stop", "restrict_background"):
                blocked = execute_confirmed_web_action(
                    runner, "ABC12345", act, "com.android.systemui", confirmed=True, audit=audit
                )
                self.assertEqual(blocked["status"], "blocked_by_policy")

            # force_stop succeeds and logs to operations.jsonl
            fs = execute_confirmed_web_action(
                runner, "ABC12345", "force_stop", "com.lemon.lvoverseas", confirmed=True, audit=audit
            )
            self.assertEqual(fs["status"], "executed")
            self.assertIn("am force-stop com.lemon.lvoverseas", runner.commands)

            # restrict_background + rollback
            rb_res = execute_confirmed_web_action(
                runner, "ABC12345", "restrict_background", "com.lemon.lvoverseas", confirmed=True, audit=audit
            )
            self.assertEqual(rb_res["status"], "executed")
            self.assertTrue(rb_res["verified"])
            self.assertEqual(
                parse_rollback_command(rb_res["rollback_command"]),
                ("allow_background", "com.lemon.lvoverseas", None),
            )
            undone = execute_rollback(
                runner, "ABC12345", rb_res["rollback_command"], confirmed=True, audit=audit
            )
            self.assertEqual(undone["status"], "executed")
            self.assertEqual(runner.bg_mode, "allow")

            # trim_caches
            tc = execute_confirmed_web_action(
                runner, "ABC12345", "trim_caches", "", confirmed=True, audit=audit
            )
            self.assertEqual(tc["status"], "executed")
            self.assertIn("pm trim-caches 1000M", runner.commands)

            # animation_scale + rollback
            anim = execute_confirmed_web_action(
                runner, "ABC12345", "animation_scale", "system", confirmed=True, audit=audit
            )
            self.assertEqual(anim["status"], "executed")
            self.assertTrue(anim["verified"])
            self.assertEqual(
                parse_rollback_command(anim["rollback_command"]),
                ("animation_scale_reset", "system", None),
            )
            anim_undo = execute_rollback(
                runner, "ABC12345", anim["rollback_command"], confirmed=True, audit=audit
            )
            self.assertEqual(anim_undo["status"], "executed")
            self.assertEqual(runner.scales["window_animation_scale"], "1.0")


if __name__ == "__main__":
    unittest.main()
