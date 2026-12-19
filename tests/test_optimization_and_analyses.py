"""Unit and HTTP endpoint tests for SaludMovil v1.1 optimization suggestions and analyses."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbResult, AdbRunner
from redmi_ai.commands.analyses import (
    delete_saved_analysis,
    list_saved_analyses,
    load_saved_analysis,
    run_and_save_analysis,
)
from redmi_ai.commands.optimization import (
    build_optimization_suggestions,
    execute_batch_web_actions,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.web.server import SaludMovilServer


class _MockAdbRunner(AdbRunner):
    def __init__(self, *, fail_disable_pkgs: set[str] | None = None) -> None:
        self.disabled: set[str] = set()
        self.uninstalled: set[str] = set()
        self.fail_disable_pkgs: set[str] = fail_disable_pkgs or set()
        self.shell_calls: list[str] = []

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="ABC12345XYZ", state="device", model="Redmi 13C")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return "ABC12345XYZ"

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(0, "", "")

    def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
        self.shell_calls.append(command)
        if command == "getprop ro.product.model":
            return AdbResult(0, "Redmi 13C\n", "")
        if command == "getprop ro.build.version.release":
            return AdbResult(0, "14\n", "")
        if command == "getprop ro.mi.os.version.name":
            return AdbResult(0, "OS1.0.4.0\n", "")
        if command == "dumpsys battery":
            return AdbResult(0, "  level: 85\n  temperature: 330\n  status: 2\n", "")
        if command == "cat /proc/meminfo":
            return AdbResult(
                0,
                "MemTotal:        8000000 kB\nMemAvailable:    3200000 kB\nSwapTotal:       4000000 kB\nSwapFree:        2500000 kB\n",
                "",
            )
        if command == "pm list packages -s":
            return AdbResult(
                0,
                "package:com.android.systemui\npackage:com.miui.msa.global\npackage:com.miui.videoplayer\n",
                "",
            )
        if command == "pm list packages -3":
            return AdbResult(0, "package:com.example.heavy\n", "")
        if command == "pm list packages -d":
            return AdbResult(0, "", "")
        if command.startswith("dumpsys package "):
            pkg = command.split()[-1]
            if pkg in self.uninstalled:
                return AdbResult(1, "", f"Unable to find package: {pkg}\n")
            enabled = 3 if pkg in self.disabled else 1
            return AdbResult(0, f"Package [{pkg}]\n  User 0: installed=true enabled={enabled}\n", "")
        if command.startswith("pm disable-user --user 0 "):
            pkg = command.split()[-1]
            if pkg in self.fail_disable_pkgs:
                return AdbResult(255, "", f"java.lang.SecurityException: Cannot disable {pkg} on HyperOS\n")
            self.disabled.add(pkg)
            return AdbResult(0, f"Package {pkg} new state: disabled-user\n", "")
        if command.startswith("pm uninstall -k --user 0 "):
            pkg = command.split()[-1]
            self.uninstalled.add(pkg)
            return AdbResult(0, "Success\n", "")
        if command.startswith("cmd package install-existing "):
            pkg = command.split()[-1]
            self.uninstalled.discard(pkg)
            return AdbResult(0, f"Package {pkg} installed for user: 0\n", "")
        if command.startswith("pm enable "):
            pkg = command.split()[-1]
            self.disabled.discard(pkg)
            return AdbResult(0, f"Package {pkg} new state: enabled\n", "")
        if command == "dumpsys meminfo":
            return AdbResult(
                0,
                "Total PSS by process:\n  220,000K: com.miui.videoplayer (pid 111)\n  195,000K: com.example.heavy (pid 222)\n",
                "",
            )
        if command == "top -b -n 1":
            return AdbResult(0, "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ ARGS\n111 u0 20 0 1G 220M 50M S 8.5 2.7 0:10 com.miui.videoplayer\n", "")
        if command == "appops query-op --user 0 SYSTEM_ALERT_WINDOW allow":
            return AdbResult(0, "com.miui.msa.global\ncom.android.systemui\n", "")
        if command == "df -h":
            return AdbResult(0, "Filesystem Size Used Avail Use% Mounted on\n/dev/sda1 120G 54G 66G 45% /data\n", "")
        return AdbResult(0, "", "")


class TestOptimizationAndAnalyses(unittest.TestCase):
    def test_build_optimization_suggestions_excludes_protected_disabled_and_essential(self) -> None:
        inspection = {
            "apps": {
                "packages": [
                    {"name": "com.android.systemui", "is_system": True, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.miui.msa.global", "is_system": True, "is_enabled": True, "known_ad_related": True},
                    {"name": "com.miui.videoplayer", "is_system": True, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.facebook.appmanager", "is_system": True, "is_enabled": False, "known_ad_related": False},
                    {"name": "com.example.heavy", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.lemon.lvoverseas", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.whatsapp", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.google.android.gm", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.android.chrome", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.openai.chatgpt", "is_system": False, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.miui.calculator", "is_system": True, "is_enabled": True, "known_ad_related": False},
                    {"name": "com.example.overlayapp", "is_system": False, "is_enabled": True, "known_ad_related": False},
                ]
            },
            "processes": {
                "top_memory": [
                    {"process": "com.miui.videoplayer", "pss_mb": 210.0},
                    {"process": "com.example.heavy", "pss_mb": 240.0},
                    {"process": "com.lemon.lvoverseas", "pss_mb": 310.0},
                    {"process": "com.whatsapp", "pss_mb": 380.0},
                    {"process": "com.google.android.gm", "pss_mb": 210.0},
                    {"process": "com.android.chrome", "pss_mb": 420.0},
                    {"process": "com.openai.chatgpt", "pss_mb": 190.0},
                ],
                "top_cpu": [{"process": "com.miui.msa.global", "cpu_percent": 9.0}],
            },
            "permissions": {
                "overlay_packages": [
                    "com.android.systemui",
                    "com.miui.msa.global",
                    "com.miui.calculator",
                    "com.example.overlayapp",
                ]
            },
            "ads": {
                "findings": [
                    {"package": "com.miui.msa.global", "confidence": "Alta", "evidence": ["Superposición activa"]},
                ]
            },
        }

        sugs = build_optimization_suggestions(inspection)
        pkgs = [s["package"] for s in sugs]
        self.assertNotIn("com.android.systemui", pkgs)
        self.assertNotIn("com.facebook.appmanager", pkgs)
        # Essential daily/communication apps must NEVER be suggested
        for essential in (
            "com.whatsapp",
            "com.google.android.gm",
            "com.android.chrome",
            "com.openai.chatgpt",
            "com.miui.calculator",
        ):
            self.assertNotIn(essential, pkgs)

        self.assertIn("com.miui.msa.global", pkgs)
        self.assertIn("com.miui.videoplayer", pkgs)
        self.assertIn("com.example.heavy", pkgs)
        self.assertIn("com.lemon.lvoverseas", pkgs)

        msa = next(s for s in sugs if s["package"] == "com.miui.msa.global")
        self.assertEqual(msa["category"], "ads")
        self.assertEqual(msa["section"], "ads_bloat")
        self.assertEqual(msa["action"], "uninstall_system_user0")
        self.assertEqual(msa["confidence"], "Alta")
        self.assertTrue(msa["selected_by_default"])
        self.assertEqual(msa["rollback_command"], "cmd package install-existing com.miui.msa.global")
        self.assertNotIn("['", msa["reason"])

        ov_app = next(s for s in sugs if s["package"] == "com.example.overlayapp")
        self.assertEqual(ov_app["action"], "revoke_overlay")
        self.assertEqual(ov_app["section"], "ads_bloat")
        self.assertFalse(ov_app["selected_by_default"])

        heavy = next(s for s in sugs if s["package"] == "com.example.heavy")
        self.assertEqual(heavy["category"], "heavy_ram")
        self.assertEqual(heavy["section"], "ram")
        self.assertEqual(heavy["action"], "force_stop")
        self.assertEqual(heavy["secondary_action"], "restrict_background")
        self.assertTrue(heavy["selected_by_default"])
        self.assertFalse(heavy["irreversible"])

        capcut = next(s for s in sugs if s["package"] == "com.lemon.lvoverseas")
        self.assertEqual(capcut["action"], "force_stop")
        self.assertEqual(capcut["app_name"], "CapCut")
        self.assertNotIn(capcut["action"], {"disable", "uninstall_user"})

    def test_hyperos_uninstall_verification_with_installed_false_and_warnings(self) -> None:
        from redmi_ai.commands.extras import execute_confirmed_web_action, preview_web_action

        class _HyperOsRunner(AdbRunner):
            def __init__(self) -> None:
                self.installed = True

            def list_devices(self) -> list[AdbDevice]:
                return [AdbDevice("HYPEROS1234", "device", "Redmi 13C")]

            def resolve_serial(self, requested: str | None = None) -> str:
                return "HYPEROS1234"

            def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
                return AdbResult(0, "", "")

            def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
                if command == "pm uninstall -k --user 0 com.miui.msa.global":
                    self.installed = False
                    return AdbResult(0, "Success\n", "")
                if command == "cmd package install-existing com.miui.msa.global":
                    self.installed = True
                    return AdbResult(0, "Package com.miui.msa.global installed for user: 0\n", "")
                if command == "pm list packages --user 0 com.miui.msa.global":
                    return AdbResult(0, "package:com.miui.msa.global\n" if self.installed else "", "")
                if command == "dumpsys package com.miui.msa.global":
                    if self.installed:
                        return AdbResult(0, "Package [com.miui.msa.global]\n  User 0: installed=true enabled=1\n", "")
                    # HyperOS keeps dumpsys entry with enabled=0 and installed=false
                    return AdbResult(0, "Package [com.miui.msa.global]\n  User 0: installed=false enabled=0\n", "")
                return AdbResult(0, "", "")

        p_user = preview_web_action("uninstall_user", "com.instagram.android")
        self.assertTrue(p_user["irreversible"])
        self.assertTrue(p_user["reinforced_warning"])
        self.assertIn("Instagram", p_user["warning"])
        self.assertIn("borrará sus datos de forma permanente", p_user["warning"])

        p_sys = preview_web_action("uninstall_system_user0", "com.miui.msa.global")
        self.assertFalse(p_sys["irreversible"])
        self.assertIn("reversible desde Historial", p_sys["warning"])

        runner = _HyperOsRunner()
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            res = execute_confirmed_web_action(
                runner,
                "HYPEROS1234",
                "uninstall_system_user0",
                "com.miui.msa.global",
                confirmed=True,
                audit=audit,
            )
            self.assertEqual(res["status"], "executed")
            self.assertTrue(res["verified"])

            rb = execute_confirmed_web_action(
                runner,
                "HYPEROS1234",
                "install_existing",
                "com.miui.msa.global",
                confirmed=True,
                audit=audit,
            )
            self.assertEqual(rb["status"], "executed")
            self.assertTrue(rb["verified"])

    def test_execute_batch_requires_confirmation_skips_applied_and_logs_error(self) -> None:
        runner = _MockAdbRunner(fail_disable_pkgs={"com.xiaomi.glgm"})
        runner.disabled.add("com.miui.notes")
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))

            unconfirmed = execute_batch_web_actions(
                runner,
                "ABC12345XYZ",
                [{"action": "uninstall_system_user0", "package": "com.miui.msa.global"}],
                confirmed=False,
                audit=audit,
            )
            self.assertEqual(unconfirmed["status"], "confirmation_required")
            self.assertEqual(runner.uninstalled, set())

            res = execute_batch_web_actions(
                runner,
                "ABC12345XYZ",
                [
                    {"action": "disable", "package": "com.android.systemui"},
                    {"action": "disable", "package": "com.miui.notes"},
                    {"action": "disable", "package": "com.xiaomi.glgm"},
                    {"action": "uninstall_system_user0", "package": "com.miui.msa.global"},
                ],
                confirmed=True,
                audit=audit,
            )
            self.assertEqual(res["status"], "completed")
            self.assertEqual(res["summary"]["blocked"], 1)
            self.assertEqual(res["summary"]["skipped"], 1)
            self.assertEqual(res["summary"]["failed"], 1)
            self.assertEqual(res["summary"]["executed"], 1)
            self.assertIn("com.miui.msa.global", runner.uninstalled)
            self.assertNotIn("com.android.systemui", runner.disabled)

            log_lines = (Path(tmp) / "operations.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(log_lines), 3)
            glgm_entry = json.loads(log_lines[1])
            self.assertEqual(glgm_entry["status"], "failed")
            self.assertIn("SecurityException", glgm_entry["previous_state"]["error"])

    def test_batch_force_stop_measures_ram_freed_mb(self) -> None:
        class _RamMeasuringRunner(_MockAdbRunner):
            def __init__(self) -> None:
                super().__init__()
                self.mem_avail_kb = 3200000

            def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
                if command == "cat /proc/meminfo":
                    return AdbResult(
                        0,
                        f"MemTotal:        8000000 kB\nMemAvailable:    {self.mem_avail_kb} kB\n",
                        "",
                    )
                if command.startswith("am force-stop "):
                    self.mem_avail_kb += 350 * 1024
                    return AdbResult(0, "", "")
                return super().shell(command, serial=serial, timeout=timeout)

        runner = _RamMeasuringRunner()
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp))
            res = execute_batch_web_actions(
                runner,
                "ABC12345XYZ",
                [{"action": "force_stop", "package": "com.lemon.lvoverseas"}],
                confirmed=True,
                audit=audit,
            )
            self.assertEqual(res["status"], "completed")
            self.assertEqual(res["summary"]["executed"], 1)
            self.assertEqual(res["ram_before_free_mb"], 3125)
            self.assertEqual(res["ram_after_free_mb"], 3475)
            self.assertEqual(res["ram_freed_mb"], 350)

    def test_analyses_persistence_sanitization_and_crud(self) -> None:
        runner = _MockAdbRunner()
        with tempfile.TemporaryDirectory() as tmp:
            reports_dir = Path(tmp)
            saved = run_and_save_analysis(runner, "ABC12345XYZ", reports_dir=reports_dir)
            aid = saved["id"]
            self.assertTrue((reports_dir / saved["json_file"]).is_file())
            self.assertTrue((reports_dir / saved["markdown_file"]).is_file())
            self.assertNotIn("ABC12345XYZ", (reports_dir / saved["json_file"]).read_text(encoding="utf-8"))

            listing = list_saved_analyses(reports_dir)
            self.assertEqual(len(listing), 1)
            self.assertEqual(listing[0]["id"], aid)

            loaded = load_saved_analysis(reports_dir, aid)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertIn("# Informe Técnico REDMI-AI", loaded["markdown"])

            with self.assertRaises(ValueError):
                load_saved_analysis(reports_dir, "../etc/passwd")

            self.assertTrue(delete_saved_analysis(reports_dir, aid))
            self.assertEqual(list_saved_analyses(reports_dir), [])

    def test_http_endpoints_suggestions_batch_and_analyses(self) -> None:
        def _req(method: str, url: str, token: str, payload: dict | None = None, origin: str | None = None):
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            headers = {"X-SaludMovil-Token": token}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if origin is not None:
                headers["Origin"] = origin
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        async def scenario() -> None:
            runner = _MockAdbRunner()
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                srv = SaludMovilServer(
                    runner=runner,
                    port=0,
                    token="v11-test-token",
                    logs_dir=tmp_path / "logs",
                    reports_dir=tmp_path / "reports",
                )
                await srv.start()
                try:
                    base = f"http://127.0.0.1:{srv.port}"

                    code_sug, body_sug = await asyncio.to_thread(
                        _req, "GET", f"{base}/api/optimizer/suggestions", "v11-test-token"
                    )
                    self.assertEqual(code_sug, 200)
                    self.assertTrue(any(s["package"] == "com.miui.msa.global" for s in body_sug["suggestions"]))

                    code_batch, body_batch = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"{base}/api/actions/batch",
                        "v11-test-token",
                        {
                            "confirmed": True,
                            "actions": [
                                {"action": "disable", "package": "com.android.systemui"},
                                {"action": "disable", "package": "com.miui.msa.global"},
                            ],
                        },
                    )
                    self.assertEqual(code_batch, 200)
                    self.assertEqual(body_batch["summary"]["blocked"], 1)
                    self.assertEqual(body_batch["summary"]["executed"], 1)

                    code_run, body_run = await asyncio.to_thread(
                        _req, "POST", f"{base}/api/analyses/run", "v11-test-token", {}
                    )
                    self.assertEqual(code_run, 200)
                    aid = body_run["analysis"]["id"]

                    code_list, body_list = await asyncio.to_thread(
                        _req, "GET", f"{base}/api/analyses", "v11-test-token"
                    )
                    self.assertEqual(code_list, 200)
                    self.assertEqual(len(body_list["analyses"]), 1)

                    code_get, body_get = await asyncio.to_thread(
                        _req, "GET", f"{base}/api/analyses/{aid}", "v11-test-token"
                    )
                    self.assertEqual(code_get, 200)
                    self.assertEqual(body_get["analysis"]["id"], aid)

                    code_csrf, _ = await asyncio.to_thread(
                        _req,
                        "DELETE",
                        f"{base}/api/analyses/{aid}",
                        "v11-test-token",
                        None,
                        "https://evil.example",
                    )
                    self.assertEqual(code_csrf, 403)

                    code_del, body_del = await asyncio.to_thread(
                        _req, "DELETE", f"{base}/api/analyses/{aid}", "v11-test-token"
                    )
                    self.assertEqual(code_del, 200)
                    self.assertTrue(body_del["deleted"])
                finally:
                    await srv.stop()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
