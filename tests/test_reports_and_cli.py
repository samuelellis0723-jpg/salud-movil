import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult
from redmi_ai.cli import main
from redmi_ai.commands.inspection import (
    render_markdown_report,
    run_full_inspection,
    save_report,
)


class _FullMockAdbRunner:
    """In-memory mock AdbRunner providing realistic Redmi 13C / HyperOS responses."""

    def __init__(
        self,
        responses: dict[str, AdbResult | list[AdbResult]] | None = None,
        serial: str = "SERIAL12345678",
        devices: list[AdbDevice] | None = None,
        raise_on_resolve: AdbError | None = None,
        raise_on_shell: AdbError | None = None,
        raise_on_shell_command: dict[str, AdbError] | None = None,
    ) -> None:
        self.responses = responses if responses is not None else _default_responses()
        self.serial = serial
        self.devices = (
            devices
            if devices is not None
            else [AdbDevice(serial=serial, state="device", model="23100RN82L")]
        )
        self.raise_on_resolve = raise_on_resolve
        self.raise_on_shell = raise_on_shell
        self.raise_on_shell_command = raise_on_shell_command or {}
        self.calls: list[tuple[str, str | None]] = []
        self.resolved_requests: list[str | None] = []
        self._indices: dict[str, int] = {}

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(returncode=0, stdout="", stderr="")

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        self.calls.append((command, serial))
        if self.raise_on_shell is not None:
            raise self.raise_on_shell
        if command in self.raise_on_shell_command:
            raise self.raise_on_shell_command[command]
        entry = self.responses.get(command)
        if entry is None:
            return AdbResult(returncode=0, stdout="", stderr="")
        if isinstance(entry, list):
            idx = self._indices.get(command, 0)
            self._indices[command] = idx + 1
            if idx < len(entry):
                return entry[idx]
            return entry[-1]
        return entry

    def list_devices(self) -> list[AdbDevice]:
        if self.raise_on_resolve is not None and self.raise_on_resolve.code in {
            "adb_not_found",
            "command_failed",
        }:
            raise self.raise_on_resolve
        return list(self.devices)

    def resolve_serial(self, requested: str | None = None) -> str:
        self.resolved_requests.append(requested)
        if self.raise_on_resolve is not None:
            raise self.raise_on_resolve
        if requested:
            for dev in self.devices:
                if dev.serial == requested and dev.state == "device":
                    return dev.serial
            raise AdbError(
                code="no_device",
                message=f"No se encontró el dispositivo solicitado.",
                hint="Verifica el serial con 'adb devices -l'.",
            )
        return self.serial


def _default_responses() -> dict[str, AdbResult | list[AdbResult]]:
    return {
        "getprop ro.product.manufacturer": AdbResult(0, "Xiaomi\n", ""),
        "getprop ro.product.brand": AdbResult(0, "Redmi\n", ""),
        "getprop ro.product.model": AdbResult(0, "23100RN82L\n", ""),
        "getprop ro.product.device": AdbResult(0, "gale\n", ""),
        "getprop ro.build.version.release": AdbResult(0, "14\n", ""),
        "getprop ro.build.version.sdk": AdbResult(0, "34\n", ""),
        "getprop ro.mi.os.version.name": AdbResult(0, "OS1.0.3.0.UGPMIXM\n", ""),
        "getprop ro.miui.ui.version.name": AdbResult(0, "V816\n", ""),
        "getprop ro.build.version.incremental": AdbResult(0, "OS1.0.3.0.UGPMIXM\n", ""),
        "getprop ro.hardware": AdbResult(0, "mt6768\n", ""),
        "cat /proc/meminfo": AdbResult(
            0,
            "MemTotal:        8000000 kB\nMemAvailable:    3200000 kB\n",
            "",
        ),
        "dumpsys battery": AdbResult(0, "  level: 82\n  status: 2\n", ""),
        "pm list packages android": AdbResult(0, "package:android\n", ""),
        "dumpsys package com.android.settings": AdbResult(0, "Package [com.android.settings]\n", ""),
        "dumpsys notification": AdbResult(0, "Current Notification Manager state:\n", ""),
        "appops get com.android.settings": AdbResult(0, "No operations.\n", ""),
        "settings get global development_settings_enabled": AdbResult(0, "1\n", ""),
        "pm list packages -s": AdbResult(
            0,
            "package:android\npackage:com.android.systemui\npackage:com.miui.msa.global\n",
            "",
        ),
        "pm list packages -3": AdbResult(
            0,
            "package:com.suspicious.adapp\npackage:com.example.userapp\n",
            "",
        ),
        "pm list packages -d": AdbResult(0, "package:com.example.disabled\n", ""),
        "dumpsys package com.suspicious.adapp": AdbResult(
            0,
            "\n".join(
                [
                    "Packages:",
                    "  Package [com.suspicious.adapp] (abc123):",
                    "    User 0: installed=true enabled=0",
                    "    versionName=2.4.1",
                    "    firstInstallTime=2026-11-01 10:00:00",
                    "    installerPackageName=com.android.vending",
                    "    requested permissions:",
                    "      android.permission.POST_NOTIFICATIONS",
                    "    install permissions:",
                    "      android.permission.POST_NOTIFICATIONS: granted=true",
                ]
            ),
            "",
        ),
        "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(
            0, "com.suspicious.adapp\ncom.android.systemui\n", ""
        ),
        "settings get secure enabled_accessibility_services": AdbResult(
            0, "com.example.helper/.ClickService\n", ""
        ),
        "df -k /data /storage/emulated": AdbResult(
            0,
            "\n".join(
                [
                    "Filesystem       1K-blocks     Used Available Use% Mounted on",
                    "/dev/block/dm-52 114329600 45123456  69206144  40% /data",
                    "/data/media      114329600 45123456  69206144  40% /storage/emulated",
                ]
            ),
            "",
        ),
        "du -sk /sdcard/*": AdbResult(
            0,
            "4500000\t/sdcard/Download\n1200000\t/sdcard/DCIM\n320000\t/sdcard/Android\n",
            "",
        ),
        "find -H /sdcard -type f -size +50M": AdbResult(
            0,
            "\n".join(
                [
                    "/sdcard/DCIM/Camera/foto_privada_juan.jpg",
                    "/sdcard/Download/documento_banco.pdf",
                    "/sdcard/Android/obb/com.game/main.100.obb",
                ]
            ),
            "",
        ),
        "dumpsys meminfo": AdbResult(
            0,
            "\n".join(
                [
                    "Total PSS by process:",
                    "    245,120K: com.miui.home (pid 2201 / activities)",
                    "    128,000K: com.suspicious.adapp (pid 4510)",
                    "",
                ]
            ),
            "",
        ),
        "top -n 1 -b": AdbResult(
            0,
            "\n".join(
                [
                    "  PID USER         PR  NI VIRT  RES  SHR S[%CPU] %MEM     TIME+ ARGS",
                    " 4510 u0_a210      20   0 1.4G 125M  80M S 14.2  1.6   0:12.34 com.suspicious.adapp",
                    " 2201 u0_a100      20   0 2.0G 240M 110M S  4.1  3.0   1:05.00 com.miui.home",
                ]
            ),
            "",
        ),
        "dumpsys notification --noredact": AdbResult(
            0,
            "\n".join(
                [
                    "Current Notification Manager state:",
                    "  Notification List:",
                    "    NotificationRecord(0x1111: pkg=com.suspicious.adapp user=UserHandle{0} id=101 tag=usuario@ejemplo.com):",
                    "      extras={",
                    "        android.title=String (Oferta secreta IMEI 356938035643809)",
                    "        android.text=String (Tu código es 123456 llama al +34 612 345 678)",
                    "      }",
                ]
            ),
            "",
        ),
        "settings get global personalized_ad_enabled": AdbResult(0, "1\n", ""),
        "settings get secure msa_switch": AdbResult(0, "1\n", ""),
        "settings get global ad_aaid": AdbResult(0, "adid-998877665544\n", ""),
        "settings get secure limit_ad_tracking": AdbResult(0, "0\n", ""),
        "dumpsys window": [
            AdbResult(
                0,
                "  mCurrentFocus=Window{123 u0 com.miui.home/com.miui.home.Launcher}\n",
                "",
            ),
            AdbResult(
                0,
                "  mCurrentFocus=Window{456 u0 com.suspicious.adapp/com.suspicious.adapp.PopupAdActivity}\n",
                "",
            ),
        ],
    }


def _run_cli(
    argv: list[str], runner: _FullMockAdbRunner | None = None
) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = main(argv, runner=runner)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestCliAndReports(unittest.TestCase):
    def test_cli_status_json_output_and_sanitized_serial(self) -> None:
        for argv in (["status", "--json"], ["--json", "status"]):
            with self.subTest(argv=argv):
                runner = _FullMockAdbRunner()
                code, out, err = _run_cli(argv, runner=runner)

                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertEqual(payload["serial"], "***5678")
                self.assertNotIn("SERIAL12345678", out)
                self.assertIn("***5678", out)
                self.assertEqual(payload["device"]["model"], "23100RN82L")
                self.assertEqual(payload["device"]["os_flavor"], "HyperOS")

    def test_cli_status_include_sensitive_preserves_serial(self) -> None:
        for argv in (
            ["--include-sensitive", "status", "--json"],
            ["status", "--json", "--include-sensitive"],
        ):
            with self.subTest(argv=argv):
                runner = _FullMockAdbRunner()
                code, out, err = _run_cli(argv, runner=runner)

                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertEqual(payload["serial"], "SERIAL12345678")

    def test_cli_serial_flag_works_before_and_after_subcommands(self) -> None:
        devices = [
            AdbDevice(serial="DEV1111AAAA", state="device", model="23100RN82L"),
            AdbDevice(serial="DEV2222BBBB", state="device", model="Pixel_8"),
        ]
        for argv in (
            ["--serial", "DEV2222BBBB", "status", "--json"],
            ["status", "--serial", "DEV2222BBBB", "--json"],
            ["--serial", "DEV2222BBBB", "apps", "--json"],
            ["apps", "--json", "--serial", "DEV2222BBBB"],
        ):
            with self.subTest(argv=argv):
                runner = _FullMockAdbRunner(serial="DEV1111AAAA", devices=devices)
                code, out, err = _run_cli(argv, runner=runner)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertEqual(runner.resolved_requests, ["DEV2222BBBB"])
                payload = json.loads(out)
                self.assertEqual(payload["serial"], "***BBBB")
                self.assertNotIn("DEV2222BBBB", out)

    def test_cli_report_writes_markdown_file_with_all_sections_and_redacted_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            runner = _FullMockAdbRunner()
            code, out, err = _run_cli(
                ["report", "--output-dir", tmpdir], runner=runner
            )

            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            md_files = list(Path(tmpdir).glob("*.md"))
            self.assertEqual(len(md_files), 1)

            content = md_files[0].read_text(encoding="utf-8")
            self.assertIn(str(md_files[0]), out)

            for heading in (
                "Dispositivo",
                "Aplicaciones",
                "Permisos",
                "Almacenamiento",
                "Procesos",
                "Publicidad",
            ):
                self.assertIn(heading, content)

            # Real sanitized data present
            self.assertIn("23100RN82L", content)
            self.assertIn("***5678", content)
            self.assertIn("com.miui.msa.global", content)
            self.assertIn("com.suspicious.adapp", content)
            self.assertIn("<archivo-oculto>.jpg", content)
            self.assertIn("<archivo-oculto>.pdf", content)

            # Sensitive data redacted by default
            self.assertNotIn("SERIAL12345678", content)
            self.assertNotIn("foto_privada_juan.jpg", content)
            self.assertNotIn("documento_banco.pdf", content)
            self.assertNotIn("Tu código es 123456", content)
            self.assertNotIn("usuario@ejemplo.com", content)
            self.assertNotIn("356938035643809", content)
            self.assertNotIn("+34 612 345 678", content)
            self.assertNotIn("adid-998877665544", content)

    def test_cli_report_json_writes_json_file_and_outputs_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            runner = _FullMockAdbRunner()
            code, out, err = _run_cli(
                ["report", "--json", "--output-dir", tmpdir], runner=runner
            )

            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            json_files = list(Path(tmpdir).glob("*.json"))
            self.assertEqual(len(json_files), 1)

            payload = json.loads(out)
            self.assertEqual(payload["serial"], "***5678")
            self.assertEqual(payload["report_path"], str(json_files[0]))
            saved_payload = json.loads(json_files[0].read_text(encoding="utf-8"))
            self.assertEqual(saved_payload["serial"], "***5678")
            self.assertNotIn("foto_privada_juan.jpg", json_files[0].read_text(encoding="utf-8"))

    def test_cli_inspect_and_subcommands_json_and_text(self) -> None:
        runner = _FullMockAdbRunner()

        code, md_out, err = _run_cli(["inspect"], runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Dispositivo", md_out)
        self.assertIn("Publicidad", md_out)

        code, json_out, err = _run_cli(["inspect", "--json"], runner=runner)
        self.assertEqual(code, 0)
        inspect_data = json.loads(json_out)
        self.assertIn("device", inspect_data)
        self.assertIn("ads", inspect_data)

        code, apps_out, _ = _run_cli(["apps", "--json"], runner=runner)
        self.assertEqual(code, 0)
        apps_data = json.loads(apps_out)
        self.assertGreaterEqual(apps_data["total"], 4)

        code, pkg_out, _ = _run_cli(
            ["apps", "--package", "com.suspicious.adapp", "--json"], runner=runner
        )
        self.assertEqual(code, 0)
        pkg_data = json.loads(pkg_out)
        self.assertEqual(pkg_data["package"]["versionName"], "2.4.1")

        code, perm_out, _ = _run_cli(["permissions", "--json"], runner=runner)
        self.assertEqual(code, 0)
        perm_data = json.loads(perm_out)
        self.assertIn("com.suspicious.adapp", perm_data["overlay_packages"])

        code, stor_out, _ = _run_cli(["storage", "--json"], runner=runner)
        self.assertEqual(code, 0)
        stor_data = json.loads(stor_out)
        large_paths = [entry["path"] for entry in stor_data["large_files"]]
        self.assertIn("/sdcard/DCIM/Camera/<archivo-oculto>.jpg", large_paths)

        code, proc_out, _ = _run_cli(["processes", "--json"], runner=runner)
        self.assertEqual(code, 0)
        proc_data = json.loads(proc_out)
        self.assertEqual(proc_data["top_memory"][0]["process"], "com.miui.home")
        self.assertEqual(proc_data["top_cpu"][0]["process"], "com.suspicious.adapp")

        code, ads_out, _ = _run_cli(
            ["ads", "--watch", "0.01", "--json"], runner=runner
        )
        self.assertEqual(code, 0)
        ads_data = json.loads(ads_out)
        self.assertTrue(ads_data["findings"])
        self.assertTrue(ads_data["watch_transitions"])
        self.assertEqual(
            ads_data["watch_transitions"][0]["package"], "com.miui.home"
        )

    def test_cli_text_outputs_and_invalid_parameters_handled_cleanly(self) -> None:
        runner = _FullMockAdbRunner()
        for argv in (
            ["status"],
            ["apps"],
            ["apps", "--filter", "ads"],
            ["apps", "--package", "com.suspicious.adapp"],
            ["permissions", "--package", "com.suspicious.adapp"],
            ["storage"],
            ["processes"],
            ["ads"],
            ["ads", "--watch", "0.01"],
        ):
            with self.subTest(argv=argv):
                code, out, err = _run_cli(argv, runner=runner)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertTrue(out.strip())
                self.assertNotIn("SERIAL12345678", out)

        for bad_argv in (
            ["processes", "--limit", "0"],
            ["storage", "--min-large-mb", "-5"],
            ["ads", "--watch", "0"],
            ["apps", "--package", "bad;pkg"],
            ["permissions", "--package", "bad;pkg"],
        ):
            with self.subTest(bad_argv=bad_argv):
                code, out, err = _run_cli(bad_argv, runner=runner)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, "")
                self.assertTrue(err.strip())
                self.assertNotIn("Traceback", err)

    def test_cli_empty_args_returns_nonzero_without_traceback(self) -> None:
        code, out, err = _run_cli([], runner=_FullMockAdbRunner())
        self.assertNotEqual(code, 0)
        self.assertNotIn("Traceback", err)

    def test_cli_validates_watch_and_empty_package_before_touching_adb(self) -> None:
        disconnected_err = AdbError(
            code="no_device",
            message="No hay dispositivo conectado.",
            hint="Conecta el teléfono.",
        )
        for bad_argv in (
            ["ads", "--watch", "0"],
            ["ads", "--watch", "-5"],
            ["ads", "--watch", "nan"],
            ["apps", "--package", ""],
            ["apps", "--package", "bad;pkg"],
            ["permissions", "--package", ""],
            ["storage", "--min-large-mb", "0"],
            ["processes", "--limit", "0"],
        ):
            with self.subTest(bad_argv=bad_argv):
                runner = _FullMockAdbRunner(raise_on_resolve=disconnected_err)
                code, out, err = _run_cli(bad_argv, runner=runner)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("Error de parámetro", err)
                self.assertNotIn("Error ADB", err)
                self.assertEqual(runner.resolved_requests, [])
                self.assertEqual(runner.calls, [])

        # Also verify connected runner does not fall back to listing all apps
        connected_runner = _FullMockAdbRunner()
        code, out, err = _run_cli(["apps", "--package", ""], runner=connected_runner)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("Error de parámetro", err)
        self.assertEqual(connected_runner.resolved_requests, [])
        self.assertEqual(connected_runner.calls, [])

    def test_cli_handles_adb_error_cleanly_without_traceback(self) -> None:
        adb_err = AdbError(
            code="no_device",
            message="No se detectó ningún dispositivo Android conectado por ADB.",
            hint="Conecta el teléfono por USB y activa Depuración USB.",
        )
        runner = _FullMockAdbRunner(raise_on_resolve=adb_err)

        code, out, err = _run_cli(["status"], runner=runner)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("No se detectó ningún dispositivo", err)
        self.assertIn("Depuración USB", err)
        self.assertNotIn("Traceback", err)

    def test_run_full_inspection_and_markdown_handle_unavailable_sections(self) -> None:
        responses = _default_responses()
        responses["dumpsys battery"] = AdbResult(1, "", "SecurityException: denied")
        responses["appops query-op SYSTEM_ALERT_WINDOW allow"] = AdbResult(
            1, "", "Permission Denial"
        )
        responses["du -sk /sdcard/*"] = AdbResult(
            1, "", "du: /sdcard/DCIM/secret_dir: Permission denied"
        )
        runner = _FullMockAdbRunner(responses=responses)

        data = run_full_inspection(runner, "SERIAL12345678")
        self.assertIn("battery", data["device"]["unavailable"])
        self.assertTrue(data["permissions"]["unavailable"])
        self.assertTrue(data["storage"]["unavailable"])

        markdown = render_markdown_report(data)
        self.assertIn("unavailable", markdown.lower())
        self.assertIn("SecurityException", markdown)

    def test_apps_and_inspection_surface_package_fallback_warnings_without_duplication(
        self,
    ) -> None:
        responses = _default_responses()
        responses["pm list packages -s"] = AdbResult(1, "", "Unknown option: -s")
        responses["pm list packages -3"] = AdbResult(1, "", "Unknown option: -3")
        responses["pm list packages -d"] = AdbResult(1, "", "Unknown option: -d")
        responses["pm list packages"] = AdbResult(
            0,
            "\n".join(
                [
                    "package:com.miui.msa.global",
                    "package:com.suspicious.adapp",
                    "package:com.example.userapp",
                ]
            ),
            "",
        )
        runner = _FullMockAdbRunner(responses=responses)

        code_json, out_json, err_json = _run_cli(["apps", "--json"], runner=runner)
        self.assertEqual(code_json, 0)
        self.assertEqual(err_json, "")
        payload = json.loads(out_json)
        self.assertEqual(len(payload["unavailable"]), 2)
        self.assertIn("fallback sin -s/-3", payload["unavailable"][0])
        self.assertIn("pm list packages -d falló", payload["unavailable"][1])

        code_txt, out_txt, err_txt = _run_cli(["apps"], runner=runner)
        self.assertEqual(code_txt, 0)
        self.assertEqual(err_txt, "")
        self.assertIn("No disponible (unavailable):", out_txt)
        self.assertIn("fallback sin -s/-3", out_txt)
        self.assertIn("pm list packages -d falló", out_txt)

        # Filtered view with 0 matching disabled packages still surfaces fallback warning
        code_filt, out_filt, _ = _run_cli(
            ["apps", "--filter", "disabled"], runner=runner
        )
        self.assertEqual(code_filt, 0)
        self.assertIn("pm list packages -d falló", out_filt)

        data = run_full_inspection(runner, "SERIAL12345678")
        self.assertEqual(len(data["apps"]["unavailable"]), 2)
        self.assertIn("apps: Clasificación sistema/usuario no disponible (fallback sin -s/-3).", data["unavailable"])
        md = render_markdown_report(data)
        self.assertIn("fallback sin -s/-3", md)

    def test_run_full_inspection_degrades_on_probe_timeout_and_propagates_fatal(
        self,
    ) -> None:
        timeout_err = AdbError(
            "command_failed", "El comando ADB excedió el tiempo límite de 15.0s.", "Retry"
        )
        runner = _FullMockAdbRunner(
            raise_on_shell_command={
                "dumpsys battery": timeout_err,
                "appops query-op SYSTEM_ALERT_WINDOW allow": timeout_err,
                "find -H /sdcard -type f -size +50M": timeout_err,
                "top -n 1 -b": timeout_err,
                "dumpsys notification --noredact": timeout_err,
                "dumpsys notification": timeout_err,
            }
        )
        data = run_full_inspection(runner, "SERIAL12345678")
        self.assertIn("battery", data["device"]["unavailable"])
        self.assertTrue(data["permissions"]["unavailable"])
        self.assertTrue(data["storage"]["unavailable"])
        self.assertTrue(data["processes"]["unavailable"])
        self.assertTrue(data["ads"]["unavailable"])
        self.assertTrue(
            any("tiempo límite" in entry for entry in data["unavailable"])
        )

        for fatal_code in ("device_unauthorized", "no_device"):
            with self.subTest(fatal_code=fatal_code):
                fatal_runner = _FullMockAdbRunner(
                    raise_on_shell_command={
                        "dumpsys meminfo": AdbError(fatal_code, "Fatal", "Hint")
                    }
                )
                with self.assertRaises(AdbError) as ctx:
                    run_full_inspection(fatal_runner, "SERIAL12345678")
                self.assertEqual(ctx.exception.code, fatal_code)

    def test_render_markdown_report_sanitizes_direct_partial_dict_input(self) -> None:
        raw_data: dict[str, object] = {
            "serial": "FULLSERIAL998877",
            "device": {
                "model": "23100RN82L",
                "unavailable": {"battery": "Timeout en dispositivo FULLSERIAL998877"},
            },
            "storage": {
                "large_files": [
                    {"path": "/sdcard/DCIM/Camera/privado_123.jpg"}
                ]
            },
            "ads": {
                "findings": [
                    {
                        "origin": "App",
                        "package": "com.example.ad",
                        "evidence": [
                            "Cuenta test@ejemplo.com IMEI 356938035643809 serial FULLSERIAL998877"
                        ],
                        "confidence": "Media",
                        "recommended_action": "Revisar",
                        "risks": "Bajo",
                    }
                ]
            },
        }
        markdown = render_markdown_report(raw_data)
        self.assertIn("***8877", markdown)
        self.assertNotIn("FULLSERIAL998877", markdown)
        self.assertIn("Timeout en dispositivo ***8877", markdown)
        self.assertIn("serial ***8877", markdown)
        self.assertIn("/sdcard/DCIM/Camera/<archivo-oculto>.jpg", markdown)
        self.assertNotIn("privado_123.jpg", markdown)
        self.assertNotIn("test@ejemplo.com", markdown)
        self.assertNotIn("356938035643809", markdown)

    def test_save_report_sanitizes_device_label_and_avoids_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            nested = Path(tmpdir) / "nested" / "reports"
            p1 = save_report("# Reporte 1", nested, "../../23100RN82L / ***5678")
            p2 = save_report("# Reporte 2", nested, "../../23100RN82L / ***5678")

            self.assertTrue(p1.exists())
            self.assertTrue(p2.exists())
            self.assertNotEqual(p1, p2)
            self.assertEqual(p1.parent, nested)
            self.assertNotIn("..", p1.name)
            self.assertEqual(p1.read_text(encoding="utf-8"), "# Reporte 1")
            self.assertEqual(p2.read_text(encoding="utf-8"), "# Reporte 2")

    def test_module_entrypoint_and_repository_files(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        self.assertTrue((repo_root / "reports" / ".gitkeep").exists())
        self.assertTrue((repo_root / "logs" / ".gitkeep").exists())

        agents_md = repo_root / "AGENTS.md"
        self.assertTrue(agents_md.exists())
        agents_text = agents_md.read_text(encoding="utf-8")
        self.assertIn("--include-sensitive", agents_text)
        self.assertIn("redmi-ai", agents_text)
        self.assertIn("TTY", agents_text)

        proc = subprocess.run(
            [sys.executable, "-m", "redmi_ai", "--help"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("status", proc.stdout)
        self.assertIn("report", proc.stdout)


if __name__ == "__main__":
    unittest.main()
