import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult
from redmi_ai.cli import main
from redmi_ai.commands.applications import (
    disable_app,
    enable_app,
    revoke_permission,
    run_cli_controlled_action,
)
from redmi_ai.security.audit import AuditLogger


class _FakeTtyStringIO(io.StringIO):
    """StringIO subclass simulating an interactive TTY stdin stream."""

    def isatty(self) -> bool:
        return True


class _ControlledMockAdbRunner:
    """In-memory mock AdbRunner supporting sequential per-command responses."""

    def __init__(
        self,
        responses: dict[str, AdbResult | list[AdbResult]] | None = None,
        serial: str = "SERIAL12345678",
        raise_on_resolve: AdbError | None = None,
        raise_on_shell_command: dict[str, AdbError] | None = None,
    ) -> None:
        self.responses = responses if responses is not None else {}
        self.serial = serial
        self.raise_on_resolve = raise_on_resolve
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
        return [AdbDevice(serial=self.serial, state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        self.resolved_requests.append(requested)
        if self.raise_on_resolve is not None:
            raise self.raise_on_resolve
        return requested or self.serial


def _dumpsys_package_output(
    package: str,
    *,
    enabled_code: int = 0,
    granted_perms: tuple[str, ...] = (),
    denied_perms: tuple[str, ...] = (),
) -> str:
    lines = [
        "Packages:",
        f"  Package [{package}] (abc123):",
        "    versionName=1.0.0",
        "    firstInstallTime=2026-01-01 00:00:00",
        "    installerPackageName=com.android.vending",
        f"    User 0: ceDataInode=100 installed=true enabled={enabled_code}",
    ]
    if granted_perms or denied_perms:
        lines.append("      runtime permissions:")
        for perm in granted_perms:
            lines.append(f"        {perm}: granted=true, flags=[ USER_SET ]")
        for perm in denied_perms:
            lines.append(f"        {perm}: granted=false, flags=[ USER_SET ]")
        lines.append("    requested permissions:")
        for perm in (*granted_perms, *denied_perms):
            lines.append(f"      {perm}")
    return "\n".join(lines) + "\n"


def _read_audit_entries(log_dir: Path) -> list[dict[str, object]]:
    log_file = log_dir / "operations.jsonl"
    if not log_file.exists():
        return []
    return [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _run_cli(
    argv: list[str],
    *,
    runner: _ControlledMockAdbRunner,
    stdin_stream: io.StringIO,
) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stdin", stdin_stream),
        contextlib.redirect_stdout(stdout_buf),
        contextlib.redirect_stderr(stderr_buf),
    ):
        code = main(argv, runner=runner)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestControlledApplications(unittest.TestCase):
    def test_disable_app_blocks_protected_system_package_without_calling_adb(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner()
            stdout_buf = io.StringIO()

            for pkg in (
                "com.android.systemui",
                "android",
                "com.miui.securitycenter",
                "com.xiaomi.finddevice",
            ):
                with self.subTest(pkg=pkg):
                    result = disable_app(
                        runner,
                        "SERIAL12345678",
                        pkg,
                        "Prueba de protección",
                        audit,
                        stdin=_FakeTtyStringIO("SI\n"),
                        stdout=stdout_buf,
                    )
                    self.assertEqual(result["status"], "blocked_by_policy")
                    self.assertEqual(runner.calls, [])
                    self.assertEqual(stdout_buf.getvalue(), "")

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 4)
            self.assertTrue(
                all(entry["status"] == "blocked_by_policy" for entry in entries)
            )
            self.assertTrue(all(entry["previous_state"] is None for entry in entries))
            self.assertTrue(all(entry["rollback_command"] is None for entry in entries))

    def test_rejects_invalid_and_injection_package_or_permission_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner()

            for bad_pkg in ("", "com.example.app; rm -rf /", "com.example.app\nid", "../etc"):
                with self.subTest(bad_pkg=bad_pkg):
                    res_disable = disable_app(
                        runner,
                        "SERIAL12345678",
                        bad_pkg,
                        "Motivo",
                        audit,
                        stdin=_FakeTtyStringIO("SI\n"),
                        stdout=io.StringIO(),
                    )
                    res_enable = enable_app(
                        runner,
                        "SERIAL12345678",
                        bad_pkg,
                        "Motivo",
                        audit,
                        stdin=_FakeTtyStringIO("SI\n"),
                        stdout=io.StringIO(),
                    )
                    self.assertEqual(res_disable["status"], "blocked_by_policy")
                    self.assertEqual(res_enable["status"], "blocked_by_policy")

            for bad_perm in (
                "",
                "CAMERA",
                "android.permission.CAMERA; id",
                "android.permission.CAMERA\n",
                "android..permission.CAMERA",
            ):
                with self.subTest(bad_perm=bad_perm):
                    res_perm = revoke_permission(
                        runner,
                        "SERIAL12345678",
                        "com.example.app",
                        bad_perm,
                        "Motivo",
                        audit,
                        stdin=_FakeTtyStringIO("SI\n"),
                        stdout=io.StringIO(),
                    )
                    self.assertEqual(res_perm["status"], "blocked_by_policy")

            self.assertEqual(runner.calls, [])

    def test_revoke_permission_rejects_none_permission(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner()
            stdout_buf = io.StringIO()

            res_direct = revoke_permission(
                runner,
                "SERIAL12345678",
                "com.example.app",
                None,  # type: ignore[arg-type]
                "Motivo",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=stdout_buf,
            )
            res_cli = run_cli_controlled_action(
                runner,
                None,
                action="revoke_permission",
                package="com.example.app",
                permission=None,
                reason="Motivo",
                audit=audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=stdout_buf,
            )
            res_protected = run_cli_controlled_action(
                runner,
                None,
                action="revoke_permission",
                package="com.android.systemui",
                permission=None,
                reason="Motivo",
                audit=audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=stdout_buf,
            )

            for res in (res_direct, res_cli, res_protected):
                self.assertEqual(res["status"], "blocked_by_policy")
                self.assertEqual(res["command"], "")
                self.assertIsNone(res["rollback_command"])

            self.assertEqual(runner.calls, [])
            self.assertEqual(runner.resolved_requests, [])
            self.assertEqual(stdout_buf.getvalue(), "")
            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 3)
            self.assertTrue(all(e["status"] == "blocked_by_policy" for e in entries))

    def test_actions_refuse_non_tty_execution_before_adb(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner()

            out1 = io.StringIO()
            res1 = disable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Desactivar ads",
                audit,
                stdin=io.StringIO("SI\n"),
                stdout=out1,
            )
            out2 = io.StringIO()
            res2 = enable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Reactivar app",
                audit,
                stdin=io.StringIO("CONFIRMAR\n"),
                stdout=out2,
            )
            out3 = io.StringIO()
            res3 = revoke_permission(
                runner,
                "SERIAL12345678",
                "com.suspicious.adapp",
                "android.permission.CAMERA",
                "Privacidad",
                audit,
                stdin=io.StringIO("SI\n"),
                stdout=out3,
            )

            for res, out in ((res1, out1), (res2, out2), (res3, out3)):
                self.assertEqual(res["status"], "aborted_non_interactive")
                self.assertIn("tty", out.getvalue().lower())

            self.assertEqual(runner.calls, [])
            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 3)
            self.assertTrue(
                all(entry["status"] == "aborted_non_interactive" for entry in entries)
            )

    def test_cancelled_when_human_declines_in_tty(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner()
            out = io.StringIO()

            res = disable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Desactivar anuncios del sistema",
                audit,
                stdin=_FakeTtyStringIO("no\n"),
                stdout=out,
            )

            self.assertEqual(res["status"], "cancelled")
            self.assertEqual(runner.calls, [])
            prompt_text = out.getvalue()
            self.assertIn("disable", prompt_text)
            self.assertIn("com.miui.msa.global", prompt_text)
            self.assertIn("Desactivar anuncios del sistema", prompt_text)
            self.assertIn("pm enable com.miui.msa.global", prompt_text)

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["status"], "cancelled")

    def test_disable_app_executes_and_logs_rollback_when_human_confirms(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=0
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=3
                            ),
                            "",
                        ),
                    ],
                    "pm disable-user --user 0 com.miui.msa.global": AdbResult(
                        0,
                        "Package com.miui.msa.global new state: disabled-user\n",
                        "",
                    ),
                }
            )
            out = io.StringIO()

            res = disable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Deshabilitar servicio MSA de anuncios",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=out,
            )

            self.assertEqual(res["status"], "executed")
            self.assertTrue(res["verified"])
            self.assertEqual(res["rollback_command"], "pm enable com.miui.msa.global")
            self.assertEqual(res["previous_state"]["enabled"], True)
            self.assertEqual(res["current_state"]["enabled"], False)

            executed_cmds = [cmd for cmd, _ in runner.calls]
            self.assertIn("pm disable-user --user 0 com.miui.msa.global", executed_cmds)
            self.assertFalse(any("pm uninstall" in cmd for cmd in executed_cmds))

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["event_type"], "disable")
            self.assertEqual(entries[0]["target"], "com.miui.msa.global")
            self.assertEqual(
                entries[0]["command"], "pm disable-user --user 0 com.miui.msa.global"
            )
            self.assertEqual(entries[0]["status"], "executed")
            self.assertEqual(entries[0]["previous_state"]["enabled"], True)
            self.assertEqual(
                entries[0]["rollback_command"], "pm enable com.miui.msa.global"
            )

    def test_disable_app_falls_back_to_pm_list_disabled_when_dumpsys_unavailable(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": AdbResult(
                        1, "", "Permission Denial"
                    ),
                    "pm list packages -d": [
                        AdbResult(0, "", ""),
                        AdbResult(0, "package:com.miui.msa.global\n", ""),
                    ],
                    "pm disable-user --user 0 com.miui.msa.global": AdbResult(
                        0,
                        "Package com.miui.msa.global new state: disabled-user\n",
                        "",
                    ),
                }
            )
            res = disable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Fallback state check",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=io.StringIO(),
            )
            self.assertEqual(res["status"], "executed")
            self.assertTrue(res["verified"])
            self.assertEqual(res["previous_state"]["enabled"], True)
            self.assertEqual(res["current_state"]["enabled"], False)

    def test_enable_app_executes_and_logs_disable_rollback_when_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=3
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=0
                            ),
                            "",
                        ),
                    ],
                    "pm enable com.miui.msa.global": AdbResult(
                        0, "Package com.miui.msa.global new state: enabled\n", ""
                    ),
                }
            )

            res = enable_app(
                runner,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Restaurar paquete",
                audit,
                stdin=_FakeTtyStringIO("CONFIRMAR\n"),
                stdout=io.StringIO(),
            )

            self.assertEqual(res["status"], "executed")
            self.assertTrue(res["verified"])
            self.assertEqual(
                res["rollback_command"], "pm disable-user --user 0 com.miui.msa.global"
            )
            self.assertEqual(res["previous_state"]["enabled"], False)
            self.assertEqual(res["current_state"]["enabled"], True)

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["event_type"], "enable")
            self.assertEqual(entries[0]["command"], "pm enable com.miui.msa.global")
            self.assertEqual(entries[0]["status"], "executed")
            self.assertEqual(
                entries[0]["rollback_command"],
                "pm disable-user --user 0 com.miui.msa.global",
            )

    def test_revoke_permission_executes_when_confirmed_and_logs_grant_rollback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)
            runner = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.suspicious.adapp": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.suspicious.adapp",
                                enabled_code=0,
                                granted_perms=("android.permission.CAMERA",),
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.suspicious.adapp",
                                enabled_code=0,
                                denied_perms=("android.permission.CAMERA",),
                            ),
                            "",
                        ),
                    ],
                    "pm revoke com.suspicious.adapp android.permission.CAMERA": AdbResult(
                        0, "", ""
                    ),
                }
            )
            out = io.StringIO()

            res = revoke_permission(
                runner,
                "SERIAL12345678",
                "com.suspicious.adapp",
                "android.permission.CAMERA",
                "Revocar permiso innecesario de cámara",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=out,
            )

            self.assertEqual(res["status"], "executed")
            self.assertTrue(res["verified"])
            self.assertEqual(
                res["rollback_command"],
                "pm grant com.suspicious.adapp android.permission.CAMERA",
            )
            self.assertEqual(res["previous_state"]["granted"], True)
            self.assertEqual(res["current_state"]["granted"], False)

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["event_type"], "revoke_permission")
            self.assertEqual(
                entries[0]["command"],
                "pm revoke com.suspicious.adapp android.permission.CAMERA",
            )
            self.assertEqual(entries[0]["status"], "executed")
            self.assertEqual(entries[0]["previous_state"]["granted"], True)
            self.assertEqual(
                entries[0]["rollback_command"],
                "pm grant com.suspicious.adapp android.permission.CAMERA",
            )

    def test_failed_command_or_unmet_verification_logs_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "logs"
            audit = AuditLogger(log_dir)

            # Case 1: ADB returns non-zero failure
            runner_err = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": AdbResult(
                        0,
                        _dumpsys_package_output("com.miui.msa.global", enabled_code=0),
                        "",
                    ),
                    "pm disable-user --user 0 com.miui.msa.global": AdbResult(
                        1, "", "SecurityException: Shell cannot change component state"
                    ),
                }
            )
            res_err = disable_app(
                runner_err,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Fallo simulado",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=io.StringIO(),
            )
            self.assertEqual(res_err["status"], "failed")
            self.assertFalse(res_err["verified"])

            # Case 2: pm command exits 0 but verification shows state did not change
            runner_unverified = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.suspicious.adapp": AdbResult(
                        0,
                        _dumpsys_package_output(
                            "com.suspicious.adapp",
                            enabled_code=0,
                            granted_perms=("android.permission.CAMERA",),
                        ),
                        "",
                    ),
                    "pm revoke com.suspicious.adapp android.permission.CAMERA": AdbResult(
                        0, "", ""
                    ),
                }
            )
            res_unverified = revoke_permission(
                runner_unverified,
                "SERIAL12345678",
                "com.suspicious.adapp",
                "android.permission.CAMERA",
                "Permiso sigue activo",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=io.StringIO(),
            )
            self.assertEqual(res_unverified["status"], "failed")
            self.assertFalse(res_unverified["verified"])

            # Case 3: AdbError raised mid-execution
            runner_exc = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": AdbResult(
                        0,
                        _dumpsys_package_output("com.miui.msa.global", enabled_code=0),
                        "",
                    ),
                },
                raise_on_shell_command={
                    "pm disable-user --user 0 com.miui.msa.global": AdbError(
                        code="command_failed",
                        message="Timeout ADB",
                        hint="Reconecta el cable",
                    )
                },
            )
            res_exc = disable_app(
                runner_exc,
                "SERIAL12345678",
                "com.miui.msa.global",
                "Timeout simulado",
                audit,
                stdin=_FakeTtyStringIO("SI\n"),
                stdout=io.StringIO(),
            )
            self.assertEqual(res_exc["status"], "failed")
            self.assertFalse(res_exc["verified"])

            entries = _read_audit_entries(log_dir)
            self.assertEqual(len(entries), 3)
            self.assertTrue(all(entry["status"] == "failed" for entry in entries))

    def test_cli_aborts_non_interactive_and_protected_before_resolving_serial(
        self,
    ) -> None:
        disconnected_err = AdbError(
            code="no_device",
            message="No se detectó ningún dispositivo.",
            hint="Conecta el teléfono.",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_dir = Path(tmpdir) / "logs"

            # Non-TTY with allowed package and disconnected runner -> aborts BEFORE resolve_serial
            runner_non_tty = _ControlledMockAdbRunner(raise_on_resolve=disconnected_err)
            code, out, err = _run_cli(
                [
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner_non_tty,
                stdin_stream=io.StringIO("SI\n"),
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(runner_non_tty.resolved_requests, [])
            self.assertEqual(runner_non_tty.calls, [])
            self.assertIn("tty", (out + err).lower())

            # Protected package with TTY and disconnected runner -> blocks BEFORE resolve_serial
            runner_protected = _ControlledMockAdbRunner(raise_on_resolve=disconnected_err)
            code2, out2, err2 = _run_cli(
                [
                    "app",
                    "disable",
                    "com.android.systemui",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner_protected,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertNotEqual(code2, 0)
            self.assertEqual(runner_protected.resolved_requests, [])
            self.assertEqual(runner_protected.calls, [])
            self.assertNotIn("No se detectó ningún dispositivo", err2)

            # Invalid permission with TTY and disconnected runner -> blocks BEFORE resolve_serial
            runner_bad_perm = _ControlledMockAdbRunner(raise_on_resolve=disconnected_err)
            code3, out3, err3 = _run_cli(
                [
                    "permission",
                    "revoke",
                    "com.example.app",
                    "bad;perm",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner_bad_perm,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertNotEqual(code3, 0)
            self.assertEqual(runner_bad_perm.resolved_requests, [])
            self.assertEqual(runner_bad_perm.calls, [])

            entries = _read_audit_entries(logs_dir)
            self.assertEqual(
                [entry["status"] for entry in entries],
                ["aborted_non_interactive", "blocked_by_policy", "blocked_by_policy"],
            )

    def test_cli_executes_controlled_subcommands_with_tty_and_json_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_dir = Path(tmpdir) / "logs"

            # 1. app disable --json
            runner_disable = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=0
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=3
                            ),
                            "",
                        ),
                    ],
                    "pm disable-user --user 0 com.miui.msa.global": AdbResult(
                        0,
                        "Package com.miui.msa.global new state: disabled-user\n",
                        "",
                    ),
                }
            )
            code, out, err = _run_cli(
                [
                    "--serial",
                    "SERIAL12345678",
                    "--json",
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--reason",
                    "Anuncios del sistema",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner_disable,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["status"], "executed")
            self.assertEqual(payload["serial"], "***5678")
            self.assertEqual(payload["rollback_command"], "pm enable com.miui.msa.global")
            self.assertIn("Confirmación requerida", err)

            # 2. app enable (text mode, global flags after subcommand)
            runner_enable = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=3
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.miui.msa.global", enabled_code=0
                            ),
                            "",
                        ),
                    ],
                    "pm enable com.miui.msa.global": AdbResult(
                        0, "Package com.miui.msa.global new state: enabled\n", ""
                    ),
                }
            )
            code2, out2, err2 = _run_cli(
                [
                    "app",
                    "enable",
                    "com.miui.msa.global",
                    "--logs-dir",
                    str(logs_dir),
                    "--serial",
                    "SERIAL12345678",
                ],
                runner=runner_enable,
                stdin_stream=_FakeTtyStringIO("CONFIRMAR\n"),
            )
            self.assertEqual(code2, 0)
            self.assertEqual(err2, "")
            self.assertIn("Solicitud manual del usuario", out2)
            self.assertIn("pm disable-user --user 0 com.miui.msa.global", out2)

            # 3. permission revoke --json
            runner_perm = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.suspicious.adapp": [
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.suspicious.adapp",
                                enabled_code=0,
                                granted_perms=("android.permission.CAMERA",),
                            ),
                            "",
                        ),
                        AdbResult(
                            0,
                            _dumpsys_package_output(
                                "com.suspicious.adapp",
                                enabled_code=0,
                                denied_perms=("android.permission.CAMERA",),
                            ),
                            "",
                        ),
                    ],
                    "pm revoke com.suspicious.adapp android.permission.CAMERA": AdbResult(
                        0, "", ""
                    ),
                }
            )
            code3, out3, _ = _run_cli(
                [
                    "permission",
                    "revoke",
                    "com.suspicious.adapp",
                    "android.permission.CAMERA",
                    "--logs-dir",
                    str(logs_dir),
                    "--json",
                ],
                runner=runner_perm,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertEqual(code3, 0)
            payload3 = json.loads(out3)
            self.assertEqual(payload3["status"], "executed")
            self.assertEqual(
                payload3["rollback_command"],
                "pm grant com.suspicious.adapp android.permission.CAMERA",
            )

            # 4. Cancelled in CLI returns non-zero
            runner_cancel = _ControlledMockAdbRunner()
            code4, out4, _ = _run_cli(
                [
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner_cancel,
                stdin_stream=_FakeTtyStringIO("no\n"),
            )
            self.assertNotEqual(code4, 0)
            self.assertEqual(runner_cancel.calls, [])
            self.assertIn("cancel", out4.lower())

            # 5. Missing subcommand action under app / permission returns exit 2
            for incomplete in (["app"], ["permission"]):
                with self.subTest(incomplete=incomplete):
                    code_inc, _, err_inc = _run_cli(
                        incomplete,
                        runner=_ControlledMockAdbRunner(),
                        stdin_stream=io.StringIO(""),
                    )
                    self.assertEqual(code_inc, 2)
                    self.assertNotIn("Traceback", err_inc)

    def test_subprocess_cli_refuses_non_tty_stdin_without_adb(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_dir = Path(tmpdir) / "logs"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "redmi_ai",
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--logs-dir",
                    str(logs_dir),
                ],
                cwd=repo_root,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("tty", (proc.stdout + proc.stderr).lower())
            self.assertNotIn("Traceback", proc.stderr)
            entries = _read_audit_entries(logs_dir)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["status"], "aborted_non_interactive")

    def test_cli_json_stays_valid_on_blocked_non_interactive_and_cancelled(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_dir = Path(tmpdir) / "logs"

            # blocked_by_policy --json
            code1, out1, _ = _run_cli(
                [
                    "app",
                    "disable",
                    "com.android.systemui",
                    "--json",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=_ControlledMockAdbRunner(),
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertNotEqual(code1, 0)
            self.assertEqual(json.loads(out1)["status"], "blocked_by_policy")

            # aborted_non_interactive --json
            code2, out2, err2 = _run_cli(
                [
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--json",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=_ControlledMockAdbRunner(),
                stdin_stream=io.StringIO("SI\n"),
            )
            self.assertNotEqual(code2, 0)
            self.assertEqual(json.loads(out2)["status"], "aborted_non_interactive")
            self.assertIn("tty", err2.lower())

            # cancelled --json
            code3, out3, err3 = _run_cli(
                [
                    "permission",
                    "revoke",
                    "com.suspicious.adapp",
                    "android.permission.CAMERA",
                    "--json",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=_ControlledMockAdbRunner(),
                stdin_stream=_FakeTtyStringIO("no\n"),
            )
            self.assertNotEqual(code3, 0)
            self.assertEqual(json.loads(out3)["status"], "cancelled")
            self.assertIn("Confirmación requerida", err3)

    def test_cli_text_failed_post_write_verification_prints_rollback_and_audit_log_to_stderr(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_dir = Path(tmpdir) / "logs"
            # Case 1: pm disable-user exits 0, but post-write verification shows still enabled
            runner = _ControlledMockAdbRunner(
                responses={
                    "dumpsys package com.miui.msa.global": AdbResult(
                        0,
                        _dumpsys_package_output("com.miui.msa.global", enabled_code=0),
                        "",
                    ),
                    "pm disable-user --user 0 com.miui.msa.global": AdbResult(
                        0, "", ""
                    ),
                }
            )
            code, out, err = _run_cli(
                [
                    "app",
                    "disable",
                    "com.miui.msa.global",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertNotEqual(code, 0)
            self.assertIn("Error al ejecutar acción controlada:", err)
            self.assertIn("pm enable com.miui.msa.global", err)
            self.assertIn(str(logs_dir / "operations.jsonl"), err)
            self.assertNotIn("pm enable com.miui.msa.global", out.splitlines()[-1] if out else "")

            # Case 2: permission revoke exits 0, post-write dumpsys raises AdbError
            call_count = {"n": 0}

            class _PostWriteErrorRunner(_ControlledMockAdbRunner):
                def shell(
                    self, command: str, serial: str | None = None, timeout: float = 15.0
                ) -> AdbResult:
                    if command == "dumpsys package com.suspicious.adapp":
                        call_count["n"] += 1
                        if call_count["n"] == 1:
                            return AdbResult(
                                0,
                                _dumpsys_package_output(
                                    "com.suspicious.adapp",
                                    enabled_code=0,
                                    granted_perms=("android.permission.CAMERA",),
                                ),
                                "",
                            )
                        raise AdbError("command_failed", "Timeout post-write", "Retry")
                    return super().shell(command, serial=serial, timeout=timeout)

            runner2 = _PostWriteErrorRunner(
                responses={
                    "pm revoke com.suspicious.adapp android.permission.CAMERA": AdbResult(
                        0, "", ""
                    ),
                }
            )
            code2, _, err2 = _run_cli(
                [
                    "permission",
                    "revoke",
                    "com.suspicious.adapp",
                    "android.permission.CAMERA",
                    "--logs-dir",
                    str(logs_dir),
                ],
                runner=runner2,
                stdin_stream=_FakeTtyStringIO("SI\n"),
            )
            self.assertNotEqual(code2, 0)
            self.assertIn("Error al ejecutar acción controlada:", err2)
            self.assertIn(
                "pm grant com.suspicious.adapp android.permission.CAMERA", err2
            )
            self.assertIn(str(logs_dir / "operations.jsonl"), err2)


if __name__ == "__main__":
    unittest.main()
