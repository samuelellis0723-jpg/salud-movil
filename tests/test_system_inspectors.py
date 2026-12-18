import unittest

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult
from redmi_ai.android.permissions import PermissionAudit, inspect_permissions
from redmi_ai.android.processes import ProcessReport, inspect_processes
from redmi_ai.android.storage import StorageReport, inspect_storage


class _FakeAdbRunner:
    """In-memory mock AdbRunner for permissions, storage, and process tests."""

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


class TestInspectPermissions(unittest.TestCase):
    def test_inspect_permissions_finds_overlay_and_accessibility(self) -> None:
        runner = _FakeAdbRunner(
            responses={
                "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "com.example.adoverlay",
                            "com.miui.securitycenter",
                            "com.example.adoverlay",
                        ]
                    ),
                    stderr="",
                ),
                "settings get secure enabled_accessibility_services": AdbResult(
                    returncode=0,
                    stdout=(
                        "com.example.helper/.ClickService:"
                        "com.other.tool/com.other.tool.AccessSvc\n"
                    ),
                    stderr="",
                ),
            }
        )

        audit = inspect_permissions(runner, "SERIAL12345678")

        self.assertIsInstance(audit, PermissionAudit)
        self.assertEqual(
            audit.overlay_packages,
            ["com.example.adoverlay", "com.miui.securitycenter"],
        )
        self.assertEqual(
            audit.accessibility_services,
            [
                "com.example.helper/.ClickService",
                "com.other.tool/com.other.tool.AccessSvc",
            ],
        )
        self.assertEqual(audit.sensitive_grants, {})
        self.assertEqual(audit.unavailable, [])

    def test_inspect_permissions_handles_null_and_empty_accessibility(self) -> None:
        for raw_val in ("null\n", "null", "", "   \n"):
            with self.subTest(raw_val=raw_val):
                runner = _FakeAdbRunner(
                    responses={
                        "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(
                            0, "", ""
                        ),
                        "settings get secure enabled_accessibility_services": AdbResult(
                            0, raw_val, ""
                        ),
                    }
                )
                audit = inspect_permissions(runner, "SERIAL12345678")
                self.assertEqual(audit.accessibility_services, [])
                self.assertEqual(audit.unavailable, [])

    def test_inspect_permissions_collects_sensitive_grants_for_packages(self) -> None:
        dumpsys_greedy = "\n".join(
            [
                "Packages:",
                "  Package [com.example.greedy] (1234abc):",
                "    User 0: installed=true enabled=0",
                "      runtime permissions:",
                "        android.permission.CAMERA: granted=true",
                "        android.permission.RECORD_AUDIO: granted=true",
                "        android.permission.ACCESS_FINE_LOCATION: granted=true",
                "        android.permission.READ_CONTACTS: granted=true",
                "        android.permission.READ_MEDIA_IMAGES: granted=true",
                "        android.permission.POST_NOTIFICATIONS: granted=true",
                "        android.permission.CALL_PHONE: granted=false",
                "    install permissions:",
                "      android.permission.RECEIVE_BOOT_COMPLETED: granted=true",
                "      android.permission.INTERNET: granted=true",
            ]
        )
        dumpsys_clean = "\n".join(
            [
                "Packages:",
                "  Package [com.example.clean] (5678def):",
                "    User 0: installed=true enabled=0",
                "    install permissions:",
                "      android.permission.INTERNET: granted=true",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(0, "", ""),
                "settings get secure enabled_accessibility_services": AdbResult(
                    0, "null\n", ""
                ),
                "dumpsys package com.example.greedy": AdbResult(0, dumpsys_greedy, ""),
                "dumpsys package com.example.clean": AdbResult(0, dumpsys_clean, ""),
            }
        )

        audit = inspect_permissions(
            runner,
            "SERIAL12345678",
            packages=["com.example.greedy", "com.example.clean"],
        )

        self.assertEqual(
            set(audit.sensitive_grants.get("com.example.greedy", [])),
            {
                "camera",
                "microphone",
                "location",
                "contacts",
                "storage",
                "notifications",
                "background",
            },
        )
        self.assertEqual(audit.sensitive_grants.get("com.example.clean", []), [])
        self.assertEqual(audit.unavailable, [])

    def test_inspect_permissions_validates_package_names_before_dumpsys(self) -> None:
        runner = _FakeAdbRunner(responses={})
        for bad_pkg in ("", "com.bad;id", "../etc/passwd", "123.bad"):
            with self.subTest(bad_pkg=bad_pkg):
                with self.assertRaises(ValueError):
                    inspect_permissions(runner, "SERIAL12345678", packages=[bad_pkg])
        self.assertEqual(runner.calls, [])

    def test_inspect_permissions_records_unavailable_on_failures(self) -> None:
        runner = _FakeAdbRunner(
            responses={
                "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="SecurityException: permission denied",
                ),
                "settings get secure enabled_accessibility_services": AdbResult(
                    returncode=0,
                    stdout="Permission Denial: can't access settings",
                    stderr="",
                ),
                "dumpsys package com.missing.app": AdbResult(
                    returncode=0,
                    stdout="Unable to find package: com.missing.app",
                    stderr="",
                ),
            }
        )

        audit = inspect_permissions(
            runner, "SERIAL12345678", packages=["com.missing.app"]
        )
        self.assertEqual(audit.overlay_packages, [])
        self.assertEqual(audit.accessibility_services, [])
        self.assertEqual(audit.sensitive_grants, {})
        self.assertEqual(len(audit.unavailable), 3)

    def test_inspect_permissions_parses_pkg_status_lines_and_ignores_bare_status_words(
        self,
    ) -> None:
        runner = _FakeAdbRunner(
            responses={
                "appops query-op SYSTEM_ALERT_WINDOW allow": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "com.example.overlay: allow",
                            "package:com.example.prefixed: allow",
                            "10234: com.example.uidprefixed",
                            "android: allow",
                            "allow",
                            "nothing",
                            "Error: unexpected status",
                        ]
                    ),
                    stderr="",
                ),
                "settings get secure enabled_accessibility_services": AdbResult(
                    0, "null\n", ""
                ),
            }
        )
        audit = inspect_permissions(runner, "SERIAL12345678")
        self.assertEqual(
            audit.overlay_packages,
            [
                "com.example.overlay",
                "com.example.prefixed",
                "com.example.uidprefixed",
                "android",
            ],
        )
        self.assertEqual(audit.unavailable, [])

    def test_inspect_permissions_degrades_on_command_failed_and_propagates_fatal(
        self,
    ) -> None:
        timeout_err = AdbError("command_failed", "Timeout appops", "Reintenta")
        runner = _FakeAdbRunner(
            responses={
                "settings get secure enabled_accessibility_services": AdbResult(
                    0, "com.example.helper/.Svc\n", ""
                ),
            },
            raise_on_shell_command={
                "appops query-op SYSTEM_ALERT_WINDOW allow": timeout_err,
                "dumpsys package com.example.app": timeout_err,
            },
        )
        audit = inspect_permissions(
            runner, "SERIAL12345678", packages=["com.example.app"]
        )
        self.assertEqual(audit.overlay_packages, [])
        self.assertEqual(audit.accessibility_services, ["com.example.helper/.Svc"])
        self.assertEqual(len(audit.unavailable), 2)
        self.assertIn("Timeout appops", audit.unavailable[0])

        for fatal_code in ("device_unauthorized", "no_device"):
            with self.subTest(fatal_code=fatal_code):
                fatal_runner = _FakeAdbRunner(
                    raise_on_shell_command={
                        "appops query-op SYSTEM_ALERT_WINDOW allow": AdbError(
                            fatal_code, "Fatal", "Hint"
                        )
                    }
                )
                with self.assertRaises(AdbError) as ctx:
                    inspect_permissions(fatal_runner, "SERIAL12345678")
                self.assertEqual(ctx.exception.code, fatal_code)


class TestInspectStorage(unittest.TestCase):
    def test_inspect_storage_sanitizes_personal_large_files_by_default(self) -> None:
        df_output = "\n".join(
            [
                "Filesystem       1K-blocks     Used Available Use% Mounted on",
                "/dev/block/dm-52 114329600 45123456  69206144  40% /data",
                "/data/media      114329600 45123456  69206144  40% /storage/emulated",
            ]
        )
        du_output = "\n".join(
            [
                "1200000\t/sdcard/DCIM",
                "4500000\t/sdcard/Download",
                "320000\t/sdcard/Android",
                "980000\t/storage/emulated/0/WhatsApp/Media/secret_backup.zip",
            ]
        )
        find_output = "\n".join(
            [
                "/sdcard/DCIM/Camera/vacaciones_juan_2026.mp4",
                "/sdcard/Download/estado_cuenta_banco.pdf",
                "/storage/emulated/0/WhatsApp/Media/WhatsApp Video/video_privado.mp4",
                "/sdcard/Android/obb/com.game/main.100.obb",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "df -k /data /storage/emulated": AdbResult(0, df_output, ""),
                "du -sk /sdcard/*": AdbResult(0, du_output, ""),
                "find -H /sdcard -type f -size +50M": AdbResult(0, find_output, ""),
            }
        )

        report = inspect_storage(runner, "SERIAL12345678")
        self.assertIsInstance(report, StorageReport)
        self.assertEqual(len(report.partitions), 2)
        self.assertEqual(report.partitions[0]["mountpoint"], "/data")
        self.assertEqual(report.partitions[0]["use_percent"], 40)

        # Sorted descending by size_kb
        self.assertEqual(report.top_directories[0]["path"], "/sdcard/Download")
        self.assertEqual(report.top_directories[0]["size_kb"], 4500000)

        dir_paths = [entry["path"] for entry in report.top_directories]
        self.assertIn(
            "/storage/emulated/0/WhatsApp/Media/<archivo-oculto>.zip", dir_paths
        )
        self.assertNotIn(
            "/storage/emulated/0/WhatsApp/Media/secret_backup.zip", dir_paths
        )

        large_paths = [entry["path"] for entry in report.large_files]
        self.assertEqual(
            large_paths,
            [
                "/sdcard/DCIM/Camera/<archivo-oculto>.mp4",
                "/sdcard/Download/<archivo-oculto>.pdf",
                "/storage/emulated/0/WhatsApp/Media/WhatsApp Video/<archivo-oculto>.mp4",
                "/sdcard/Android/obb/com.game/main.100.obb",
            ],
        )
        self.assertEqual(report.unavailable, [])
        self.assertIn(
            ("find -H /sdcard -type f -size +50M", "SERIAL12345678"),
            runner.calls,
        )

        # When include_sensitive=True, original filenames are preserved
        sensitive_report = inspect_storage(
            runner, "SERIAL12345678", include_sensitive=True
        )
        sensitive_paths = [entry["path"] for entry in sensitive_report.large_files]
        self.assertIn("/sdcard/DCIM/Camera/vacaciones_juan_2026.mp4", sensitive_paths)
        self.assertIn("/sdcard/Download/estado_cuenta_banco.pdf", sensitive_paths)
        self.assertIn(
            "/storage/emulated/0/WhatsApp/Media/WhatsApp Video/video_privado.mp4",
            sensitive_paths,
        )

    def test_inspect_storage_handles_wrapped_df_and_partial_failures(self) -> None:
        df_output = "\n".join(
            [
                "Filesystem            1K-blocks     Used Available Use% Mounted on",
                "/dev/block/platform/soc/by-name/userdata",
                "                      114329600 45123456  69206144  40% /data",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "df -k /data /storage/emulated": AdbResult(0, df_output, ""),
                "du -sk /sdcard/*": AdbResult(
                    returncode=1,
                    stdout="512000\t/sdcard/Download\n",
                    stderr="du: /sdcard/Android/data: Permission denied",
                ),
                "find -H /sdcard -type f -size +100M": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="find: /sdcard: Permission denied",
                ),
            }
        )

        report = inspect_storage(runner, "SERIAL12345678", min_large_mb=100)
        self.assertEqual(len(report.partitions), 1)
        self.assertEqual(report.partitions[0]["mountpoint"], "/data")
        self.assertEqual(
            report.top_directories,
            [{"path": "/sdcard/Download", "size_kb": 512000, "size_mb": 500.0}],
        )
        self.assertEqual(report.large_files, [])
        self.assertEqual(len(report.unavailable), 2)

    def test_inspect_storage_validates_min_large_mb(self) -> None:
        runner = _FakeAdbRunner(responses={})
        for bad_mb in (0, -10, True):
            with self.subTest(bad_mb=bad_mb):
                with self.assertRaises(ValueError):
                    inspect_storage(runner, "SERIAL12345678", min_large_mb=bad_mb)  # type: ignore[arg-type]

    def test_inspect_storage_partial_failure_does_not_leak_personal_paths_in_unavailable(
        self,
    ) -> None:
        runner = _FakeAdbRunner(
            responses={
                "df -k /data /storage/emulated": AdbResult(
                    returncode=1,
                    stdout="/dev/block/dm-52 1000 500 500 50% /data\n",
                    stderr="df: /storage/emulated: Permission denied",
                ),
                "du -sk /sdcard/*": AdbResult(
                    returncode=1,
                    stdout="980000\t/sdcard/Download/secreto_personal.zip\n",
                    stderr="du: /sdcard/Android/data: Permission denied",
                ),
                "find -H /sdcard -type f -size +50M": AdbResult(
                    returncode=1,
                    stdout="/sdcard/DCIM/Camera/vacaciones_juan_2026.mp4\n",
                    stderr=(
                        "find: /sdcard/Android/data: Permission denied\n"
                        "find: /sdcard/Documents/contrato_confidencial.pdf: Permission denied"
                    ),
                ),
            }
        )

        report = inspect_storage(runner, "SERIAL12345678", include_sensitive=False)
        self.assertEqual(
            report.large_files,
            [{"path": "/sdcard/DCIM/Camera/<archivo-oculto>.mp4"}],
        )
        self.assertEqual(
            report.top_directories,
            [
                {
                    "path": "/sdcard/Download/<archivo-oculto>.zip",
                    "size_kb": 980000,
                    "size_mb": 957.0,
                }
            ],
        )
        self.assertEqual(len(report.unavailable), 3)
        joined_unavailable = "\n".join(report.unavailable)
        self.assertNotIn("vacaciones_juan_2026", joined_unavailable)
        self.assertNotIn("secreto_personal", joined_unavailable)
        self.assertNotIn("contrato_confidencial", joined_unavailable)
        self.assertIn("/sdcard/Documents/<archivo-oculto>.pdf", joined_unavailable)

    def test_inspect_storage_preserves_distinct_masked_large_files_with_same_extension(
        self,
    ) -> None:
        runner = _FakeAdbRunner(
            responses={
                "df -k /data /storage/emulated": AdbResult(0, "", ""),
                "du -sk /sdcard/*": AdbResult(0, "", ""),
                "find -H /sdcard -type f -size +50M": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "/sdcard/DCIM/Camera/vid1.mp4",
                            "/sdcard/DCIM/Camera/vid2.mp4",
                            "/sdcard/DCIM/Camera/vid1.mp4",
                        ]
                    ),
                    stderr="",
                ),
            }
        )

        report = inspect_storage(runner, "SERIAL12345678", include_sensitive=False)
        self.assertEqual(
            report.large_files,
            [
                {"path": "/sdcard/DCIM/Camera/<archivo-oculto>.mp4"},
                {"path": "/sdcard/DCIM/Camera/<archivo-oculto>.mp4"},
            ],
        )

    def test_inspect_storage_degrades_on_command_failed_with_sanitized_paths(
        self,
    ) -> None:
        runner = _FakeAdbRunner(
            responses={
                "df -k /data /storage/emulated": AdbResult(
                    0, "/dev/block/dm-52 1000 500 500 50% /data\n", ""
                ),
            },
            raise_on_shell_command={
                "du -sk /sdcard/*": AdbError(
                    "command_failed", "Timeout en du", "Reintentar"
                ),
                "find -H /sdcard -type f -size +50M": AdbError(
                    "command_failed",
                    "Timeout leyendo /sdcard/Download/secreto_privado.pdf",
                    "Reintentar",
                ),
            },
        )
        report = inspect_storage(runner, "SERIAL12345678", include_sensitive=False)
        self.assertEqual(len(report.partitions), 1)
        self.assertEqual(report.top_directories, [])
        self.assertEqual(report.large_files, [])
        self.assertEqual(len(report.unavailable), 2)
        joined = "\n".join(report.unavailable)
        self.assertNotIn("secreto_privado", joined)
        self.assertIn("/sdcard/Download/<archivo-oculto>.pdf", joined)

        fatal_runner = _FakeAdbRunner(
            raise_on_shell_command={
                "df -k /data /storage/emulated": AdbError(
                    "device_unauthorized", "No autorizado", "Aceptar"
                )
            }
        )
        with self.assertRaises(AdbError) as ctx:
            inspect_storage(fatal_runner, "SERIAL12345678")
        self.assertEqual(ctx.exception.code, "device_unauthorized")


class TestInspectProcesses(unittest.TestCase):
    def test_inspect_processes_parses_meminfo_and_top_gracefully(self) -> None:
        meminfo_output = "\n".join(
            [
                "Applications Memory Usage (in Kilobytes):",
                "Uptime: 123456 Realtime: 234567",
                "",
                "Total PSS by process:",
                "    245,678K: com.miui.home (pid 2345 / activities)",
                "    180,123K: system (pid 1456)",
                "     95,432K: com.whatsapp (pid 4567 / activities)",
                "     42,100K: com.miui.msa.global (pid 5678)",
                "",
                "Total PSS by OOM adjustment:",
                "    245,678K: Persistent",
            ]
        )
        top_output = "\n".join(
            [
                "Tasks: 312 total,   2 running, 310 sleeping,   0 stopped,   0 zombie",
                "  Mem:  3840000K total,  3650000K used,   190000K free",
                "400%cpu  45%user   0%nice  25%sys 320%idle",
                "  PID USER         PR  NI VIRT  RES  SHR S[%CPU] %MEM     TIME+ ARGS",
                " 2345 u0_a123      10 -10 1.4G 240M 120M S 18.5   6.2   1:23.45 com.miui.home",
                " 4567 u0_a234      20   0 1.1G 110M  80M R 12.0   2.8   0:45.10 com.whatsapp",
                " 1456 system       18  -2 2.2G 190M  95M S  4.3   4.9   5:12.00 system_server",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys meminfo": AdbResult(0, meminfo_output, ""),
                "top -n 1 -b": AdbResult(0, top_output, ""),
            }
        )

        report = inspect_processes(runner, "SERIAL12345678", limit=2)

        self.assertIsInstance(report, ProcessReport)
        self.assertEqual(len(report.top_memory), 2)
        self.assertEqual(report.top_memory[0]["process"], "com.miui.home")
        self.assertEqual(report.top_memory[0]["pss_kb"], 245678)
        self.assertEqual(report.top_memory[0]["pid"], 2345)
        self.assertEqual(report.top_memory[1]["process"], "system")
        self.assertEqual(report.top_memory[1]["pss_kb"], 180123)

        self.assertEqual(len(report.top_cpu), 2)
        self.assertEqual(report.top_cpu[0]["process"], "com.miui.home")
        self.assertEqual(report.top_cpu[0]["cpu_percent"], 18.5)
        self.assertEqual(report.top_cpu[0]["pid"], 2345)
        self.assertEqual(report.top_cpu[1]["process"], "com.whatsapp")
        self.assertEqual(report.top_cpu[1]["cpu_percent"], 12.0)

        self.assertEqual(report.unavailable, [])

    def test_inspect_processes_handles_partial_failure(self) -> None:
        top_output = "\n".join(
            [
                "  PID USER         PR  NI VIRT  RES  SHR S[%CPU] %MEM     TIME+ ARGS",
                " 4567 u0_a234      20   0 1.1G 110M  80M R 22.0   2.8   0:45.10 com.whatsapp",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys meminfo": AdbResult(
                    returncode=0,
                    stdout="Permission Denial: can't dump meminfo",
                    stderr="",
                ),
                "top -n 1 -b": AdbResult(0, top_output, ""),
            }
        )

        report = inspect_processes(runner, "SERIAL12345678")
        self.assertEqual(report.top_memory, [])
        self.assertEqual(len(report.top_cpu), 1)
        self.assertEqual(report.top_cpu[0]["process"], "com.whatsapp")
        self.assertEqual(len(report.unavailable), 1)
        self.assertIn("meminfo", report.unavailable[0].lower())

    def test_inspect_processes_validates_limit(self) -> None:
        runner = _FakeAdbRunner(responses={})
        for bad_limit in (0, -5, False):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    inspect_processes(runner, "SERIAL12345678", limit=bad_limit)  # type: ignore[arg-type]

    def test_inspect_processes_supports_legacy_top_columns_and_total_failure(
        self,
    ) -> None:
        legacy_top = "\n".join(
            [
                "User 12%, System 8%, IOW 0%, IRQ 0%",
                "  PID PR CPU% S  #THR     VSS     RSS PCY UID      Name",
                " 2200  0  14% R    45 120000K  65000K  fg u0_a88   com.example.legacy",
                " 1100  0   2% S   120 500000K 140000K  fg system   system_server",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys meminfo": AdbResult(1, "", "Can't find service: meminfo"),
                "top -n 1 -b": AdbResult(0, legacy_top, ""),
            }
        )
        report = inspect_processes(runner, "SERIAL12345678", limit=5)
        self.assertEqual(report.top_memory, [])
        self.assertEqual(len(report.top_cpu), 2)
        self.assertEqual(report.top_cpu[0]["process"], "com.example.legacy")
        self.assertEqual(report.top_cpu[0]["cpu_percent"], 14.0)
        self.assertEqual(report.top_cpu[0]["user"], "u0_a88")
        self.assertEqual(len(report.unavailable), 1)

        failing_runner = _FakeAdbRunner(
            responses={
                "dumpsys meminfo": AdbResult(1, "", "Permission denied"),
                "top -n 1 -b": AdbResult(1, "", "Permission denied"),
            }
        )
        failed_report = inspect_processes(failing_runner, "SERIAL12345678")
        self.assertEqual(failed_report.top_memory, [])
        self.assertEqual(failed_report.top_cpu, [])
        self.assertEqual(len(failed_report.unavailable), 2)

    def test_inspect_processes_supports_lowercase_kb_bracket_headers_and_command_failed(
        self,
    ) -> None:
        meminfo_lower = "\n".join(
            [
                "Total PSS by process:",
                "    120,000kb: com.example.lower (pid 3210)",
                "     50,000k: com.example.shortk (pid 4321)",
                "",
            ]
        )
        top_bracketed = "\n".join(
            [
                "  PID USER         PR  NI VIRT  RES  SHR S[CPU%] [%MEM] TIME+ ARGS",
                " 3210 u0_a10       20   0 1.0G 100M  50M R 16.5   4.2   0:10.00 com.example.lower",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys meminfo": AdbResult(0, meminfo_lower, ""),
                "top -n 1 -b": AdbResult(0, top_bracketed, ""),
            }
        )
        report = inspect_processes(runner, "SERIAL12345678", limit=5)
        self.assertEqual(len(report.top_memory), 2)
        self.assertEqual(report.top_memory[0]["process"], "com.example.lower")
        self.assertEqual(report.top_memory[1]["process"], "com.example.shortk")
        self.assertEqual(len(report.top_cpu), 1)
        self.assertEqual(report.top_cpu[0]["cpu_percent"], 16.5)
        self.assertEqual(report.top_cpu[0]["mem_percent"], 4.2)
        self.assertEqual(report.unavailable, [])

        timeout_runner = _FakeAdbRunner(
            responses={"top -n 1 -b": AdbResult(0, top_bracketed, "")},
            raise_on_shell_command={
                "dumpsys meminfo": AdbError("command_failed", "Timeout meminfo", "Retry")
            },
        )
        degraded = inspect_processes(timeout_runner, "SERIAL12345678")
        self.assertEqual(degraded.top_memory, [])
        self.assertEqual(len(degraded.top_cpu), 1)
        self.assertEqual(len(degraded.unavailable), 1)
        self.assertIn("Timeout meminfo", degraded.unavailable[0])

        fatal_runner = _FakeAdbRunner(
            raise_on_shell_command={
                "dumpsys meminfo": AdbError("no_device", "Sin dispositivo", "Conecta")
            }
        )
        with self.assertRaises(AdbError) as ctx:
            inspect_processes(fatal_runner, "SERIAL12345678")
        self.assertEqual(ctx.exception.code, "no_device")


if __name__ == "__main__":
    unittest.main()
