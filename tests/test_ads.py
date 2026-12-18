import time
import unittest
from datetime import datetime

from redmi_ai.android import (
    AdFinding,
    AdInvestigationReport,
    investigate_ads,
    watch_ad_activity,
)
from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult
from redmi_ai.android.ads import (
    AdFinding as AdsAdFinding,
    AdInvestigationReport as AdsAdInvestigationReport,
    investigate_ads as ads_investigate_ads,
    watch_ad_activity as ads_watch_ad_activity,
)
from redmi_ai.android.packages import PackageRecord
from redmi_ai.android.permissions import PermissionAudit


class _SequenceFakeAdbRunner:
    """In-memory mock AdbRunner supporting static or sequential command responses."""

    def __init__(
        self,
        responses: dict[str, AdbResult | list[AdbResult]] | None = None,
        raise_on_shell_command: dict[str, AdbError] | None = None,
    ) -> None:
        self.responses = responses if responses is not None else {}
        self.raise_on_shell_command = raise_on_shell_command or {}
        self.calls: list[tuple[str, str | None]] = []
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
        return [AdbDevice(serial="SERIAL12345678", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "SERIAL12345678"


def _assert_finding_complete(testcase: unittest.TestCase, finding: AdFinding) -> None:
    testcase.assertIsInstance(finding, AdFinding)
    testcase.assertTrue(finding.origin.strip())
    testcase.assertTrue(finding.package.strip())
    testcase.assertIsInstance(finding.evidence, list)
    testcase.assertTrue(finding.evidence)
    testcase.assertTrue(all(isinstance(item, str) and item.strip() for item in finding.evidence))
    testcase.assertIn(finding.confidence, {"Alta", "Media", "Baja"})
    testcase.assertTrue(finding.recommended_action.strip())
    testcase.assertTrue(finding.risks.strip())


def _report_text_blob(report: AdInvestigationReport) -> str:
    parts: list[str] = []
    for finding in report.findings:
        parts.extend(
            [
                finding.origin,
                finding.package,
                *finding.evidence,
                finding.confidence,
                finding.recommended_action,
                finding.risks,
            ]
        )
    parts.extend(report.system_ad_settings.keys())
    parts.extend(report.system_ad_settings.values())
    parts.extend(report.active_notification_packages.keys())
    parts.extend(report.unavailable)
    return "\n".join(parts)


class TestInvestigateAds(unittest.TestCase):
    def test_android_package_reexports_ads_symbols(self) -> None:
        self.assertIs(AdFinding, AdsAdFinding)
        self.assertIs(AdInvestigationReport, AdsAdInvestigationReport)
        self.assertIs(investigate_ads, ads_investigate_ads)
        self.assertIs(watch_ad_activity, ads_watch_ad_activity)

    def test_investigate_ads_correlates_signals_and_strips_notification_text(
        self,
    ) -> None:
        dumpsys_notif = "\n".join(
            [
                "Current Notification Manager state:",
                "  Snoozed notifications:",
                "    NotificationRecord(0x4444: pkg=com.snoozed.ignored user=UserHandle{0} id=9)",
                "  Notification List:",
                (
                    "    NotificationRecord(0x1111: pkg=com.suspicious.adapp "
                    "user=UserHandle{0} id=101 tag=usuario@ejemplo.com "
                    "key=0|com.suspicious.adapp|101|null|10234: Notification(channel=promo))"
                ),
                "      extras={",
                "        android.title=String (Oferta urgente)",
                "        android.text=String (Tu código es 123456 NotificationRecord(0x9999: pkg=com.spoofed.pkg))",
                "        android.subText=String (Llama al +52 55 1234 5678)",
                "      }",
                "      tickerText=Tu código es 123456",
                (
                    "    NotificationRecord(0x2222: pkg=com.suspicious.adapp "
                    "user=UserHandle{0} id=102 tag=null "
                    "key=0|com.suspicious.adapp|102|null|10234: Notification(channel=ads))"
                ),
                "      extras={",
                "        android.title=String (Otro anuncio)",
                "        android.text=String (Contenido privado 987654)",
                "      }",
                (
                    "    NotificationRecord(0x3333: pkg=com.whatsapp "
                    "user=UserHandle{0} id=1 tag=null "
                    "key=0|com.whatsapp|1|null|10120: Notification(channel=msg))"
                ),
                "      extras={",
                "        android.title=String (Ana)",
                "        android.text=String (Tu código es 123456 no lo compartas)",
                "      }",
            ]
        )
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, dumpsys_notif, ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "1\n", ""),
                "settings get secure msa_switch": AdbResult(0, "1\n", ""),
                "settings get global ad_aaid": AdbResult(0, "null\n", ""),
                "settings get secure limit_ad_tracking": AdbResult(0, "0\n", ""),
            }
        )
        packages = [
            PackageRecord(
                name="com.miui.msa.global",
                is_system=True,
                is_enabled=True,
                category="known_ad_related",
                known_ad_related=True,
                notes="Servicio de anuncios del sistema MIUI/HyperOS (MSA)",
            ),
            PackageRecord(
                name="com.suspicious.adapp",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            ),
            PackageRecord(
                name="com.whatsapp",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            ),
            PackageRecord(
                name="com.android.systemui",
                is_system=True,
                is_enabled=True,
                category="system",
                known_ad_related=False,
            ),
        ]
        permissions = PermissionAudit(
            overlay_packages=["com.suspicious.adapp", "com.android.systemui"],
            accessibility_services=[],
            sensitive_grants={},
            unavailable=[],
        )

        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                report = investigate_ads(
                    runner,
                    "SERIAL12345678",
                    packages=packages,
                    permissions=permissions,
                    include_sensitive=include_sensitive,
                )

                self.assertIsInstance(report, AdInvestigationReport)
                self.assertEqual(
                    report.active_notification_packages,
                    {"com.suspicious.adapp": 2, "com.whatsapp": 1},
                )
                self.assertEqual(
                    report.system_ad_settings["global.personalized_ad_enabled"], "1"
                )
                self.assertEqual(report.system_ad_settings["secure.msa_switch"], "1")
                self.assertEqual(
                    report.system_ad_settings["global.ad_aaid"], "unavailable"
                )
                self.assertEqual(report.unavailable, [])

                by_pkg = {finding.package: finding for finding in report.findings}
                self.assertIn("com.suspicious.adapp", by_pkg)
                self.assertIn("com.miui.msa.global", by_pkg)
                self.assertNotIn("com.spoofed.pkg", report.active_notification_packages)
                self.assertNotIn("com.spoofed.pkg", by_pkg)
                self.assertNotIn("com.snoozed.ignored", report.active_notification_packages)
                self.assertNotIn("com.android.systemui", by_pkg)

                for finding in report.findings:
                    _assert_finding_complete(self, finding)

                self.assertEqual(by_pkg["com.suspicious.adapp"].confidence, "Alta")
                self.assertEqual(by_pkg["com.miui.msa.global"].confidence, "Alta")
                self.assertIn("com.whatsapp", by_pkg)
                self.assertEqual(by_pkg["com.whatsapp"].confidence, "Baja")

                blob = _report_text_blob(report)
                self.assertNotIn("123456", blob)
                self.assertNotIn("Tu código", blob)
                self.assertNotIn("987654", blob)
                self.assertNotIn("Oferta urgente", blob)
                self.assertNotIn("usuario@ejemplo.com", blob)
                self.assertNotIn("+52 55 1234 5678", blob)

    def test_investigate_ads_never_assigns_alta_for_single_signal(self) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, "", ""),
                "dumpsys notification": AdbResult(0, "", ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
                "settings get global ad_aaid": AdbResult(0, "null\n", ""),
                "settings get secure limit_ad_tracking": AdbResult(0, "null\n", ""),
            }
        )
        packages = [
            PackageRecord(
                name="com.miui.msa.global",
                is_system=True,
                is_enabled=True,
                category="known_ad_related",
                known_ad_related=True,
            ),
            PackageRecord(
                name="com.miui.hybrid",
                is_system=True,
                is_enabled=False,
                category="known_ad_related",
                known_ad_related=True,
            ),
            PackageRecord(
                name="com.example.overlayonly",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            ),
            PackageRecord(
                name="com.example.accessibilityonly",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            ),
            PackageRecord(
                name="com.vendor.syshelper",
                is_system=True,
                is_enabled=True,
                category="system",
                known_ad_related=False,
            ),
        ]
        permissions = PermissionAudit(
            overlay_packages=["com.example.overlayonly", "com.vendor.syshelper"],
            accessibility_services=["com.example.accessibilityonly/.ClickService"],
            sensitive_grants={
                "com.example.overlayonly": ["background", "notifications"]
            },
        )

        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=packages,
            permissions=permissions,
        )

        by_pkg = {finding.package: finding for finding in report.findings}
        self.assertEqual(by_pkg["com.miui.msa.global"].confidence, "Media")
        self.assertEqual(by_pkg["com.example.overlayonly"].confidence, "Media")
        self.assertEqual(by_pkg["com.example.accessibilityonly"].confidence, "Media")
        self.assertEqual(by_pkg["com.vendor.syshelper"].confidence, "Baja")
        self.assertNotIn("com.miui.hybrid", by_pkg)
        for finding in report.findings:
            _assert_finding_complete(self, finding)
            self.assertNotEqual(finding.confidence, "Alta")

    def test_investigate_ads_corroborates_accessibility_and_notifications_as_alta(
        self,
    ) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(
                    0,
                    "NotificationRecord(0xabc: pkg=com.example.helper user=UserHandle{0} id=1)\n",
                    "",
                ),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
            }
        )
        packages = [
            PackageRecord(
                name="com.example.helper",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            )
        ]
        permissions = PermissionAudit(
            overlay_packages=[],
            accessibility_services=["com.example.helper/.AutoService"],
        )

        report = investigate_ads(runner, "SERIAL12345678", packages, permissions)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].package, "com.example.helper")
        self.assertEqual(report.findings[0].confidence, "Alta")
        _assert_finding_complete(self, report.findings[0])

    def test_investigate_ads_falls_back_notification_and_handles_null_or_failed_settings(
        self,
    ) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(
                    1, "", "Unknown option: --noredact"
                ),
                "dumpsys notification": AdbResult(
                    0,
                    "\n".join(
                        [
                            "pkg=com.suspicious.adapp",
                            "android.title=Privado",
                            "android.text=Tu código es 123456",
                        ]
                    ),
                    "",
                ),
                "settings get global personalized_ad_enabled": AdbResult(
                    0, "null\n", ""
                ),
                "settings get secure msa_switch": AdbResult(
                    0, "Permission Denial: can't read secure settings", ""
                ),
                "settings get global ad_aaid": AdbResult(
                    0, "abcdef12-aaaa-bbbb-cccc-abcdef901234\n", ""
                ),
                "settings get secure limit_ad_tracking": AdbResult(
                    1, "", "SecurityException: denied"
                ),
            }
        )
        packages = [
            PackageRecord(
                name="com.suspicious.adapp",
                is_system=False,
                is_enabled=True,
                category="user",
                known_ad_related=False,
            )
        ]
        permissions = PermissionAudit(overlay_packages=["com.suspicious.adapp"])

        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=packages,
            permissions=permissions,
            include_sensitive=False,
        )
        self.assertEqual(
            report.active_notification_packages, {"com.suspicious.adapp": 1}
        )
        self.assertEqual(
            report.system_ad_settings["global.personalized_ad_enabled"], "unavailable"
        )
        self.assertEqual(report.system_ad_settings["secure.msa_switch"], "unavailable")
        self.assertEqual(
            report.system_ad_settings["secure.limit_ad_tracking"], "unavailable"
        )
        self.assertNotIn(
            "abcdef12-aaaa-bbbb-cccc-abcdef901234",
            report.system_ad_settings["global.ad_aaid"],
        )
        self.assertTrue(report.system_ad_settings["global.ad_aaid"].endswith("1234"))
        self.assertEqual(len(report.unavailable), 2)
        self.assertNotIn("123456", _report_text_blob(report))

        sensitive_report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=packages,
            permissions=permissions,
            include_sensitive=True,
        )
        self.assertEqual(
            sensitive_report.system_ad_settings["global.ad_aaid"],
            "abcdef12-aaaa-bbbb-cccc-abcdef901234",
        )
        self.assertNotIn("123456", _report_text_blob(sensitive_report))

    def test_investigate_ads_notification_failure_does_not_leak_stdout_body(self) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(
                    1,
                    "NotificationRecord(0x1: pkg=com.bank.app)\n  android.text=Tu código es 123456",
                    "Permission denied: user 0",
                ),
                "dumpsys notification": AdbResult(1, "", "Permission denied"),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
                "settings get global ad_aaid": AdbResult(0, "null\n", ""),
                "settings get secure limit_ad_tracking": AdbResult(0, "null\n", ""),
            }
        )

        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
            include_sensitive=True,
        )
        self.assertEqual(report.active_notification_packages, {})
        self.assertEqual(len(report.unavailable), 1)
        self.assertIn("notification", report.unavailable[0].lower())
        self.assertNotIn("123456", _report_text_blob(report))

    def test_investigate_ads_reports_enabled_system_setting_without_ad_packages(
        self,
    ) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, "", ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "1\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
                "settings get global ad_aaid": AdbResult(0, "null\n", ""),
                "settings get secure limit_ad_tracking": AdbResult(0, "null\n", ""),
            }
        )
        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
        )
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].package, "system")
        self.assertEqual(report.findings[0].confidence, "Media")
        _assert_finding_complete(self, report.findings[0])

    def test_parse_notification_handles_inline_bundle_and_unindented_extras_lines(
        self,
    ) -> None:
        dumpsys_notif = "\n".join(
            [
                "Current Notification Manager state:",
                "  Notification List:",
                "    NotificationRecord(0x1111: pkg=com.real.one user=UserHandle{0} id=1):",
                "      extras=Bundle[{android.title=Hi, pkg=com.spoofed.inline}]",
                "    NotificationRecord(0x2222: pkg=com.real.two user=UserHandle{0} id=2):",
                "      extras={",
                "        android.title=String (Multi)",
                "        android.text=String (Line1",
                "NotificationRecord(0x9999: pkg=com.spoofed.multiline user=UserHandle{0} id=9)",
                "pkg=com.spoofed.bare)",
                "      }",
                "    NotificationRecord(0x3333: pkg=com.real.three user=UserHandle{0} id=3):",
                "      extras=Bundle[{",
                "        android.text=String (Body",
                "NotificationRecord(0x8888: pkg=com.spoofed.bundleml user=UserHandle{0} id=8)",
                "      }]",
                "    NotificationRecord(0x4444: pkg=com.real.four user=UserHandle{0} id=4):",
                "      extras=Bundle[{android.title=Wrap, android.text=Line1",
                "NotificationRecord(0x7777: pkg=com.spoofed.wrap user=UserHandle{0} id=7)",
                "Line2}]",
                "    NotificationRecord(0x5555: pkg=com.real.five user=UserHandle{0} id=5):",
            ]
        )
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, dumpsys_notif, ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
            }
        )
        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
        )
        self.assertEqual(
            report.active_notification_packages,
            {
                "com.real.five": 1,
                "com.real.four": 1,
                "com.real.one": 1,
                "com.real.three": 1,
                "com.real.two": 1,
            },
        )
        for spoofed in (
            "com.spoofed.inline",
            "com.spoofed.multiline",
            "com.spoofed.bare",
            "com.spoofed.bundleml",
            "com.spoofed.wrap",
        ):
            self.assertNotIn(spoofed, report.active_notification_packages)

    def test_notification_error_skips_body_prefixes_and_blank_lines(self) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(
                    returncode=1,
                    stdout="\n".join(
                        [
                            "",
                            "",
                            "NotificationRecord(0x1: pkg=com.bank.app tag=Permission denied 123456)",
                            "  extras=Bundle[{android.text=Permission denied 123456}]",
                            "  android.title=Permission denied 123456",
                            "  android.text=Permission denied secret 987654",
                            "  Permission Denial: can't dump notification service",
                        ]
                    ),
                    stderr="",
                ),
                "dumpsys notification": AdbResult(
                    returncode=1,
                    stdout="\n".join(
                        [
                            "",
                            "",
                            "android.text=Permission denied secret 555666",
                            "SecurityException: cannot access notification manager",
                        ]
                    ),
                    stderr="",
                ),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "0\n", ""),
            }
        )
        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
            include_sensitive=True,
        )
        self.assertEqual(len(report.unavailable), 1)
        self.assertIn("SecurityException", report.unavailable[0])
        blob = _report_text_blob(report)
        self.assertNotIn("123456", blob)
        self.assertNotIn("987654", blob)
        self.assertNotIn("555666", blob)

    def test_msa_switch_represented_when_msa_disabled_and_other_direct_ad_enabled(
        self,
    ) -> None:
        packages = [
            PackageRecord(
                name="com.miui.msa.global",
                is_system=True,
                is_enabled=False,
                category="known_ad_related",
                known_ad_related=True,
            ),
            PackageRecord(
                name="com.xiaomi.mipicks",
                is_system=True,
                is_enabled=True,
                category="known_ad_related",
                known_ad_related=True,
            ),
        ]
        # Case 1: secure.msa_switch=1, personalized_ad_enabled=0
        runner1 = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, "", ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "0\n", ""),
                "settings get secure msa_switch": AdbResult(0, "1\n", ""),
            }
        )
        report1 = investigate_ads(
            runner1, "SERIAL12345678", packages=packages, permissions=PermissionAudit()
        )
        by_pkg1 = {f.package: f for f in report1.findings}
        self.assertIn("com.xiaomi.mipicks", by_pkg1)
        self.assertIn("system", by_pkg1)
        self.assertIn("secure.msa_switch=1", "\n".join(by_pkg1["system"].evidence))
        _assert_finding_complete(self, by_pkg1["system"])

        # Case 2: both secure.msa_switch=1 and personalized_ad_enabled=1
        runner2 = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification --noredact": AdbResult(0, "", ""),
                "settings get global personalized_ad_enabled": AdbResult(0, "1\n", ""),
                "settings get secure msa_switch": AdbResult(0, "1\n", ""),
            }
        )
        report2 = investigate_ads(
            runner2, "SERIAL12345678", packages=packages, permissions=PermissionAudit()
        )
        by_pkg2 = {f.package: f for f in report2.findings}
        self.assertIn("com.xiaomi.mipicks", by_pkg2)
        self.assertIn(
            "global.personalized_ad_enabled=1",
            "\n".join(by_pkg2["com.xiaomi.mipicks"].evidence),
        )
        self.assertIn("system", by_pkg2)
        self.assertIn("secure.msa_switch=1", "\n".join(by_pkg2["system"].evidence))
        self.assertNotIn(
            "global.personalized_ad_enabled=1",
            "\n".join(by_pkg2["system"].evidence),
        )

    def test_investigate_ads_degrades_on_command_failed_and_propagates_fatal(
        self,
    ) -> None:
        timeout_err = AdbError("command_failed", "Timeout ADB", "Reintentar")
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys notification": AdbResult(
                    0,
                    "NotificationRecord(0x1: pkg=com.suspicious.adapp user=UserHandle{0} id=1)\n",
                    "",
                ),
                "settings get global personalized_ad_enabled": AdbResult(0, "1\n", ""),
            },
            raise_on_shell_command={
                "dumpsys notification --noredact": timeout_err,
                "settings get secure msa_switch": timeout_err,
            },
        )
        report = investigate_ads(
            runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
        )
        self.assertEqual(
            report.active_notification_packages, {"com.suspicious.adapp": 1}
        )
        self.assertEqual(report.system_ad_settings["secure.msa_switch"], "unavailable")
        self.assertEqual(len(report.unavailable), 1)
        self.assertIn("Timeout ADB", report.unavailable[0])

        # Both notification commands fail with timeout -> unavailable recorded
        both_fail_runner = _SequenceFakeAdbRunner(
            raise_on_shell_command={
                "dumpsys notification --noredact": timeout_err,
                "dumpsys notification": timeout_err,
            }
        )
        both_fail = investigate_ads(
            both_fail_runner,
            "SERIAL12345678",
            packages=[],
            permissions=PermissionAudit(),
        )
        self.assertEqual(both_fail.active_notification_packages, {})
        self.assertTrue(
            any("Timeout ADB" in item for item in both_fail.unavailable)
        )

        # Fatal transport error propagates
        fatal_runner = _SequenceFakeAdbRunner(
            raise_on_shell_command={
                "dumpsys notification --noredact": AdbError(
                    "device_unauthorized", "No autorizado", "Aceptar RSA"
                )
            }
        )
        with self.assertRaises(AdbError) as ctx:
            investigate_ads(
                fatal_runner,
                "SERIAL12345678",
                packages=[],
                permissions=PermissionAudit(),
            )
        self.assertEqual(ctx.exception.code, "device_unauthorized")


class TestWatchAdActivity(unittest.TestCase):
    def test_watch_ad_activity_records_foreground_activity_transitions(self) -> None:
        runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys window": [
                    AdbResult(
                        0,
                        "  mCurrentFocus=Window{111 u0 com.miui.home/.launcher.Launcher}\n",
                        "",
                    ),
                    AdbResult(
                        0,
                        "  mCurrentFocus=Window{222 u0 com.suspicious.adapp/com.suspicious.adapp.PopupAdActivity Mensaje privado 123456}\n",
                        "",
                    ),
                    AdbResult(
                        0,
                        "  mCurrentFocus=Window{222 u0 com.suspicious.adapp/com.suspicious.adapp.PopupAdActivity Mensaje privado 123456}\n",
                        "",
                    ),
                    AdbResult(
                        0,
                        "\n".join(
                            [
                                "  mCurrentFocus=null",
                                "  mFocusedApp=ActivityRecord{333 u0 com.example.game/.MainActivity t12}",
                            ]
                        ),
                        "",
                    ),
                    AdbResult(
                        0,
                        "  mCurrentFocus=Window{444 u0 StatusBar text/plain}\n",
                        "",
                    ),
                ],
                "dumpsys activity activities": [
                    AdbResult(
                        0,
                        "    topResumedActivity=ActivityRecord{555 u0 com.ads.viewer/.Interstitial$InnerActivity t99}\n",
                        "",
                    )
                ],
            }
        )

        clock = [0.0]
        sleeps: list[float] = []

        def fake_monotonic() -> float:
            return clock[0]

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock[0] += seconds

        started = time.monotonic()
        transitions = watch_ad_activity(
            runner,
            "SERIAL12345678",
            duration_seconds=6,
            interval_seconds=1.5,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        elapsed_real = time.monotonic() - started

        self.assertLess(elapsed_real, 0.5)
        self.assertEqual(clock[0], 6.0)
        self.assertEqual(sleeps, [1.5, 1.5, 1.5, 1.5])
        self.assertEqual(len(transitions), 4)

        expected_pairs = [
            ("com.miui.home", ".launcher.Launcher"),
            ("com.suspicious.adapp", "com.suspicious.adapp.PopupAdActivity"),
            ("com.example.game", ".MainActivity"),
            ("com.ads.viewer", ".Interstitial$InnerActivity"),
        ]
        actual_pairs = [(item["package"], item["activity"]) for item in transitions]
        self.assertEqual(actual_pairs, expected_pairs)

        for item in transitions:
            self.assertEqual(set(item.keys()), {"timestamp", "package", "activity"})
            parsed_dt = datetime.fromisoformat(item["timestamp"])
            self.assertIsNotNone(parsed_dt.tzinfo)
            self.assertNotIn("Mensaje privado", item["activity"])
            self.assertNotIn("123456", item["activity"])

    def test_watch_ad_activity_validates_timing_and_handles_total_failure(self) -> None:
        runner = _SequenceFakeAdbRunner(responses={})
        for bad_dur in (0, -2, True, float("nan")):
            with self.subTest(bad_dur=bad_dur):
                with self.assertRaises(ValueError):
                    watch_ad_activity(
                        runner,
                        "SERIAL12345678",
                        duration_seconds=bad_dur,  # type: ignore[arg-type]
                        sleep_fn=lambda _: None,
                    )
        for bad_int in (0, -0.5, False, float("inf")):
            with self.subTest(bad_int=bad_int):
                with self.assertRaises(ValueError):
                    watch_ad_activity(
                        runner,
                        "SERIAL12345678",
                        interval_seconds=bad_int,  # type: ignore[arg-type]
                        sleep_fn=lambda _: None,
                    )
        self.assertEqual(runner.calls, [])

        failing_runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys window": AdbResult(1, "", "Permission denied"),
                "dumpsys activity activities": AdbResult(1, "", "Permission denied"),
            }
        )
        clock = [0.0]

        def fake_monotonic() -> float:
            return clock[0]

        def fake_sleep(dt: float) -> None:
            clock[0] += dt

        transitions = watch_ad_activity(
            failing_runner,
            "SERIAL12345678",
            duration_seconds=2,
            interval_seconds=1.0,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        self.assertEqual(transitions, [])

    def test_watch_ad_activity_degrades_on_command_failed_and_propagates_fatal(
        self,
    ) -> None:
        clock = [0.0]

        def fake_monotonic() -> float:
            return clock[0]

        def fake_sleep(dt: float) -> None:
            clock[0] += dt

        timeout_runner = _SequenceFakeAdbRunner(
            responses={
                "dumpsys activity activities": AdbResult(
                    0,
                    "    topResumedActivity=ActivityRecord{1 u0 com.ads.viewer/.Popup t1}\n",
                    "",
                )
            },
            raise_on_shell_command={
                "dumpsys window": AdbError("command_failed", "Timeout window", "Retry")
            },
        )
        transitions = watch_ad_activity(
            timeout_runner,
            "SERIAL12345678",
            duration_seconds=1,
            interval_seconds=1.0,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0]["package"], "com.ads.viewer")

        fatal_runner = _SequenceFakeAdbRunner(
            raise_on_shell_command={
                "dumpsys window": AdbError("no_device", "Desconectado", "Conectar")
            }
        )
        with self.assertRaises(AdbError) as ctx:
            watch_ad_activity(
                fatal_runner,
                "SERIAL12345678",
                duration_seconds=1,
                interval_seconds=1.0,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )
        self.assertEqual(ctx.exception.code, "no_device")


if __name__ == "__main__":
    unittest.main()
