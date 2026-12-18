import unittest

from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult
from redmi_ai.android.packages import (
    KNOWN_AD_PACKAGES,
    PackageRecord,
    inspect_package,
    list_packages,
)


class _FakeAdbRunner:
    """In-memory mock AdbRunner for package inventory and inspection tests."""

    def __init__(self, responses: dict[str, AdbResult]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str | None]] = []

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(returncode=0, stdout="", stderr="")

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        self.calls.append((command, serial))
        return self.responses.get(
            command, AdbResult(returncode=0, stdout="", stderr="")
        )

    def list_devices(self) -> list[AdbDevice]:
        return [AdbDevice(serial="SERIAL12345678", state="device", model="23100RN82L")]

    def resolve_serial(self, requested: str | None = None) -> str:
        return requested or "SERIAL12345678"


class TestKnownAdPackages(unittest.TestCase):
    def test_known_ad_packages_includes_expected_hyperos_entries(self) -> None:
        expected_packages = {
            "com.miui.msa.global",
            "com.miui.analytics",
            "com.miui.daemon",
            "com.xiaomi.joyose",
            "com.miui.hybrid",
            "com.miui.systemAdSolution",
            "com.miui.yellowpage",
            "com.xiaomi.mipicks",
        }
        self.assertTrue(expected_packages.issubset(KNOWN_AD_PACKAGES.keys()))
        for pkg in expected_packages:
            desc = KNOWN_AD_PACKAGES[pkg]
            self.assertIsInstance(desc, str)
            self.assertTrue(desc.strip())


class TestListPackages(unittest.TestCase):
    def test_list_packages_classifies_system_user_disabled_and_known_ad_packages(
        self,
    ) -> None:
        runner = _FakeAdbRunner(
            responses={
                "pm list packages -s": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "package:com.android.settings",
                            "package:com.miui.msa.global",
                            "package:com.miui.hybrid",
                            "package:com.miui.analytics",
                        ]
                    ),
                    stderr="",
                ),
                "pm list packages -3": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "package:org.mozilla.firefox",
                            "package:com.example.disableduser",
                        ]
                    ),
                    stderr="",
                ),
                "pm list packages -d": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "package:com.miui.hybrid",
                            "package:com.example.disableduser",
                        ]
                    ),
                    stderr="",
                ),
            }
        )

        records = list_packages(runner, "SERIAL12345678")
        by_name = {rec.name: rec for rec in records}

        self.assertEqual(
            set(by_name.keys()),
            {
                "com.android.settings",
                "com.miui.msa.global",
                "com.miui.hybrid",
                "com.miui.analytics",
                "org.mozilla.firefox",
                "com.example.disableduser",
            },
        )
        # Sorted deterministically by package name
        self.assertEqual([r.name for r in records], sorted(by_name.keys()))

        settings_rec = by_name["com.android.settings"]
        self.assertIsInstance(settings_rec, PackageRecord)
        self.assertTrue(settings_rec.is_system)
        self.assertTrue(settings_rec.is_enabled)
        self.assertFalse(settings_rec.known_ad_related)
        self.assertEqual(settings_rec.category, "system")

        msa_rec = by_name["com.miui.msa.global"]
        self.assertTrue(msa_rec.is_system)
        self.assertTrue(msa_rec.is_enabled)
        self.assertTrue(msa_rec.known_ad_related)
        self.assertEqual(msa_rec.category, "known_ad_related")
        self.assertIn(KNOWN_AD_PACKAGES["com.miui.msa.global"], msa_rec.notes)

        hybrid_rec = by_name["com.miui.hybrid"]
        self.assertTrue(hybrid_rec.is_system)
        self.assertFalse(hybrid_rec.is_enabled)
        self.assertTrue(hybrid_rec.known_ad_related)

        firefox_rec = by_name["org.mozilla.firefox"]
        self.assertFalse(firefox_rec.is_system)
        self.assertTrue(firefox_rec.is_enabled)
        self.assertFalse(firefox_rec.known_ad_related)
        self.assertEqual(firefox_rec.category, "user")

        disabled_user = by_name["com.example.disableduser"]
        self.assertFalse(disabled_user.is_system)
        self.assertFalse(disabled_user.is_enabled)
        self.assertFalse(disabled_user.known_ad_related)
        self.assertEqual(disabled_user.category, "user")

        self.assertEqual(
            [cmd for cmd, _ in runner.calls],
            [
                "pm list packages -s",
                "pm list packages -3",
                "pm list packages -d",
            ],
        )
        self.assertTrue(all(serial == "SERIAL12345678" for _, serial in runner.calls))

    def test_list_packages_falls_back_when_s_or_3_flags_fail(self) -> None:
        runner = _FakeAdbRunner(
            responses={
                "pm list packages -s": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="Error: Unknown option: -s",
                ),
                "pm list packages -3": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="Error: Unknown option: -3",
                ),
                "pm list packages -d": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="Error: Unknown option: -d",
                ),
                "pm list packages": AdbResult(
                    returncode=0,
                    stdout="\n".join(
                        [
                            "package:com.android.settings",
                            "package:com.miui.msa.global",
                            "package:org.mozilla.firefox",
                        ]
                    ),
                    stderr="",
                ),
            }
        )

        records = list_packages(runner, "SERIAL12345678")
        by_name = {rec.name: rec for rec in records}

        self.assertEqual(
            set(by_name.keys()),
            {"com.android.settings", "com.miui.msa.global", "org.mozilla.firefox"},
        )
        self.assertTrue(by_name["com.miui.msa.global"].known_ad_related)
        self.assertEqual(by_name["com.miui.msa.global"].category, "known_ad_related")
        self.assertEqual(by_name["org.mozilla.firefox"].category, "unknown")
        self.assertFalse(by_name["org.mozilla.firefox"].is_system)
        self.assertTrue(by_name["org.mozilla.firefox"].is_enabled)
        self.assertIn("fallback", by_name["org.mozilla.firefox"].notes.lower())

    def test_list_packages_partial_fallback_preserves_system_classification(self) -> None:
        runner = _FakeAdbRunner(
            responses={
                "pm list packages -s": AdbResult(
                    returncode=0,
                    stdout="package:com.android.settings\n",
                    stderr="",
                ),
                "pm list packages -3": AdbResult(
                    returncode=1,
                    stdout="",
                    stderr="Error: Unknown option: -3",
                ),
                "pm list packages -d": AdbResult(returncode=0, stdout="", stderr=""),
                "pm list packages": AdbResult(
                    returncode=0,
                    stdout="package:com.android.settings\npackage:org.mozilla.firefox\n",
                    stderr="",
                ),
            }
        )

        records = list_packages(runner, "SERIAL12345678")
        by_name = {rec.name: rec for rec in records}

        self.assertTrue(by_name["com.android.settings"].is_system)
        self.assertEqual(by_name["com.android.settings"].category, "system")
        self.assertFalse(by_name["org.mozilla.firefox"].is_system)
        self.assertEqual(by_name["org.mozilla.firefox"].category, "user")

    def test_list_packages_raises_adb_error_when_fallback_also_fails(self) -> None:
        runner = _FakeAdbRunner(
            responses={
                "pm list packages -s": AdbResult(1, "", "Permission denied"),
                "pm list packages -3": AdbResult(1, "", "Permission denied"),
                "pm list packages -d": AdbResult(1, "", "Permission denied"),
                "pm list packages": AdbResult(1, "", "Permission denied"),
            }
        )
        with self.assertRaises(AdbError) as ctx:
            list_packages(runner, "SERIAL12345678")
        self.assertEqual(ctx.exception.code, "command_failed")


class TestInspectPackage(unittest.TestCase):
    def test_inspect_package_extracts_version_and_installer(self) -> None:
        dumpsys_output = "\n".join(
            [
                "Packages:",
                "  Package [com.example.app] (a1b2c3d):",
                "    userId=10234",
                "    versionCode=12345 minSdk=24 targetSdk=34",
                "    versionName=2.4.1",
                "    timeStamp=2025-11-10 14:22:01",
                "    firstInstallTime=2025-11-10 14:22:01",
                "    lastUpdateTime=2026-01-15 09:10:00",
                "    installerPackageName=com.android.vending",
                "    initiatingPackageName=com.android.vending",
                "    User 0: ceDataInode=12345 installed=true hidden=false stopped=false notLaunched=false enabled=0",
                "      runtime permissions:",
                "        android.permission.POST_NOTIFICATIONS: granted=true, flags=[ USER_SET ]",
                "        android.permission.CAMERA: granted=false, flags=[ USER_SET ]",
                "    User 999: ceDataInode=99999 installed=false enabled=2",
                "    declared permissions:",
                "      com.example.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION: prot=signature",
                "    requested permissions:",
                "      android.permission.INTERNET",
                "      android.permission.POST_NOTIFICATIONS",
                "      android.permission.CAMERA",
                "      android.permission.ACCESS_NETWORK_STATE",
                "    install permissions:",
                "      android.permission.INTERNET: granted=true",
                "      android.permission.ACCESS_NETWORK_STATE: granted=true",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys package com.example.app": AdbResult(
                    returncode=0,
                    stdout=dumpsys_output,
                    stderr="",
                )
            }
        )

        info = inspect_package(runner, "SERIAL12345678", "com.example.app")

        self.assertEqual(info["package"], "com.example.app")
        self.assertEqual(info["versionName"], "2.4.1")
        self.assertEqual(info["firstInstallTime"], "2025-11-10 14:22:01")
        self.assertEqual(info["installer"], "com.android.vending")
        self.assertIs(info["enabled"], True)
        self.assertFalse(info["known_ad_related"])
        self.assertIsNone(info["unavailable"])

        perms = info["permissions"]
        self.assertIsInstance(perms, dict)
        self.assertEqual(
            perms["requested"],
            [
                "android.permission.ACCESS_NETWORK_STATE",
                "android.permission.CAMERA",
                "android.permission.INTERNET",
                "android.permission.POST_NOTIFICATIONS",
            ],
        )
        self.assertEqual(
            perms["granted"],
            [
                "android.permission.ACCESS_NETWORK_STATE",
                "android.permission.INTERNET",
                "android.permission.POST_NOTIFICATIONS",
            ],
        )
        self.assertEqual(perms["denied"], ["android.permission.CAMERA"])
        self.assertEqual(perms["requested_count"], 4)
        self.assertEqual(perms["granted_count"], 3)

    def test_inspect_package_uses_initiating_package_and_disabled_state(self) -> None:
        dumpsys_output = "\n".join(
            [
                "Packages:",
                "  Package [com.miui.msa.global] (beef001):",
                "    versionName=14.2.0",
                "    firstInstallTime=2024-05-01 00:00:00",
                "    installerPackageName=null",
                "    initiatingPackageName=com.xiaomi.mipicks",
                "    User 0: installed=true enabled=3",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys package com.miui.msa.global": AdbResult(0, dumpsys_output, "")
            }
        )

        info = inspect_package(runner, "SERIAL12345678", "com.miui.msa.global")

        self.assertEqual(info["installer"], "com.xiaomi.mipicks")
        self.assertIs(info["enabled"], False)
        self.assertTrue(info["known_ad_related"])
        self.assertEqual(info["notes"], KNOWN_AD_PACKAGES["com.miui.msa.global"])
        self.assertIsNone(info["unavailable"])

    def test_inspect_package_ignores_hidden_system_packages_block(self) -> None:
        dumpsys_output = "\n".join(
            [
                "Packages:",
                "  Package [com.miui.msa.global] (active123):",
                "    versionName=14.2.0",
                "    firstInstallTime=2025-02-01 10:00:00",
                "    installerPackageName=com.xiaomi.mipicks",
                "    User 0: ceDataInode=100 installed=true enabled=3",
                "    requested permissions:",
                "      android.permission.INTERNET",
                "    install permissions:",
                "      android.permission.INTERNET: granted=true",
                "Hidden system packages:",
                "  Package [com.miui.msa.global] (factory000):",
                "    versionName=1.0.0-factory",
                "    firstInstallTime=2023-01-01 00:00:00",
                "    installerPackageName=null",
                "    User 0: ceDataInode=0 installed=true enabled=0",
                "      runtime permissions:",
                "        android.permission.ACCESS_FINE_LOCATION: granted=false, flags=[ SYSTEM_FIXED ]",
                "    requested permissions:",
                "      android.permission.INTERNET",
                "      android.permission.READ_PHONE_STATE",
                "      android.permission.ACCESS_FINE_LOCATION",
                "    install permissions:",
                "      android.permission.READ_PHONE_STATE: granted=true",
            ]
        )
        runner = _FakeAdbRunner(
            responses={
                "dumpsys package com.miui.msa.global": AdbResult(0, dumpsys_output, "")
            }
        )

        info = inspect_package(runner, "SERIAL12345678", "com.miui.msa.global")

        self.assertEqual(info["versionName"], "14.2.0")
        self.assertEqual(info["firstInstallTime"], "2025-02-01 10:00:00")
        self.assertEqual(info["installer"], "com.xiaomi.mipicks")
        self.assertIs(info["enabled"], False)
        perms = info["permissions"]
        self.assertEqual(perms["requested"], ["android.permission.INTERNET"])
        self.assertEqual(perms["granted"], ["android.permission.INTERNET"])
        self.assertEqual(perms["denied"], [])
        self.assertEqual(perms["requested_count"], 1)
        self.assertEqual(perms["granted_count"], 1)

    def test_inspect_package_validates_package_identifier(self) -> None:
        runner = _FakeAdbRunner(responses={})
        invalid_names = [
            "",
            "   ",
            "com.example.app; id",
            "com.example.app && rm -rf /",
            "com.example.app\nid",
            "../etc/passwd",
            "123.invalid",
            "com..double.dot",
        ]
        for bad_pkg in invalid_names:
            with self.subTest(bad_pkg=bad_pkg):
                with self.assertRaises(ValueError):
                    inspect_package(runner, "SERIAL12345678", bad_pkg)
        self.assertEqual(runner.calls, [])

    def test_inspect_package_handles_denied_or_missing_dumpsys_gracefully(self) -> None:
        cases = [
            AdbResult(returncode=1, stdout="", stderr="Permission denied"),
            AdbResult(
                returncode=0,
                stdout="Permission Denial: can't dump PackageManager",
                stderr="",
            ),
            AdbResult(
                returncode=0,
                stdout="Unable to find package: com.missing.app\n",
                stderr="",
            ),
            AdbResult(returncode=0, stdout="", stderr=""),
        ]
        for result in cases:
            with self.subTest(result=result):
                runner = _FakeAdbRunner(
                    responses={"dumpsys package com.missing.app": result}
                )
                info = inspect_package(runner, "SERIAL12345678", "com.missing.app")
                self.assertEqual(info["package"], "com.missing.app")
                self.assertIsNone(info["versionName"])
                self.assertIsNone(info["firstInstallTime"])
                self.assertIsNone(info["installer"])
                self.assertIsNone(info["enabled"])
                self.assertTrue(info["unavailable"])
                self.assertEqual(
                    info["permissions"],
                    {
                        "requested": [],
                        "granted": [],
                        "denied": [],
                        "requested_count": 0,
                        "granted_count": 0,
                    },
                )


if __name__ == "__main__":
    unittest.main()
