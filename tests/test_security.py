import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from redmi_ai.security.approval import (
    ActionPlan,
    is_interactive,
    require_human_confirmation,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.policies import (
    PROTECTED_PACKAGES,
    PolicyDecision,
    evaluate_package_action,
)
from redmi_ai.security.sanitizer import (
    sanitize_path,
    sanitize_serial,
    sanitize_text,
)


class _FakeTtyStringIO(io.StringIO):
    """StringIO subclass simulating an interactive TTY stdin stream."""

    def isatty(self) -> bool:
        return True


class TestSanitizer(unittest.TestCase):
    def test_sanitize_serial_masks_by_default_and_handles_short_values(self) -> None:
        self.assertEqual(sanitize_serial("1234567890ABCDEF"), "***CDEF")
        self.assertEqual(
            sanitize_serial("1234567890ABCDEF", include_sensitive=True),
            "1234567890ABCDEF",
        )
        self.assertEqual(sanitize_serial("1234"), "***")
        self.assertEqual(sanitize_serial("ab"), "***")
        self.assertEqual(sanitize_serial("1234", include_sensitive=True), "1234")
        self.assertEqual(sanitize_serial(""), "")

    def test_sanitize_text_redacts_pii_without_corrupting_device_metadata(self) -> None:
        sample = (
            "owner: user.name+tag@gmail.com | IMEI 356938035643809 | "
            "phone +34 612 345 678 | alt (555) 234-5678 | local 555-987-6543 | "
            "Tel: 612345678 | os 1.0.3.0.UGPMIXM | ram 8192 | "
            "bytes 1073741824 | date 2026-12-18 | pkg com.android.systemui"
        )
        redacted = sanitize_text(sample)

        self.assertIn("[EMAIL]", redacted)
        self.assertNotIn("user.name+tag@gmail.com", redacted)
        self.assertIn("[IMEI]", redacted)
        self.assertNotIn("356938035643809", redacted)
        self.assertEqual(redacted.count("[PHONE]"), 4)
        self.assertNotIn("612 345 678", redacted)
        self.assertNotIn("234-5678", redacted)
        self.assertNotIn("987-6543", redacted)
        self.assertNotIn("612345678", redacted)

        # Preserve technical metadata intact
        self.assertIn("1.0.3.0.UGPMIXM", redacted)
        self.assertIn("8192", redacted)
        self.assertIn("1073741824", redacted)
        self.assertIn("2026-12-18", redacted)
        self.assertIn("com.android.systemui", redacted)

        # Preserve all content when include_sensitive=True
        self.assertEqual(sanitize_text(sample, include_sensitive=True), sample)

    def test_sanitize_text_does_not_match_phones_across_line_breaks(self) -> None:
        multiline = (
            "prefix +34 612\n345 678\n"
            "code (555)\n234-5678\n"
            "build 555\r\n987-6543\n"
            "contacto:\n612345678\n"
            "valid_tab:\t+34\t612 345 678"
        )
        redacted = sanitize_text(multiline)
        self.assertIn("+34 612\n345 678", redacted)
        self.assertIn("(555)\n234-5678", redacted)
        self.assertIn("555\r\n987-6543", redacted)
        self.assertIn("contacto:\n612345678", redacted)
        self.assertIn("valid_tab:\t[PHONE]", redacted)

    def test_sanitize_path_masks_personal_directories_and_storage_emulated(self) -> None:
        cases = [
            (
                "/sdcard/DCIM/Camera/mi_foto_privada.jpg",
                "/sdcard/DCIM/Camera/<archivo-oculto>.jpg",
            ),
            (
                "/storage/emulated/0/DCIM/Camera/mi_foto_privada.jpg",
                "/storage/emulated/0/DCIM/Camera/<archivo-oculto>.jpg",
            ),
            (
                "/sdcard/Download/factura_2026.pdf",
                "/sdcard/Download/<archivo-oculto>.pdf",
            ),
            (
                "/storage/emulated/0/Download/nota_sin_ext",
                "/storage/emulated/0/Download/<archivo-oculto>",
            ),
            (
                "/sdcard/Documents/contrato.docx",
                "/sdcard/Documents/<archivo-oculto>.docx",
            ),
            (
                "/storage/emulated/0/Documents/secret",
                "/storage/emulated/0/Documents/<archivo-oculto>",
            ),
            (
                "/sdcard/Pictures/Screenshots/captura.png",
                "/sdcard/Pictures/Screenshots/<archivo-oculto>.png",
            ),
            (
                "/storage/emulated/0/Pictures/album/img.webp",
                "/storage/emulated/0/Pictures/album/<archivo-oculto>.webp",
            ),
            (
                "/sdcard/WhatsApp/Media/WhatsApp Images/IMG-2026.jpg",
                "/sdcard/WhatsApp/Media/WhatsApp Images/<archivo-oculto>.jpg",
            ),
            (
                "/storage/emulated/0/WhatsApp/Databases/msgstore.db",
                "/storage/emulated/0/WhatsApp/Databases/<archivo-oculto>.db",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(sanitize_path(raw), expected)
                self.assertEqual(sanitize_path(raw, include_sensitive=True), raw)

    def test_sanitize_path_preserves_non_personal_paths_and_directories(self) -> None:
        non_personal = [
            "/data/app/com.example/base.apk",
            "/sdcard/Android/data/com.foo/files/log.txt",
            "/sdcard/DCIM",
            "/sdcard/DCIM/Camera/",
            "/storage/emulated/0/Download/",
        ]
        for path in non_personal:
            with self.subTest(path=path):
                self.assertEqual(sanitize_path(path), path)


class TestPolicies(unittest.TestCase):
    def test_protected_packages_contains_core_android_and_hyperos_packages(self) -> None:
        expected_core = {
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.providers.settings",
            "com.miui.home",
            "com.miui.securitycenter",
            "com.xiaomi.finddevice",
        }
        self.assertTrue(expected_core.issubset(PROTECTED_PACKAGES))

    def test_policy_blocks_disable_and_revoke_on_protected_packages(self) -> None:
        for pkg in ("android", "com.android.systemui", "com.miui.securitycenter", "com.xiaomi.finddevice"):
            for action in ("disable", "revoke_permission"):
                with self.subTest(pkg=pkg, action=action):
                    decision = evaluate_package_action(pkg, action)
                    self.assertIsInstance(decision, PolicyDecision)
                    self.assertFalse(decision.allowed)
                    self.assertTrue(decision.reason)

    def test_policy_allows_disable_on_bloatware_and_blocks_uninstall_everywhere(self) -> None:
        disable_decision = evaluate_package_action("com.miui.msa.global", "disable")
        self.assertTrue(disable_decision.allowed)

        for pkg in ("com.miui.msa.global", "com.android.systemui", "com.example.app"):
            with self.subTest(pkg=pkg):
                uninstall_decision = evaluate_package_action(pkg, "uninstall")
                self.assertFalse(uninstall_decision.allowed)

    def test_policy_allows_enable_for_recovery(self) -> None:
        for pkg in ("com.miui.msa.global", "com.android.systemui"):
            with self.subTest(pkg=pkg):
                decision = evaluate_package_action(pkg, "enable")
                self.assertTrue(decision.allowed)

    def test_policy_rejects_invalid_and_shell_metacharacter_package_names(self) -> None:
        bad_packages = [
            "",
            "   ",
            "com.example.app\n",
            "com.example.app; rm -rf /",
            "com.example.app && id",
            "com.example.app|cat",
            "../etc/passwd",
            "com..example",
            "123.invalid",
        ]
        for bad in bad_packages:
            with self.subTest(bad=bad):
                decision = evaluate_package_action(bad, "disable")
                self.assertFalse(decision.allowed)


class TestApprovalGate(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = ActionPlan(
            action="disable",
            target="com.miui.msa.global",
            reason="Deshabilitar servicio de anuncios del sistema",
            risk="Bajo",
            rollback_command="adb shell pm enable com.miui.msa.global",
        )

    def test_is_interactive_checks_tty(self) -> None:
        self.assertFalse(is_interactive(io.StringIO("SI\n")))
        self.assertTrue(is_interactive(_FakeTtyStringIO("SI\n")))

    def test_approval_refuses_non_tty_stdin(self) -> None:
        fake_stdin = io.StringIO("SI\n")
        fake_stdout = io.StringIO()
        approved = require_human_confirmation(
            self.plan, stdin=fake_stdin, stdout=fake_stdout
        )
        self.assertFalse(approved)
        self.assertIn("interactiva", fake_stdout.getvalue().lower())

    def test_approval_requires_exact_confirmation_in_tty(self) -> None:
        for valid_input in ("SI\n", "  si \n", "CONFIRMAR\n", " confirmar \n"):
            with self.subTest(valid_input=valid_input):
                out = io.StringIO()
                approved = require_human_confirmation(
                    self.plan,
                    stdin=_FakeTtyStringIO(valid_input),
                    stdout=out,
                )
                self.assertTrue(approved)
                output = out.getvalue()
                self.assertIn(self.plan.action, output)
                self.assertIn(self.plan.target, output)
                self.assertIn(self.plan.reason, output)
                self.assertIn(self.plan.risk, output)
                self.assertIn(self.plan.rollback_command, output)

        for rejected_input in ("no\n", "yes\n", "s\n", "\n", ""):
            with self.subTest(rejected_input=rejected_input):
                out = io.StringIO()
                approved = require_human_confirmation(
                    self.plan,
                    stdin=_FakeTtyStringIO(rejected_input),
                    stdout=out,
                )
                self.assertFalse(approved)


class TestAuditLogger(unittest.TestCase):
    def test_audit_logger_creates_dir_and_appends_utc_jsonl_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir) / "nested" / "logs"
            logger = AuditLogger(log_dir)

            log_file = logger.record(
                event_type="disable",
                target="com.example.app",
                command="pm disable-user --user 0 com.example.app",
                status="approved",
                previous_state={"enabled": True},
                rollback_command="pm enable com.example.app",
            )
            logger.record(
                event_type="enable",
                target="com.example.app",
                command="pm enable com.example.app",
                status="reverted",
                previous_state={"enabled": False, "nota": "reversión"},
                rollback_command=None,
            )

            self.assertEqual(log_file, log_dir / "operations.jsonl")
            self.assertTrue(log_file.exists())

            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)

            first = json.loads(lines[0])
            second = json.loads(lines[1])

            self.assertEqual(first["event_type"], "disable")
            self.assertEqual(first["target"], "com.example.app")
            self.assertEqual(first["command"], "pm disable-user --user 0 com.example.app")
            self.assertEqual(first["status"], "approved")
            self.assertEqual(first["previous_state"], {"enabled": True})
            self.assertEqual(first["rollback_command"], "pm enable com.example.app")

            ts = datetime.fromisoformat(first["timestamp"])
            self.assertEqual(ts.tzinfo, timezone.utc)

            self.assertEqual(second["previous_state"], {"enabled": False, "nota": "reversión"})
            self.assertIsNone(second["rollback_command"])


if __name__ == "__main__":
    unittest.main()
