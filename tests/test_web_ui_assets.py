"""Unit and serving tests for SaludMovil static Web UI assets and security."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from redmi_ai.android.adb import AdbDevice, AdbResult, AdbRunner
from redmi_ai.web.server import SaludMovilServer

_STATIC_DIR = Path(__file__).resolve().parent.parent / "redmi_ai" / "web" / "static"


class _DummyRunner(AdbRunner):
    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        return AdbResult(0, "", "")

    def shell(self, command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult:
        return AdbResult(0, "", "")

    def list_devices(self) -> list[AdbDevice]:
        return []

    def resolve_serial(self, requested: str | None = None) -> str:
        return "DUMMY"


class TestWebUiAssets(unittest.TestCase):
    def test_static_files_exist_and_follow_security_and_a11y_rules(self) -> None:
        required = [
            _STATIC_DIR / "index.html",
            _STATIC_DIR / "styles.css",
            _STATIC_DIR / "app.js",
            _STATIC_DIR / "terminal.js",
            _STATIC_DIR / "vendor" / "xterm.js",
            _STATIC_DIR / "vendor" / "xterm.css",
            _STATIC_DIR / "vendor" / "addon-fit.js",
            _STATIC_DIR / "vendor" / "fonts.css",
            _STATIC_DIR / "vendor" / "material-symbols-outlined.woff2",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"Missing static asset: {path}")

        html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('<meta name="color-scheme" content="light dark" />', html)
        self.assertIn('<dialog id="confirm-dialog"', html)
        self.assertNotIn('role="dialog"', html)
        self.assertNotIn('aria-modal', html)
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("cdn.tailwindcss.com", html.lower())
        self.assertNotIn("fonts.googleapis.com", html.lower())
        for view_id in (
            "view-dashboard",
            "view-analyses",
            "view-live-monitor",
            "view-optimizer",
            "view-ads",
            "view-installer",
            "view-history",
            "view-terminal",
            "view-settings",
            "view-os-flasher",
        ):
            self.assertIn(f'id="{view_id}"', html)
        self.assertIn('id="usb-assistant-banner"', html)
        self.assertIn('id="expert-mode-toggle"', html)
        self.assertIn('id="nav-os-flasher"', html)
        self.assertIn('<dialog id="os-codename-dialog"', html)
        self.assertIn('data-view="live-monitor"', html)
        self.assertIn('id="btn-lm-pause-toggle"', html)
        self.assertIn('id="lm-interval-select"', html)
        self.assertIn('id="lm-rows"', html)
        self.assertIn('id="btn-optimize-all"', html)
        self.assertIn('id="btn-free-ram-now"', html)
        self.assertIn('id="btn-trim-caches"', html)
        self.assertIn('id="btn-anim-scale"', html)
        self.assertIn('id="optimizer-ram-suggestions-list"', html)
        self.assertIn('id="optimizer-ads-suggestions-list"', html)
        self.assertIn('id="btn-run-analysis"', html)
        self.assertIn('<dialog id="batch-confirm-dialog"', html)
        for arc_id in ("gauge-ram-arc", "gauge-cpu-arc"):
            self.assertIn(f'id="{arc_id}"', html)
        self.assertIn("from-sidebar-top", html)
        self.assertIn("to-sidebar-bottom", html)

        styles_css = (_STATIC_DIR / "styles.css").read_text(encoding="utf-8")
        fonts_css = (_STATIC_DIR / "vendor" / "fonts.css").read_text(encoding="utf-8")
        for asset_name, text in (
            ("index.html", html),
            ("styles.css", styles_css),
            ("vendor/fonts.css", fonts_css),
        ):
            low = text.lower()
            self.assertNotIn("cdn.tailwindcss.com", low, asset_name)
            self.assertNotIn("fonts.googleapis.com", low, asset_name)
            self.assertNotIn("fonts.gstatic.com", low, asset_name)

        for js_name in ("app.js", "terminal.js"):
            js_text = (_STATIC_DIR / js_name).read_text(encoding="utf-8")
            self.assertNotIn(".innerHTML", js_text, f"Unsafe innerHTML sink in {js_name}")

        term_js = (_STATIC_DIR / "terminal.js").read_text(encoding="utf-8")
        self.assertIn('type: "spawn"', term_js)
        self.assertIn('"spawned"', term_js)
        self.assertIn('"closed"', term_js)
        self.assertNotIn('type: "start"', term_js)

        app_js = (_STATIC_DIR / "app.js").read_text(encoding="utf-8")
        self.assertIn("uninstall_system_user0", app_js)
        self.assertIn("revoke_overlay", app_js)
        self.assertIn("focus_transition", app_js)
        self.assertIn("package: target", app_js)
        self.assertIn("_buildHistoryStatusBadge", app_js)
        self.assertIn("Completada", app_js)
        self.assertIn("Fallida", app_js)
        self.assertIn("Bloqueada", app_js)
        self.assertIn("check_circle", app_js)
        self.assertIn("inline-flex items-center justify-end gap-2", app_js)

    def test_server_serves_index_and_vendored_xterm_with_csp(self) -> None:
        def _get(url: str) -> tuple[int, dict[str, str], str]:
            try:
                with urllib.request.urlopen(url, timeout=3.0) as resp:
                    return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers), exc.read().decode("utf-8", errors="replace")

        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                srv = SaludMovilServer(
                    runner=_DummyRunner(),
                    port=0,
                    token="ui-test-token",
                    logs_dir=Path(tmp),
                )
                await srv.start()
                try:
                    base = f"http://127.0.0.1:{srv.port}"
                    code_unauth, _, _ = await asyncio.to_thread(_get, f"{base}/")
                    self.assertEqual(code_unauth, 401)

                    code_ok, headers, body = await asyncio.to_thread(_get, f"{base}/?token=ui-test-token")
                    self.assertEqual(code_ok, 200)
                    self.assertIn('<meta name="saludmovil-token" content="ui-test-token" />', body)
                    self.assertIn("Content-Security-Policy", headers)

                    code_js, _, xterm_body = await asyncio.to_thread(_get, f"{base}/static/vendor/xterm.js")
                    self.assertEqual(code_js, 200)
                    self.assertGreater(len(xterm_body), 10000)

                    code_css, _, css_body = await asyncio.to_thread(_get, f"{base}/static/styles.css")
                    self.assertEqual(code_css, 200)
                    self.assertIn("bg-light-surface-container-lowest", css_body)

                    code_font, font_headers, _ = await asyncio.to_thread(
                        _get, f"{base}/static/vendor/material-symbols-outlined.woff2"
                    )
                    self.assertEqual(code_font, 200)
                    self.assertEqual(font_headers.get("Content-Type"), "font/woff2")
                finally:
                    await srv.stop()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
