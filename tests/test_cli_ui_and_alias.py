"""Unit tests for `redmi-ai ui` subcommand, `saludmovil` alias, and packaging."""

from __future__ import annotations

import asyncio
import io
import socket
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from redmi_ai.android.adb import SubprocessAdbRunner
from redmi_ai.cli import _start_ui_server_with_fallback, main

_ROOT = Path(__file__).resolve().parent.parent


class TestCliUiAndAlias(unittest.TestCase):
    def test_ui_subcommand_refuses_non_loopback_host(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["ui", "--host", "0.0.0.0", "--no-browser"])
        self.assertEqual(code, 2)
        self.assertIn("127.0.0.1", err.getvalue())

    def test_saludmovil_alias_and_ui_help_work(self) -> None:
        res_sm = subprocess.run(
            [sys.executable, "-m", "saludmovil", "--help"],
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_sm.returncode, 0, res_sm.stderr)
        self.assertIn("saludmovil", res_sm.stdout)
        for subcmd in ("status", "inspect", "apps", "permissions", "storage", "processes", "ads", "report", "app", "permission", "ui"):
            self.assertIn(subcmd, res_sm.stdout)

        res_ui = subprocess.run(
            [sys.executable, "-m", "redmi_ai", "ui", "--help"],
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ui.returncode, 0, res_ui.stderr)
        self.assertIn("--no-browser", res_ui.stdout)
        self.assertIn("--port", res_ui.stdout)

    def test_pyproject_defines_both_scripts_and_package_data(self) -> None:
        data = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = data["project"]["scripts"]
        self.assertEqual(scripts["redmi-ai"], "redmi_ai.cli:main")
        self.assertEqual(scripts["saludmovil"], "saludmovil:main")
        include = data["tool"]["setuptools"]["packages"]["find"]["include"]
        self.assertIn("redmi_ai*", include)
        self.assertIn("saludmovil*", include)
        pkg_data = data["tool"]["setuptools"]["package-data"]
        self.assertIn("redmi_ai.web", pkg_data)

    def test_start_ui_server_skips_occupied_port_automatically(self) -> None:
        async def scenario() -> None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            busy_port = sock.getsockname()[1]
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    srv = await _start_ui_server_with_fallback(
                        runner=SubprocessAdbRunner(),
                        host="127.0.0.1",
                        requested_port=None,
                        logs_dir=Path(tmp),
                        include_sensitive=False,
                        telemetry_interval=4.0,
                        candidate_ports=(busy_port, 0),
                    )
                    try:
                        self.assertNotEqual(srv.port, busy_port)
                        self.assertGreater(srv.port, 0)
                    finally:
                        await srv.stop()
            finally:
                sock.close()

        asyncio.run(scenario())

    def test_session_file_helpers_and_desktop_launcher_assets(self) -> None:
        import json
        import os
        import stat
        from redmi_ai.cli import _remove_session_file, _write_session_file

        with tempfile.TemporaryDirectory() as tmp:
            session_path = Path(tmp) / "saludmovil" / "session.json"
            _write_session_file(session_path, pid=12345, port=8765, url="http://127.0.0.1:8765/?token=abc")
            self.assertTrue(session_path.is_file())
            mode = stat.S_IMODE(os.stat(session_path).st_mode)
            self.assertEqual(mode, 0o600)
            payload = json.loads(session_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["pid"], 12345)
            self.assertEqual(payload["port"], 8765)

            _remove_session_file(session_path, pid=99999)
            self.assertTrue(session_path.exists())
            _remove_session_file(session_path, pid=12345)
            self.assertFalse(session_path.exists())

        root = Path(__file__).resolve().parent.parent
        self.assertTrue((root / "assets" / "saludmovil.svg").is_file())
        launch_sh = root / "scripts" / "launch-saludmovil.sh"
        install_sh = root / "scripts" / "install-desktop-entry.sh"
        self.assertTrue(launch_sh.is_file())
        self.assertTrue(install_sh.is_file())
        self.assertTrue(os.access(launch_sh, os.X_OK))
        self.assertTrue(os.access(install_sh, os.X_OK))

    def test_launch_script_reuses_live_server_and_invokes_xdg_open(self) -> None:
        import os
        import subprocess
        import time
        from redmi_ai.cli import _write_session_file
        from redmi_ai.web.server import SaludMovilServer

        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                cache_home = tmp_path / "cache"
                bin_dir = tmp_path / "bin"
                bin_dir.mkdir(parents=True)
                opened_log = tmp_path / "opened_url.txt"
                stub_xdg = bin_dir / "xdg-open"
                stub_xdg.write_text(
                    f"#!/usr/bin/env bash\nprintf '%s' \"$1\" > {str(opened_log)!r}\n",
                    encoding="utf-8",
                )
                os.chmod(stub_xdg, 0o755)

                srv = SaludMovilServer(
                    port=0,
                    token="launch-test-tok",
                    logs_dir=tmp_path / "logs",
                    reports_dir=tmp_path / "reports",
                )
                await srv.start()
                try:
                    session_path = cache_home / "saludmovil" / "session.json"
                    _write_session_file(
                        session_path, pid=os.getpid(), port=srv.port, url=srv.url
                    )
                    future = time.time() + 60.0
                    os.utime(session_path, (future, future))

                    env = os.environ.copy()
                    env["XDG_CACHE_HOME"] = str(cache_home)
                    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

                    launch_sh = Path(__file__).resolve().parent.parent / "scripts" / "launch-saludmovil.sh"
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        ["bash", str(launch_sh)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertTrue(opened_log.is_file())
                    self.assertEqual(opened_log.read_text(encoding="utf-8"), srv.url)
                finally:
                    await srv.stop()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
