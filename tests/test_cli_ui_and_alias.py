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


if __name__ == "__main__":
    unittest.main()
