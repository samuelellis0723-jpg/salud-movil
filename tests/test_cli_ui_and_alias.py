"""Unit tests for `redmi-ai ui` subcommand, `saludmovil` alias, and packaging."""

from __future__ import annotations

import io
import subprocess
import sys
import tomllib
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from redmi_ai.cli import main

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


if __name__ == "__main__":
    unittest.main()
