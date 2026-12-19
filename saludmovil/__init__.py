"""SaludMovil CLI alias delegating to `redmi_ai.cli:main`."""

from __future__ import annotations

from redmi_ai.android.adb import AdbRunner
from redmi_ai.cli import main as _redmi_main


def main(argv: list[str] | None = None, runner: AdbRunner | None = None) -> int:
    """Run the SaludMovil CLI entrypoint."""
    return _redmi_main(argv, runner=runner, prog="saludmovil")


__all__ = ["main"]
