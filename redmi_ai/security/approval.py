"""Human-in-the-loop interactive TTY approval gate for controlled actions."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TextIO

_CONFIRMATION_TOKENS: frozenset[str] = frozenset({"SI", "CONFIRMAR"})


@dataclass(frozen=True)
class ActionPlan:
    """Description of a controlled device action awaiting explicit human approval."""

    action: str
    target: str
    reason: str
    risk: str
    rollback_command: str


def is_interactive(stdin: TextIO | None = None) -> bool:
    """Return True only when the input stream is attached to an interactive TTY."""
    stream = sys.stdin if stdin is None else stdin
    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except ValueError:
        return False


def require_human_confirmation(
    plan: ActionPlan,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> bool:
    """Require an interactive TTY and exact `SI` or `CONFIRMAR` response before proceeding."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    if not is_interactive(in_stream):
        out_stream.write(
            "Acción rechazada: se requiere una terminal interactiva (TTY) "
            "para confirmación humana manual.\n"
        )
        flush = getattr(out_stream, "flush", None)
        if callable(flush):
            flush()
        return False

    summary = (
        f"\n--- Confirmación requerida ---\n"
        f"Acción   : {plan.action}\n"
        f"Objetivo : {plan.target}\n"
        f"Motivo   : {plan.reason}\n"
        f"Riesgo   : {plan.risk}\n"
        f"Rollback : {plan.rollback_command}\n"
        f"Escriba 'SI' o 'CONFIRMAR' para ejecutar (cualquier otro texto cancela): "
    )
    out_stream.write(summary)
    flush = getattr(out_stream, "flush", None)
    if callable(flush):
        flush()

    response = in_stream.readline()
    if not response:
        return False
    return response.strip().upper() in _CONFIRMATION_TOKENS
