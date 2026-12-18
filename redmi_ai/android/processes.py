"""Inspection of running Android processes by RAM (PSS) and CPU usage."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from redmi_ai.android.adb import AdbRunner, run_optional_shell
from redmi_ai.android.packages import _command_failure_reason

_MEMINFO_ROW_RE = re.compile(r"^([\d,]+)\s*(?:K|kB)\s*:\s*(.+)$", re.IGNORECASE)
_MEMINFO_PROC_PID_RE = re.compile(
    r"^(.+?)\s*\(\s*pid\s+(\d+)(?:\s*/.*)?\)\s*$", re.IGNORECASE
)


@dataclass(frozen=True)
class ProcessReport:
    """Top processes ranked by memory (PSS) and CPU usage."""

    top_memory: list[dict[str, object]] = field(default_factory=list)
    top_cpu: list[dict[str, object]] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)


def _parse_meminfo_pss(stdout: str, limit: int) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    in_pss_section = False

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            if in_pss_section:
                break
            continue

        lowered = stripped.lower()
        if lowered == "total pss by process:":
            in_pss_section = True
            continue

        if not in_pss_section:
            continue

        if lowered.startswith("total pss by ") or lowered.startswith("total ram:"):
            break

        row_match = _MEMINFO_ROW_RE.match(stripped)
        if not row_match:
            continue

        pss_kb = int(row_match.group(1).replace(",", ""))
        rest = row_match.group(2).strip()
        pid: int | None = None
        proc_name = rest
        pid_match = _MEMINFO_PROC_PID_RE.match(rest)
        if pid_match:
            proc_name = pid_match.group(1).strip()
            pid = int(pid_match.group(2))

        entries.append(
            {
                "process": proc_name,
                "pid": pid,
                "pss_kb": pss_kb,
                "pss_mb": round(pss_kb / 1024, 1),
            }
        )

    entries.sort(key=lambda item: int(item["pss_kb"]), reverse=True)
    return entries[:limit]


def _tokenize_top_header(header_line: str) -> list[str]:
    normalized = re.sub(r"\[([^\]]+)\]", r" \1 ", header_line)
    return [tok.upper() for tok in normalized.split()]


def _parse_percent(raw: str) -> float | None:
    cleaned = raw.strip().rstrip("%")
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_top_output(stdout: str, limit: int) -> list[dict[str, object]]:
    headers: list[str] | None = None
    entries: list[dict[str, object]] = []

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        if headers is None:
            candidate = _tokenize_top_header(stripped)
            if "PID" in candidate and ("%CPU" in candidate or "CPU%" in candidate):
                headers = candidate
            continue

        tokens = stripped.split(None, len(headers) - 1)
        if len(tokens) < len(headers):
            continue

        pid_idx = headers.index("PID")
        if not tokens[pid_idx].isdigit():
            continue

        cpu_idx = (
            headers.index("%CPU") if "%CPU" in headers else headers.index("CPU%")
        )
        cpu_percent = _parse_percent(tokens[cpu_idx])
        if cpu_percent is None:
            continue

        user: str | None = None
        for user_col in ("USER", "UID"):
            if user_col in headers:
                user = tokens[headers.index(user_col)]
                break

        mem_percent: float | None = None
        if "%MEM" in headers:
            mem_percent = _parse_percent(tokens[headers.index("%MEM")])

        proc_name = tokens[-1]
        for cmd_col in ("ARGS", "NAME", "CMD", "COMMAND"):
            if cmd_col in headers:
                proc_name = tokens[headers.index(cmd_col)].strip()
                break

        entries.append(
            {
                "process": proc_name,
                "pid": int(tokens[pid_idx]),
                "user": user,
                "cpu_percent": cpu_percent,
                "mem_percent": mem_percent,
            }
        )

    entries.sort(key=lambda item: float(item["cpu_percent"]), reverse=True)
    return entries[:limit]


def inspect_processes(
    runner: AdbRunner, serial: str, limit: int = 15
) -> ProcessReport:
    """Inspect top processes by PSS memory (`dumpsys meminfo`) and CPU (`top -n 1 -b`)."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError(
            f"limit debe ser un entero positivo, recibido: {limit!r}"
        )

    unavailable: list[str] = []

    top_memory: list[dict[str, object]] = []
    mem_res, mem_adb_err = run_optional_shell(runner, "dumpsys meminfo", serial)
    if mem_adb_err is not None:
        unavailable.append(f"dumpsys meminfo: {mem_adb_err}")
    else:
        assert mem_res is not None
        mem_err = _command_failure_reason(mem_res)
        if mem_err is not None:
            unavailable.append(f"dumpsys meminfo: {mem_err}")
        elif not mem_res.stdout.strip():
            unavailable.append("dumpsys meminfo: salida vacía")
        else:
            top_memory = _parse_meminfo_pss(mem_res.stdout, limit=limit)
            if not top_memory:
                unavailable.append(
                    "dumpsys meminfo: no se encontraron entradas en 'Total PSS by process'"
                )

    top_cpu: list[dict[str, object]] = []
    top_res, top_adb_err = run_optional_shell(runner, "top -n 1 -b", serial)
    if top_adb_err is not None:
        unavailable.append(f"top -n 1 -b: {top_adb_err}")
    else:
        assert top_res is not None
        top_err = _command_failure_reason(top_res)
        if top_err is not None:
            unavailable.append(f"top -n 1 -b: {top_err}")
        elif not top_res.stdout.strip():
            unavailable.append("top -n 1 -b: salida vacía")
        else:
            top_cpu = _parse_top_output(top_res.stdout, limit=limit)
            if not top_cpu:
                unavailable.append(
                    "top -n 1 -b: no se pudieron interpretar filas de procesos"
                )

    return ProcessReport(
        top_memory=top_memory,
        top_cpu=top_cpu,
        unavailable=unavailable,
    )
