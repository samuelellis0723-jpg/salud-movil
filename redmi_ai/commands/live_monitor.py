"""Live RAM (PSS) and CPU process monitor collector for SaludMovil v1.2."""

from __future__ import annotations

import re
from dataclasses import asdict
from typing import Any

from redmi_ai.android.adb import AdbRunner, run_optional_shell
from redmi_ai.android.packages import _parse_pm_packages
from redmi_ai.android.processes import inspect_processes
from redmi_ai.android.telemetry import collect_live_telemetry
from redmi_ai.commands.inspection import sanitize_payload
from redmi_ai.security.policies import PROTECTED_PACKAGES
from redmi_ai.security.sanitizer import sanitize_serial

_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")


def _extract_package_name(process_name: str) -> str | None:
    base = process_name.split(":", 1)[0].strip()
    if _ANDROID_PKG_RE.fullmatch(base):
        return base
    return None


def _collect_package_sets(
    runner: AdbRunner, serial: str
) -> tuple[set[str], set[str], list[str]]:
    user_pkgs: set[str] = set()
    system_pkgs: set[str] = set()
    unavailable: list[str] = []

    res_u, err_u = run_optional_shell(runner, "pm list packages -3", serial)
    if err_u is not None:
        unavailable.append(f"pm list packages -3: {err_u}")
    elif res_u is not None and res_u.returncode == 0:
        user_pkgs = _parse_pm_packages(res_u.stdout)

    res_s, err_s = run_optional_shell(runner, "pm list packages -s", serial)
    if err_s is not None:
        unavailable.append(f"pm list packages -s: {err_s}")
    elif res_s is not None and res_s.returncode == 0:
        system_pkgs = _parse_pm_packages(res_s.stdout)

    return user_pkgs, system_pkgs, unavailable


def collect_live_monitor(
    runner: AdbRunner,
    serial: str,
    *,
    limit: int = 100,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Collect live RAM, ZRAM, CPU, battery, and ranked active processes over ADB."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 500):
        raise ValueError(f"limit debe ser un entero entre 1 y 500, recibido: {limit!r}")

    telemetry_raw = collect_live_telemetry(runner, serial, top_limit=min(limit, 50))
    telemetry = sanitize_payload(
        asdict(telemetry_raw), include_sensitive=include_sensitive, raw_serial=serial
    )

    proc_report = inspect_processes(runner, serial, limit=limit)
    user_pkgs, system_pkgs, pkg_unavailable = _collect_package_sets(runner, serial)

    merged: dict[str, dict[str, Any]] = {}

    def _row_key(proc_name: str, pid: int | None) -> str:
        return f"pid:{pid}" if pid is not None else f"name:{proc_name}"

    for row in proc_report.top_memory:
        proc_name = str(row.get("process") or "").strip()
        if not proc_name:
            continue
        pid_raw = row.get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) else None
        key = _row_key(proc_name, pid)
        merged[key] = {
            "name": proc_name,
            "pid": pid,
            "ram_mb": round(float(row.get("pss_mb") or 0.0), 1),
            "cpu_pct": 0.0,
            "user": None,
        }

    for row in proc_report.top_cpu:
        proc_name = str(row.get("process") or "").strip()
        if not proc_name:
            continue
        pid_raw = row.get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) else None
        key = _row_key(proc_name, pid)
        cpu_val = round(float(row.get("cpu_percent") or 0.0), 1)
        user_val = str(row.get("user")) if row.get("user") is not None else None
        if key in merged:
            merged[key]["cpu_pct"] = max(float(merged[key]["cpu_pct"]), cpu_val)
            if user_val:
                merged[key]["user"] = user_val
        else:
            merged[key] = {
                "name": proc_name,
                "pid": pid,
                "ram_mb": 0.0,
                "cpu_pct": cpu_val,
                "user": user_val,
            }

    processes: list[dict[str, Any]] = []
    for entry in merged.values():
        proc_name = str(entry["name"])
        package = _extract_package_name(proc_name)
        is_user = bool(package and package in user_pkgs)
        is_system = bool(
            (package and package in system_pkgs) or (package is None) or (not is_user)
        )
        is_protected = (package is None) or (package in PROTECTED_PACKAGES)
        can_disable = (package is not None) and (not is_protected)

        processes.append(
            {
                "name": proc_name,
                "package": package,
                "pid": entry["pid"],
                "ram_mb": entry["ram_mb"],
                "cpu_pct": entry["cpu_pct"],
                "user": entry["user"],
                "is_user": is_user,
                "is_system": is_system,
                "is_protected": is_protected,
                "can_disable": can_disable,
            }
        )

    processes.sort(
        key=lambda item: (-float(item["ram_mb"]), -float(item["cpu_pct"]), str(item["name"]))
    )
    processes = processes[:limit]

    raw_apps_mb = round(sum(float(item["ram_mb"]) for item in processes), 1)
    ram_used_mb = telemetry.get("ram_used_mb")
    ram_total_mb = telemetry.get("ram_total_mb")
    ram_avail_mb = telemetry.get("ram_available_mb")

    if isinstance(ram_used_mb, (int, float)):
        apps_mb = min(raw_apps_mb, float(ram_used_mb))
        system_kernel_mb = max(0.0, round(float(ram_used_mb) - apps_mb, 1))
    else:
        apps_mb = raw_apps_mb
        system_kernel_mb = None

    ram_breakdown = {
        "apps_mb": round(apps_mb, 1),
        "system_kernel_mb": system_kernel_mb,
        "free_mb": ram_avail_mb,
        "total_mb": ram_total_mb,
    }

    all_unavailable = [*proc_report.unavailable, *pkg_unavailable]

    return sanitize_payload(
        {
            "timestamp": telemetry.get("timestamp"),
            "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
            "telemetry": telemetry,
            "ram_breakdown": ram_breakdown,
            "total_processes": len(processes),
            "processes": processes,
            "unavailable": all_unavailable,
        },
        include_sensitive=include_sensitive,
        raw_serial=serial,
    )
