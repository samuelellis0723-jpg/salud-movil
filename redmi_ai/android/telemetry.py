"""Live RAM, ZRAM, battery, and CPU telemetry plus HyperOS memory extension shortcut."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from redmi_ai.android.adb import AdbRunner
from redmi_ai.android.device import _parse_battery, _shell_probe
from redmi_ai.android.processes import _parse_top_output

_MEMINFO_LINE_RE = re.compile(
    r"^(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+)\s+kB",
    re.IGNORECASE,
)
_SWAP_ROW_RE = re.compile(
    r"^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(-?\d+)\s*$"
)
_TOP_CPU_SUMMARY_RE = re.compile(
    r"(\d+(?:\.\d+)?)%cpu\b.*?(\d+(?:\.\d+)?)%idle\b",
    re.IGNORECASE,
)
_BATTERY_TEMP_RE = re.compile(r"^temperature:\s*(-?\d+)\b", re.IGNORECASE)

_MEMORY_EXTENSION_TARGETS: tuple[tuple[str, str, str], ...] = (
    (
        "hyperos_memory_extension",
        "am start -n com.android.settings/com.android.settings.SubSettings "
        "-e :settings:show_fragment com.android.settings.MiuiMemoryExtensionSettings",
        "Ajustes de Extensión de memoria de HyperOS abiertos en el teléfono.",
    ),
    (
        "internal_storage_settings",
        "am start -a android.settings.INTERNAL_STORAGE_SETTINGS",
        "Ajustes de almacenamiento abiertos (busca 'Extensión de memoria' en Ajustes adicionales).",
    ),
    (
        "android_settings",
        "am start -a android.settings.SETTINGS",
        "Ajustes del sistema abiertos (ve a Ajustes adicionales > Extensión de memoria).",
    ),
)


@dataclass
class LiveTelemetry:
    """Lightweight live telemetry snapshot for periodic WebSocket updates."""

    timestamp: str
    battery_level: int | None
    battery_status: str | None
    battery_temp_c: float | None
    ram_total_mb: int | None
    ram_available_mb: int | None
    ram_used_mb: int | None
    ram_used_percent: float | None
    zram_total_mb: int | None
    zram_used_mb: int | None
    zram_free_mb: int | None
    zram_used_percent: float | None
    zram_devices: list[dict[str, object]] = field(default_factory=list)
    cpu_usage_percent: float | None = None
    top_cpu: list[dict[str, object]] = field(default_factory=list)
    unavailable: dict[str, str] = field(default_factory=dict)


def _parse_meminfo_extended(stdout: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in stdout.splitlines():
        match = _MEMINFO_LINE_RE.match(line.strip())
        if match:
            values[match.group(1).lower()] = int(match.group(2))
    return values


def _parse_swaps(stdout: str) -> list[dict[str, object]]:
    devices: list[dict[str, object]] = []
    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.lower().startswith("filename"):
            continue
        match = _SWAP_ROW_RE.match(stripped)
        if not match:
            continue
        dev_name, swap_type, size_kb_s, used_kb_s, prio_s = match.groups()
        size_kb = int(size_kb_s)
        used_kb = int(used_kb_s)
        devices.append(
            {
                "device": dev_name,
                "type": swap_type,
                "size_mb": round(size_kb / 1024),
                "used_mb": round(used_kb / 1024),
                "priority": int(prio_s),
                "is_zram": "zram" in dev_name.lower(),
            }
        )
    return devices


def _parse_battery_temp(stdout: str) -> float | None:
    for line in stdout.splitlines():
        match = _BATTERY_TEMP_RE.match(line.strip())
        if match:
            return round(int(match.group(1)) / 10.0, 1)
    return None


def _parse_cpu_summary(stdout: str, top_entries: list[dict[str, object]]) -> float | None:
    for line in stdout.splitlines():
        match = _TOP_CPU_SUMMARY_RE.search(line)
        if match:
            total_cpu = float(match.group(1))
            idle_cpu = float(match.group(2))
            if total_cpu > 0:
                used = max(0.0, min(100.0, ((total_cpu - idle_cpu) / total_cpu) * 100.0))
                return round(used, 1)
    if top_entries:
        total = sum(float(item.get("cpu_percent") or 0.0) for item in top_entries)
        return round(min(100.0, total), 1)
    return None


def collect_live_telemetry(
    runner: AdbRunner, serial: str, *, top_limit: int = 8
) -> LiveTelemetry:
    """Collect lightweight live RAM, ZRAM, battery, and CPU metrics over ADB."""
    unavailable: dict[str, str] = {}

    ram_total_mb: int | None = None
    ram_available_mb: int | None = None
    ram_used_mb: int | None = None
    ram_used_percent: float | None = None
    swap_total_kb: int | None = None
    swap_free_kb: int | None = None

    mem_res, mem_err = _shell_probe(runner, "cat /proc/meminfo", serial)
    if mem_err is not None:
        unavailable["meminfo"] = mem_err
    else:
        assert mem_res is not None
        mem_vals = _parse_meminfo_extended(mem_res.stdout)
        if "memtotal" in mem_vals:
            ram_total_mb = round(mem_vals["memtotal"] / 1024)
        if "memavailable" in mem_vals:
            ram_available_mb = round(mem_vals["memavailable"] / 1024)
        if ram_total_mb is not None and ram_available_mb is not None and ram_total_mb > 0:
            ram_used_mb = max(0, ram_total_mb - ram_available_mb)
            ram_used_percent = round((ram_used_mb / ram_total_mb) * 100.0, 1)
        swap_total_kb = mem_vals.get("swaptotal")
        swap_free_kb = mem_vals.get("swapfree")

    zram_devices: list[dict[str, object]] = []
    zram_total_mb: int | None = None
    zram_used_mb: int | None = None
    zram_free_mb: int | None = None
    zram_used_percent: float | None = None

    swaps_res, swaps_err = _shell_probe(runner, "cat /proc/swaps", serial)
    if swaps_err is not None:
        unavailable["swaps"] = swaps_err
    else:
        assert swaps_res is not None
        zram_devices = _parse_swaps(swaps_res.stdout)
        zram_only = [d for d in zram_devices if d.get("is_zram")]
        target_devs = zram_only or zram_devices
        if target_devs:
            zram_total_mb = sum(int(d["size_mb"]) for d in target_devs)
            zram_used_mb = sum(int(d["used_mb"]) for d in target_devs)
            zram_free_mb = max(0, zram_total_mb - zram_used_mb)
            if zram_total_mb > 0:
                zram_used_percent = round((zram_used_mb / zram_total_mb) * 100.0, 1)

    if zram_total_mb is None and swap_total_kb is not None and swap_free_kb is not None:
        zram_total_mb = round(swap_total_kb / 1024)
        zram_free_mb = round(swap_free_kb / 1024)
        zram_used_mb = max(0, zram_total_mb - zram_free_mb)
        if zram_total_mb > 0:
            zram_used_percent = round((zram_used_mb / zram_total_mb) * 100.0, 1)

    battery_level: int | None = None
    battery_status: str | None = None
    battery_temp_c: float | None = None
    bat_res, bat_err = _shell_probe(runner, "dumpsys battery", serial)
    if bat_err is not None:
        unavailable["battery"] = bat_err
    else:
        assert bat_res is not None
        battery_level, battery_status = _parse_battery(bat_res.stdout)
        battery_temp_c = _parse_battery_temp(bat_res.stdout)

    cpu_usage_percent: float | None = None
    top_cpu: list[dict[str, object]] = []
    top_res, top_err = _shell_probe(runner, "top -n 1 -b", serial)
    if top_err is not None:
        unavailable["cpu"] = top_err
    else:
        assert top_res is not None
        top_cpu = _parse_top_output(top_res.stdout, top_limit)
        cpu_usage_percent = _parse_cpu_summary(top_res.stdout, top_cpu)

    return LiveTelemetry(
        timestamp=datetime.now(timezone.utc).isoformat(),
        battery_level=battery_level,
        battery_status=battery_status,
        battery_temp_c=battery_temp_c,
        ram_total_mb=ram_total_mb,
        ram_available_mb=ram_available_mb,
        ram_used_mb=ram_used_mb,
        ram_used_percent=ram_used_percent,
        zram_total_mb=zram_total_mb,
        zram_used_mb=zram_used_mb,
        zram_free_mb=zram_free_mb,
        zram_used_percent=zram_used_percent,
        zram_devices=zram_devices,
        cpu_usage_percent=cpu_usage_percent,
        top_cpu=top_cpu,
        unavailable=unavailable,
    )


def open_hyperos_memory_extension(runner: AdbRunner, serial: str) -> dict[str, object]:
    """Open HyperOS Memory Extension settings (or Android settings fallback) without root."""
    errors: list[str] = []
    for target_name, command, success_message in _MEMORY_EXTENSION_TARGETS:
        res, err = _shell_probe(runner, command, serial)
        if err is not None:
            errors.append(f"{target_name}: {err}")
            continue
        assert res is not None
        combined = f"{res.stderr}\n{res.stdout}".lower()
        if "error:" in combined or "exception" in combined or "does not exist" in combined:
            errors.append(f"{target_name}: no disponible en esta compilación")
            continue
        return {
            "status": "ok",
            "opened_target": target_name,
            "message": success_message,
            "unavailable": errors,
        }
    return {
        "status": "unavailable",
        "opened_target": None,
        "message": "No fue posible abrir los ajustes de Extensión de memoria desde ADB.",
        "unavailable": errors,
    }
