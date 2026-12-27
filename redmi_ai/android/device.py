"""Device hardware, OS/HyperOS detection, RAM, battery, and ADB capability probes."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from redmi_ai.android.adb import AdbResult, AdbRunner, run_optional_shell

_GETPROP_KEYS = (
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.product.device",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.mi.os.version.name",
    "ro.miui.ui.version.name",
    "ro.build.version.incremental",
    "ro.hardware",
)

_EXTENDED_GETPROP_KEYS = (
    "ro.board.platform",
    "ro.soc.model",
    "ro.product.cpu.abi",
    "ro.product.cpu.abilist",
    "ro.boot.slot_suffix",
    "ro.build.ab_update",
    "ro.treble.enabled",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
)

_BATTERY_STATUS_MAP = {
    "1": "Unknown",
    "2": "Charging",
    "3": "Discharging",
    "4": "Not charging",
    "5": "Full",
}

_CAPABILITY_PROBES: tuple[tuple[str, str], ...] = (
    ("pm_list", "pm list packages android"),
    ("dumpsys_package", "dumpsys package com.android.settings"),
    ("dumpsys_notification", "dumpsys notification"),
    ("appops", "appops get com.android.settings"),
    ("settings", "settings get global development_settings_enabled"),
)


@dataclass
class DeviceInfo:
    """Normalized device snapshot collected over read-only ADB shell commands."""

    manufacturer: str
    brand: str
    model: str
    device: str
    android_version: str
    sdk_int: int | None
    os_flavor: str
    os_version: str
    hardware: str
    ram_total_mb: int | None
    ram_available_mb: int | None
    battery_level: int | None
    battery_status: str | None
    adb_capabilities: dict[str, bool] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)
    soc: str = ""
    abi: str = ""
    ab_partitions: bool | None = None
    slot_suffix: str = ""
    treble_enabled: bool | None = None
    bootloader_state: str = "unknown"
    verified_boot_state: str = ""


_STDERR_FAILURE_MARKERS = (
    "permission denied",
    "permission denial:",
    "securityexception",
    "can't find service:",
)

_STDOUT_FAILURE_PREFIXES = (
    "permission denial:",
    "can't find service:",
    "securityexception:",
    "java.lang.securityexception:",
    "permission denied",
)


def _failure_reason(result: AdbResult) -> str | None:
    combined = f"{result.stderr}\n{result.stdout}".strip()
    if result.returncode != 0:
        return combined or f"código de salida {result.returncode}"

    stderr_lower = result.stderr.lower()
    if any(marker in stderr_lower for marker in _STDERR_FAILURE_MARKERS):
        return combined

    non_empty_lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    for line in non_empty_lines[:3]:
        lowered = line.lower()
        if lowered.startswith(_STDOUT_FAILURE_PREFIXES):
            return combined
        if len(non_empty_lines) <= 2 and "permission denied" in lowered:
            return combined
    return None


def _shell_probe(
    runner: AdbRunner, command: str, serial: str
) -> tuple[AdbResult | None, str | None]:
    res, adb_err = run_optional_shell(runner, command, serial)
    if adb_err is not None:
        return None, adb_err
    assert res is not None
    reason = _failure_reason(res)
    if reason is not None:
        return None, reason
    return res, None


def _collect_properties(
    runner: AdbRunner, serial: str, unavailable: dict[str, str]
) -> dict[str, str]:
    props: dict[str, str] = {}
    failed_keys: list[str] = []
    for key in _GETPROP_KEYS:
        res, reason = _shell_probe(runner, f"getprop {key}", serial)
        if reason is not None:
            failed_keys.append(f"{key}: {reason}")
            props[key] = ""
        else:
            assert res is not None
            props[key] = res.stdout.strip()
    if failed_keys:
        unavailable["properties"] = "; ".join(failed_keys)
    return props


def _detect_os_flavor_and_version(props: dict[str, str]) -> tuple[str, str]:
    mi_os = props.get("ro.mi.os.version.name", "").strip()
    miui_ui = props.get("ro.miui.ui.version.name", "").strip()
    incremental = props.get("ro.build.version.incremental", "").strip()
    release = props.get("ro.build.version.release", "").strip()

    inc_upper = incremental.upper()
    is_hyperos = bool(mi_os) or inc_upper.startswith("OS") or inc_upper.startswith("V816") or miui_ui.upper() == "V816"
    if is_hyperos:
        if mi_os and "." in mi_os and len(mi_os) > 5:
            version = mi_os
        elif incremental:
            version = incremental
        else:
            version = mi_os or "HyperOS"
        return ("HyperOS", version)

    if miui_ui:
        return ("MIUI", incremental or miui_ui)

    if release:
        return ("Android", release)

    return ("Unknown", incremental)


def _parse_meminfo(output: str) -> tuple[int | None, int | None]:
    total_kb: int | None = None
    avail_kb: int | None = None
    for line in output.splitlines():
        match = re.match(r"^(MemTotal|MemAvailable):\s+(\d+)\s+kB", line.strip(), re.IGNORECASE)
        if not match:
            continue
        key = match.group(1).lower()
        val_kb = int(match.group(2))
        if key == "memtotal":
            total_kb = val_kb
        elif key == "memavailable":
            avail_kb = val_kb
    total_mb = total_kb // 1024 if total_kb is not None else None
    avail_mb = avail_kb // 1024 if avail_kb is not None else None
    return (total_mb, avail_mb)


def _parse_battery(output: str) -> tuple[int | None, str | None]:
    level: int | None = None
    status: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("level:"):
            raw_val = stripped.split(":", 1)[1].strip()
            if raw_val.isdigit():
                level = int(raw_val)
        elif stripped.startswith("status:"):
            raw_status = stripped.split(":", 1)[1].strip()
            if raw_status:
                status = _BATTERY_STATUS_MAP.get(raw_status, raw_status)
    return (level, status)


def _probe_capabilities(
    runner: AdbRunner, serial: str, unavailable: dict[str, str]
) -> dict[str, bool]:
    capabilities: dict[str, bool] = {}
    for cap_name, command in _CAPABILITY_PROBES:
        _, reason = _shell_probe(runner, command, serial)
        if reason is not None:
            capabilities[cap_name] = False
            unavailable[cap_name] = reason
        else:
            capabilities[cap_name] = True
    return capabilities


def _collect_extended_properties(runner: AdbRunner, serial: str) -> dict[str, str]:
    """Probe optional SoC/ABI/A-B/Treble/Bootloader properties without failing core info."""
    extra: dict[str, str] = {}
    for key in _EXTENDED_GETPROP_KEYS:
        res, reason = _shell_probe(runner, f"getprop {key}", serial)
        if reason is None and res is not None:
            extra[key] = res.stdout.strip()
        else:
            extra[key] = ""
    return extra


def collect_device_info(runner: AdbRunner, serial: str) -> DeviceInfo:
    """Collect hardware, OS flavor/version, RAM, battery, and ADB capability status."""
    unavailable: dict[str, str] = {}
    props = _collect_properties(runner, serial, unavailable)
    ext = _collect_extended_properties(runner, serial)

    sdk_raw = props.get("ro.build.version.sdk", "").strip()
    sdk_int: int | None = int(sdk_raw) if sdk_raw.isdigit() else None

    os_flavor, os_version = _detect_os_flavor_and_version(props)

    ram_total_mb: int | None = None
    ram_available_mb: int | None = None
    mem_res, mem_err = _shell_probe(runner, "cat /proc/meminfo", serial)
    if mem_err is not None:
        unavailable["meminfo"] = mem_err
    else:
        assert mem_res is not None
        ram_total_mb, ram_available_mb = _parse_meminfo(mem_res.stdout)
        if ram_total_mb is None:
            unavailable["meminfo"] = "No se encontró MemTotal en /proc/meminfo"

    battery_level: int | None = None
    battery_status: str | None = None
    bat_res, bat_err = _shell_probe(runner, "dumpsys battery", serial)
    if bat_err is not None:
        unavailable["battery"] = bat_err
    elif bat_res is not None and not bat_res.stdout.strip():
        unavailable["battery"] = "Salida vacía de dumpsys battery"
    else:
        assert bat_res is not None
        battery_level, battery_status = _parse_battery(bat_res.stdout)
        if battery_level is None and battery_status is None:
            unavailable["battery"] = "No se pudieron interpretar campos de dumpsys battery"

    capabilities = _probe_capabilities(runner, serial, unavailable)

    soc = ext.get("ro.soc.model") or ext.get("ro.board.platform") or props.get("ro.hardware", "")
    abi = ext.get("ro.product.cpu.abi") or (ext.get("ro.product.cpu.abilist", "").split(",")[0].strip())
    slot_suffix = ext.get("ro.boot.slot_suffix", "")
    ab_raw = ext.get("ro.build.ab_update", "").lower()
    if ab_raw == "true" or bool(slot_suffix):
        ab_partitions: bool | None = True
    elif ab_raw == "false":
        ab_partitions = False
    else:
        ab_partitions = None

    treble_raw = ext.get("ro.treble.enabled", "").lower()
    treble_enabled: bool | None = (
        True if treble_raw == "true" else False if treble_raw == "false" else None
    )

    verified_boot = ext.get("ro.boot.verifiedbootstate", "").lower()
    flash_locked = ext.get("ro.boot.flash.locked", "")
    if flash_locked == "0" or verified_boot == "orange":
        bootloader_state = "unlocked"
    elif flash_locked == "1" or verified_boot == "green":
        bootloader_state = "locked"
    else:
        bootloader_state = "unknown"

    return DeviceInfo(
        manufacturer=props.get("ro.product.manufacturer", ""),
        brand=props.get("ro.product.brand", ""),
        model=props.get("ro.product.model", ""),
        device=props.get("ro.product.device", ""),
        android_version=props.get("ro.build.version.release", ""),
        sdk_int=sdk_int,
        os_flavor=os_flavor,
        os_version=os_version,
        hardware=props.get("ro.hardware", ""),
        ram_total_mb=ram_total_mb,
        ram_available_mb=ram_available_mb,
        battery_level=battery_level,
        battery_status=battery_status,
        adb_capabilities=capabilities,
        unavailable=unavailable,
        soc=soc,
        abi=abi,
        ab_partitions=ab_partitions,
        slot_suffix=slot_suffix,
        treble_enabled=treble_enabled,
        bootloader_state=bootloader_state,
        verified_boot_state=verified_boot,
    )
