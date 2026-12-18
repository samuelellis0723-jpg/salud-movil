"""Full read-only device inspection orchestration and Markdown/JSON report rendering."""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redmi_ai.android.adb import AdbRunner
from redmi_ai.android.ads import AdInvestigationReport, investigate_ads
from redmi_ai.android.device import DeviceInfo, collect_device_info
from redmi_ai.android.packages import (
    PACKAGE_FALLBACK_WARNINGS,
    PackageRecord,
    list_packages,
)
from redmi_ai.android.permissions import PermissionAudit, inspect_permissions
from redmi_ai.android.processes import ProcessReport, inspect_processes
from redmi_ai.android.storage import StorageReport, inspect_storage
from redmi_ai.security.sanitizer import sanitize_path, sanitize_serial, sanitize_text

_NON_FILENAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_DASH_RE = re.compile(r"-{2,}")
_EXT_RE = re.compile(r"[A-Za-z0-9]+")


def _can_redact_raw_serial(raw_serial: str) -> bool:
    return len(raw_serial) > 4 and any(
        ch.isdigit() or ch.isupper() or ch in "-_:" for ch in raw_serial
    )


def sanitize_string(
    value: str, *, include_sensitive: bool = False, raw_serial: str = ""
) -> str:
    """Redact PII and optional raw serial occurrences in a string unless enabled."""
    if include_sensitive or not value:
        return value
    sanitized = sanitize_text(value, include_sensitive=False)
    if raw_serial and _can_redact_raw_serial(raw_serial) and raw_serial in sanitized:
        sanitized = sanitized.replace(
            raw_serial, sanitize_serial(raw_serial, include_sensitive=False)
        )
    return sanitized


def sanitize_payload(
    value: Any, *, include_sensitive: bool = False, raw_serial: str = ""
) -> Any:
    """Recursively redact PII across nested dicts, lists, and strings."""
    if include_sensitive:
        return value
    if isinstance(value, str):
        return sanitize_string(value, include_sensitive=False, raw_serial=raw_serial)
    if isinstance(value, list):
        return [
            sanitize_payload(item, include_sensitive=False, raw_serial=raw_serial)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            sanitize_payload(item, include_sensitive=False, raw_serial=raw_serial)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: sanitize_payload(val, include_sensitive=False, raw_serial=raw_serial)
            for key, val in value.items()
        }
    return value


def device_info_to_dict(
    info: DeviceInfo, *, include_sensitive: bool = False, raw_serial: str = ""
) -> dict[str, object]:
    """Convert DeviceInfo into a sanitized JSON-serializable dictionary."""
    return sanitize_payload(
        asdict(info), include_sensitive=include_sensitive, raw_serial=raw_serial
    )


def extract_package_unavailable(packages: list[PackageRecord]) -> list[str]:
    """Collect unique package-listing fallback warnings from PackageRecord.notes."""
    warnings: list[str] = []
    seen: set[str] = set()
    for pkg in packages:
        notes = pkg.notes or ""
        if not notes:
            continue
        for warning in PACKAGE_FALLBACK_WARNINGS:
            if warning in notes and warning not in seen:
                seen.add(warning)
                warnings.append(warning)
    return warnings


def packages_to_dict(
    packages: list[PackageRecord],
    *,
    include_sensitive: bool = False,
    raw_serial: str = "",
) -> dict[str, object]:
    """Summarize and serialize package inventory records."""
    serialized = [
        sanitize_payload(
            asdict(pkg), include_sensitive=include_sensitive, raw_serial=raw_serial
        )
        for pkg in packages
    ]
    known_ad_packages = [pkg for pkg in serialized if pkg.get("known_ad_related")]
    unavailable = sanitize_payload(
        extract_package_unavailable(packages),
        include_sensitive=include_sensitive,
        raw_serial=raw_serial,
    )
    return {
        "total": len(serialized),
        "system_count": sum(1 for pkg in serialized if pkg.get("is_system")),
        "user_count": sum(1 for pkg in serialized if not pkg.get("is_system")),
        "disabled_count": sum(1 for pkg in serialized if not pkg.get("is_enabled")),
        "known_ad_count": len(known_ad_packages),
        "known_ad_packages": known_ad_packages,
        "packages": serialized,
        "unavailable": unavailable,
    }


def permissions_to_dict(
    audit: PermissionAudit, *, include_sensitive: bool = False, raw_serial: str = ""
) -> dict[str, object]:
    """Convert PermissionAudit into a sanitized JSON-serializable dictionary."""
    return sanitize_payload(
        asdict(audit), include_sensitive=include_sensitive, raw_serial=raw_serial
    )


def storage_to_dict(
    report: StorageReport, *, include_sensitive: bool = False, raw_serial: str = ""
) -> dict[str, object]:
    """Convert StorageReport into a sanitized JSON-serializable dictionary."""
    return sanitize_payload(
        asdict(report), include_sensitive=include_sensitive, raw_serial=raw_serial
    )


def processes_to_dict(
    report: ProcessReport, *, include_sensitive: bool = False, raw_serial: str = ""
) -> dict[str, object]:
    """Convert ProcessReport into a sanitized JSON-serializable dictionary."""
    return sanitize_payload(
        asdict(report), include_sensitive=include_sensitive, raw_serial=raw_serial
    )


def ads_to_dict(
    report: AdInvestigationReport,
    *,
    include_sensitive: bool = False,
    raw_serial: str = "",
) -> dict[str, object]:
    """Convert AdInvestigationReport into a sanitized JSON-serializable dictionary."""
    return sanitize_payload(
        asdict(report), include_sensitive=include_sensitive, raw_serial=raw_serial
    )


def _collect_unavailable_summary(sections: dict[str, dict[str, Any]]) -> list[str]:
    items: list[str] = []
    for section_name, section_data in sections.items():
        raw_unavail = section_data.get("unavailable")
        if isinstance(raw_unavail, dict):
            for key, reason in raw_unavail.items():
                items.append(f"{section_name}.{key}: {reason}")
        elif isinstance(raw_unavail, list):
            for entry in raw_unavail:
                items.append(f"{section_name}: {entry}")
        elif isinstance(raw_unavail, str) and raw_unavail.strip():
            items.append(f"{section_name}: {raw_unavail}")
    return items


def run_full_inspection(
    runner: AdbRunner, serial: str, include_sensitive: bool = False
) -> dict[str, object]:
    """Run all read-only device inspectors and return a structured, sanitized snapshot."""
    device_info = collect_device_info(runner, serial)
    packages = list_packages(runner, serial)
    permissions = inspect_permissions(runner, serial)
    storage = inspect_storage(runner, serial, include_sensitive=include_sensitive)
    processes = inspect_processes(runner, serial)
    ads_report = investigate_ads(
        runner,
        serial,
        packages=packages,
        permissions=permissions,
        include_sensitive=include_sensitive,
    )

    sections: dict[str, dict[str, Any]] = {
        "device": device_info_to_dict(
            device_info, include_sensitive=include_sensitive, raw_serial=serial
        ),
        "apps": packages_to_dict(
            packages, include_sensitive=include_sensitive, raw_serial=serial
        ),
        "permissions": permissions_to_dict(
            permissions, include_sensitive=include_sensitive, raw_serial=serial
        ),
        "storage": storage_to_dict(
            storage, include_sensitive=include_sensitive, raw_serial=serial
        ),
        "processes": processes_to_dict(
            processes, include_sensitive=include_sensitive, raw_serial=serial
        ),
        "ads": ads_to_dict(
            ads_report, include_sensitive=include_sensitive, raw_serial=serial
        ),
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": bool(include_sensitive),
        **sections,
        "unavailable": _collect_unavailable_summary(sections),
    }


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _format_val(value: object, fallback: str = "No disponible (unavailable)") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _append_unavailable_block(lines: list[str], unavailable: object) -> None:
    if isinstance(unavailable, dict) and unavailable:
        lines.append("### Limitaciones (unavailable)")
        lines.append("")
        for key, reason in unavailable.items():
            lines.append(f"- `{key}`: {reason}")
        lines.append("")
    elif isinstance(unavailable, list) and unavailable:
        lines.append("### Limitaciones (unavailable)")
        lines.append("")
        for entry in unavailable:
            lines.append(f"- {entry}")
        lines.append("")
    elif isinstance(unavailable, str) and unavailable.strip():
        lines.append("### Limitaciones (unavailable)")
        lines.append("")
        lines.append(f"- {unavailable.strip()}")
        lines.append("")


def _render_device_section(device: dict[str, Any], lines: list[str]) -> None:
    lines.append("## Dispositivo")
    lines.append("")
    lines.append(f"- **Fabricante:** {_format_val(device.get('manufacturer'))}")
    lines.append(f"- **Marca:** {_format_val(device.get('brand'))}")
    lines.append(f"- **Modelo:** {_format_val(device.get('model'))}")
    lines.append(f"- **Nombre clave:** {_format_val(device.get('device'))}")
    os_flavor = _format_val(device.get("os_flavor"), "Desconocido")
    os_version = _format_val(device.get("os_version"), "")
    android_ver = _format_val(device.get("android_version"), "?")
    sdk_int = _format_val(device.get("sdk_int"), "?")
    os_label = f"{os_flavor} {os_version}".strip()
    lines.append(f"- **Sistema operativo:** {os_label} (Android {android_ver}, SDK {sdk_int})")
    lines.append(f"- **Hardware:** {_format_val(device.get('hardware'))}")

    ram_avail = device.get("ram_available_mb")
    ram_total = device.get("ram_total_mb")
    if ram_total is not None:
        avail_str = f"{ram_avail} MB" if ram_avail is not None else "no disponible"
        lines.append(f"- **Memoria RAM:** {avail_str} disponibles / {ram_total} MB totales")
    else:
        lines.append("- **Memoria RAM:** No disponible (unavailable)")

    bat_level = device.get("battery_level")
    bat_status = device.get("battery_status")
    if bat_level is not None or bat_status is not None:
        lvl_str = f"{bat_level}%" if bat_level is not None else "?"
        st_str = bat_status or "estado desconocido"
        lines.append(f"- **Batería:** {lvl_str} ({st_str})")
    else:
        lines.append("- **Batería:** No disponible (unavailable)")
    lines.append("")

    capabilities = _as_dict(device.get("adb_capabilities"))
    if capabilities:
        lines.append("### Capacidades ADB")
        lines.append("")
        for cap_name, available in capabilities.items():
            status_label = "Disponible" if available else "No disponible (unavailable)"
            lines.append(f"- `{cap_name}`: {status_label}")
        lines.append("")

    _append_unavailable_block(lines, device.get("unavailable"))


def _render_apps_section(apps: dict[str, Any], lines: list[str]) -> None:
    lines.append("## Aplicaciones")
    lines.append("")
    packages = _as_list(apps.get("packages"))
    total = apps.get("total", len(packages))
    system_count = apps.get(
        "system_count", sum(1 for p in packages if isinstance(p, dict) and p.get("is_system"))
    )
    user_count = apps.get(
        "user_count", sum(1 for p in packages if isinstance(p, dict) and not p.get("is_system"))
    )
    disabled_count = apps.get(
        "disabled_count",
        sum(1 for p in packages if isinstance(p, dict) and not p.get("is_enabled")),
    )
    known_ad_list = _as_list(apps.get("known_ad_packages"))
    if not known_ad_list and packages:
        known_ad_list = [
            p for p in packages if isinstance(p, dict) and p.get("known_ad_related")
        ]
    known_ad_count = apps.get("known_ad_count", len(known_ad_list))

    lines.append(
        f"- **Resumen:** {total} paquetes totales "
        f"({system_count} sistema, {user_count} usuario, "
        f"{disabled_count} deshabilitados, {known_ad_count} conocidos de publicidad/telemetría)."
    )
    lines.append("")

    if known_ad_list:
        lines.append("### Paquetes conocidos de publicidad / telemetría")
        lines.append("")
        for pkg in known_ad_list:
            if not isinstance(pkg, dict):
                continue
            state = "habilitado" if pkg.get("is_enabled", True) else "deshabilitado"
            notes = _format_val(pkg.get("notes"), "Sin notas adicionales.")
            lines.append(f"- `{pkg.get('name', '?')}` ({state}): {notes}")
        lines.append("")

    user_apps = [
        p
        for p in packages
        if isinstance(p, dict) and not p.get("is_system") and not p.get("known_ad_related")
    ]
    if user_apps:
        lines.append("### Aplicaciones de usuario instaladas")
        lines.append("")
        for pkg in user_apps:
            state = "habilitada" if pkg.get("is_enabled", True) else "deshabilitada"
            lines.append(f"- `{pkg.get('name', '?')}` ({state})")
        lines.append("")

    _append_unavailable_block(lines, apps.get("unavailable"))


def _render_permissions_section(perms: dict[str, Any], lines: list[str]) -> None:
    lines.append("## Permisos")
    lines.append("")
    overlays = _as_list(perms.get("overlay_packages"))
    accessibility = _as_list(perms.get("accessibility_services"))
    sensitive_grants = _as_dict(perms.get("sensitive_grants"))

    lines.append(f"### Superposición (`SYSTEM_ALERT_WINDOW`) ({len(overlays)})")
    lines.append("")
    if overlays:
        for pkg in overlays:
            lines.append(f"- `{pkg}`")
    else:
        lines.append("- Ninguna aplicación detectada o dato no disponible.")
    lines.append("")

    lines.append(f"### Servicios de accesibilidad ({len(accessibility)})")
    lines.append("")
    if accessibility:
        for svc in accessibility:
            lines.append(f"- `{svc}`")
    else:
        lines.append("- Ningún servicio habilitado o dato no disponible.")
    lines.append("")

    if sensitive_grants:
        lines.append("### Permisos sensibles consultados por paquete")
        lines.append("")
        for pkg, cats in sensitive_grants.items():
            joined = ", ".join(str(c) for c in _as_list(cats))
            lines.append(f"- `{pkg}`: {joined}")
        lines.append("")

    _append_unavailable_block(lines, perms.get("unavailable"))


def _render_storage_section(
    storage: dict[str, Any], lines: list[str], *, include_sensitive: bool = False
) -> None:
    lines.append("## Almacenamiento")
    lines.append("")
    partitions = _as_list(storage.get("partitions"))
    top_dirs = _as_list(storage.get("top_directories"))
    large_files = _as_list(storage.get("large_files"))

    lines.append("### Particiones")
    lines.append("")
    if partitions:
        for part in partitions:
            if not isinstance(part, dict):
                continue
            pct = part.get("use_percent")
            pct_str = f"{pct}%" if pct is not None else "?%"
            mountpoint = sanitize_path(
                str(part.get("mountpoint", "?")),
                include_sensitive=include_sensitive,
            )
            lines.append(
                f"- `{mountpoint}` (`{part.get('filesystem', '?')}`): "
                f"{part.get('used_mb', '?')} MB usados / {part.get('total_mb', '?')} MB totales "
                f"({pct_str} ocupado, {part.get('available_mb', '?')} MB libres)"
            )
    else:
        lines.append("- Información de particiones no disponible.")
    lines.append("")

    lines.append("### Directorios principales (`/sdcard/*`)")
    lines.append("")
    if top_dirs:
        for entry in top_dirs:
            if not isinstance(entry, dict):
                continue
            dir_path = sanitize_path(
                str(entry.get("path", "?")),
                include_sensitive=include_sensitive,
            )
            lines.append(f"- `{dir_path}`: {entry.get('size_mb', '?')} MB")
    else:
        lines.append("- Sin datos de directorios disponibles.")
    lines.append("")

    lines.append("### Archivos grandes")
    lines.append("")
    if large_files:
        for entry in large_files:
            if not isinstance(entry, dict):
                continue
            file_path = sanitize_path(
                str(entry.get("path", "?")),
                include_sensitive=include_sensitive,
            )
            lines.append(f"- `{file_path}`")
    else:
        lines.append("- No se detectaron archivos grandes o la consulta no devolvió resultados.")
    lines.append("")

    _append_unavailable_block(lines, storage.get("unavailable"))


def _render_processes_section(processes: dict[str, Any], lines: list[str]) -> None:
    lines.append("## Procesos")
    lines.append("")
    top_mem = _as_list(processes.get("top_memory"))
    top_cpu = _as_list(processes.get("top_cpu"))

    lines.append("### Mayor consumo de memoria (PSS)")
    lines.append("")
    if top_mem:
        for proc in top_mem:
            if not isinstance(proc, dict):
                continue
            pid = proc.get("pid")
            pid_str = f" (PID {pid})" if pid is not None else ""
            lines.append(
                f"- `{proc.get('process', '?')}`{pid_str}: {proc.get('pss_mb', '?')} MB"
            )
    else:
        lines.append("- Sin datos de memoria por proceso disponibles.")
    lines.append("")

    lines.append("### Mayor consumo de CPU")
    lines.append("")
    if top_cpu:
        for proc in top_cpu:
            if not isinstance(proc, dict):
                continue
            pid = proc.get("pid")
            pid_str = f" (PID {pid})" if pid is not None else ""
            mem_pct = proc.get("mem_percent")
            mem_str = f", MEM {mem_pct}%" if mem_pct is not None else ""
            lines.append(
                f"- `{proc.get('process', '?')}`{pid_str}: CPU {proc.get('cpu_percent', '?')}%{mem_str}"
            )
    else:
        lines.append("- Sin datos de CPU por proceso disponibles.")
    lines.append("")

    _append_unavailable_block(lines, processes.get("unavailable"))


def _render_ads_section(ads: dict[str, Any], lines: list[str]) -> None:
    lines.append("## Publicidad")
    lines.append("")
    findings = _as_list(ads.get("findings"))
    settings = _as_dict(ads.get("system_ad_settings"))
    notif_pkgs = _as_dict(ads.get("active_notification_packages"))

    if findings:
        lines.append("### Hallazgos con evidencia")
        lines.append("")
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            pkg = _format_val(finding.get("package"), "desconocido")
            confidence = _format_val(finding.get("confidence"), "Baja")
            lines.append(f"#### `{pkg}` (Confianza: {confidence})")
            lines.append("")
            lines.append(f"- **Posible origen:** {_format_val(finding.get('origin'))}")
            lines.append(f"- **Aplicación / paquete:** `{pkg}`")
            lines.append(f"- **Nivel de confianza:** {confidence}")
            lines.append("- **Evidencia disponible:**")
            evidence = _as_list(finding.get("evidence"))
            if evidence:
                for ev in evidence:
                    lines.append(f"  - {ev}")
            else:
                lines.append("  - Sin evidencia adicional registrada.")
            lines.append(
                f"- **Acción recomendada:** {_format_val(finding.get('recommended_action'))}"
            )
            lines.append(f"- **Riesgos:** {_format_val(finding.get('risks'))}")
            lines.append("")
    else:
        lines.append(
            "- No se identificaron fuentes activas de publicidad con evidencia verificable."
        )
        lines.append("")

    if settings:
        lines.append("### Ajustes del sistema relacionados con publicidad")
        lines.append("")
        for key, val in settings.items():
            lines.append(f"- `{key}`: `{val}`")
        lines.append("")

    if notif_pkgs:
        lines.append("### Paquetes con notificaciones activas (conteo sin contenido)")
        lines.append("")
        for pkg, count in notif_pkgs.items():
            lines.append(f"- `{pkg}`: {count}")
        lines.append("")

    _append_unavailable_block(lines, ads.get("unavailable"))


def render_markdown_report(data: dict[str, object]) -> str:
    """Render a full inspection snapshot as a sanitized Spanish Markdown report."""
    include_sensitive = bool(data.get("include_sensitive", False))
    raw_serial = "" if include_sensitive else str(data.get("serial") or "")
    safe_data = sanitize_payload(
        dict(data), include_sensitive=include_sensitive, raw_serial=raw_serial
    )

    serial_raw = str(data.get("serial") or "")
    serial_display = (
        serial_raw
        if include_sensitive
        else sanitize_serial(serial_raw, include_sensitive=False)
    )
    generated_at = _format_val(
        safe_data.get("generated_at"), datetime.now(timezone.utc).isoformat()
    )
    privacy_mode = (
        "Habilitado (--include-sensitive)"
        if include_sensitive
        else "Oculto por defecto (privacidad activa)"
    )

    lines: list[str] = [
        "# Informe Técnico REDMI-AI",
        "",
        f"- **Fecha (UTC):** `{generated_at}`",
        f"- **Serial ADB:** `{serial_display or 'desconocido'}`",
        f"- **Datos sensibles:** {privacy_mode}",
        "",
    ]

    device = _as_dict(safe_data.get("device"))
    apps = _as_dict(safe_data.get("apps") or safe_data.get("applications"))
    permissions = _as_dict(safe_data.get("permissions"))
    storage = _as_dict(safe_data.get("storage"))
    processes = _as_dict(safe_data.get("processes"))
    ads = _as_dict(safe_data.get("ads"))

    _render_device_section(device, lines)
    _render_apps_section(apps, lines)
    _render_permissions_section(permissions, lines)
    _render_storage_section(storage, lines, include_sensitive=include_sensitive)
    _render_processes_section(processes, lines)
    _render_ads_section(ads, lines)

    unavailable_all = _collect_unavailable_summary(
        {
            "device": device,
            "apps": apps,
            "permissions": permissions,
            "storage": storage,
            "processes": processes,
            "ads": ads,
        }
    )
    lines.append("## Datos no disponibles (unavailable)")
    lines.append("")
    if unavailable_all:
        for entry in unavailable_all:
            lines.append(f"- {entry}")
    else:
        lines.append("- Ninguna restricción ni sección `unavailable` detectada.")
    lines.append("")

    return "\n".join(lines)


def _sanitize_filename_label(device_label: str) -> str:
    cleaned = _NON_FILENAME_CHARS_RE.sub("-", device_label.strip())
    cleaned = _MULTI_DASH_RE.sub("-", cleaned).strip(".-_")
    if not cleaned:
        return "device"
    truncated = cleaned[:64].rstrip(".-_")
    return truncated or "device"


def save_report(
    content: str, reports_dir: Path, device_label: str, ext: str = "md"
) -> Path:
    """Create `reports_dir` if needed and save a timestamped sanitized report file."""
    target_dir = Path(reports_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    clean_ext = ext.strip().lstrip(".")
    if not _EXT_RE.fullmatch(clean_ext):
        raise ValueError(f"Extensión de informe inválida: {ext!r}")

    safe_label = _sanitize_filename_label(device_label)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    candidate = target_dir / f"redmi-ai_{safe_label}_{timestamp}.{clean_ext}"
    counter = 1
    while candidate.exists():
        candidate = (
            target_dir / f"redmi-ai_{safe_label}_{timestamp}_{counter}.{clean_ext}"
        )
        counter += 1

    candidate.write_text(content, encoding="utf-8")
    return candidate
