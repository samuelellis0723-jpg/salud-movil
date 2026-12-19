"""Optimization suggestion engine and confirmed batch executor for SaludMovil v1.1."""

from __future__ import annotations

from typing import Any

from redmi_ai.android.adb import AdbRunner
from redmi_ai.android.packages import KNOWN_AD_PACKAGES
from redmi_ai.android.telemetry import collect_live_telemetry
from redmi_ai.commands.applications import _capture_app_state
from redmi_ai.commands.extras import (
    _capture_background_state,
    _capture_overlay_state,
    _probe_user0_installed,
    build_optimizer_snapshot,
    execute_confirmed_web_action,
    human_app_name,
    preview_web_action,
)
from redmi_ai.commands.inspection import run_full_inspection
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.policies import PROTECTED_PACKAGES
from redmi_ai.security.sanitizer import sanitize_serial

KNOWN_BLOATWARE_PACKAGES: dict[str, str] = {
    "com.miui.videoplayer": "Reproductor de video preinstalado de MIUI/HyperOS con avisos promocionales.",
    "com.miui.player": "Reproductor de música preinstalado con módulos de contenido en línea.",
    "com.xiaomi.mipicks": "Tienda alternativa GetApps de Xiaomi con notificaciones y sugerencias.",
    "com.miui.android.fashiongallery": "Carrusel de fondos en pantalla de bloqueo con enlaces patrocinados.",
    "com.facebook.appmanager": "Gestor en segundo plano preinstalado de Meta/Facebook.",
    "com.facebook.services": "Servicio en segundo plano preinstalado de Meta/Facebook.",
    "com.facebook.system": "Instalador del sistema preinstalado para servicios de Meta/Facebook.",
    "com.miui.yellowpage": "Directorio de páginas amarillas e identificador comercial de MIUI.",
    "com.xiaomi.glgm": "Centro de juegos de Xiaomi con contenido promocional.",
    "com.miui.miservice": "Servicio de comentarios y soporte integrado de Xiaomi.",
    "com.miui.bugreport": "Recopilador en segundo plano de informes de fallos MIUI.",
    "com.miui.hybrid": "Motor Quick Apps de Xiaomi para ejecución sin instalación.",
    "com.miui.hybrid.accessory": "Componente auxiliar de Quick Apps de Xiaomi.",
    "com.xiaomi.midrop": "Aplicación de transferencia Mi Drop / ShareMe preinstalada.",
    "com.netflix.partner.activation": "Activador promocional preinstalado de Netflix.",
    "com.amazon.appmanager": "Gestor preinstalado de aplicaciones de Amazon.",
}

ESSENTIAL_USER_APPS: frozenset[str] = frozenset(
    {
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.google.android.gm",
        "com.google.android.apps.messaging",
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "com.life360.android.safetymapd",
        "com.microsoft.teams",
        "com.android.chrome",
        "com.google.android.youtube",
        "com.openai.chatgpt",
        "com.google.android.apps.maps",
        "com.google.android.calendar",
        "com.google.android.contacts",
        "com.google.android.dialer",
        "com.google.android.apps.photos",
        "com.google.android.apps.docs",
        "com.google.android.keep",
        "com.discord",
        "com.slack",
        "us.zoom.videomeetings",
        "com.spotify.music",
        "com.miui.calculator",
        "com.miui.notes",
        "com.miui.gallery",
        "com.android.camera",
        "com.google.android.googlequicksearchbox",
    }
)

_ACTION_LABELS: dict[str, str] = {
    "disable": "Deshabilitar",
    "uninstall_user": "Desinstalar",
    "uninstall_system_user0": "Desinstalar (usuario 0)",
    "revoke_overlay": "Revocar superposición",
    "force_stop": "Liberar RAM",
    "restrict_background": "Restringir 2º plano",
    "allow_background": "Permitir 2º plano",
    "trim_caches": "Limpiar caché",
    "animation_scale": "Animaciones 0.5x",
}
_CONF_RANK: dict[str, int] = {"Alta": 0, "Media": 1, "Baja": 2}


def _short_app_name(package: str) -> str:
    tail = package.split(".")[-1] if package else ""
    return tail or package


def _format_evidence(raw_evidence: Any) -> str:
    if isinstance(raw_evidence, list):
        cleaned = [str(item).strip() for item in raw_evidence if str(item).strip()]
        return "; ".join(cleaned)
    if raw_evidence is None:
        return ""
    return str(raw_evidence).strip()


def _extract_metrics_maps(
    inspection_data: dict[str, Any],
    optimizer_items: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], dict[str, float], dict[str, float], set[str], dict[str, dict[str, Any]]]:
    apps_block = inspection_data.get("apps") or {}
    raw_packages = apps_block.get("packages") or (inspection_data.get("packages") or {}).get("items") or []
    opt_by_pkg: dict[str, dict[str, Any]] = {
        str(it.get("package")): it
        for it in (optimizer_items or [])
        if isinstance(it, dict) and it.get("package")
    }

    mem_by_pkg: dict[str, float] = {}
    for row in (inspection_data.get("processes") or {}).get("top_memory") or []:
        name = str(row.get("process") or "").split(":", 1)[0]
        if name:
            mem_by_pkg[name] = max(mem_by_pkg.get(name, 0.0), float(row.get("pss_mb") or 0.0))

    cpu_by_pkg: dict[str, float] = {}
    for row in (inspection_data.get("processes") or {}).get("top_cpu") or []:
        name = str(row.get("process") or "").split(":", 1)[0]
        if name:
            cpu_by_pkg[name] = max(cpu_by_pkg.get(name, 0.0), float(row.get("cpu_percent") or 0.0))

    overlay_set = {
        str(p)
        for p in ((inspection_data.get("permissions") or {}).get("overlay_packages") or [])
        if p
    }
    ad_findings: dict[str, dict[str, Any]] = {
        str(f.get("package")): f
        for f in ((inspection_data.get("ads") or {}).get("findings") or [])
        if isinstance(f, dict) and f.get("package")
    }

    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pkg in raw_packages:
        name = str(pkg.get("name") or "")
        if not name or name in seen:
            continue
        seen.add(name)
        opt = opt_by_pkg.get(name, {})
        merged.append(
            {
                "package": name,
                "is_system": bool(opt.get("is_system", pkg.get("is_system", False))),
                "is_enabled": bool(opt.get("is_enabled", pkg.get("is_enabled", True))),
                "known_ad_related": bool(opt.get("known_ad_related", pkg.get("known_ad_related", False))),
                "ram_mb": round(float(opt.get("ram_mb", mem_by_pkg.get(name, 0.0))), 1),
                "cpu_percent": round(float(opt.get("cpu_percent", cpu_by_pkg.get(name, 0.0))), 1),
                "notes": str(opt.get("notes") or pkg.get("notes") or ""),
            }
        )

    for name, opt in opt_by_pkg.items():
        if name in seen:
            continue
        seen.add(name)
        merged.append(
            {
                "package": name,
                "is_system": bool(opt.get("is_system", False)),
                "is_enabled": bool(opt.get("is_enabled", True)),
                "known_ad_related": bool(opt.get("known_ad_related", False)),
                "ram_mb": round(float(opt.get("ram_mb", mem_by_pkg.get(name, 0.0))), 1),
                "cpu_percent": round(float(opt.get("cpu_percent", cpu_by_pkg.get(name, 0.0))), 1),
                "notes": str(opt.get("notes") or ""),
            }
        )

    return merged, mem_by_pkg, cpu_by_pkg, overlay_set, ad_findings


def _make_suggestion_record(
    *,
    package: str,
    is_system: bool,
    action: str,
    category: str,
    section: str,
    reason: str,
    confidence: str,
    ram_mb: float,
    cpu_percent: float,
    selected_by_default: bool,
    secondary_action: str | None = None,
) -> dict[str, Any] | None:
    spec = preview_web_action(action, package, reason=reason, is_system=is_system)
    if not spec.get("allowed"):
        return None
    rollback = str(spec.get("rollback_command") or "")
    return {
        "id": f"sug_{category}_{package}",
        "package": package,
        "app_name": human_app_name(package),
        "is_system": is_system,
        "action": action,
        "action_label": _ACTION_LABELS.get(action, action),
        "secondary_action": secondary_action,
        "secondary_action_label": _ACTION_LABELS.get(secondary_action, secondary_action)
        if secondary_action
        else None,
        "category": category,
        "section": section,
        "reason": reason,
        "confidence": confidence,
        "ram_mb": ram_mb,
        "cpu_percent": cpu_percent,
        "command": spec.get("command", ""),
        "reversible": bool(rollback),
        "irreversible": action == "uninstall_user",
        "warning": spec.get("warning", ""),
        "rollback_command": rollback,
        "risk_level": spec.get("risk_level", "Bajo"),
        "reinforced_warning": bool(spec.get("reinforced_warning")),
        "selected_by_default": selected_by_default,
    }


def build_optimization_suggestions(
    inspection_data: dict[str, Any],
    *,
    optimizer_data: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build ranked, policy-checked optimization suggestions from real inspection data."""
    opt_items = (optimizer_data or {}).get("items") if isinstance(optimizer_data, dict) else None
    packages, _, _, overlay_set, ad_findings = _extract_metrics_maps(inspection_data, opt_items)

    suggestions: list[dict[str, Any]] = []
    for item in packages:
        package = item["package"]
        if package in PROTECTED_PACKAGES:
            continue
        if not item["is_enabled"]:
            continue

        is_system = item["is_system"]
        ram_mb = item["ram_mb"]
        cpu_pct = item["cpu_percent"]
        has_overlay = package in overlay_set
        finding = ad_findings.get(package)
        in_ad_catalog = package in KNOWN_AD_PACKAGES or item["known_ad_related"]
        in_bloat_catalog = package in KNOWN_BLOATWARE_PACKAGES

        candidate: dict[str, Any] | None = None

        if in_ad_catalog or in_bloat_catalog:
            # HyperOS blocks `pm disable-user --user 0` on preinstalled system bloatware/adware;
            # `uninstall_system_user0` (`pm uninstall -k --user 0`) works and is reversible.
            action = "uninstall_system_user0" if is_system else "disable"
            category = "ads" if in_ad_catalog else "bloatware"
            conf = str((finding or {}).get("confidence") or "")
            if conf not in _CONF_RANK:
                conf = "Alta" if (ram_mb >= 80.0 or has_overlay) else "Media"

            if in_ad_catalog:
                ev = _format_evidence((finding or {}).get("evidence")) or KNOWN_AD_PACKAGES.get(package, "") or item["notes"] or "componente publicitario conocido"
                parts: list[str] = []
                if ram_mb > 0:
                    parts.append(f"Consume {ram_mb} MB de RAM")
                if cpu_pct > 0:
                    parts.append(f"{cpu_pct}% CPU")
                if has_overlay:
                    parts.append("tiene permiso de superposición (SYSTEM_ALERT_WINDOW)")
                prefix = f"{', '.join(parts)} y " if parts else ""
                reason = f"{prefix}presenta señales de publicidad ({conf}): {ev}."
            else:
                usage = f" ({ram_mb} MB RAM)" if ram_mb > 0 else ""
                reason = f"{KNOWN_BLOATWARE_PACKAGES[package]}{usage}"

            candidate = _make_suggestion_record(
                package=package,
                is_system=is_system,
                action=action,
                category=category,
                section="ads_bloat",
                reason=reason,
                confidence=conf,
                ram_mb=ram_mb,
                cpu_percent=cpu_pct,
                selected_by_default=conf in {"Alta", "Media"},
            )
        elif package in ESSENTIAL_USER_APPS:
            # Essential communication/daily apps must never be disabled, uninstalled,
            # force-stopped, or background-restricted by default.
            continue
        elif (not is_system and (ram_mb >= 60.0 or cpu_pct >= 8.0)) or (
            is_system and (ram_mb >= 180.0 or cpu_pct >= 15.0)
        ):
            # Heavy non-essential apps: offer safe RAM release (force-stop) + optional
            # reversible background restriction — NEVER disable or uninstall_user.
            reason = (
                f"Consume {ram_mb} MB de RAM y {cpu_pct}% de CPU en segundo plano. "
                "Puedes cerrarla para liberar RAM sin borrar datos ni deshabilitarla."
            )
            conf = "Media" if ram_mb >= 120.0 else "Baja"
            candidate = _make_suggestion_record(
                package=package,
                is_system=is_system,
                action="force_stop",
                secondary_action="restrict_background",
                category="heavy_ram",
                section="ram",
                reason=reason,
                confidence=conf,
                ram_mb=ram_mb,
                cpu_percent=cpu_pct,
                selected_by_default=(not is_system and ram_mb >= 80.0),
            )
        elif has_overlay:
            # Non-catalog apps with overlay must never be auto-disabled as false positives:
            # offer revoking overlay unchecked.
            conf = "Media" if not is_system else "Baja"
            reason = (
                f"Tiene permiso de superposición sobre otras apps (SYSTEM_ALERT_WINDOW)"
                f"{f' y usa {ram_mb} MB de RAM' if ram_mb > 0 else ''}."
            )
            candidate = _make_suggestion_record(
                package=package,
                is_system=is_system,
                action="revoke_overlay",
                category="overlay",
                section="ads_bloat",
                reason=reason,
                confidence=conf,
                ram_mb=ram_mb,
                cpu_percent=cpu_pct,
                selected_by_default=False,
            )

        if candidate is not None:
            suggestions.append(candidate)

    suggestions.sort(
        key=lambda s: (
            not s["selected_by_default"],
            _CONF_RANK.get(s["confidence"], 9),
            -float(s["ram_mb"]),
            s["package"],
        )
    )
    return suggestions


def collect_optimization_suggestions(
    runner: AdbRunner,
    serial: str,
    *,
    include_sensitive: bool = False,
    inspection_data: dict[str, Any] | None = None,
    optimizer_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect full inspection if needed and return structured optimization suggestions."""
    inspection = inspection_data or run_full_inspection(
        runner, serial, include_sensitive=include_sensitive
    )
    optimizer = optimizer_data or build_optimizer_snapshot(
        runner, serial, include_sensitive=include_sensitive, inspection_data=inspection
    )
    suggestions = build_optimization_suggestions(inspection, optimizer_data=optimizer)
    selected_default = sum(1 for s in suggestions if s["selected_by_default"])
    estimated_ram = round(sum(float(s["ram_mb"]) for s in suggestions if s["selected_by_default"]), 1)
    return {
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "total": len(suggestions),
        "selected_default_count": selected_default,
        "estimated_ram_mb": estimated_ram,
        "suggestions": suggestions,
    }


def _check_already_applied(
    runner: AdbRunner,
    serial: str,
    action: str,
    package: str,
    *,
    include_sensitive: bool,
) -> str | None:
    if not package or package in PROTECTED_PACKAGES:
        return None
    norm = action.strip().lower()
    if norm == "revoke_overlay":
        ov = _capture_overlay_state(runner, serial, package, include_sensitive=include_sensitive)
        if ov.get("allowed") is False:
            return "La superposición (SYSTEM_ALERT_WINDOW) ya estaba revocada."
        return None
    if norm == "restrict_background":
        bg = _capture_background_state(runner, serial, package, include_sensitive=include_sensitive)
        if bg.get("allowed") is False:
            return "La ejecución en segundo plano ya estaba restringida."
        return None
    if norm == "allow_background":
        bg = _capture_background_state(runner, serial, package, include_sensitive=include_sensitive)
        if bg.get("allowed") is True:
            return "La ejecución en segundo plano ya estaba permitida."
        return None
    if norm not in {"disable", "enable", "uninstall_user", "uninstall_system_user0"}:
        return None

    if norm in {"uninstall_user", "uninstall_system_user0"}:
        pm_installed, dumpsys_installed, app_state = _probe_user0_installed(
            runner, serial, package, include_sensitive=include_sensitive
        )
        enabled = app_state.get("enabled")
        unavail = str(app_state.get("unavailable") or "").lower()
        not_installed = (
            dumpsys_installed is False
            or (pm_installed is False and dumpsys_installed is not True)
            or (enabled is None and ("unable to find package" in unavail or "no encontrado" in unavail))
        )
        if not_installed:
            return "El paquete ya estaba desinstalado para el usuario 0."
        return None

    app_state = _capture_app_state(runner, serial, package, include_sensitive=include_sensitive)
    enabled = app_state.get("enabled")
    unavail = str(app_state.get("unavailable") or "").lower()
    not_installed = enabled is None and ("unable to find package" in unavail or "no encontrado" in unavail)

    if norm == "disable" and (enabled is False or not_installed):
        return "Ya estaba deshabilitado o no instalado para el usuario 0."
    if norm == "enable" and enabled is True:
        return "El paquete ya estaba habilitado."
    return None


def execute_batch_web_actions(
    runner: AdbRunner,
    serial: str,
    actions: list[dict[str, Any]],
    *,
    confirmed: bool,
    audit: AuditLogger,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Execute a confirmed batch of reversible web actions sequentially with per-item audit."""
    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)
    if confirmed is not True:
        return {
            "status": "confirmation_required",
            "serial": display_serial,
            "message": "Se requiere confirmación explícita del usuario para ejecutar el lote de optimización.",
            "results": [],
        }

    if not isinstance(actions, list) or not (1 <= len(actions) <= 50):
        raise ValueError("El lote debe incluir entre 1 y 50 acciones válidas.")

    def _safe_free_ram() -> int | None:
        try:
            return collect_live_telemetry(runner, serial).ram_available_mb
        except Exception:
            return None

    ram_before_free_mb = _safe_free_ram()
    results: list[dict[str, Any]] = []
    executed_count = 0
    skipped_count = 0
    blocked_count = 0
    failed_count = 0

    for item in actions:
        if not isinstance(item, dict):
            failed_count += 1
            results.append({"status": "failed", "message": "Elemento de acción inválido."})
            continue
        action = str(item.get("action") or "")
        package = str(item.get("package") or "")
        permission = item.get("permission")
        reason = str(item.get("reason") or "Optimización por lotes SaludMovil")

        skip_reason = _check_already_applied(
            runner, serial, action, package, include_sensitive=include_sensitive
        )
        if skip_reason is not None:
            skipped_count += 1
            results.append(
                {
                    "package": package,
                    "action": action,
                    "status": "skipped",
                    "message": skip_reason,
                    "rollback_command": None,
                }
            )
            continue

        try:
            res = execute_confirmed_web_action(
                runner,
                serial,
                action,
                package,
                permission=str(permission) if permission is not None else None,
                reason=reason,
                confirmed=True,
                audit=audit,
                include_sensitive=include_sensitive,
            )
        except ValueError as exc:
            failed_count += 1
            results.append(
                {
                    "package": package,
                    "action": action,
                    "status": "failed",
                    "message": str(exc),
                }
            )
            continue

        status = str(res.get("status") or "failed")
        if status == "executed":
            executed_count += 1
        elif status == "blocked_by_policy":
            blocked_count += 1
        else:
            failed_count += 1
        results.append(
            {
                "package": package,
                "action": action,
                "command": res.get("command", ""),
                "status": status,
                "message": res.get("message", ""),
                "rollback_command": res.get("rollback_command"),
                "audit_log": res.get("audit_log"),
            }
        )

    ram_after_free_mb = _safe_free_ram()
    ram_freed_mb = (
        max(0, ram_after_free_mb - ram_before_free_mb)
        if ram_before_free_mb is not None and ram_after_free_mb is not None
        else None
    )

    return {
        "status": "completed",
        "serial": display_serial,
        "ram_before_free_mb": ram_before_free_mb,
        "ram_after_free_mb": ram_after_free_mb,
        "ram_freed_mb": ram_freed_mb,
        "summary": {
            "total": len(actions),
            "executed": executed_count,
            "skipped": skipped_count,
            "blocked": blocked_count,
            "failed": failed_count,
        },
        "results": results,
    }
