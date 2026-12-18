"""Multi-signal passive ad source investigator and live foreground watch mode."""

from __future__ import annotations

import math
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from redmi_ai.android.adb import AdbResult, AdbRunner, run_optional_shell
from redmi_ai.android.packages import (
    _FAILURE_MARKERS,
    _STDOUT_FAILURE_PREFIXES,
    KNOWN_AD_PACKAGES,
    PackageRecord,
    _command_failure_reason,
    _is_valid_app_package,
)
from redmi_ai.android.permissions import PermissionAudit
from redmi_ai.security.policies import PROTECTED_PACKAGES
from redmi_ai.security.sanitizer import sanitize_text

_CONFIDENCE_ORDER: dict[str, int] = {"Alta": 0, "Media": 1, "Baja": 2}
_AD_SETTING_ACTIVE_VALUES = frozenset({"1", "true", "on", "enabled"})

_XIAOMI_DIRECT_AD_PACKAGES: frozenset[str] = frozenset(
    {
        "com.miui.msa.global",
        "com.miui.systemAdSolution",
        "com.miui.hybrid",
        "com.xiaomi.mipicks",
    }
)

_SYSTEM_AD_SETTINGS: tuple[tuple[str, str], ...] = (
    ("global", "personalized_ad_enabled"),
    ("secure", "msa_switch"),
    ("global", "ad_aaid"),
    ("secure", "limit_ad_tracking"),
)

_NOTIFICATION_RECORD_PKG_RE = re.compile(
    r"\bNotificationRecord\([^)]*\bpkg=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\b"
)
_GENERIC_PKG_RE = re.compile(
    r"\bpkg=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\b"
)
_NON_ACTIVE_NOTIF_SECTIONS = (
    "snoozed notifications:",
    "notification history:",
    "historical notifications:",
    "archived notifications:",
)
_NOTIF_TEXT_PREFIXES = (
    "android.title",
    "android.text",
    "android.subtext",
    "android.bigtext",
    "android.summarytext",
    "android.infotext",
    "tickertext",
    "title=",
    "text=",
    "subtext=",
)

_COMPONENT_RE = re.compile(
    r"(?:^|[\s{=])([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)/(\.?[A-Za-z_][A-Za-z0-9_$.]*)(?=$|[\s}),:])"
)
_WINDOW_FOCUS_MARKERS = ("mCurrentFocus", "mFocusedApp")
_ACTIVITY_FOCUS_MARKERS = (
    "topResumedActivity",
    "mResumedActivity",
    "ResumedActivity",
    "mCurrentFocus",
    "mFocusedApp",
)


@dataclass(frozen=True)
class AdFinding:
    """Structured diagnostic finding for a candidate ad or recommendation source."""

    origin: str
    package: str
    evidence: list[str]
    confidence: str
    recommended_action: str
    risks: str


@dataclass(frozen=True)
class AdInvestigationReport:
    """Multi-signal passive ad investigation output."""

    findings: list[AdFinding] = field(default_factory=list)
    system_ad_settings: dict[str, str] = field(default_factory=dict)
    active_notification_packages: dict[str, int] = field(default_factory=dict)
    unavailable: list[str] = field(default_factory=list)


def _safe_command_error(
    result: AdbResult, include_sensitive: bool = False
) -> str | None:
    """Return a concise failure reason without leaking notification dump bodies."""
    if (
        result.returncode == 0
        and not result.stderr.strip()
        and "NotificationRecord(" in result.stdout
    ):
        return None

    reason = _command_failure_reason(result)
    if reason is None:
        return None

    stderr = result.stderr.strip()
    if stderr:
        return sanitize_text(stderr, include_sensitive=include_sensitive)

    skip_prefixes = ("notificationrecord(", "extras=", *_NOTIF_TEXT_PREFIXES)
    candidate_lines = [
        raw_line.strip()
        for raw_line in result.stdout.splitlines()
        if raw_line.strip()
        and not raw_line.strip().lower().startswith(skip_prefixes)
    ]
    for line in candidate_lines[:3]:
        lowered = line.lower()
        if lowered.startswith(_STDOUT_FAILURE_PREFIXES) or any(
            marker in lowered for marker in _FAILURE_MARKERS
        ):
            return sanitize_text(line, include_sensitive=include_sensitive)

    return f"código de salida {result.returncode}"


def _parse_notification_packages(stdout: str) -> dict[str, int]:
    """Count active notifications per package without retaining any message text."""
    if not stdout.strip():
        return {}

    lowered_all = stdout.lower()
    has_records = "notificationrecord(" in lowered_all
    has_list_header = "notification list:" in lowered_all
    pattern = _NOTIFICATION_RECORD_PKG_RE if has_records else _GENERIC_PKG_RE
    require_list_section = (not has_records) and has_list_header

    counts: Counter[str] = Counter()
    in_list = not require_list_section
    list_indent = -1
    in_ignored_section = False
    ignored_indent = -1
    in_extras = False
    extras_indent = -1
    extras_is_bundle = False

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        indent = len(raw_line) - len(raw_line.lstrip())
        lowered = stripped.lower()

        if require_list_section and not in_list:
            if lowered == "notification list:":
                in_list = True
                list_indent = indent
            continue
        if in_extras:
            if (indent == extras_indent and stripped in {"}", "}]"}) or (
                extras_is_bundle
                and indent <= extras_indent
                and stripped.endswith("}]")
            ):
                in_extras = False
                extras_is_bundle = False
            continue
        if lowered.startswith(("extras={", "extras=bundle[{")):
            if not stripped.endswith(("}", "}]")):
                in_extras = True
                extras_indent = indent
                extras_is_bundle = lowered.startswith("extras=bundle[{")
            continue
        if require_list_section and indent <= list_indent:
            break

        if in_ignored_section:
            if indent <= ignored_indent:
                in_ignored_section = False
            else:
                continue

        if lowered.startswith(_NON_ACTIVE_NOTIF_SECTIONS):
            in_ignored_section = True
            ignored_indent = indent
            continue
        if lowered.startswith(_NOTIF_TEXT_PREFIXES):
            continue

        match = pattern.search(stripped)
        if match:
            pkg = match.group(1)
            if _is_valid_app_package(pkg):
                counts[pkg] += 1

    return {
        pkg: counts[pkg]
        for pkg in sorted(counts, key=lambda name: (-counts[name], name))
    }


def _collect_notification_packages(
    runner: AdbRunner,
    serial: str,
    unavailable: list[str],
    include_sensitive: bool,
) -> dict[str, int]:
    """Query active notification counts, falling back if `--noredact` is unsupported."""
    primary_res, primary_adb_err = run_optional_shell(
        runner, "dumpsys notification --noredact", serial
    )
    if primary_adb_err is not None:
        primary_err: str | None = sanitize_text(
            primary_adb_err, include_sensitive=include_sensitive
        )
    else:
        assert primary_res is not None
        primary_err = _safe_command_error(
            primary_res, include_sensitive=include_sensitive
        )
        if primary_err is None and primary_res.stdout.strip():
            return _parse_notification_packages(primary_res.stdout)

    fallback_res, fallback_adb_err = run_optional_shell(
        runner, "dumpsys notification", serial
    )
    if fallback_adb_err is not None:
        fallback_err: str | None = sanitize_text(
            fallback_adb_err, include_sensitive=include_sensitive
        )
    else:
        assert fallback_res is not None
        fallback_err = _safe_command_error(
            fallback_res, include_sensitive=include_sensitive
        )
        if fallback_err is None and fallback_res.stdout.strip():
            return _parse_notification_packages(fallback_res.stdout)

    if fallback_err is not None:
        unavailable.append(f"dumpsys notification: {fallback_err}")
    elif primary_err is not None:
        unavailable.append(f"dumpsys notification --noredact: {primary_err}")

    return {}


def _mask_ad_id(value: str, include_sensitive: bool) -> str:
    if include_sensitive or len(value) <= 5:
        return sanitize_text(value, include_sensitive=include_sensitive)
    return f"***{value[-4:]}"


def _collect_system_ad_settings(
    runner: AdbRunner,
    serial: str,
    unavailable: list[str],
    include_sensitive: bool,
) -> dict[str, str]:
    """Inspect Android/HyperOS ad and recommendation system settings."""
    settings: dict[str, str] = {}
    for namespace, key in _SYSTEM_AD_SETTINGS:
        setting_id = f"{namespace}.{key}"
        res, adb_err = run_optional_shell(
            runner, f"settings get {namespace} {key}", serial
        )
        if adb_err is not None:
            settings[setting_id] = "unavailable"
            unavailable.append(
                f"settings get {namespace} {key}: "
                f"{sanitize_text(adb_err, include_sensitive=include_sensitive)}"
            )
            continue
        assert res is not None
        err = _safe_command_error(res, include_sensitive=include_sensitive)
        if err is not None:
            settings[setting_id] = "unavailable"
            unavailable.append(f"settings get {namespace} {key}: {err}")
            continue

        raw_val = res.stdout.strip()
        if not raw_val or raw_val.lower() in {"null", "none"}:
            settings[setting_id] = "unavailable"
            continue

        if key == "ad_aaid":
            settings[setting_id] = _mask_ad_id(raw_val, include_sensitive)
        else:
            settings[setting_id] = sanitize_text(
                raw_val, include_sensitive=include_sensitive
            )

    return settings


def _is_setting_enabled(value: str | None) -> bool:
    if not value:
        return False
    return value.strip().lower() in _AD_SETTING_ACTIVE_VALUES


def _extract_accessibility_packages(services: list[str]) -> set[str]:
    packages: set[str] = set()
    for service in services:
        pkg = service.split("/", 1)[0].strip()
        if _is_valid_app_package(pkg):
            packages.add(pkg)
    return packages


def _classify_origin(
    is_known_ad: bool,
    is_system: bool,
    signal_names: set[str],
) -> str:
    if is_known_ad:
        return "Publicidad o telemetría del sistema Xiaomi/HyperOS"
    if not is_system:
        if "overlay_permission" in signal_names and "active_notifications" in signal_names:
            return "Aplicación de terceros con superposición y notificaciones"
        if "accessibility_service" in signal_names and "active_notifications" in signal_names:
            return "Aplicación de terceros con accesibilidad y notificaciones"
        if "overlay_permission" in signal_names:
            return "Aplicación de terceros con permiso de superposición"
        if "accessibility_service" in signal_names:
            return "Servicio de accesibilidad de terceros"
        return "Notificaciones activas de aplicación de terceros (señal circunstancial)"
    if "overlay_permission" in signal_names or "accessibility_service" in signal_names:
        return "Componente del sistema con capacidades de visualización/accesibilidad"
    return "Notificaciones activas de componente del sistema (señal circunstancial)"


def _recommend_action_and_risks(
    pkg: str,
    is_known_ad: bool,
    is_protected: bool,
    signal_names: set[str],
) -> tuple[str, str]:
    if is_protected:
        return (
            f"Inspeccionar manualmente las notificaciones y permisos de '{pkg}' en Ajustes; no deshabilitar el paquete.",
            "Es un paquete crítico protegido; modificarlo o deshabilitarlo puede provocar inestabilidad del sistema.",
        )

    if is_known_ad:
        return (
            f"Desactivar recomendaciones en Ajustes del sistema y, previa autorización humana, deshabilitar '{pkg}' con 'pm disable-user --user 0 {pkg}'.",
            "Riesgo bajo y reversible con 'pm enable'; algunas vistas promocionales o recomendaciones integradas de Xiaomi dejarán de mostrarse.",
        )

    if "overlay_permission" in signal_names and "accessibility_service" in signal_names:
        return (
            f"Revocar permiso de superposición ('appops set {pkg} SYSTEM_ALERT_WINDOW deny'), revisar accesibilidad y considerar deshabilitar '{pkg}' previa autorización.",
            "Puede desactivar ventanas flotantes o funciones de automatización legítimas si el usuario usa esta aplicación.",
        )

    if "overlay_permission" in signal_names:
        return (
            f"Revocar permiso de superposición ('appops set {pkg} SYSTEM_ALERT_WINDOW deny') o deshabilitar '{pkg}' previa autorización humana.",
            "La aplicación dejará de mostrar burbujas, reproductores flotantes o avisos sobre otras apps; el cambio es reversible.",
        )

    if "accessibility_service" in signal_names:
        return (
            f"Desactivar el servicio de accesibilidad de '{pkg}' en Ajustes de Accesibilidad y evaluar deshabilitar la app previa autorización.",
            "Las funciones de asistencia o automatización que dependan de este servicio dejarán de ejecutarse.",
        )

    return (
        f"Verificar en pantalla o mediante 'redmi-ai ads --watch' si '{pkg}' muestra anuncios y revisar sus canales de notificación en Ajustes.",
        "Silenciar notificaciones por error podría ocultar avisos legítimos de mensajería o servicio de esta app.",
    )


def _evaluate_candidate(
    pkg: str,
    rec: PackageRecord | None,
    overlay_set: set[str],
    accessibility_set: set[str],
    active_notifications: dict[str, int],
    permissions: PermissionAudit,
    system_ad_settings: dict[str, str],
    personalized_active: bool,
    msa_active: bool,
    include_sensitive: bool,
) -> tuple[int, int, AdFinding, bool, bool] | None:
    is_protected = pkg in PROTECTED_PACKAGES
    is_known_ad = rec.known_ad_related if rec is not None else pkg in KNOWN_AD_PACKAGES
    is_enabled = rec.is_enabled if rec is not None else True
    is_system = rec.is_system if rec is not None else (is_known_ad or is_protected)
    notif_count = active_notifications.get(pkg, 0)

    if (not is_enabled and notif_count == 0) or (is_protected and not is_known_ad):
        return None

    strong_signals: set[str] = set()
    weak_signals: set[str] = set()
    evidence: list[str] = []

    if is_known_ad and is_enabled:
        strong_signals.add("known_ad_package")
        desc = KNOWN_AD_PACKAGES.get(pkg) or (rec.notes if rec else "")
        evidence.append(
            f"Paquete conocido de publicidad/telemetría habilitado ({pkg}): {desc}"
            if desc
            else f"Paquete conocido de publicidad/telemetría habilitado ({pkg})."
        )

    attached_personalized = False
    attached_msa = False
    is_direct_xiaomi_ad = is_known_ad and is_enabled and pkg in _XIAOMI_DIRECT_AD_PACKAGES
    if is_direct_xiaomi_ad:
        if msa_active and pkg in {"com.miui.msa.global", "com.miui.systemAdSolution"}:
            strong_signals.add("system_ad_setting")
            evidence.append(
                f"Ajuste del sistema activo: secure.msa_switch={system_ad_settings['secure.msa_switch']}."
            )
            attached_msa = True
        if personalized_active:
            strong_signals.add("system_ad_setting")
            evidence.append(
                "Ajuste del sistema activo: "
                f"global.personalized_ad_enabled={system_ad_settings['global.personalized_ad_enabled']}."
            )
            attached_personalized = True

    if pkg in overlay_set:
        (strong_signals if (not is_system or is_known_ad) else weak_signals).add(
            "overlay_permission"
        )
        evidence.append(
            "Tiene concedido el permiso de superposición sobre otras apps (SYSTEM_ALERT_WINDOW)."
        )

    if pkg in accessibility_set:
        (strong_signals if (not is_system or is_known_ad) else weak_signals).add(
            "accessibility_service"
        )
        evidence.append(
            "Mantiene un servicio de accesibilidad habilitado en el sistema."
        )

    if notif_count > 0:
        weak_signals.add("active_notifications")
        evidence.append(
            f"Registra {notif_count} notificación(es) activa(s) en el panel del sistema "
            "(solo conteo por paquete; contenido oculto por privacidad)."
        )

    all_signals = strong_signals | weak_signals
    signal_count = len(all_signals)
    if signal_count == 0:
        return None

    grants = permissions.sensitive_grants.get(pkg, [])
    relevant_grants = [g for g in grants if g in {"notifications", "background"}]
    if relevant_grants:
        evidence.append(
            f"Permisos sensibles auxiliares concedidos: {', '.join(relevant_grants)}."
        )

    if signal_count >= 2:
        confidence = "Alta"
    elif len(strong_signals) == 1:
        confidence = "Media"
    else:
        confidence = "Baja"

    sanitized_evidence = [
        sanitize_text(item, include_sensitive=include_sensitive) for item in evidence
    ]
    origin = _classify_origin(is_known_ad, is_system, all_signals)
    recommended_action, risks = _recommend_action_and_risks(
        pkg, is_known_ad, is_protected, all_signals
    )

    finding = AdFinding(
        origin=origin,
        package=pkg,
        evidence=sanitized_evidence,
        confidence=confidence,
        recommended_action=recommended_action,
        risks=risks,
    )
    return (
        _CONFIDENCE_ORDER[confidence],
        -signal_count,
        finding,
        attached_personalized,
        attached_msa,
    )


def _build_system_setting_finding(
    system_ad_settings: dict[str, str],
    personalized_active: bool,
    msa_active: bool,
    include_sensitive: bool,
) -> tuple[int, int, AdFinding]:
    evidence: list[str] = []
    if personalized_active:
        evidence.append(
            "Ajuste global.personalized_ad_enabled="
            f"{system_ad_settings['global.personalized_ad_enabled']} habilitado."
        )
    if msa_active:
        evidence.append(
            f"Ajuste secure.msa_switch={system_ad_settings['secure.msa_switch']} habilitado."
        )

    finding = AdFinding(
        origin="Configuración de publicidad y recomendaciones del sistema",
        package="system",
        evidence=[
            sanitize_text(item, include_sensitive=include_sensitive)
            for item in evidence
        ],
        confidence="Media",
        recommended_action=(
            "Desactivar recomendaciones personalizadas y servicios publicitarios "
            "en Ajustes del dispositivo."
        ),
        risks=(
            "Riesgo bajo y reversible; algunas sugerencias o recomendaciones de "
            "contenido integrado dejarán de mostrarse."
        ),
    )
    return (_CONFIDENCE_ORDER[finding.confidence], -1, finding)


def investigate_ads(
    runner: AdbRunner,
    serial: str,
    packages: list[PackageRecord],
    permissions: PermissionAudit,
    include_sensitive: bool = False,
) -> AdInvestigationReport:
    """Correlate package inventory, permissions, notifications, and system ad settings."""
    unavailable: list[str] = []

    active_notifications = _collect_notification_packages(
        runner, serial, unavailable, include_sensitive=include_sensitive
    )
    system_ad_settings = _collect_system_ad_settings(
        runner, serial, unavailable, include_sensitive=include_sensitive
    )

    pkg_map = {rec.name: rec for rec in packages}
    overlay_set = {
        pkg for pkg in permissions.overlay_packages if _is_valid_app_package(pkg)
    }
    accessibility_set = _extract_accessibility_packages(
        permissions.accessibility_services
    )
    personalized_active = _is_setting_enabled(
        system_ad_settings.get("global.personalized_ad_enabled")
    )
    msa_active = _is_setting_enabled(system_ad_settings.get("secure.msa_switch"))

    candidates: set[str] = overlay_set | accessibility_set | set(active_notifications)
    for rec in packages:
        if rec.known_ad_related and rec.is_enabled:
            candidates.add(rec.name)

    scored_findings: list[tuple[int, int, AdFinding]] = []
    any_personalized_attached = False
    any_msa_attached = False

    for pkg in sorted(candidates):
        evaluated = _evaluate_candidate(
            pkg=pkg,
            rec=pkg_map.get(pkg),
            overlay_set=overlay_set,
            accessibility_set=accessibility_set,
            active_notifications=active_notifications,
            permissions=permissions,
            system_ad_settings=system_ad_settings,
            personalized_active=personalized_active,
            msa_active=msa_active,
            include_sensitive=include_sensitive,
        )
        if evaluated is None:
            continue
        rank, neg_signals, finding, attached_personalized, attached_msa = evaluated
        any_personalized_attached = any_personalized_attached or attached_personalized
        any_msa_attached = any_msa_attached or attached_msa
        scored_findings.append((rank, neg_signals, finding))

    missing_personalized = personalized_active and not any_personalized_attached
    missing_msa = msa_active and not any_msa_attached
    if missing_personalized or missing_msa:
        scored_findings.append(
            _build_system_setting_finding(
                system_ad_settings,
                personalized_active=missing_personalized,
                msa_active=missing_msa,
                include_sensitive=include_sensitive,
            )
        )

    scored_findings.sort(key=lambda item: (item[0], item[1], item[2].package))
    return AdInvestigationReport(
        findings=[item[2] for item in scored_findings],
        system_ad_settings=system_ad_settings,
        active_notification_packages=active_notifications,
        unavailable=unavailable,
    )


def _extract_component_from_output(
    stdout: str, markers: tuple[str, ...]
) -> tuple[str, str] | None:
    """Extract only `(package, activity)` from foreground focus lines, never window text."""
    lines = stdout.splitlines()
    for marker in markers:
        for raw_line in lines:
            if marker not in raw_line:
                continue
            match = _COMPONENT_RE.search(raw_line)
            if not match:
                continue
            pkg, activity = match.group(1), match.group(2)
            if _is_valid_app_package(pkg):
                return (pkg, activity)
    return None


def _sample_foreground_component(
    runner: AdbRunner, serial: str
) -> tuple[str, str] | None:
    window_res, window_adb_err = run_optional_shell(runner, "dumpsys window", serial)
    if (
        window_adb_err is None
        and window_res is not None
        and _command_failure_reason(window_res) is None
        and window_res.stdout.strip()
    ):
        component = _extract_component_from_output(
            window_res.stdout, _WINDOW_FOCUS_MARKERS
        )
        if component is not None:
            return component

    act_res, act_adb_err = run_optional_shell(
        runner, "dumpsys activity activities", serial
    )
    if (
        act_adb_err is None
        and act_res is not None
        and _command_failure_reason(act_res) is None
        and act_res.stdout.strip()
    ):
        return _extract_component_from_output(
            act_res.stdout, _ACTIVITY_FOCUS_MARKERS
        )

    return None


def _validate_positive_number(value: int | float, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(
            f"{name} debe ser un número positivo finito, recibido: {value!r}"
        )
    return float(value)


def watch_ad_activity(
    runner: AdbRunner,
    serial: str,
    duration_seconds: int | float = 15,
    interval_seconds: float = 1.5,
    *,
    sleep_fn: Callable[[float], object] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> list[dict[str, str]]:
    """Sample foreground window/activity transitions to detect popup ad activities."""
    duration = _validate_positive_number(duration_seconds, "duration_seconds")
    interval = _validate_positive_number(interval_seconds, "interval_seconds")

    transitions: list[dict[str, str]] = []
    last_component: tuple[str, str] | None = None
    deadline = monotonic_fn() + duration

    while True:
        component = _sample_foreground_component(runner, serial)
        if component is not None and component != last_component:
            pkg, activity = component
            transitions.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "package": pkg,
                    "activity": activity,
                }
            )
            last_component = component

        now_before = monotonic_fn()
        remaining = deadline - now_before
        if remaining <= 0:
            break

        sleep_fn(min(interval, remaining))
        if monotonic_fn() <= now_before:
            break

    return transitions
