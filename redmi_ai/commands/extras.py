"""SaludMovil web cockpit actions, rollback, optimizer, APK installer, Wi-Fi ADB, and scrcpy."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from redmi_ai.android.adb import AdbError, AdbResult, AdbRunner
from redmi_ai.android.packages import (
    _command_failure_reason,
    _parse_pm_packages,
    inspect_package,
)
from redmi_ai.commands.applications import (
    _capture_app_state,
    _capture_permission_state,
    _is_valid_package,
    _is_valid_permission,
    _normalize_reason,
    _write_command_failure,
)
from redmi_ai.commands.inspection import (
    run_full_inspection,
    sanitize_payload,
    sanitize_string,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.policies import (
    PROTECTED_PACKAGES,
    PolicyDecision,
    evaluate_package_action,
)
from redmi_ai.security.sanitizer import sanitize_serial

_ALLOWED_GITHUB_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)
_IP_LINE_RE = re.compile(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/\d+")
_ROUTE_SRC_RE = re.compile(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b")

_RB_ENABLE_RE = re.compile(r"^pm\s+enable\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)$")
_RB_DISABLE_RE = re.compile(
    r"^pm\s+disable-user\s+--user\s+0\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)$"
)
_RB_GRANT_RE = re.compile(
    r"^pm\s+grant\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)$"
)
_RB_INSTALL_EXISTING_RE = re.compile(
    r"^cmd\s+package\s+install-existing\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)$"
)
_RB_OVERLAY_ALLOW_RE = re.compile(
    r"^appops\s+set\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\s+SYSTEM_ALERT_WINDOW\s+allow$"
)
_RB_OVERLAY_DENY_RE = re.compile(
    r"^appops\s+set\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\s+SYSTEM_ALERT_WINDOW\s+deny$"
)
_RB_BG_ALLOW_RE = re.compile(
    r"^appops\s+set\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\s+RUN_ANY_IN_BACKGROUND\s+allow$"
)
_RB_BG_IGNORE_RE = re.compile(
    r"^appops\s+set\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\s+RUN_ANY_IN_BACKGROUND\s+ignore$"
)
_ANIMATION_SCALE_KEYS: tuple[str, ...] = (
    "window_animation_scale",
    "transition_animation_scale",
    "animator_duration_scale",
)
_ANIMATION_SCALE_FAST_CMD = (
    "settings put global window_animation_scale 0.5 && "
    "settings put global transition_animation_scale 0.5 && "
    "settings put global animator_duration_scale 0.5"
)
_ANIMATION_SCALE_RESET_CMD = (
    "settings put global window_animation_scale 1.0 && "
    "settings put global transition_animation_scale 1.0 && "
    "settings put global animator_duration_scale 1.0"
)
_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_USER0_INSTALLED_RE = re.compile(
    r"User\s+0:[^\n]*\binstalled=(true|false)\b", re.IGNORECASE
)
_HUMAN_APP_NAMES: dict[str, str] = {
    "com.miui.msa.global": "MSA (Anuncios MIUI)",
    "com.miui.analytics": "MIUI Analytics",
    "com.miui.daemon": "MIUI Daemon",
    "com.miui.videoplayer": "Mi Video",
    "com.miui.player": "Mi Music",
    "com.xiaomi.mipicks": "GetApps",
    "com.miui.android.fashiongallery": "Carrusel de Fondos",
    "com.miui.yellowpage": "Páginas Amarillas",
    "com.xiaomi.glgm": "Game Center",
    "com.miui.miservice": "Servicios y comentarios",
    "com.miui.bugreport": "Informe de fallos MIUI",
    "com.miui.hybrid": "Quick Apps",
    "com.miui.hybrid.accessory": "Quick Apps Accessory",
    "com.xiaomi.midrop": "ShareMe",
    "com.facebook.appmanager": "Facebook App Manager",
    "com.facebook.services": "Facebook Services",
    "com.facebook.system": "Facebook App Installer",
    "com.instagram.android": "Instagram",
    "com.whatsapp": "WhatsApp",
    "com.zhiliaoapp.musically": "TikTok",
    "com.google.android.googlequicksearchbox": "Google",
    "com.miui.calculator": "Calculadora",
    "com.miui.notes": "Notas",
    "com.xiaojukeji.didi.global.customer": "DiDi",
    "com.lemon.lvoverseas": "CapCut",
    "com.adobe.scan.android": "Adobe Scan",
    "com.chess": "Chess",
    "com.ubercab.eats": "Uber Eats",
    "com.google.android.gm": "Gmail",
    "com.android.chrome": "Chrome",
    "com.google.android.youtube": "YouTube",
    "com.openai.chatgpt": "ChatGPT",
    "org.telegram.messenger": "Telegram",
    "com.microsoft.teams": "Microsoft Teams",
    "com.life360.android.safetymapd": "Life360",
    "com.google.android.apps.messaging": "Mensajes",
}


def human_app_name(package: str) -> str:
    """Return a friendly display name for an Android package."""
    if package in _HUMAN_APP_NAMES:
        return _HUMAN_APP_NAMES[package]
    tail = package.split(".")[-1] if package else ""
    if tail in {"android", "global", "app", "mobile", "customer"} and len(package.split(".")) >= 2:
        tail = package.split(".")[-2]
    return tail.replace("_", " ").capitalize() if tail else package

_SUPPORTED_WEB_ACTIONS = frozenset(
    {
        "disable",
        "enable",
        "revoke_permission",
        "grant_permission",
        "revoke_overlay",
        "grant_overlay",
        "uninstall_user",
        "uninstall_system_user0",
        "install_existing",
        "force_stop",
        "restrict_background",
        "allow_background",
        "trim_caches",
        "animation_scale",
        "animation_scale_reset",
    }
)


def _build_web_action_spec(
    action: str,
    package: str,
    *,
    permission: str | None = None,
    reason: str = "",
) -> dict[str, Any]:
    normalized = action.strip().lower() if isinstance(action, str) else ""
    if normalized not in _SUPPORTED_WEB_ACTIONS:
        raise ValueError(f"Acción no soportada: {action!r}")

    if normalized in {"trim_caches", "animation_scale", "animation_scale_reset"} and not package:
        package = "system"

    if normalized == "revoke_permission" and permission == "android.permission.SYSTEM_ALERT_WINDOW":
        normalized = "revoke_overlay"
        permission = None
    elif normalized == "grant_permission" and permission == "android.permission.SYSTEM_ALERT_WINDOW":
        normalized = "grant_overlay"
        permission = None

    effective_reason = _normalize_reason(reason)
    decision: PolicyDecision = evaluate_package_action(package, normalized)
    pkg_valid = (
        package == "system"
        if normalized in {"trim_caches", "animation_scale", "animation_scale_reset"}
        else _is_valid_package(package)
    )
    needs_perm = normalized in {"revoke_permission", "grant_permission"}
    perm_valid = (
        permission is not None and _is_valid_permission(permission)
        if needs_perm
        else permission is None or _is_valid_permission(permission)
    )
    if needs_perm and decision.allowed and not perm_valid:
        decision = PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason="Nombre de permiso inválido o vacío; se rechazó por seguridad.",
        )

    valid_both = pkg_valid and perm_valid
    reinforced_warning = False
    warning = ""

    app_name = human_app_name(package)
    if normalized == "disable":
        target = package
        command = f"pm disable-user --user 0 {package}" if pkg_valid else ""
        rollback_command = f"pm enable {package}" if pkg_valid else ""
        what_changes = f"Se deshabilitará {app_name} ({package}) para el usuario 0 sin borrar datos."
    elif normalized == "enable":
        target = package
        command = f"pm enable {package}" if pkg_valid else ""
        rollback_command = f"pm disable-user --user 0 {package}" if pkg_valid else ""
        what_changes = f"Se volverá a habilitar {app_name} ({package}) para el usuario 0."
    elif normalized == "revoke_permission":
        target = f"{package}:{permission}"
        command = f"pm revoke {package} {permission}" if valid_both else ""
        rollback_command = f"pm grant {package} {permission}" if valid_both else ""
        what_changes = f"Se revocará el permiso '{permission}' de {app_name} ({package})."
    elif normalized == "grant_permission":
        target = f"{package}:{permission}"
        command = f"pm grant {package} {permission}" if valid_both else ""
        rollback_command = f"pm revoke {package} {permission}" if valid_both else ""
        what_changes = f"Se restaurará el permiso '{permission}' para {app_name} ({package})."
    elif normalized == "revoke_overlay":
        target = f"{package}:SYSTEM_ALERT_WINDOW"
        command = f"appops set {package} SYSTEM_ALERT_WINDOW deny" if pkg_valid else ""
        rollback_command = f"appops set {package} SYSTEM_ALERT_WINDOW allow" if pkg_valid else ""
        what_changes = f"Se denegará el permiso de superposición (SYSTEM_ALERT_WINDOW) de {app_name} ({package})."
    elif normalized == "grant_overlay":
        target = f"{package}:SYSTEM_ALERT_WINDOW"
        command = f"appops set {package} SYSTEM_ALERT_WINDOW allow" if pkg_valid else ""
        rollback_command = f"appops set {package} SYSTEM_ALERT_WINDOW deny" if pkg_valid else ""
        what_changes = f"Se permitirá nuevamente la superposición (SYSTEM_ALERT_WINDOW) para {app_name} ({package})."
    elif normalized == "uninstall_user":
        target = package
        command = f"pm uninstall {package}" if pkg_valid else ""
        rollback_command = ""
        reinforced_warning = True
        what_changes = (
            f"⚠️ Esto desinstalará la aplicación {app_name} ({package}) "
            "y borrará sus datos de forma permanente."
        )
        warning = what_changes
    elif normalized == "uninstall_system_user0":
        target = package
        command = f"pm uninstall -k --user 0 {package}" if pkg_valid else ""
        rollback_command = f"cmd package install-existing {package}" if pkg_valid else ""
        reinforced_warning = True
        what_changes = (
            f"⚠️ Esto quitará la app del sistema {app_name} ({package}) "
            "para tu usuario (reversible desde Historial)."
        )
        warning = what_changes
    elif normalized == "force_stop":
        target = package
        command = f"am force-stop {package}" if pkg_valid else ""
        rollback_command = ""
        what_changes = (
            f"Se cerrará {app_name} ({package}) en segundo plano para liberar RAM "
            "sin borrar datos ni deshabilitarla."
        )
    elif normalized == "restrict_background":
        target = f"{package}:RUN_ANY_IN_BACKGROUND"
        command = f"appops set {package} RUN_ANY_IN_BACKGROUND ignore" if pkg_valid else ""
        rollback_command = f"appops set {package} RUN_ANY_IN_BACKGROUND allow" if pkg_valid else ""
        what_changes = (
            f"Se restringirá la ejecución en segundo plano de {app_name} ({package}) "
            "(reversible desde Historial)."
        )
    elif normalized == "allow_background":
        target = f"{package}:RUN_ANY_IN_BACKGROUND"
        command = f"appops set {package} RUN_ANY_IN_BACKGROUND allow" if pkg_valid else ""
        rollback_command = f"appops set {package} RUN_ANY_IN_BACKGROUND ignore" if pkg_valid else ""
        what_changes = f"Se volverá a permitir la ejecución en segundo plano de {app_name} ({package})."
    elif normalized == "trim_caches":
        target = "system:caches"
        command = "pm trim-caches 1000M"
        rollback_command = ""
        what_changes = (
            "Se limpiará la caché temporal del sistema (hasta 1000M) "
            "sin borrar archivos ni datos personales."
        )
    elif normalized == "animation_scale":
        target = "system:animations"
        command = _ANIMATION_SCALE_FAST_CMD
        rollback_command = _ANIMATION_SCALE_RESET_CMD
        what_changes = (
            "Se ajustarán las 3 escalas de animación de Android a 0.5x para mayor fluidez visual "
            "(reversible a 1.0x desde Historial)."
        )
    elif normalized == "animation_scale_reset":
        target = "system:animations"
        command = _ANIMATION_SCALE_RESET_CMD
        rollback_command = _ANIMATION_SCALE_FAST_CMD
        what_changes = "Se restaurarán las 3 escalas de animación de Android a su valor estándar (1.0x)."
    else:  # install_existing
        target = package
        command = f"cmd package install-existing {package}" if pkg_valid else ""
        rollback_command = f"pm uninstall -k --user 0 {package}" if pkg_valid else ""
        what_changes = f"Se reinstalará el paquete del sistema {app_name} ({package}) para el usuario 0."

    return {
        "allowed": decision.allowed,
        "action": normalized,
        "target": target,
        "package": package,
        "app_name": app_name,
        "permission": permission,
        "command": command,
        "rollback_command": rollback_command,
        "irreversible": normalized == "uninstall_user",
        "risk_level": decision.risk_level,
        "policy_reason": decision.reason,
        "what_changes": what_changes,
        "warning": warning,
        "reinforced_warning": reinforced_warning,
        "is_protected": package in PROTECTED_PACKAGES,
        "reason": effective_reason,
    }


def preview_web_action(
    action: str,
    package: str,
    *,
    permission: str | None = None,
    reason: str = "",
    is_system: bool | None = None,
) -> dict[str, Any]:
    """Build a human-readable impact/risk/rollback preview without touching ADB."""
    spec = _build_web_action_spec(action, package, permission=permission, reason=reason)
    if is_system is not None:
        spec["is_system"] = is_system
    return spec


def _capture_overlay_state(
    runner: AdbRunner, serial: str, package: str, *, include_sensitive: bool
) -> dict[str, Any]:
    try:
        res = runner.shell(f"appops get {package} SYSTEM_ALERT_WINDOW", serial=serial)
    except AdbError as exc:
        return {
            "allowed": None,
            "source": "appops_get",
            "unavailable": sanitize_string(str(exc), include_sensitive=include_sensitive, raw_serial=serial),
        }
    combined = f"{res.stderr}\n{res.stdout}".lower()
    if "allow" in combined:
        return {"allowed": True, "source": "appops_get", "unavailable": None}
    if "deny" in combined or "ignore" in combined or "default" in combined:
        return {"allowed": False, "source": "appops_get", "unavailable": None}
    return {"allowed": None, "source": "appops_get", "unavailable": "Estado appops no reconocido"}


def _capture_background_state(
    runner: AdbRunner, serial: str, package: str, *, include_sensitive: bool
) -> dict[str, Any]:
    try:
        res = runner.shell(f"appops get {package} RUN_ANY_IN_BACKGROUND", serial=serial)
    except AdbError as exc:
        return {
            "allowed": None,
            "source": "appops_get",
            "unavailable": sanitize_string(str(exc), include_sensitive=include_sensitive, raw_serial=serial),
        }
    combined = f"{res.stderr}\n{res.stdout}".lower()
    if "ignore" in combined or "deny" in combined:
        return {"allowed": False, "source": "appops_get", "unavailable": None}
    if "allow" in combined or "default" in combined:
        return {"allowed": True, "source": "appops_get", "unavailable": None}
    return {"allowed": None, "source": "appops_get", "unavailable": "Estado appops no reconocido"}


def _capture_animation_scales(
    runner: AdbRunner, serial: str, *, include_sensitive: bool
) -> dict[str, Any]:
    scales: dict[str, float | None] = {}
    for key in _ANIMATION_SCALE_KEYS:
        try:
            res = runner.shell(f"settings get global {key}", serial=serial)
            raw = (res.stdout or "").strip()
            scales[key] = float(raw) if raw and raw != "null" else None
        except (AdbError, ValueError):
            scales[key] = None
    missing = any(val is None for val in scales.values())
    return {
        "scales": scales,
        "source": "settings_global",
        "unavailable": "Escalas no disponibles" if missing else None,
    }


def _is_system_package(runner: AdbRunner, serial: str, package: str) -> bool | None:
    try:
        sys_res = runner.shell("pm list packages -s", serial=serial)
    except AdbError:
        return None
    if sys_res.returncode == 0 and sys_res.stdout.strip():
        return package in _parse_pm_packages(sys_res.stdout)
    return None


def _probe_user0_installed(
    runner: AdbRunner,
    serial: str,
    package: str,
    *,
    include_sensitive: bool,
) -> tuple[bool | None, bool | None, dict[str, Any]]:
    pm_installed: bool | None = None
    try:
        pm_res = runner.shell(f"pm list packages --user 0 {package}", serial=serial)
        if pm_res.returncode == 0:
            pm_installed = package in _parse_pm_packages(pm_res.stdout)
    except AdbError:
        pm_installed = None

    dumpsys_installed: bool | None = None
    state = _capture_app_state(runner, serial, package, include_sensitive=include_sensitive)
    try:
        dump_res = runner.shell(f"dumpsys package {package}", serial=serial)
        combined = f"{dump_res.stderr}\n{dump_res.stdout}"
        low = combined.lower()
        if "unable to find package" in low or "no encontrado" in low:
            dumpsys_installed = False
        else:
            m = _USER0_INSTALLED_RE.search(dump_res.stdout)
            if m:
                dumpsys_installed = m.group(1).lower() == "true"
            elif state.get("enabled") is True:
                dumpsys_installed = True
    except AdbError:
        pass

    return pm_installed, dumpsys_installed, state


def _verify_web_state(
    runner: AdbRunner,
    serial: str,
    spec: dict[str, Any],
    *,
    include_sensitive: bool,
) -> tuple[bool, dict[str, Any]]:
    action = spec["action"]
    package = spec["package"]
    permission = spec["permission"]

    if action in {"revoke_overlay", "grant_overlay"}:
        state = _capture_overlay_state(runner, serial, package, include_sensitive=include_sensitive)
        expected = action == "grant_overlay"
        allowed = state.get("allowed")
        if allowed is None:
            return False, state
        return allowed is expected, state

    if action in {"revoke_permission", "grant_permission"}:
        assert isinstance(permission, str)
        state = _capture_permission_state(
            runner, serial, package, permission, include_sensitive=include_sensitive
        )
        expected = action == "grant_permission"
        granted = state.get("granted")
        if granted is None:
            return False, state
        return granted is expected, state

    if action in {"uninstall_user", "uninstall_system_user0", "install_existing"}:
        pm_installed, dumpsys_installed, state = _probe_user0_installed(
            runner, serial, package, include_sensitive=include_sensitive
        )
        enabled = state.get("enabled")
        if action in {"uninstall_user", "uninstall_system_user0"}:
            verified = (pm_installed is False) or (dumpsys_installed is False) or (enabled is False)
            state["installed_user0"] = not verified if verified else dumpsys_installed
            return verified, state
        # install_existing
        verified = (pm_installed is True) or (dumpsys_installed is True and enabled is not False)
        state["installed_user0"] = verified
        return verified, state

    if action == "force_stop":
        return True, {"stopped": True}

    if action == "trim_caches":
        return True, {"trimmed": True}

    if action in {"restrict_background", "allow_background"}:
        state = _capture_background_state(runner, serial, package, include_sensitive=include_sensitive)
        expected = action == "allow_background"
        allowed = state.get("allowed")
        if allowed is None:
            return False, state
        return allowed is expected, state

    if action in {"animation_scale", "animation_scale_reset"}:
        state = _capture_animation_scales(runner, serial, include_sensitive=include_sensitive)
        target_scale = 0.5 if action == "animation_scale" else 1.0
        scales = state.get("scales") or {}
        if any(scales.get(k) is None for k in _ANIMATION_SCALE_KEYS):
            return False, state
        ok = all(abs(float(scales[k]) - target_scale) < 1e-6 for k in _ANIMATION_SCALE_KEYS)
        return ok, state

    state = _capture_app_state(runner, serial, package, include_sensitive=include_sensitive)
    enabled = state.get("enabled")
    if action == "disable":
        return (enabled is False if enabled is not None else False), state
    if action == "enable":
        return (enabled is True if enabled is not None else False), state
    return False, state


def execute_confirmed_web_action(
    runner: AdbRunner,
    serial: str,
    action: str,
    package: str,
    *,
    permission: str | None = None,
    reason: str = "",
    confirmed: bool = False,
    audit: AuditLogger,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Execute a web-confirmed reversible action after policy and confirmation checks."""
    spec = _build_web_action_spec(action, package, permission=permission, reason=reason)
    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)

    if not spec["allowed"]:
        log_path = audit.record(
            event_type=spec["action"],
            target=spec["target"],
            command=spec["command"],
            status="blocked_by_policy",
            previous_state={"reason": spec["reason"], "policy_reason": spec["policy_reason"]},
            rollback_command=spec["rollback_command"] or None,
        )
        return {
            "status": "blocked_by_policy",
            "serial": display_serial,
            "action": spec["action"],
            "target": spec["target"],
            "command": spec["command"],
            "rollback_command": spec["rollback_command"] or None,
            "message": spec["policy_reason"],
            "audit_log": str(log_path),
        }

    if confirmed is not True:
        log_path = audit.record(
            event_type=spec["action"],
            target=spec["target"],
            command=spec["command"],
            status="confirmation_required",
            previous_state={"reason": spec["reason"]},
            rollback_command=spec["rollback_command"] or None,
        )
        return {
            "status": "confirmation_required",
            "serial": display_serial,
            "action": spec["action"],
            "target": spec["target"],
            "command": spec["command"],
            "rollback_command": spec["rollback_command"] or None,
            "message": "Se requiere confirmación explícita del usuario en el modal antes de ejecutar.",
            "audit_log": str(log_path),
        }

    if spec["action"] == "uninstall_user":
        is_sys = _is_system_package(runner, serial, spec["package"])
        if is_sys is True:
            msg = f"El paquete '{spec['package']}' es del sistema; usa 'uninstall_system_user0' en lugar de 'uninstall_user'."
            log_path = audit.record(
                event_type=spec["action"],
                target=spec["target"],
                command=spec["command"],
                status="blocked_by_policy",
                previous_state={"reason": sanitize_string(spec["reason"], include_sensitive=include_sensitive, raw_serial=serial)},
                rollback_command=None,
            )
            return {
                "status": "blocked_by_policy",
                "serial": display_serial,
                "action": spec["action"],
                "target": spec["target"],
                "command": spec["command"],
                "rollback_command": None,
                "message": msg,
                "audit_log": str(log_path),
            }

    if spec["action"] in {"revoke_overlay", "grant_overlay"}:
        prev_state = _capture_overlay_state(
            runner, serial, spec["package"], include_sensitive=include_sensitive
        )
    elif spec["action"] in {"restrict_background", "allow_background"}:
        prev_state = _capture_background_state(
            runner, serial, spec["package"], include_sensitive=include_sensitive
        )
    elif spec["action"] in {"animation_scale", "animation_scale_reset"}:
        prev_state = _capture_animation_scales(
            runner, serial, include_sensitive=include_sensitive
        )
    elif spec["action"] == "trim_caches":
        prev_state = {"scope": "system"}
    elif spec["action"] in {"revoke_permission", "grant_permission"}:
        assert isinstance(spec["permission"], str)
        prev_state = _capture_permission_state(
            runner, serial, spec["package"], spec["permission"], include_sensitive=include_sensitive
        )
    else:
        prev_state = _capture_app_state(
            runner, serial, spec["package"], include_sensitive=include_sensitive
        )
    prev_state["reason"] = sanitize_string(
        spec["reason"], include_sensitive=include_sensitive, raw_serial=serial
    )

    try:
        if spec["action"] in {"animation_scale", "animation_scale_reset"}:
            target_scale = "0.5" if spec["action"] == "animation_scale" else "1.0"
            res = AdbResult(0, "", "")
            for key in _ANIMATION_SCALE_KEYS:
                res = runner.shell(f"settings put global {key} {target_scale}", serial=serial)
                if _write_command_failure(res) is not None:
                    break
        else:
            res = runner.shell(spec["command"], serial=serial)
    except AdbError as exc:
        err_msg = sanitize_string(
            f"{exc} {exc.hint}".strip(), include_sensitive=include_sensitive, raw_serial=serial
        )
        prev_state["error"] = err_msg
        log_path = audit.record(
            event_type=spec["action"],
            target=spec["target"],
            command=spec["command"],
            status="failed",
            previous_state=prev_state,
            rollback_command=None,
        )
        return {
            "status": "failed",
            "serial": display_serial,
            "action": spec["action"],
            "target": spec["target"],
            "command": spec["command"],
            "rollback_command": None,
            "message": err_msg,
            "audit_log": str(log_path),
        }

    failure = _write_command_failure(res)
    if failure is not None:
        err_msg = sanitize_string(failure, include_sensitive=include_sensitive, raw_serial=serial)
        prev_state["error"] = err_msg
        log_path = audit.record(
            event_type=spec["action"],
            target=spec["target"],
            command=spec["command"],
            status="failed",
            previous_state=prev_state,
            rollback_command=None,
        )
        return {
            "status": "failed",
            "serial": display_serial,
            "action": spec["action"],
            "target": spec["target"],
            "command": spec["command"],
            "rollback_command": None,
            "message": err_msg,
            "audit_log": str(log_path),
        }

    verified, resulting_state = _verify_web_state(
        runner, serial, spec, include_sensitive=include_sensitive
    )
    if (
        not verified
        and spec["action"] in {"uninstall_user", "uninstall_system_user0"}
        and res.returncode == 0
        and "success" in (res.stdout or "").lower()
        and resulting_state.get("enabled") is None
    ):
        verified = True
    rollback_cmd = spec["rollback_command"] or None
    verification_failed = not verified and resulting_state.get("unavailable") is None
    final_status = "failed" if verification_failed else "executed"
    msg = (
        f"El comando terminó pero el estado resultante de '{spec['target']}' no refleja el cambio esperado."
        if verification_failed
        else f"Acción '{spec['action']}' ejecutada sobre '{spec['target']}'."
    )
    if verification_failed:
        prev_state["error"] = msg
    log_path = audit.record(
        event_type=spec["action"],
        target=spec["target"],
        command=spec["command"],
        status=final_status,
        previous_state=prev_state,
        rollback_command=rollback_cmd,
    )
    return {
        "status": final_status,
        "serial": display_serial,
        "action": spec["action"],
        "target": spec["target"],
        "command": spec["command"],
        "rollback_command": rollback_cmd,
        "previous_state": prev_state,
        "resulting_state": resulting_state,
        "verified": verified,
        "message": msg,
        "audit_log": str(log_path),
    }


def parse_rollback_command(rollback_command: str) -> tuple[str, str, str | None] | None:
    """Strictly parse a whitelisted rollback command; return None for anything else."""
    if not isinstance(rollback_command, str):
        return None
    cleaned = rollback_command.strip()
    if not cleaned:
        return None

    if cleaned == _ANIMATION_SCALE_RESET_CMD:
        return ("animation_scale_reset", "system", None)
    if cleaned == _ANIMATION_SCALE_FAST_CMD:
        return ("animation_scale", "system", None)

    if any(ch in cleaned for ch in (";", "&", "|", "`", "$", "\n", "\r")):
        return None

    for pattern, action in (
        (_RB_ENABLE_RE, "enable"),
        (_RB_DISABLE_RE, "disable"),
        (_RB_INSTALL_EXISTING_RE, "install_existing"),
        (_RB_OVERLAY_ALLOW_RE, "grant_overlay"),
        (_RB_OVERLAY_DENY_RE, "revoke_overlay"),
        (_RB_BG_ALLOW_RE, "allow_background"),
        (_RB_BG_IGNORE_RE, "restrict_background"),
    ):
        match = pattern.fullmatch(cleaned)
        if match:
            return (action, match.group(1), None)

    grant_match = _RB_GRANT_RE.fullmatch(cleaned)
    if grant_match:
        return ("grant_permission", grant_match.group(1), grant_match.group(2))

    return None


def read_audit_history(
    audit: AuditLogger, limit: int = 100, *, include_sensitive: bool = False
) -> list[dict[str, Any]]:
    """Read `operations.jsonl` newest-first with rollback eligibility metadata."""
    if not audit.log_file.exists():
        return []
    lines = audit.log_file.read_text(encoding="utf-8").splitlines()
    entries: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        rb_cmd = item.get("rollback_command")
        parsed_rb = parse_rollback_command(rb_cmd) if isinstance(rb_cmd, str) else None
        can_rollback = item.get("status") == "executed" and parsed_rb is not None
        raw_entry = {
            "id": f"op_{idx + 1}",
            "timestamp": item.get("timestamp", ""),
            "event_type": item.get("event_type", ""),
            "target": item.get("target", ""),
            "command": item.get("command", ""),
            "status": item.get("status", ""),
            "previous_state": item.get("previous_state"),
            "rollback_command": rb_cmd,
            "can_rollback": can_rollback,
        }
        entries.append(sanitize_payload(raw_entry, include_sensitive=include_sensitive))
    entries.reverse()
    return entries[: max(1, limit)]


def execute_rollback(
    runner: AdbRunner,
    serial: str,
    rollback_command: str,
    *,
    reason: str = "Reversión desde historial SaludMovil",
    confirmed: bool = False,
    audit: AuditLogger,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Execute a strictly whitelisted rollback command after confirmation."""
    parsed = parse_rollback_command(rollback_command)
    if parsed is None:
        return {
            "status": "blocked_by_policy",
            "message": "Comando de reversión no reconocido o rechazado por la lista blanca de seguridad.",
            "rollback_command": rollback_command,
        }
    action, package, permission = parsed
    return execute_confirmed_web_action(
        runner,
        serial,
        action,
        package,
        permission=permission,
        reason=reason,
        confirmed=confirmed,
        audit=audit,
        include_sensitive=include_sensitive,
    )


def _validate_github_https_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("Solo se permiten URLs HTTPS de GitHub.")
    host = parsed.hostname.lower() if parsed.hostname else ""
    if host not in _ALLOWED_GITHUB_HOSTS:
        raise ValueError(f"Host no permitido para descarga de APK: {host}")
    return parsed


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every HTTP redirect hop against the GitHub HTTPS allowlist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        _validate_github_https_url(abs_url)
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _default_safe_urlopen(req: urllib.request.Request, timeout: float = 15.0):
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    return opener.open(req, timeout=timeout)


def _validate_github_segment(seg: str, label: str) -> str:
    if not seg or seg in {".", ".."} or not _GITHUB_SEGMENT_RE.fullmatch(seg):
        raise ValueError(f"Segmento de GitHub inválido ({label}): {seg!r}")
    return urllib.parse.quote(seg, safe="")


def resolve_github_release_apk(
    url: str,
    *,
    urlopen_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Resolve a GitHub Releases page or direct `.apk` URL into a downloadable APK asset."""
    parsed = _validate_github_https_url(url)
    opener = urlopen_fn or _default_safe_urlopen

    if parsed.path.lower().endswith(".apk"):
        filename = Path(parsed.path).name or "package.apk"
        return {"download_url": url.strip(), "filename": filename, "tag": None, "size_bytes": None}

    parts = [p for p in parsed.path.split("/") if p]
    if parsed.hostname and parsed.hostname.lower() == "github.com" and len(parts) >= 4 and parts[2] == "releases":
        owner = _validate_github_segment(parts[0], "owner")
        repo = _validate_github_segment(parts[1], "repo")
        if len(parts) >= 5 and parts[3] == "tag":
            tag = _validate_github_segment(parts[4], "tag")
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}"
        else:
            api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    else:
        raise ValueError("URL de GitHub Releases inválida. Usa una URL de release o enlace directo .apk.")

    req = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "SaludMovil/1.0"},
    )
    with opener(req, timeout=15.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    assets = data.get("assets") or []
    apk_assets = [
        a for a in assets
        if isinstance(a, dict) and str(a.get("name", "")).lower().endswith(".apk")
    ]
    if not apk_assets:
        raise ValueError("El release de GitHub no contiene ningún archivo .apk.")

    chosen = apk_assets[0]
    dl_url = str(chosen.get("browser_download_url") or "")
    _validate_github_https_url(dl_url)
    return {
        "download_url": dl_url,
        "filename": str(chosen.get("name") or "release.apk"),
        "tag": data.get("tag_name"),
        "size_bytes": chosen.get("size"),
    }


def _validate_apk_file(path: Path) -> None:
    if path.suffix.lower() != ".apk":
        raise ValueError("El archivo seleccionado no tiene extensión .apk.")
    if not path.is_file():
        raise ValueError("El archivo .apk no existe.")
    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic != b"PK\x03\x04":
        raise ValueError("El archivo no parece ser un paquete APK válido (cabecera ZIP ausente).")


def install_apk(
    runner: AdbRunner,
    serial: str,
    *,
    local_path: Path | None = None,
    github_url: str | None = None,
    confirmed: bool = False,
    audit: AuditLogger,
    include_sensitive: bool = False,
    urlopen_fn: Callable[..., Any] | None = None,
    max_bytes: int = 300 * 1024 * 1024,
) -> dict[str, Any]:
    """Install a local APK or GitHub Release APK onto the target device via `adb install -r`."""
    if (local_path is None) == (github_url is None):
        raise ValueError("Debes indicar exactamente uno: local_path o github_url.")

    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)
    target_label = local_path.name if local_path is not None else str(github_url).strip()

    if confirmed is not True:
        log_path = audit.record(
            event_type="install_apk",
            target=target_label,
            command=f"adb install -r {target_label}",
            status="confirmation_required",
            previous_state=None,
            rollback_command=None,
        )
        return {
            "status": "confirmation_required",
            "serial": display_serial,
            "target": target_label,
            "message": "Confirma en el modal antes de instalar el APK.",
            "audit_log": str(log_path),
        }

    opener = urlopen_fn or _default_safe_urlopen
    temp_dir: Path | None = None
    try:
        if github_url is not None:
            resolved = resolve_github_release_apk(github_url, urlopen_fn=opener)
            temp_dir = Path(tempfile.mkdtemp(prefix="saludmovil_apk_"))
            safe_name = Path(resolved["filename"]).name
            apk_path = temp_dir / safe_name
            req = urllib.request.Request(
                resolved["download_url"],
                headers={"User-Agent": "SaludMovil/1.0"},
            )
            total = 0
            with opener(req, timeout=30.0) as resp, apk_path.open("wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("El APK excede el tamaño máximo permitido (300 MB).")
                    out.write(chunk)
            target_label = safe_name
        else:
            assert local_path is not None
            apk_path = local_path
            if apk_path.is_file() and apk_path.stat().st_size > max_bytes:
                raise ValueError("El APK excede el tamaño máximo permitido (300 MB).")

        _validate_apk_file(apk_path)
        res = runner.run(["-s", serial, "install", "-r", str(apk_path)], timeout=120.0)
        combined = f"{res.stderr}\n{res.stdout}".strip()
        ok = res.returncode == 0 and "failure" not in combined.lower()
        status = "executed" if ok else "failed"
        log_path = audit.record(
            event_type="install_apk",
            target=target_label,
            command=f"adb install -r {target_label}",
            status=status,
            previous_state={"source": "github" if github_url else "local"},
            rollback_command=None,
        )
        return {
            "status": status,
            "serial": display_serial,
            "target": target_label,
            "message": sanitize_string(
                combined or ("APK instalado correctamente." if ok else "Error instalando APK."),
                include_sensitive=include_sensitive,
                raw_serial=serial,
            ),
            "audit_log": str(log_path),
        }
    finally:
        if temp_dir is not None and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)


def detect_device_wifi_ip(runner: AdbRunner, serial: str) -> str | None:
    """Detect the device's Wi-Fi IPv4 address using read-only ADB shell commands."""
    for cmd in ("ip -o -4 addr show wlan0", "ip route"):
        try:
            res = runner.shell(cmd, serial=serial)
        except AdbError:
            continue
        if res.returncode != 0:
            continue
        for regex in (_IP_LINE_RE, _ROUTE_SRC_RE):
            match = regex.search(res.stdout)
            if match:
                ip_str = match.group(1)
                try:
                    ipaddress.IPv4Address(ip_str)
                    return ip_str
                except ValueError:
                    continue
    return None


def switch_to_wifi_adb(
    runner: AdbRunner,
    serial: str,
    *,
    port: int = 5555,
    ip_override: str | None = None,
    confirmed: bool = False,
    audit: AuditLogger,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Switch USB ADB device to TCP/IP mode and connect over Wi-Fi."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
        raise ValueError("El puerto TCP debe estar entre 1024 y 65535.")

    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)
    if confirmed is not True:
        return {
            "status": "confirmation_required",
            "serial": display_serial,
            "message": f"Confirma para activar ADB por Wi-Fi en el puerto {port}.",
        }

    ip_addr = ip_override.strip() if isinstance(ip_override, str) and ip_override.strip() else detect_device_wifi_ip(runner, serial)
    if not ip_addr:
        return {
            "status": "unavailable",
            "serial": display_serial,
            "message": "No se pudo detectar la IP Wi-Fi del teléfono (verifica que esté conectado a Wi-Fi).",
        }
    ipaddress.IPv4Address(ip_addr)

    tcpip_res = runner.run(["-s", serial, "tcpip", str(port)], timeout=15.0)
    if tcpip_res.returncode != 0:
        return {
            "status": "failed",
            "serial": display_serial,
            "message": sanitize_string(
                f"{tcpip_res.stderr}\n{tcpip_res.stdout}".strip() or "No se pudo iniciar adb tcpip.",
                include_sensitive=include_sensitive,
                raw_serial=serial,
            ),
        }

    endpoint = f"{ip_addr}:{port}"
    conn_res = runner.run(["connect", endpoint], timeout=15.0)
    combined = f"{conn_res.stderr}\n{conn_res.stdout}".strip()
    ok = conn_res.returncode == 0 and "unable to connect" not in combined.lower() and "failed" not in combined.lower()
    status = "executed" if ok else "failed"
    rollback_cmd = f"adb -s {endpoint} usb"
    log_path = audit.record(
        event_type="wifi_adb",
        target=endpoint,
        command=f"adb tcpip {port} && adb connect {endpoint}",
        status=status,
        previous_state={"serial": display_serial},
        rollback_command=rollback_cmd if ok else None,
    )
    return {
        "status": status,
        "serial": display_serial,
        "target": endpoint,
        "message": sanitize_string(
            combined or f"Conectado por ADB Wi-Fi a {endpoint}.",
            include_sensitive=include_sensitive,
            raw_serial=serial,
        ),
        "rollback_command": rollback_cmd if ok else None,
        "audit_log": str(log_path),
    }


def launch_scrcpy(
    serial: str,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Launch `scrcpy` attached to the selected device serial."""
    scrcpy_bin = which_fn("scrcpy")
    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)
    if not scrcpy_bin:
        return {
            "status": "unavailable",
            "serial": display_serial,
            "message": "No se encontró 'scrcpy' en el sistema. Instálalo en Linux Mint con: sudo apt update && sudo apt install -y scrcpy",
        }
    proc = popen_fn(
        [scrcpy_bin, "-s", serial],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {
        "status": "ok",
        "serial": display_serial,
        "pid": getattr(proc, "pid", None),
        "message": f"scrcpy iniciado para el dispositivo {display_serial}.",
    }


def build_optimizer_snapshot(
    runner: AdbRunner,
    serial: str,
    *,
    include_sensitive: bool = False,
    inspection_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge packages, processes, permissions, and ad findings into ranked optimizer targets."""
    data = inspection_data or run_full_inspection(runner, serial, include_sensitive=include_sensitive)

    apps_block = data.get("apps") or {}
    packages_items = apps_block.get("packages") or (data.get("packages") or {}).get("items") or []
    proc_mem = (data.get("processes") or {}).get("top_memory") or []
    proc_cpu = (data.get("processes") or {}).get("top_cpu") or []
    overlay_set = set((data.get("permissions") or {}).get("overlay_packages") or [])
    ad_findings = {
        f.get("package"): f
        for f in ((data.get("ads") or {}).get("findings") or [])
        if isinstance(f, dict) and f.get("package")
    }

    mem_by_pkg: dict[str, float] = {}
    for row in proc_mem:
        name = str(row.get("process") or "").split(":", 1)[0]
        pss = float(row.get("pss_mb") or 0.0)
        if name:
            mem_by_pkg[name] = max(mem_by_pkg.get(name, 0.0), pss)

    cpu_by_pkg: dict[str, float] = {}
    for row in proc_cpu:
        name = str(row.get("process") or "").split(":", 1)[0]
        cpu = float(row.get("cpu_percent") or 0.0)
        if name:
            cpu_by_pkg[name] = max(cpu_by_pkg.get(name, 0.0), cpu)

    ranked: list[dict[str, Any]] = []
    for pkg in packages_items:
        name = str(pkg.get("name") or "")
        if not name:
            continue
        is_system = bool(pkg.get("is_system"))
        is_enabled = bool(pkg.get("is_enabled", True))
        known_ad = bool(pkg.get("known_ad_related"))
        is_protected = name in PROTECTED_PACKAGES
        ram_mb = round(mem_by_pkg.get(name, 0.0), 1)
        cpu_pct = round(cpu_by_pkg.get(name, 0.0), 1)
        has_overlay = name in overlay_set
        finding = ad_findings.get(name)
        ad_conf = str(finding.get("confidence")) if finding else None

        score = 0.0
        if known_ad:
            score += 45.0
        if ad_conf == "Alta":
            score += 40.0
        elif ad_conf == "Media":
            score += 20.0
        elif ad_conf == "Baja":
            score += 8.0
        if has_overlay:
            score += 12.0
        score += min(50.0, ram_mb / 20.0)
        score += min(40.0, cpu_pct)

        if is_protected:
            allowed_actions: list[str] = []
        else:
            allowed_actions = ["enable"] if not is_enabled else ["disable"]
            if has_overlay:
                allowed_actions.append("revoke_overlay")
            if is_system:
                allowed_actions.append("uninstall_system_user0")
            else:
                allowed_actions.append("uninstall_user")

        ranked.append(
            {
                "package": name,
                "is_system": is_system,
                "is_enabled": is_enabled,
                "is_protected": is_protected,
                "known_ad_related": known_ad,
                "ad_confidence": ad_conf,
                "has_overlay": has_overlay,
                "ram_mb": ram_mb,
                "cpu_percent": cpu_pct,
                "score": round(score, 1),
                "notes": pkg.get("notes", ""),
                "allowed_actions": allowed_actions,
            }
        )

    ranked.sort(key=lambda item: (item["score"], item["ram_mb"], item["cpu_percent"]), reverse=True)
    return {
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "total_packages": len(ranked),
        "items": ranked,
    }
