"""Controlled, human-confirmed, reversible app and permission management."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, TextIO

from redmi_ai.android.adb import AdbError, AdbResult, AdbRunner
from redmi_ai.android.packages import (
    _command_failure_reason,
    _parse_pm_packages,
    inspect_package,
)
from redmi_ai.commands.inspection import sanitize_string
from redmi_ai.security.approval import (
    ActionPlan,
    is_interactive,
    require_human_confirmation,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.policies import (
    _PACKAGE_NAME_RE,
    PolicyDecision,
    evaluate_package_action,
)
from redmi_ai.security.sanitizer import sanitize_serial

_DEFAULT_REASON = "Solicitud manual del usuario"
_PERMISSION_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+")

_WRITE_FAILURE_PHRASES = (
    "unknown package:",
    "unknown permission:",
    "operation not allowed",
    "not a changeable permission",
    "has not requested permission",
    "neither user",
    "exception occurred while executing",
    "java.lang.securityexception",
    "java.lang.illegalargumentexception",
)


@dataclass(frozen=True)
class _ActionSpec:
    action: str
    package: str
    permission: str | None
    target: str
    command: str
    rollback_command: str
    reason: str
    decision: PolicyDecision


def _is_valid_package(package: str) -> bool:
    return isinstance(package, str) and bool(_PACKAGE_NAME_RE.fullmatch(package))


def _is_valid_permission(permission: str) -> bool:
    return isinstance(permission, str) and bool(_PERMISSION_NAME_RE.fullmatch(permission))


def _normalize_reason(reason: str) -> str:
    if isinstance(reason, str) and reason.strip():
        return reason.strip()
    return _DEFAULT_REASON


def _build_action_spec(
    action: str,
    package: str,
    reason: str,
    permission: str | None = None,
) -> _ActionSpec:
    effective_reason = _normalize_reason(reason)
    decision = evaluate_package_action(package, action)

    pkg_valid = _is_valid_package(package)
    if action == "revoke_permission":
        perm_valid = permission is not None and _is_valid_permission(permission)
    else:
        perm_valid = permission is None or _is_valid_permission(permission)

    if action == "revoke_permission" and decision.allowed and not perm_valid:
        decision = PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason="Nombre de permiso inválido o vacío; se rechazó por seguridad.",
        )

    if action == "disable":
        target = package
        command = f"pm disable-user --user 0 {package}" if pkg_valid else ""
        rollback_command = f"pm enable {package}" if pkg_valid else ""
    elif action == "enable":
        target = package
        command = f"pm enable {package}" if pkg_valid else ""
        rollback_command = f"pm disable-user --user 0 {package}" if pkg_valid else ""
    elif action == "revoke_permission":
        target = f"{package}:{permission}"
        valid_both = pkg_valid and perm_valid
        command = f"pm revoke {package} {permission}" if valid_both else ""
        rollback_command = f"pm grant {package} {permission}" if valid_both else ""
    else:
        raise ValueError(f"Acción controlada no soportada: {action!r}")

    return _ActionSpec(
        action=action,
        package=package,
        permission=permission,
        target=target,
        command=command,
        rollback_command=rollback_command,
        reason=effective_reason,
        decision=decision,
    )


def _write_command_failure(result: AdbResult) -> str | None:
    base_reason = _command_failure_reason(result)
    if base_reason is not None:
        return base_reason

    combined = f"{result.stderr}\n{result.stdout}".strip()
    lowered = combined.lower()
    if any(phrase in lowered for phrase in _WRITE_FAILURE_PHRASES):
        return combined
    for raw_line in result.stdout.splitlines():
        if raw_line.strip().lower().startswith("failure"):
            return combined
    return None


def _capture_app_state(
    runner: AdbRunner,
    serial: str,
    package: str,
    *,
    include_sensitive: bool,
) -> dict[str, Any]:
    info = inspect_package(runner, serial, package)
    unavailable = info.get("unavailable")
    enabled = info.get("enabled")

    if unavailable is None and isinstance(enabled, bool):
        return {
            "enabled": enabled,
            "source": "dumpsys_package",
            "unavailable": None,
        }

    if isinstance(unavailable, str) and "unable to find package" in unavailable.lower():
        return {
            "enabled": None,
            "source": "dumpsys_package",
            "unavailable": sanitize_string(
                unavailable, include_sensitive=include_sensitive, raw_serial=serial
            ),
        }

    res_disabled = runner.shell("pm list packages -d", serial=serial)
    disabled_err = _command_failure_reason(res_disabled)
    if disabled_err is None:
        disabled_pkgs = _parse_pm_packages(res_disabled.stdout)
        return {
            "enabled": package not in disabled_pkgs,
            "source": "pm_list_disabled",
            "unavailable": None,
        }

    return {
        "enabled": None,
        "source": "unavailable",
        "unavailable": sanitize_string(
            disabled_err, include_sensitive=include_sensitive, raw_serial=serial
        ),
    }


def _capture_permission_state(
    runner: AdbRunner,
    serial: str,
    package: str,
    permission: str,
    *,
    include_sensitive: bool,
) -> dict[str, Any]:
    info = inspect_package(runner, serial, package)
    unavailable = info.get("unavailable")

    if unavailable is None:
        perms = info.get("permissions")
        granted_list = perms.get("granted", []) if isinstance(perms, dict) else []
        requested_list = perms.get("requested", []) if isinstance(perms, dict) else []
        return {
            "permission": permission,
            "granted": permission in granted_list,
            "requested": permission in requested_list,
            "source": "dumpsys_package",
            "unavailable": None,
        }

    return {
        "permission": permission,
        "granted": None,
        "requested": None,
        "source": "unavailable",
        "unavailable": sanitize_string(
            str(unavailable), include_sensitive=include_sensitive, raw_serial=serial
        ),
    }


def _verify_resulting_state(
    spec: _ActionSpec,
    current_state: dict[str, Any],
) -> tuple[bool, str | None]:
    unavailable = current_state.get("unavailable")
    if isinstance(unavailable, str) and "unable to find package" in unavailable.lower():
        return False, unavailable

    if spec.action == "disable":
        enabled = current_state.get("enabled")
        if enabled is False:
            return True, None
        if enabled is True:
            return False, (
                f"El paquete '{spec.package}' sigue habilitado tras ejecutar "
                f"'{spec.command}'."
            )
        return False, None

    if spec.action == "enable":
        enabled = current_state.get("enabled")
        if enabled is True:
            return True, None
        if enabled is False:
            return False, (
                f"El paquete '{spec.package}' sigue deshabilitado tras ejecutar "
                f"'{spec.command}'."
            )
        return False, None

    granted = current_state.get("granted")
    if granted is False:
        return True, None
    if granted is True:
        return False, (
            f"El permiso '{spec.permission}' sigue concedido en '{spec.package}' "
            f"tras ejecutar '{spec.command}'."
        )
    return False, None


def _build_result(
    spec: _ActionSpec,
    *,
    serial: str,
    status: str,
    reason: str,
    message: str,
    previous_state: dict[str, Any] | None,
    current_state: dict[str, Any] | None,
    verified: bool,
    rollback_command: str | None,
    audit_log: str,
    error: str | None = None,
    include_sensitive: bool = False,
) -> dict[str, object]:
    result: dict[str, object] = {
        "status": status,
        "action": spec.action,
        "package": spec.package,
        "target": spec.target,
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive)
        if serial
        else "",
        "command": spec.command,
        "rollback_command": rollback_command,
        "reason": reason,
        "risk": spec.decision.risk_level,
        "message": message,
        "previous_state": previous_state,
        "current_state": current_state,
        "verified": verified,
        "audit_log": audit_log,
        "error": error,
    }
    if spec.permission is not None:
        result["permission"] = spec.permission
    return result


def _execute_controlled_action(
    runner: AdbRunner,
    serial: str | None,
    spec: _ActionSpec,
    audit: AuditLogger,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    include_sensitive: bool = False,
    serial_resolver: Callable[[], str] | None = None,
) -> dict[str, object]:
    active_serial = serial or ""

    # 1. Validate inputs and security policy before touching ADB or prompting.
    if not spec.decision.allowed:
        log_file = audit.record(
            event_type=spec.action,
            target=spec.target,
            command=spec.command,
            status="blocked_by_policy",
            previous_state=None,
            rollback_command=None,
        )
        return _build_result(
            spec,
            serial=active_serial,
            status="blocked_by_policy",
            reason=spec.decision.reason,
            message=spec.decision.reason,
            previous_state=None,
            current_state=None,
            verified=False,
            rollback_command=None,
            audit_log=str(log_file),
            error=spec.decision.reason,
            include_sensitive=include_sensitive,
        )

    plan = ActionPlan(
        action=spec.action,
        target=spec.target,
        reason=spec.reason,
        risk=spec.decision.risk_level,
        rollback_command=spec.rollback_command,
    )

    # 2. Enforce interactive TTY gate before any ADB call.
    if not is_interactive(stdin):
        require_human_confirmation(plan, stdin=stdin, stdout=stdout)
        log_file = audit.record(
            event_type=spec.action,
            target=spec.target,
            command=spec.command,
            status="aborted_non_interactive",
            previous_state=None,
            rollback_command=None,
        )
        msg = (
            "Acción rechazada: se requiere una terminal interactiva (TTY) "
            "para confirmación humana manual."
        )
        return _build_result(
            spec,
            serial=active_serial,
            status="aborted_non_interactive",
            reason=spec.reason,
            message=msg,
            previous_state=None,
            current_state=None,
            verified=False,
            rollback_command=None,
            audit_log=str(log_file),
            error=msg,
            include_sensitive=include_sensitive,
        )

    if serial_resolver is not None:
        active_serial = serial_resolver()

    # 3. Require explicit human approval in the interactive TTY.
    approved = require_human_confirmation(plan, stdin=stdin, stdout=stdout)
    if not approved:
        log_file = audit.record(
            event_type=spec.action,
            target=spec.target,
            command=spec.command,
            status="cancelled",
            previous_state=None,
            rollback_command=None,
        )
        return _build_result(
            spec,
            serial=active_serial,
            status="cancelled",
            reason=spec.reason,
            message="Operación cancelada por el usuario; no se realizaron cambios.",
            previous_state=None,
            current_state=None,
            verified=False,
            rollback_command=None,
            audit_log=str(log_file),
            error=None,
            include_sensitive=include_sensitive,
        )

    # 4. Capture previous state, execute reversible command, verify state, and log.
    previous_state: dict[str, Any] | None = None
    current_state: dict[str, Any] | None = None
    write_succeeded = False

    def _capture_state() -> dict[str, Any]:
        if spec.action == "revoke_permission":
            assert spec.permission is not None
            return _capture_permission_state(
                runner,
                active_serial,
                spec.package,
                spec.permission,
                include_sensitive=include_sensitive,
            )
        return _capture_app_state(
            runner,
            active_serial,
            spec.package,
            include_sensitive=include_sensitive,
        )

    try:
        previous_state = _capture_state()
        exec_res = runner.shell(spec.command, serial=active_serial)
        exec_err = _write_command_failure(exec_res)
        if exec_err is not None:
            sanitized_err = sanitize_string(
                exec_err, include_sensitive=include_sensitive, raw_serial=active_serial
            )
            log_file = audit.record(
                event_type=spec.action,
                target=spec.target,
                command=spec.command,
                status="failed",
                previous_state=previous_state,
                rollback_command=None,
            )
            return _build_result(
                spec,
                serial=active_serial,
                status="failed",
                reason=spec.reason,
                message=f"Fallo al ejecutar '{spec.command}': {sanitized_err}",
                previous_state=previous_state,
                current_state=None,
                verified=False,
                rollback_command=None,
                audit_log=str(log_file),
                error=sanitized_err,
                include_sensitive=include_sensitive,
            )

        write_succeeded = True
        current_state = _capture_state()
    except AdbError as exc:
        sanitized_err = sanitize_string(
            str(exc), include_sensitive=include_sensitive, raw_serial=active_serial
        )
        recorded_rollback = spec.rollback_command if write_succeeded else None
        log_file = audit.record(
            event_type=spec.action,
            target=spec.target,
            command=spec.command,
            status="failed",
            previous_state=previous_state,
            rollback_command=recorded_rollback,
        )
        return _build_result(
            spec,
            serial=active_serial,
            status="failed",
            reason=spec.reason,
            message=f"Error ADB durante '{spec.command}': {sanitized_err}",
            previous_state=previous_state,
            current_state=current_state,
            verified=False,
            rollback_command=recorded_rollback,
            audit_log=str(log_file),
            error=sanitized_err,
            include_sensitive=include_sensitive,
        )

    verified, verification_error = _verify_resulting_state(spec, current_state)
    if verification_error is not None:
        log_file = audit.record(
            event_type=spec.action,
            target=spec.target,
            command=spec.command,
            status="failed",
            previous_state=previous_state,
            rollback_command=spec.rollback_command,
        )
        return _build_result(
            spec,
            serial=active_serial,
            status="failed",
            reason=spec.reason,
            message=verification_error,
            previous_state=previous_state,
            current_state=current_state,
            verified=False,
            rollback_command=spec.rollback_command,
            audit_log=str(log_file),
            error=verification_error,
            include_sensitive=include_sensitive,
        )

    log_file = audit.record(
        event_type=spec.action,
        target=spec.target,
        command=spec.command,
        status="executed",
        previous_state=previous_state,
        rollback_command=spec.rollback_command,
    )
    msg = (
        f"Acción '{spec.command}' ejecutada y verificada."
        if verified
        else (
            f"Acción '{spec.command}' ejecutada; no fue posible verificar el "
            "estado posterior en el dispositivo (unavailable)."
        )
    )
    return _build_result(
        spec,
        serial=active_serial,
        status="executed",
        reason=spec.reason,
        message=msg,
        previous_state=previous_state,
        current_state=current_state,
        verified=verified,
        rollback_command=spec.rollback_command,
        audit_log=str(log_file),
        error=None,
        include_sensitive=include_sensitive,
    )


def disable_app(
    runner: AdbRunner,
    serial: str,
    package: str,
    reason: str,
    audit: AuditLogger,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    include_sensitive: bool = False,
) -> dict[str, object]:
    """Reversibly disable an Android package for user 0 after strict TTY confirmation."""
    spec = _build_action_spec("disable", package, reason)
    return _execute_controlled_action(
        runner,
        serial,
        spec,
        audit,
        stdin=stdin,
        stdout=stdout,
        include_sensitive=include_sensitive,
    )


def enable_app(
    runner: AdbRunner,
    serial: str,
    package: str,
    reason: str,
    audit: AuditLogger,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    include_sensitive: bool = False,
) -> dict[str, object]:
    """Re-enable an Android package after strict TTY confirmation."""
    spec = _build_action_spec("enable", package, reason)
    return _execute_controlled_action(
        runner,
        serial,
        spec,
        audit,
        stdin=stdin,
        stdout=stdout,
        include_sensitive=include_sensitive,
    )


def revoke_permission(
    runner: AdbRunner,
    serial: str,
    package: str,
    permission: str,
    reason: str,
    audit: AuditLogger,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    include_sensitive: bool = False,
) -> dict[str, object]:
    """Reversibly revoke a runtime permission from a package after TTY confirmation."""
    spec = _build_action_spec("revoke_permission", package, reason, permission=permission)
    return _execute_controlled_action(
        runner,
        serial,
        spec,
        audit,
        stdin=stdin,
        stdout=stdout,
        include_sensitive=include_sensitive,
    )


def run_cli_controlled_action(
    runner: AdbRunner,
    requested_serial: str | None,
    *,
    action: str,
    package: str,
    reason: str,
    audit: AuditLogger,
    permission: str | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    include_sensitive: bool = False,
) -> dict[str, object]:
    """Execute a controlled action resolving ADB serial only after policy and TTY gates pass."""
    spec = _build_action_spec(action, package, reason, permission=permission)
    return _execute_controlled_action(
        runner,
        None,
        spec,
        audit,
        stdin=stdin,
        stdout=stdout,
        include_sensitive=include_sensitive,
        serial_resolver=lambda: runner.resolve_serial(requested_serial),
    )
