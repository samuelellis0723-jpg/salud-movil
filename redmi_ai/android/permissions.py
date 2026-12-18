"""Inspection of Android overlay, accessibility, and sensitive package permissions."""

from __future__ import annotations

from dataclasses import dataclass, field

from redmi_ai.android.adb import AdbError, AdbResult, AdbRunner, run_optional_shell
from redmi_ai.android.packages import (
    _command_failure_reason,
    _is_valid_app_package,
    _validate_package_name,
    inspect_package,
)

SENSITIVE_PERMISSION_CATEGORIES: dict[str, frozenset[str]] = {
    "camera": frozenset({"android.permission.CAMERA"}),
    "microphone": frozenset({"android.permission.RECORD_AUDIO"}),
    "location": frozenset(
        {
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        }
    ),
    "contacts": frozenset(
        {
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
        }
    ),
    "storage": frozenset(
        {
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
        }
    ),
    "notifications": frozenset({"android.permission.POST_NOTIFICATIONS"}),
    "background": frozenset(
        {
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.WAKE_LOCK",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            "android.permission.SCHEDULE_EXACT_ALARM",
            "android.permission.USE_EXACT_ALARM",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        }
    ),
}

_APPOPS_EXTRA_FAILURE_MARKERS = (
    "unknown operation",
    "no such operation",
)


@dataclass(frozen=True)
class PermissionAudit:
    """Summary of high-risk Android permission grants across the device."""

    overlay_packages: list[str] = field(default_factory=list)
    accessibility_services: list[str] = field(default_factory=list)
    sensitive_grants: dict[str, list[str]] = field(default_factory=dict)
    unavailable: list[str] = field(default_factory=list)


def _check_appops_failure(result: AdbResult) -> str | None:
    reason = _command_failure_reason(result)
    if reason is not None:
        return reason
    combined = f"{result.stderr}\n{result.stdout}".strip()
    lowered = combined.lower()
    if any(marker in lowered for marker in _APPOPS_EXTRA_FAILURE_MARKERS):
        return combined
    return None


def _parse_overlay_packages(stdout: str) -> list[str]:
    packages: list[str] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered in {"no packages", "nothing"}:
            continue
        if line.startswith("package:"):
            line = line[len("package:") :].strip()
        if ": " in line:
            parts = [part.strip() for part in line.split(": ") if part.strip()]
            matched = next(
                (part for part in reversed(parts) if _is_valid_app_package(part)),
                None,
            )
            if matched is None:
                continue
            line = matched
        if _is_valid_app_package(line) and line not in seen:
            seen.add(line)
            packages.append(line)
    return packages


def _parse_accessibility_services(stdout: str) -> list[str]:
    cleaned = stdout.strip()
    if not cleaned or cleaned.lower() in {"null", "none"}:
        return []
    services: list[str] = []
    seen: set[str] = set()
    for part in cleaned.split(":"):
        token = part.strip()
        if not token or token.lower() in {"null", "none"}:
            continue
        if token not in seen:
            seen.add(token)
            services.append(token)
    return services


def inspect_permissions(
    runner: AdbRunner, serial: str, packages: list[str] | None = None
) -> PermissionAudit:
    """Inspect overlay permissions, accessibility services, and optional package grants."""
    validated_packages: list[str] = []
    if packages is not None:
        seen_pkgs: set[str] = set()
        for pkg in packages:
            valid = _validate_package_name(pkg)
            if valid not in seen_pkgs:
                seen_pkgs.add(valid)
                validated_packages.append(valid)

    unavailable: list[str] = []

    overlay_res, overlay_adb_err = run_optional_shell(
        runner, "appops query-op SYSTEM_ALERT_WINDOW allow", serial
    )
    overlay_err = (
        overlay_adb_err
        if overlay_adb_err is not None
        else _check_appops_failure(overlay_res)  # type: ignore[arg-type]
    )
    if overlay_err is not None:
        overlay_packages: list[str] = []
        unavailable.append(f"appops SYSTEM_ALERT_WINDOW: {overlay_err}")
    else:
        assert overlay_res is not None
        overlay_packages = _parse_overlay_packages(overlay_res.stdout)

    acc_res, acc_adb_err = run_optional_shell(
        runner, "settings get secure enabled_accessibility_services", serial
    )
    acc_err = (
        acc_adb_err
        if acc_adb_err is not None
        else _command_failure_reason(acc_res)  # type: ignore[arg-type]
    )
    if acc_err is not None:
        accessibility_services: list[str] = []
        unavailable.append(f"settings enabled_accessibility_services: {acc_err}")
    else:
        assert acc_res is not None
        accessibility_services = _parse_accessibility_services(acc_res.stdout)

    sensitive_grants: dict[str, list[str]] = {}
    for pkg in validated_packages:
        try:
            info = inspect_package(runner, serial, pkg)
        except AdbError as exc:
            if exc.code != "command_failed":
                raise
            unavailable.append(f"dumpsys package {pkg}: {exc.message or exc}")
            continue
        pkg_unavailable = info.get("unavailable")
        if pkg_unavailable:
            unavailable.append(f"dumpsys package {pkg}: {pkg_unavailable}")
            continue
        perms_block = info.get("permissions")
        granted_raw = (
            perms_block.get("granted", []) if isinstance(perms_block, dict) else []
        )
        granted = {str(p) for p in granted_raw}
        matched_categories = [
            category
            for category, perm_set in SENSITIVE_PERMISSION_CATEGORIES.items()
            if granted & perm_set
        ]
        if matched_categories:
            sensitive_grants[pkg] = matched_categories

    return PermissionAudit(
        overlay_packages=overlay_packages,
        accessibility_services=accessibility_services,
        sensitive_grants=sensitive_grants,
        unavailable=unavailable,
    )
