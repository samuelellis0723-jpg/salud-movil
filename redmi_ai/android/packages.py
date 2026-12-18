"""Installed Android package inventory, classification, and metadata inspection."""

from __future__ import annotations

import re
from dataclasses import dataclass

from redmi_ai.android.adb import AdbError, AdbResult, AdbRunner

_PACKAGE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*")
_USER_BLOCK_RE = re.compile(r"^User\s+(\d+):")
_ENABLED_RE = re.compile(r"\benabled=([0-9]+|true|false)\b", re.IGNORECASE)
_PERM_GRANT_RE = re.compile(
    r"^([^\s:]+):\s*granted=(true|false)\b", re.IGNORECASE
)

_FAILURE_MARKERS = (
    "permission denied",
    "permission denial:",
    "securityexception",
    "can't find service:",
    "unknown option",
)

_STDOUT_FAILURE_PREFIXES = (
    "permission denial:",
    "permission denied",
    "securityexception:",
    "java.lang.securityexception:",
    "can't find service:",
    "error:",
    "unknown option:",
    "usage:",
    "exception:",
)

KNOWN_AD_PACKAGES: dict[str, str] = {
    "com.miui.msa.global": (
        "Servicio de anuncios del sistema MIUI/HyperOS (MSA); puede mostrar "
        "recomendaciones o anuncios en apps integradas si está activo."
    ),
    "com.miui.analytics": (
        "Componente de telemetría y análisis de uso de MIUI/HyperOS."
    ),
    "com.miui.daemon": (
        "Servicio en segundo plano de diagnóstico y telemetría de MIUI/HyperOS."
    ),
    "com.xiaomi.joyose": (
        "Servicio de sistema de Xiaomi asociado a gestión de juego, "
        "sincronización y configuración en la nube."
    ),
    "com.miui.hybrid": (
        "Motor de aplicaciones rápidas (Quick Apps) de Xiaomi/HyperOS; puede "
        "gestionar enlaces o avisos promocionales si recibe tráfico."
    ),
    "com.miui.systemAdSolution": (
        "Componente de soluciones publicitarias del sistema MIUI/HyperOS "
        "(variante regional)."
    ),
    "com.miui.yellowpage": (
        "Directorio de páginas amarillas e identificador comercial integrado en "
        "MIUI/HyperOS."
    ),
    "com.xiaomi.mipicks": (
        "Tienda alternativa GetApps de Xiaomi; puede enviar notificaciones "
        "promocionales si está habilitada."
    ),
}


_CLASSIFICATION_UNAVAILABLE_NOTE = (
    "Clasificación sistema/usuario no disponible (fallback sin -s/-3)."
)
_DISABLED_UNAVAILABLE_NOTE = (
    "Estado deshabilitado no verificable (pm list packages -d falló)."
)
PACKAGE_FALLBACK_WARNINGS: tuple[str, ...] = (
    _CLASSIFICATION_UNAVAILABLE_NOTE,
    _DISABLED_UNAVAILABLE_NOTE,
)


def _is_valid_app_package(pkg: str) -> bool:
    return bool(_PACKAGE_NAME_RE.fullmatch(pkg)) and (
        pkg == "android" or "." in pkg
    )


@dataclass(frozen=True)
class PackageRecord:
    """Classified installed Android package entry."""

    name: str
    is_system: bool
    is_enabled: bool
    category: str
    known_ad_related: bool
    notes: str = ""


def _command_failure_reason(result: AdbResult) -> str | None:
    combined = f"{result.stderr}\n{result.stdout}".strip()
    if result.returncode != 0:
        return combined or f"código de salida {result.returncode}"

    stderr_lower = result.stderr.lower()
    if any(marker in stderr_lower for marker in _FAILURE_MARKERS):
        return combined

    non_empty_lines = [
        line.strip() for line in result.stdout.splitlines() if line.strip()
    ]
    for line in non_empty_lines[:3]:
        lowered = line.lower()
        if lowered.startswith(_STDOUT_FAILURE_PREFIXES):
            return combined
        if len(non_empty_lines) <= 2 and "permission denied" in lowered:
            return combined
    return None


def _parse_pm_packages(output: str) -> set[str]:
    packages: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith("package:"):
            continue
        pkg = line[len("package:") :].strip()
        if pkg:
            packages.add(pkg)
    return packages


def list_packages(runner: AdbRunner, serial: str) -> list[PackageRecord]:
    """Inventory installed packages and classify system, user, disabled, and known ad packages."""
    res_system = runner.shell("pm list packages -s", serial=serial)
    res_user = runner.shell("pm list packages -3", serial=serial)
    res_disabled = runner.shell("pm list packages -d", serial=serial)

    system_failed = _command_failure_reason(res_system) is not None
    user_failed = _command_failure_reason(res_user) is not None
    disabled_failed = _command_failure_reason(res_disabled) is not None

    system_pkgs = set() if system_failed else _parse_pm_packages(res_system.stdout)
    user_pkgs = set() if user_failed else _parse_pm_packages(res_user.stdout)
    disabled_pkgs = (
        set() if disabled_failed else _parse_pm_packages(res_disabled.stdout)
    )

    classification_known = True
    all_pkgs: set[str] = system_pkgs | user_pkgs | disabled_pkgs

    if system_failed or user_failed:
        res_all = runner.shell("pm list packages", serial=serial)
        fallback_err = _command_failure_reason(res_all)
        if fallback_err is not None:
            raise AdbError(
                code="command_failed",
                message=f"No se pudo listar los paquetes instalados: {fallback_err}",
                hint=(
                    "Verifica que el dispositivo esté conectado por ADB y que el "
                    "servicio PackageManager responda correctamente."
                ),
            )
        fallback_pkgs = _parse_pm_packages(res_all.stdout)
        all_pkgs |= fallback_pkgs
        if not system_failed:
            user_pkgs = all_pkgs - system_pkgs
        elif not user_failed:
            system_pkgs = all_pkgs - user_pkgs
        else:
            classification_known = False

    records: list[PackageRecord] = []
    for pkg in sorted(all_pkgs):
        is_system = pkg in system_pkgs if classification_known else False
        is_enabled = pkg not in disabled_pkgs
        known_ad_related = pkg in KNOWN_AD_PACKAGES

        if known_ad_related:
            category = "known_ad_related"
        elif not classification_known:
            category = "unknown"
        elif is_system:
            category = "system"
        else:
            category = "user"

        note_parts: list[str] = []
        if known_ad_related:
            note_parts.append(KNOWN_AD_PACKAGES[pkg])
        if not classification_known:
            note_parts.append(_CLASSIFICATION_UNAVAILABLE_NOTE)
        if disabled_failed:
            note_parts.append(_DISABLED_UNAVAILABLE_NOTE)

        records.append(
            PackageRecord(
                name=pkg,
                is_system=is_system,
                is_enabled=is_enabled,
                category=category,
                known_ad_related=known_ad_related,
                notes=" ".join(note_parts),
            )
        )

    return records


def _validate_package_name(package: str) -> str:
    if not isinstance(package, str) or not _PACKAGE_NAME_RE.fullmatch(package):
        raise ValueError(f"Identificador de paquete inválido: {package!r}")
    return package


def _parse_enabled_value(raw: str) -> bool | None:
    lowered = raw.strip().lower()
    if lowered in {"0", "1", "true"}:
        return True
    if lowered in {"2", "3", "4", "false"}:
        return False
    return None


def _empty_inspection(package: str, unavailable: str | None) -> dict[str, object]:
    return {
        "package": package,
        "versionName": None,
        "firstInstallTime": None,
        "installer": None,
        "enabled": None,
        "permissions": {
            "requested": [],
            "granted": [],
            "denied": [],
            "requested_count": 0,
            "granted_count": 0,
        },
        "known_ad_related": package in KNOWN_AD_PACKAGES,
        "notes": KNOWN_AD_PACKAGES.get(package, ""),
        "unavailable": unavailable,
    }


def _extract_non_null_kv(line: str, prefix: str) -> str | None:
    if not line.startswith(prefix):
        return None
    val = line[len(prefix) :].strip()
    if not val or val.lower() == "null":
        return None
    return val


def inspect_package(
    runner: AdbRunner, serial: str, package: str
) -> dict[str, object]:
    """Inspect package metadata and permissions via `dumpsys package <package>`."""
    validated_pkg = _validate_package_name(package)
    result = runner.shell(f"dumpsys package {validated_pkg}", serial=serial)

    reason = _command_failure_reason(result)
    if reason is not None:
        return _empty_inspection(validated_pkg, unavailable=reason)

    stdout = result.stdout
    if not stdout.strip():
        return _empty_inspection(
            validated_pkg, unavailable="Salida vacía de dumpsys package."
        )

    if "unable to find package:" in stdout.lower():
        return _empty_inspection(validated_pkg, unavailable=stdout.strip())

    version_name: str | None = None
    first_install_time: str | None = None
    installer_pkg: str | None = None
    initiating_pkg: str | None = None
    enabled: bool | None = None

    requested_set: set[str] = set()
    granted_set: set[str] = set()
    denied_set: set[str] = set()

    current_user: str | None = None
    active_section: str | None = None
    section_indent = -1
    hidden_indent: int | None = None

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        indent = len(raw_line) - len(raw_line.lstrip())
        lowered = stripped.lower()

        if hidden_indent is not None:
            if indent > hidden_indent:
                continue
            hidden_indent = None

        if lowered == "hidden system packages:":
            active_section = None
            section_indent = -1
            hidden_indent = indent
            continue

        if active_section is not None and indent <= section_indent:
            active_section = None
            section_indent = -1

        user_match = _USER_BLOCK_RE.match(stripped)
        if user_match:
            active_section = None
            section_indent = -1
            current_user = user_match.group(1)

        if active_section == "requested":
            perm_name = stripped.split(":", 1)[0].strip()
            if perm_name and not perm_name.endswith(":"):
                requested_set.add(perm_name)
            continue

        if active_section in {"install", "runtime"}:
            perm_match = _PERM_GRANT_RE.match(stripped)
            if perm_match and (
                active_section == "install" or current_user in (None, "0")
            ):
                perm_name = perm_match.group(1)
                if perm_match.group(2).lower() == "true":
                    granted_set.add(perm_name)
                else:
                    denied_set.add(perm_name)
            continue

        if lowered == "requested permissions:":
            active_section = "requested"
            section_indent = indent
            continue
        if lowered == "install permissions:":
            active_section = "install"
            section_indent = indent
            continue
        if lowered == "runtime permissions:":
            active_section = "runtime"
            section_indent = indent
            continue

        if version_name is None:
            version_name = _extract_non_null_kv(stripped, "versionName=")
        if first_install_time is None:
            first_install_time = _extract_non_null_kv(stripped, "firstInstallTime=")
        if installer_pkg is None:
            installer_pkg = _extract_non_null_kv(stripped, "installerPackageName=")
        if initiating_pkg is None:
            initiating_pkg = _extract_non_null_kv(stripped, "initiatingPackageName=")

        if enabled is None and current_user in (None, "0"):
            enabled_match = _ENABLED_RE.search(stripped)
            if enabled_match:
                enabled = _parse_enabled_value(enabled_match.group(1))

    requested = sorted(requested_set)
    granted = sorted(granted_set)
    denied = sorted(denied_set - granted_set)

    return {
        "package": validated_pkg,
        "versionName": version_name,
        "firstInstallTime": first_install_time,
        "installer": installer_pkg or initiating_pkg,
        "enabled": enabled,
        "permissions": {
            "requested": requested,
            "granted": granted,
            "denied": denied,
            "requested_count": len(requested),
            "granted_count": len(granted),
        },
        "known_ad_related": validated_pkg in KNOWN_AD_PACKAGES,
        "notes": KNOWN_AD_PACKAGES.get(validated_pkg, ""),
        "unavailable": None,
    }
