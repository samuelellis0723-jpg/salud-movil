"""Security policies protecting critical Android and HyperOS packages."""

from __future__ import annotations

import re
from dataclasses import dataclass

_PACKAGE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*")

PROTECTED_PACKAGES: frozenset[str] = frozenset(
    {
        "android",
        "com.android.keyguard",
        "com.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.android.phone",
        "com.android.providers.settings",
        "com.android.providers.telephony",
        "com.android.server.telecom",
        "com.android.settings",
        "com.android.shell",
        "com.android.systemui",
        "com.google.android.packageinstaller",
        "com.google.android.permissioncontroller",
        "com.miui.home",
        "com.miui.packageinstaller",
        "com.miui.securitycenter",
        "com.xiaomi.finddevice",
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a package operation against security policy."""

    allowed: bool
    risk_level: str
    reason: str


def evaluate_package_action(package: str, action: str) -> PolicyDecision:
    """Evaluate whether an action against an Android package is permitted."""
    if not isinstance(package, str) or not _PACKAGE_NAME_RE.fullmatch(package):
        return PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason="Nombre de paquete inválido o vacío; se rechazó por seguridad.",
        )

    normalized_action = action.strip().lower() if isinstance(action, str) else ""

    if normalized_action == "uninstall":
        return PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason=(
                f"La desinstalación destructiva de '{package}' está bloqueada por política; "
                "use 'disable' reversible en su lugar."
            ),
        )

    if normalized_action == "enable":
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=f"Habilitar '{package}' es una acción de recuperación segura y reversible.",
        )

    if normalized_action == "disable":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Crítico",
                reason=(
                    f"El paquete '{package}' es crítico del sistema Android/HyperOS "
                    "y no puede deshabilitarse."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=(
                f"Deshabilitar '{package}' para el usuario actual es reversible "
                "mediante 'pm enable'."
            ),
        )

    if normalized_action == "revoke_permission":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Alto",
                reason=(
                    f"No se permite revocar permisos del paquete crítico protegido '{package}'."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Medio",
            reason=(
                f"Revocar permisos de '{package}' es reversible volviendo a otorgarlos."
            ),
        )

    return PolicyDecision(
        allowed=False,
        risk_level="Alto",
        reason=f"Acción no reconocida o no permitida por la política de seguridad: '{action}'.",
    )
