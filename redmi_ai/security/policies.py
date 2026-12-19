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
    normalized_action = action.strip().lower() if isinstance(action, str) else ""

    if normalized_action in {"trim_caches", "animation_scale", "animation_scale_reset"}:
        if isinstance(package, str) and package in {"", "system"}:
            descriptions = {
                "trim_caches": "Limpiar la caché temporal del sistema (pm trim-caches 1000M) es una acción segura sin pérdida de datos.",
                "animation_scale": "Ajustar las escalas de animación a 0.5x es seguro y reversible a 1.0x.",
                "animation_scale_reset": "Restaurar las escalas de animación a 1.0x es una acción de recuperación segura.",
            }
            return PolicyDecision(
                allowed=True,
                risk_level="Bajo",
                reason=descriptions[normalized_action],
            )
        return PolicyDecision(
            allowed=False,
            risk_level="Alto",
            reason=f"La acción global '{normalized_action}' solo acepta el destino 'system'.",
        )

    if not isinstance(package, str) or not _PACKAGE_NAME_RE.fullmatch(package):
        return PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason="Nombre de paquete inválido o vacío; se rechazó por seguridad.",
        )

    if normalized_action == "uninstall":
        return PolicyDecision(
            allowed=False,
            risk_level="Crítico",
            reason=(
                f"La desinstalación destructiva de '{package}' está bloqueada por política; "
                "use 'disable' reversible en su lugar."
            ),
        )

    if normalized_action == "uninstall_user":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Crítico",
                reason=(
                    f"El paquete '{package}' es crítico del sistema Android/HyperOS "
                    "y no puede desinstalarse."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Medio",
            reason=(
                f"Desinstalar la aplicación de usuario '{package}' elimina sus datos "
                "(requiere reinstalar el APK si deseas recuperarla)."
            ),
        )

    if normalized_action == "uninstall_system_user0":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Crítico",
                reason=(
                    f"El paquete '{package}' es crítico del sistema Android/HyperOS "
                    "y está bloqueado contra desinstalación."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Alto",
            reason=(
                f"Desinstalar el paquete de sistema no crítico '{package}' solo para el usuario 0 "
                "es reversible mediante 'cmd package install-existing', pero puede afectar funciones integradas."
            ),
        )

    if normalized_action == "install_existing":
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=f"Restaurar '{package}' para el usuario 0 es una acción de recuperación segura.",
        )

    if normalized_action == "grant_permission":
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=f"Otorgar permiso a '{package}' es una acción de recuperación reversible.",
        )

    if normalized_action == "revoke_overlay":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Alto",
                reason=(
                    f"No se permite revocar superposición del paquete crítico protegido '{package}'."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Medio",
            reason=(
                f"Denegar superposición (SYSTEM_ALERT_WINDOW) de '{package}' es reversible con 'appops set ... allow'."
            ),
        )

    if normalized_action == "grant_overlay":
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=f"Permitir superposición (SYSTEM_ALERT_WINDOW) para '{package}' es reversible.",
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

    if normalized_action == "force_stop":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Crítico",
                reason=(
                    f"El paquete '{package}' es crítico del sistema Android/HyperOS "
                    "y no puede cerrarse forzosamente."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=(
                f"Cerrar '{package}' en segundo plano (am force-stop) libera RAM "
                "sin borrar datos ni deshabilitar la aplicación."
            ),
        )

    if normalized_action == "restrict_background":
        if package in PROTECTED_PACKAGES:
            return PolicyDecision(
                allowed=False,
                risk_level="Crítico",
                reason=(
                    f"No se permite restringir el segundo plano del paquete crítico protegido '{package}'."
                ),
            )
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=(
                f"Restringir la ejecución en segundo plano de '{package}' es reversible "
                "mediante 'appops set ... RUN_ANY_IN_BACKGROUND allow'."
            ),
        )

    if normalized_action == "allow_background":
        return PolicyDecision(
            allowed=True,
            risk_level="Bajo",
            reason=f"Permitir nuevamente la ejecución en segundo plano de '{package}' es reversible.",
        )

    return PolicyDecision(
        allowed=False,
        risk_level="Alto",
        reason=f"Acción no reconocida o no permitida por la política de seguridad: '{action}'.",
    )
