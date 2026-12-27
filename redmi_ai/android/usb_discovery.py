"""Universal Android USB/ADB/Fastboot discovery and per-brand USB debugging guide."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Any, Callable

from redmi_ai.android.adb import AdbDevice, AdbRunner
from redmi_ai.android.fastboot import FastbootRunner, collect_fastboot_info
from redmi_ai.security.sanitizer import sanitize_serial

ANDROID_USB_VENDORS: dict[str, str] = {
    "22b8": "Motorola",
    "2717": "Xiaomi",
    "04e8": "Samsung",
    "18d1": "Google",
    "2a70": "OnePlus",
    "12d1": "Huawei",
    "0bb4": "HTC",
    "0fce": "Sony",
    "22d9": "OPPO / Realme",
    "2d95": "Vivo",
    "1004": "LG",
    "17ef": "Lenovo",
    "19d2": "ZTE",
    "2b4c": "Nothing",
    "0b05": "ASUS",
    "0e8d": "MediaTek",
    "05c6": "Qualcomm",
    "0489": "Nokia",
    "2ae5": "Fairphone",
}

_LSUSB_LINE_RE = re.compile(
    r"^Bus\s+(\d+)\s+Device\s+(\d+):\s+ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)$"
)


@dataclass(frozen=True)
class UsbAndroidDevice:
    """Represents an Android device detected on USB via `lsusb`."""

    bus: str
    device: str
    vendor_id: str
    product_id: str
    brand: str
    description: str

    @property
    def usb_id(self) -> str:
        return f"{self.vendor_id}:{self.product_id}"


def parse_lsusb_output(output: str) -> list[UsbAndroidDevice]:
    """Parse `lsusb` output and keep only known Android USB Vendor IDs."""
    devices: list[UsbAndroidDevice] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _LSUSB_LINE_RE.match(line)
        if not match:
            continue
        bus, dev_num, vid, pid, desc = match.groups()
        vid_low = vid.lower()
        pid_low = pid.lower()
        brand = ANDROID_USB_VENDORS.get(vid_low)
        if brand is None:
            continue
        devices.append(
            UsbAndroidDevice(
                bus=bus,
                device=dev_num,
                vendor_id=vid_low,
                product_id=pid_low,
                brand=brand,
                description=desc.strip() or f"{brand} Android ({vid_low}:{pid_low})",
            )
        )
    return devices


def _default_lsusb() -> str:
    proc = subprocess.run(
        ["lsusb"],
        capture_output=True,
        text=True,
        timeout=4.0,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout or ""


def list_usb_android_devices(
    lsusb_fn: Callable[[], str] | None = None,
) -> tuple[list[UsbAndroidDevice], str | None]:
    """Return Android USB devices reported by `lsusb` and an optional error string."""
    fn = lsusb_fn or _default_lsusb
    try:
        raw = fn()
    except FileNotFoundError:
        return [], "lsusb_not_found"
    except (subprocess.TimeoutExpired, OSError) as exc:
        return [], str(exc)
    return parse_lsusb_output(raw or ""), None


def get_usb_debug_steps(brand: str) -> list[str]:
    """Return a 3-step USB debugging activation guide tailored to the device brand."""
    low = (brand or "").lower()
    if "motorola" in low:
        return [
            "En tu Motorola, abre Ajustes > Acerca del teléfono y toca 7 veces seguidas en 'Número de compilación'.",
            "Ve a Ajustes > Opciones del programador y activa 'Depuración por USB'.",
            "Conecta el cable, elige modo 'Transferencia de archivos (MTP)' y acepta el aviso marcando 'Permitir siempre desde esta computadora'.",
        ]
    if "xiaomi" in low or "redmi" in low or "poco" in low:
        return [
            "Abre Ajustes > Acerca del teléfono y toca 7 veces en 'Versión de OS / MIUI' para activar Opciones de desarrollador.",
            "Ve a Ajustes adicionales > Opciones de desarrollador y activa 'Depuración USB' (y 'Depuración USB (Ajustes de seguridad)').",
            "Acepta el diálogo en pantalla marcando 'Permitir siempre desde esta computadora'.",
        ]
    if "samsung" in low:
        return [
            "Abre Ajustes > Acerca del teléfono > Información de software y toca 7 veces en 'Número de compilación'.",
            "Entra a Opciones de desarrollador (al final de Ajustes) y activa 'Depuración por USB'.",
            "Desbloquea el teléfono y acepta '¿Permitir depuración USB?' marcando 'Permitir siempre desde esta computadora'.",
        ]
    if "google" in low or "pixel" in low:
        return [
            "Abre Ajustes > Información del teléfono y toca 7 veces en 'Número de compilación'.",
            "Entra a Ajustes > Sistema > Opciones para desarrolladores y activa 'Depuración por USB'.",
            "Cambia el modo USB a 'Transferencia de archivos' y marca 'Permitir siempre desde esta computadora'.",
        ]
    if "oneplus" in low or "oppo" in low or "realme" in low:
        return [
            "Abre Ajustes > Acerca del dispositivo > Versión y toca 7 veces en 'Número de compilación'.",
            "Ve a Ajustes del sistema > Opciones de desarrollador y activa 'Depuración por USB'.",
            "Acepta el diálogo de autorización USB marcando 'Permitir siempre desde esta computadora'.",
        ]
    if "huawei" in low:
        return [
            "Abre Ajustes > Acerca del teléfono y toca 7 veces en 'Número de compilación'.",
            "Ve a Sistema y actualizaciones > Opciones del desarrollador y activa 'Depuración USB' (y 'Permitir depuración ADB en modo solo carga').",
            "Selecciona 'Transferir archivos' y marca 'Permitir siempre desde esta computadora'.",
        ]
    return [
        "Abre Ajustes > Acerca del teléfono y toca 7 veces seguidas en 'Número de compilación'.",
        "Entra a Opciones de desarrollador / programador y activa 'Depuración por USB'.",
        "Desbloquea la pantalla y acepta el aviso marcando 'Permitir siempre desde esta computadora'.",
    ]


def _guess_brand_from_adb(dev: AdbDevice) -> str:
    model_low = (dev.model or "").lower()
    if any(tok in model_low for tok in ("xt", "moto", "motorola")):
        return "Motorola"
    if any(tok in model_low for tok in ("23100", "redmi", "xiaomi", "poco", "mi ")):
        return "Xiaomi"
    if any(tok in model_low for tok in ("sm-", "galaxy", "samsung")):
        return "Samsung"
    if "pixel" in model_low:
        return "Google"
    return "Android"


def discover_all_devices(
    adb_runner: AdbRunner,
    fastboot_runner: FastbootRunner,
    *,
    lsusb_fn: Callable[[], str] | None = None,
    include_sensitive: bool = False,
    id_for_key_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Combine ADB, Fastboot, and `lsusb` into one unified device inventory."""
    make_id = id_for_key_fn or (lambda key: key)

    adb_devices: list[AdbDevice] = []
    adb_error: str | None = None
    try:
        adb_devices = adb_runner.list_devices()
    except Exception as exc:
        adb_error = str(exc)

    fb_devices, fb_status = fastboot_runner.list_devices()
    usb_devices, lsusb_error = list_usb_android_devices(lsusb_fn=lsusb_fn)

    records: list[dict[str, Any]] = []
    seen_serials: set[str] = set()

    for dev in adb_devices:
        seen_serials.add(dev.serial)
        dev_id = make_id(dev.serial)
        brand = _guess_brand_from_adb(dev)
        needs_debug = dev.state in {"unauthorized", "offline"}
        records.append(
            {
                "device_id": dev_id,
                "serial": sanitize_serial(dev.serial, include_sensitive=include_sensitive),
                "state": dev.state,
                "transport": "adb",
                "model": dev.model,
                "brand": brand,
                "usb_id": None,
                "fastboot_info": None,
                "needs_usb_debug": needs_debug,
                "debug_steps": get_usb_debug_steps(brand) if needs_debug else [],
            }
        )

    for fb_dev in fb_devices:
        fb_key = f"fastboot:{fb_dev.serial}"
        dev_id = make_id(fb_key)
        fb_info = collect_fastboot_info(
            fastboot_runner, fb_dev.serial, include_sensitive=include_sensitive
        )
        codename = fb_info.get("codename") or ""
        model_label = f"Fastboot ({codename})" if codename else "Modo Fastboot / Bootloader"
        records.append(
            {
                "device_id": dev_id,
                "serial": sanitize_serial(fb_dev.serial, include_sensitive=include_sensitive),
                "state": "fastboot",
                "transport": "fastboot",
                "model": model_label,
                "brand": "Android",
                "usb_id": None,
                "fastboot_info": fb_info,
                "needs_usb_debug": False,
                "debug_steps": [],
            }
        )

    # Show USB-only Android devices when ADB/Fastboot hasn't picked them up yet
    active_adb_or_fb = len(adb_devices) + len(fb_devices)
    for idx, usb_dev in enumerate(usb_devices):
        # Heuristic: if there are already >= as many ADB/Fastboot devices as USB devices,
        # those USB devices are already surfaced over ADB/Fastboot.
        if idx < active_adb_or_fb:
            continue
        usb_key = f"usb:{usb_dev.bus}:{usb_dev.device}:{usb_dev.usb_id}"
        dev_id = make_id(usb_key)
        records.append(
            {
                "device_id": dev_id,
                "serial": f"USB {usb_dev.usb_id}",
                "state": "usb_no_adb",
                "transport": "usb_only",
                "model": usb_dev.description,
                "brand": usb_dev.brand,
                "usb_id": usb_dev.usb_id,
                "fastboot_info": None,
                "needs_usb_debug": True,
                "debug_steps": get_usb_debug_steps(usb_dev.brand),
            }
        )

    return {
        "devices": records,
        "adb_count": len(adb_devices),
        "fastboot_count": len(fb_devices),
        "usb_only_count": sum(1 for r in records if r["transport"] == "usb_only"),
        "fastboot_available": fb_status != "fastboot_not_found",
        "fastboot_status": fb_status or "ok",
        "fastboot_hint": (
            "Instala fastboot con: sudo apt install android-tools-fastboot"
            if fb_status == "fastboot_not_found"
            else ""
        ),
        "adb_error": adb_error,
        "lsusb_error": lsusb_error,
    }
