"""Expert Mode / OS Flasher diagnostics, SHA256 verification, and controlled ADB/Fastboot operations."""

from __future__ import annotations

import hashlib
import hmac
import re
from pathlib import Path
from typing import Any, Callable

from redmi_ai.android.adb import AdbError, AdbRunner
from redmi_ai.android.device import collect_device_info
from redmi_ai.android.fastboot import FastbootError, FastbootRunner, collect_fastboot_info, stream_fastboot_command
from redmi_ai.commands.inspection import sanitize_string
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.sanitizer import sanitize_serial

_CODENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_OS_EXTENSIONS = frozenset({".img", ".zip"})
_SUPPORTED_FLASH_ACTIONS = frozenset(
    {
        "flash_recovery",
        "boot_image",
        "adb_sideload",
        "oem_get_unlock_data",
        "flashing_unlock",
    }
)


def validate_codename(codename: str) -> str | None:
    """Validate and normalize an Android device codename."""
    if not isinstance(codename, str):
        return None
    cleaned = codename.strip()
    if not _CODENAME_RE.fullmatch(cleaned):
        return None
    return cleaned


def build_official_rom_links(codename: str) -> list[dict[str, str]]:
    """Build official reference links (LineageOS Wiki/Downloads and TWRP) for a codename."""
    valid = validate_codename(codename)
    if not valid:
        return [
            {
                "label": "LineageOS — Lista de dispositivos",
                "url": "https://wiki.lineageos.org/devices/",
            },
            {
                "label": "TWRP — Dispositivos oficiales",
                "url": "https://twrp.me/Devices/",
            },
        ]
    slug = valid.lower()
    return [
        {
            "label": f"LineageOS Wiki ({slug})",
            "url": f"https://wiki.lineageos.org/devices/{slug}/",
        },
        {
            "label": f"LineageOS Descargas ({slug})",
            "url": f"https://download.lineageos.org/devices/{slug}",
        },
        {
            "label": "TWRP — Dispositivos oficiales",
            "url": "https://twrp.me/Devices/",
        },
    ]


def collect_os_compatibility(
    adb_runner: AdbRunner,
    fastboot_runner: FastbootRunner,
    *,
    serial: str | None = None,
    transport: str | None = None,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Collect OS compatibility diagnostics from ADB or Fastboot without mutating anything."""
    fb_available = fastboot_runner.is_available()
    fb_hint = "" if fb_available else "Instala fastboot con: sudo apt install android-tools-fastboot"

    resolved_transport = (transport or "").strip().lower()
    target_serial = serial

    if not resolved_transport:
        fb_devs, _ = fastboot_runner.list_devices()
        adb_devs = adb_runner.list_devices()
        authorized_adb = [d for d in adb_devs if d.state in {"device", "recovery", "sideload"}]
        if target_serial and any(d.serial == target_serial for d in fb_devs):
            resolved_transport = "fastboot"
        elif target_serial and any(d.serial == target_serial for d in authorized_adb):
            resolved_transport = "adb"
        elif authorized_adb:
            resolved_transport = "adb"
            target_serial = authorized_adb[0].serial
        elif fb_devs:
            resolved_transport = "fastboot"
            target_serial = fb_devs[0].serial

    if resolved_transport == "fastboot" and target_serial:
        fb_info = collect_fastboot_info(
            fastboot_runner, target_serial, include_sensitive=include_sensitive
        )
        codename = str(fb_info.get("codename") or "")
        slot_suffix = str(fb_info.get("slot_suffix") or "")
        ab_partitions: bool | None = True if slot_suffix else None
        bootloader_state = str(fb_info.get("bootloader_state") or "unknown")
        warnings: list[str] = []
        if bootloader_state == "locked":
            warnings.append(
                "El bootloader está bloqueado (locked). Desbloquearlo borra todos los datos del teléfono."
            )
        if not codename:
            warnings.append("No se pudo leer el codename (product) desde fastboot getvar all.")
        return {
            "connected": bool(fb_info.get("available")),
            "transport": "fastboot",
            "serial": sanitize_serial(target_serial, include_sensitive=include_sensitive),
            "codename": codename,
            "brand": "",
            "model": f"Fastboot ({codename})" if codename else "Fastboot",
            "abi": "",
            "soc": "",
            "ab_partitions": ab_partitions,
            "slot_suffix": slot_suffix,
            "treble_enabled": None,
            "bootloader_state": bootloader_state,
            "verified_boot_state": "",
            "fastboot_available": fb_available,
            "fastboot_hint": fb_hint,
            "official_links": build_official_rom_links(codename),
            "warnings": warnings,
        }

    if resolved_transport == "adb" and target_serial:
        info = collect_device_info(adb_runner, target_serial)
        codename = info.device.strip()
        warnings = []
        if info.bootloader_state == "locked":
            warnings.append(
                "El bootloader aparece bloqueado (locked). Necesitarás desbloquearlo antes de flashear imágenes no firmadas."
            )
        if not fb_available:
            warnings.append(fb_hint)
        if not codename:
            warnings.append("No se detectó ro.product.device (codename).")
        return {
            "connected": True,
            "transport": "adb",
            "serial": sanitize_serial(target_serial, include_sensitive=include_sensitive),
            "codename": codename,
            "brand": info.brand,
            "model": info.model,
            "abi": info.abi,
            "soc": info.soc,
            "ab_partitions": info.ab_partitions,
            "slot_suffix": info.slot_suffix,
            "treble_enabled": info.treble_enabled,
            "bootloader_state": info.bootloader_state,
            "verified_boot_state": info.verified_boot_state,
            "fastboot_available": fb_available,
            "fastboot_hint": fb_hint,
            "official_links": build_official_rom_links(codename),
            "warnings": warnings,
        }

    return {
        "connected": False,
        "transport": "none",
        "serial": "",
        "codename": "",
        "brand": "",
        "model": "",
        "abi": "",
        "soc": "",
        "ab_partitions": None,
        "slot_suffix": "",
        "treble_enabled": None,
        "bootloader_state": "unknown",
        "verified_boot_state": "",
        "fastboot_available": fb_available,
        "fastboot_hint": fb_hint,
        "official_links": build_official_rom_links(""),
        "warnings": ["Conecta un dispositivo autorizado por ADB o en modo Fastboot."],
    }


def verify_file_sha256(file_path: Path, expected_sha256: str) -> dict[str, Any]:
    """Verify a local `.img` or `.zip` file against an expected 64-char hex SHA256 digest."""
    if not isinstance(expected_sha256, str):
        raise ValueError("El hash SHA256 esperado debe ser una cadena hexadecimal de 64 caracteres.")
    cleaned_expected = expected_sha256.strip().lower()
    if not _SHA256_RE.fullmatch(cleaned_expected):
        raise ValueError("El hash SHA256 esperado debe tener exactamente 64 caracteres hexadecimales.")

    resolved = Path(file_path).expanduser().resolve()
    if not resolved.is_file():
        raise ValueError(f"Archivo no encontrado: {resolved}")
    ext = resolved.suffix.lower()
    if ext not in _ALLOWED_OS_EXTENSIONS:
        raise ValueError("Solo se permiten archivos locales '.img' (recovery/boot) o '.zip' (ROM/sideload).")

    digest = hashlib.sha256()
    size_bytes = 0
    with resolved.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size_bytes += len(chunk)
            digest.update(chunk)

    actual_sha256 = digest.hexdigest().lower()
    verified = hmac.compare_digest(actual_sha256, cleaned_expected)
    return {
        "verified": verified,
        "actual_sha256": actual_sha256,
        "expected_sha256": cleaned_expected,
        "filename": resolved.name,
        "resolved_path": str(resolved),
        "size_bytes": size_bytes,
        "file_type": ext.lstrip("."),
        "message": (
            f"SHA256 verificado correctamente para {resolved.name}."
            if verified
            else f"SHA256 NO coincide para {resolved.name}. Flasheo bloqueado por seguridad."
        ),
    }


def check_expert_gate(
    *,
    expert_mode: bool,
    confirmed: bool,
    typed_codename: str,
    actual_codename: str,
) -> tuple[bool, str]:
    """Enforce Expert Mode + explicit confirmation + exact device codename match."""
    if not expert_mode:
        return (
            False,
            "Modo Experto está desactivado. Actívalo primero en Ajustes para usar Cambio de OS.",
        )
    if confirmed is not True:
        return (
            False,
            "Se requiere confirmación explícita del usuario en el modal de seguridad.",
        )
    valid_actual = validate_codename(actual_codename)
    if not valid_actual:
        return (
            False,
            "No se pudo verificar el codename del dispositivo conectado; operación bloqueada.",
        )
    cleaned_typed = (typed_codename or "").strip()
    if not cleaned_typed or cleaned_typed.lower() != valid_actual.lower():
        return (
            False,
            f"El codename escrito ('{cleaned_typed}') no coincide con el dispositivo conectado ('{valid_actual}').",
        )
    return True, "ok"


def execute_os_reboot(
    adb_runner: AdbRunner,
    fastboot_runner: FastbootRunner,
    *,
    target_mode: str,
    serial: str,
    transport: str,
    audit: AuditLogger,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Execute a controlled reboot to bootloader, recovery, or system with audit logging."""
    norm = (target_mode or "").strip().lower()
    if norm not in {"bootloader", "recovery", "system"}:
        raise ValueError(f"Modo de reinicio no soportado: {target_mode!r}")

    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)
    if transport == "fastboot":
        if norm == "system":
            cmd_args = ["-s", serial, "reboot"]
            cmd_str = f"fastboot -s {display_serial} reboot"
        elif norm == "bootloader":
            cmd_args = ["-s", serial, "reboot-bootloader"]
            cmd_str = f"fastboot -s {display_serial} reboot-bootloader"
        else:
            cmd_args = ["-s", serial, "reboot", "recovery"]
            cmd_str = f"fastboot -s {display_serial} reboot recovery"
        try:
            res = fastboot_runner.run(cmd_args, timeout=20.0)
        except FastbootError as exc:
            audit.record(
                event_type="os_reboot",
                target=display_serial,
                command=cmd_str,
                status="failed",
                previous_state={"target_mode": norm, "error": exc.message},
                rollback_command=None,
            )
            return {"status": "failed", "message": str(exc), "command": cmd_str}
        ok = res.returncode == 0
        out_msg = f"{res.stdout}\n{res.stderr}".strip() or f"Reinicio a {norm} enviado."
        audit.record(
            event_type="os_reboot",
            target=display_serial,
            command=cmd_str,
            status="executed" if ok else "failed",
            previous_state={"target_mode": norm},
            rollback_command=None,
        )
        return {
            "status": "executed" if ok else "failed",
            "command": cmd_str,
            "message": sanitize_string(out_msg, include_sensitive=include_sensitive, raw_serial=serial),
        }

    # ADB transport
    if norm == "system":
        adb_args = ["-s", serial, "reboot"]
        cmd_str = f"adb -s {display_serial} reboot"
    else:
        adb_args = ["-s", serial, "reboot", norm]
        cmd_str = f"adb -s {display_serial} reboot {norm}"

    try:
        res = adb_runner.run(adb_args, timeout=20.0)
    except AdbError as exc:
        audit.record(
            event_type="os_reboot",
            target=display_serial,
            command=cmd_str,
            status="failed",
            previous_state={"target_mode": norm, "error": exc.message},
            rollback_command=None,
        )
        return {"status": "failed", "message": str(exc), "command": cmd_str}

    ok = res.returncode == 0
    out_msg = f"{res.stdout}\n{res.stderr}".strip() or f"Reinicio a {norm} enviado por ADB."
    audit.record(
        event_type="os_reboot",
        target=display_serial,
        command=cmd_str,
        status="executed" if ok else "failed",
        previous_state={"target_mode": norm},
        rollback_command=None,
    )
    return {
        "status": "executed" if ok else "failed",
        "command": cmd_str,
        "message": sanitize_string(out_msg, include_sensitive=include_sensitive, raw_serial=serial),
    }


def execute_os_flash_action(
    adb_runner: AdbRunner,
    fastboot_runner: FastbootRunner,
    *,
    action: str,
    serial: str,
    file_path: Path | None = None,
    expected_sha256: str | None = None,
    acknowledge_wipe: bool = False,
    audit: AuditLogger,
    include_sensitive: bool = False,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute a whitelisted Fastboot/Sideload OS flashing action with SHA256 verification."""
    norm = (action or "").strip().lower()
    if norm not in _SUPPORTED_FLASH_ACTIONS:
        raise ValueError(f"Acción de Cambio de OS no soportada: {action!r}")

    display_serial = sanitize_serial(serial, include_sensitive=include_sensitive)

    def _emit(line: str) -> None:
        if on_line is not None and line:
            on_line(sanitize_string(line, include_sensitive=include_sensitive, raw_serial=serial))

    sha_info: dict[str, Any] | None = None
    if norm in {"flash_recovery", "boot_image", "adb_sideload"}:
        if file_path is None or not expected_sha256:
            raise ValueError("Debes indicar el archivo local y su hash SHA256 esperado.")
        sha_info = verify_file_sha256(file_path, expected_sha256)
        if not sha_info["verified"]:
            audit.record(
                event_type=f"os_{norm}",
                target=display_serial,
                command=f"{norm} {sha_info['filename']}",
                status="blocked_by_policy",
                previous_state={"reason": "sha256_mismatch", "filename": sha_info["filename"]},
                rollback_command=None,
            )
            return {
                "status": "blocked_by_policy",
                "message": sha_info["message"],
                "sha256": sha_info,
            }
        ext = f".{sha_info['file_type']}"
        if norm in {"flash_recovery", "boot_image"} and ext != ".img":
            raise ValueError("Las operaciones fastboot flash/boot requieren una imagen '.img'.")
        if norm == "adb_sideload" and ext != ".zip":
            raise ValueError("La operación adb sideload requiere un paquete '.zip'.")

    if norm == "flashing_unlock" and not acknowledge_wipe:
        raise ValueError("Debes confirmar explícitamente que desbloquear el bootloader borra los datos.")

    if norm == "adb_sideload":
        assert sha_info is not None
        resolved_str = sha_info["resolved_path"]
        cmd_str = f"adb -s {display_serial} sideload {sha_info['filename']}"
        _emit(f"$ {cmd_str}")
        try:
            res = adb_runner.run(["-s", serial, "sideload", resolved_str], timeout=300.0)
        except AdbError as exc:
            _emit(f"ERROR: {exc}")
            audit.record(
                event_type="os_adb_sideload",
                target=display_serial,
                command=cmd_str,
                status="failed",
                previous_state={"error": exc.message, "sha256": sha_info["actual_sha256"]},
                rollback_command=None,
            )
            return {"status": "failed", "command": cmd_str, "message": str(exc)}
        combined = "\n".join(p for p in (res.stdout, res.stderr) if p).strip()
        for ln in combined.splitlines():
            _emit(ln)
        ok = res.returncode == 0
        audit.record(
            event_type="os_adb_sideload",
            target=display_serial,
            command=cmd_str,
            status="executed" if ok else "failed",
            previous_state={"filename": sha_info["filename"], "sha256": sha_info["actual_sha256"]},
            rollback_command=None,
        )
        return {
            "status": "executed" if ok else "failed",
            "command": cmd_str,
            "output": sanitize_string(combined, include_sensitive=include_sensitive, raw_serial=serial),
            "message": "adb sideload completado." if ok else "adb sideload falló.",
        }

    # Fastboot actions
    if norm == "flash_recovery":
        assert sha_info is not None
        fb_args = ["-s", serial, "flash", "recovery", sha_info["resolved_path"]]
        cmd_str = f"fastboot -s {display_serial} flash recovery {sha_info['filename']}"
    elif norm == "boot_image":
        assert sha_info is not None
        fb_args = ["-s", serial, "boot", sha_info["resolved_path"]]
        cmd_str = f"fastboot -s {display_serial} boot {sha_info['filename']}"
    elif norm == "oem_get_unlock_data":
        fb_args = ["-s", serial, "oem", "get_unlock_data"]
        cmd_str = f"fastboot -s {display_serial} oem get_unlock_data"
    else:  # flashing_unlock
        fb_args = ["-s", serial, "flashing", "unlock"]
        cmd_str = f"fastboot -s {display_serial} flashing unlock"

    _emit(f"$ {cmd_str}")
    try:
        res = stream_fastboot_command(fastboot_runner, fb_args, timeout=180.0, on_line=_emit)
    except FastbootError as exc:
        _emit(f"ERROR: {exc}")
        audit.record(
            event_type=f"os_{norm}",
            target=display_serial,
            command=cmd_str,
            status="failed",
            previous_state={"error": exc.message},
            rollback_command=None,
        )
        return {"status": "failed", "command": cmd_str, "message": str(exc)}

    combined = "\n".join(p for p in (res.stdout, res.stderr) if p).strip()
    ok = res.returncode == 0
    audit.record(
        event_type=f"os_{norm}",
        target=display_serial,
        command=cmd_str,
        status="executed" if ok else "failed",
        previous_state={
            "filename": sha_info["filename"] if sha_info else None,
            "sha256": sha_info["actual_sha256"] if sha_info else None,
        },
        rollback_command=None,
    )
    return {
        "status": "executed" if ok else "failed",
        "command": cmd_str,
        "output": sanitize_string(combined, include_sensitive=include_sensitive, raw_serial=serial),
        "message": f"Operación '{norm}' completada." if ok else f"Operación '{norm}' falló (código {res.returncode}).",
    }
