"""Fastboot command execution, device discovery, and read-only getvar probes."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable

from redmi_ai.security.sanitizer import sanitize_serial


class FastbootError(Exception):
    """Structured Fastboot error with a machine-readable code and Spanish hint."""

    def __init__(self, code: str, message: str, hint: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message} ({self.hint})"
        return self.message


@dataclass(frozen=True)
class FastbootDevice:
    """Represents a device entry reported by `fastboot devices`."""

    serial: str
    state: str = "fastboot"


@dataclass(frozen=True)
class FastbootResult:
    """Result of executing a fastboot command."""

    returncode: int
    stdout: str
    stderr: str


@runtime_checkable
class FastbootRunner(Protocol):
    """Protocol for injectable Fastboot command execution."""

    def is_available(self) -> bool: ...

    def run(self, args: list[str], timeout: float = 15.0) -> FastbootResult: ...

    def list_devices(self) -> tuple[list[FastbootDevice], str | None]: ...


def parse_fastboot_devices(output: str) -> list[FastbootDevice]:
    """Parse `fastboot devices` output into structured FastbootDevice entries."""
    devices: list[FastbootDevice] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1].lower()
        if state in {"fastboot", "fastbootd", "bootloader"}:
            devices.append(FastbootDevice(serial=serial, state="fastboot"))
    return devices


def parse_fastboot_getvar_all(output: str) -> dict[str, str]:
    """Parse `fastboot getvar all` output (usually emitted on stderr) into a lowercase dict."""
    vars_map: dict[str, str] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("(bootloader)"):
            line = line[len("(bootloader)"):].strip()
        low = line.lower()
        if low.startswith("all:") or low.startswith("finished.") or low.startswith("total time:"):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        clean_key = key.strip().lower()
        if not clean_key:
            continue
        vars_map[clean_key] = val.strip()
    return vars_map


class SubprocessFastbootRunner:
    """Real Fastboot runner backed by the system `fastboot` binary."""

    def __init__(self, fastboot_bin: str = "fastboot") -> None:
        self.fastboot_bin = fastboot_bin

    def _resolve_bin(self) -> str | None:
        if "/" in self.fastboot_bin:
            return self.fastboot_bin
        return shutil.which(self.fastboot_bin)

    def is_available(self) -> bool:
        return self._resolve_bin() is not None

    def run(self, args: list[str], timeout: float = 15.0) -> FastbootResult:
        exe = self._resolve_bin()
        if not exe:
            raise FastbootError(
                code="fastboot_not_found",
                message="El binario 'fastboot' no está instalado en el sistema.",
                hint="Instala fastboot con: sudo apt install android-tools-fastboot",
            )
        try:
            proc = subprocess.run(
                [exe, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise FastbootError(
                code="fastboot_not_found",
                message="El binario 'fastboot' no está disponible en el PATH.",
                hint="Instala fastboot con: sudo apt install android-tools-fastboot",
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise FastbootError(
                code="command_failed",
                message=f"Tiempo de espera agotado al ejecutar fastboot ({' '.join(args)}).",
                hint="Verifica que el cable USB esté conectado y el teléfono siga en modo Bootloader.",
            ) from exc
        return FastbootResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

    def list_devices(self) -> tuple[list[FastbootDevice], str | None]:
        if not self.is_available():
            return [], "fastboot_not_found"
        try:
            res = self.run(["devices"], timeout=5.0)
        except FastbootError as exc:
            return [], exc.code
        if res.returncode != 0:
            return [], "fastboot_error"
        return parse_fastboot_devices(res.stdout), None


class NullFastbootRunner:
    """No-op Fastboot runner used in hermetic unit tests when no Fastboot mock is provided."""

    def is_available(self) -> bool:
        return False

    def run(self, args: list[str], timeout: float = 15.0) -> FastbootResult:
        raise FastbootError(
            code="fastboot_not_found",
            message="Fastboot deshabilitado en modo aislado.",
            hint="Instala fastboot con: sudo apt install android-tools-fastboot",
        )

    def list_devices(self) -> tuple[list[FastbootDevice], str | None]:
        return [], "fastboot_not_found"


_SENSITIVE_FASTBOOT_KEYS = frozenset({"serialno", "imei", "meid", "cid"})


def collect_fastboot_info(
    runner: FastbootRunner,
    serial: str,
    *,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Run read-only `fastboot -s <serial> getvar all` and return normalized device metadata."""
    try:
        res = runner.run(["-s", serial, "getvar", "all"], timeout=10.0)
    except FastbootError as exc:
        return {
            "available": False,
            "error": exc.message,
            "hint": exc.hint,
            "codename": "",
            "bootloader_state": "unknown",
            "slot_suffix": "",
            "vars": {},
        }

    combined = f"{res.stderr}\n{res.stdout}"
    parsed = parse_fastboot_getvar_all(combined)
    if res.returncode != 0 and not parsed:
        return {
            "available": False,
            "error": combined.strip() or f"fastboot getvar all devolvió código {res.returncode}",
            "hint": "Verifica permisos USB (reglas udev) o reconecta el dispositivo.",
            "codename": "",
            "bootloader_state": "unknown",
            "slot_suffix": "",
            "vars": {},
        }

    unlocked_raw = parsed.get("unlocked", "").lower()
    if unlocked_raw == "yes":
        bootloader_state = "unlocked"
    elif unlocked_raw == "no":
        bootloader_state = "locked"
    else:
        bootloader_state = "unknown"

    safe_vars: dict[str, str] = {}
    for k, v in parsed.items():
        if not include_sensitive and k in _SENSITIVE_FASTBOOT_KEYS:
            safe_vars[k] = sanitize_serial(v, include_sensitive=False) if k == "serialno" else "***"
        else:
            safe_vars[k] = v

    return {
        "available": True,
        "codename": parsed.get("product", ""),
        "variant": parsed.get("variant", ""),
        "bootloader_state": bootloader_state,
        "unlocked": parsed.get("unlocked", ""),
        "secure": parsed.get("secure", ""),
        "slot_suffix": parsed.get("current-slot", ""),
        "slot_count": parsed.get("slot-count", ""),
        "version_bootloader": parsed.get("version-bootloader", ""),
        "battery_voltage": parsed.get("battery-voltage", ""),
        "vars": safe_vars,
    }


def stream_fastboot_command(
    runner: FastbootRunner,
    args: list[str],
    *,
    timeout: float = 120.0,
    on_line: Callable[[str], None] | None = None,
) -> FastbootResult:
    """Execute a fastboot command and emit output lines to `on_line` if provided."""
    res = runner.run(args, timeout=timeout)
    if on_line is not None:
        combined = "\n".join(part for part in (res.stdout, res.stderr) if part)
        for line in combined.splitlines():
            if line.strip():
                on_line(line)
    return res
