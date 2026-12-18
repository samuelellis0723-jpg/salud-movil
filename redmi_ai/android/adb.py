"""ADB command execution, device discovery, and serial selection."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


class AdbError(Exception):
    """Structured ADB error with a machine-readable code and actionable Spanish hint."""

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
class AdbDevice:
    """Represents a device entry reported by `adb devices -l`."""

    serial: str
    state: str
    model: str | None = None


@dataclass(frozen=True)
class AdbResult:
    """Result of executing an ADB command."""

    returncode: int
    stdout: str
    stderr: str


@runtime_checkable
class AdbRunner(Protocol):
    """Protocol for injectable ADB command execution."""

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult: ...

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult: ...

    def list_devices(self) -> list[AdbDevice]: ...

    def resolve_serial(self, requested: str | None = None) -> str: ...


def redact_serial(serial: str) -> str:
    """Mask an ADB serial, keeping at most the last 4 characters."""
    cleaned = serial.strip()
    if len(cleaned) <= 4:
        return f"***{cleaned[-1:]}" if cleaned else "***"
    return f"***{cleaned[-4:]}"


def run_optional_shell(
    runner: AdbRunner, command: str, serial: str
) -> tuple[AdbResult | None, str | None]:
    """Run a non-fatal read-only shell probe, capturing `command_failed` errors."""
    try:
        return runner.shell(command, serial=serial), None
    except AdbError as exc:
        if exc.code != "command_failed":
            raise
        return None, (exc.message or str(exc))


def parse_adb_devices(output: str) -> list[AdbDevice]:
    """Parse `adb devices -l` output into structured AdbDevice entries."""
    devices: list[AdbDevice] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("*") or line == "List of devices attached":
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        model: str | None = None
        for token in parts[2:]:
            if token.startswith("model:"):
                value = token.split(":", 1)[1].strip()
                if value:
                    model = value
                break
        devices.append(AdbDevice(serial=serial, state=state, model=model))
    return devices


def _format_device_summary(devices: list[AdbDevice]) -> str:
    items: list[str] = []
    for dev in devices:
        label = redact_serial(dev.serial)
        if dev.model:
            label = f"{label} ({dev.model})"
        items.append(label)
    return ", ".join(items)


def resolve_device_serial(
    devices: list[AdbDevice], requested: str | None = None
) -> str:
    """Select an authorized ADB serial or raise a structured AdbError."""
    if requested:
        for dev in devices:
            if dev.serial != requested:
                continue
            if dev.state == "device":
                return dev.serial
            if dev.state == "unauthorized":
                raise AdbError(
                    code="device_unauthorized",
                    message=(
                        f"El dispositivo {redact_serial(requested)} no está "
                        "autorizado para depuración USB."
                    ),
                    hint=(
                        "Desbloquea el teléfono y acepta el diálogo "
                        "'¿Permitir depuración USB?' marcando 'Permitir siempre "
                        "desde esta computadora'."
                    ),
                )
            raise AdbError(
                code="no_device",
                message=(
                    f"El dispositivo {redact_serial(requested)} está en estado "
                    f"'{dev.state}' y no se encuentra listo."
                ),
                hint=(
                    "Reconecta el cable USB, verifica que el teléfono esté "
                    "encendido y vuelve a comprobar con 'adb devices -l'."
                ),
            )
        raise AdbError(
            code="no_device",
            message=(
                f"No se encontró ningún dispositivo con serial "
                f"{redact_serial(requested)}."
            ),
            hint=(
                "Verifica los dispositivos conectados con 'adb devices -l' y "
                "pasa el serial correcto con --serial."
            ),
        )

    authorized = [dev for dev in devices if dev.state == "device"]
    if len(authorized) == 1:
        return authorized[0].serial

    if len(authorized) > 1:
        summary = _format_device_summary(authorized)
        raise AdbError(
            code="multiple_devices",
            message=(
                f"Se detectaron {len(authorized)} dispositivos ADB conectados: "
                f"{summary}."
            ),
            hint=(
                f"Pasa --serial <serial> para elegir el dispositivo "
                f"(detectados: {summary})."
            ),
        )

    unauthorized = [dev for dev in devices if dev.state == "unauthorized"]
    if unauthorized:
        raise AdbError(
            code="device_unauthorized",
            message=(
                "Se detectó un dispositivo Android sin autorización de "
                "Depuración USB."
            ),
            hint=(
                "Desbloquea la pantalla del teléfono y acepta la huella RSA en "
                "el diálogo '¿Permitir depuración USB?'. Si no aparece, revoca "
                "autorizaciones de Depuración USB y reconecta el cable."
            ),
        )

    if devices:
        states = ", ".join(
            f"{redact_serial(dev.serial)} ({dev.state})" for dev in devices
        )
        raise AdbError(
            code="no_device",
            message=f"Ningún dispositivo ADB está listo (detectados: {states}).",
            hint=(
                "Reconecta el cable USB (usa cable de datos), verifica "
                "'Depuración USB' en Opciones de desarrollador y ejecuta "
                "'adb kill-server && adb devices'."
            ),
        )

    raise AdbError(
        code="no_device",
        message="No se detectó ningún dispositivo Android conectado por ADB.",
        hint=(
            "Conecta el teléfono por USB con cable de datos, activa "
            "'Opciones de desarrollador' y 'Depuración USB', y verifica con "
            "'adb devices'."
        ),
    )


class SubprocessAdbRunner:
    """AdbRunner implementation backed by the system `adb` binary."""

    def __init__(self, adb_bin: str = "adb") -> None:
        self.adb_bin = adb_bin

    def run(self, args: list[str], timeout: float = 15.0) -> AdbResult:
        cmd = [self.adb_bin, *args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise AdbError(
                code="adb_not_found",
                message=f"No se encontró el binario ADB ('{self.adb_bin}').",
                hint=(
                    "Instala ADB en Linux Mint con: "
                    "sudo apt update && sudo apt install -y android-tools-adb"
                ),
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise AdbError(
                code="command_failed",
                message=f"El comando ADB excedió el tiempo límite de {timeout:.1f}s.",
                hint=(
                    "Verifica que el teléfono esté desbloqueado y conectado por "
                    "USB; si persiste, ejecuta 'adb kill-server && adb start-server'."
                ),
            ) from exc
        except OSError as exc:
            raise AdbError(
                code="command_failed",
                message=f"No se pudo ejecutar ADB ('{self.adb_bin}'): {exc}",
                hint="Verifica permisos de ejecución del binario ADB y vuelve a intentar.",
            ) from exc

        return AdbResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

    def shell(
        self, command: str, serial: str | None = None, timeout: float = 15.0
    ) -> AdbResult:
        args: list[str] = []
        if serial:
            args.extend(["-s", serial])
        args.extend(["shell", command])
        return self.run(args, timeout=timeout)

    def list_devices(self) -> list[AdbDevice]:
        result = self.run(["devices", "-l"])
        if result.returncode != 0:
            detail = (
                result.stderr.strip()
                or result.stdout.strip()
                or f"código de salida {result.returncode}"
            )
            raise AdbError(
                code="command_failed",
                message=f"Fallo al listar dispositivos ADB: {detail}",
                hint=(
                    "Reinicia el servidor ADB con 'adb kill-server && adb devices' "
                    "y verifica las reglas USB (udev)."
                ),
            )
        return parse_adb_devices(result.stdout)

    def resolve_serial(self, requested: str | None = None) -> str:
        devices = self.list_devices()
        return resolve_device_serial(devices, requested=requested)
