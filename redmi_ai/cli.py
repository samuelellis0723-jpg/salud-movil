"""Argparse-based `redmi-ai` CLI entrypoint and subcommand handlers."""

from __future__ import annotations

import argparse
import asyncio
import errno
import json
import os
import sys
import webbrowser
from dataclasses import asdict
from pathlib import Path
from typing import Callable

from redmi_ai.android.adb import AdbError, AdbRunner, SubprocessAdbRunner
from redmi_ai.android.ads import (
    _validate_positive_number,
    investigate_ads,
    watch_ad_activity,
)
from redmi_ai.android.device import collect_device_info
from redmi_ai.android.packages import (
    _validate_package_name,
    inspect_package,
    list_packages,
)
from redmi_ai.android.permissions import inspect_permissions
from redmi_ai.android.processes import inspect_processes
from redmi_ai.android.storage import inspect_storage
from redmi_ai.commands.applications import run_cli_controlled_action
from redmi_ai.commands.inspection import (
    ads_to_dict,
    device_info_to_dict,
    extract_package_unavailable,
    packages_to_dict,
    permissions_to_dict,
    processes_to_dict,
    render_markdown_report,
    run_full_inspection,
    sanitize_payload,
    sanitize_string,
    save_report,
    storage_to_dict,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.sanitizer import sanitize_serial


def _build_global_parent_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--serial",
        default=argparse.SUPPRESS,
        help="Serial del dispositivo ADB objetivo.",
    )
    parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emitir salida estructurada en formato JSON.",
    )
    parent.add_argument(
        "--include-sensitive",
        action="store_true",
        default=argparse.SUPPRESS,
        help=(
            "Incluir datos sensibles sin redactar (solo con autorización "
            "explícita del usuario)."
        ),
    )
    return parent


def _add_controlled_action_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--reason",
        default="Solicitud manual del usuario",
        help="Motivo documentado de la operación controlada.",
    )
    subparser.add_argument(
        "--logs-dir",
        type=Path,
        default=Path("logs"),
        help="Directorio para guardar la bitácora de auditoría (por defecto: logs/).",
    )


def _build_parser(prog: str = "redmi-ai") -> argparse.ArgumentParser:
    global_parent = _build_global_parent_parser()
    parser = argparse.ArgumentParser(
        prog=prog,
        parents=[global_parent],
        description=(
            "CLI modular de diagnóstico e investigación de publicidad en "
            "dispositivos Android/HyperOS por ADB."
        ),
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "status",
        parents=[global_parent],
        help="Comprobar conexión ADB, serial y estado básico del dispositivo.",
    )
    subparsers.add_parser(
        "inspect",
        parents=[global_parent],
        help="Ejecutar diagnóstico completo de solo lectura en pantalla.",
    )

    apps_parser = subparsers.add_parser(
        "apps",
        parents=[global_parent],
        help="Listar aplicaciones instaladas o inspeccionar un paquete específico.",
    )
    apps_parser.add_argument(
        "--filter",
        choices=["all", "system", "user", "disabled", "ads"],
        default="all",
        help="Filtrar el inventario por categoría.",
    )
    apps_parser.add_argument(
        "--package",
        default=None,
        help="Inspeccionar metadatos detallados de un paquete específico.",
    )

    perms_parser = subparsers.add_parser(
        "permissions",
        parents=[global_parent],
        help="Revisar permisos de superposición, accesibilidad y concesiones.",
    )
    perms_parser.add_argument(
        "--package",
        action="append",
        dest="packages",
        default=None,
        help="Paquete adicional para revisar permisos sensibles (repetible).",
    )

    storage_parser = subparsers.add_parser(
        "storage",
        parents=[global_parent],
        help="Analizar particiones, directorios y archivos grandes.",
    )
    storage_parser.add_argument(
        "--min-large-mb",
        type=int,
        default=50,
        help="Tamaño mínimo en MB para listar archivos grandes (por defecto: 50).",
    )

    proc_parser = subparsers.add_parser(
        "processes",
        parents=[global_parent],
        help="Mostrar procesos con mayor consumo de memoria (PSS) y CPU.",
    )
    proc_parser.add_argument(
        "--limit",
        type=int,
        default=15,
        help="Cantidad máxima de procesos por ranking (por defecto: 15).",
    )

    ads_parser = subparsers.add_parser(
        "ads",
        parents=[global_parent],
        help="Investigar posibles fuentes de publicidad con evidencia.",
    )
    ads_parser.add_argument(
        "--watch",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Vigilar cambios de ventana/actividad en primer plano durante SECONDS.",
    )

    report_parser = subparsers.add_parser(
        "report",
        parents=[global_parent],
        help="Generar y guardar informe técnico completo en Markdown o JSON.",
    )
    report_parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directorio destino para guardar el informe (por defecto: reports/).",
    )

    app_parser = subparsers.add_parser(
        "app",
        parents=[global_parent],
        help="Administrar aplicaciones de forma reversible con confirmación humana.",
    )
    app_parser.set_defaults(_help_parser=app_parser)
    app_subparsers = app_parser.add_subparsers(dest="app_command")

    app_disable_parser = app_subparsers.add_parser(
        "disable",
        parents=[global_parent],
        help="Deshabilitar una aplicación para el usuario actual (reversible).",
    )
    app_disable_parser.add_argument(
        "package",
        help="Identificador del paquete Android a deshabilitar.",
    )
    _add_controlled_action_args(app_disable_parser)

    app_enable_parser = app_subparsers.add_parser(
        "enable",
        parents=[global_parent],
        help="Habilitar nuevamente una aplicación previamente deshabilitada.",
    )
    app_enable_parser.add_argument(
        "package",
        help="Identificador del paquete Android a habilitar.",
    )
    _add_controlled_action_args(app_enable_parser)

    perm_parser = subparsers.add_parser(
        "permission",
        parents=[global_parent],
        help="Gestionar permisos de aplicaciones con confirmación humana.",
    )
    perm_parser.set_defaults(_help_parser=perm_parser)
    perm_subparsers = perm_parser.add_subparsers(dest="permission_command")

    perm_revoke_parser = perm_subparsers.add_parser(
        "revoke",
        parents=[global_parent],
        help="Revocar un permiso en tiempo de ejecución de un paquete (reversible).",
    )
    perm_revoke_parser.add_argument(
        "package",
        help="Identificador del paquete Android objetivo.",
    )
    perm_revoke_parser.add_argument(
        "permission",
        help="Nombre del permiso Android a revocar (p. ej. android.permission.CAMERA).",
    )
    _add_controlled_action_args(perm_revoke_parser)

    ui_parser = subparsers.add_parser(
        "ui",
        parents=[global_parent],
        help="Iniciar el Cockpit Web Local de SaludMovil en 127.0.0.1.",
    )
    ui_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dirección local de escucha (solo se permite 127.0.0.1).",
    )
    ui_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=(
            "Puerto HTTP/WebSocket local (por defecto: 8765 con salto automático "
            "si está ocupado; 0 para aleatorio)."
        ),
    )
    ui_parser.add_argument(
        "--no-browser",
        action="store_true",
        help="No abrir automáticamente el navegador web al iniciar.",
    )
    ui_parser.add_argument(
        "--logs-dir",
        type=Path,
        default=Path("logs"),
        help="Directorio para guardar la bitácora de auditoría (por defecto: logs/).",
    )
    ui_parser.add_argument(
        "--interval",
        type=float,
        default=4.0,
        help="Intervalo de refresco de telemetría en vivo en segundos (por defecto: 4.0).",
    )

    return parser


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(
            f"{name} debe ser un entero positivo, recibido: {value!r}"
        )
    return value


def _handle_status(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    serial = runner.resolve_serial(requested_serial)
    devices = runner.list_devices()
    device_info = collect_device_info(runner, serial)

    payload = {
        "command": "status",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        "devices": [
            {
                "serial": sanitize_serial(
                    dev.serial, include_sensitive=include_sensitive
                ),
                "state": dev.state,
                "model": sanitize_string(
                    dev.model or "",
                    include_sensitive=include_sensitive,
                    raw_serial=serial,
                )
                or None,
            }
            for dev in devices
        ],
        "device": device_info_to_dict(
            device_info, include_sensitive=include_sensitive, raw_serial=serial
        ),
    }

    if as_json:
        _print_json(payload)
        return 0

    dev_dict = payload["device"]
    print(f"Dispositivo ADB activo: {payload['serial']}")
    print(
        f"Modelo: {dev_dict.get('manufacturer') or '?'} "
        f"{dev_dict.get('model') or '?'} ({dev_dict.get('device') or '?'})"
    )
    print(
        f"Sistema: {dev_dict.get('os_flavor') or '?'} "
        f"{dev_dict.get('os_version') or ''} "
        f"(Android {dev_dict.get('android_version') or '?'}, SDK {dev_dict.get('sdk_int') or '?'})"
    )
    if dev_dict.get("ram_total_mb") is not None:
        print(
            f"RAM: {dev_dict.get('ram_available_mb')} MB libres / "
            f"{dev_dict.get('ram_total_mb')} MB totales"
        )
    if dev_dict.get("battery_level") is not None:
        print(
            f"Batería: {dev_dict.get('battery_level')}% "
            f"({dev_dict.get('battery_status') or 'desconocido'})"
        )
    if dev_dict.get("unavailable"):
        print(f"Limitaciones (unavailable): {len(dev_dict['unavailable'])}")
    return 0


def _handle_inspect(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    serial = runner.resolve_serial(requested_serial)
    data = run_full_inspection(
        runner, serial, include_sensitive=include_sensitive
    )
    if as_json:
        _print_json(data)
    else:
        print(render_markdown_report(data))
    return 0


def _handle_apps(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    if args.package is not None:
        _validate_package_name(args.package)
    serial = runner.resolve_serial(requested_serial)
    if args.package is not None:
        detail = sanitize_payload(
            inspect_package(runner, serial, args.package),
            include_sensitive=include_sensitive,
            raw_serial=serial,
        )
        payload = {
            "command": "apps",
            "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
            "include_sensitive": include_sensitive,
            "package": detail,
        }
        if as_json:
            _print_json(payload)
            return 0

        print(f"Paquete: {detail.get('package')}")
        print(f"Versión: {detail.get('versionName') or 'no disponible'}")
        print(f"Instalador: {detail.get('installer') or 'no disponible'}")
        print(f"Habilitado: {detail.get('enabled')}")
        perms = detail.get("permissions", {})
        print(
            f"Permisos: {perms.get('granted_count', 0)} concedidos / "
            f"{perms.get('requested_count', 0)} solicitados"
        )
        if detail.get("unavailable"):
            print(f"No disponible (unavailable): {detail['unavailable']}")
        return 0

    packages = list_packages(runner, serial)
    filter_mode = args.filter
    if filter_mode == "system":
        filtered = [pkg for pkg in packages if pkg.is_system]
    elif filter_mode == "user":
        filtered = [pkg for pkg in packages if not pkg.is_system]
    elif filter_mode == "disabled":
        filtered = [pkg for pkg in packages if not pkg.is_enabled]
    elif filter_mode == "ads":
        filtered = [pkg for pkg in packages if pkg.known_ad_related]
    else:
        filtered = packages

    apps_data = packages_to_dict(
        filtered, include_sensitive=include_sensitive, raw_serial=serial
    )
    if packages and not apps_data["unavailable"]:
        apps_data["unavailable"] = sanitize_payload(
            extract_package_unavailable(packages),
            include_sensitive=include_sensitive,
            raw_serial=serial,
        )
    payload = {
        "command": "apps",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        "filter": filter_mode,
        **apps_data,
    }
    if as_json:
        _print_json(payload)
        return 0

    print(
        f"Aplicaciones ({filter_mode}) en {payload['serial']}: "
        f"{payload['total']} paquetes "
        f"({payload['system_count']} sistema, {payload['user_count']} usuario, "
        f"{payload['disabled_count']} deshabilitados, {payload['known_ad_count']} publicidad)"
    )
    for pkg in payload["packages"]:
        state = "habilitado" if pkg["is_enabled"] else "deshabilitado"
        ad_tag = " [ADS/TELEMETRÍA]" if pkg["known_ad_related"] else ""
        print(f"- {pkg['name']} ({pkg['category']}, {state}){ad_tag}")
    if payload["unavailable"]:
        print("No disponible (unavailable):")
        for item in payload["unavailable"]:
            print(f"  * {item}")
    return 0


def _handle_permissions(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    if args.packages is not None:
        for pkg in args.packages:
            _validate_package_name(pkg)
    serial = runner.resolve_serial(requested_serial)
    audit = inspect_permissions(runner, serial, packages=args.packages)
    perm_data = permissions_to_dict(
        audit, include_sensitive=include_sensitive, raw_serial=serial
    )
    payload = {
        "command": "permissions",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        **perm_data,
    }
    if as_json:
        _print_json(payload)
        return 0

    print(f"Auditoría de permisos ({payload['serial']}):")
    print(f"- Superposición (SYSTEM_ALERT_WINDOW): {len(perm_data['overlay_packages'])}")
    for pkg in perm_data["overlay_packages"]:
        print(f"  * {pkg}")
    print(f"- Accesibilidad habilitada: {len(perm_data['accessibility_services'])}")
    for svc in perm_data["accessibility_services"]:
        print(f"  * {svc}")
    if perm_data["sensitive_grants"]:
        print("- Permisos sensibles por paquete:")
        for pkg, cats in perm_data["sensitive_grants"].items():
            print(f"  * {pkg}: {', '.join(cats)}")
    if perm_data["unavailable"]:
        print("- No disponible (unavailable):")
        for item in perm_data["unavailable"]:
            print(f"  * {item}")
    return 0


def _handle_storage(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    min_large_mb = _validate_positive_int(args.min_large_mb, "min_large_mb")
    serial = runner.resolve_serial(requested_serial)
    report = inspect_storage(
        runner,
        serial,
        include_sensitive=include_sensitive,
        min_large_mb=min_large_mb,
    )
    storage_data = storage_to_dict(
        report, include_sensitive=include_sensitive, raw_serial=serial
    )
    payload = {
        "command": "storage",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        **storage_data,
    }
    if as_json:
        _print_json(payload)
        return 0

    print(f"Almacenamiento ({payload['serial']}):")
    for part in storage_data["partitions"]:
        print(
            f"- {part['mountpoint']}: {part['used_mb']} MB / "
            f"{part['total_mb']} MB ({part['use_percent']}%)"
        )
    if storage_data["top_directories"]:
        print("Directorios principales:")
        for entry in storage_data["top_directories"]:
            print(f"  * {entry['path']}: {entry['size_mb']} MB")
    if storage_data["large_files"]:
        print(f"Archivos > {args.min_large_mb} MB:")
        for entry in storage_data["large_files"]:
            print(f"  * {entry['path']}")
    if storage_data["unavailable"]:
        print("No disponible (unavailable):")
        for item in storage_data["unavailable"]:
            print(f"  * {item}")
    return 0


def _handle_processes(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    limit = _validate_positive_int(args.limit, "limit")
    serial = runner.resolve_serial(requested_serial)
    report = inspect_processes(runner, serial, limit=limit)
    proc_data = processes_to_dict(
        report, include_sensitive=include_sensitive, raw_serial=serial
    )
    payload = {
        "command": "processes",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        **proc_data,
    }
    if as_json:
        _print_json(payload)
        return 0

    print(f"Procesos principales ({payload['serial']}):")
    if proc_data["top_memory"]:
        print("Top Memoria (PSS):")
        for item in proc_data["top_memory"]:
            print(f"  * {item['process']} (PID {item['pid']}): {item['pss_mb']} MB")
    if proc_data["top_cpu"]:
        print("Top CPU:")
        for item in proc_data["top_cpu"]:
            print(
                f"  * {item['process']} (PID {item['pid']}): {item['cpu_percent']}% CPU"
            )
    if proc_data["unavailable"]:
        print("No disponible (unavailable):")
        for item in proc_data["unavailable"]:
            print(f"  * {item}")
    return 0


def _handle_ads(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    if args.watch is not None:
        _validate_positive_number(args.watch, "watch")
    serial = runner.resolve_serial(requested_serial)
    packages = list_packages(runner, serial)
    permissions = inspect_permissions(runner, serial)
    report = investigate_ads(
        runner,
        serial,
        packages=packages,
        permissions=permissions,
        include_sensitive=include_sensitive,
    )
    ads_data = ads_to_dict(
        report, include_sensitive=include_sensitive, raw_serial=serial
    )

    watch_transitions: list[dict[str, str]] | None = None
    if args.watch is not None:
        raw_transitions = watch_ad_activity(
            runner, serial, duration_seconds=args.watch
        )
        watch_transitions = sanitize_payload(
            raw_transitions, include_sensitive=include_sensitive, raw_serial=serial
        )

    payload: dict[str, object] = {
        "command": "ads",
        "serial": sanitize_serial(serial, include_sensitive=include_sensitive),
        "include_sensitive": include_sensitive,
        **ads_data,
    }
    if watch_transitions is not None:
        payload["watch_transitions"] = watch_transitions

    if as_json:
        _print_json(payload)
        return 0

    print(f"Investigación de publicidad ({payload['serial']}):")
    if ads_data["findings"]:
        for finding in ads_data["findings"]:
            print(
                f"- [{finding['confidence']}] {finding['package']} — {finding['origin']}"
            )
            for ev in finding["evidence"]:
                print(f"    Evidencia: {ev}")
            print(f"    Acción: {finding['recommended_action']}")
            print(f"    Riesgos: {finding['risks']}")
    else:
        print("- Sin fuentes activas de publicidad detectadas con evidencia.")

    if watch_transitions is not None:
        print(f"Vigilancia en primer plano ({args.watch}s):")
        if watch_transitions:
            for item in watch_transitions:
                print(
                    f"  * {item['timestamp']}: {item['package']}/{item['activity']}"
                )
        else:
            print("  * Sin transiciones detectadas.")

    if ads_data["unavailable"]:
        print("No disponible (unavailable):")
        for item in ads_data["unavailable"]:
            print(f"  * {item}")
    return 0


def _handle_report(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    serial = runner.resolve_serial(requested_serial)
    data = run_full_inspection(
        runner, serial, include_sensitive=include_sensitive
    )

    device_block = data.get("device")
    device_model = (
        str(device_block.get("model") or device_block.get("device") or "").strip()
        if isinstance(device_block, dict)
        else ""
    )
    device_label = device_model or sanitize_serial(serial, include_sensitive=False)

    if as_json:
        json_content = json.dumps(data, ensure_ascii=False, indent=2)
        saved_path = save_report(
            json_content, args.output_dir, device_label, ext="json"
        )
        payload = {**data, "report_path": str(saved_path)}
        _print_json(payload)
        return 0

    markdown = render_markdown_report(data)
    saved_path = save_report(markdown, args.output_dir, device_label, ext="md")
    print(f"Informe guardado en: {saved_path}")
    print(f"Dispositivo: {device_label} ({data['serial']})")
    unavail = data.get("unavailable")
    if isinstance(unavail, list) and unavail:
        print(f"Secciones con restricciones (unavailable): {len(unavail)}")
    return 0


def _emit_controlled_action_result(
    result: dict[str, object],
    *,
    as_json: bool,
) -> int:
    status = str(result.get("status", ""))
    if as_json:
        _print_json(result)
        return 0 if status == "executed" else 1

    if status == "executed":
        verified_label = "verificada" if result.get("verified") else "no verificable (unavailable)"
        print(f"Acción ejecutada: {result['command']} ({result['serial']})")
        print(f"Motivo: {result['reason']}")
        print(f"Verificación: {verified_label}")
        print(f"Comando de reversión (rollback): {result['rollback_command']}")
        print(f"Auditoría: {result['audit_log']}")
        return 0

    if status == "aborted_non_interactive":
        # Non-TTY refusal message was already emitted by require_human_confirmation.
        return 1

    if status == "cancelled":
        print(result.get("message") or "Operación cancelada por el usuario.")
        return 1

    if status == "blocked_by_policy":
        print(
            f"Acción bloqueada por política de seguridad: {result.get('reason')}",
            file=sys.stderr,
        )
        return 1

    print(
        f"Error al ejecutar acción controlada: {result.get('error') or result.get('message')}",
        file=sys.stderr,
    )
    if result.get("rollback_command"):
        print(
            f"Comando de reversión (rollback): {result['rollback_command']}",
            file=sys.stderr,
        )
    if result.get("audit_log"):
        print(f"Auditoría: {result['audit_log']}", file=sys.stderr)
    return 1


def _handle_app(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    app_command = getattr(args, "app_command", None)
    if not app_command:
        args._help_parser.print_help(sys.stderr)
        return 2

    audit = AuditLogger(args.logs_dir)
    prompt_out = sys.stderr if as_json else sys.stdout
    result = run_cli_controlled_action(
        runner,
        requested_serial,
        action=app_command,
        package=args.package,
        reason=args.reason,
        audit=audit,
        stdin=sys.stdin,
        stdout=prompt_out,
        include_sensitive=include_sensitive,
    )
    return _emit_controlled_action_result(result, as_json=as_json)


def _handle_permission(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    perm_command = getattr(args, "permission_command", None)
    if perm_command != "revoke":
        args._help_parser.print_help(sys.stderr)
        return 2

    audit = AuditLogger(args.logs_dir)
    prompt_out = sys.stderr if as_json else sys.stdout
    result = run_cli_controlled_action(
        runner,
        requested_serial,
        action="revoke_permission",
        package=args.package,
        permission=args.permission,
        reason=args.reason,
        audit=audit,
        stdin=sys.stdin,
        stdout=prompt_out,
        include_sensitive=include_sensitive,
    )
    return _emit_controlled_action_result(result, as_json=as_json)


def _default_session_path() -> Path:
    cache_home = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return cache_home / "saludmovil" / "session.json"


def _write_session_file(session_path: Path, *, pid: int, port: int, url: str) -> None:
    session_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"pid": pid, "port": port, "url": url}
    session_path.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(session_path, 0o600)


def _remove_session_file(session_path: Path, *, pid: int) -> None:
    if not session_path.exists():
        return
    try:
        data = json.loads(session_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        data = None
    if isinstance(data, dict) and data.get("pid") != pid:
        return
    try:
        session_path.unlink()
    except OSError:
        pass


async def _start_ui_server_with_fallback(
    *,
    runner: AdbRunner,
    host: str,
    requested_port: int | None,
    logs_dir: Path,
    include_sensitive: bool,
    telemetry_interval: float,
    candidate_ports: tuple[int, ...] = (8765, 8766, 8767, 8768, 8769, 8770, 0),
):
    from redmi_ai.web.server import SaludMovilServer

    ports = (requested_port,) if requested_port is not None else candidate_ports
    last_err: OSError | None = None
    for port_try in ports:
        server = SaludMovilServer(
            runner=runner,
            host=host,
            port=port_try,
            logs_dir=logs_dir,
            include_sensitive=include_sensitive,
            telemetry_interval=telemetry_interval,
        )
        try:
            await server.start()
            return server
        except OSError as exc:
            await server.stop()
            if exc.errno == errno.EADDRINUSE:
                last_err = exc
                continue
            raise
    assert last_err is not None
    raise last_err


def _handle_ui(
    runner: AdbRunner,
    args: argparse.Namespace,
    *,
    requested_serial: str | None,
    as_json: bool,
    include_sensitive: bool,
) -> int:
    del requested_serial, as_json

    if args.host != "127.0.0.1":
        raise ValueError(
            f"SaludMovil solo puede escuchar en '127.0.0.1' por seguridad (recibido: {args.host!r})."
        )
    if args.port is not None and (
        isinstance(args.port, bool) or args.port < 0 or args.port > 65535
    ):
        raise ValueError(f"Puerto inválido: {args.port!r}")
    interval = _validate_positive_number(args.interval, "interval")

    async def _serve() -> int:
        try:
            server = await _start_ui_server_with_fallback(
                runner=runner,
                host=args.host,
                requested_port=args.port,
                logs_dir=args.logs_dir,
                include_sensitive=include_sensitive,
                telemetry_interval=interval,
            )
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE and args.port is not None:
                print(
                    f"El puerto {args.port} ya está en uso en 127.0.0.1. "
                    "Ejecuta sin '--port' o usa '--port 0' para elegir un puerto libre automáticamente.",
                    file=sys.stderr,
                )
                return 1
            raise

        session_path = _default_session_path()
        pid = os.getpid()
        _write_session_file(session_path, pid=pid, port=server.port, url=server.url)
        if args.port is None and server.port != 8765:
            print(
                f"Aviso: el puerto 8765 está ocupado; iniciando en el puerto libre {server.port}."
            )
        print(f"SaludMovil Cockpit iniciado en: {server.url}")
        print("Presiona Ctrl+C para detener el servidor local.")
        if not args.no_browser:
            webbrowser.open(server.url)
        try:
            await asyncio.Future()
        finally:
            _remove_session_file(session_path, pid=pid)
            await server.stop()
        return 0

    return asyncio.run(_serve())


_COMMAND_HANDLERS: dict[str, Callable[..., int]] = {
    "status": _handle_status,
    "inspect": _handle_inspect,
    "apps": _handle_apps,
    "permissions": _handle_permissions,
    "storage": _handle_storage,
    "processes": _handle_processes,
    "ads": _handle_ads,
    "report": _handle_report,
    "app": _handle_app,
    "permission": _handle_permission,
    "ui": _handle_ui,
}


def main(
    argv: list[str] | None = None,
    runner: AdbRunner | None = None,
    *,
    prog: str = "redmi-ai",
) -> int:
    """CLI entrypoint for `redmi-ai`, `saludmovil`, and `python3 -m redmi_ai`."""
    parser = _build_parser(prog=prog)
    args = parser.parse_args(argv)

    command = getattr(args, "command", None)
    if not command:
        parser.print_help(sys.stderr)
        return 2

    requested_serial: str | None = getattr(args, "serial", None)
    as_json = bool(getattr(args, "json", False))
    include_sensitive = bool(getattr(args, "include_sensitive", False))

    active_runner: AdbRunner = runner if runner is not None else SubprocessAdbRunner()
    handler = _COMMAND_HANDLERS[command]

    try:
        return handler(
            active_runner,
            args,
            requested_serial=requested_serial,
            as_json=as_json,
            include_sensitive=include_sensitive,
        )
    except AdbError as exc:
        msg = sanitize_string(
            exc.message,
            include_sensitive=include_sensitive,
            raw_serial=requested_serial or "",
        )
        hint = sanitize_string(
            exc.hint,
            include_sensitive=include_sensitive,
            raw_serial=requested_serial or "",
        )
        print(f"Error ADB [{exc.code}]: {msg}", file=sys.stderr)
        if hint:
            print(f"Sugerencia: {hint}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error de parámetro: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error de archivo o sistema: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nOperación interrumpida por el usuario.", file=sys.stderr)
        return 130
