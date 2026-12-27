"""Secure local 127.0.0.1 HTTP + RFC 6455 WebSocket server for SaludMovil v1."""

from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import hashlib
import hmac
import json
import mimetypes
import secrets
import shutil
import tempfile
import urllib.parse
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from redmi_ai.android.adb import AdbDevice, AdbError, AdbRunner, SubprocessAdbRunner
from redmi_ai.android.ads import _sample_foreground_component
from redmi_ai.android.fastboot import FastbootRunner, NullFastbootRunner, SubprocessFastbootRunner
from redmi_ai.android.telemetry import (
    collect_live_telemetry,
    open_hyperos_memory_extension,
)
from redmi_ai.android.usb_discovery import discover_all_devices
from redmi_ai.commands.analyses import (
    delete_saved_analysis,
    list_saved_analyses,
    load_saved_analysis,
    run_and_save_analysis,
)
from redmi_ai.commands.extras import (
    build_optimizer_snapshot,
    execute_confirmed_web_action,
    execute_rollback,
    install_apk,
    launch_scrcpy,
    preview_web_action,
    read_audit_history,
    resolve_github_release_apk,
    switch_to_wifi_adb,
)
from redmi_ai.commands.inspection import (
    run_full_inspection,
    sanitize_payload,
    sanitize_string,
)
from redmi_ai.commands.live_monitor import collect_live_monitor
from redmi_ai.commands.optimization import (
    build_optimization_suggestions,
    collect_optimization_suggestions,
    execute_batch_web_actions,
)
from redmi_ai.commands.os_flasher import (
    check_expert_gate,
    collect_os_compatibility,
    execute_os_flash_action,
    execute_os_reboot,
    verify_file_sha256,
)
from redmi_ai.security.audit import AuditLogger
from redmi_ai.security.sanitizer import sanitize_serial
from redmi_ai.web.pty_manager import PtySession, list_terminal_presets
from redmi_ai.web.ws import WebSocketConnection, compute_accept_key

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_HTTP_STATUS_TEXT = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
}
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
    "Cache-Control": "no-store",
}


class SaludMovilServer:
    """Pure stdlib asyncio HTTP + WebSocket server bound exclusively to 127.0.0.1."""

    def __init__(
        self,
        runner: AdbRunner | None = None,
        *,
        fastboot_runner: FastbootRunner | None = None,
        lsusb_fn: Callable[[], str] | None = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        token: str | None = None,
        logs_dir: Path = Path("logs"),
        reports_dir: Path = Path("reports"),
        include_sensitive: bool = False,
        telemetry_interval: float = 3.0,
        cwd: Path | None = None,
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError(
                f"SaludMovil solo puede escuchar en '127.0.0.1' por seguridad (recibido: {host!r})."
            )
        self.host = host
        self.port = port
        self.token = token or secrets.token_urlsafe(32)
        self.runner: AdbRunner = runner or SubprocessAdbRunner()
        is_custom_runner = runner is not None and not isinstance(runner, SubprocessAdbRunner)
        if fastboot_runner is not None:
            self.fastboot_runner: FastbootRunner = fastboot_runner
        elif is_custom_runner:
            self.fastboot_runner = NullFastbootRunner()
        else:
            self.fastboot_runner = SubprocessFastbootRunner()
        if lsusb_fn is not None:
            self.lsusb_fn: Callable[[], str] | None = lsusb_fn
        elif is_custom_runner:
            self.lsusb_fn = lambda: ""
        else:
            self.lsusb_fn = None

        self.logs_dir = Path(logs_dir)
        self.reports_dir = Path(reports_dir)
        self.audit = AuditLogger(self.logs_dir)
        self.include_sensitive = include_sensitive
        self.telemetry_interval = max(0.05, float(telemetry_interval))
        self.cwd = cwd or Path.cwd()
        self.expert_mode: bool = False
        self._verified_os_files: dict[str, dict[str, Any]] = {}

        self._server: asyncio.AbstractServer | None = None
        self._id_to_serial: dict[str, str] = {}
        self._serial_to_id: dict[str, str] = {}
        self._active_ptys: set[PtySession] = set()
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/?token={self.token}"

    def _allowed_origins(self) -> set[str]:
        return {
            f"http://127.0.0.1:{self.port}",
            f"http://localhost:{self.port}",
        }

    def _device_id_for_serial(self, serial: str) -> str:
        if serial in self._serial_to_id:
            return self._serial_to_id[serial]
        digest = hashlib.sha256(f"{self.token}:{serial}".encode("utf-8")).hexdigest()[:8]
        dev_id = f"dev_{digest}"
        self._serial_to_id[serial] = dev_id
        self._id_to_serial[dev_id] = serial
        return dev_id

    def _public_device_record(self, dev: AdbDevice) -> dict[str, Any]:
        dev_id = self._device_id_for_serial(dev.serial)
        return {
            "device_id": dev_id,
            "serial": sanitize_serial(dev.serial, include_sensitive=self.include_sensitive),
            "state": dev.state,
            "model": dev.model,
        }

    def _discover_devices(self) -> dict[str, Any]:
        return discover_all_devices(
            self.runner,
            self.fastboot_runner,
            lsusb_fn=self.lsusb_fn,
            include_sensitive=self.include_sensitive,
            id_for_key_fn=self._device_id_for_serial,
        )

    def _resolve_os_target(self, device_id: str | None) -> tuple[str | None, str | None]:
        """Resolve an ADB or Fastboot serial and transport for OS Flasher endpoints."""
        self._discover_devices()
        if device_id and device_id in self._id_to_serial:
            raw_key = self._id_to_serial[device_id]
            if raw_key.startswith("fastboot:"):
                return raw_key[len("fastboot:"):], "fastboot"
            if not raw_key.startswith("usb:"):
                return raw_key, "adb"
        return None, None

    def _resolve_target_serial(self, device_id: str | None) -> tuple[str, str]:
        devices = self.runner.list_devices()
        for dev in devices:
            self._device_id_for_serial(dev.serial)
        if device_id and device_id in self._id_to_serial:
            raw_serial = self._id_to_serial[device_id]
            resolved = self.runner.resolve_serial(raw_serial)
            return resolved, device_id
        resolved = self.runner.resolve_serial(None)
        return resolved, self._device_id_for_serial(resolved)

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            reuse_address=True,
        )
        if self._server.sockets:
            self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        tasks = list(self._bg_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        loop = asyncio.get_running_loop()
        ptys = list(self._active_ptys)
        self._active_ptys.clear()
        for pty_sess in ptys:
            with contextlib.suppress(Exception):
                loop.remove_reader(pty_sess.master_fd)
            await asyncio.to_thread(pty_sess.close)
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _check_token(self, value: str | None) -> bool:
        if not isinstance(value, str) or not value:
            return False
        return hmac.compare_digest(value, self.token)

    def _extract_cookie_token(self, cookie_header: str | None) -> str | None:
        if not cookie_header:
            return None
        for part in cookie_header.split(";"):
            name, _, val = part.strip().partition("=")
            if name == "saludmovil_session":
                return val
        return None

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        reason = _HTTP_STATUS_TEXT.get(status, "OK")
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "Connection": "close",
            **_SECURITY_HEADERS,
        }
        if extra_headers:
            headers.update(extra_headers)
        lines = [f"HTTP/1.1 {status} {reason}"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        writer.write(raw)
        await writer.drain()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, Any],
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        await self._send_http(writer, status, body, content_type="application/json; charset=utf-8")

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            writer.close()
            return

        head_text = raw_head.decode("latin-1", errors="replace")
        lines = head_text.split("\r\n")
        if not lines or not lines[0]:
            writer.close()
            return

        parts = lines[0].split(" ")
        if len(parts) < 2:
            await self._send_json(writer, 400, {"error": "Solicitud HTTP malformada."})
            writer.close()
            return

        method, raw_target = parts[0].upper(), parts[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed_url = urllib.parse.urlparse(raw_target)
        path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query)

        if headers.get("upgrade", "").lower() == "websocket" and path.startswith("/ws/"):
            await self._handle_websocket_upgrade(reader, writer, path, headers)
            return

        try:
            body_bytes = b""
            raw_cl = headers.get("content-length")
            content_len = int(raw_cl) if raw_cl is not None else 0
            if content_len < 0:
                await self._send_json(writer, 400, {"error": "Content-Length inválido."})
                writer.close()
                return
            if content_len > 310 * 1024 * 1024:
                await self._send_json(writer, 413, {"error": "Cuerpo demasiado grande."})
                writer.close()
                return
            if content_len > 0:
                body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=60.0)

            await self._dispatch_http(writer, method, path, query, headers, body_bytes)
        except ValueError:
            await self._send_json(writer, 400, {"error": "Cabecera HTTP inválida."})
        except Exception as exc:
            await self._send_json(
                writer,
                500,
                {
                    "error": sanitize_string(
                        f"Error interno: {exc}", include_sensitive=self.include_sensitive
                    )
                },
            )
        finally:
            if not writer.is_closing():
                writer.close()

    async def _dispatch_http(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> None:
        if path == "/api/health" and method == "GET":
            await self._send_json(writer, 200, {"status": "ok", "service": "saludmovil"})
            return

        if path == "/" and method == "GET":
            q_token = (query.get("token") or [None])[0]
            c_token = self._extract_cookie_token(headers.get("cookie"))
            if not (self._check_token(q_token) or self._check_token(c_token)):
                await self._send_http(
                    writer,
                    401,
                    b"<h1>401 No autorizado</h1><p>Inicia SaludMovil desde la CLI para obtener la URL con token.</p>",
                    content_type="text/html; charset=utf-8",
                )
                return
            index_file = _STATIC_DIR / "index.html"
            if not index_file.is_file():
                await self._send_json(writer, 404, {"error": "UI estática no encontrada."})
                return
            html = index_file.read_text(encoding="utf-8").replace(
                "__SALUDMOVIL_TOKEN__", self.token
            )
            await self._send_http(
                writer,
                200,
                html.encode("utf-8"),
                content_type="text/html; charset=utf-8",
                extra_headers={
                    "Set-Cookie": f"saludmovil_session={self.token}; Path=/; SameSite=Strict; HttpOnly"
                },
            )
            return

        if path.startswith("/static/") and method == "GET":
            rel = path[len("/static/"):]
            candidate = (_STATIC_DIR / rel).resolve()
            if _STATIC_DIR.resolve() not in candidate.parents or not candidate.is_file():
                await self._send_json(writer, 404, {"error": "Archivo estático no encontrado."})
                return
            ctype, _ = mimetypes.guess_type(str(candidate))
            await self._send_http(
                writer,
                200,
                candidate.read_bytes(),
                content_type=ctype or "application/octet-stream",
            )
            return

        if path.startswith("/api/"):
            req_token = headers.get("x-saludmovil-token")
            if not self._check_token(req_token):
                await self._send_json(writer, 401, {"error": "Token de sesión inválido o ausente."})
                return
            if method in {"POST", "DELETE"}:
                origin = headers.get("origin")
                if origin and origin not in self._allowed_origins():
                    await self._send_json(writer, 403, {"error": "Origen no permitido (CSRF bloqueado)."})
                    return
            await self._handle_api(writer, method, path, query, headers, body_bytes)
            return

        await self._send_json(writer, 404, {"error": f"Ruta no encontrada: {path}"})

    async def _handle_api(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> None:
        is_binary_apk = (
            path == "/api/install"
            and method == "POST"
            and headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/octet-stream"
        )
        payload: dict[str, Any] = {}
        if body_bytes and not is_binary_apk:
            try:
                decoded = await asyncio.to_thread(lambda: json.loads(body_bytes.decode("utf-8")))
                if not isinstance(decoded, dict):
                    await self._send_json(writer, 400, {"error": "El cuerpo JSON debe ser un objeto."})
                    return
                payload = decoded
            except (UnicodeDecodeError, json.JSONDecodeError):
                await self._send_json(writer, 400, {"error": "JSON inválido."})
                return

        device_id = payload.get("device_id") or (query.get("device_id") or [None])[0]

        try:
            if path == "/api/devices" and method == "GET":
                discovery = await asyncio.to_thread(self._discover_devices)
                await self._send_json(writer, 200, discovery)
                return

            if path == "/api/terminal/presets" and method == "GET":
                await self._send_json(writer, 200, {"presets": list_terminal_presets()})
                return

            if path == "/api/history" and method == "GET":
                history = await asyncio.to_thread(
                    read_audit_history,
                    self.audit,
                    100,
                    include_sensitive=self.include_sensitive,
                )
                await self._send_json(writer, 200, {"history": history})
                return

            if path == "/api/actions/preview" and method == "POST":
                res = preview_web_action(
                    str(payload.get("action") or ""),
                    str(payload.get("package") or ""),
                    permission=payload.get("permission"),
                    reason=str(payload.get("reason") or ""),
                    is_system=payload.get("is_system"),
                )
                await self._send_json(writer, 200, res)
                return

            if path == "/api/inspect" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                inspection = await asyncio.to_thread(
                    run_full_inspection, self.runner, serial, include_sensitive=self.include_sensitive
                )
                telemetry = await asyncio.to_thread(collect_live_telemetry, self.runner, serial)
                safe_telemetry = sanitize_payload(
                    asdict(telemetry), include_sensitive=self.include_sensitive, raw_serial=serial
                )
                optimizer = await asyncio.to_thread(
                    build_optimizer_snapshot,
                    self.runner,
                    serial,
                    include_sensitive=self.include_sensitive,
                    inspection_data=inspection,
                )
                suggestions = build_optimization_suggestions(
                    inspection, optimizer_data=optimizer
                )
                await self._send_json(
                    writer,
                    200,
                    {
                        "device_id": resolved_id,
                        "inspection": inspection,
                        "telemetry": safe_telemetry,
                        "optimizer": optimizer,
                        "suggestions": suggestions,
                    },
                )
                return

            if path == "/api/optimizer/suggestions" and method == "GET":
                req_serial = (query.get("serial") or [None])[0]
                target_ref = device_id or req_serial
                serial, resolved_id = await asyncio.to_thread(
                    self._resolve_target_serial, target_ref
                )
                data = await asyncio.to_thread(
                    collect_optimization_suggestions,
                    self.runner,
                    serial,
                    include_sensitive=self.include_sensitive,
                )
                data["device_id"] = resolved_id
                await self._send_json(writer, 200, data)
                return

            if path == "/api/live-monitor" and method == "GET":
                req_serial = (query.get("serial") or [None])[0]
                target_ref = device_id or req_serial
                raw_limit = (query.get("limit") or ["100"])[0]
                try:
                    limit_val = int(raw_limit)
                except ValueError:
                    raise ValueError(f"limit inválido: {raw_limit!r}")
                serial, resolved_id = await asyncio.to_thread(
                    self._resolve_target_serial, target_ref
                )
                data = await asyncio.to_thread(
                    collect_live_monitor,
                    self.runner,
                    serial,
                    limit=limit_val,
                    include_sensitive=self.include_sensitive,
                )
                data["device_id"] = resolved_id
                await self._send_json(writer, 200, data)
                return

            if path == "/api/actions/batch" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                res = await asyncio.to_thread(
                    execute_batch_web_actions,
                    self.runner,
                    serial,
                    payload.get("actions") or [],
                    confirmed=bool(payload.get("confirmed") is True),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/analyses/run" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                record = await asyncio.to_thread(
                    run_and_save_analysis,
                    self.runner,
                    serial,
                    reports_dir=self.reports_dir,
                    include_sensitive=self.include_sensitive,
                )
                record["device_id"] = resolved_id
                await self._send_json(writer, 200, {"analysis": record})
                return

            if path == "/api/analyses" and method == "GET":
                analyses = await asyncio.to_thread(list_saved_analyses, self.reports_dir)
                await self._send_json(writer, 200, {"analyses": analyses})
                return

            if path.startswith("/api/analyses/"):
                analysis_id = path[len("/api/analyses/"):]
                if method == "GET":
                    record = await asyncio.to_thread(
                        load_saved_analysis, self.reports_dir, analysis_id
                    )
                    if record is None:
                        await self._send_json(writer, 404, {"error": "Análisis no encontrado."})
                        return
                    await self._send_json(writer, 200, {"analysis": record})
                    return
                if method == "DELETE":
                    deleted = await asyncio.to_thread(
                        delete_saved_analysis, self.reports_dir, analysis_id
                    )
                    if not deleted:
                        await self._send_json(writer, 404, {"error": "Análisis no encontrado."})
                        return
                    await self._send_json(writer, 200, {"deleted": True, "id": analysis_id})
                    return

            if path == "/api/telemetry" and method == "GET":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                telemetry = await asyncio.to_thread(collect_live_telemetry, self.runner, serial)
                safe_telemetry = sanitize_payload(
                    asdict(telemetry), include_sensitive=self.include_sensitive, raw_serial=serial
                )
                await self._send_json(
                    writer,
                    200,
                    {
                        "device_id": resolved_id,
                        "serial": sanitize_serial(serial, include_sensitive=self.include_sensitive),
                        "telemetry": safe_telemetry,
                    },
                )
                return

            if path == "/api/optimizer" and method == "GET":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                optimizer = await asyncio.to_thread(
                    build_optimizer_snapshot, self.runner, serial, include_sensitive=self.include_sensitive
                )
                await self._send_json(writer, 200, {"device_id": resolved_id, "optimizer": optimizer})
                return

            if path == "/api/actions/execute" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                res = await asyncio.to_thread(
                    execute_confirmed_web_action,
                    self.runner,
                    serial,
                    str(payload.get("action") or ""),
                    str(payload.get("package") or ""),
                    permission=payload.get("permission"),
                    reason=str(payload.get("reason") or ""),
                    confirmed=bool(payload.get("confirmed") is True),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/rollback" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                res = await asyncio.to_thread(
                    execute_rollback,
                    self.runner,
                    serial,
                    str(payload.get("rollback_command") or ""),
                    reason=str(payload.get("reason") or "Reversión desde SaludMovil"),
                    confirmed=bool(payload.get("confirmed") is True),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/install" and method == "POST":
                if is_binary_apk:
                    serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                    confirmed = headers.get("x-saludmovil-confirmed", "").lower() == "true"
                    if len(body_bytes) > 300 * 1024 * 1024:
                        await self._send_json(writer, 413, {"error": "El APK excede el tamaño máximo permitido (300 MB)."})
                        return
                    temp_dir = Path(tempfile.mkdtemp(prefix="saludmovil_upload_"))
                    try:
                        raw_name = urllib.parse.unquote(headers.get("x-apk-filename") or "upload.apk")
                        safe_name = Path(raw_name).name
                        if not safe_name.lower().endswith(".apk"):
                            safe_name += ".apk"
                        apk_file = temp_dir / safe_name
                        await asyncio.to_thread(apk_file.write_bytes, body_bytes)
                        res = await asyncio.to_thread(
                            install_apk,
                            self.runner,
                            serial,
                            local_path=apk_file,
                            confirmed=confirmed,
                            audit=self.audit,
                            include_sensitive=self.include_sensitive,
                        )
                    finally:
                        shutil.rmtree(temp_dir, ignore_errors=True)
                    res["device_id"] = resolved_id
                    await self._send_json(writer, 200, res)
                    return

                mode = str(payload.get("mode") or "execute")
                github_url = payload.get("github_url")
                if mode == "preview":
                    if github_url:
                        info = await asyncio.to_thread(resolve_github_release_apk, str(github_url))
                        await self._send_json(writer, 200, {"status": "preview", "source": "github", **info})
                        return
                    filename = Path(str(payload.get("filename") or "app.apk")).name
                    await self._send_json(
                        writer,
                        200,
                        {"status": "preview", "source": "local", "filename": filename},
                    )
                    return

                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                confirmed = bool(payload.get("confirmed") is True)
                if github_url:
                    res = await asyncio.to_thread(
                        install_apk,
                        self.runner,
                        serial,
                        github_url=str(github_url),
                        confirmed=confirmed,
                        audit=self.audit,
                        include_sensitive=self.include_sensitive,
                    )
                else:
                    raw_b64 = payload.get("apk_base64")
                    if raw_b64:
                        temp_dir = Path(tempfile.mkdtemp(prefix="saludmovil_upload_"))
                        try:
                            safe_name = Path(str(payload.get("filename") or "upload.apk")).name
                            if not safe_name.lower().endswith(".apk"):
                                safe_name += ".apk"
                            apk_file = temp_dir / safe_name
                            decoded_apk = await asyncio.to_thread(
                                base64.b64decode, str(raw_b64), None, True
                            )
                            if len(decoded_apk) > 300 * 1024 * 1024:
                                await self._send_json(writer, 413, {"error": "El APK excede el tamaño máximo permitido (300 MB)."})
                                return
                            await asyncio.to_thread(apk_file.write_bytes, decoded_apk)
                            res = await asyncio.to_thread(
                                install_apk,
                                self.runner,
                                serial,
                                local_path=apk_file,
                                confirmed=confirmed,
                                audit=self.audit,
                                include_sensitive=self.include_sensitive,
                            )
                        finally:
                            shutil.rmtree(temp_dir, ignore_errors=True)
                    else:
                        await self._send_json(writer, 400, {"error": "Indica un archivo .apk o URL de GitHub."})
                        return
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/wifi" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                port_val = int(payload.get("port") or 5555)
                res = await asyncio.to_thread(
                    switch_to_wifi_adb,
                    self.runner,
                    serial,
                    port=port_val,
                    ip_override=payload.get("ip"),
                    confirmed=bool(payload.get("confirmed") is True),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/scrcpy" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                res = await asyncio.to_thread(
                    launch_scrcpy, serial, include_sensitive=self.include_sensitive
                )
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/hyperos/memory-extension" and method == "POST":
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, device_id)
                res = await asyncio.to_thread(open_hyperos_memory_extension, self.runner, serial)
                res["device_id"] = resolved_id
                await self._send_json(writer, 200, res)
                return

            if path == "/api/expert/status" and method == "GET":
                await self._send_json(writer, 200, {"expert_mode": self.expert_mode})
                return

            if path == "/api/expert/toggle" and method == "POST":
                enabled = bool(payload.get("enabled") is True)
                if enabled and payload.get("confirmed") is not True:
                    await self._send_json(
                        writer,
                        403,
                        {"error": "Se requiere confirmación explícita del usuario para activar Modo Experto."},
                    )
                    return
                self.expert_mode = enabled
                self.audit.record(
                    event_type="expert_mode_toggle",
                    target="saludmovil:expert_mode",
                    command=f"expert_mode={'on' if enabled else 'off'}",
                    status="executed",
                    previous_state={"expert_mode": enabled},
                    rollback_command=None,
                )
                await self._send_json(writer, 200, {"expert_mode": self.expert_mode})
                return

            if path == "/api/os/compatibility" and method == "GET":
                if not self.expert_mode:
                    await self._send_json(
                        writer,
                        403,
                        {"error": "Modo Experto está desactivado. Actívalo en Ajustes para acceder a Cambio de OS."},
                    )
                    return
                target_serial, target_transport = await asyncio.to_thread(
                    self._resolve_os_target, device_id
                )
                compat = await asyncio.to_thread(
                    collect_os_compatibility,
                    self.runner,
                    self.fastboot_runner,
                    serial=target_serial,
                    transport=target_transport,
                    include_sensitive=self.include_sensitive,
                )
                await self._send_json(writer, 200, compat)
                return

            if path == "/api/os/verify-sha256" and method == "POST":
                if not self.expert_mode:
                    await self._send_json(
                        writer,
                        403,
                        {"error": "Modo Experto está desactivado. Actívalo en Ajustes."},
                    )
                    return
                res = await asyncio.to_thread(
                    verify_file_sha256,
                    Path(str(payload.get("file_path") or "")),
                    str(payload.get("expected_sha256") or ""),
                )
                if res.get("verified"):
                    self._verified_os_files[res["resolved_path"]] = res
                await self._send_json(writer, 200, res)
                return

            if path == "/api/os/reboot" and method == "POST":
                target_serial, target_transport = await asyncio.to_thread(
                    self._resolve_os_target, device_id
                )
                compat = await asyncio.to_thread(
                    collect_os_compatibility,
                    self.runner,
                    self.fastboot_runner,
                    serial=target_serial,
                    transport=target_transport,
                    include_sensitive=self.include_sensitive,
                )
                ok, gate_msg = check_expert_gate(
                    expert_mode=self.expert_mode,
                    confirmed=bool(payload.get("confirmed") is True),
                    typed_codename=str(payload.get("codename") or ""),
                    actual_codename=str(compat.get("codename") or ""),
                )
                if not ok:
                    self.audit.record(
                        event_type="os_reboot",
                        target=str(compat.get("codename") or "unknown"),
                        command=f"reboot {payload.get('target_mode') or ''}",
                        status="blocked_by_policy",
                        previous_state={"policy_reason": gate_msg},
                        rollback_command=None,
                    )
                    await self._send_json(writer, 403, {"status": "blocked_by_policy", "error": gate_msg})
                    return
                res = await asyncio.to_thread(
                    execute_os_reboot,
                    self.runner,
                    self.fastboot_runner,
                    target_mode=str(payload.get("target_mode") or ""),
                    serial=target_serial or "",
                    transport=str(compat.get("transport") or "adb"),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                await self._send_json(writer, 200, res)
                return

            if path == "/api/os/flash" and method == "POST":
                target_serial, target_transport = await asyncio.to_thread(
                    self._resolve_os_target, device_id
                )
                compat = await asyncio.to_thread(
                    collect_os_compatibility,
                    self.runner,
                    self.fastboot_runner,
                    serial=target_serial,
                    transport=target_transport,
                    include_sensitive=self.include_sensitive,
                )
                ok, gate_msg = check_expert_gate(
                    expert_mode=self.expert_mode,
                    confirmed=bool(payload.get("confirmed") is True),
                    typed_codename=str(payload.get("codename") or ""),
                    actual_codename=str(compat.get("codename") or ""),
                )
                if not ok:
                    self.audit.record(
                        event_type="os_flash",
                        target=str(compat.get("codename") or "unknown"),
                        command=str(payload.get("action") or ""),
                        status="blocked_by_policy",
                        previous_state={"policy_reason": gate_msg},
                        rollback_command=None,
                    )
                    await self._send_json(writer, 403, {"status": "blocked_by_policy", "error": gate_msg})
                    return
                raw_fp = payload.get("file_path")
                fp = Path(str(raw_fp)) if raw_fp else None
                res = await asyncio.to_thread(
                    execute_os_flash_action,
                    self.runner,
                    self.fastboot_runner,
                    action=str(payload.get("action") or ""),
                    serial=target_serial or "",
                    file_path=fp,
                    expected_sha256=payload.get("expected_sha256"),
                    acknowledge_wipe=bool(payload.get("acknowledge_wipe") is True),
                    audit=self.audit,
                    include_sensitive=self.include_sensitive,
                )
                await self._send_json(writer, 200, res)
                return

            await self._send_json(writer, 404, {"error": f"Endpoint no encontrado: {path}"})
        except AdbError as exc:
            await self._send_json(
                writer,
                400,
                {
                    "error": sanitize_string(str(exc), include_sensitive=self.include_sensitive),
                    "code": exc.code,
                    "hint": sanitize_string(exc.hint, include_sensitive=self.include_sensitive),
                },
            )
        except ValueError as exc:
            await self._send_json(writer, 400, {"error": str(exc)})

    async def _handle_websocket_upgrade(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        path: str,
        headers: dict[str, str],
    ) -> None:
        origin = headers.get("origin")
        ws_key = headers.get("sec-websocket-key")
        if not origin or origin not in self._allowed_origins() or not ws_key:
            await self._send_json(writer, 403, {"error": "Origen WebSocket no permitido."})
            writer.close()
            return

        accept = compute_accept_key(ws_key)
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        writer.write(resp)
        await writer.drain()

        ws = WebSocketConnection(reader, writer)
        try:
            raw_auth = await ws.recv_text(timeout=5.0)
            if not raw_auth:
                await ws.send_close(4401, "Auth required")
                return
            auth_msg = json.loads(raw_auth)
            if not isinstance(auth_msg, dict) or auth_msg.get("type") != "auth" or not self._check_token(auth_msg.get("token")):
                await ws.send_close(4401, "Unauthorized")
                return
            await ws.send_json({"type": "auth_ok"})

            if path == "/ws/telemetry":
                await self._ws_telemetry_loop(ws, auth_msg.get("device_id"))
            elif path == "/ws/ads-watch":
                await self._ws_ads_watch_loop(ws, auth_msg.get("device_id"))
            elif path == "/ws/terminal":
                await self._ws_terminal_loop(ws)
            elif path == "/ws/os-flash":
                await self._ws_os_flash_loop(ws)
            else:
                await ws.send_close(1008, "Unknown WebSocket endpoint")
        except (asyncio.TimeoutError, json.JSONDecodeError, ValueError, TypeError, OSError):
            await ws.send_close(4401, "Session ended")
        finally:
            if not writer.is_closing():
                writer.close()

    async def _ws_telemetry_loop(
        self, ws: WebSocketConnection, initial_device_id: str | None
    ) -> None:
        selected_id = initial_device_id
        last_device_ids: tuple[str, ...] | None = None
        interval_seconds = float(self.telemetry_interval)

        async def _recv_control() -> None:
            nonlocal selected_id, interval_seconds
            while not ws.closed:
                msg_raw = await ws.recv_text()
                if msg_raw is None:
                    break
                try:
                    msg = json.loads(msg_raw)
                except json.JSONDecodeError:
                    continue
                msg_type = msg.get("type")
                if msg_type == "select_device":
                    selected_id = msg.get("device_id")
                elif msg_type == "set_interval":
                    raw_seconds = msg.get("seconds")
                    if isinstance(raw_seconds, (int, float)) and not isinstance(raw_seconds, bool):
                        interval_seconds = max(1.0, min(30.0, float(raw_seconds)))

        ctrl_task = asyncio.create_task(_recv_control())
        self._bg_tasks.add(ctrl_task)
        try:
            while not ws.closed and not ctrl_task.done():
                try:
                    discovery = await asyncio.to_thread(self._discover_devices)
                    pub_devices = discovery["devices"]
                    cur_sig = tuple((d["device_id"], d["state"]) for d in pub_devices)
                    if last_device_ids is not None and cur_sig != last_device_ids:
                        await ws.send_json({"type": "devices_changed", "devices": pub_devices})
                    last_device_ids = cur_sig

                    authorized = [
                        d for d in pub_devices if d.get("transport") == "adb" and d.get("state") == "device"
                    ]
                    if authorized:
                        serial, resolved_id = await asyncio.to_thread(
                            self._resolve_target_serial, selected_id
                        )
                        snap = await asyncio.to_thread(collect_live_telemetry, self.runner, serial)
                        safe_snap = sanitize_payload(
                            asdict(snap), include_sensitive=self.include_sensitive, raw_serial=serial
                        )
                        await ws.send_json(
                            {
                                "type": "telemetry",
                                "device_id": resolved_id,
                                "devices": pub_devices,
                                "fastboot_available": discovery["fastboot_available"],
                                "fastboot_hint": discovery["fastboot_hint"],
                                "telemetry": safe_snap,
                            }
                        )
                    else:
                        await ws.send_json(
                            {
                                "type": "devices_status",
                                "devices": pub_devices,
                                "fastboot_available": discovery["fastboot_available"],
                                "fastboot_hint": discovery["fastboot_hint"],
                            }
                        )
                except AdbError as exc:
                    await ws.send_json(
                        {
                            "type": "error",
                            "code": exc.code,
                            "message": sanitize_string(str(exc), include_sensitive=self.include_sensitive),
                        }
                    )
                await asyncio.sleep(interval_seconds)
        finally:
            ctrl_task.cancel()
            self._bg_tasks.discard(ctrl_task)
            with contextlib.suppress(asyncio.CancelledError):
                await ctrl_task

    async def _ws_ads_watch_loop(
        self, ws: WebSocketConnection, initial_device_id: str | None
    ) -> None:
        selected_id = initial_device_id
        stopped = False

        async def _recv_control() -> None:
            nonlocal stopped, selected_id
            while not ws.closed:
                raw = await ws.recv_text()
                if raw is None:
                    stopped = True
                    break
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if msg.get("type") == "stop":
                    stopped = True
                    break
                if msg.get("type") == "select_device":
                    selected_id = msg.get("device_id")

        ctrl_task = asyncio.create_task(_recv_control())
        self._bg_tasks.add(ctrl_task)
        last_pair: tuple[str, str] | None = None
        last_device_id: str | None = None
        try:
            while not ws.closed and not stopped:
                serial, resolved_id = await asyncio.to_thread(self._resolve_target_serial, selected_id)
                if resolved_id != last_device_id:
                    last_device_id = resolved_id
                    last_pair = None
                pair = await asyncio.to_thread(_sample_foreground_component, self.runner, serial)
                if pair is not None and pair != last_pair:
                    last_pair = pair
                    await ws.send_json(
                        {
                            "type": "focus_transition",
                            "device_id": resolved_id,
                            "package": pair[0],
                            "activity": pair[1],
                        }
                    )
                await asyncio.sleep(1.2)
        except AdbError as exc:
            await ws.send_json(
                {
                    "type": "error",
                    "code": exc.code,
                    "message": sanitize_string(str(exc), include_sensitive=self.include_sensitive),
                }
            )
        finally:
            ctrl_task.cancel()
            self._bg_tasks.discard(ctrl_task)
            with contextlib.suppress(asyncio.CancelledError):
                await ctrl_task

    async def _ws_terminal_loop(self, ws: WebSocketConnection) -> None:
        pty_sess: PtySession | None = None
        loop = asyncio.get_running_loop()
        out_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        decoder = codecs.getincrementaldecoder("utf-8")("replace")

        async def _writer_worker() -> None:
            while True:
                item = await out_queue.get()
                if item is None:
                    break
                await ws.send_json(item)

        writer_task = asyncio.create_task(_writer_worker())
        self._bg_tasks.add(writer_task)

        def _cleanup_pty() -> None:
            nonlocal pty_sess
            if pty_sess is None:
                return
            sess = pty_sess
            pty_sess = None
            with contextlib.suppress(Exception):
                loop.remove_reader(sess.master_fd)
            sess.close()
            self._active_ptys.discard(sess)

        def _on_pty_readable() -> None:
            if pty_sess is None:
                return
            chunk = pty_sess.read_nonblocking(8192)
            if chunk is None:
                tail = decoder.decode(b"", final=True)
                if tail:
                    out_queue.put_nowait({"type": "output", "data": tail})
                _cleanup_pty()
                out_queue.put_nowait({"type": "closed"})
                return
            if chunk:
                text = decoder.decode(chunk, final=False)
                if text:
                    out_queue.put_nowait({"type": "output", "data": text})

        try:
            while not ws.closed:
                raw = await ws.recv_text()
                if raw is None:
                    break
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")

                if mtype == "spawn":
                    _cleanup_pty()
                    decoder = codecs.getincrementaldecoder("utf-8")("replace")

                    preset = str(msg.get("preset") or "bash")
                    try:
                        cols = int(msg.get("cols") or 100)
                        rows = int(msg.get("rows") or 28)
                    except (TypeError, ValueError):
                        await ws.send_json({"type": "error", "message": "Dimensiones cols/rows inválidas."})
                        continue
                    req_dev_id = msg.get("device_id")
                    target_serial = self._id_to_serial.get(str(req_dev_id)) if req_dev_id else None
                    try:
                        pty_sess = PtySession.spawn(
                            preset=preset,
                            serial=target_serial,
                            cwd=self.cwd,
                            cols=cols,
                            rows=rows,
                        )
                    except (FileNotFoundError, ValueError, OSError) as exc:
                        await ws.send_json({"type": "error", "message": str(exc)})
                        continue

                    self._active_ptys.add(pty_sess)
                    loop.add_reader(pty_sess.master_fd, _on_pty_readable)
                    await ws.send_json(
                        {
                            "type": "spawned",
                            "preset": preset,
                            "android_serial_set": bool(target_serial),
                            "serial": sanitize_serial(
                                target_serial, include_sensitive=self.include_sensitive
                            )
                            if target_serial
                            else None,
                        }
                    )
                elif mtype == "input" and pty_sess is not None:
                    data = str(msg.get("data") or "").encode("utf-8", errors="replace")
                    await asyncio.to_thread(pty_sess.write, data)
                elif mtype == "resize" and pty_sess is not None:
                    try:
                        cols = int(msg.get("cols") or 100)
                        rows = int(msg.get("rows") or 28)
                    except (TypeError, ValueError):
                        continue
                    pty_sess.resize(cols, rows)
                elif mtype == "close":
                    break
        finally:
            _cleanup_pty()
            out_queue.put_nowait(None)
            self._bg_tasks.discard(writer_task)
            with contextlib.suppress(asyncio.CancelledError):
                await writer_task

    async def _ws_os_flash_loop(self, ws: WebSocketConnection) -> None:
        raw = await ws.recv_text(timeout=15.0)
        if not raw:
            await ws.send_close(1000, "No command")
            return
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            await ws.send_json({"type": "error", "message": "JSON inválido."})
            return
        if not isinstance(msg, dict) or msg.get("type") != "flash":
            await ws.send_json({"type": "error", "message": "Comando WebSocket inválido."})
            return

        dev_id = msg.get("device_id")
        target_serial, target_transport = await asyncio.to_thread(self._resolve_os_target, dev_id)
        compat = await asyncio.to_thread(
            collect_os_compatibility,
            self.runner,
            self.fastboot_runner,
            serial=target_serial,
            transport=target_transport,
            include_sensitive=self.include_sensitive,
        )
        ok, gate_msg = check_expert_gate(
            expert_mode=self.expert_mode,
            confirmed=bool(msg.get("confirmed") is True),
            typed_codename=str(msg.get("codename") or ""),
            actual_codename=str(compat.get("codename") or ""),
        )
        if not ok:
            await ws.send_json({"type": "error", "status": "blocked_by_policy", "message": gate_msg})
            return

        loop = asyncio.get_running_loop()

        def _on_line(line: str) -> None:
            asyncio.run_coroutine_threadsafe(ws.send_json({"type": "output", "line": line}), loop)

        raw_fp = msg.get("file_path")
        fp = Path(str(raw_fp)) if raw_fp else None
        try:
            result = await asyncio.to_thread(
                execute_os_flash_action,
                self.runner,
                self.fastboot_runner,
                action=str(msg.get("action") or ""),
                serial=target_serial or "",
                file_path=fp,
                expected_sha256=msg.get("expected_sha256"),
                acknowledge_wipe=bool(msg.get("acknowledge_wipe") is True),
                audit=self.audit,
                include_sensitive=self.include_sensitive,
                on_line=_on_line,
            )
            await ws.send_json({"type": "done", "result": result})
        except ValueError as exc:
            await ws.send_json({"type": "error", "message": str(exc)})
