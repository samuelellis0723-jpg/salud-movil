"""Real POSIX PTY session manager for SaludMovil integrated terminal."""

from __future__ import annotations

import fcntl
import os
import pty
import shutil
import signal
import struct
import subprocess
import termios
from pathlib import Path
from typing import Any, Callable

TERMINAL_PRESETS: tuple[dict[str, str], ...] = (
    {"id": "bash", "label": "Bash", "bin": "bash"},
    {"id": "opencode", "label": "Opencode", "bin": "opencode"},
    {"id": "codex", "label": "Codex", "bin": "codex"},
    {"id": "claude", "label": "Claude", "bin": "claude"},
    {"id": "agy", "label": "agy", "bin": "agy"},
)


def list_terminal_presets(
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[dict[str, Any]]:
    """Return supported terminal presets and whether each CLI binary exists on PATH."""
    results: list[dict[str, Any]] = []
    for item in TERMINAL_PRESETS:
        resolved = which_fn(item["bin"])
        results.append(
            {
                "id": item["id"],
                "label": item["label"],
                "bin": item["bin"],
                "available": bool(resolved),
                "path": resolved,
            }
        )
    return results


def _resolve_preset_command(
    preset: str,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[str]:
    norm = preset.strip().lower()
    for item in TERMINAL_PRESETS:
        if item["id"] == norm:
            resolved = which_fn(item["bin"])
            if not resolved:
                raise FileNotFoundError(
                    f"No se encontró '{item['bin']}' en el PATH del sistema."
                )
            if norm == "bash":
                return [resolved, "-l"]
            return [resolved]
    raise ValueError(f"Preset de terminal no soportado: {preset!r}")


class PtySession:
    """Manages a single interactive POSIX PTY child process."""

    def __init__(self, master_fd: int, proc: subprocess.Popen[bytes]) -> None:
        self.master_fd = master_fd
        self.proc = proc
        self._closed = False
        os.set_blocking(self.master_fd, False)

    @classmethod
    def spawn(
        cls,
        *,
        preset: str = "bash",
        serial: str | None = None,
        cwd: Path | None = None,
        cols: int = 100,
        rows: int = 28,
        which_fn: Callable[[str], str | None] = shutil.which,
        command_override: list[str] | None = None,
    ) -> PtySession:
        argv = command_override or _resolve_preset_command(preset, which_fn=which_fn)
        master_fd, slave_fd = pty.openpty()

        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"
        if serial:
            env["ANDROID_SERIAL"] = serial
        else:
            env.pop("ANDROID_SERIAL", None)

        slave_closed = False
        try:
            winsize = struct.pack("HHHH", max(4, rows), max(20, cols), 0, 0)
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
            proc = subprocess.Popen(
                argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(cwd) if cwd is not None else None,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_closed = True
        except Exception:
            os.close(master_fd)
            if not slave_closed:
                os.close(slave_fd)
            raise

        return cls(master_fd=master_fd, proc=proc)

    def is_alive(self) -> bool:
        return not self._closed and self.proc.poll() is None

    def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        view = memoryview(data)
        offset = 0
        attempts = 0
        while offset < len(view) and not self._closed and attempts < 50:
            try:
                written = os.write(self.master_fd, view[offset:])
                if written <= 0:
                    break
                offset += written
            except BlockingIOError:
                attempts += 1
                import time
                time.sleep(0.005)
            except OSError:
                break

    def read_nonblocking(self, size: int = 8192) -> bytes | None:
        """Read available PTY output; return b'' if would block, or None on EOF/EIO."""
        if self._closed:
            return None
        try:
            chunk = os.read(self.master_fd, size)
            return None if chunk == b"" else chunk
        except BlockingIOError:
            return b""
        except OSError:
            return None

    def resize(self, cols: int, rows: int) -> None:
        if self._closed:
            return
        winsize = struct.pack(
            "HHHH",
            max(4, min(rows, 500)),
            max(20, min(cols, 500)),
            0,
            0,
        )
        fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except OSError:
                try:
                    self.proc.terminate()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except OSError:
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
                try:
                    self.proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
        try:
            os.close(self.master_fd)
        except OSError:
            pass
