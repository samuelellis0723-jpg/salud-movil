"""Inspection of Android storage partitions, top directories, and large files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from redmi_ai.android.adb import AdbResult, AdbRunner, run_optional_shell
from redmi_ai.android.packages import _command_failure_reason
from redmi_ai.security.sanitizer import sanitize_path

_DU_LINE_RE = re.compile(r"^(\d+)\s+(.+)$")
_PERSONAL_ERROR_PATH_RE = re.compile(
    r"/(?:sdcard|storage/emulated/\d+)/(?:DCIM|Download|Documents|Pictures|WhatsApp)/[^\r\n:'\"]+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class StorageReport:
    """Storage partition usage, largest directories, and oversized files."""

    partitions: list[dict[str, object]] = field(default_factory=list)
    top_directories: list[dict[str, object]] = field(default_factory=list)
    large_files: list[dict[str, object]] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)


def _parse_df_output(
    stdout: str, include_sensitive: bool
) -> tuple[list[dict[str, object]], list[str]]:
    partitions: list[dict[str, object]] = []
    inline_errors: list[str] = []
    pending_fs: str | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("df:"):
            inline_errors.append(line)
            pending_fs = None
            continue

        tokens = line.split()
        if tokens[0].lower() == "filesystem":
            pending_fs = None
            continue
        if pending_fs is not None:
            tokens = [pending_fs, *tokens]
            pending_fs = None
        elif len(tokens) == 1:
            pending_fs = tokens[0]
            continue

        if len(tokens) < 6:
            continue

        filesystem = tokens[0]
        total_raw, used_raw, avail_raw, pct_raw = tokens[1], tokens[2], tokens[3], tokens[4]
        if not (total_raw.isdigit() and used_raw.isdigit() and avail_raw.isdigit()):
            continue

        total_kb = int(total_raw)
        used_kb = int(used_raw)
        avail_kb = int(avail_raw)
        pct_clean = pct_raw.rstrip("%")
        use_percent = int(pct_clean) if pct_clean.isdigit() else None
        raw_mount = " ".join(tokens[5:])
        mountpoint = sanitize_path(raw_mount, include_sensitive=include_sensitive)

        partitions.append(
            {
                "filesystem": filesystem,
                "mountpoint": mountpoint,
                "total_kb": total_kb,
                "used_kb": used_kb,
                "available_kb": avail_kb,
                "total_mb": round(total_kb / 1024, 1),
                "used_mb": round(used_kb / 1024, 1),
                "available_mb": round(avail_kb / 1024, 1),
                "use_percent": use_percent,
            }
        )

    return partitions, inline_errors


def _parse_du_output(
    stdout: str, include_sensitive: bool
) -> tuple[list[dict[str, object]], list[str]]:
    directories: list[dict[str, object]] = []
    inline_errors: list[str] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("du:"):
            inline_errors.append(line)
            continue
        match = _DU_LINE_RE.match(line)
        if not match:
            continue
        size_kb = int(match.group(1))
        raw_path = match.group(2).strip()
        if not raw_path.startswith("/"):
            continue
        sanitized = sanitize_path(raw_path, include_sensitive=include_sensitive)
        directories.append(
            {
                "path": sanitized,
                "size_kb": size_kb,
                "size_mb": round(size_kb / 1024, 1),
            }
        )
    directories.sort(key=lambda item: int(item["size_kb"]), reverse=True)
    return directories, inline_errors


def _parse_find_output(
    stdout: str, include_sensitive: bool
) -> tuple[list[dict[str, object]], list[str]]:
    large_files: list[dict[str, object]] = []
    seen: set[str] = set()
    inline_errors: list[str] = []

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("find:"):
            inline_errors.append(line)
            continue
        if not line.startswith("/"):
            continue
        if line not in seen:
            seen.add(line)
            sanitized = sanitize_path(line, include_sensitive=include_sensitive)
            large_files.append({"path": sanitized})

    return large_files, inline_errors


def _sanitize_error_paths(text: str, include_sensitive: bool) -> str:
    if include_sensitive or not text:
        return text
    return _PERSONAL_ERROR_PATH_RE.sub(
        lambda match: sanitize_path(
            match.group(0).rstrip(), include_sensitive=include_sensitive
        ),
        text,
    )


def _storage_command_error(
    label: str,
    result: AdbResult,
    include_sensitive: bool,
    inline_errors: list[str],
    has_parsed_entries: bool,
) -> str | None:
    stderr = result.stderr.strip()
    if stderr:
        return f"{label}: {_sanitize_error_paths(stderr, include_sensitive)}"
    if inline_errors:
        joined = "; ".join(inline_errors)
        return f"{label}: {_sanitize_error_paths(joined, include_sensitive)}"
    if result.returncode != 0:
        return f"{label}: código de salida {result.returncode}"
    if not has_parsed_entries:
        reason = _command_failure_reason(result)
        if reason is not None:
            return f"{label}: {_sanitize_error_paths(reason, include_sensitive)}"
    return None


def _run_storage_probe(
    runner: AdbRunner,
    serial: str,
    label: str,
    command: str,
    parser: Callable[[str, bool], tuple[list[dict[str, object]], list[str]]],
    include_sensitive: bool,
    unavailable: list[str],
) -> list[dict[str, object]]:
    res, adb_err = run_optional_shell(runner, command, serial)
    if adb_err is not None:
        unavailable.append(
            f"{label}: {_sanitize_error_paths(adb_err, include_sensitive)}"
        )
        return []
    assert res is not None
    entries, inline_errors = parser(res.stdout, include_sensitive)
    err_msg = _storage_command_error(
        label,
        res,
        include_sensitive=include_sensitive,
        inline_errors=inline_errors,
        has_parsed_entries=bool(entries),
    )
    if err_msg is not None:
        unavailable.append(err_msg)
    return entries


def inspect_storage(
    runner: AdbRunner,
    serial: str,
    include_sensitive: bool = False,
    min_large_mb: int = 50,
) -> StorageReport:
    """Inspect partition usage, top /sdcard directories, and large files safely."""
    if (
        isinstance(min_large_mb, bool)
        or not isinstance(min_large_mb, int)
        or min_large_mb <= 0
    ):
        raise ValueError(
            f"min_large_mb debe ser un entero positivo, recibido: {min_large_mb!r}"
        )

    unavailable: list[str] = []

    partitions = _run_storage_probe(
        runner,
        serial,
        "df",
        "df -k /data /storage/emulated",
        _parse_df_output,
        include_sensitive,
        unavailable,
    )
    top_directories = _run_storage_probe(
        runner,
        serial,
        "du",
        "du -sk /sdcard/*",
        _parse_du_output,
        include_sensitive,
        unavailable,
    )
    find_cmd = f"find -H /sdcard -type f -size +{min_large_mb}M"
    large_files = _run_storage_probe(
        runner,
        serial,
        "find",
        find_cmd,
        _parse_find_output,
        include_sensitive,
        unavailable,
    )

    return StorageReport(
        partitions=partitions,
        top_directories=top_directories,
        large_files=large_files,
        unavailable=unavailable,
    )
