"""Inspection of Android storage partitions, top directories, and large files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from redmi_ai.android.adb import AdbRunner
from redmi_ai.android.packages import _command_failure_reason
from redmi_ai.security.sanitizer import sanitize_path

_DU_LINE_RE = re.compile(r"^(\d+)\s+(.+)$")


@dataclass(frozen=True)
class StorageReport:
    """Storage partition usage, largest directories, and oversized files."""

    partitions: list[dict[str, object]] = field(default_factory=list)
    top_directories: list[dict[str, object]] = field(default_factory=list)
    large_files: list[dict[str, object]] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)


def _parse_df_output(
    stdout: str, include_sensitive: bool
) -> list[dict[str, object]]:
    partitions: list[dict[str, object]] = []
    pending_fs: str | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("df:"):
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

    return partitions


def _parse_du_output(
    stdout: str, include_sensitive: bool
) -> list[dict[str, object]]:
    directories: list[dict[str, object]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("du:"):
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
    return directories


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
        sanitized = sanitize_path(line, include_sensitive=include_sensitive)
        if sanitized not in seen:
            seen.add(sanitized)
            large_files.append({"path": sanitized})

    return large_files, inline_errors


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

    df_res = runner.shell("df -k /data /storage/emulated", serial=serial)
    partitions = _parse_df_output(df_res.stdout, include_sensitive=include_sensitive)
    df_err = _command_failure_reason(df_res)
    if df_err is not None:
        unavailable.append(f"df: {df_err}")
    elif df_res.stderr.strip():
        unavailable.append(f"df: {df_res.stderr.strip()}")

    du_res = runner.shell("du -sk /sdcard/*", serial=serial)
    top_directories = _parse_du_output(
        du_res.stdout, include_sensitive=include_sensitive
    )
    du_err = _command_failure_reason(du_res)
    if du_err is not None:
        unavailable.append(f"du: {du_err}")
    elif du_res.stderr.strip():
        unavailable.append(f"du: {du_res.stderr.strip()}")

    find_cmd = f"find /sdcard -type f -size +{min_large_mb}M"
    find_res = runner.shell(find_cmd, serial=serial)
    large_files, inline_find_errors = _parse_find_output(
        find_res.stdout, include_sensitive=include_sensitive
    )
    find_err = _command_failure_reason(find_res)
    if find_err is not None:
        unavailable.append(f"find: {find_err}")
    elif find_res.stderr.strip():
        unavailable.append(f"find: {find_res.stderr.strip()}")
    elif inline_find_errors:
        unavailable.append(f"find: {'; '.join(inline_find_errors)}")

    return StorageReport(
        partitions=partitions,
        top_directories=top_directories,
        large_files=large_files,
        unavailable=unavailable,
    )
