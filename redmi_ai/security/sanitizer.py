"""Privacy sanitization helpers for serial numbers, text output, and file paths."""

from __future__ import annotations

import posixpath
import re

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IMEI_RE = re.compile(r"(?<!\d)\d{15}(?!\d)")
_INTL_PHONE_RE = re.compile(r"(?<!\w)\+\d[\d \t()-]{6,18}\d(?!\w)")
_SEP_PHONE_RE = re.compile(
    r"(?<![\w.])(?:\(\d{2,4}\)[ \t]*|\d{2,4}[ \t-])\d{3,4}[ \t-]\d{3,4}(?![\w.])"
)
_LABELED_PHONE_RE = re.compile(
    r"\b((?:tel(?:[eé]fono)?|phone|m[oó]vil|cel(?:ular)?|tlf|whatsapp|contacto?)[ \t]*[:=#-]?[ \t]*)\d{9,12}\b",
    re.IGNORECASE,
)

_PERSONAL_PATH_RE = re.compile(
    r"^(/(?:sdcard|storage/emulated/\d+)/(?:DCIM|Download|Documents|Pictures|WhatsApp))/(.+)$",
    re.IGNORECASE,
)


def _replace_phone_if_valid(min_digits: int, max_digits: int):
    """Return a regex substitution callback bounded by digit count."""

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        digit_count = sum(ch.isdigit() for ch in raw)
        if min_digits <= digit_count <= max_digits:
            return "[PHONE]"
        return raw

    return _repl


def sanitize_serial(serial: str, include_sensitive: bool = False) -> str:
    """Mask an ADB device serial to `***XXXX`, or return unchanged if requested."""
    if include_sensitive or not serial:
        return serial
    if len(serial) <= 4:
        return "***"
    return f"***{serial[-4:]}"


def sanitize_text(text: str, include_sensitive: bool = False) -> str:
    """Redact emails, 15-digit IMEIs, and phone numbers without altering device metadata."""
    if include_sensitive or not text:
        return text

    sanitized = _EMAIL_RE.sub("[EMAIL]", text)
    sanitized = _IMEI_RE.sub("[IMEI]", sanitized)
    sanitized = _INTL_PHONE_RE.sub(_replace_phone_if_valid(7, 15), sanitized)
    sanitized = _SEP_PHONE_RE.sub(_replace_phone_if_valid(8, 15), sanitized)
    sanitized = _LABELED_PHONE_RE.sub(r"\1[PHONE]", sanitized)
    return sanitized


def sanitize_path(path: str, include_sensitive: bool = False) -> str:
    """Mask filenames inside personal Android directories while keeping directory and extension."""
    if include_sensitive or not path or path.endswith("/"):
        return path

    if not _PERSONAL_PATH_RE.match(path):
        return path

    directory, basename = posixpath.split(path)
    if not basename or basename in {".", ".."}:
        return path

    _, ext = posixpath.splitext(basename)
    return posixpath.join(directory, f"<archivo-oculto>{ext}")
