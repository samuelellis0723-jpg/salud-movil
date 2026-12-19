"""Persistent device analysis snapshots stored in `reports/` for SaludMovil v1.1."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redmi_ai.android.adb import AdbRunner
from redmi_ai.android.telemetry import collect_live_telemetry
from redmi_ai.commands.extras import build_optimizer_snapshot
from redmi_ai.commands.inspection import (
    _sanitize_filename_label,
    render_markdown_report,
    run_full_inspection,
    sanitize_payload,
)
from redmi_ai.commands.optimization import build_optimization_suggestions
from redmi_ai.security.sanitizer import sanitize_serial

_ANALYSIS_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")


def validate_analysis_id(analysis_id: str) -> str:
    """Validate an analysis identifier strictly to prevent path traversal."""
    cleaned = analysis_id.strip() if isinstance(analysis_id, str) else ""
    if not _ANALYSIS_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Identificador de análisis inválido: {analysis_id!r}")
    return cleaned


def _build_analysis_summary(
    inspection: dict[str, Any],
    telemetry: dict[str, Any],
    suggestions: list[dict[str, Any]],
    *,
    serial_display: str,
) -> dict[str, Any]:
    device = inspection.get("device") or {}
    apps = inspection.get("apps") or {}
    ads = inspection.get("ads") or {}
    findings = ads.get("findings") or []

    return {
        "device_model": device.get("model") or device.get("market_name") or "Android",
        "android_version": device.get("android_version"),
        "hyperos_version": device.get("hyperos_version"),
        "serial": serial_display,
        "battery_level": telemetry.get("battery_level")
        if telemetry.get("battery_level") is not None
        else device.get("battery_level"),
        "battery_temp_c": telemetry.get("battery_temp_c")
        if telemetry.get("battery_temp_c") is not None
        else device.get("battery_temp_c"),
        "ram_used_mb": telemetry.get("ram_used_mb"),
        "ram_total_mb": telemetry.get("ram_total_mb"),
        "ram_used_percent": telemetry.get("ram_used_percent"),
        "zram_used_mb": telemetry.get("zram_used_mb"),
        "zram_total_mb": telemetry.get("zram_total_mb"),
        "apps_total": apps.get("total", 0),
        "ads_findings_count": len(findings),
        "suggestions_count": len(suggestions),
    }


def run_and_save_analysis(
    runner: AdbRunner,
    serial: str,
    *,
    reports_dir: Path,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    """Run full device inspection, build optimization suggestions, and save JSON + Markdown."""
    target_dir = Path(reports_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    inspection = run_full_inspection(runner, serial, include_sensitive=include_sensitive)
    raw_tel = collect_live_telemetry(runner, serial)
    telemetry = sanitize_payload(
        asdict(raw_tel), include_sensitive=include_sensitive, raw_serial=serial
    )
    optimizer = build_optimizer_snapshot(
        runner, serial, include_sensitive=include_sensitive, inspection_data=inspection
    )
    suggestions = build_optimization_suggestions(inspection, optimizer_data=optimizer)

    serial_display = sanitize_serial(serial, include_sensitive=include_sensitive)
    summary = _build_analysis_summary(
        inspection, telemetry, suggestions, serial_display=serial_display
    )

    now = datetime.now(timezone.utc)
    created_at = now.isoformat()
    ts_part = now.strftime("%Y%m%dT%H%M%SZ")
    model_part = _sanitize_filename_label(str(summary["device_model"])).replace(".", "-")
    base_id = f"{ts_part}_{model_part}"[:72].rstrip("_-")

    analysis_id = base_id
    counter = 1
    while (target_dir / f"analysis_{analysis_id}.json").exists():
        analysis_id = f"{base_id}_{counter}"
        counter += 1

    json_name = f"analysis_{analysis_id}.json"
    md_name = f"analysis_{analysis_id}.md"
    markdown = render_markdown_report(inspection)

    record: dict[str, Any] = {
        "id": analysis_id,
        "created_at": created_at,
        "summary": summary,
        "json_file": json_name,
        "markdown_file": md_name,
        "inspection": inspection,
        "telemetry": telemetry,
        "optimizer": optimizer,
        "suggestions": suggestions,
    }

    (target_dir / json_name).write_text(
        json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (target_dir / md_name).write_text(markdown, encoding="utf-8")

    return {**record, "markdown": markdown}


def list_saved_analyses(reports_dir: Path, *, limit: int = 100) -> list[dict[str, Any]]:
    """List saved analyses from `reports_dir`, newest first."""
    target_dir = Path(reports_dir)
    if not target_dir.is_dir():
        return []

    items: list[dict[str, Any]] = []
    for path in sorted(target_dir.glob("analysis_*.json"), reverse=True):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        analysis_id = raw.get("id")
        if not isinstance(analysis_id, str) or not _ANALYSIS_ID_RE.fullmatch(analysis_id):
            continue
        items.append(
            {
                "id": analysis_id,
                "created_at": raw.get("created_at", ""),
                "summary": raw.get("summary") or {},
                "json_file": raw.get("json_file") or path.name,
                "markdown_file": raw.get("markdown_file") or f"analysis_{analysis_id}.md",
            }
        )
        if len(items) >= limit:
            break

    items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return items[:limit]


def load_saved_analysis(reports_dir: Path, analysis_id: str) -> dict[str, Any] | None:
    """Load a full saved analysis snapshot (JSON + Markdown) by ID."""
    clean_id = validate_analysis_id(analysis_id)
    target_dir = Path(reports_dir)
    json_path = target_dir / f"analysis_{clean_id}.json"
    if not json_path.is_file():
        return None
    try:
        raw = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None

    md_path = target_dir / f"analysis_{clean_id}.md"
    if md_path.is_file():
        try:
            markdown = md_path.read_text(encoding="utf-8")
        except OSError:
            markdown = ""
    else:
        inspection = raw.get("inspection")
        markdown = (
            render_markdown_report(inspection) if isinstance(inspection, dict) else ""
        )
    return {**raw, "markdown": markdown}


def delete_saved_analysis(reports_dir: Path, analysis_id: str) -> bool:
    """Delete a saved analysis JSON and Markdown report by ID."""
    clean_id = validate_analysis_id(analysis_id)
    target_dir = Path(reports_dir)
    json_path = target_dir / f"analysis_{clean_id}.json"
    md_path = target_dir / f"analysis_{clean_id}.md"
    removed = False
    for path in (json_path, md_path):
        if path.is_file():
            path.unlink()
            removed = True
    return removed
