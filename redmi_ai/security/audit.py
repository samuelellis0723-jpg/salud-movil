"""Append-only UTF-8 JSONL audit logger for device operations."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """Appends structured operation records with UTC timestamps to `operations.jsonl`."""

    def __init__(self, log_dir: Path) -> None:
        self.log_dir = Path(log_dir)
        self.log_file = self.log_dir / "operations.jsonl"

    def record(
        self,
        event_type: str,
        target: str,
        command: str,
        status: str,
        previous_state: dict[str, Any] | None = None,
        rollback_command: str | None = None,
    ) -> Path:
        """Append one JSONL audit entry and return the log file path."""
        self.log_dir.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "target": target,
            "command": command,
            "status": status,
            "previous_state": previous_state,
            "rollback_command": rollback_command,
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self.log_file.open("a", encoding="utf-8") as handle:
            handle.write(line)
        return self.log_file
