"""High-level diagnostic, reporting, and controlled device command workflows."""

from redmi_ai.commands.applications import (
    disable_app,
    enable_app,
    revoke_permission,
)
from redmi_ai.commands.extras import (
    build_optimizer_snapshot,
    execute_confirmed_web_action,
    execute_rollback,
    install_apk,
    launch_scrcpy,
    parse_rollback_command,
    preview_web_action,
    read_audit_history,
    resolve_github_release_apk,
    switch_to_wifi_adb,
)
from redmi_ai.commands.inspection import (
    render_markdown_report,
    run_full_inspection,
    save_report,
)

__all__ = [
    "build_optimizer_snapshot",
    "disable_app",
    "enable_app",
    "execute_confirmed_web_action",
    "execute_rollback",
    "install_apk",
    "launch_scrcpy",
    "parse_rollback_command",
    "preview_web_action",
    "read_audit_history",
    "render_markdown_report",
    "resolve_github_release_apk",
    "revoke_permission",
    "run_full_inspection",
    "save_report",
    "switch_to_wifi_adb",
]
