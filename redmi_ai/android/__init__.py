"""Android ADB transport and inspection modules."""

from redmi_ai.android.adb import (
    AdbDevice,
    AdbError,
    AdbResult,
    AdbRunner,
    SubprocessAdbRunner,
    parse_adb_devices,
    redact_serial,
    resolve_device_serial,
)
from redmi_ai.android.ads import (
    AdFinding,
    AdInvestigationReport,
    investigate_ads,
    watch_ad_activity,
)
from redmi_ai.android.device import DeviceInfo, collect_device_info
from redmi_ai.android.packages import (
    KNOWN_AD_PACKAGES,
    PackageRecord,
    inspect_package,
    list_packages,
)
from redmi_ai.android.permissions import PermissionAudit, inspect_permissions
from redmi_ai.android.processes import ProcessReport, inspect_processes
from redmi_ai.android.storage import StorageReport, inspect_storage
from redmi_ai.android.telemetry import (
    LiveTelemetry,
    collect_live_telemetry,
    open_hyperos_memory_extension,
)

__all__ = [
    "AdFinding",
    "AdInvestigationReport",
    "AdbDevice",
    "AdbError",
    "AdbResult",
    "AdbRunner",
    "SubprocessAdbRunner",
    "DeviceInfo",
    "KNOWN_AD_PACKAGES",
    "LiveTelemetry",
    "PackageRecord",
    "PermissionAudit",
    "ProcessReport",
    "StorageReport",
    "collect_device_info",
    "collect_live_telemetry",
    "inspect_package",
    "inspect_permissions",
    "inspect_processes",
    "inspect_storage",
    "investigate_ads",
    "list_packages",
    "open_hyperos_memory_extension",
    "parse_adb_devices",
    "redact_serial",
    "resolve_device_serial",
    "watch_ad_activity",
]
