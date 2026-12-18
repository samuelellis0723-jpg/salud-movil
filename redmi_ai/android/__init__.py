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
from redmi_ai.android.device import DeviceInfo, collect_device_info
from redmi_ai.android.packages import (
    KNOWN_AD_PACKAGES,
    PackageRecord,
    inspect_package,
    list_packages,
)

__all__ = [
    "AdbDevice",
    "AdbError",
    "AdbResult",
    "AdbRunner",
    "SubprocessAdbRunner",
    "DeviceInfo",
    "KNOWN_AD_PACKAGES",
    "PackageRecord",
    "collect_device_info",
    "inspect_package",
    "list_packages",
    "parse_adb_devices",
    "redact_serial",
    "resolve_device_serial",
]
