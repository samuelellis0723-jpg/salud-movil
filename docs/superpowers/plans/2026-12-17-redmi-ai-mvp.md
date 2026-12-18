# REDMI-AI MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the modular Python CLI (`redmi-ai`) and agent instructions (`AGENTS.md`) to diagnose, inspect, investigate ad sources, generate sanitized Markdown/JSON reports, and perform strictly human-confirmed reversible actions on a Xiaomi Redmi 13C (HyperOS / Android 14) via ADB from Linux Mint, while keeping the core extensible for all Android devices.

**Architecture:** A lightweight Python 3.12 package structured into `android/` (ADB runner and device/package/permission/storage/process/ad inspectors), `security/` (default PII sanitizer, package protection policies, audit logger, strict interactive TTY confirmation), `commands/` (high-level inspection, reporting, and controlled modification workflows), and `cli.py` (argparse-based `redmi-ai` entry point). All ADB calls go through an injectable `AdbRunner` protocol so every module is unit-tested with realistic fixtures/mocks and validated live against the Redmi 13C.

**Tech Stack:** Python 3.12 (standard library for runtime core), `pytest` (dev/test in `.venv`), `android-tools-adb` (Linux Mint system package).

**Spec:** [README.md](file:///home/panterita/movil/README.md)

## Global Constraints

- Runtime core must use Python 3.12 standard library only (no mandatory third-party runtime dependencies); `pytest` is optional/dev-only inside `.venv`.
- Target device for Phase 1–5 validation: Xiaomi Redmi 13C (`23100RN82L`, MediaTek Helio G85, 8 GB RAM, Android 14, HyperOS `1.0.3.0.UGPMIXM`) via USB ADB from Linux Mint, without hardcoding HyperOS-only assumptions so multi-device support remains clean.
- Privacy by default: all standard outputs and Markdown/JSON reports MUST redact notification text, account emails, IMEI, full device serials, and personal file names unless `--include-sensitive` is explicitly passed.
- Strict human authorization: any device-modifying command MUST refuse non-interactive execution (non-TTY stdin), display exact impact, risks, and rollback command, require explicit manual confirmation from the human, block protected critical system packages, and log the action + previous state in `logs/`.
- Never fabricate device capabilities or outputs; if HyperOS/Android restricts a command, report `unavailable` with the reason and continue.
- Never claim an app causes ads without verifiable evidence, confidence level (`Alta`, `Media`, `Baja`), recommended action, and risks.

## Review Focus

1. **`adb` missing or device `unauthorized`/`offline`/disconnected:** Running any command when `adb` is not installed or the phone is not authorized must return a structured error with actionable Spanish remediation steps, never an unhandled traceback.
2. **Multiple ADB devices connected without `--serial`:** Must fail cleanly and list detected devices (sanitized) asking the user to pass `--serial`, rather than passing raw `adb: more than one device/emulator` errors.
3. **Non-interactive execution of write commands (e.g. invoked by an external coding agent):** `redmi-ai app disable` or `permission revoke` with non-TTY stdin must abort before touching ADB and explain that manual human confirmation in terminal is required.
4. **Partial `dumpsys` / HyperOS restriction failures:** If one `dumpsys` call returns `Permission denied` or empty output, the inspector must mark that section unavailable and still produce the rest of the diagnostic/report.
5. **PII leakage in default mode:** Raw `dumpsys notification` ticker/text, `@gmail.com` accounts, 15-digit IMEIs, full serials, and personal file names under `/sdcard/DCIM` or `/sdcard/Download` must never appear in default outputs or saved `reports/*.md` files.

---

## File Structure

```text
/home/panterita/movil/
├── README.md
├── AGENTS.md                       # Instructions for Codex, Opencode, Claude, agy
├── pyproject.toml                  # Package metadata + `redmi-ai` console script
├── .gitignore
├── redmi_ai/
│   ├── __init__.py
│   ├── cli.py                      # `redmi-ai` CLI parser & subcommand dispatch
│   ├── android/
│   │   ├── __init__.py
│   │   ├── adb.py                  # AdbRunner protocol, SubprocessAdbRunner, device selection
│   │   ├── device.py               # Hardware, OS, HyperOS, RAM, battery, ADB capabilities
│   │   ├── packages.py             # Installed apps, system/user split, Xiaomi/adware catalog
│   │   ├── permissions.py          # Runtime & special permissions (overlay, accessibility, etc.)
│   │   ├── storage.py              # Partition usage, accessible dirs, large files
│   │   ├── processes.py            # Memory/CPU top processes & visible services
│   │   └── ads.py                  # Multi-signal passive ad diagnosis + live watch mode
│   ├── security/
│   │   ├── __init__.py
│   │   ├── sanitizer.py            # Default PII redaction (emails, IMEI, serial, notif text, filenames)
│   │   ├── policies.py             # Protected system packages & command validation
│   │   ├── approval.py             # Strict interactive TTY confirmation gate
│   │   └── audit.py                # Append-only JSONL operation & rollback logger in logs/
│   └── commands/
│       ├── __init__.py
│       ├── inspection.py           # Full device report orchestration (Markdown & JSON)
│       └── applications.py         # Controlled reversible disable/enable & permission revoke
├── reports/                        # Generated reports (.gitkeep)
├── logs/                           # Audit logs (.gitkeep)
└── tests/
    ├── fixtures/                   # Realistic Redmi 13C / HyperOS ADB command outputs
    ├── test_adb_and_device.py
    ├── test_security.py
    ├── test_packages.py
    ├── test_system_inspectors.py
    ├── test_ads.py
    ├── test_reports_and_cli.py
    └── test_controlled_actions.py
```

---

### Task 1: Project Scaffolding, ADB Runner & Device Recognition (Fase 1)

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `redmi_ai/__init__.py`, `redmi_ai/android/__init__.py`
- Create: `redmi_ai/android/adb.py`
- Create: `redmi_ai/android/device.py`
- Test: `tests/test_adb_and_device.py`

**Interfaces:**
- Produces in `redmi_ai/android/adb.py`:
  - `AdbError(Exception)` with `code: str` (`"adb_not_found"`, `"no_device"`, `"device_unauthorized"`, `"multiple_devices"`, `"command_failed"`) and `hint: str`
  - `AdbDevice(serial: str, state: str, model: str | None)`
  - `AdbResult(returncode: int, stdout: str, stderr: str)`
  - `AdbRunner` (Protocol): `run(args: list[str], timeout: float = 15.0) -> AdbResult`, `shell(command: str, serial: str | None = None, timeout: float = 15.0) -> AdbResult`, `list_devices() -> list[AdbDevice]`, `resolve_serial(requested: str | None = None) -> str`
  - `SubprocessAdbRunner(adb_bin: str = "adb")` implementing `AdbRunner`
- Produces in `redmi_ai/android/device.py`:
  - `DeviceInfo` dataclass (`manufacturer`, `brand`, `model`, `device`, `android_version`, `sdk_int`, `os_flavor`, `os_version`, `hardware`, `ram_total_mb`, `ram_available_mb`, `battery_level`, `battery_status`, `adb_capabilities: dict[str, bool]`, `unavailable: dict[str, str]`)
  - `collect_device_info(runner: AdbRunner, serial: str) -> DeviceInfo`

- [ ] **Step 1: Initialize git repo, `.venv`, `pyproject.toml`, `.gitignore`, and verify `adb` availability**
  - Create `pyproject.toml` with Python `>=3.12`, package `redmi_ai`, script `redmi-ai = "redmi_ai.cli:main"`, and optional `dev = ["pytest"]`.
  - Create `.gitignore` ignoring `.venv/`, `__pycache__/`, `reports/*.md`, `reports/*.json`, `logs/*.jsonl`, `.pytest_cache/`.
  - Check if `adb` is installed on Linux Mint; if missing, document/run `sudo apt update && sudo apt install -y android-tools-adb` (requires user password if interactive).

- [ ] **Step 2: Write failing tests in `tests/test_adb_and_device.py`**

```python
import pytest
from redmi_ai.android.adb import AdbDevice, AdbError, AdbResult, SubprocessAdbRunner
from redmi_ai.android.device import collect_device_info

def test_parse_devices_handles_authorized_and_unauthorized():
    # Verifies parsing of `adb devices -l` output with device, unauthorized, offline states
    ...

def test_resolve_serial_errors_on_no_device_unauthorized_and_multiple():
    # Asserts AdbError.code in {"no_device", "device_unauthorized", "multiple_devices"} with non-empty hint
    ...

def test_adb_not_found_raises_structured_adb_error():
    runner = SubprocessAdbRunner(adb_bin="nonexistent-adb-binary-xyz")
    with pytest.raises(AdbError) as exc:
        runner.list_devices()
    assert exc.value.code == "adb_not_found"

def test_collect_device_info_parses_redmi_13c_hyperos_and_handles_partial_failure():
    # Mock runner returns getprop values (Xiaomi, 23100RN82L, Android 14, 1.0.3.0.UGPMIXM, mt6768/Helio G85),
    # /proc/meminfo, and simulates Permission denied on dumpsys battery
    # Asserts os_flavor == "HyperOS", ram_total_mb > 0, and "battery" in info.unavailable
    ...
```

- [ ] **Step 3: Run tests to verify they fail**
  - Run: `pytest tests/test_adb_and_device.py -v`
  - Expected: FAIL (`ModuleNotFoundError`)

- [ ] **Step 4: Implement `redmi_ai/android/adb.py` and `redmi_ai/android/device.py`**
  - `SubprocessAdbRunner` catches `FileNotFoundError` → `AdbError("adb_not_found", ...)` and `subprocess.TimeoutExpired` → `AdbError("command_failed", ...)`.
  - `collect_device_info` queries `getprop` keys (`ro.product.manufacturer`, `ro.product.model`, `ro.build.version.release`, `ro.build.version.sdk`, `ro.mi.os.version.name`, `ro.miui.ui.version.name`, `ro.build.version.incremental`, `ro.hardware`), `/proc/meminfo`, `dumpsys battery`, and probes read-only ADB capabilities (`pm_list`, `dumpsys_package`, `dumpsys_notification`, `appops`, `settings`), gracefully recording failures in `unavailable`.

- [ ] **Step 5: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_adb_and_device.py -v`
  - Expected: PASS
  - Commit: `feat: add ADB runner and device recognition module`

---

### Task 2: Privacy Sanitizer, Security Policies, Approval Gate & Audit Logger

**Files:**
- Create: `redmi_ai/security/__init__.py`
- Create: `redmi_ai/security/sanitizer.py`
- Create: `redmi_ai/security/policies.py`
- Create: `redmi_ai/security/approval.py`
- Create: `redmi_ai/security/audit.py`
- Test: `tests/test_security.py`

**Interfaces:**
- Produces in `redmi_ai/security/sanitizer.py`:
  - `sanitize_serial(serial: str, include_sensitive: bool = False) -> str` (keeps last 4 chars as `***XXXX` by default)
  - `sanitize_text(text: str, include_sensitive: bool = False) -> str` (redacts emails, 15-digit IMEIs, phone numbers)
  - `sanitize_path(path: str, include_sensitive: bool = False) -> str` (replaces personal filenames under `/sdcard/DCIM`, `/sdcard/Download`, `/sdcard/Documents`, `/sdcard/Pictures`, `/sdcard/WhatsApp` with `<archivo-oculto>.<ext>` while keeping directory & extension)
- Produces in `redmi_ai/security/policies.py`:
  - `PolicyDecision(allowed: bool, risk_level: str, reason: str)`
  - `PROTECTED_PACKAGES: frozenset[str]` (core Android + HyperOS critical packages: `android`, `com.android.systemui`, `com.android.settings`, `com.android.phone`, `com.android.providers.settings`, `com.miui.home`, `com.miui.securitycenter`, `com.xiaomi.finddevice`, etc.)
  - `evaluate_package_action(package: str, action: str) -> PolicyDecision`
- Produces in `redmi_ai/security/approval.py`:
  - `ActionPlan(action: str, target: str, reason: str, risk: str, rollback_command: str)`
  - `require_human_confirmation(plan: ActionPlan, stdin: TextIO | None = None, stdout: TextIO | None = None) -> bool` (returns `False` and prints refusal if `not stdin.isatty()`; otherwise prompts exact confirmation string `SI` / `CONFIRMAR`)
- Produces in `redmi_ai/security/audit.py`:
  - `AuditLogger(log_dir: Path)` with `record(event_type: str, target: str, command: str, status: str, previous_state: dict | None = None, rollback_command: str | None = None) -> Path`

- [ ] **Step 1: Write failing tests in `tests/test_security.py`**

```python
import io
from pathlib import Path
from redmi_ai.security.sanitizer import sanitize_path, sanitize_serial, sanitize_text
from redmi_ai.security.policies import evaluate_package_action
from redmi_ai.security.approval import ActionPlan, require_human_confirmation
from redmi_ai.security.audit import AuditLogger

def test_sanitizer_redacts_pii_by_default_and_preserves_when_requested():
    assert sanitize_serial("1234567890ABCDEF") == "***CDEF"
    assert sanitize_serial("1234567890ABCDEF", include_sensitive=True) == "1234567890ABCDEF"
    assert "[EMAIL]" in sanitize_text("account: user@gmail.com IMEI 356938035643809")
    assert "[IMEI]" in sanitize_text("account: user@gmail.com IMEI 356938035643809")
    assert sanitize_path("/sdcard/DCIM/Camera/mi_foto_privada.jpg") == "/sdcard/DCIM/Camera/<archivo-oculto>.jpg"

def test_policy_blocks_protected_system_packages():
    decision = evaluate_package_action("com.android.systemui", "disable")
    assert decision.allowed is False
    assert evaluate_package_action("com.miui.msa.global", "disable").allowed is True

def test_approval_refuses_non_tty_stdin():
    plan = ActionPlan("disable", "com.example.app", "test", "Bajo", "adb shell pm enable com.example.app")
    fake_stdin = io.StringIO("SI\n")  # isatty() is False
    fake_stdout = io.StringIO()
    assert require_human_confirmation(plan, stdin=fake_stdin, stdout=fake_stdout) is False
    assert "interactiva" in fake_stdout.getvalue().lower()

def test_audit_logger_appends_jsonl_entry(tmp_path: Path):
    logger = AuditLogger(tmp_path)
    log_file = logger.record("disable", "com.example.app", "pm disable-user --user 0 com.example.app", "approved", {"enabled": True}, "pm enable com.example.app")
    assert log_file.exists()
    assert "com.example.app" in log_file.read_text(encoding="utf-8")
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_security.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `sanitizer.py`, `policies.py`, `approval.py`, and `audit.py`**
  - Keep regexes clean and deterministic; `AuditLogger` writes UTC ISO-8601 timestamps in JSONL under `logs/operations.jsonl`.

- [ ] **Step 4: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_security.py -v`
  - Expected: PASS
  - Commit: `feat: add privacy sanitizer, security policies, TTY approval gate, and audit log`

---

### Task 3: Package Inventory & Bloatware/Adware Classification (Fase 2)

**Files:**
- Create: `redmi_ai/android/packages.py`
- Test: `tests/test_packages.py`

**Interfaces:**
- Consumes: `AdbRunner` from `redmi_ai/android/adb.py`
- Produces in `redmi_ai/android/packages.py`:
  - `PackageRecord(name: str, is_system: bool, is_enabled: bool, category: str, known_ad_related: bool, notes: str)`
  - `KNOWN_AD_PACKAGES: dict[str, str]` (e.g. `com.miui.msa.global`, `com.miui.analytics`, `com.miui.daemon`, `com.xiaomi.joyose`, `com.miui.hybrid`, `com.miui.systemAdSolution`, etc. with neutral descriptions)
  - `list_packages(runner: AdbRunner, serial: str) -> list[PackageRecord]`
  - `inspect_package(runner: AdbRunner, serial: str, package: str) -> dict[str, object]` (versionName, firstInstallTime, installer, requested/granted permissions summary)

- [ ] **Step 1: Write failing tests in `tests/test_packages.py`**

```python
from redmi_ai.android.packages import list_packages, inspect_package

def test_list_packages_classifies_system_user_disabled_and_known_ad_packages():
    # Mock runner answers `pm list packages -s`, `pm list packages -3`, `pm list packages -d`
    # Asserts system vs user flags, disabled status, and known_ad_related=True for com.miui.msa.global
    ...

def test_inspect_package_extracts_version_and_installer():
    # Mock runner returns realistic `dumpsys package com.example.app` snippet
    # Asserts versionName and installerPackageName are parsed
    ...
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_packages.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `redmi_ai/android/packages.py`**
  - Uses `pm list packages -s`, `pm list packages -3`, and `pm list packages -d` (with fallback to `pm list packages` if flags fail on another device).

- [ ] **Step 4: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_packages.py -v`
  - Expected: PASS
  - Commit: `feat: add package inventory and classification module`

---

### Task 4: Permissions, Storage & Processes Inspectors (Fase 2)

**Files:**
- Create: `redmi_ai/android/permissions.py`
- Create: `redmi_ai/android/storage.py`
- Create: `redmi_ai/android/processes.py`
- Test: `tests/test_system_inspectors.py`

**Interfaces:**
- Consumes: `AdbRunner`, `sanitize_path`
- Produces in `redmi_ai/android/permissions.py`:
  - `PermissionAudit(overlay_packages: list[str], accessibility_services: list[str], sensitive_grants: dict[str, list[str]], unavailable: list[str])`
  - `inspect_permissions(runner: AdbRunner, serial: str, packages: list[str] | None = None) -> PermissionAudit`
- Produces in `redmi_ai/android/storage.py`:
  - `StorageReport(partitions: list[dict[str, object]], top_directories: list[dict[str, object]], large_files: list[dict[str, object]], unavailable: list[str])`
  - `inspect_storage(runner: AdbRunner, serial: str, include_sensitive: bool = False, min_large_mb: int = 50) -> StorageReport`
- Produces in `redmi_ai/android/processes.py`:
  - `ProcessReport(top_memory: list[dict[str, object]], top_cpu: list[dict[str, object]], unavailable: list[str])`
  - `inspect_processes(runner: AdbRunner, serial: str, limit: int = 15) -> ProcessReport`

- [ ] **Step 1: Write failing tests in `tests/test_system_inspectors.py`**

```python
from redmi_ai.android.permissions import inspect_permissions
from redmi_ai.android.storage import inspect_storage
from redmi_ai.android.processes import inspect_processes

def test_inspect_permissions_finds_overlay_and_accessibility():
    # Mock `appops query-op SYSTEM_ALERT_WINDOW allow` and `settings get secure enabled_accessibility_services`
    ...

def test_inspect_storage_sanitizes_personal_large_files_by_default():
    # Mock `df -k /data /storage/emulated`, `du -sk`, and `find /sdcard -type f -size +50M`
    # Asserts personal filenames are masked unless include_sensitive=True
    ...

def test_inspect_processes_parses_meminfo_and_top_gracefully():
    # Mock `dumpsys meminfo` summary and `top -n 1 -b`
    # Also test partial failure when one command errors
    ...
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_system_inspectors.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `permissions.py`, `storage.py`, and `processes.py`**
  - Ensure all paths returned by `inspect_storage` pass through `sanitize_path(..., include_sensitive=include_sensitive)`.

- [ ] **Step 4: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_system_inspectors.py -v`
  - Expected: PASS
  - Commit: `feat: add permissions, storage, and process inspection modules`

---

### Task 5: Multi-Signal Ad Source Investigator & Live Watch Mode (Fase 3)

**Files:**
- Create: `redmi_ai/android/ads.py`
- Test: `tests/test_ads.py`

**Interfaces:**
- Consumes: `AdbRunner`, `PackageRecord`, `PermissionAudit`, `sanitize_text`
- Produces in `redmi_ai/android/ads.py`:
  - `AdFinding(origin: str, package: str, evidence: list[str], confidence: str, recommended_action: str, risks: str)` (where `confidence` is `"Alta"`, `"Media"`, or `"Baja"`)
  - `AdInvestigationReport(findings: list[AdFinding], system_ad_settings: dict[str, str], active_notification_packages: dict[str, int], unavailable: list[str])`
  - `investigate_ads(runner: AdbRunner, serial: str, packages: list[PackageRecord], permissions: PermissionAudit, include_sensitive: bool = False) -> AdInvestigationReport`
  - `watch_ad_activity(runner: AdbRunner, serial: str, duration_seconds: int = 15, interval_seconds: float = 1.5) -> list[dict[str, str]]` (samples foreground `dumpsys window` / `dumpsys activity activities` focus transitions to catch popup ad activities without logging private text)

- [ ] **Step 1: Write failing tests in `tests/test_ads.py`**

```python
from redmi_ai.android.ads import investigate_ads, watch_ad_activity
from redmi_ai.android.packages import PackageRecord
from redmi_ai.android.permissions import PermissionAudit

def test_investigate_ads_correlates_signals_and_strips_notification_text():
    # Mock `dumpsys notification --noredact` (containing private text "Tu código es 123456" and pkg=com.suspicious.adapp)
    # Mock `settings get global personalized_ad_enabled` -> "1"
    # Packages include com.miui.msa.global (enabled) and com.suspicious.adapp (has overlay + active notifications)
    # Asserts findings contain all 6 required fields, confidence == "Alta" for multi-signal match,
    # and private text "123456" never appears in any evidence string
    ...

def test_watch_ad_activity_records_foreground_activity_transitions():
    # Mock runner returns two consecutive mCurrentFocus lines showing transition to an ad activity
    # Asserts transition list captures package and activity name
    ...
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_ads.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `redmi_ai/android/ads.py`**
  - Strictly follows README §4.3: never assigns `"Alta"` without >=2 independent signals (or active known ad daemon + enabled ad setting); always includes all 6 fields (`origin`, `package`, `evidence`, `confidence`, `recommended_action`, `risks`); never captures or outputs notification body/title text.

- [ ] **Step 4: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_ads.py -v`
  - Expected: PASS
  - Commit: `feat: add multi-signal ad investigator and live activity watch mode`

---

### Task 6: Report Generator, Full CLI (`redmi-ai`) & `AGENTS.md` (Fase 4)

**Files:**
- Create: `redmi_ai/commands/__init__.py`
- Create: `redmi_ai/commands/inspection.py`
- Create: `redmi_ai/cli.py`
- Create: `AGENTS.md`
- Create: `reports/.gitkeep`, `logs/.gitkeep`
- Test: `tests/test_reports_and_cli.py`

**Interfaces:**
- Consumes: `adb.py`, `device.py`, `packages.py`, `permissions.py`, `storage.py`, `processes.py`, `ads.py`, `sanitizer.py`
- Produces in `redmi_ai/commands/inspection.py`:
  - `run_full_inspection(runner: AdbRunner, serial: str, include_sensitive: bool = False) -> dict[str, object]`
  - `render_markdown_report(data: dict[str, object]) -> str`
  - `save_report(content: str, reports_dir: Path, device_label: str, ext: str = "md") -> Path`
- Produces in `redmi_ai/cli.py`:
  - `main(argv: list[str] | None = None, runner: AdbRunner | None = None) -> int`
  - Subcommands: `status`, `inspect`, `apps`, `permissions`, `storage`, `processes`, `ads [--watch SECONDS]`, `report [--output-dir DIR]`
  - Global flags: `--serial`, `--json`, `--include-sensitive`

- [ ] **Step 1: Write failing tests in `tests/test_reports_and_cli.py`**

```python
from pathlib import Path
from redmi_ai.cli import main
from redmi_ai.commands.inspection import render_markdown_report

def test_cli_status_json_output_and_sanitized_serial(capsys):
    # Invokes main(["status", "--json"], runner=mock_runner)
    # Asserts exit code 0, valid JSON, serial redacted
    ...

def test_cli_report_writes_markdown_file(tmp_path: Path):
    # Invokes main(["report", "--output-dir", str(tmp_path)], runner=mock_runner)
    # Asserts exit code 0, .md file created with sections: Dispositivo, Aplicaciones, Permisos, Almacenamiento, Procesos, Publicidad
    ...

def test_cli_handles_adb_error_cleanly_without_traceback(capsys):
    # Runner raises AdbError("no_device", "Conecta el teléfono...")
    # Asserts exit code != 0 and helpful Spanish message on stderr
    ...
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_reports_and_cli.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `redmi_ai/commands/inspection.py`, `redmi_ai/cli.py`, and `AGENTS.md`**
  - `AGENTS.md` gives clear rules for Codex CLI, Opencode, Claude, and agy: prefer read-only `redmi-ai` commands first, never bypass human TTY confirmation, never pass `--include-sensitive` without explicit user permission, always cite evidence from reports.

- [ ] **Step 4: Run tests to verify they pass & commit**
  - Run: `pytest tests/test_reports_and_cli.py -v`
  - Expected: PASS
  - Commit: `feat: add Markdown/JSON reporting, redmi-ai CLI, and AGENTS.md`

---

### Task 7: Controlled Reversible Actions with Strict Human Confirmation (Fase 5)

**Files:**
- Create: `redmi_ai/commands/applications.py`
- Modify: `redmi_ai/cli.py` (wire `app disable`, `app enable`, `permission revoke`)
- Test: `tests/test_controlled_actions.py`

**Interfaces:**
- Consumes: `AdbRunner`, `evaluate_package_action`, `require_human_confirmation`, `AuditLogger`
- Produces in `redmi_ai/commands/applications.py`:
  - `disable_app(runner: AdbRunner, serial: str, package: str, reason: str, audit: AuditLogger, stdin=None, stdout=None) -> dict[str, object]`
  - `enable_app(runner: AdbRunner, serial: str, package: str, reason: str, audit: AuditLogger, stdin=None, stdout=None) -> dict[str, object]`
  - `revoke_permission(runner: AdbRunner, serial: str, package: str, permission: str, reason: str, audit: AuditLogger, stdin=None, stdout=None) -> dict[str, object]`

- [ ] **Step 1: Write failing tests in `tests/test_controlled_actions.py`**

```python
from pathlib import Path
from redmi_ai.commands.applications import disable_app, enable_app, revoke_permission
from redmi_ai.security.audit import AuditLogger

def test_disable_app_blocks_protected_system_package_without_calling_adb(tmp_path: Path):
    # Asserts protected package com.android.systemui is rejected before confirmation or ADB call
    ...

def test_disable_app_refuses_non_tty_execution(tmp_path: Path):
    # Non-TTY stdin -> returns {"status": "aborted_non_interactive"}, zero ADB write calls, logged in audit
    ...

def test_disable_app_executes_and_logs_rollback_when_human_confirms(tmp_path: Path):
    # Simulated TTY stdin answering "SI" -> runs `pm disable-user --user 0 <pkg>`, verifies state, logs rollback `pm enable <pkg>`
    ...

def test_revoke_permission_executes_when_confirmed_and_logs_grant_rollback(tmp_path: Path):
    # Simulated TTY stdin answering "SI" -> runs `pm revoke <pkg> <perm>`, logs rollback `pm grant <pkg> <perm>`
    ...
```

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `pytest tests/test_controlled_actions.py -v`
  - Expected: FAIL

- [ ] **Step 3: Implement `redmi_ai/commands/applications.py` and wire subcommands in `redmi_ai/cli.py`**
  - Never use `pm uninstall` automatically; prioritize reversible `pm disable-user --user 0 <pkg>` and `pm enable <pkg>`.

- [ ] **Step 4: Run full test suite & commit**
  - Run: `pytest -v`
  - Expected: ALL PASS
  - Commit: `feat: add human-confirmed reversible app and permission management`

---

### Task 8: Live Validation on Xiaomi Redmi 13C (Fase 1–3 Real-Device Smoke Test)

**Files:**
- Modify: `README.md` (document verified HyperOS `1.0.3.0.UGPMIXM` ADB capabilities & any limitations found)

- [ ] **Step 1: Verify `adb` installation and USB connection on Linux Mint**
  - Run: `adb version && adb devices -l`
  - Expected: Redmi 13C (`23100RN82L`) listed as `device` (authorized).

- [ ] **Step 2: Run read-only CLI commands against the real Redmi 13C**
  - Run: `redmi-ai status`, `redmi-ai report`
  - Expected: Sanitized Markdown report generated in `reports/` with real device telemetry, installed apps, permissions, storage, processes, and ad-source findings.

- [ ] **Step 3: Record real HyperOS compatibility notes in `README.md` & commit**
  - Document any command that returned `unavailable` on HyperOS `1.0.3.0.UGPMIXM`.
  - Commit: `docs: record verified Redmi 13C HyperOS ADB capabilities`
