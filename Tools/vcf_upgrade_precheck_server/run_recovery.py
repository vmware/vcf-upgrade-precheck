# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# =============================================================================
#
# SOFTWARE LICENSE AGREEMENT
#
# Copyright (c) CA, Inc. All rights reserved.
#
# You are hereby granted a non-exclusive, worldwide, royalty-free license
# under CA, Inc.'s copyrights to use, copy, modify, and distribute this
# software in source code or binary form for use in connection with CA, Inc.
# products.
#
# This copyright notice shall be included in all copies or substantial
# portions of the software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
"""Durable failure evidence and bounded continuation after a launcher terminates."""

import json
import logging
import os
import re
import shutil
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .json_utils import ReportSizeLimitError, _load_json_file, _load_latest_findings_json
from .permissions import private_file
from .report_evidence import (
    RESULT_VERDICTS, is_blocking_failure, is_per_vcenter_result, is_unavailable_evidence, is_valid_result,
    result_check_id, result_matches_plan, result_verdict,
    scope_exclusions,
)

MAX_CRASH_RECOVERIES = 3
MAX_CHECK_CRASH_RETRIES = 1
MEMORY_FAILURE_EXIT_CODES = frozenset({0x8007000E, 0xC0000017})
CHECK_START_PREFIX = "VCF_UPGRADE_PRECHECK_CHECK_START: "
CHECK_END_PREFIX = "VCF_UPGRADE_PRECHECK_CHECK_END: "
RESUMABLE_HARDWARE_CHECK_IDS = frozenset({"esx_hardware_detail", "esx_io_device_compatibility", "vsan_hcl_compliance", "esx_boot_storage_readiness"})

SDDC_STATE_PREFIXES = (".check-ui-", ".health-summary-")
_HISTORICAL_STATE_NAME = re.compile(r"(\.check-ui-|\.health-summary-|\.domains-)([0-9a-f]{12})")
_FINAL_FINDINGS_NAME = re.compile(r".+-[0-9]{8}-[0-9]{6}-findings\.json")
_LEGACY_READINESS_NAME = re.compile(r"(?:run-.+|.+-findings)\.json\.readiness")
logger = logging.getLogger("VcfUpgradePrecheck-Server")


MAX_CHECKS_PER_PROCESS = 8
ISOLATED_CHECK_IDS = frozenset({
    "esx_hardware_detail", "esx_io_device_compatibility", "vsan_hcl_compliance",
    "vsan_diskformat_version_check", "vcenter_upgrade_placement_capacity", "vcenter_snapshot_size",
})


def active_recovery_status(item):
    """Expose automatic recovery only for the active run and its bounded retry ledger."""
    if item.get("status") not in {"running", "pending"}:
        return None
    pressure = item.get("memoryPressureEvent") or {}
    check_id = pressure.get("CheckId") or item.get("retryingCheckId")
    if not check_id or check_id not in item.get("checkIds", []):
        return None
    attempts = item.get("crashRetryCounts", {}).get(check_id, 0)
    phase = "retrying"
    if pressure:
        phase = "pausing" if attempts < MAX_CHECK_CRASH_RETRIES else "exhausted"
        failed_checks = set(item.get("crashRetryCounts", {})) | set(item.get("crashedCheckIds", [])) | {check_id}
        if phase == "pausing" and (pressure.get("Workers", 1) <= 1 or len(failed_checks) > MAX_CRASH_RECOVERIES):
            phase = "unavailable"
    memory = bool(pressure) or any(event.get("checkId") == check_id
                                 for event in item.get("memoryBackoffEvents", []))
    return {"checkId": check_id, "phase": phase, "reason": "memory" if memory else "process",
            "attempt": max(1, attempts), "maxAttempts": MAX_CHECK_CRASH_RETRIES}


def process_check_batch(check_ids):
    """Bound SDK/cache lifetime; expensive inventories receive a fresh process of their own."""
    check_ids = [check for check in check_ids if check not in {"sddc_check_health_summary", "sddc_pre_check_ui"}] + [check for check in check_ids if check in {"sddc_check_health_summary", "sddc_pre_check_ui"}]
    batch = []
    for check_id in check_ids:
        if check_id in ISOLATED_CHECK_IDS:
            if not batch:
                batch.append(check_id)
            break
        batch.append(check_id)
        if len(batch) == MAX_CHECKS_PER_PROCESS:
            break
    return batch


def process_failure_reason(exit_code):
    code = exit_code & 0xFFFFFFFF
    if code in (0x800703E9, 0xC00000FD):
        cause = "a stack overflow"
    elif code in MEMORY_FAILURE_EXIT_CODES:
        cause = "an out-of-memory failure"
    else:
        cause = "an unexpected process termination"
    return f"PowerShell stopped because of {cause} (exit code {exit_code}, 0x{code:08X})."


def write_report(path, payload, *, replace_attempts=1):
    """Replace a private report atomically without following a destination symlink."""
    path = Path(path)
    if path.exists() or path.is_symlink():
        private_file(path)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        private_file(Path(temporary))
        for attempt in range(replace_attempts):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt + 1 == replace_attempts:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def scope_identity(value):
    return value.strip().rstrip(".").casefold() if isinstance(value, str) else ""


def _row_manager_candidates(row, scopes):
    recorded_manager = scope_identity(row.get("ExecutionManager"))
    instance = scope_identity(row.get("InstanceName"))
    component = scope_identity(row.get("Component"))
    target = scope_identity(row.get("TargetComponent"))
    by_instance = set()
    by_component = set()
    by_target = set()
    by_recorded_manager = set()
    for index, (host, aliases, suffixes) in enumerate(scopes):
        if recorded_manager and recorded_manager == host:
            by_recorded_manager.add(index)
        if instance in aliases:
            by_instance.add(index)
        if component.endswith(suffixes):
            by_component.add(index)
        if target and target == host:
            by_target.add(index)
    if recorded_manager and not by_recorded_manager:
        return None
    matches = [owners for owners in (by_recorded_manager, by_instance, by_component, by_target) if owners]
    if not matches:
        return set()
    return set.intersection(*matches) or None


def _manager_evidence(item, rows):
    environment_ids = set(item.get("environmentCheckIds", []))
    scopes = []
    for manager in item.get("vcf9Run", {}).get("sddcManagers", []):
        host = scope_identity(manager.get("fqdn"))
        aliases = {host, scope_identity(manager.get("instanceName"))} - {""}
        scopes.append((host, aliases, tuple(f" ({alias})" for alias in aliases)))
    for row in rows:
        if row["CheckId"] in environment_ids:
            yield row, set()
        else:
            yield row, _row_manager_candidates(row, scopes)


def has_conflicting_manager_evidence(item, rows):
    if item.get("environmentType") not in {"VCF9", "VCF9.1"}:
        return False
    return any(owners is None for _, owners in _manager_evidence(item, rows))


def _salvage_report(item, report):
    name = item.get("name")
    if isinstance(name, str) and name.strip():
        report["environmentName"] = name
    planned = set(item["checkIds"])
    valid = [row for row in report["results"] if result_matches_plan(row, planned)]
    if item.get("environmentType") in {"VCF9", "VCF9.1"}:
        valid = [row for row, owners in _manager_evidence(item, valid) if owners is not None]
    report["results"] = valid
    scope = report.get("scope", {})
    if not isinstance(scope, dict):
        report.pop("scope")
    elif scope_exclusions(scope) is None:
        scope.pop("excludedAreas")


def scope_completed_check_ids(report, planned, excluded_areas=()):
    """Return planned checks completed by a scope decision."""
    scope = report.get("scope")
    observations = scope.get("checkOutcomes") if isinstance(scope, dict) else None
    return {row["CheckId"] for row in (observations if isinstance(observations, list) else ())
            if result_check_id(row) in planned and row.get("Outcome") in ("mode", "endpoint", "domain", "absent")
            and (not isinstance(row.get("Area"), str) or row["Area"] not in excluded_areas)}


def incomplete_vcenter_check_ids(rows, vcenters):
    """Identify checks that lack outcomes for one or more planned vCenters."""
    expected = {scope_identity(host) for host in vcenters}
    if not expected:
        return set()
    coverage = {}
    for row in rows:
        if not is_per_vcenter_result(row) or row.get("ProcessFailure"):
            continue
        targets = coverage.setdefault(row["CheckId"], set())
        target = scope_identity(row.get("TargetComponent"))
        if target in expected and not is_unavailable_evidence(row):
            targets.add(target)
    return {check for check, targets in coverage.items() if not expected.issubset(targets)}


def completed_ids(item, report):
    """A manager-scoped check is complete only after every selected manager returned evidence."""
    planned = set(item["checkIds"])
    rows = [row for row in report.get("results", []) if is_valid_result(row) and row["CheckId"] in planned]
    incomplete_vcenter_checks = incomplete_vcenter_check_ids(rows, item.get("_plannedVCenterFqdns", []))
    if item.get("environmentType") not in {"VCF9", "VCF9.1"}:
        return (scope_completed_check_ids(report, planned) | {row["CheckId"] for row in rows}) - incomplete_vcenter_checks
    environment_ids = set(item.get("environmentCheckIds", []))
    managers = item.get("vcf9Run", {}).get("sddcManagers", [])
    identities = {}
    for row, owners in _manager_evidence(item, rows):
        if owners is None:
            continue
        targets = identities.setdefault(row["CheckId"], set())
        if len(owners) == 1:
            targets.update(owners)
    return {check_id for check_id, targets in identities.items()
            if check_id in environment_ids or (managers and len(targets) == len(managers) and
                (check_id != "vcenter_snapshot_size" or any(row.get("CheckId") == check_id and
                 row.get("Component") == "Fleet Appliances" for row in rows)))} - incomplete_vcenter_checks


def launch_completion_failure(item, report, catalog):
    """Require durable evidence for every launched check, independently of stdout markers."""
    if not isinstance(report, dict) or report.get("runId") != item["runId"]:
        return "PowerShell exited without a report for this scan."
    scope = report.get("scope", {})
    exclusions = scope_exclusions(scope)
    if (not isinstance(report.get("results"), list) or exclusions is None
            or not isinstance(scope.get("checkOutcomes", []), list)):
        return "PowerShell exited without a valid evidence report for this scan."
    if any(result_verdict(row) is None for row in report["results"]):
        return "PowerShell reported an invalid or missing result status."
    if any(result_check_id(row) is None for row in report["results"]):
        return "PowerShell reported an invalid or missing result check ID."
    planned = set(item["checkIds"])
    if any(not result_matches_plan(row, planned) for row in report["results"]):
        return "PowerShell reported a check outside the scan plan."
    if has_conflicting_manager_evidence(item, report["results"]):
        return "PowerShell reported conflicting SDDC Manager identities for a result."
    excluded = {row["area"] for row in exclusions}
    finished = completed_ids(item, report) | set(item.get("crashedCheckIds", []))
    missing = [check_id for check_id in item.get("launchedCheckIds", item["checkIds"])
               if check_id not in finished and catalog.get(check_id, {}).get("area") not in excluded]
    if missing or item.get("activeCheckId"):
        return "PowerShell exited before every selected check returned complete evidence."
    return None


def record_process_cancellation(directory, item):
    """Persist cancellation without replacing committed findings with fabricated check results."""
    report = _load_latest_findings_json(directory / "latest.json")
    if not isinstance(report, dict) or report.get("runId") != item["runId"] or not isinstance(report.get("results"), list):
        report = {"runId": item["runId"], "startedAt": item.get("runStartedAt"), "checkIds": item["checkIds"], "results": []}
    _salvage_report(item, report)
    finished = completed_ids(item, report) - {item.get("activeCheckId")}
    report["completedAt"] = datetime.now(timezone.utc).isoformat()
    report["execution"] = {**report.get("execution", {}), "status": "cancelled",
                           "reason": "The scan was cancelled. Completed findings were retained.",
                           "unassessedCheckIds": [check_id for check_id in item["checkIds"] if check_id not in finished]}
    summarize(report)
    persist_reports(directory, report)
    return report


def read_memory_pressure_event(directory, item, process_id):
    """Accept only an attempt-owned, bounded hardware resource signal, never Error text."""
    raw_path = item.get("memoryPressurePath")
    if not isinstance(raw_path, str) or not raw_path:
        return None
    path = Path(raw_path)
    if path.parent.resolve() != directory.resolve() or not path.name.startswith(f".memory-pressure-{item['runId']}-") or path.suffix != ".json":
        return None
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode) or metadata.st_size > 8192 or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        with path.open(encoding="utf-8-sig") as stream:
            payload = stream.read(8193)
        if len(payload) > 8192:
            return None
        event = json.loads(payload)
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(event, dict) or type(event.get("Version")) is not int or event["Version"] != 1 or event.get("RunId") != item["runId"] or type(event.get("ProcessId")) is not int or event["ProcessId"] != process_id or event.get("Reason") != "allocation-failure":
        return None
    if not isinstance(event.get("CheckId"), str) or event["CheckId"] not in RESUMABLE_HARDWARE_CHECK_IDS or event["CheckId"] not in item.get("launchedCheckIds", item["checkIds"]):
        return None
    if type(event.get("Workers")) is not int or not 1 <= event["Workers"] <= 50:
        return None
    return event


def native_memory_pressure_event(item, exit_code):
    """Recognize documented OOM exits only for the resumable hardware checks."""
    active = item.get("activeCheckId")
    if (exit_code & 0xFFFFFFFF) not in MEMORY_FAILURE_EXIT_CODES or not isinstance(active, str) or active not in RESUMABLE_HARDWARE_CHECK_IDS or active not in item.get("launchedCheckIds", item["checkIds"]):
        return None
    workers = item.get("hostWorkerCeiling", 10)
    settings = item.get("hardwareCollectionSettings", {})
    if settings.get("hardwareCollectionMode") == "Isolated" or (settings.get("hardwareCollectionMode") == "Automatic" and not item.get("domainExecution")):
        workers = min(workers, settings.get("hardwareCollectionMaxProcesses", 4))
    return {"CheckId": active, "Workers": workers, "Reason": "native-oom"}


def memory_backoff_update(item, event):
    """Lower only this run's temporary host ceiling, preserving its shared retry ledger."""
    previous = min(item.get("hostWorkerCeiling", event["Workers"]), event["Workers"])
    reduced = max(1, previous // 2)
    history = [*item.get("memoryBackoffEvents", []), {"checkId": event["CheckId"], "fromWorkers": previous,
               "toWorkers": reduced, "reason": event["Reason"]}]
    return {"hostWorkerCeiling": reduced, "memoryBackoffEvents": history}


def crash_recovery_plan(item, report, active, crashes, *, allow_retry=True):
    """Retry one interrupted check once, then retain its Error and continue pending checks."""
    if active not in item["checkIds"] or active in item.get("crashedCheckIds", []):
        return None
    attempts = dict(item.get("crashRetryCounts", {}))
    if len(set(attempts) | set(crashes)) > MAX_CRASH_RECOVERIES:
        return None
    retrying = allow_retry and attempts.get(active, 0) < MAX_CHECK_CRASH_RETRIES
    terminal = list(item.get("crashedCheckIds", [])) if retrying else crashes
    if retrying:
        attempts[active] = attempts.get(active, 0) + 1
    finished = completed_ids(item, report) - {active}
    pending = [check_id for check_id in item["checkIds"]
               if check_id not in finished and check_id not in terminal and check_id != active]
    if retrying:
        pending.insert(0, active)
    if not pending:
        return None
    return {"recoveryCheckIds": pending, "crashedCheckIds": terminal,
            "crashRetryCounts": attempts, "retryingCheckId": active if retrying else None}


def _assessed_vcenter_key(row):
    if (is_valid_result(row) and is_per_vcenter_result(row) and not row.get("ProcessFailure")
            and not is_unavailable_evidence(row) and result_verdict(row) in {"pass", "warning", "fail"}):
        if target := scope_identity(row.get("TargetComponent")):
            return row["CheckId"], target
    return None


def unsuperseded_vcenter_findings(results, retained):
    """Keep earlier evidence until the retry assesses the same check and vCenter."""
    if not retained:
        return []
    assessed = set()
    decisive = set()
    for row in results:
        if key := _assessed_vcenter_key(row):
            assessed.add(key)
            if result_verdict(row) != "warning":
                decisive.add(key)
    return [row for row in retained if (key := _assessed_vcenter_key(row))
            and key not in (decisive if is_blocking_failure(row) else assessed)]


def retry_report_seed(report, retry_check_ids, *, vcenters=(), retained=()):
    """Retry selected checks while keeping previous endpoint evidence available for reporting."""
    retry_ids = set(retry_check_ids)
    seed = {**report, "results": [row for row in report["results"] if result_check_id(row) not in retry_ids]}
    seed.pop("retainedVCenterResults", None)
    expected = {scope_identity(host) for host in vcenters}
    if expected:
        findings = unsuperseded_vcenter_findings(report["results"], retained)
        findings.extend(row for row in report["results"]
                        if (key := _assessed_vcenter_key(row)) and key[0] in retry_ids and key[1] in expected)
        if findings:
            seed["retainedVCenterResults"] = findings
    scope = report.get("scope")
    if isinstance(scope, dict) and isinstance(scope.get("checkOutcomes"), list):
        observations = [row for row in scope["checkOutcomes"] if result_check_id(row) not in retry_ids]
        if len(observations) != len(scope["checkOutcomes"]):
            seed["scope"] = {**scope, "checkOutcomes": observations}
            seed["scope"].pop("excludedAreas", None)
    summarize(seed)
    return seed


def discard_host_checkpoints(directory, run_id):
    """Remove redundant host evidence only after the complete report is durable."""
    if not run_id or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for character in run_id):
        raise ValueError("Invalid checkpoint run identity")
    root = directory / f".host-evidence-{run_id}"
    if root.is_symlink():
        raise OSError("Host checkpoint root must not be a symbolic link")
    try:
        shutil.rmtree(root)
    except FileNotFoundError:
        pass


def _discard_redundant_run_directory(path):
    """Remove a private run directory without following links or Windows junctions."""
    try:
        metadata = path.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"Run state must be an ordinary directory: {path.name}")
        shutil.rmtree(path)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        logger.warning("Could not remove redundant scan state at %s", path, exc_info=True)


def discard_sddc_check_state(directory, run_id):
    """Release SDDC Manager retry state after the supervisor verifies completion."""
    if not isinstance(run_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", run_id):
        raise ValueError("Invalid SDDC Manager run identity")
    for prefix in SDDC_STATE_PREFIXES:
        _discard_redundant_run_directory(directory / f"{prefix}{run_id}")


def _read_finalized_cleanup_report(path, html):
    try:
        for entry in (path, html):
            metadata = entry.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or not metadata.st_size
                    or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return None
        report = _load_json_file(path)
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            return None
        completed = datetime.fromisoformat(report.get("completedAt") or "")
        if completed.tzinfo is None:
            return None
        execution = report.get("execution", {})
        if (isinstance(execution, dict) and execution.get("status", "completed") in ("completed", "completed_with_errors")
                and not execution.get("unassessedCheckIds") and not execution.get("crashedCheckIds")):
            return report
    except (OSError, ValueError, TypeError, ReportSizeLimitError):
        return None


def discard_archived_scan_state(directory, current_run_id):
    """Reclaim older state only when its own finalized findings and HTML are present."""
    try:
        metadata = directory.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return
        names = {entry.name for entry in directory.iterdir()}
    except OSError:
        logger.warning("Could not inspect archived scan state at %s", directory, exc_info=True)
        return
    candidates = {}
    for name in names:
        if _LEGACY_READINESS_NAME.fullmatch(name):
            _discard_legacy_readiness_file(directory / name)
        match = _HISTORICAL_STATE_NAME.fullmatch(name)
        if match and match[2] != current_run_id:
            candidates.setdefault(match[2], {})[match[1]] = directory / name
    if not candidates:
        return
    for name in names:
        if not _FINAL_FINDINGS_NAME.fullmatch(name):
            continue
        html_name = name.removesuffix("-findings.json") + "-report.html"
        if html_name not in names or f"{name}.journal" in names:
            continue
        report = _read_finalized_cleanup_report(directory / name, directory / html_name)
        run_id = report.get("runId") if report else None
        if not isinstance(run_id, str) or run_id not in candidates:
            continue
        paths = candidates[run_id]
        prefixes = SDDC_STATE_PREFIXES
        if report.get("execution", {}).get("reportExportStatus") == "completed":
            prefixes = (*prefixes, ".domains-")
        for prefix in prefixes:
            if path := paths.pop(prefix, None):
                _discard_redundant_run_directory(path)
        if not paths:
            del candidates[run_id]
        if not candidates:
            break


def _discard_legacy_readiness_file(path):
    try:
        metadata = path.lstat()
        if stat.S_ISREG(metadata.st_mode) and not getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            path.unlink(missing_ok=True)
    except FileNotFoundError:
        pass
    except OSError:
        logger.warning("Could not remove legacy readiness cache at %s", path, exc_info=True)


def annotate_recovered_report(report, item):
    """Describe exhausted crashes separately from successfully retried check executions."""
    terminal = list(item.get("crashedCheckIds", []))
    attempts = dict(item.get("crashRetryCounts", {}))
    summarize(report)
    errors = report["summary"]["error"]
    reason = item.get("failureReason", "") if terminal else "Interrupted checks were retried once in fresh PowerShell processes."
    report["execution"] = {"status": "completed_with_errors" if terminal or errors else "completed",
                           "reason": reason, "crashedCheckIds": terminal,
                           "retriedCheckIds": list(attempts), "crashRetryCounts": attempts,
                           "memoryBackoffEvents": list(item.get("memoryBackoffEvents", []))}


def record_process_failure(directory, item, exit_code, catalog, reason=None, *, persist=True):
    """Retain committed findings and add an explicit unassessed outcome for the interrupted check."""
    run_id = item["runId"]
    report = _load_latest_findings_json(directory / "latest.json")
    if not isinstance(report, dict) or report.get("runId") != run_id or not isinstance(report.get("results"), list):
        report = {"runId": run_id, "startedAt": item.get("runStartedAt"), "checkIds": item["checkIds"], "results": []}
    active = item.get("activeCheckId")
    if active not in item["checkIds"]:
        active = None
    reason = reason or process_failure_reason(exit_code)
    _salvage_report(item, report)
    report["results"] = [row for row in report["results"]
                         if not (row["CheckId"] == active and row.get("ProcessFailure"))]
    check_id = active or "scan_execution"
    entry = catalog.get(check_id, {})
    detail = f"{reason} This check was not fully assessed. Completed findings were retained."
    failure = {
        "CheckId": check_id, "Area": entry.get("area", "Scan"),
        "DisplayName": entry.get("displayName", "Scan execution"), "Status": "Error",
        "Blocking": bool(entry.get("blocking", True)), "Detail": detail, "Exception": reason,
        "TargetComponent": item.get("name", ""), "Component": "Scan execution",
        "ProcessFailure": True,
        "Remediation": "Export the support bundle and investigate the process failure before treating this check as assessed.",
    }
    managers = item.get("vcf9Run", {}).get("sddcManagers", [])
    if active and item.get("environmentType") in {"VCF9", "VCF9.1"} and active not in item.get("environmentCheckIds", []) and managers:
        for manager in managers:
            name = manager.get("instanceName") or manager.get("fqdn")
            component = f"{failure['Area']} ({name})"
            if not any(row.get("CheckId") == active and row.get("Component") == component for row in report["results"]):
                report["results"].append({**failure, "Component": component, "TargetComponent": manager["fqdn"],
                                          "InstanceName": name if name != manager["fqdn"] else ""})
        if not any(row.get("CheckId") == active and row.get("ProcessFailure") for row in report["results"]):
            report["results"].append(failure)
    else:
        report["results"].append(failure)
    crashes = list(item.get("crashedCheckIds", []))
    if active and active not in crashes:
        crashes.append(active)
    finished = completed_ids(item, report)
    report["execution"] = {"status": "failed", "reason": reason, "exitCode": exit_code,
                           "crashedCheckIds": crashes,
                           "unassessedCheckIds": [check_id for check_id in item["checkIds"]
                                                  if check_id not in finished or check_id in crashes]}
    if item.get("memoryBackoffEvents"):
        report["execution"]["memoryBackoffEvents"] = item["memoryBackoffEvents"]
    report["completedAt"] = datetime.now(timezone.utc).isoformat()
    summarize(report)
    if persist:
        persist_reports(directory, report)
    return report, active, crashes, reason


def summarize(report):
    summary = {key: 0 for key in ("total", *RESULT_VERDICTS, "blockingFailures")}
    for row in report.get("results", []):
        status = result_verdict(row)
        if status is None or result_check_id(row) is None:
            continue
        summary["total"] += 1
        summary[status] += 1
        if status == "fail" and is_blocking_failure(row):
            summary["blockingFailures"] += 1
    report["summary"] = summary


def persist_reports(directory, report):
    """Update this run's snapshots and return the paths of its archived JSON copies."""
    targets = [directory / "latest.json"]
    try:
        started = datetime.fromisoformat(str(report.get("startedAt", "")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        started = None
    for path in directory.glob("*.json"):
        if path.name == "latest.json" or path.name.startswith("."):
            continue
        if started is not None and path.stat().st_mtime < started:
            continue
        candidate = _load_latest_findings_json(path)
        if isinstance(candidate, dict) and candidate.get("runId") == report["runId"]:
            targets.append(path)
    if len(targets) == 1:
        targets.append(directory / f"run-{report['runId']}.json")
    for target in targets:
        write_report(target, report)
    return targets[1:]
