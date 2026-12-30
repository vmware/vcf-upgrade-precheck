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
"""Environment CRUD/persistence and validation helpers for Start-VcfUpgradePrecheckServer.py."""

import ipaddress
import json
import logging
import os
import re
import stat
import sys
import tempfile
import uuid
import threading
from collections import OrderedDict, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from http import HTTPStatus
from itertools import chain, count
from pathlib import Path

from vcf_upgrade_precheck_server.check_catalog import _current_check_ids
from vcf_upgrade_precheck_server.json_utils import ReportSizeLimitError, _domain_report_snapshot, _journal_version, _load_json_file, _load_latest_findings_json, _report_file_version
from vcf_upgrade_precheck_server.paths import _config_dir, _data_dir, _findings_dir
from vcf_upgrade_precheck_server.workspace_lock import exclusive_file_lock
from vcf_upgrade_precheck_server.permissions import protect_paths
from vcf_upgrade_precheck_server.report_evidence import is_blocking_failure, is_unavailable_evidence, result_check_id, result_verdict

logger = logging.getLogger("VcfUpgradePrecheck-Server")

_ENVIRONMENTS_LOCK = threading.RLock()
_ENVIRONMENTS_TRANSACTION = threading.local()

_LAST_SCAN_SUMMARY_LIMIT = 128
_LAST_SCAN_SUMMARIES = OrderedDict()
_LAST_SCAN_SUMMARY_LOCK = threading.Lock()
_REPORT_RUN_ID_CACHE_LIMIT = 1024
_READINESS_CACHE_LIMIT = 64 * 1024
_READINESS_CACHE_SCHEMA = 1
_UNIX_EPOCH_TICKS = 621355968000000000

ENVIRONMENT_TYPES_SCHEMA_VERSION = 1
_FLAT_ENDPOINT_FIELDS = ("sddcManagerFqdn", "sddcManagerUser")
_ENVIRONMENT_FIELDS = (
    "id", "name", "environmentType", *_FLAT_ENDPOINT_FIELDS, "enableRootCredentialChecks",
    "endpoints", "integrations", "createdAt", "updatedAt", "migrationPath", "importDestination",
    "discoveredProducts", "managementResourcesForVcf9Upgrade",
)
_ENVIRONMENT_FIELD_NAMES = {name.casefold(): name for name in _ENVIRONMENT_FIELDS}

_SLUG_INVALID_CHARS = re.compile(r"[^A-Za-z0-9]+")


def _new_environment_id() -> str:
    """Matches Private/Environments.ps1's New-VcfUpgradePrecheckEnvironmentId (uuid4 hex[:12]) - both
    sides agree on the same id shape even though environments.json is written directly by this
    server (no PowerShell subprocess round-trip needed for a plain JSON list edit)."""
    return uuid.uuid4().hex[:12]


def _load_environment_types(base_directory: Path) -> dict:
    """Return Data/EnvironmentTypes.json's types map; raise ValueError for a missing file or an
    unsupported schemaVersion. Mirrors Get-VcfUpgradePrecheckEnvironmentType (Private/Environments.ps1)."""
    envelope = _load_json_file(_data_dir(base_directory) / "EnvironmentTypes.json")
    version = envelope.get("schemaVersion") if isinstance(envelope, dict) else None
    if version != ENVIRONMENT_TYPES_SCHEMA_VERSION or not isinstance(envelope.get("types"), dict):
        raise ValueError(
            f"EnvironmentTypes.json has schema version {version!r} (or is missing) but this server "
            f"requires {ENVIRONMENT_TYPES_SCHEMA_VERSION}. Re-run Initialize-VcfUpgradePrecheck -RefreshData."
        )
    return envelope["types"]


def _environments_path(base_directory: Path) -> Path:
    return _config_dir(base_directory) / "environments.json"


@contextmanager
def environments_transaction(base_directory: Path):
    path = _environments_path(base_directory).resolve().with_suffix(".json.lock")
    with _ENVIRONMENTS_LOCK:
        held = getattr(_ENVIRONMENTS_TRANSACTION, "paths", set())
        if path in held:
            yield
            return
        if sys.platform == "win32" and not path.parent.is_dir():
            path.parent.mkdir(parents=True, exist_ok=True)
            protect_paths([base_directory, path.parent])
        with exclusive_file_lock(path, timeout=15):
            _ENVIRONMENTS_TRANSACTION.paths = held | {path}
            try:
                yield
            finally:
                _ENVIRONMENTS_TRANSACTION.paths = held


def _load_environments(base_directory: Path) -> list:
    with environments_transaction(base_directory):
        return _load_environments_locked(base_directory)


def _load_environments_locked(base_directory: Path) -> list:
    """Loads environments.json, migrating a legacy single-target settings.json into it the first
    time this is called if environments.json does not exist yet - so an existing
    single-environment user's setup is not lost. Mirrors Private/Environments.ps1's
    Get-VcfUpgradePrecheckEnvironment migration logic; implemented independently here since this
    server is what actually serves the browser UI (Get-VcfUpgradePrecheckEnvironment exists so
    Invoke-VcfUpgradePrecheck/CLI users get the same capability from the module directly)."""
    environments_path = _environments_path(base_directory)
    environments = _load_json_file(environments_path)
    if environments is not None:
        if isinstance(environments, dict):
            environments = [environments]
        environments = [
            {_ENVIRONMENT_FIELD_NAMES.get(key.casefold(), key): value for key, value in environment.items()}
            for environment in environments
        ]
        seen_ids = set()
        for environment in environments:
            identifier = environment.get("id")
            if isinstance(identifier, str) and identifier:
                normalized_id = identifier.casefold()
                if normalized_id in seen_ids:
                    raise ValueError(f"Multiple saved environments use ID '{identifier}'.")
                seen_ids.add(normalized_id)
            _restore_discovered_networks_endpoints(environment)
        return environments

    settings = _load_json_file(_config_dir(base_directory) / "settings.json") or {}
    fqdn = settings.get("SddcManagerFqdn")
    username = settings.get("SddcManagerUser")
    if not fqdn or not username:
        return []

    now = datetime.now(timezone.utc).isoformat()
    migrated = [
        {
            "id": _new_environment_id(),
            "name": fqdn,
            "sddcManagerFqdn": fqdn,
            "sddcManagerUser": username,
            "enableRootCredentialChecks": False,
            "createdAt": now,
            "updatedAt": now,
        }
    ]
    _save_environments(base_directory, migrated)
    logger.info("Migrated settings.json's single SDDC Manager target into environments.json as %r.", fqdn)
    return migrated


def _save_environments(base_directory: Path, environments: list) -> None:
    """Writes environments.json atomically - same durability goal as
    Private/Environments.ps1's Save-VcfUpgradePrecheckEnvironment."""
    with environments_transaction(base_directory):
        _write_config_json_atomically(base_directory, _environments_path(base_directory), environments)


def _write_config_json_atomically(base_directory: Path, target_path: Path, payload) -> None:
    """Writes atomically (temp file in the same directory, then os.replace) so a reader never
    observes a partially-written file. On Windows, protecting paths starts a PowerShell process,
    so existing directories (secured at startup, with an inheritable owner-only rule the temp
    file picks up) are not re-protected on every save."""
    directories = [base_directory, target_path.parent]
    directories_existed = all(directory.is_dir() for directory in directories)
    for directory in directories:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp_path = target_path.with_suffix(f".{uuid.uuid4().hex}.tmp")
    try:
        os.close(os.open(temp_path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600))
        if sys.platform != "win32" or not directories_existed:
            protect_paths([*directories, temp_path])
        temp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temp_path, target_path)
    finally:
        temp_path.unlink(missing_ok=True)


def _discovered_domains_path(base_directory: Path) -> Path:
    return _config_dir(base_directory) / "discovered-domains.json"


def environment_notes_response(base_directory: Path, environment_id: str, *, body=None, write=False):
    with environments_transaction(base_directory):
        environment = next((env for env in _load_environments_locked(base_directory) if env["id"] == environment_id), None)
        if environment is None:
            return HTTPStatus.NOT_FOUND, {"error": "This environment no longer exists."}
        path = _config_dir(base_directory) / "environment-notes" / f"{environment_id}.json"
        try:
            notes = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            notes = []
        if not isinstance(notes, list):
            raise ValueError("The environment notes file has an invalid format.")
        if not write:
            return HTTPStatus.OK, {"notes": notes}
        error = _apply_environment_note_change(notes, body)
        if error is not None:
            return error
        _write_config_json_atomically(base_directory, path, notes)
        return HTTPStatus.OK, {"notes": notes}


def _apply_environment_note_change(notes: list, body):
    if not isinstance(body, dict) or body.get("action") not in ("add", "edit", "delete"):
        return HTTPStatus.BAD_REQUEST, {"error": "Choose an action for this note."}
    action = body["action"]
    if action != "add":
        existing = next((note for note in notes if note["id"] == body.get("id")), None)
        if not existing or existing["updatedAt"] != body.get("updatedAt"):
            return HTTPStatus.CONFLICT, {"error": "This note changed. Reopen Notes to see the latest version."}
        if action == "delete":
            notes.remove(existing)
            return None

    content = body.get("text")
    if not isinstance(content, str) or not content.strip() or len(content) > 4000 or "\0" in content:
        return HTTPStatus.BAD_REQUEST, {"error": "Enter a note between 1 and 4,000 characters."}
    now = datetime.now(timezone.utc).isoformat()
    if action == "edit":
        existing.update(text=content.strip(), updatedAt=now)
        return None

    link = {}
    for key in ("checkId", "checkName", "checkScope", "finding"):
        value = body.get(key, "")
        if not isinstance(value, str) or len(value) > 500 or "\0" in value:
            return HTTPStatus.BAD_REQUEST, {"error": "The check reference is invalid."}
        if value.strip():
            link[key] = value.strip()
    run_id = body.get("runId", "")
    if not isinstance(run_id, str) or (run_id and not re.fullmatch(r"[0-9A-Za-z_-]{1,64}", run_id)):
        return HTTPStatus.BAD_REQUEST, {"error": "The source scan is invalid."}
    if run_id:
        link["runId"] = run_id
    if len(notes) >= 200:
        return HTTPStatus.BAD_REQUEST, {"error": "This notebook has 200 notes. Delete a note before adding another."}
    notes.insert(0, {"id": uuid.uuid4().hex, "text": content.strip(), "createdAt": now, "updatedAt": now, **link})
    return None


def _vcf9_manager_names(environment: dict) -> dict:
    """Lower-cased SDDC Manager FQDN -> display name for a VCF 9 environment's saved managers."""
    entries = ((environment.get("endpoints") or {}).get("sddc_manager")) or []
    entries = [entries] if isinstance(entries, dict) else entries
    return {
        str(entry.get("fqdn") or "").strip().rstrip(".").lower(): str(entry.get("instanceName") or entry.get("fqdn") or "")
        for entry in entries if isinstance(entry, dict) and entry.get("fqdn")
    }


def _sddc_manager_fqdn_of(environment: dict) -> str:
    """Identity of the SDDC Manager(s) a discovery belongs to; changes when they are re-targeted."""
    if environment.get("environmentType") in {"VCF9", "VCF9.1"}:
        return ",".join(sorted(_vcf9_manager_names(environment)))
    return str(environment.get("sddcManagerFqdn") or "").strip().lower()


def _enrich_discovered_domains(environment: dict, domains: list) -> list:
    """Stamp each discovered domain with the owning environment and SDDC Manager so same-named
    domains from different environments (or VCF 9 managers) stay distinguishable."""
    is_vcf9 = environment.get("environmentType") in {"VCF9", "VCF9.1"}
    manager_names = _vcf9_manager_names(environment) if is_vcf9 else {}
    enriched = []
    for domain in domains:
        if not isinstance(domain, dict) or not domain.get("name"):
            continue
        manager_fqdn = str(domain.get("sddcManagerFqdn") or environment.get("sddcManagerFqdn") or "")
        stamped = {**domain, "environmentId": environment["id"], "environmentName": environment.get("name", ""),
                   "sddcManagerFqdn": manager_fqdn}
        if is_vcf9:
            stamped["environmentType"] = environment["environmentType"]
            stamped["sddcManagerName"] = manager_names.get(manager_fqdn.strip().rstrip(".").lower(), manager_fqdn)
        enriched.append(stamped)
    return enriched


_discovery_epoch = uuid.uuid4().hex
_discovery_sequence = count()


def _next_discovery_sequence() -> int:
    return next(_discovery_sequence)


def _store_discovered_domains(
    base_directory: Path, environment: dict, domains: list, discovery_sequence: int | None = None,
    *, publish: bool = True,
) -> bool:
    """Publish discovery for the current environment unless a newer request already published."""
    if discovery_sequence is None:
        discovery_sequence = _next_discovery_sequence()
    path = _discovered_domains_path(base_directory)
    target = _sddc_manager_fqdn_of(environment)
    with environments_transaction(base_directory):
        current = next((entry for entry in _load_environments_locked(base_directory)
                        if entry.get("id") == environment["id"]), None)
        if (current is None or current.get("updatedAt") != environment.get("updatedAt")
                or _sddc_manager_fqdn_of(current) != target):
            return False
        cache = _load_json_file(path)
        cache = cache if isinstance(cache, dict) else {}
        previous = cache.get(environment["id"])
        if (
            isinstance(previous, dict)
            and previous.get("discoveryEpoch") == _discovery_epoch
            and isinstance(previous.get("discoverySequence"), int)
            and previous["discoverySequence"] > discovery_sequence
        ):
            return False
        if not publish:
            return True
        cache[environment["id"]] = {
            "sddcManagerFqdn": target,
            "discoveredAt": datetime.now(timezone.utc).isoformat(),
            "discoveryEpoch": _discovery_epoch,
            "discoverySequence": discovery_sequence,
            "domains": domains,
        }
        _write_config_json_atomically(base_directory, path, cache)
        return True


def _load_discovered_domains(base_directory: Path, environments: list) -> dict:
    """Cached discoveries keyed by environment id, dropping entries for deleted environments and
    for environments whose SDDC Manager FQDN changed since the discovery."""
    cache = _load_json_file(_discovered_domains_path(base_directory))
    if not isinstance(cache, dict):
        return {}
    current = {env["id"]: env for env in environments if isinstance(env, dict) and "id" in env}
    result = {}
    for environment_id, entry in cache.items():
        environment = current.get(environment_id)
        if environment is None or not isinstance(entry, dict) or not isinstance(entry.get("domains"), list):
            continue
        if entry.get("sddcManagerFqdn") != _sddc_manager_fqdn_of(environment):
            continue
        result[environment_id] = {"discoveredAt": entry.get("discoveredAt"),
                                  "domains": _enrich_discovered_domains(environment, entry["domains"])}
    return result


def _slugify_environment_name(name: str) -> str:
    """Turns a friendly environment name into a filesystem-safe Findings/ subdirectory segment -
    the user's casing preserved, non-alphanumeric runs collapsed to a single hyphen, leading/trailing hyphens
    stripped. Falls back to "environment" for a name that slugifies to nothing (e.g. one made
    entirely of punctuation), so a Findings path segment is never empty. Results are scanned by a
    human browsing Findings/ on disk, so the folder should read as the environment's name, not an
    opaque environment id - the id remains the stable lookup key everywhere else (environments.json,
    the queue, the browser's API calls); only the Findings/ path segment is name-derived, and is
    therefore recomputed from whatever the name currently is, not cached from when the environment
    was created."""
    slug = _SLUG_INVALID_CHARS.sub("-", name.strip()).strip("-")
    return slug or "environment"


def _findings_directory_lookup(base_directory: Path):
    try:
        entries = sorted(entry.name for entry in _findings_dir(base_directory).iterdir() if entry.is_dir())
    except OSError:
        entries = []
    folded = {}
    for name in entries:
        folded.setdefault(name.casefold(), name)
    return set(entries), folded


def _findings_slug_for_name(base_directory: Path, name: str, directory_lookup=None) -> str:
    """Returns the Findings/ subdirectory segment for an environment name, reusing an existing
    directory whose name differs only in case. Windows and macOS filesystems fold case while Linux
    does not, so without this a name's casing could split one environment's history across two
    directories on Linux only."""
    slug = _slugify_environment_name(name)
    entries, folded = _findings_directory_lookup(base_directory) if directory_lookup is None else directory_lookup
    if slug in entries:
        return slug
    return folded.get(slug.casefold(), slug)


def _findings_slug_for_environment_id(base_directory: Path, environment_id: str) -> str:
    """Resolves an environment id to the Findings/ subdirectory its runs are (or would be)
    written under, using whatever the environment is named right now - a rename takes effect for
    the next run, not retroactively, since renaming a Findings/ directory out from under a
    possibly-in-progress run would be its own hazard. Returns "" if the id is unknown."""
    environment = next((env for env in _load_environments(base_directory) if env.get("id") == environment_id), None)
    return _findings_slug_for_name(base_directory, environment["name"]) if environment else ""


def _last_scan_report_version(path: Path):
    """Identify both checkpoint and journal, including same-size atomic replacements."""
    versions = []
    journal = path.with_name(f"{path.name}.journal")
    snapshot = _domain_report_snapshot(path, journal)
    sources = (path, journal) if snapshot is None else (path, journal, snapshot)
    for source in sources:
        try:
            stat = source.stat()
        except FileNotFoundError:
            versions.append(None)
        except OSError:
            return None
        else:
            versions.append((stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns))
    return tuple(versions)


def _scan_execution_incomplete(report):
    execution = report.get("execution") or {}
    return (not isinstance(execution, dict)
            or execution.get("status") in ("cancelled", "running", "failed")
            or bool(execution.get("unassessedCheckIds")))


def _completed_report_summary(latest, *, include_empty=False):
    """Project completed report counts without retaining its evidence graph."""
    summary = latest.get("summary") if isinstance(latest, dict) else None
    if not isinstance(summary, dict) or not latest.get("completedAt"):
        return None
    if _scan_execution_incomplete(latest):
        return None
    results = latest.get("results", [])
    if not isinstance(results, list):
        return None
    if results:
        counts = {"pass": 0, "warning": 0, "error": 0, "fail": 0, "skipped": 0}
        for row in results:
            status = result_verdict(row)
            if status is None or result_check_id(row) is None:
                return None
            counts[status] += 1
        summary = {**counts, "total": len(results)}
    passed = summary.get("pass") or 0
    warning = summary.get("warning") or 0
    error = summary.get("error") or 0
    failed = summary.get("fail") or 0
    skipped = summary.get("skipped") or 0
    evaluated = (summary.get("total") or 0) - skipped
    if evaluated < 0 or (evaluated == 0 and not include_empty):
        return None
    return {
        "completedAt": latest["completedAt"],
        "pass": passed,
        "warning": warning,
        "error": error,
        "fail": failed,
        "total": evaluated,
        "skipped": skipped,
        "passPercent": int(passed * 100 / evaluated) if evaluated else 0,
    }


def _archived_scan_summary(directory, interrupted_run_id):
    """Look for the newest completed scan in the environment's saved reports."""
    candidates = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name.startswith(".") or not (
                    entry.name.endswith("-findings.json")
                    or (entry.name.startswith("run-") and entry.name.endswith(".json"))
                ):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        candidates.append((entry.stat(follow_symlinks=False).st_mtime_ns, entry.name))
                except OSError:
                    continue
    except OSError:
        return None

    for _, name in sorted(candidates, reverse=True):
        try:
            report = _load_latest_findings_json(directory / name)
        except ValueError:
            continue
        if not isinstance(report, dict) or (interrupted_run_id is not None and report.get("runId") == interrupted_run_id):
            continue
        summary = _completed_report_summary(report, include_empty=True)
        if summary is not None:
            return summary if summary["total"] else None
    return None


def _last_scan_summary(base_directory: Path, environment: dict, directory_lookup=None, *, active_run_id=None):
    """Keep the last completed scan visible while another scan is in progress or interrupted."""
    path = _findings_dir(base_directory) / _findings_slug_for_name(base_directory, environment.get("name", ""), directory_lookup) / "latest.json"
    key = os.fspath(path.absolute())
    for _ in range(2):
        version = _last_scan_report_version(path)
        cached = None
        with _LAST_SCAN_SUMMARY_LOCK:
            entry = _LAST_SCAN_SUMMARIES.get(key)
            if version is not None and entry is not None and entry[0] == version and (
                active_run_id is None or entry[2] != active_run_id
            ):
                _LAST_SCAN_SUMMARIES.move_to_end(key)
                cached = dict(entry[1])
            else:
                _LAST_SCAN_SUMMARIES.pop(key, None)
        if cached is not None:
            if _last_scan_report_version(path) == version:
                return cached
            continue
        report = _load_latest_findings_json(path)
        run_id = report.get("runId") if isinstance(report, dict) else None
        interrupted = isinstance(report, dict) and (
            _scan_execution_incomplete(report)
            or (run_id is not None and (run_id == active_run_id or not report.get("completedAt")))
        )
        result = _archived_scan_summary(path.parent, run_id) if interrupted else _completed_report_summary(report)
        after = _last_scan_report_version(path)
        if version is not None and after is not None and version != after:
            continue
        if result is not None and not interrupted and version is not None and after == version:
            with _LAST_SCAN_SUMMARY_LOCK:
                _LAST_SCAN_SUMMARIES[key] = (version, dict(result), run_id)
                _LAST_SCAN_SUMMARIES.move_to_end(key)
                while len(_LAST_SCAN_SUMMARIES) > _LAST_SCAN_SUMMARY_LIMIT:
                    _LAST_SCAN_SUMMARIES.popitem(last=False)
        return result
    return None


def _has_skipped_host_evidence(value) -> bool:
    """Recognize persisted host-unavailability evidence, including nested host rows."""
    if isinstance(value, list):
        return any(_has_skipped_host_evidence(item) for item in value)
    if not isinstance(value, dict):
        return False
    if str(value.get("Status", "")).lower() == "skipped":
        for detail in value.values():
            if isinstance(detail, str) and (
                (detail.startswith("Host is not connected (") and "; not assessed. See ESX Host Connectivity." in detail)
                or detail == "Direct host API could not be reached; further direct requests were skipped for this run. Verify host API connectivity and rerun."
            ):
                return True
    return any(_has_skipped_host_evidence(item) for item in value.values() if isinstance(item, (dict, list)))


def _skipped_host_check_ids(report: dict) -> list[str]:
    """Identify checks that omitted unavailable hosts regardless of their overall status."""
    results = report.get("results")
    if not isinstance(results, list):
        return []
    return _current_check_ids([
        check_id for result in results
        if (check_id := result_check_id(result)) is not None and _has_skipped_host_evidence(result)
    ])


def _rerun_eligible_check_ids(report: dict, include_skipped_hosts: bool = False) -> list[str]:
    """Identify issue checks and, optionally, checks that skipped unavailable hosts."""
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("No usable previous findings report. Run a normal scan first.")
    retry_ids = set()
    retry_statuses = {"warning", "fail", "error"}
    for result in report["results"]:
        if not isinstance(result, dict):
            raise ValueError("The previous findings report contains an invalid result.")
        status = result_verdict(result)
        check_id = result_check_id(result)
        if status is None or check_id is None:
            raise ValueError("The previous findings report contains an invalid check ID or status.")
        if status in retry_statuses or (include_skipped_hosts and _has_skipped_host_evidence(result)):
            retry_ids.add(check_id)
    return _current_check_ids(sorted(retry_ids))


def _issue_check_ids(report: dict, candidate_ids: list[str], include_skipped_hosts: bool = False) -> list[str]:
    current_retry_ids = set(_rerun_eligible_check_ids(report, include_skipped_hosts))
    return [check_id for check_id in _current_check_ids(candidate_ids) if check_id in current_retry_ids]


_DELTA_ISSUE_STATUSES = {"fail", "warning", "error"}
_INCOMPLETE_BASELINE_STATUSES = {"cancelled", "failed", "running"}
_UPGRADE_PATH_CHECK_IDS = {
    "sddc_component_upgrade_path", "vsphere_component_upgrade_path", "vcf_management_appliance_upgrade_path",
}


def _delta_result_key(result: dict, *, use_manager: bool = False) -> tuple:
    target = str(result.get("TargetComponent") or "")
    address = target.strip().removesuffix(".")
    if ("." in address or ":" in address) and _is_valid_host_or_ip(address):
        target = address.casefold()
    instance = str(result.get("InstanceName") or "")
    component = str(result.get("Component") or "")
    manager = _comparison_manager(result) if use_manager else ""
    if manager:
        suffix = f" ({instance or result['ExecutionManager'].strip()})"
        if component[-len(suffix):].casefold() == suffix.casefold():
            component = component[:-len(suffix)]
    owner = ("manager", manager) if manager else instance
    return (str(result.get("CheckId") or ""), str(result.get("Domain") or "").strip().lower(), target, owner, component)


def _comparison_manager(result: dict) -> str:
    manager = result.get("ExecutionManager") if isinstance(result, dict) else None
    return manager.strip().removesuffix(".").casefold() if isinstance(manager, str) else ""


@dataclass(slots=True)
class _DeltaScopeCounts:
    valid: int = 0
    assessed: int = 0
    invalid: int = 0
    issues: int = 0
    blocking: int = 0
    passes: int = 0


def _delta_scope_aliases(current, previous):
    aliases = {}
    for result in chain(current.get("results") or [], previous.get("results") or []):
        if result_check_id(result) is None or not _comparison_manager(result):
            continue
        legacy = _delta_result_key(result)
        owned = _delta_result_key(result, use_manager=True)
        if aliases.setdefault(legacy, owned) != owned:
            aliases[legacy] = None
    return aliases


def _delta_domain_aliases(current, previous, scope_aliases):
    aliases = {}
    for result in chain(current.get("results") or [], previous.get("results") or []):
        if result_check_id(result) is None or not result.get("Domain"):
            continue
        key = _delta_result_key(result, use_manager=True)
        check, domain, target, owner, component = key
        if domain and ("." in target or ":" in target) and _is_valid_host_or_ip(target):
            unassigned = [(check, "", target, owner, component)]
            if _comparison_manager(result):
                _, _, _, instance, legacy_component = _delta_result_key(result)
                if instance or legacy_component:
                    unassigned.append((check, "", target, instance, legacy_component))
            key = scope_aliases.get(key) or key
            for alias in unassigned:
                if aliases.setdefault(alias, key) != key:
                    aliases[alias] = None
    return aliases


def _delta_counts_by_scope(report: dict, *, aliases, domain_aliases) -> dict:
    results = report.get("results") if isinstance(report, dict) else None
    counts_by_scope = defaultdict(_DeltaScopeCounts)
    for result in results if isinstance(results, list) else ():
        if result_check_id(result) is None:
            continue
        key = _delta_result_key(result, use_manager=True)
        key = aliases.get(key) or key
        counts = counts_by_scope[domain_aliases.get(key) or key]
        verdict = result_verdict(result)
        if verdict is None:
            counts.invalid += 1
            continue
        if verdict == "skipped":
            continue
        counts.valid += 1
        assessed = verdict != "error" and not is_unavailable_evidence(result)
        counts.assessed += assessed
        if verdict in _DELTA_ISSUE_STATUSES:
            counts.issues += 1
            counts.blocking += verdict == "fail" and is_blocking_failure(result)
        elif verdict == "pass" and assessed:
            counts.passes += 1
    return counts_by_scope


def _previous_report_path(environment_findings_dir: Path, current_run_id: str, current_completed_at=None, *, before=None):
    """Newest saved per-run report; findings filenames win ties over run-only filenames."""
    if not environment_findings_dir.is_dir() or not current_run_id:
        return None
    current_leaf = None
    if current_completed_at:
        try:
            completed = datetime.fromisoformat(current_completed_at).astimezone()
        except (TypeError, ValueError):
            completed = None
        if completed is not None:
            current_leaf = os.path.normcase(f"{environment_findings_dir.name}-{completed:%Y%m%d-%H%M%S}-findings.json")
    flags = re.IGNORECASE if os.path.normcase("A") == "a" else 0
    finding_match = re.compile(r".*-findings\.json", flags | re.DOTALL).fullmatch
    run_match = re.compile(r"run-.*\.json", flags | re.DOTALL).fullmatch
    try:
        entries = os.scandir(environment_findings_dir)
    except OSError:
        return None
    best_name, best_time, best_finding = None, None, False
    with entries:
        while True:
            try:
                entry = next(entries)
            except StopIteration:
                break
            except OSError:
                return None
            finding = finding_match(entry.name) is not None
            if not finding and run_match(entry.name) is None:
                continue
            if current_run_id in entry.name or os.path.normcase(entry.name) == current_leaf:
                continue
            modified = entry.stat().st_mtime
            if before is not None and modified > before:
                continue
            if best_name is None or modified > best_time or (modified == best_time and finding and not best_finding):
                best_name, best_time, best_finding = entry.name, modified, finding
    return environment_findings_dir / best_name if best_name is not None else None


def _comparison_targets(report):
    targets = report.get("comparisonTargets")
    if isinstance(targets, dict):
        return targets
    targets = defaultdict(lambda: defaultdict(set))
    scope = report.get("scope") or {}
    requested = scope.get("requestedVcfDestinationRelease") if isinstance(scope, dict) else None
    if isinstance(requested, str) and requested.strip():
        targets["requested"][""].add(requested.strip().casefold())
    results = report.get("results")
    for result in results if isinstance(results, list) else ():
        if result_check_id(result) not in _UPGRADE_PATH_CHECK_IDS:
            continue
        manager = _comparison_manager(result)
        selected = result.get("Destination")
        if isinstance(selected, str) and selected.strip():
            key = f"{result['CheckId']}:requested"
            targets[key][manager].add(selected.strip().casefold())
        for field in ("HostDetails", "Rows"):
            entries = result.get(field)
            for entry in entries if isinstance(entries, list) else ():
                if not isinstance(entry, dict):
                    continue
                component, version = entry.get("Component"), entry.get("DestinationVersion")
                if isinstance(component, str) and component and isinstance(version, str) and version.strip():
                    targets[component.casefold()][manager].add(version.strip().casefold())
    return targets


def _comparison_target_changed(current, previous):
    current_targets, previous_targets = _comparison_targets(current), _comparison_targets(previous)
    for key in current_targets.keys() & previous_targets.keys():
        now, before = current_targets[key], previous_targets[key]
        if now.keys() - {""} and before.keys() - {""}:
            if any(now[owner] != before[owner] for owner in now.keys() & before.keys()):
                return True
        elif set().union(*now.values()) != set().union(*before.values()):
            return True
    return False


def _incomplete_comparison_baseline(report):
    execution = report.get("execution")
    status = execution.get("status") if isinstance(execution, dict) else None
    return isinstance(status, str) and status.casefold() in _INCOMPLETE_BASELINE_STATUSES


def _compact_delta_report(report):
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        return None
    fields = ("CheckId", "Domain", "TargetComponent", "InstanceName", "Component", "ExecutionManager", "Status", "Blocking")
    results = []
    for row in report["results"]:
        if not isinstance(row, dict):
            continue
        projection = {key: row[key] for key in fields if key in row}
        if is_unavailable_evidence(row):
            projection["EvidenceUnavailable"] = True
        results.append(projection)
    compact = {"runId": report.get("runId"), "completedAt": report.get("completedAt"), "results": results}
    for field in ("environmentName", "sddcManagerFqdn", "vcenterFqdn"):
        if isinstance(report.get(field), str):
            compact[field] = report[field]
    if targets := _comparison_targets(report):
        compact["comparisonTargets"] = targets
    return compact


def _report_completion_time(report):
    try:
        completed = datetime.fromisoformat(report.get("completedAt") or "")
        return completed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _load_comparison_archive(path):
    try:
        return _load_latest_findings_json(path)
    except ReportSizeLimitError:
        return None


def _comparison_endpoints(value):
    return {address for part in value.split(",") if (address := part.strip().rstrip(".").casefold())} if isinstance(value, str) else set()


def _comparison_environment_matches(current, candidate, endpoints):
    name, candidate_name = current.get("environmentName"), candidate.get("environmentName")
    if isinstance(name, str) and name and isinstance(candidate_name, str) and candidate_name and name.casefold() != candidate_name.casefold():
        return False
    for field, addresses in endpoints.items():
        other = _comparison_endpoints(candidate.get(field))
        if other:
            return not addresses.isdisjoint(other)
    return True


def _report_archive_candidates(directory):
    candidates = []
    for path in directory.iterdir() if directory.is_dir() else ():
        name = path.name.casefold()
        if not (name.startswith("run-") and name.endswith(".json") or name.endswith("-findings.json")):
            continue
        try:
            metadata = path.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(metadata.st_mode):
            candidates.append((path, metadata.st_mtime_ns))
    candidates.sort(key=lambda entry: (not entry[0].name.casefold().endswith("-findings.json"),
                                       -(entry[1] // 100), entry[0].name.encode("utf-16-be", errors="surrogatepass")))
    return candidates


def _archived_run_id(report):
    if isinstance(report, dict) and isinstance(report.get("results"), list):
        run_id = report.get("runId")
        return run_id if isinstance(run_id, str) and run_id else None
    return None


def _readiness_cache_path(path):
    directory = path.parent
    if directory.name.lower() == "findings" and (
        directory.parent.name.lower() != "findings" or (directory.parent / "Run").is_dir()
    ):
        runtime = directory.parent / "Run"
        parents = (runtime, runtime / "Readiness")
    elif directory.parent.name.lower() == "findings":
        runtime = directory.parent.parent / "Run"
        parents = (runtime, runtime / "Readiness", runtime / "Readiness" / directory.name)
    else:
        parents = (directory / ".readiness-cache",)
    for parent in parents:
        try:
            metadata = parent.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Readiness cache directory must not be linked")
    return parents[-1] / f"{path.name}.readiness"


def _readiness_archive_metadata(path):
    """Read or rebuild the bounded metadata cache shared with the PowerShell report exporter."""
    journal = path.with_name(f"{path.name}.journal")
    version = None
    cache_path = None
    try:
        cache_path = _readiness_cache_path(path)
        source = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(source.st_mode):
            return None
        if not journal.exists():
            version = [source.st_size, source.st_mtime_ns // 100 + _UNIX_EPOCH_TICKS]
            info = cache_path.stat(follow_symlinks=False)
            if (stat.S_ISREG(info.st_mode) and info.st_size <= _READINESS_CACHE_LIMIT
                    and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                with cache_path.open("rb") as stream:
                    cache = json.loads(stream.read(_READINESS_CACHE_LIMIT + 1))
                if (isinstance(cache, dict) and cache.get("schema") == _READINESS_CACHE_SCHEMA
                        and cache.get("source") == version):
                    metadata = cache.get("report")
                    if isinstance(metadata, dict) and isinstance(metadata.get("runId"), str) and metadata["runId"]:
                        return metadata
    except (OSError, ValueError, RecursionError):
        pass

    report = _load_comparison_archive(path)
    if not _archived_run_id(report):
        return None
    fields = ("runId", "completedAt", "environmentName", "sddcManagerFqdn", "vcenterFqdn")
    metadata = {key: report[key] for key in fields if isinstance(report.get(key), str)}
    execution = report.get("execution")
    if isinstance(execution, dict) and isinstance(execution.get("status"), str):
        metadata["execution"] = {"status": execution["status"]}
    try:
        if (version is not None and not journal.exists()
                and _journal_version(path.stat(follow_symlinks=False)) == _journal_version(source)):
            payload = json.dumps({"schema": _READINESS_CACHE_SCHEMA, "source": version, "report": metadata})
            if len(payload) <= _READINESS_CACHE_LIMIT:
                cache_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor, temporary = tempfile.mkstemp(prefix=".readiness-", suffix=".tmp", dir=cache_path.parent)
                try:
                    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                        stream.write(payload)
                    os.replace(temporary, cache_path)
                finally:
                    Path(temporary).unlink(missing_ok=True)
    except OSError:
        pass
    return metadata


def _find_archived_report(candidates, run_id, *, use_readiness_cache=False):
    for index, (path, _) in enumerate(candidates):
        if path.name.casefold().endswith("-findings.json"):
            if use_readiness_cache:
                metadata = _readiness_archive_metadata(path)
                archive_id = metadata.get("runId") if metadata else None
            else:
                archive_id = _versioned_run_id(path, cache=index < _REPORT_RUN_ID_CACHE_LIMIT)
            if archive_id != run_id:
                continue
        elif path.name.casefold() != f"run-{run_id}.json".casefold():
            continue
        candidate = _load_comparison_archive(path)
        if _archived_run_id(candidate) == run_id:
            return candidate, path
    return None, None


def _load_finalized_run_report(directory, run_id):
    candidates = (entry for entry in _report_archive_candidates(directory) if entry[0].name.casefold().endswith("-findings.json"))
    report, _ = _find_archived_report(candidates, run_id)
    return report


def _listed_run_id(path):
    report = _load_comparison_archive(path)
    if path.name.casefold().endswith("-findings.json"):
        return _archived_run_id(report)
    if path.name.startswith("run-") and path.name.endswith(".json"):
        expected = path.stem[4:]
        if isinstance(report, dict) and report.get("runId") == expected:
            return expected
    return None


@lru_cache(maxsize=_REPORT_RUN_ID_CACHE_LIMIT)
def _cached_listed_run_id(path, file_version):
    return _listed_run_id(path)


def _versioned_run_id(path, *, cache):
    version = _report_file_version(path) if cache else None
    if version and ":unavailable" not in version:
        return _cached_listed_run_id(path, version)
    return _listed_run_id(path)


def _report_run_ids(directory):
    run_ids = set()
    for index, (path, _) in enumerate(_report_archive_candidates(directory)):
        run_id = _versioned_run_id(path, cache=index < _REPORT_RUN_ID_CACHE_LIMIT)
        if run_id:
            run_ids.add(run_id)
    return sorted(run_ids, reverse=True)


def _report_comparison_pair(directory: Path, latest: dict | None, requested_run: str | None):
    """Compare compact verdicts from the requested run and its nearest earlier archive."""
    current = latest if latest is not None and (requested_run is None or latest.get("runId") == requested_run) else None
    current_path = None
    candidates = _report_archive_candidates(directory)
    current_id = current.get("runId") if current is not None else requested_run
    if current_id and (current is None or _report_completion_time(current) is None):
        candidate, current_path = _find_archived_report(candidates, current_id, use_readiness_cache=True)
        finalized = (current_path is not None and current_path.name.casefold().endswith("-findings.json")
                     and not _incomplete_comparison_baseline(candidate))
        if current is None or finalized:
            current = _compact_delta_report(candidate)
    if current is None or not current.get("runId"):
        return None, None
    current_time = _report_completion_time(current)
    current_modified = None
    if current_time is None:
        if current_path is None:
            latest_path = directory / "latest.json"
            mirror = _load_comparison_archive(latest_path) if latest_path.is_file() and not latest_path.is_symlink() else None
            if isinstance(mirror, dict) and mirror.get("runId") == current_id:
                current_path = latest_path
        if current_path is None:
            return current, None
        try:
            current_modified = current_path.stat().st_mtime_ns // 100
        except OSError:
            return current, None
    endpoints = {field: addresses for field in ("sddcManagerFqdn", "vcenterFqdn")
                 if (addresses := _comparison_endpoints(current.get(field)))}
    seen_runs = {current["runId"]}
    baselines = []
    for path, modified in candidates:
        candidate = _readiness_archive_metadata(path)
        candidate_id = candidate.get("runId") if candidate else None
        if not candidate_id or candidate_id in seen_runs or not _comparison_environment_matches(current, candidate, endpoints):
            continue
        seen_runs.add(candidate_id)
        if _incomplete_comparison_baseline(candidate):
            continue
        if current_time is None:
            order = modified // 100
            if order > current_modified:
                continue
        else:
            order = _report_completion_time(candidate)
            if order is None or order >= current_time:
                continue
        baselines.append((order, path, candidate_id))
    baselines.sort(key=lambda baseline: baseline[0], reverse=True)
    for _, path, candidate_id in baselines:
        previous = _load_comparison_archive(path)
        if _archived_run_id(previous) == candidate_id and not _incomplete_comparison_baseline(previous):
            return current, _compact_delta_report(previous)
    return current, None


def _compute_run_delta(current: dict, previous: dict) -> dict:
    """Compare verdict counts per scope for checks both runs assessed.

    A scope with only invalid baseline verdicts cannot establish a new issue.
    A decrease in issues requires additional passing evidence to count as a resolution.
    When the available passes could resolve nonblocking issues, credit those first.
    """
    delta = {"previousRunId": previous.get("runId"), "previousCompletedAt": previous.get("completedAt"),
             "comparedChecks": 0, "resolved": 0, "new": 0, "blockingResolved": 0, "blockingNew": 0}
    if _comparison_target_changed(current, previous):
        delta["targetChanged"] = True
        return delta
    aliases = _delta_scope_aliases(current, previous)
    domain_aliases = _delta_domain_aliases(current, previous, aliases)
    current_results = _delta_counts_by_scope(current, aliases=aliases, domain_aliases=domain_aliases)
    previous_results = _delta_counts_by_scope(previous, aliases=aliases, domain_aliases=domain_aliases)
    shared_ids = ({key[0] for key, counts in current_results.items() if counts.valid}
                  & {key[0] for key, counts in previous_results.items() if counts.valid})
    delta["comparedChecks"] = len({key[0] for key in current_results.keys() & previous_results.keys()
                                  if current_results[key].valid and previous_results[key].valid})
    empty = _DeltaScopeCounts()
    for key in chain(current_results, (key for key in previous_results if key not in current_results)):
        now = current_results.get(key, empty)
        before = previous_results.get(key, empty)
        if before.issues and not now.assessed:
            delta["unverified"] = delta.get("unverified", 0) + before.issues
        if key[0] not in shared_ids:
            continue
        if before.invalid and not before.valid:
            continue
        issue_change = now.issues - before.issues
        blocking_change = now.blocking - before.blocking
        resolved = min(max(0, -issue_change), max(0, now.passes - before.passes))
        if now.assessed and (unverified := -issue_change - resolved) > 0:
            delta["unverified"] = delta.get("unverified", 0) + unverified
        other_issue_decrease = max(0, blocking_change - issue_change)
        delta["resolved"] += resolved
        delta["blockingResolved"] += max(0, resolved - other_issue_decrease)
        delta["new"] += max(0, issue_change, blocking_change)
        delta["blockingNew"] += max(0, blocking_change)
    return delta


def _scope_domains_to_environment(selected_domains: list[str], environment_domains: list[str] | None) -> list[str]:
    """Keep the selected domains owned by one environment; unknown ownership leaves the selection unchanged."""
    if environment_domains is None:
        return list(selected_domains)
    owned = set(environment_domains)
    return [name for name in selected_domains if name in owned]


def _vcf9_manager_domains(selection: dict, environment_id: str) -> dict:
    """Return {manager fqdn: domain names to scope to, or None for unfiltered} for one VCF 9
    environment. A manager absent from the selection runs unfiltered; names the manager does not own
    raise ValueError."""
    owned = {key.strip().rstrip(".").lower(): names for key, names in (selection.get("domains_by_manager", {}).get(environment_id) or {}).items()}
    chosen = {key.strip().rstrip(".").lower(): names for key, names in (selection.get("selected_domains_by_manager", {}).get(environment_id) or {}).items()}
    scoped = {}
    for manager_key, names in chosen.items():
        if names is None or manager_key not in owned:
            scoped[manager_key] = None
            continue
        unowned = [name for name in names if name not in owned[manager_key]]
        if unowned:
            raise ValueError(f"Domain(s) not found on SDDC Manager {manager_key}: {', '.join(unowned)}.")
        scoped[manager_key] = list(names) if set(names) != set(owned[manager_key]) else None
    return scoped


def _domains_for_run_item(selection: dict, environment_id: str) -> tuple:
    """Return (domains to pass as -Domain, skip this environment). Per-environment selections win
    over the flat list; an environment whose domain ownership is unknown runs unfiltered."""
    owned = selection.get("domains_by_environment", {}).get(environment_id)
    by_environment = selection.get("selected_domains_by_environment")
    if by_environment is None:
        domains = _scope_domains_to_environment(selection["selected_domains"], owned)
        return domains, bool(selection["selected_domains"]) and not domains
    if not owned or environment_id in by_environment and by_environment[environment_id] is None:
        return [], False
    domains = _scope_domains_to_environment(by_environment.get(environment_id, []), owned)
    return domains, not domains


def _environment_name_conflict(environments: list, name: str, exclude_id: str = None) -> str:
    """Returns another environment's name if it slugifies to the same Findings/ subdirectory as
    `name`, or "" if there's no conflict. Findings/ is now named after the environment's friendly
    name rather than its id, so two environments that resolve to the same slug (exact duplicates,
    or names that only differ in punctuation/case, compared case-insensitively because Windows and macOS
    filesystems fold case) would silently share - and overwrite each
    other's - reports."""
    target_slug = _slugify_environment_name(name).casefold()
    for existing in environments:
        if existing.get("id") == exclude_id:
            continue
        if _slugify_environment_name(existing.get("name", "")).casefold() == target_slug:
            return existing.get("name", "")
    return ""


def _find_password_like_key(value) -> str:
    """Recursively scans a JSON-decoded value (dict/list) for a key containing "password",
    mirroring Private/Environments.ps1's Find-VcfUpgradePrecheckPasswordLikePropertyName so both the
    browser's write path (this file) and the PowerShell CLI path (Save-VcfUpgradePrecheckEnvironment)
    enforce the identical "never persist a password" rule, including inside nested
    integrations/endpoints entries."""
    if isinstance(value, dict):
        for key, nested in value.items():
            if "password" in key.lower():
                return key
            found = _find_password_like_key(nested)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_password_like_key(item)
            if found:
                return found
    return ""


def reject_unsafe_cli_value(value: str, field_name: str) -> str:
    """Returns an error message, or "" when `value` is safe to pass as a pwsh -File positional
    argument value. A leading "-" (or "/" on Windows) makes PowerShell's parameter binder treat
    the value as a switch/parameter name of its own rather than plain text, letting a value like
    fqdn or username inject additional parameters into the child pwsh invocation."""
    if value.startswith("-") or value.startswith("/"):
        return f"{field_name} must not start with '-' or '/'."
    return ""


_ARIA_VM_TIERS = {
    "AriaAutomation": (("vmNamesApplicationNodes", (1, 3)),),
    "AriaOperations": (("vmNamesClusterNodes", 16), ("vmNamesCloudProxies", 200)),
    "AriaOpsForLogs": (("vmNamesPrimaryWorkerNodes", 18), ("vmNamesLogForwarders", 20)),
    "AriaOpsForNetworks": (("vmNamesPlatformAppliances", 15), ("vmNamesCollectorAppliances", None)),
    "Vidm": (("vmNamesApplianceNodes", (1, 3)),),
}
_OPTIONAL_ARIA_VM_TIERS = {"vmNamesCloudProxies", "vmNamesLogForwarders"}
_ARIA_PROXY_TIERS = {"AriaOperations": "vmNamesCloudProxies", "AriaOpsForNetworks": "vmNamesCollectorAppliances"}


def _validate_aria_vm_tiers(integration_type: str, endpoint: dict) -> str:
    tiers = _ARIA_VM_TIERS.get(integration_type, ())
    if not any(field in endpoint for field, _ in tiers):
        return ""
    for field, limit in tiers:
        names = endpoint.get(field)
        if names is None and field in _OPTIONAL_ARIA_VM_TIERS:
            continue
        if not isinstance(names, list) or any(not isinstance(name, str) or not name.strip() for name in names):
            return f"{field} must be a list of non-empty VM names."
        if not names and field not in _OPTIONAL_ARIA_VM_TIERS and not (
            field == _ARIA_PROXY_TIERS.get(integration_type) and endpoint.get("proxyVCenterGroups")
        ):
            return f"{field} requires at least one VM name."
        if isinstance(limit, tuple) and len(names) not in limit:
            return f"{field} requires {limit[0]} or {limit[1]} VM names."
        if isinstance(limit, int) and len(names) > limit:
            return f"{field} allows at most {limit} VM names."
    return ""


_MAX_CERTIFICATE_FQDNS = 32
_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _is_valid_host_or_ip(value: str) -> bool:
    """True for an IPv4/IPv6 literal or an RFC 1123 hostname (labels of 1-63 characters)."""
    candidate = value.lower()
    if ":" in candidate:
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            return False
        return True
    if len(candidate) > 253:
        return False
    labels = candidate.split(".")
    if len(labels) == 4 and all(label.isdecimal() for label in labels):
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return False
        return True
    return all(_HOST_LABEL_PATTERN.match(label) for label in labels)


def _restore_discovered_networks_endpoints(environment: dict) -> None:
    """Recover Networks sign-in identities from inventory saved before Networks sign-in was available."""
    endpoints = environment.get("endpoints")
    if (environment.get("environmentType") not in ("VCF9", "VCF9.1") or not isinstance(endpoints, dict)
            or "vcf_ops_for_networks" in endpoints):
        return
    networks = {}
    for product in environment.get("discoveredProducts") or []:
        if not isinstance(product, dict) or str(product.get("id", "")).casefold() != "vrni":
            continue
        if str(product.get("environmentStatus") or "").upper() not in ("", "COMPLETED"):
            continue
        address = str(product.get("fqdn") or product.get("address") or "").strip().rstrip(".")
        if address and _is_valid_host_or_ip(address):
            networks.setdefault(address.casefold(), {"fqdn": address, "username": "admin@local"})
    if networks:
        endpoints["vcf_ops_for_networks"] = list(networks.values())


def _validate_certificate_fqdns(endpoint: dict) -> str:
    names = endpoint.get("certificateFqdns")
    if names is None:
        return ""
    if not isinstance(names, list) or any(not isinstance(name, str) or not name.strip() for name in names):
        return "certificateFqdns must be a list of non-empty FQDNs or IPs."
    for name in names:
        unsafe_error = reject_unsafe_cli_value(name.strip(), "certificateFqdns")
        if unsafe_error:
            return unsafe_error
        if not _is_valid_host_or_ip(name.strip()):
            return f"certificateFqdns entry {name.strip()!r} is not a valid FQDN or IP address."
    if len(names) > _MAX_CERTIFICATE_FQDNS:
        return f"certificateFqdns allows at most {_MAX_CERTIFICATE_FQDNS} entries."
    return ""


def _normalize_aria_vm_tiers(integrations: list) -> list:
    split_inventory = any(endpoint.get("proxyVCenterGroups") for integration in integrations
                          for endpoint in integration.get("endpoints", []))
    for integration in integrations:
        if split_inventory and isinstance(integration.get("ariaVCenterFqdn"), str):
            integration["ariaVCenterFqdn"] = integration["ariaVCenterFqdn"].strip().rstrip(".").lower()
        tiers = _ARIA_VM_TIERS.get(integration.get("type"), ())
        for endpoint in integration.get("endpoints", []):
            if split_inventory and isinstance(endpoint.get("vCenterFqdn"), str):
                endpoint["vCenterFqdn"] = endpoint["vCenterFqdn"].strip().rstrip(".").lower()
            if any(field in endpoint for field, _ in tiers):
                endpoint["vmNames"] = _aria_vm_names_for_endpoint(integration.get("type"), endpoint)
            for group in endpoint.get("proxyVCenterGroups") or []:
                group["vCenterFqdn"] = group["vCenterFqdn"].strip().rstrip(".").lower()
                group["vCenterUsername"] = group["vCenterUsername"].strip()
                group["vmNames"] = [name.strip() for name in group["vmNames"]]
    return integrations


def _aria_vm_names_for_endpoint(integration_type: str, endpoint: dict) -> list:
    tiers = _ARIA_VM_TIERS.get(integration_type, ())
    fields = [field for field, _ in tiers]
    if not any(field in endpoint for field in fields):
        fields = ["vmNames"]
    names = []
    for field in fields:
        value = endpoint.get(field) or []
        entries = value.split(",") if isinstance(value, str) else value
        if not isinstance(entries, list):
            continue
        for entry in entries:
            name = entry.strip() if isinstance(entry, str) else ""
            if name and name not in names:
                names.append(name)
    return names


def _aria_guest_vm_groups(integration: dict, endpoint: dict) -> list:
    """Resolve the default inventory and any explicitly assigned proxy inventories."""
    source = integration.get("ariaVCenterSharedAcrossEndpoints", True)
    return [{
        "vCenterFqdn": integration.get("ariaVCenterFqdn") if source else endpoint.get("vCenterFqdn"),
        "vCenterUsername": integration.get("ariaVCenterUsername") if source else endpoint.get("vCenterUsername"),
        "vmNames": _aria_vm_names_for_endpoint(integration.get("type"), endpoint),
    }, *(endpoint.get("proxyVCenterGroups") or [])]


def _validate_aria_proxy_groups(integration: dict, endpoint: dict) -> str:
    groups = endpoint.get("proxyVCenterGroups", [])
    if not isinstance(groups, list):
        return "proxyVCenterGroups must be a list."
    if not groups:
        return ""
    proxy_tier = _ARIA_PROXY_TIERS.get(integration.get("type"))
    if not proxy_tier or proxy_tier not in endpoint:
        return "Additional vCenters require configured Aria Operations cloud proxy or Networks collector VM tiers."
    default, *_ = _aria_guest_vm_groups(integration, endpoint)
    servers = {str(default["vCenterFqdn"] or "").strip().rstrip(".").casefold()}
    count = len(endpoint.get(proxy_tier) or [])
    for group in groups:
        if not isinstance(group, dict):
            return "Each proxy vCenter must be an object."
        fqdn, username, names = (group.get(key) for key in ("vCenterFqdn", "vCenterUsername", "vmNames"))
        if not isinstance(fqdn, str) or not _is_valid_host_or_ip(fqdn.strip().rstrip(".")):
            return "Enter a valid FQDN or IP for each proxy or collector vCenter."
        if not isinstance(username, str) or not username.strip() or reject_unsafe_cli_value(username.strip(), "vCenter username"):
            return "Enter a valid username for each proxy or collector vCenter."
        server = fqdn.strip().rstrip(".").casefold()
        if server in servers:
            return f"List the proxy or collector VMs hosted by {fqdn} together under that vCenter."
        servers.add(server)
        if not isinstance(names, list) or not names or any(
            not isinstance(name, str) or not name.strip() or "\x00" in name or "," in name for name in names
        ):
            return f"Enter at least one valid VM name for {fqdn}."
        if len({name.strip().casefold() for name in names}) != len(names):
            return f"Each VM name must be unique on {fqdn}."
        count += len(names)
    if proxy_tier == "vmNamesCloudProxies" and count > 200:
        return "Enter at most 200 cloud proxy VM names across all vCenters."
    return ""


def _validate_integrations(integrations) -> str:
    """Validates the optional `integrations` field - components (e.g. a standalone Aria
    Operations instance) SDDC Manager/VRSLCM have zero knowledge of, declared directly by the
    user. Mirrors Test-VcfUpgradePrecheckEnvironmentIsValid's Integrations rules (Private/Environments.ps1)
    so both write paths agree on what's acceptable.

    GuestOS vCenter fields remain optional for API clients. When an endpoint uses tier-specific
    VM fields, each required tier and its count are checked regardless of GuestOS settings.
    Legacy endpoints with only `vmNames` remain readable and writable."""
    if integrations is None:
        return ""
    if not isinstance(integrations, list):
        return "integrations must be a list."
    for integration in integrations:
        if not isinstance(integration, dict):
            return "each integration must be an object."
        integration_type = str(integration.get("type", "")).strip()
        if not integration_type:
            return "each integration must have a type."
        if "perApplianceShellCredentials" in integration and not isinstance(integration["perApplianceShellCredentials"], bool):
            return "perApplianceShellCredentials must be a Boolean."
        shared = bool(integration.get("sharedCredentials"))
        if shared and not str(integration.get("username", "")).strip():
            return f'integration "{integration_type}" has sharedCredentials enabled but no username.'
        endpoints = integration.get("endpoints") or []
        if not isinstance(endpoints, list) or len(endpoints) == 0:
            return f'integration "{integration_type}" must have at least one endpoint.'
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                return f'integration "{integration_type}" has a malformed endpoint.'
            endpoint_name = str(endpoint.get("name", "")).strip()
            if not endpoint_name:
                return f'integration "{integration_type}" has an endpoint with no name.'
            if not str(endpoint.get("fqdn", "")).strip():
                return f'integration "{integration_type}" endpoint "{endpoint_name}" has no fqdn.'
            if not shared and not str(endpoint.get("username", "")).strip():
                return f'integration "{integration_type}" endpoint "{endpoint_name}" has no username (sharedCredentials is disabled, so each endpoint needs its own).'
            vm_error = (_validate_aria_vm_tiers(integration_type, endpoint)
                        or _validate_aria_proxy_groups(integration, endpoint) or _validate_certificate_fqdns(endpoint))
            if vm_error:
                return f'integration "{integration_type}" endpoint "{endpoint_name}": {vm_error}'
    return ""


def _validate_sso_domains(domains, role: str) -> str:
    if domains is None:
        return ""
    if not isinstance(domains, list):
        return f"endpoints.{role} ssoDomains must be a list of domain names."
    for domain in domains:
        value = str(domain or "").strip() if isinstance(domain, str) else ""
        if not value:
            return f"endpoints.{role} ssoDomains must contain only non-empty domain names."
        unsafe_error = reject_unsafe_cli_value(value, f"endpoints.{role} ssoDomains")
        if unsafe_error:
            return unsafe_error
    return ""


def _validate_endpoint_entry(entry, role: str, role_definition: dict) -> str:
    if not isinstance(entry, dict):
        return f"endpoints.{role} must contain objects with fqdn and username."
    fields = ("fqdn",) if role == "vcf_automation" else ("fqdn", "username")
    for field in fields:
        value = str(entry.get(field) or "").strip()
        if not value:
            return f"endpoints.{role} {field} must not be empty."
        unsafe_error = reject_unsafe_cli_value(value, f"endpoints.{role} {field}")
        if unsafe_error:
            return unsafe_error
    if role == "vcf_automation" and str(entry.get("username") or "").strip():
        unsafe_error = reject_unsafe_cli_value(str(entry["username"]).strip(), "endpoints.vcf_automation username")
        if unsafe_error:
            return unsafe_error
        username = str(entry["username"]).strip()
        if not username.lower().endswith("@system") or len(username) <= len("@system"):
            return "endpoints.vcf_automation username must end in @system, such as admin@system or user@domain@system."
    if role == "vcf_ops_for_networks" and (not isinstance(entry["fqdn"], str)
            or not _is_valid_host_or_ip(entry["fqdn"].strip().rstrip(".")) or not isinstance(entry["username"], str)):
        return "Enter a valid VCF Operations for Networks FQDN or IP address and username."
    if role_definition.get("ssoDomains"):
        return _validate_sso_domains(entry.get("ssoDomains"), role)
    if "ssoDomains" in entry:
        return f"endpoints.{role} does not accept ssoDomains."
    return ""


def _validate_endpoint_role(endpoints: dict, role: str, role_definition: dict) -> str:
    entry = endpoints.get(role)
    is_list = bool(role_definition.get("list"))
    if entry is None or (is_list and entry == []):
        return f"endpoints.{role} is required." if role_definition.get("required") else ""
    if is_list != isinstance(entry, list):
        return f"endpoints.{role} must be {'a list' if is_list else 'a single object, not a list'}."
    for item in entry if is_list else [entry]:
        error = _validate_endpoint_entry(item, role, role_definition)
        if error:
            return error
    if is_list:
        names = [str(item["fqdn"]).strip().rstrip(".").lower() for item in entry]
        if len(names) != len(set(names)):
            return f"endpoints.{role} contains duplicate FQDNs."
    return ""


def _validate_environment_endpoints(body: dict, environment_type: str, type_definition: dict) -> str:
    """Validates the per-type endpoint fields. A type with `flatEndpointRole` keeps that role in the
    legacy flat sddcManagerFqdn/sddcManagerUser fields and rejects `endpoints`; every other type
    carries its roles in `endpoints` and rejects the flat fields. Unknown roles are rejected."""
    roles = type_definition.get("endpoints") or {}
    flat_role = type_definition.get("flatEndpointRole")
    endpoints = body.get("endpoints")
    if flat_role:
        if endpoints:
            return f"endpoints is not accepted for environmentType {environment_type!r}; use {' and '.join(_FLAT_ENDPOINT_FIELDS)}."
        for field in _FLAT_ENDPOINT_FIELDS:
            value = str(body.get(field, "")).strip()
            if not value:
                return f"{field} must not be empty."
            unsafe_error = reject_unsafe_cli_value(value, field)
            if unsafe_error:
                return unsafe_error
        return ""
    for field in _FLAT_ENDPOINT_FIELDS:
        if str(body.get(field) or "").strip():
            return f"{field} is not accepted for environmentType {environment_type!r}; use endpoints."
    if endpoints is None:
        endpoints = {}
    if not isinstance(endpoints, dict):
        return "endpoints must be an object keyed by role."
    unknown_roles = sorted(set(endpoints) - set(roles))
    if unknown_roles:
        return f"endpoints has unknown role {unknown_roles[0]!r} for environmentType {environment_type!r}."
    for role, role_definition in roles.items():
        error = _validate_endpoint_role(endpoints, role, role_definition)
        if error:
            return error
    fleet = endpoints.get("fleet_management")
    if environment_type == "VCF9" and fleet and str(fleet["username"]).strip() != "admin@local":
        return "endpoints.fleet_management username must be admin@local."
    return ""


def _validate_import_destination(destination, environment_type: str, migration_path: str) -> str:
    if destination is None:
        return ""
    if (environment_type, migration_path) != ("vSphere", "Import"):
        return "A destination SDDC Manager can only be saved for a vSphere Import environment."
    if not isinstance(destination, dict):
        return "importDestination must be an object with an FQDN and username."
    fqdn = destination.get("fqdn")
    if not isinstance(fqdn, str) or "\x00" in fqdn or not _is_valid_host_or_ip(fqdn.strip()):
        return "Enter a valid destination SDDC Manager FQDN or IP address."
    username = destination.get("username")
    if not isinstance(username, str) or "\x00" in username or not username.strip():
        return "Enter the destination SDDC Manager username."
    return reject_unsafe_cli_value(username.strip(), "Destination SDDC Manager username")


def _validate_environment_body(body: dict, environments: list, environment_types: dict, exclude_id: str = None) -> str:
    """Returns an error message string, or "" when the body is acceptable. Rejects any
    password-shaped key as a hard failure (not just a warning) - this is the write path reachable
    from the browser's Add/Edit form, mirroring Save-VcfUpgradePrecheckEnvironment's guardrail. The
    password scan is recursive (see _find_password_like_key) so a password entered on a nested
    integrations[].endpoints[] object is caught the same as a top-level one. A known type's
    endpoint roles are validated even when the type is not yet `supported`; the supported gate
    applies last."""
    password_key = _find_password_like_key(body)
    if password_key:
        return f"environments may never carry a password field (found {password_key!r})."
    if "vmwareToolsMinimumVersions" in body:
        return "Set VMware Tools minimum versions in Advanced Settings."
    environment_type = str(body.get("environmentType", "VCF5")).strip() or "VCF5"
    type_definition = environment_types.get(environment_type)
    if type_definition is None:
        return f"environmentType {environment_type!r} is not yet supported."
    name = str(body.get("name", "")).strip()
    if not name:
        return "name must not be empty."
    endpoints_error = _validate_environment_endpoints(body, environment_type, type_definition)
    if endpoints_error:
        return endpoints_error
    products = body.get("discoveredProducts", [])
    if products and environment_type not in ("VCF9", "VCF9.1"):
        return "discoveredProducts is only accepted for VCF 9 environments."
    if not isinstance(products, list) or any(not isinstance(product, dict) or
                                             not isinstance(product.get("id"), str) or
                                             not isinstance(product.get("fqdn"), str) or
                                             not product["id"].strip() for product in products):
        return "discoveredProducts must contain product IDs and FQDN strings."
    migration_path = body.get("migrationPath")
    if environment_type == "vSphere" and migration_path not in ("Converge", "Import"):
        return "migrationPath must be Converge or Import for a vSphere environment."
    if environment_type != "vSphere" and migration_path is not None:
        return "migrationPath is only accepted for a vSphere environment."
    destination_error = _validate_import_destination(body.get("importDestination"), environment_type, migration_path)
    if destination_error:
        return destination_error
    if migration_path == "Import" and body.get("integrations"):
        return "integrations are not accepted for an Import upgrade path; Aria components require Converge."
    integrations_error = _validate_integrations(body.get("integrations"))
    if integrations_error:
        return integrations_error
    conflict = _environment_name_conflict(environments, name, exclude_id)
    if conflict:
        return f"Another environment ({conflict!r}) already uses this name (or one that resolves to the same Findings folder name). Choose a different name."
    if not type_definition.get("supported"):
        return f"environmentType {environment_type!r} is not yet supported."
    return ""


def _environment_fields_from_body(body: dict, environment_types: dict) -> dict:
    """Builds the persisted fields from a body that _validate_environment_body accepted: the flat
    sddcManagerFqdn/sddcManagerUser for a type with `flatEndpointRole`, `endpoints` otherwise."""
    environment_type = str(body.get("environmentType", "VCF5")).strip() or "VCF5"
    fields = {
        "environmentType": environment_type,
        "name": str(body["name"]).strip(),
        "enableRootCredentialChecks": bool(body.get("enableRootCredentialChecks", False)),
        "integrations": _normalize_aria_vm_tiers(body.get("integrations") or []),
    }
    if environment_type == "vSphere":
        fields["migrationPath"] = body["migrationPath"]
        destination = body.get("importDestination")
        if destination:
            fields["importDestination"] = {key: destination[key].strip() for key in ("fqdn", "username")}
    if environment_types[environment_type].get("flatEndpointRole"):
        for field in _FLAT_ENDPOINT_FIELDS:
            fields[field] = str(body[field]).strip()
    else:
        fields["endpoints"] = body.get("endpoints") or {}
    if environment_type in ("VCF9", "VCF9.1"):
        product_fields = ("id", "name", "fqdn", "version", "address", "environmentId", "environmentStatus")
        if environment_type == "VCF9.1":
            product_fields += ("componentId", "componentType")
        fields["discoveredProducts"] = [
            {key: str(product.get(key) or "").strip() for key in product_fields}
            for product in body.get("discoveredProducts") or []
        ]
    return fields
