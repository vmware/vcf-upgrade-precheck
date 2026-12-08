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
import sys
import uuid
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

from vcf_upgrade_precheck_server.check_catalog import _current_check_ids
from vcf_upgrade_precheck_server.json_utils import _domain_report_snapshot, _load_json_file, _load_latest_findings_json
from vcf_upgrade_precheck_server.paths import _config_dir, _data_dir, _findings_dir
from vcf_upgrade_precheck_server.permissions import protect_paths

logger = logging.getLogger("VcfUpgradePrecheck-Server")

ENVIRONMENTS_LOCK = threading.RLock()

_LAST_SCAN_SUMMARY_LIMIT = 128
_LAST_SCAN_SUMMARIES = OrderedDict()
_LAST_SCAN_SUMMARY_LOCK = threading.Lock()

ENVIRONMENT_TYPES_SCHEMA_VERSION = 1
_FLAT_ENDPOINT_FIELDS = ("sddcManagerFqdn", "sddcManagerUser")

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


def _load_environments(base_directory: Path) -> list:
    with ENVIRONMENTS_LOCK:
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
    with ENVIRONMENTS_LOCK:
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
    if environment.get("environmentType") == "VCF9":
        return ",".join(sorted(_vcf9_manager_names(environment)))
    return str(environment.get("sddcManagerFqdn") or "").strip().lower()


def _enrich_discovered_domains(environment: dict, domains: list) -> list:
    """Stamp each discovered domain with the owning environment and SDDC Manager so same-named
    domains from different environments (or VCF 9 managers) stay distinguishable."""
    is_vcf9 = environment.get("environmentType") == "VCF9"
    manager_names = _vcf9_manager_names(environment) if is_vcf9 else {}
    enriched = []
    for domain in domains:
        if not isinstance(domain, dict) or not domain.get("name"):
            continue
        manager_fqdn = str(domain.get("sddcManagerFqdn") or environment.get("sddcManagerFqdn") or "")
        stamped = {**domain, "environmentId": environment["id"], "environmentName": environment.get("name", ""),
                   "sddcManagerFqdn": manager_fqdn}
        if is_vcf9:
            stamped["environmentType"] = "VCF9"
            stamped["sddcManagerName"] = manager_names.get(manager_fqdn.strip().rstrip(".").lower(), manager_fqdn)
        enriched.append(stamped)
    return enriched


def _store_discovered_domains(base_directory: Path, environment: dict, domains: list) -> None:
    """Persist one environment's latest successful discovery (names, types and FQDNs only - no secrets)."""
    cache = _load_json_file(_discovered_domains_path(base_directory))
    cache = cache if isinstance(cache, dict) else {}
    cache[environment["id"]] = {
        "sddcManagerFqdn": _sddc_manager_fqdn_of(environment),
        "discoveredAt": datetime.now(timezone.utc).isoformat(),
        "domains": domains,
    }
    _write_config_json_atomically(base_directory, _discovered_domains_path(base_directory), cache)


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


def _completed_report_summary(latest):
    """Project completed report counts without retaining its evidence graph."""
    summary = latest.get("summary") if isinstance(latest, dict) else None
    if not isinstance(summary, dict) or not latest.get("completedAt"):
        return None
    execution = latest.get("execution") or {}
    if execution.get("status") in {"cancelled", "running", "failed"} or execution.get("unassessedCheckIds"):
        return None
    passed = summary.get("pass") or 0
    warning = summary.get("warning") or 0
    error = summary.get("error") or 0
    failed = summary.get("fail") or 0
    skipped = summary.get("skipped") or 0
    evaluated = (summary.get("total") or 0) - skipped
    if evaluated <= 0:
        return None
    return {
        "completedAt": latest["completedAt"],
        "pass": passed,
        "warning": warning,
        "error": error,
        "fail": failed,
        "total": evaluated,
        "skipped": skipped,
        "passPercent": int(passed * 100 / evaluated),
    }


def _last_scan_summary(base_directory: Path, environment: dict, directory_lookup=None):
    """Return a completed summary, reusing only an unchanged checkpoint/journal version."""
    path = _findings_dir(base_directory) / _findings_slug_for_name(base_directory, environment.get("name", ""), directory_lookup) / "latest.json"
    key = os.fspath(path.absolute())
    for _ in range(2):
        version = _last_scan_report_version(path)
        cached = None
        with _LAST_SCAN_SUMMARY_LOCK:
            entry = _LAST_SCAN_SUMMARIES.get(key)
            if version is not None and entry is not None and entry[0] == version:
                _LAST_SCAN_SUMMARIES.move_to_end(key)
                cached = dict(entry[1])
            else:
                _LAST_SCAN_SUMMARIES.pop(key, None)
        if cached is not None:
            if _last_scan_report_version(path) == version:
                return cached
            continue
        result = _completed_report_summary(_load_latest_findings_json(path))
        after = _last_scan_report_version(path)
        if version is not None and after is not None and version != after:
            continue
        if result is not None and version is not None and after == version:
            with _LAST_SCAN_SUMMARY_LOCK:
                _LAST_SCAN_SUMMARIES[key] = (version, dict(result))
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
    return list(dict.fromkeys(
        result["CheckId"] for result in results
        if isinstance(result, dict) and isinstance(result.get("CheckId"), str) and _has_skipped_host_evidence(result)
    ))


def _issue_check_ids(report: dict, candidate_ids: list[str], include_skipped_hosts: bool = False) -> list[str]:
    """Select issue checks and, optionally, checks that skipped unavailable hosts."""
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("No usable previous findings report. Run a normal scan first.")
    retry_ids = set()
    statuses = {"pass", "warning", "fail", "error", "skipped"}
    retry_statuses = {"warning", "fail", "error"}
    for result in report["results"]:
        if not isinstance(result, dict):
            raise ValueError("The previous findings report contains an invalid result.")
        status = str(result.get("Status", "")).lower()
        check_id = result.get("CheckId")
        if status not in statuses or not isinstance(check_id, str) or not check_id:
            raise ValueError("The previous findings report contains an invalid check ID or status.")
        if status in retry_statuses or (include_skipped_hosts and _has_skipped_host_evidence(result)):
            retry_ids.add(check_id)
    current_retry_ids = set(_current_check_ids(list(retry_ids)))
    return [check_id for check_id in _current_check_ids(candidate_ids) if check_id in current_retry_ids]


_DELTA_ISSUE_STATUSES = {"fail", "warning", "error"}


def _delta_result_key(result: dict) -> tuple:
    return tuple(str(result.get(field) or "") for field in ("CheckId", "Domain", "TargetComponent", "InstanceName", "Component"))


def _delta_results_by_key(report: dict, check_ids: set) -> dict:
    results = report.get("results") if isinstance(report, dict) else None
    if not isinstance(results, list):
        return {}
    return {_delta_result_key(result): result for result in results
            if isinstance(result, dict) and result.get("CheckId") in check_ids}


def _delta_is_blocking_failure(result: dict) -> bool:
    return str(result.get("Status", "")).lower() == "fail" and str(result.get("Blocking", "")).lower() == "true"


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


def _compute_run_delta(current: dict, previous: dict) -> dict:
    """Compare two reports on the checks both ran, so a rerun of a subset only reports on that subset."""
    current_ids = {r.get("CheckId") for r in current.get("results", []) if isinstance(r, dict)}
    previous_ids = {r.get("CheckId") for r in previous.get("results", []) if isinstance(r, dict)}
    shared_ids = (current_ids & previous_ids) - {None}
    current_results = _delta_results_by_key(current, shared_ids)
    previous_results = _delta_results_by_key(previous, shared_ids)
    delta = {"previousRunId": previous.get("runId"), "previousCompletedAt": previous.get("completedAt"),
             "comparedChecks": len(shared_ids), "resolved": 0, "new": 0, "blockingResolved": 0, "blockingNew": 0}
    for key in chain(current_results, (key for key in previous_results if key not in current_results)):
        now = current_results.get(key)
        before = previous_results.get(key)
        now_status = str(now.get("Status", "")).lower() if now else ""
        before_status = str(before.get("Status", "")).lower() if before else ""
        if before_status in _DELTA_ISSUE_STATUSES and now_status == "pass":
            delta["resolved"] += 1
            delta["blockingResolved"] += 1 if _delta_is_blocking_failure(before) else 0
        elif now_status in _DELTA_ISSUE_STATUSES and before_status not in _DELTA_ISSUE_STATUSES:
            delta["new"] += 1
            delta["blockingNew"] += 1 if _delta_is_blocking_failure(now) else 0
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
    owned = {key.lower(): names for key, names in (selection.get("domains_by_manager", {}).get(environment_id) or {}).items()}
    chosen = {key.lower(): names for key, names in (selection.get("selected_domains_by_manager", {}).get(environment_id) or {}).items()}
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
        if not names and field not in _OPTIONAL_ARIA_VM_TIERS:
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
    for integration in integrations:
        tiers = _ARIA_VM_TIERS.get(integration.get("type"), ())
        for endpoint in integration.get("endpoints", []):
            if any(field in endpoint for field, _ in tiers):
                endpoint["vmNames"] = _aria_vm_names_for_endpoint(integration.get("type"), endpoint)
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
            vm_error = _validate_aria_vm_tiers(integration_type, endpoint) or _validate_certificate_fqdns(endpoint)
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
    if role == "fleet_management" and entry["username"].strip() != "admin@local":
        return "endpoints.fleet_management username must be admin@local."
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
        names = [str(item["fqdn"]).strip().lower() for item in entry]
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
    return ""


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
    if products and environment_type != "VCF9":
        return "discoveredProducts is only accepted for a VCF 9.0 environment."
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
    if environment_types[environment_type].get("flatEndpointRole"):
        for field in _FLAT_ENDPOINT_FIELDS:
            fields[field] = str(body[field]).strip()
    else:
        fields["endpoints"] = body.get("endpoints") or {}
    if environment_type == "VCF9":
        fields["discoveredProducts"] = [
            {key: str(product.get(key) or "").strip() for key in ("id", "name", "fqdn", "version", "address", "environmentId", "environmentStatus")}
            for product in body.get("discoveredProducts") or []
        ]
    return fields
