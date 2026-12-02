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
"""Domain-owned scanner processes and durable publication between scopes."""

import copy
import itertools
import json
import logging
import re
import shutil
import stat
import sys
import threading
from datetime import datetime, timezone

from .json_utils import DOMAIN_REPORT_PUBLICATION, _domain_report_snapshot, _load_latest_findings_json, _report_file_version
from .run_recovery import completed_ids, summarize, write_report
from .permissions import private_directories

SHARED_CHECKS = frozenset({"password_complexity", "cross_component_time_skew", "vcenter_snapshot_size"})
DOMAIN_AREAS = frozenset({"ESX", "vCenter", "vSAN"})
logger = logging.getLogger("VcfUpgradePrecheck-Server")


def _retained_json_size(value, limit):
    """Conservatively count JSON objects, including repeated references, without copying them."""
    size = 0
    stack = [iter((value,))]
    while stack:
        try:
            value = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        size += sys.getsizeof(value)
        if size > limit:
            return size
        if isinstance(value, dict):
            stack.append(itertools.chain(value.keys(), value.values()))
        elif isinstance(value, list):
            stack.append(iter(value))
    return size


class DomainReportCache:
    """Retain read-only terminal stage evidence within a memory and entry budget.

    Full caches keep their existing entries instead of repeatedly evicting and decoding
    the same completed domains. Clearing a run invalidates in-flight cache admissions.
    """

    def __init__(self, max_bytes=64 * 1024**2, max_entries=128):
        if type(max_bytes) is not int or max_bytes < 0 or type(max_entries) is not int or max_entries < 0:
            raise ValueError("Domain report cache limits must be nonnegative integers")
        self.max_bytes = max_bytes
        self.max_entries = max_entries
        self.entries = {}
        self.rejected_versions = {}
        self.retained_bytes = 0
        self.lock = threading.Lock()
        self.generation = 0

    def clear(self):
        with self.lock:
            self.entries.clear()
            self.rejected_versions.clear()
            self.retained_bytes = 0
            self.generation += 1

    def load(self, path, run_id):
        key = (str(path.absolute()), run_id)
        version = _report_file_version(path)
        if version is not None and ":unavailable" in version:
            version = None
        with self.lock:
            generation = self.generation
            cached = self.entries.get(key)
            if cached is not None:
                if version is not None and cached[0] == version:
                    return cached[1]
                self.retained_bytes -= self.entries.pop(key)[2]
            skip_sizing = version is not None and self.rejected_versions.get(key) == version
            if not skip_sizing:
                self.rejected_versions.pop(key, None)
        report = _load_latest_findings_json(path)
        if version is None or not isinstance(report, dict) or report.get("runId") != run_id:
            return report
        with self.lock:
            if generation != self.generation or version != _report_file_version(path):
                return report
            cached = self.entries.get(key)
            if cached is not None:
                return cached[1]
            available = self.max_bytes - self.retained_bytes
            if not skip_sizing and len(self.entries) < self.max_entries and available > 0:
                size = _retained_json_size(report, available)
                if size <= available:
                    self.entries[key] = (version, report, size)
                    self.retained_bytes += size
                elif len(self.rejected_versions) < self.max_entries:
                    self.rejected_versions[key] = version
        return report


def stage_directory(directory, item):
    run_id = item["runId"]
    if not run_id or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in run_id):
        raise ValueError("Invalid domain execution run identity")
    root = directory / f".domains-{run_id}"
    stage = root / str(item.get("activeStage", "discovery"))
    if root.is_symlink() or stage.is_symlink():
        raise ValueError("Domain execution directories must not be linked")
    return stage


def read_domain_plan(directory, item):
    path = stage_directory(directory, item) / "domain-plan.json"
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1024 * 1024 or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Invalid domain discovery record")
    plan = json.loads(path.read_text(encoding="utf-8-sig"))
    if type(plan.get("Version")) is not int or plan["Version"] != 1 or plan.get("RunId") != item["runId"] or not isinstance(plan.get("Domains"), list):
        raise ValueError("Domain discovery does not match the supervised run")
    managers = item.get("vcf9Run", {}).get("sddcManagers", [])
    if item.get("environmentType") != "VCF9":
        managers = [{"fqdn": item["fqdn"], "domains": item.get("domains", [])}]
    owners = {m["fqdn"].casefold(): m for m in managers}
    seen = set()
    for domain in plan["Domains"]:
        if not isinstance(domain, dict) or any(not isinstance(domain.get(k), str) or not domain[k].strip() for k in ("Manager", "Name")):
            raise ValueError("Incomplete domain identity")
        if domain["Name"].startswith(("-", "/")) or any(c in domain["Name"] for c in (",", "\x00", "\r", "\n")):
            raise ValueError("Unsafe workload domain name")
        owner = owners.get(domain["Manager"].casefold())
        key = (domain["Manager"].casefold(), domain["Name"].casefold())
        if owner is None or key in seen or (owner.get("domains") and domain["Name"] not in owner["domains"]):
            raise ValueError("Unexpected or duplicate discovered domain")
        if not isinstance(domain.get("VCenters"), list) or not domain["VCenters"] or any(not isinstance(v, str) or not v.strip() for v in domain["VCenters"]):
            raise ValueError("Domain discovery is missing its vCenter identities")
        seen.add(key)
    for manager in managers:
        expected = {(manager["fqdn"].casefold(), name.casefold()) for name in (manager.get("domains") or [])}
        if expected - seen:
            raise ValueError("Domain discovery omitted a selected domain")
    return plan["Domains"]


def build_domain_stages(item, catalog, domains):
    domain_checks = [check for check in item["checkIds"]
                     if catalog.get(check, {}).get("area") in DOMAIN_AREAS and check not in SHARED_CHECKS]
    shared = [check for check in item["checkIds"] if check not in domain_checks]
    if domain_checks and not domains:
        raise ValueError("No workload domains were discovered for the selected infrastructure checks")
    stages = []
    deferred = [check for check in shared if check in {"sddc_check_health_summary", "sddc_pre_check_ui"}]
    shared = [check for check in shared if check not in deferred]
    if shared:
        stages.append({"name": "Environment-wide checks", "checkIds": shared, "domains": [], "kind": "shared", "status": "pending"})
    for domain in domains:
        if domain_checks:
            stages.append({"name": domain["Name"], "manager": domain["Manager"], "checkIds": domain_checks[:],
                           "domains": [] if domain.get("Type") == "INTEGRATION" else [domain["Name"]],
                           "vcenters": domain["VCenters"] if domain.get("Type") == "INTEGRATION" else [],
                           "vCenterFqdns": domain["VCenters"][:],
                           "kind": "domain", "status": "pending"})
    if deferred:
        stages.append({"name": "SDDC Manager assessment results", "checkIds": deferred, "domains": [], "kind": "shared", "status": "pending"})
    return stages


def prepare_domain_launch(directory, item, catalog=None):
    if item.get("environmentType") == "vSphere" and item.get("domainStages") is None:
        domain = {"Name": item["fqdn"], "Manager": item["fqdn"], "Type": "STANDALONE", "VCenters": [item["fqdn"]]}
        item["domainStages"] = build_domain_stages(item, catalog or {}, [domain])
    stages = item.get("domainStages")
    launch = {key: value for key, value in item.items() if key != "_domainLaunch"}
    if stages is None:
        item["activeStage"] = "discovery"
        launch["_domainDiscovery"] = True
    else:
        index = next((i for i, stage in enumerate(stages) if stage["status"] == "pending"), None)
        if index is None:
            if item.get("reportExportStatus"):
                raise ValueError("No pending domain stage remains")
            item["activeStage"] = "render"
            launch["_domainRender"] = True
            launch["checkIds"] = item["checkIds"][:1]
            launch["_stageOutputPath"] = str(directory)
            return launch
        item["activeStage"] = index
        stage = stages[index]
        stage["status"] = "running"
        launch["checkIds"] = stage.get("recoveryCheckIds", stage["checkIds"])
        launch["domains"] = stage["domains"] if stage["kind"] == "domain" else item.get("domains", [])
        launch["_executionVCenters"] = stage.get("vcenters", [])
        if stage["kind"] == "domain" and item.get("environmentType") == "VCF9":
            payload = copy.deepcopy(item["vcf9Run"])
            payload["sddcManagers"] = [{**manager, "domains": stage["domains"]} for manager in payload["sddcManagers"]
                                       if manager["fqdn"].casefold() == stage["manager"].casefold()]
            launch["vcf9Run"] = payload
            launch["environmentCheckIds"] = []
        launch["_domainRecovery"] = bool(stage.get("recoveryCheckIds"))
    path = stage_directory(directory, item)
    private_directories((path.parent, path))
    launch["_stageOutputPath"] = str(path)
    item["launchedCheckIds"] = launch["checkIds"]
    launch["launchedCheckIds"] = launch["checkIds"]
    return launch


def domain_check_counts(item):
    """Distinguish unique check definitions from their planned scope executions."""
    stages = item.get("domainStages")
    if not stages:
        return None
    unique = set().union(*(set(stage["checkIds"]) for stage in stages))
    shared = set().union(*(set(stage["checkIds"]) for stage in stages if stage["kind"] == "shared"))
    per_domain = [set(stage["checkIds"]) for stage in stages if stage["kind"] == "domain"]
    uniform = bool(per_domain) and all(checks == per_domain[0] for checks in per_domain)
    count = len(per_domain[0]) if uniform and not shared.intersection(per_domain[0]) else None
    return {"uniqueChecks": len(unique), "environmentChecks": len(shared),
            "domainCount": len(per_domain), "checksPerDomain": count}


def domain_progress(item):
    stages = item.get("domainStages", [])
    return [{"name": stage["name"], "manager": stage.get("manager", ""), "kind": stage["kind"],
             "vCenterFqdns": list(stage.get("vCenterFqdns", [])),
             "status": stage["status"], "completedChecks": len(stage.get("completedCheckIds", [])),
             "totalChecks": len(stage["checkIds"]), "crashRetryCounts": dict(stage.get("crashRetryCounts", {})),
             "unassessedCheckIds": [check for check in stage["checkIds"] if stage["status"] in {"incomplete", "cancelled"} and
                                     (check not in stage.get("completedCheckIds", []) or check in stage.get("crashedCheckIds", []))]}
            for stage in stages]


def domain_completed_check_ids(item, stage, report):
    """Count durable evidence against this stage's manager scope, without completing the stage."""
    if not isinstance(report, dict) or report.get("runId") != item["runId"]:
        return set()
    scoped = {**item, "checkIds": stage["checkIds"]}
    if stage["kind"] == "domain" and item.get("environmentType") == "VCF9":
        scoped["vcf9Run"] = {"sddcManagers": [manager for manager in item["vcf9Run"]["sddcManagers"]
                                            if manager["fqdn"].casefold() == stage["manager"].casefold()]}
        scoped["environmentCheckIds"] = []
    return completed_ids(scoped, report) & set(stage["checkIds"])


def _record_stage_evidence(progress, stage, item, partial):
    valid = _is_stage_report(partial, item["runId"])
    if stage["status"] == "completed" or stage.get("evidenceUnavailable"):
        required = stage.get("requiredEvidenceCheckIds", [])
        excluded_checks = stage.get("excludedEvidenceCheckAreas", {})
        if not valid:
            missing = list(stage["checkIds"])
        elif stage.get("evidenceUnavailable"):
            missing = list(stage["unavailableEvidenceCheckIds"])
        elif required or excluded_checks:
            finished = domain_completed_check_ids(item, stage, partial)
            excluded = {row.get("area") for row in partial.get("scope", {}).get("excludedAreas", [])
                        if isinstance(row, dict)}
            missing = [check for check in required if check not in finished]
            missing.extend(check for check, area in excluded_checks.items() if area not in excluded and check not in finished)
        else:
            missing = []
        if missing:
            progress.update(status="incomplete", completedChecks=len(stage["checkIds"]) - len(missing),
                            unassessedCheckIds=missing, evidenceUnavailable=True)
    return valid


def _is_stage_report(report, run_id):
    if not isinstance(report, dict) or report.get("runId") != run_id:
        return False
    scope = report.get("scope", {})
    results = report.get("results")
    return (isinstance(results, list) and all(isinstance(row, dict) for row in results)
            and isinstance(scope, dict) and isinstance(scope.get("inventory", {}), dict)
            and isinstance(scope.get("excludedAreas", []), list)
            and isinstance(scope.get("checkOutcomes", []), list)
            and all(isinstance(row, dict) for row in scope.get("checkOutcomes", [])))


def build_domain_report(directory, item, *, cancelled=False, stage_cache=None):
    """Combine durable scope evidence without writing or changing the execution ledger."""
    report = {"runId": item["runId"], "startedAt": item["runStartedAt"], "checkIds": item["checkIds"], "results": [], "scope": {}}
    outcomes = []
    inventory = {}
    exclusions = []
    progress = domain_progress(item)
    for index, stage in enumerate(item.get("domainStages", [])):
        path = stage_directory(directory, {**item, "activeStage": index}) / "latest.json"
        if stage_cache is not None and stage["status"] in {"completed", "incomplete", "cancelled"}:
            partial = stage_cache.load(path, item["runId"])
        else:
            partial = _load_latest_findings_json(path)
        if not _record_stage_evidence(progress[index], stage, item, partial):
            continue
        if stage["status"] in {"running", "cancelled"}:
            finished = domain_completed_check_ids(item, stage, partial)
            if index == item.get("activeStage"):
                finished.discard(item.get("activeCheckId"))
            progress[index]["completedChecks"] = len(finished)
            if stage["status"] == "cancelled":
                progress[index]["unassessedCheckIds"] = [check for check in stage["checkIds"]
                                                         if check not in finished or check in stage.get("crashedCheckIds", [])]
        for key, value in partial.items():
            if key not in {"runId", "startedAt", "completedAt", "checkIds", "results", "scope", "summary", "execution"} and value:
                report[key] = value
        report["results"].extend(partial.get("results", []))
        for observation in partial.get("scope", {}).get("checkOutcomes", []):
            outcomes.append({**observation, "ExecutionDomain": stage["name"], "ExecutionManager": stage.get("manager", "")})
        for exclusion in partial.get("scope", {}).get("excludedAreas", []):
            if exclusion not in exclusions:
                exclusions.append(exclusion)
        if stage["kind"] == "domain":
            for key, value in partial.get("scope", {}).get("inventory", {}).items():
                if type(value) is int:
                    inventory[key] = inventory.get(key, 0) + value
        report["scope"].setdefault("environmentType", (partial.get("scope", {}).get("environmentType") or item.get("environmentType", "VCF5")))
    terminal = cancelled or all(stage["status"] in {"completed", "incomplete", "cancelled"} for stage in item.get("domainStages", []))
    incomplete = any(stage["status"] != "completed" for stage in progress)
    report["completedAt"] = datetime.now(timezone.utc).isoformat() if terminal else None
    report["scope"].update(selectedDomains=item.get("domains", []), checkOutcomes=outcomes, excludedAreas=exclusions)
    requested_target = item.get("_telemetryTargetRelease")
    if isinstance(requested_target, str) and re.fullmatch(r"latest|[0-9]{1,8}(?:\.[0-9]{1,8}){1,4}", requested_target):
        report["scope"]["requestedVcfDestinationRelease"] = requested_target
    if inventory:
        report["scope"]["inventory"] = inventory
    report["execution"] = {"status": "cancelled" if cancelled else "running" if not terminal else "completed_with_errors" if incomplete else "completed",
                           "domains": progress}
    report["execution"]["crashedCheckIds"] = sorted({check for stage in item.get("domainStages", []) for check in stage.get("crashedCheckIds", [])})
    report["execution"]["memoryBackoffEvents"] = list(item.get("memoryBackoffEvents", []))
    report["execution"]["unassessedCheckIds"] = sorted({check for stage in report["execution"]["domains"] for check in stage["unassessedCheckIds"]})
    missing_evidence = [stage["name"] for stage in progress if stage.get("evidenceUnavailable")]
    if missing_evidence:
        report["execution"]["reason"] = "Committed report evidence is unavailable for: " + ", ".join(missing_evidence)
    if item.get("reportExportStatus"):
        report["execution"]["reportExportStatus"] = item["reportExportStatus"]
    summarize(report)
    if terminal and report["summary"]["error"] and not cancelled:
        report["execution"]["status"] = "completed_with_errors"
    if terminal and missing_evidence and not cancelled:
        report["execution"]["status"] = "failed"
    return report


def publish_domain_results(directory, item, *, cancelled=False, stage_cache=None):
    report = build_domain_report(directory, item, cancelled=cancelled, stage_cache=stage_cache)
    _publish_domain_snapshot(directory, report)
    return report


def publish_domain_export_outcome(directory, run_id, export_status):
    """Annotate the same durable aggregate used by the HTML renderer."""
    report = _load_latest_findings_json(directory / f"run-{run_id}.json")
    if (not isinstance(report, dict) or report.get("runId") != run_id
            or not isinstance(report.get("execution"), dict)):
        raise ValueError("The aggregate report used for export is unavailable.")
    report["execution"]["reportExportStatus"] = export_status
    _publish_domain_snapshot(directory, report)
    return report


def _publish_domain_snapshot(directory, report):
    run_id = report["runId"]
    marker = directory / DOMAIN_REPORT_PUBLICATION
    latest = directory / "latest.json"
    previous = _domain_report_snapshot(latest, directory / "latest.json.journal")
    intent = {"runId": run_id}
    if previous is not None and previous.stem != f"run-{run_id}":
        intent["previousRunId"] = previous.stem.removeprefix("run-")
    write_report(marker, intent)
    write_report(directory / f"run-{run_id}.json", report)
    try:
        write_report(latest, report, replace_attempts=3)
    except OSError:
        logger.warning("Latest report mirror could not be updated; the run snapshot remains authoritative.", exc_info=True)
    else:
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            logger.warning("Could not remove the completed report publication marker.", exc_info=True)


def finalize_domain_report_files(directory, item, report):
    """Give the final JSON and HTML one environment and completion timestamp."""
    completed = datetime.fromisoformat(report["completedAt"]).astimezone()
    stem = f"{directory.name}-{completed:%Y%m%d-%H%M%S}"
    source = directory / f"run-{item['runId']}.json"
    if (directory / DOMAIN_REPORT_PUBLICATION).exists():
        raise OSError("Report publication is pending; run-ID files retained")
    html = directory / f"report-{item['runId']}.html"
    findings = directory / f"{stem}-findings.json"
    export = directory / f"{stem}-report.html"
    if findings.exists() or export.exists():
        raise FileExistsError("Timestamped report files already exist; run-ID files retained")
    source.rename(findings)
    try:
        html.rename(export)
    except OSError:
        findings.rename(source)
        raise


def discard_domain_reports(directory, item):
    """Release redundant scope reports only after aggregate findings and export are finalized."""
    root = stage_directory(directory, item).parent
    try:
        metadata = root.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Domain report directory must not be linked")
    shutil.rmtree(root)
