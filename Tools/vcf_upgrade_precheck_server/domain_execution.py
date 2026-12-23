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
import json
import logging
import re
import shutil
import stat
import threading
from datetime import datetime, timezone

from .json_utils import DOMAIN_REPORT_PUBLICATION, _domain_report_snapshot, _load_latest_findings_json, _report_file_version, _retained_json_size
from .report_evidence import is_per_vcenter_result, result_check_id, result_matches_plan, result_verdict, scope_exclusions
from .run_recovery import (
    completed_ids, has_conflicting_manager_evidence, incomplete_vcenter_check_ids, scope_identity, summarize,
    unsuperseded_vcenter_findings, write_report,
)
from .permissions import private_directories

SHARED_CHECKS = frozenset({
    "password_complexity", "cross_component_time_skew", "vcenter_snapshot_size",
    "vcenter_operations_plugin_prerequisite",
})
DOMAIN_AREAS = frozenset({"ESX", "vCenter", "vSAN"})
logger = logging.getLogger("VcfUpgradePrecheck-Server")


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
    if item.get("environmentType") not in {"VCF9", "VCF9.1"}:
        managers = [{"fqdn": item["fqdn"], "domains": item.get("domains", [])}]
    owners = {scope_identity(m["fqdn"]): m for m in managers}
    if "" in owners or len(owners) != len(managers):
        raise ValueError("Ambiguous SDDC Manager identity")
    selected_by_owner = {key: {name.casefold() for name in (owner.get("domains") or [])}
                         for key, owner in owners.items()}
    seen = set()
    vcenters = set()
    for domain in plan["Domains"]:
        if not isinstance(domain, dict) or any(not isinstance(domain.get(k), str) or not domain[k].strip() for k in ("Manager", "Name")):
            raise ValueError("Incomplete domain identity")
        if domain["Name"].startswith(("-", "/")) or any(c in domain["Name"] for c in (",", "\x00", "\r", "\n")):
            raise ValueError("Unsafe workload domain name")
        manager_key = scope_identity(domain["Manager"])
        key = (manager_key, domain["Name"].casefold())
        selected = selected_by_owner.get(manager_key)
        if selected is None or key in seen or (selected and key[1] not in selected):
            raise ValueError("Unexpected or duplicate discovered domain")
        if not isinstance(domain.get("VCenters"), list) or not domain["VCenters"]:
            raise ValueError("Domain discovery is missing its vCenter identities")
        identities = {scope_identity(vcenter) for vcenter in domain["VCenters"]}
        if "" in identities or len(identities) != len(domain["VCenters"]) or vcenters.intersection(identities):
            raise ValueError("Unexpected or duplicate discovered vCenter")
        vcenters.update(identities)
        seen.add(key)
    for manager, selected in selected_by_owner.items():
        expected = {(manager, name) for name in selected}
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
                           "domainType": domain.get("Type", ""),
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
        if stage["kind"] == "domain" and item.get("environmentType") in {"VCF9", "VCF9.1"}:
            payload = copy.deepcopy(item["vcf9Run"])
            owner = scope_identity(stage["manager"])
            payload["sddcManagers"] = [{**manager, "domains": stage["domains"]} for manager in payload["sddcManagers"]
                                       if scope_identity(manager["fqdn"]) == owner]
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
    if not domain_stage_report_matches(item, stage, report):
        return set()
    return _stage_completed_check_ids(item, stage, report)


def _stage_completed_check_ids(item, stage, report):
    scoped = {**item, "checkIds": stage["checkIds"], "_plannedVCenterFqdns": stage.get("vCenterFqdns", [])}
    if stage["kind"] == "domain" and item.get("environmentType") in {"VCF9", "VCF9.1"}:
        owner = scope_identity(stage["manager"])
        scoped["vcf9Run"] = {"sddcManagers": [manager for manager in item["vcf9Run"]["sddcManagers"]
                                            if scope_identity(manager["fqdn"]) == owner]}
        scoped["environmentCheckIds"] = []
    return completed_ids(scoped, report) & set(stage["checkIds"])


def _record_stage_evidence(progress, stage, item, partial, *, known_vcenters=None):
    valid = domain_stage_report_matches(item, stage, partial, known_vcenters=known_vcenters)
    if stage["status"] == "completed" or stage.get("evidenceUnavailable"):
        excluded_checks = stage.get("excludedEvidenceCheckAreas", {})
        required = set(stage.get("requiredEvidenceCheckIds", stage.get("completedCheckIds", []))) - excluded_checks.keys()
        if not valid:
            missing = list(stage["checkIds"])
        elif stage.get("evidenceUnavailable"):
            missing = list(stage["unavailableEvidenceCheckIds"])
        elif required or excluded_checks:
            finished = _stage_completed_check_ids(item, stage, partial)
            excluded = {row["area"] for row in scope_exclusions(partial.get("scope", {}))}
            incomplete = incomplete_vcenter_check_ids(partial["results"], stage.get("vCenterFqdns", [])) if excluded_checks else set()
            required.update(check for check, area in excluded_checks.items() if area not in excluded or check in incomplete)
            missing = [check for check in stage["checkIds"] if check in required and check not in finished]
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
            and scope_exclusions(scope) is not None and isinstance(scope.get("inventory", {}), dict)
            and isinstance(scope.get("checkOutcomes", []), list)
            and all(isinstance(row, dict) for row in scope.get("checkOutcomes", [])))


def _planned_vcenters(item):
    return {scope_identity(host) for stage in item.get("domainStages", []) if stage["kind"] == "domain"
            for host in stage.get("vCenterFqdns", [])}


def _stage_domains_match(stage, report, known_vcenters):
    expected = {name.strip().casefold() for name in (stage.get("domains") or [stage["name"]])}
    selected = report.get("scope", {}).get("selectedDomains", [])
    if not isinstance(selected, list) or any(
        not isinstance(name, str) or name.strip().casefold() not in expected for name in selected
    ):
        return False
    vcenters = {scope_identity(host) for host in stage.get("vCenterFqdns", [])}
    manager = scope_identity(stage.get("manager"))
    for row in report["results"]:
        domain = row.get("Domain")
        target_type = scope_identity(row.get("TargetType"))
        target = scope_identity(row.get("TargetComponent"))
        valid_domain = isinstance(domain, str) and (
            not domain.strip() or domain.strip().casefold() in expected or (
                target in vcenters and scope_identity(domain) == target
            )
        )
        if domain is not None and not valid_domain:
            return False
        if row.get("ProcessFailure") is True and row.get("Component") == "Scan execution" and result_verdict(row) == "error":
            continue
        vcenter_target = target_type == "vcenter" or target in known_vcenters or is_per_vcenter_result(row)
        if vcenter_target and (not target or (vcenters and target not in vcenters)):
            if target not in {"", manager} or result_verdict(row) not in {"error", "skipped"}:
                return False
    return True


def _stage_manager_matches(item, stage, report):
    manager = scope_identity(stage["manager"])
    reported_manager = report.get("sddcManagerFqdn")
    if reported_manager and scope_identity(reported_manager) != manager:
        return False
    managers = item.get("vcf9Run", {}).get("sddcManagers", [])
    aliases = {manager}
    foreign_hosts = set()
    foreign_aliases = set()
    for owner in managers:
        host = scope_identity(owner["fqdn"])
        label = scope_identity(owner.get("instanceName"))
        if host == manager:
            if label:
                aliases.add(label)
        else:
            foreign_hosts.add(host)
            foreign_aliases.update((host, label))
    foreign_labels = tuple(f" ({name})" for name in foreign_aliases - aliases - {""})
    for row in report["results"]:
        owner = row.get("ExecutionManager")
        if owner and scope_identity(owner) != manager:
            return False
        instance = row.get("InstanceName")
        if instance and scope_identity(instance) not in aliases:
            return False
        if scope_identity(row.get("TargetComponent")) in foreign_hosts:
            return False
        component = scope_identity(row.get("Component"))
        area = scope_identity(row.get("Area"))
        prefix = f"{area} ("
        if area and component.startswith(prefix) and component.endswith(")"):
            if scope_identity(component[len(prefix):-1]) not in aliases:
                return False
        elif component.endswith(foreign_labels):
            return False
    return True


def _stage_findings_match(stage, report):
    planned = set(stage["checkIds"])
    if any(result_check_id(observation) not in planned for observation in report.get("scope", {}).get("checkOutcomes", [])):
        return False

    findings = {}
    for row in report["results"]:
        if not result_matches_plan(row, planned):
            return False
        identity = (row["CheckId"], scope_identity(row.get("Domain")), scope_identity(row.get("TargetComponent")),
                    scope_identity(row.get("Component")), scope_identity(row.get("InstanceName")))
        matching = findings.setdefault(identity, [])
        if row in matching:
            return False
        matching.append(row)
    return True


def domain_stage_report_matches(item, stage, report, *, known_vcenters=None):
    """Validate the stage's findings and reject contradictory scope evidence."""
    if not _is_stage_report(report, item["runId"]) or not _stage_findings_match(stage, report):
        return False
    if stage["kind"] != "domain":
        return not has_conflicting_manager_evidence(item, report["results"])
    if not _stage_domains_match(stage, report, _planned_vcenters(item) if known_vcenters is None else known_vcenters):
        return False
    return item.get("environmentType") not in {"VCF9", "VCF9.1"} or _stage_manager_matches(item, stage, report)


def _attribute_domain_results(stage, results, *, vcf9, standalone):
    vcenters = {scope_identity(host) for host in stage.get("vCenterFqdns", [])}
    domain = stage["name"] if stage.get("domains") and not standalone else ""
    domain_type = stage.get("domainType")
    for row in results:
        changes = {}
        if vcf9 and not row.get("ExecutionManager"):
            changes["ExecutionManager"] = stage["manager"]
        target = scope_identity(row.get("TargetComponent"))
        if domain and target in vcenters:
            reported_domain = scope_identity(row.get("Domain"))
            if not reported_domain or reported_domain == target:
                changes["Domain"] = domain
            if domain_type and ("Domain" in changes or not row.get("DomainType")):
                changes["DomainType"] = domain_type
        yield {**row, **changes} if changes else row


def load_domain_retry_findings(directory, item, stage, *, stage_cache=None):
    if not stage.get("hasRetainedVCenterResults"):
        return []
    run_id = item["runId"]
    path = directory / f".recovery-{run_id}.json"
    seed = stage_cache.load(path, run_id) if stage_cache is not None else _load_latest_findings_json(path)
    if not isinstance(seed, dict) or not isinstance(seed.get("retainedVCenterResults"), list):
        return []
    results = seed["retainedVCenterResults"]
    return results if domain_stage_report_matches(item, stage, {**seed, "results": results}) else []


def _configured_witness_vm_keys(vcenters):
    """Yield scoped VM identities already shown under a configured witness host."""
    for vcenter in vcenters:
        groups = [vcenter.get("standaloneHosts"), *(cluster.get("hosts") for cluster in vcenter["clusters"]
                                                   if isinstance(cluster, dict))]
        for hosts in groups:
            if not isinstance(hosts, list):
                continue
            for host in hosts:
                vm = host.get("backingVm") if isinstance(host, dict) else None
                if isinstance(vm, dict) and (server := scope_identity(vm.get("vCenter"))) and isinstance(vm.get("id"), str):
                    yield (server, vm["id"])


def _merge_resource_details(inventory, sources):
    """Keep core totals traceable to unique vCenter inventories."""
    vcenters = {}
    witnesses = {}
    unavailable = set()
    partial = False
    for source in sources:
        if isinstance(unavailable_names := source.get("unavailableVCenters"), list):
            unavailable.update(name for name in unavailable_names if scope_identity(name))
        details = source.get("vCenterDetails")
        if not isinstance(details, list):
            partial = True
            continue
        partial |= source.get("corePartial") is True or len(details) != source.get("vCenters")
        for entry in details:
            if not isinstance(entry, dict) or not (name := scope_identity(entry.get("name"))):
                partial = True
                continue
            metrics = ("physicalCores", "missingCoreCounts", "excludedHosts", "hosts")
            if any(type(entry.get(key)) is not int or entry[key] < 0 for key in metrics) or not isinstance(entry.get("clusters"), list):
                partial = True
                continue
            vcenters[name] = entry
        vm_rows = source.get("witnessVms")
        for vm in vm_rows if isinstance(vm_rows, list) else ():
            if isinstance(vm, dict) and (server := scope_identity(vm.get("vCenter"))) and isinstance(vm.get("id"), str):
                key = (server, vm["id"])
                if key not in witnesses or vm.get("assignment") == "unassigned":
                    witnesses[key] = vm
    if unavailable:
        inventory.update(partial=True, unavailableVCenters=sorted(unavailable))
    if not vcenters and not any(source.get("vCenterDetails") == [] for source in sources):
        return
    inventory.update({key: sum(entry[key] for entry in vcenters.values())
                      for key in ("physicalCores", "missingCoreCounts", "excludedHosts")})
    if witnesses:
        for key in _configured_witness_vm_keys(vcenters.values()):
            witnesses.pop(key, None)
    inventory.update(vCenterDetails=list(vcenters.values()), witnessVms=list(witnesses.values()),
                     witnessPartial=partial or inventory.get("partial") is True
                     or any(source.get("witnessPartial") is True for source in sources))
    if partial:
        inventory["corePartial"] = True
    else:
        inventory.update(vCenters=len(vcenters), clusters=sum(len(entry["clusters"]) for entry in vcenters.values()),
                         hosts=sum(entry["hosts"] for entry in vcenters.values()))


def build_domain_report(directory, item, *, cancelled=False, stage_cache=None, journal_cache=None):
    """Combine durable scope evidence without writing or changing the execution ledger."""
    report = {"runId": item["runId"], "startedAt": item["runStartedAt"], "checkIds": item["checkIds"], "results": [], "scope": {}}
    outcomes = []
    inventory = {}
    domain_count = sum(stage["kind"] == "domain" for stage in item.get("domainStages", []))
    inventory_sources = []
    inventory_domains = 0
    inventory_partial = False
    inventory_keys = ("vCenters", "clusters", "hosts")
    exclusions = []
    identities = {key: {} for key in ("sddcManagerFqdn", "vcfVersion")} if item.get("environmentType") in {"VCF9", "VCF9.1"} else {}
    standalone = item.get("environmentType") == "vSphere"
    progress = domain_progress(item)
    known_vcenters = _planned_vcenters(item)
    for index, stage in enumerate(item.get("domainStages", [])):
        path = stage_directory(directory, {**item, "activeStage": index}) / "latest.json"
        if stage_cache is not None and stage["status"] in {"completed", "incomplete", "cancelled"}:
            partial = stage_cache.load(path, item["runId"])
        elif journal_cache is not None and index == item.get("activeStage") and stage["status"] == "running":
            partial = _load_latest_findings_json(path, journal_cache=journal_cache)
        else:
            partial = _load_latest_findings_json(path)
        retained = load_domain_retry_findings(path.parent, item, stage, stage_cache=stage_cache)
        if not _record_stage_evidence(progress[index], stage, item, partial, known_vcenters=known_vcenters):
            if retained:
                report["results"].extend(_attribute_domain_results(stage, retained, vcf9=bool(identities), standalone=standalone))
            continue
        if stage["status"] in {"running", "cancelled"}:
            finished = _stage_completed_check_ids(item, stage, partial)
            if index == item.get("activeStage"):
                finished.discard(item.get("activeCheckId"))
            progress[index]["completedChecks"] = len(finished)
            if stage["status"] == "cancelled":
                progress[index]["unassessedCheckIds"] = [check for check in stage["checkIds"]
                                                         if check not in finished or check in stage.get("crashedCheckIds", [])]
        for key, value in partial.items():
            if key in identities:
                if isinstance(value, str):
                    for identity in value.split(","):
                        if normalized := scope_identity(identity):
                            identities[key].setdefault(normalized, identity.strip())
            elif key not in {"runId", "startedAt", "completedAt", "checkIds", "results", "retainedVCenterResults",
                             "scope", "summary", "execution"} and value:
                report[key] = value
        if stage["kind"] == "domain":
            results = partial["results"]
            if retained:
                results = results + unsuperseded_vcenter_findings(results, retained)
            report["results"].extend(_attribute_domain_results(stage, results, vcf9=bool(identities), standalone=standalone))
        else:
            report["results"].extend(partial["results"])
        stage_scope = partial.get("scope", {})
        for observation in stage_scope.get("checkOutcomes", []):
            outcomes.append({**observation, "ExecutionDomain": stage["name"], "ExecutionManager": stage.get("manager", "")})
        for exclusion in stage_scope.get("excludedAreas", []):
            if exclusion not in exclusions:
                exclusions.append(exclusion)
        if stage["kind"] == "domain" or not domain_count:
            stage_inventory = stage_scope.get("inventory", {})
            counts = {key: stage_inventory.get(key) for key in inventory_keys}
            counts = {key: value for key, value in counts.items() if type(value) is int and value >= 0}
            if counts:
                incomplete_inventory = (progress[index]["status"] != "completed" or len(counts) != len(inventory_keys)
                                        or stage_inventory.get("partial") is True)
                if domain_count:
                    inventory_sources.append(stage_inventory)
                    inventory_domains += 1
                    inventory_partial |= incomplete_inventory
                    for key, value in counts.items():
                        inventory[key] = inventory.get(key, 0) + value
                elif len(counts) > len(inventory) or (len(counts) == len(inventory) and inventory_partial):
                    inventory_sources = [stage_inventory]
                    inventory = counts
                    inventory_partial = incomplete_inventory
            elif stage_inventory.get("unavailableVCenters") and (domain_count or not inventory):
                inventory_sources.append(stage_inventory)
        report["scope"].setdefault("environmentType", stage_scope.get("environmentType") or item.get("environmentType", "VCF5"))
    report.update({key: ", ".join(values.values()) for key, values in identities.items() if values})
    name = item.get("name")
    if isinstance(name, str) and name.strip():
        report["environmentName"] = name
    terminal = cancelled or all(stage["status"] in {"completed", "incomplete", "cancelled"} for stage in item.get("domainStages", []))
    incomplete = any(stage["status"] != "completed" for stage in progress)
    report["completedAt"] = datetime.now(timezone.utc).isoformat() if terminal else None
    selected_domains = item.get("domains", [])
    manager_domains = {manager["fqdn"]: list(manager["domains"])
                       for manager in item.get("vcf9Run", {}).get("sddcManagers", []) if manager.get("domains")}
    if manager_domains:
        report["scope"]["selectedDomainsByManager"] = manager_domains
        selected_domains = list(dict.fromkeys(name for names in manager_domains.values() for name in names))
    report["scope"].update(selectedDomains=selected_domains, checkOutcomes=outcomes, excludedAreas=exclusions)
    requested_target = item.get("_telemetryTargetRelease")
    if isinstance(requested_target, str) and re.fullmatch(r"latest|[0-9]{1,8}(?:\.[0-9]{1,8}){1,4}", requested_target):
        report["scope"]["requestedVcfDestinationRelease"] = requested_target
    if inventory and (inventory_partial or (domain_count and inventory_domains != domain_count)):
        inventory["partial"] = True
    _merge_resource_details(inventory, inventory_sources)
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
