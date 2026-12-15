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
"""Opt-in usage telemetry with an allowlist that excludes report content."""

import json
import logging
import queue
import re
import sys
import threading
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from vcf_upgrade_precheck_server.environments import _delta_result_key, _previous_report_path
from vcf_upgrade_precheck_server.json_utils import _load_json_file
from vcf_upgrade_precheck_server.permissions import private_directory, private_file
from vcf_upgrade_precheck_server.report_evidence import is_blocking_failure, is_valid_result, result_verdict

logger = logging.getLogger("VcfUpgradePrecheck-Server")
STAGING_ENDPOINT = "https://scapi-stg.telemetry.broadcom.com"
PRODUCTION_ENDPOINT = "https://scapi.telemetry.broadcom.com"
COLLECTOR_ID = "VCF-Upgrade-PreCheck"
TABLE = "vcf_upgrade_precheck_usage"
CONSENT_VERSION = 1
SCHEMA_VERSION = 1
VCENTER_UUID_PREFIX = "VCF_UPGRADE_PRECHECK_VCENTER_UUID: "
TIMEOUT_SECONDS = 5
BATCH_SIZE = 100
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_PENDING_EVENTS = 8
MAX_FAILURES = 3
_RECHECK_SEVERITY = {"pass": 0, "warning": 1, "fail": 2, "blocking": 3, "error": 4}
_SCAN_OUTCOMES = {"completed", "failed", "launch_failed", "cancelled"}
_SCAN_INTENTS = {"broad", "custom", "issue_rerun"}
_SOURCE_PRODUCTS = {"VCF5": "SDDC Manager", "VCF9": "SDDC Manager", "vSphere": "vCenter"}


def delivery_configuration(environ):
    endpoint = environ.get("VCF_UPGRADE_PRECHECK_TELEMETRY_ENDPOINT", PRODUCTION_ENDPOINT)
    if not isinstance(endpoint, str):
        return None
    endpoint = endpoint.strip().rstrip("/")
    if endpoint not in {STAGING_ENDPOINT, PRODUCTION_ENDPOINT}:
        return None
    return {"endpoint": endpoint, "collector": COLLECTOR_ID, "table": TABLE,
            "destination": "staging" if endpoint == STAGING_ENDPOINT else "production"}


def environment_disables(environ) -> bool:
    switch = environ.get("VCF_UPGRADE_PRECHECK_TELEMETRY", "").strip().lower()
    return switch in {"off", "0", "false", "no", "disabled"} or bool(environ.get("PYTEST_CURRENT_TEST"))


def consent_recorded(settings) -> bool:
    return (isinstance(settings, dict)
            and type(settings.get("TelemetryConsentVersion")) is int
            and settings["TelemetryConsentVersion"] == CONSENT_VERSION
            and type(settings.get("Telemetry")) is bool)


def _settings(base_directory):
    try:
        value = _load_json_file(base_directory / "Config" / "settings.json")
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def state_description(base_directory: Path, environ) -> str:
    if environment_disables(environ):
        return "disabled by environment"
    settings = _settings(base_directory)
    if not consent_recorded(settings):
        return "disabled (consent required)"
    target = delivery_configuration(environ)
    if target is None:
        return "disabled (invalid telemetry destination configuration)"
    return f"enabled (Broadcom {target['destination']})" if settings["Telemetry"] else "disabled by preference"


def _identity_path(environ):
    if sys.platform == "win32":
        root = Path(environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path(environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return root / "VcfUpgradePrecheck" / "telemetry-id"


def _random_identity(path):
    private_directory(path.parent)
    try:
        with path.open("x", encoding="ascii") as handle:
            private_file(path)
            value = str(uuid.uuid4())
            handle.write(value)
            return value
    except FileExistsError:
        private_file(path)
        with path.open(encoding="ascii") as handle:
            value = handle.read(64)
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            raise ValueError("Invalid random telemetry identifier")
        return value


def _release(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){1,4}(?:-[0-9]{1,12})?", value):
        return None
    return ".".join(value.split("-")[0].split(".")[:3])


def normalize_vcenter_uuid(value: object) -> str | None:
    if (isinstance(value, str)
            and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value)
            and uuid.UUID(value).int):
        return value.lower()
    return None


def _known_environment_type(value):
    return isinstance(value, str) and value in _SOURCE_PRODUCTS


def _check_status(result):
    status = result_verdict(result)
    if status == "skipped":
        return None
    return "blocking" if status == "fail" and is_blocking_failure(result) else status


def _report_time(value):
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        return None
    return timestamp if timestamp.utcoffset() is not None else None


def _recheck_environment(report, mode, *, require_complete=True):
    scope = report.get("scope")
    execution = report.get("execution")
    if not isinstance(scope, dict) or scope.get("environmentType") != mode or not isinstance(execution, dict):
        return None
    if not isinstance(execution.get("unassessedCheckIds", []), list):
        return None
    if require_complete and (execution.get("status") not in ("completed", "completed_with_errors")
                             or execution.get("unassessedCheckIds")):
        return None
    fields = {"vSphere": ("vcenterFqdn",), "VCF5": ("sddcManagerFqdn",),
              "VCF9": ("sddcManagerFqdn", "operationsFqdn")}[mode]
    endpoints = []
    for field in fields:
        value = report.get(field)
        endpoints.append(frozenset(part.strip().casefold() for part in value.split(",") if part.strip())
                         if isinstance(value, str) else frozenset())
    if not any(endpoints):
        return None
    stages = execution.get("domains", [])
    if not isinstance(stages, list):
        return None
    domain_owners = frozenset((str(stage.get("name", "")).casefold(), str(stage.get("manager", "")).casefold())
                              for stage in stages if isinstance(stage, dict) and stage.get("kind") == "domain")
    return tuple(endpoints), domain_owners


def _recheck_results(report, catalog):
    statuses = {}
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        check_id = result.get("CheckId")
        if not isinstance(check_id, str) or check_id not in catalog:
            continue
        key = _delta_result_key(result)
        statuses.setdefault(key, []).append(_check_status(result))
    return statuses


def _recheck_transitions(previous_results, current_results):
    groups = {}
    for key, old_statuses in previous_results.items():
        new_statuses = current_results.get(key, [])
        comparable = any(key[1:-1]) and len(old_statuses) == len(new_statuses) == 1 and new_statuses[0] is not None
        for old_status in set(old_statuses) - {None, "pass"}:
            group = groups.setdefault((key[0], old_status == "error"), [])
            group.append((old_status, new_statuses[0]) if comparable else None)
    for (check_id, _), transitions in sorted(groups.items()):
        if None in transitions:
            continue
        old, new = zip(*transitions)
        yield check_id, max(old, key=_RECHECK_SEVERITY.__getitem__), max(new, key=_RECHECK_SEVERITY.__getitem__)


def _elapsed_time_bucket(days):
    for last_day, bucket in ((0, "under_1_day"), (7, "1_to_7_days"), (30, "8_to_30_days")):
        if days <= last_day:
            return bucket
    return "over_30_days"


def _manifest_targets(report, catalog, *, normalize):
    if "sddc_manifest_target_release" not in catalog:
        return set()
    destinations = {
        normalize(result.get("Destination"))
        for result in report["results"]
        if isinstance(result, dict) and result.get("CheckId") == "sddc_manifest_target_release"
    }
    destinations.discard(None)
    return destinations


def _same_upgrade_intent(previous, current, catalog):
    def target(value):
        return value if _release(value) else None

    old = previous["scope"].get("requestedVcfDestinationRelease")
    new = current["scope"].get("requestedVcfDestinationRelease")
    if old and new and old != new:
        return False
    if target(old) and target(new):
        return old == new
    old_releases = {old} if target(old) else _manifest_targets(previous, catalog, normalize=target)
    new_releases = {new} if target(new) else _manifest_targets(current, catalog, normalize=target)
    if max(len(old_releases), len(new_releases)) > 1:
        return False
    if old_releases and new_releases:
        return old_releases == new_releases
    return old == new == "latest"


def _blocker_recheck_outcome(previous_results, current_results, *, same_intent, unassessed):
    blockers = [key for key, statuses in previous_results.items() if "blocking" in statuses]
    if not blockers:
        return None
    if not same_intent:
        return "verification_incomplete"
    incomplete = False
    for key in blockers:
        statuses = current_results.get(key, [])
        if not any(key[1:-1]) or len(previous_results[key]) != 1 or len(statuses) != 1:
            incomplete = True
        elif statuses[0] == "blocking":
            return "blocker_remains"
        elif statuses[0] != "pass" or key[0] in unassessed:
            incomplete = True
    return "verification_incomplete" if incomplete else "all_cleared"


def _recheck_rows(report, catalog, mode, directory):
    environment = _recheck_environment(report, mode, require_complete=False)
    started = _report_time(report.get("startedAt"))
    completed = _report_time(report.get("completedAt"))
    run_id = report.get("runId")
    if not environment or not started or not completed or completed < started or not isinstance(run_id, str) or not run_id:
        return []
    path = _previous_report_path(directory, run_id, report["completedAt"], before=started.timestamp())
    previous = _load_json_file(path) if path else None
    if not isinstance(previous, dict) or not isinstance(previous.get("results"), list):
        return []
    previous_run_id = previous.get("runId")
    if not isinstance(previous_run_id, str) or not previous_run_id or previous_run_id == run_id:
        return []
    prior_environment = _recheck_environment(previous, mode)
    if prior_environment is None:
        return []
    earlier = _report_time(previous.get("completedAt"))
    if not earlier or earlier > started:
        return []
    bucket = _elapsed_time_bucket((completed - earlier).days)
    old_endpoints, old_domains = prior_environment
    new_endpoints, new_domains = environment
    if not (all(new <= old for new, old in zip(new_endpoints, old_endpoints)) and new_domains <= old_domains):
        return []
    previous_results = _recheck_results(previous, catalog)
    current_results = _recheck_results(report, catalog)
    unassessed = {key for key in report["execution"].get("unassessedCheckIds", []) if isinstance(key, str)}
    outcome = _blocker_recheck_outcome(previous_results, current_results,
                                       same_intent=_same_upgrade_intent(previous, report, catalog),
                                       unassessed=unassessed)
    rows = []
    if outcome:
        rows.append({"event": "blocker_recheck", "environment_type": mode,
                     "blocker_recheck_outcome": outcome, "elapsed_time_bucket": bucket})
    if _recheck_environment(report, mode) == prior_environment:
        rows.extend({"event": "check_recheck", "environment_type": mode, "check_id": check_id,
                     "check_name": catalog[check_id], "previous_status": before, "current_status": after,
                     "elapsed_time_bucket": bucket}
                    for check_id, before, after in _recheck_transitions(previous_results, current_results))
    return rows


def _upgrade_endpoints(report, catalog, environment_type, requested_target, multiple_managers):
    source_field = "vcenterVersion" if environment_type == "vSphere" else "vcfVersion"
    source_version = None if multiple_managers else _release(report.get(source_field))
    endpoints = {}
    if source_version:
        endpoints.update(source_product=_SOURCE_PRODUCTS[environment_type], source_version=source_version)
    target_version = _release(requested_target)
    if not target_version and environment_type != "vSphere" and "sddc_manifest_target_release" in catalog:
        destinations = _manifest_targets(report, catalog, normalize=_release)
        if len(destinations) == 1:
            target_version = destinations.pop()
    if target_version:
        endpoints.update(target_product="VCF", target_version=target_version)
    return endpoints


def _duration_bucket(seconds):
    for upper_bound, bucket in ((300, "under_5m"), (900, "5m_to_under_15m"), (3600, "15m_to_under_1h")):
        if seconds < upper_bound:
            return bucket
    return "1h_or_more"


def _scan_rows(report, catalog, environment_type, requested_target=None, *, multiple_managers=False,
               scan_outcome="completed", scan_intent="custom", duration_seconds=None):
    if not _known_environment_type(environment_type) or scan_outcome not in _SCAN_OUTCOMES:
        return []
    has_report = isinstance(report, dict) and isinstance(report.get("results"), list)
    if not has_report:
        report = {"results": []}
    checks = set()
    invalid_evidence = False
    for result in report["results"]:
        if not is_valid_result(result):
            invalid_evidence = True
            continue
        check_id = result.get("CheckId")
        if not isinstance(check_id, str) or check_id not in catalog:
            continue
        status = _check_status(result)
        if not status:
            continue
        checks.add((check_id, status))
    scope = {"environment_type": environment_type}
    endpoints = _upgrade_endpoints(report, catalog, environment_type, requested_target, multiple_managers)
    execution = report.get("execution")
    incomplete = (
        scan_outcome != "completed"
        or invalid_evidence
        or any(status == "error" for _, status in checks)
        or isinstance(execution, dict)
        and (execution.get("unassessedCheckIds") or execution.get("status") in ("failed", "completed_with_errors"))
    )
    coverage = "unavailable" if not has_report else "incomplete" if incomplete else "complete"
    summary = {"event": "scan_completed", **scope, **endpoints,
               "scan_outcome": scan_outcome, "assessment_coverage": coverage}
    if scan_intent in _SCAN_INTENTS:
        summary["scan_intent"] = scan_intent
    if type(duration_seconds) in (int, float) and 0 <= duration_seconds < float("inf"):
        summary["scan_duration_bucket"] = _duration_bucket(duration_seconds)
    if any(status != "error" for _, status in checks):
        summary["built_in_blocker_found"] = any(status == "blocking" for _, status in checks)
    rows = [summary]
    if scan_outcome in {"cancelled", "launch_failed"}:
        return rows
    rows.extend({"event": "check_result", **scope, **endpoints,
                 "check_id": key, "check_name": catalog[key], "status": status}
                for key, status in sorted(checks))
    return rows


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Telemetry:
    """One bounded sender; consent is checked again before every network request."""

    def __init__(self, base_directory: Path, module_directory: Path, environ, opener=None, identity_path=None):
        self.base_directory = base_directory
        self.module_directory = module_directory
        self.environ = environ
        self.opener = opener
        self.target = delivery_configuration(environ)
        self.identity_path = identity_path if identity_path is not None else _identity_path(environ)
        self._pending = queue.Queue(maxsize=MAX_PENDING_EVENTS)
        self._lock = threading.Lock()
        self._worker = None
        self._failures = 0
        self._unreachable_logged = False
        self._launch_recorded = False

    def log_state(self) -> None:
        logger.debug("Usage telemetry: %s", state_description(self.base_directory, self.environ))

    def is_enabled(self) -> bool:
        if self.target is None or environment_disables(self.environ):
            return False
        settings = _settings(self.base_directory)
        return consent_recorded(settings) and settings["Telemetry"] is True

    def _catalog(self):
        try:
            source = _load_json_file(self.module_directory / "Data" / "CheckCatalog.json")
            entries = source.get("checks", {}) if isinstance(source, dict) else {}
            return {key: entry["displayName"] for key, entry in entries.items()
                    if isinstance(entry, dict) and isinstance(entry.get("displayName"), str)}
        except (OSError, ValueError, AttributeError):
            return {}

    def _tool_version(self):
        try:
            text = (self.module_directory / "VcfUpgradePrecheck.psd1").read_text(encoding="utf-8")
            match = re.search(r"ModuleVersion\s*=\s*(['\"])([0-9]{1,8}(?:\.[0-9]{1,8}){1,3})\1", text)
            return match.group(2) if match else None
        except OSError:
            return None

    def _submit(self, rows):
        if not self.is_enabled():
            return False
        with self._lock:
            if self._failures >= MAX_FAILURES:
                return False
            try:
                self._pending.put_nowait(rows)
            except queue.Full:
                return False
            if self._worker is None:
                self._worker = threading.Thread(target=self._drain, daemon=True, name="VcfUpgradePrecheck-Telemetry")
                try:
                    self._worker.start()
                except RuntimeError:
                    self._worker = None
                    self._pending.get_nowait()
                    self._pending.task_done()
                    return False
        return True

    def _drain(self):
        while True:
            rows = self._pending.get()
            try:
                self._send(rows)
            except Exception:
                logger.debug("Usage telemetry event discarded")
            finally:
                self._pending.task_done()

    def _send(self, rows):
        if not self.is_enabled() or self._failures >= MAX_FAILURES:
            return
        launch = len(rows) == 1 and rows[0]["event"] == "app_launch"
        try:
            identifier = _random_identity(self.identity_path)
            common = {"@table": self.target["table"], "client_id": identifier, "schema_version": SCHEMA_VERSION,
                      "event_day": datetime.now(timezone.utc).date().isoformat(),
                      "tool_version": self._tool_version()}
            opener = self.opener or urllib.request.build_opener(_NoRedirect()).open
            for offset in range(0, len(rows), BATCH_SIZE):
                if not self.is_enabled() or self._failures >= MAX_FAILURES:
                    return
                data = json.dumps([{**row, **common} for row in rows[offset:offset + BATCH_SIZE]],
                                  separators=(",", ":")).encode("utf-8")
                if len(data) > MAX_PAYLOAD_BYTES:
                    return
                request = urllib.request.Request(
                    f"{self.target['endpoint']}/sc/api/collectors/{self.target['collector']}/instances/{identifier}/batch",
                    data=data, headers={"Content-Type": "application/json", "User-Agent": "VCF-Upgrade-PreCheck"}, method="POST")
                try:
                    with opener(request, timeout=TIMEOUT_SECONDS) as response:
                        accepted = response.status == 201
                except urllib.error.HTTPError:
                    raise
                except OSError:
                    self._failures += 1
                    if not self._unreachable_logged:
                        self._unreachable_logged = True
                        logger.warning("Usage telemetry endpoint is unreachable")
                    return
                if not accepted:
                    raise OSError("Telemetry ingestion was not accepted")
                self._failures = 0
            if launch:
                logger.info("Usage telemetry launch accepted by the %s collector", self.target["destination"])
        except Exception:
            self._failures += 1
            if launch:
                logger.warning("Usage telemetry launch was not confirmed by the %s collector",
                               self.target["destination"])
            else:
                logger.debug("Usage telemetry delivery unavailable; event discarded")

    def record_launch(self) -> None:
        with self._lock:
            if self._launch_recorded:
                return
            self._launch_recorded = True
        if not self._submit([{"event": "app_launch"}]):
            with self._lock:
                self._launch_recorded = False

    def record_launch_if_pending(self) -> None:
        self.record_launch()

    def record_scan_started(self, environment_type: str) -> None:
        if _known_environment_type(environment_type):
            self._submit([{"event": "scan_started", "environment_type": environment_type}])

    def record_server_error(self, category: str) -> None:
        pass

    def record_scan(self, report, environment_type: str, requested_target: str | None, *,
                    multiple_managers=False, recheck_directory: Path | None = None,
                    scan_outcome="completed", scan_intent="custom", duration_seconds=None,
                    vcenter_instance_uuids=()) -> None:
        if not self.is_enabled():
            return
        catalog = self._catalog()
        rows = _scan_rows(report, catalog, environment_type, requested_target,
                          multiple_managers=multiple_managers, scan_outcome=scan_outcome,
                          scan_intent=scan_intent, duration_seconds=duration_seconds)
        if rows:
            if scan_outcome in {"completed", "failed"}:
                identifiers = {normalize_vcenter_uuid(value) for value in vcenter_instance_uuids}
                identifiers.discard(None)
                rows[1:1] = [{"event": "vcenter_scanned", "environment_type": environment_type,
                               "vcenter_instance_uuid": identifier} for identifier in sorted(identifiers)]
            if (recheck_directory is not None and scan_outcome in {"completed", "failed"}
                    and isinstance(report, dict) and isinstance(report.get("results"), list)):
                try:
                    rechecks = _recheck_rows(report, catalog, environment_type, recheck_directory)
                    if rechecks and rechecks[0]["event"] == "blocker_recheck":
                        rows.insert(1, rechecks.pop(0))
                    rows.extend(rechecks)
                except (OSError, ValueError):
                    logger.debug("Usage telemetry recheck history unavailable")
            self._submit(rows)
