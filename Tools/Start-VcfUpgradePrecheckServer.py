#!/usr/bin/env python3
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
"""Local report viewer and launcher for VcfUpgradePrecheck.

Serves the single-file vcf-upgrade-precheck-ui.html SPA plus a small JSON API. Three families of
endpoints exist:

  - Read-only (GET /api/runs, /api/runs/latest, /api/runs/<id>, /api/checks, /api/settings,
    /api/environments, /api/version, /api/run/log, /api/validate-credentials/log): reads
    run-<id>.json / latest.json / Data/CheckCatalog.json / Config/settings.json /
    Config/environments.json / VcfUpgradePrecheck.psd1 / the day's server log / the day's engine log -
    files already written by the PowerShell engine (Private/Reporting.ps1, Private/Logging.ps1),
    this server's own environments.json writes, or this server's logging output. /api/checks
    invokes the read-only PowerShell extension validator in a child process. /api/settings only ever returns fqdn/username/theme
    (the keys settings.json is allowed to carry) - a password is never in that file to begin
    with, so there is nothing to accidentally return. /api/runs/latest and /api/runs/<id> accept
    an optional ?environmentId=<id> query param to scope to a specific saved environment's
    Findings/<id> subdirectory instead of the root Findings/ directory. /api/validate-credentials/log
    tails VcfUpgradePrecheckEngine-<date>.log (the file Invoke-VcfUpgradePrecheckValidateCredentials.ps1 writes
    to via Write-LogMessage) the same way /api/run/log tails the launcher log, for the browser's
    Discover Workload Domains Live Log panel.

  - Environments CRUD (GET/POST /api/environments, PUT/DELETE /api/environments/<id>): plain
    JSON list edits against Config/environments.json - no subprocess needed. A password is never
    a field on an environment object; _validate_environment_body rejects any password-shaped key
    outright. The first read ever performed migrates a legacy single-target settings.json into a
    single environment automatically (_load_environments).

  - Launcher (POST /api/run/start, POST /api/run/cancel, GET /api/run/status, POST
    /api/validate-credentials, POST /api/settings): /api/run/start and /api/validate-credentials spawn
    Invoke-VcfUpgradePrecheckLauncher.ps1 / Invoke-VcfUpgradePrecheckValidateCredentials.ps1 as a real
    PowerShell subprocess. Both accept either the original single-target flat body
    ({fqdn, username, password, rootPassword?}, kept for back-compat) or a multi-environment
    {items: [{environmentId, password, rootPassword?}, ...]} body - /api/run/start processes
    the resulting queue sequentially, one subprocess at a time. The completion watcher and
    status requests share the same locked queue transition, so batches continue without an
    open browser. Credentials submitted via the POST body are forwarded to the subprocess
    ONLY through its environment (never argv, never a file, never logged) and are never written
    to disk except for the FQDN/username, which are persisted to settings.json using the exact
    target fields Get-VcfUpgradePrecheckSetting expects - the password is never written anywhere.
    POST /api/settings validates partial updates and atomically merges them with existing
    settings.json preferences. Optional usage telemetry requires explicit,
    versioned consent in the UI and sends only allowlisted usage to Broadcom.

  - Log bundle export (GET /api/export/logbundle, POST /api/export/logbundle-ack): streams an
    in-memory ZIP of every dated file under Logs/ plus every *.json file under Findings/ (or just
    one environment's Findings/<slug>/ subdirectory when ?environmentId=<id> is given) - bundles the
    whole logs directory plus findings, since a precheck report is exactly the artifact support
    would need alongside the raw logs. Explicit _reject_unauthorized() check
    before streaming binary. Approval records declare recipient, purpose, transfer, expiry
    and case reference; raw exports require an exception justification. The GET requires a
    matching single-use approval header. Scrubbing defaults to enabled. These local declarations
    do not authenticate individual operators or establish recipient delivery. See InternalDocs/reference/SecurityOperations.md.

stdlib only, no framework, so there is no extra dependency story for a tool meant to be
bundled inside a PowerShell module.
"""

import argparse
import atexit
import base64
import json
import logging
import os
import platform
import re
import shutil
import signal
import subprocess
from subprocess import run as _run_powershell
import sys
import tempfile
import threading
import time
import uuid
import zipfile

try:
    import fcntl
except ImportError:  # Windows has no fcntl - see _acquire_active_run_lock's docstring.
    fcntl = None
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from vcf_upgrade_precheck_server.http_security import BoundedHTTPServer as ThreadingHTTPServer
from vcf_upgrade_precheck_server.workspace_lock import exclusive_file_lock, server_workspace_lock
from vcf_upgrade_precheck_server.server_process import identity_path, publish_server_pid
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vcf_upgrade_precheck_server.scale_io import CHUNK_BYTES, ExportStore, ResourceLimitError, json_events, text_batches, snapshot_text

_settings_lock = threading.RLock()
_extensions_lock = threading.RLock()
_report_request_gate = threading.BoundedSemaphore(2)
_report_exports = ExportStore()

from vcf_upgrade_precheck_server.check_catalog import (
    _current_check_ids,
    _checks_by_area,
    _load_check_catalog,
    _load_check_descriptions,
    _root_credential_check_ids,
    integration_independent_environment_types,
    legacy_integration_access,
    legacy_credential_metadata,
    legacy_integration_type,
    vcf5_check_omits_stored_vcenter,
    vcf5_check_uses_lifecycle,
    vcf9_check_credential_roles,
    vcf9_check_group,
    vsphere_check_omits_nsx,
    vsphere_check_omits_root,
)
from vcf_upgrade_precheck_server.extension_parameters import has_only_invalid_parameter_overrides, validate_parameter_values
from vcf_upgrade_precheck_server.extension_validator import ExtensionValidatorError, validate_extensions
from vcf_upgrade_precheck_server.extension_builder import (
    ExtensionPackageConfigurationError,
    ExtensionPackageConflict,
    create_extension_package,
    extension_root,
    list_extension_export_files,
)
from vcf_upgrade_precheck_server.environments import (
    environments_transaction,
    _findings_directory_lookup,
    _aria_guest_vm_groups,
    _aria_vm_names_for_endpoint,
    _environment_fields_from_body,
    _findings_slug_for_environment_id,
    _load_environment_types,
    _last_scan_summary,
    _issue_check_ids,
    _rerun_eligible_check_ids,
    _is_valid_host_or_ip,
    _skipped_host_check_ids,
    _compute_run_delta,
    _compact_delta_report,
    _load_finalized_run_report,
    _report_comparison_pair,
    _report_run_ids,
    _domains_for_run_item,
    _enrich_discovered_domains,
    _load_discovered_domains,
    _next_discovery_sequence,
    _store_discovered_domains,
    _vcf9_manager_domains,
    _load_environments,
    _new_environment_id,
    _save_environments,
    _write_config_json_atomically,
    environment_notes_response,
    _findings_slug_for_name,
    _validate_environment_body,
    reject_unsafe_cli_value,
)
from vcf_upgrade_precheck_server.memory_limits import (
    DEFAULT_SCAN_MEMORY_MIB, MIN_SCAN_MEMORY_MIB, MAX_SCAN_MEMORY_MIB, InsufficientHostMemoryError,
    launch_scan_process as _launch_process, release_scan_process, sample_scan_memory,
)
from vcf_upgrade_precheck_server.powershell import (
    CREDENTIAL_ATTEMPT_ID, CredentialAttempts, CredentialCheckCancelled, POWERSHELL_SCRIPT_COMMAND, powershell_script_env,
)
from vcf_upgrade_precheck_server.json_utils import ReportJournalCache, _extract_json_object, _finalize_report_journal, _load_json_file, _load_latest_findings_json, _report_file_version
from vcf_upgrade_precheck_server.report_evidence import is_valid_result, scope_exclusions
from vcf_upgrade_precheck_server.run_recovery import (
    CHECK_END_PREFIX, CHECK_START_PREFIX, launch_completion_failure, record_process_cancellation, active_recovery_status, annotate_recovered_report, completed_ids, crash_recovery_plan, discard_host_checkpoints, persist_reports,
    discard_archived_scan_state, discard_sddc_check_state, incomplete_vcenter_check_ids,
    RESUMABLE_HARDWARE_CHECK_IDS, memory_backoff_update, native_memory_pressure_event, read_memory_pressure_event, process_check_batch, process_failure_reason, record_process_failure, retry_report_seed, scope_completed_check_ids, write_report,
)
from vcf_upgrade_precheck_server.domain_execution import (
    DomainReportCache,
    build_domain_report,
    build_domain_stages,
    discard_domain_reports,
    domain_check_counts,
    domain_completed_check_ids,
    domain_progress,
    domain_stage_report_matches,
    finalize_domain_report_files,
    load_domain_retry_findings,
    prepare_domain_launch,
    publish_domain_export_outcome,
    publish_domain_results,
    read_domain_plan,
    stage_directory,
)
from vcf_upgrade_precheck_server.vcf9_run_credentials import build_vcf9_run_payload, resolve_vcf9_run_credentials
from vcf_upgrade_precheck_server.vcf9_discovery import Vcf9DiscoveryProcesses, validate_discovery_request
from vcf_upgrade_precheck_server.log_scrub import build_check_target_types, build_domain_suffixes, build_identifier_map, build_ipv4_map, discover_export_metadata, persist_identifier_lookup, redact_credentials, scrub_text, CredentialRedactingFilter, is_credential_field
from vcf_upgrade_precheck_server.logs import (
    DailyServerLogHandler,
    _find_run_engine_log,
    _list_log_files,
    _read_credential_progress,
    _reset_credential_progress,
    _run_start_marker,
    _tail_credential_log,
    _tail_log_file,
)
from vcf_upgrade_precheck_server.paths import (
    _config_dir,
    _docs_dir,
    _findings_dir,
    _findings_dir_for_item,
    _logs_dir,
    _module_version,
    _MODULE_PSD1,
)
from vcf_upgrade_precheck_server.permissions import secure_workspace
from vcf_upgrade_precheck_server import session_auth
from vcf_upgrade_precheck_server.telemetry import (
    Telemetry,
    CONSENT_VERSION as TELEMETRY_CONSENT_VERSION,
    VCENTER_UUID_PREFIX,
    consent_recorded as telemetry_consent_recorded,
    delivery_configuration as telemetry_delivery_configuration,
    environment_disables as telemetry_environment_disables,
    normalize_vcenter_uuid,
)
from vcf_upgrade_precheck_server.security_events import DisclosureApprovals, record_event

from vcf_upgrade_precheck_server.sizing import (
    SizingWorker,
    _describe_sizing_detect_progress,
    _load_sizing_reference_data,
    _load_sizing_treatment_data,
    _render_sizing_estimate_html,
    _sizing_estimator_enabled,
)
from vcf_upgrade_precheck_server.interop_update import (
    BundleChangedError,
    INTEROP_MAX_ZIP_BYTES,
    check_and_update_interop_data as _check_and_update_interop_data,
    get_interop_update_state as _get_interop_update_state,
    installed_version as _installed_interop_version,
    interop_status_snapshot,
    repair_installed_bundle as _repair_installed_interop_bundle,
    revert_to_previous as _revert_interop_bundle,
    _set_update_state as _set_interop_update_state,
    side_load_interop_bundle as _side_load_interop_bundle,
    updates_page_url as _interop_updates_page_url,
)
from vcf_upgrade_precheck_server.vsan_hcl_feed import (
    _check_vsan_hcl_feed_for_update,
    _download_vsan_hcl_feed,
    _store_side_loaded_vsan_hcl_feed,
    VSAN_HCL_SIDE_LOAD_MAX_BYTES,
    _get_update_state as _get_vsan_hcl_update_state,
)
from vcf_upgrade_precheck_server.vcf_release import (
    VCF_DESTINATION_RELEASE_FLOOR,
    _families_from_versions,
    _fetch_vcf_destination_release_options,
    _get_vcf_destination_release,
    _INTEROP_MATRIX_SDDC_MANAGER_DATA_FILE,  # noqa: F401 - re-exported; vcf_release resolves it via getattr
    _parse_dotted_version,
    _vmware_tools_floor_options,
)

_disclosure_approvals = DisclosureApprovals()

MODULE_DIR = Path(__file__).resolve().parent
UI_FILE = MODULE_DIR / "vcf-upgrade-precheck-ui.html"
UI_DIR = MODULE_DIR / "ui"
_VM_HARDWARE_CATALOG_PATH = MODULE_DIR.parent / "Data" / "VirtualHardwareCompatibility.json"
_VM_HARDWARE_CHECK_ID = "vcenter_vm_hardware_compatibility"

# Explicit allowlist of the SPA's per-feature script modules - deliberately not a generic
# "serve anything under ui/" static route, so adding a file there never becomes a servable
# path without a matching entry here.
_UI_ASSET_FILES = {
    "/ui/session-auth.js": UI_DIR / "session-auth.js",
    "/ui/page-startup.js": UI_DIR / "page-startup.js",
    "/ui/state.js": UI_DIR / "state.js",
    "/ui/filters.js": UI_DIR / "filters.js",
    "/ui/advanced-settings.js": UI_DIR / "advanced-settings.js",
    "/ui/telemetry.js": UI_DIR / "telemetry.js",
    "/ui/live-log-filter.js": UI_DIR / "live-log-filter.js",
    "/ui/common.js": UI_DIR / "common.js",
    "/ui/zip-writer.js": UI_DIR / "zip-writer.js",
    "/ui/password-toggle.js": UI_DIR / "password-toggle.js",
    "/ui/vsan-hcl-update.js": UI_DIR / "vsan-hcl-update.js",
    "/ui/interop-update.js": UI_DIR / "interop-update.js",
    "/ui/fqdn-validation.js": UI_DIR / "fqdn-validation.js",
    "/ui/report-render.js": UI_DIR / "report-render.js",
    "/ui/theme.js": UI_DIR / "theme.js",
    "/ui/sizing-wizard-core.js": UI_DIR / "sizing-wizard-core.js",
    "/ui/sizing-wizard-steps.js": UI_DIR / "sizing-wizard-steps.js",
    "/ui/sizing-wizard-detect.js": UI_DIR / "sizing-wizard-detect.js",
    "/ui/export.js": UI_DIR / "export.js",
    "/ui/logbundle-export.js": UI_DIR / "logbundle-export.js",
    "/ui/environments.js": UI_DIR / "environments.js",
    "/ui/environment-list.js": UI_DIR / "environment-list.js",
    "/ui/run-scan.js": UI_DIR / "run-scan.js",
    "/ui/partner-trust.js": UI_DIR / "partner-trust.js",
    "/ui/health-checks.js": UI_DIR / "health-checks.js",
    "/ui/extension-builder.js": UI_DIR / "extension-builder.js",
    "/ui/extension-parameters.js": UI_DIR / "extension-parameters.js",
    "/ui/run-actions-polling.js": UI_DIR / "run-actions-polling.js",
    "/ui/init.js": UI_DIR / "init.js",
}
LAUNCHER_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckLauncher.ps1"
VCF9_LAUNCHER_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckVcf9Launcher.ps1"
SIZING_ESTIMATE_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckSizingEstimate.ps1"
VALIDATE_CREDENTIALS_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckValidateCredentials.ps1"
VALIDATE_VCF9_CREDENTIALS_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckValidateVcf9Credentials.ps1"
VALIDATE_VSPHERE_CREDENTIALS_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckValidateVSphereCredentials.ps1"
SIZING_DETECT_SCRIPT = MODULE_DIR / "Invoke-VcfUpgradePrecheckSizingDetect.ps1"

PARTNER_RUNTIME_ADAPTERS = frozenset({
    ("sddcManager", "sddcManagerSdk"), ("sddcManager", "rest"), ("sddcManager", "guestOs"),
    ("vCenter", "vCenterSdk"), ("vCenter", "rest"), ("vCenter", "guestOs"),
    ("nsxManager", "nsxSdk"), ("nsxManager", "rest"),
    ("ariaOperations", "ariaOperationsSdk"), ("ariaOperations", "rest"), ("ariaOperations", "guestOs"),
    ("ariaOperationsForNetworks", "rest"), ("ariaOperationsForNetworks", "guestOs"),
    ("ariaOperationsForLogs", "rest"), ("ariaOperationsForLogs", "guestOs"),
    ("ariaAutomation", "rest"), ("ariaAutomation", "guestOs"),
    ("vidm", "rest"), ("vidm", "guestOs"),
    ("vcfOperations", "vcfOperationsSdk"), ("vcfOperations", "rest"), ("fleetManager", "rest"),
})
VCF9_MANAGEMENT_PARTNER_TARGETS = {"vcfOperations": "operations", "fleetManager": "fleet"}

_PARTNER_CREDENTIAL_CONNECTIONS = {
    "sddcManager": ("SDDC Manager", "SddcManager"),
    "vCenter": ("vCenter", "VCenter"),
    "nsxManager": ("NSX", "NsxManager"),
    "vcfOperations": ("VCF Management Services", "VcfOperations"),
    "fleetManager": ("VCF Management Services", "FleetManager"),
}

_PARTNER_ARIA_CREDENTIAL_TARGETS = {
    "ariaOperations": "ariaoperations",
    "ariaOperationsForLogs": "arialogs",
    "ariaOperationsForNetworks": "ariaopsfornetworks",
    "ariaAutomation": "ariaautomation",
    "vidm": "vidm",
}


def _partner_adapter_available(package: dict) -> bool:
    """True when the runtime has an adapter for the package's single target/engine pair."""
    engines = package["engines"]
    return len(engines) == 1 and (package["targetType"], engines[0]) in PARTNER_RUNTIME_ADAPTERS


def _partner_credential_catalog(packages: list[dict]) -> dict:
    entries = {}
    for package in packages:
        target = package["targetType"]
        if not _partner_adapter_available(package):
            continue
        guest = package["engines"] == ["guestOs"]
        entry = {
            "credentialGroup": VCF9_MANAGEMENT_PARTNER_TARGETS.get(target, "manager"),
            "supportedEnvironmentTypes": package["supportedEnvironmentTypes"],
        }
        if target in _PARTNER_ARIA_CREDENTIAL_TARGETS:
            entry.update(area="Aria Suite", targetType=_PARTNER_ARIA_CREDENTIAL_TARGETS[target],
                         integrationAccess="guestOnly" if guest else "api")
        elif target in _PARTNER_CREDENTIAL_CONNECTIONS:
            area, connection = _PARTNER_CREDENTIAL_CONNECTIONS[target]
            entry.update(area=area, requiresConnections=[connection],
                         requiresVcenterRootCredential=target == "vCenter" and guest,
                         requiresSddcManagerRootCredential=target == "sddcManager" and guest)
        else:
            continue
        entries[package["id"]] = entry
    return entries


# run-<id>.json filenames are constructed from Get-Date -Format 'yyyyMMdd-HHmmss' on the
# PowerShell side (Private/Orchestrator.ps1) - restrict to that shape before touching disk.
RUN_ID_PATTERN = re.compile(r"^[0-9A-Za-z_-]{1,64}$")

# Environment ids are generated by _new_environment_id() below (uuid4 hex[:12]) - restrict to
# that shape before using one to build a filesystem path (Findings/<environmentId>/...).
ENVIRONMENT_ID_PATTERN = re.compile(r"^[0-9a-f]{12}$")

# The /api/environments/<id> route, shared by do_PUT and do_DELETE (both previously duplicated
# this same literal regex) - built from ENVIRONMENT_ID_PATTERN's own character class rather than
# a second copy of it, so the two can never quietly drift out of sync.
EXTENSION_ID_PATTERN = re.compile(r"^custom\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
ENVIRONMENT_ID_ROUTE_PATTERN = re.compile(
    r"^/api/environments/(" + ENVIRONMENT_ID_PATTERN.pattern.strip("^$") + r")$"
)
ENVIRONMENT_NOTES_ROUTE_PATTERN = re.compile(ENVIRONMENT_ID_ROUTE_PATTERN.pattern.removesuffix("$") + r"/notes$")

# Caps the stdout/stderr tail logged when a credential-check subprocess returns no parseable result.
_CREDENTIAL_LOG_TAIL_CHARS = 2000
MAX_JSON_REQUEST_BYTES = 8 * 1024 * 1024

# Only these parent-process environment variables are forwarded to the launcher subprocess,
# plus the credential/module-path variables this server adds itself below - a deny-by-default
# allowlist so unrelated parent-shell secrets can never leak into the child's environment.
_SUBPROCESS_ENV_ALLOWLIST = (
    "PATH",
    "PATHEXT",
    "PSModulePath",
    "HOME",
    "USERPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "TEMP",
    "TMP",
    "TMPDIR",
    "SystemRoot",
    "windir",
    "ComSpec",
    "LANG",
    "LC_ALL",
)

# Captured once from this process's own environment at startup (see main()) and reused for
# every launcher subprocess spawned for the rest of this server's lifetime. Each launcher runs
# as a fresh "pwsh -NoProfile -NonInteractive" process, which does not reliably see the same
# PowerCLI InvalidCertificateAction value an operator's interactive shell reports - resolving it
# once, in the same PowerShell session used to start this server (Start-VcfUpgradePrecheckServer in
# Private/Tools.ps1), and pinning it here avoids re-resolving (and losing) it on every run.
_ALLOW_INSECURE_TLS = ""
_vcf9_discovery_processes = Vcf9DiscoveryProcesses()

logger = logging.getLogger("VcfUpgradePrecheck-Server")
logger.addFilter(CredentialRedactingFilter())

# Every pwsh subprocess this server launches (module lookup, check runs, credential
# validation) must stay invisible - this is a web-UI-driven tool, and on Windows a bare
# subprocess.Popen/run allocates a new console that flashes to the foreground, which is a
# jarring, unexplained window for someone driving the whole thing from a browser. No-op on
# non-Windows platforms, where a new console is never allocated in the first place.
_NO_WINDOW_KWARGS = (
    {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
)


_sizing_worker = SizingWorker()


def _redact_response_errors(payload):
    if isinstance(payload, list):
        return [_redact_response_errors(item) for item in payload]
    if not isinstance(payload, dict):
        return payload
    output = dict(payload)
    for key, value in payload.items():
        if key in ("error", "rootCredentialError", "failureReason", "blockReason") and isinstance(value, str):
            output[key] = redact_credentials(value)
        elif key in ("phases", "items", "queue"):
            output[key] = _redact_response_errors(value)
    return output


def _clear_run_credentials(item):
    """Release run inputs only when this item can no longer continue."""
    for key in tuple(item):
        normalized = key.lower()
        if normalized.endswith(("password", "credentials")) or key in ("vcf9Run", "_domainLaunch", "_launchSettings"):
            item.pop(key, None)


class RunQueue:
    """Owns the launcher-subprocess queue state - previously a bare module-level dict
    (`_run_state`) mutated directly from a dozen call sites, with correctness resting entirely on
    every one of them remembering to hold `_run_lock` (and to hold it the *right* way - some
    functions required the caller to already have it, others acquired it themselves, and getting
    that backwards either deadlocks or races). Wrapping the same dict shape in a class doesn't
    change any behavior; it makes the locking contract explicit and enforced in one place instead
    of implicit in a docstring per function.

    Locking convention: every public method (no leading underscore) acquires self.lock itself and
    is safe to call from any thread. A method with a `_locked` suffix assumes the caller already
    holds self.lock - never call one directly except from another method that already holds it.
    `threading.Lock` is not reentrant, so acquiring it twice on the same thread deadlocks silently
    (no exception - the request just hangs forever), which is exactly the failure mode this
    convention exists to prevent.

    `.lock` and `.state` are exposed as plain public attributes (not name-mangled) so the
    module-level `_run_lock`/`_run_state` names below can keep resolving to these exact same
    objects during the transition off them - existing code/tests that still say
    `with _run_lock:` / `_run_state["process"]` keep working unchanged. Migrating every remaining
    call site to use this class's own methods instead of the module-level aliases is a deliberate,
    separate follow-up - not bundled into this structural extraction.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self._completion_stop = threading.Event()
        self._completion_event = threading.Event()
        self._completion_thread = None
        self._unreleased_process = None
        self._domain_report_cache = DomainReportCache()
        self._report_journal_cache = ReportJournalCache()
        self.state = {
            "process": None,
            "reader_thread": None,
            "run_id": None,
            "total_checks": None,
            "started_at": None,
            "scan_started_monotonic": None,
            "scan_elapsed_ms": None,
            # "queue" holds one dict per environment in this batch:
            # {environmentId, name, checkIds, password, rootPassword, status, runId, totalChecks}.
            # status is one of pending|running|success|failed|blocked. Populated by start();
            # Drained through is_active() by the completion watcher and HTTP status requests.
            "queue": [],
            "current_index": None,
            "findings_dir": None,
            "test_output": {},
            "batch_id": None,
        }

    def enable_completion_watcher(self, base_directory: Path) -> None:
        """Advance completed launchers without depending on HTTP status requests."""
        with self.lock:
            if self._completion_thread is not None and self._completion_thread.is_alive():
                return
            self._completion_stop.clear()
            self._completion_thread = threading.Thread(
                target=self._watch_completion, args=(base_directory,), daemon=True, name="VcfUpgradePrecheck-RunCompletion"
            )
            self._completion_thread.start()
            self._completion_event.set()

    def _watch_completion(self, base_directory: Path) -> None:
        while not self._completion_stop.is_set():
            try:
                with self.lock:
                    process = self.state["process"]
                if process is None:
                    if self.is_active(base_directory):
                        continue
                    self._completion_event.wait()
                    self._completion_event.clear()
                    continue
                try:
                    process.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    self._check_memory_pressure(process)
                    continue
                if not self._completion_stop.is_set():
                    self.is_active(base_directory)
            except Exception:
                logger.error("Could not advance the run queue after launcher completion; status requests may retry.")
                self._completion_stop.wait(1)

    def _check_memory_pressure(self, process):
        """Bound a cooperative pause even when SDK cleanup cannot finish."""
        with self.lock:
            index = self.state["current_index"]
            if self.state["process"] is not process or index is None or self.state["findings_dir"] is None:
                return
            item = self.state["queue"][index]
            if item["status"] != "running":
                return
            event = item.get("memoryPressureEvent") or read_memory_pressure_event(self.state["findings_dir"], item, process.pid)
            if event is None:
                return
            if "memoryPressureEvent" not in item:
                item["memoryPressureEvent"] = event
                item["memoryPressureObservedAt"] = time.monotonic()
                logger.warning("Run %s hardware memory pressure: pausing %s; awaiting bounded host drain and process cleanup", item["runId"], event["CheckId"])
            if time.monotonic() - item["memoryPressureObservedAt"] >= 35:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def start(self, base_directory: Path, queue_items: list, *, settings=None) -> dict:
        """Admit one batch and publish its first launch under the queue lock."""
        with self.lock:
            if self._completion_thread is not None and self._completion_stop.is_set():
                return {"started": False, "runId": self.state["run_id"], "startedAt": self.state["started_at"],
                        "blockReasons": ["The server is shutting down."]}
            if self.state["process"] is not None or any(item["status"] in ("pending", "running") for item in self.state["queue"]):
                return {"started": False, "conflict": True, "runId": self.state["run_id"], "batchId": self.state["batch_id"],
                        "startedAt": self.state["started_at"], "blockReasons": ["A run is already in progress"]}
            try:
                if settings is None:
                    settings = _load_settings(base_directory)
                if not isinstance(settings, dict):
                    raise ValueError("settings.json must contain a JSON object")
            except (OSError, ValueError) as exc:
                for item in queue_items:
                    _clear_run_credentials(item)
                return {"started": False, "runId": None, "startedAt": None,
                        "blockReasons": [f"Could not load scan settings: {exc}"]}
            skip_all_checks = _get_skip_all_checks(base_directory, settings=settings)
            for item in queue_items:
                item["_launchSettings"] = settings
                if skip_all_checks:
                    item.update(checkIds=[], environmentCheckIds=[], domainExecution=False, totalChecks=0)
            self._domain_report_cache.clear()
            self._report_journal_cache = ReportJournalCache()
            self.state["queue"] = queue_items
            self.state["batch_id"] = uuid.uuid4().hex
            self.state["scan_started_monotonic"] = time.monotonic()
            self.state["scan_elapsed_ms"] = None
            self.state["test_output"] = {}
            self.state["current_index"] = None
            self._completion_event.set()
            started = self._start_next_locked(base_directory)
            block_reasons = [
                f"{item['name']}: {item['blockReason']}" for item in queue_items
                if item.get("blockReason") and not item.get("_insufficientHostMemory")
            ]
            return {
                "started": started, "runId": self.state["run_id"], "batchId": self.state["batch_id"],
                "startedAt": self.state["started_at"],
                "blockReasons": block_reasons,
                "insufficientHostMemory": any(item.get("_insufficientHostMemory") for item in queue_items),
            }

    def is_active(self, base_directory: Path) -> bool:
        """Reap and advance under the queue lock, whether called by HTTP or the completion watcher."""
        with self.lock:
            process = self.state["process"]
            reader = self.state["reader_thread"]
        exited_process = process if process is not None and process.poll() is not None else None
        if exited_process is not None and isinstance(reader, threading.Thread):
            reader.join(timeout=2)
        with self.lock:
            if self._completion_thread is not None and self._completion_stop.is_set():
                return False
            process = self.state["process"]
            if process is not None:
                if process.poll() is None:
                    sample_scan_memory(process)
                    return True
                if process is not exited_process and isinstance(self.state["reader_thread"], threading.Thread):
                    return True
                self._reap_locked(process, base_directory)
                if self.state["process"] is not None:
                    return True
            return self._start_next_locked(base_directory)

    def snapshot(self, base_directory: Path) -> dict:
        """Read reports outside the queue lock and publish a coherent captured queue view."""
        with self.lock:
            process = self.state["process"]
            running = process is not None and not self._completion_stop.is_set()
            current_process_pid = process.pid if process else None
            journal_cache = self._report_journal_cache if running else None
            queue = self.state["queue"]
            captured = [(item, self._capture_item(item)) for item in queue]
            current_index = self.state["current_index"]
            header = {key: self.state[key] for key in ("run_id", "batch_id", "total_checks", "started_at")}
            scan_finished = not running and all(item["status"] not in {"pending", "running"} for item in queue)
            elapsed_ms = self.state["scan_elapsed_ms"] if scan_finished else None
        queue_view = []
        updates = []
        for original, item in captured:
            row, cache = self._snapshot_item(base_directory, item, current_process_pid, journal_cache=journal_cache)
            queue_view.append(row)
            updates.append((original, item, cache))
        with self.lock:
            if self.state["queue"] is queue and self.state["process"] is process:
                for index, (original, item, cache) in enumerate(updates):
                    if (index < len(queue) and queue[index] is original and cache is not None
                            and self._snapshot_identity(original, current_process_pid)
                            == self._snapshot_identity(item, current_process_pid)):
                        original.update(cache)
        return {
            "running": running,
            "runId": header["run_id"], "batchId": header["batch_id"],
            "totalChecks": header["total_checks"], "startedAt": header["started_at"],
            "elapsedMs": elapsed_ms, "queue": queue_view,
            "currentEnvironmentId": queue_view[current_index]["environmentId"] if current_index is not None else None,
        }

    @staticmethod
    def _capture_item(item):
        captured = dict(item)
        if captured.get("domainStages") is not None:
            captured["domainStages"] = [
                {**stage, "crashRetryCounts": dict(stage.get("crashRetryCounts", {}))}
                for stage in captured["domainStages"]
            ]
        return captured

    @staticmethod
    def _snapshot_identity(item: dict, current_process_pid):
        active_check = item.get("activeCheckId") if item["status"] == "running" else None
        return tuple(item.get(key) for key in (
            "environmentId", "name", "status", "runId", "totalChecks", "findingsSlug", "environmentType", "runStartedAt", "activeStage"
        )) + (current_process_pid, active_check)

    def _snapshot_item(self, base_directory: Path, item: dict, current_process_pid, *, journal_cache=None):
        """Read one captured item; retry changing files and return only validated cache updates."""
        findings_path = _findings_dir_for_item(base_directory, item) / "latest.json"
        live_scope = item["status"] == "running" and item.get("domainStages") is not None and type(item.get("activeStage")) is int
        if live_scope:
            findings_path = stage_directory(findings_path.parent, item) / "latest.json"
        identity = self._snapshot_identity(item, current_process_pid)
        read_options = {"journal_cache": journal_cache} if journal_cache is not None and item["status"] == "running" else {}
        cache = None
        for _ in range(2):
            report_version = _report_file_version(findings_path) if item.get("runId") else None
            payload = None
            if (report_version and item.get("_progressReportVersion") == report_version
                    and item.get("_progressIdentity") == identity):
                total_checks = item["_progressTotalChecks"]
                completed_checks = item["_progressCompletedChecks"]
            else:
                if item["status"] != "pending" and item.get("runId"):
                    try:
                        payload = _load_latest_findings_json(findings_path, **read_options)
                    except ResourceLimitError:
                        pass
                if live_scope:
                    stage = item["domainStages"][item["activeStage"]]
                    total_checks = len(stage["checkIds"])
                    completed = domain_completed_check_ids(item, stage, payload)
                    completed.discard(item.get("activeCheckId"))
                    completed_checks = len(completed)
                else:
                    total_checks = _scoped_total_check_count(base_directory, item, payload)
                    completed_checks = _completed_check_count(base_directory, item, current_process_pid, payload)
            after = _report_file_version(findings_path) if item.get("runId") else None
            if report_version != after:
                report_version = None
                continue
            if report_version and payload is not None:
                cache = {
                    "_progressReportVersion": report_version, "_progressIdentity": identity,
                    "_progressTotalChecks": total_checks, "_progressCompletedChecks": completed_checks,
                }
            break
        recovery_item = item
        domains = domain_progress(item)
        if item.get("domainStages") is not None:
            total_checks = sum(len(stage["checkIds"]) for stage in item["domainStages"])
            active_completed = completed_checks if live_scope else 0
            completed_checks = sum(len(stage.get("completedCheckIds", [])) for index, stage in enumerate(item["domainStages"]) if not live_scope or index != item["activeStage"]) + active_completed
            if live_scope:
                domains[item["activeStage"]]["completedChecks"] = active_completed
                if report_version is not None:
                    report_version = f"{report_version}:scope-{item['activeStage']}-{active_completed}"
            if type(item.get("activeStage")) is int:
                stage = item["domainStages"][item["activeStage"]]
                recovery_item = {**item, "crashRetryCounts": stage.get("crashRetryCounts", {}), "retryingCheckId": stage.get("retryingCheckId")}
        return {
            "environmentId": item["environmentId"], "name": item["name"], "status": item["status"],
            "runId": item.get("runId"), "elapsedMs": item.get("elapsedMs"),
            "totalChecks": total_checks, "completedChecks": completed_checks, "reportVersion": report_version,
            "subProgress": _load_sub_progress(base_directory, item), "failureReason": item.get("failureReason"),
            "crashedCheckIds": item.get("crashedCheckIds", []),
            "recovery": active_recovery_status(recovery_item), "domains": domains, "checkCounts": domain_check_counts(item),
        }, cache

    def live_domain_report(self, base_directory, directory):
        """Expose committed checks during a scope without rewriting aggregate files on polls."""
        with self.lock:
            process = self.state["process"]
            item = next((entry for entry in self.state["queue"] if entry["status"] == "running"
                         and _findings_dir_for_item(base_directory, entry) == directory), None)
            scoped = item is not None and item.get("domainStages") is not None and type(item.get("activeStage")) is int
            captured = self._capture_item(item) if scoped else None
            journal_cache = self._report_journal_cache if item is not None and process is not None else None
        if captured is None:
            options = {"journal_cache": journal_cache} if journal_cache is not None else {}
            return _load_latest_findings_json(directory / "latest.json", **options)
        report = build_domain_report(directory, captured, stage_cache=self._domain_report_cache, journal_cache=journal_cache)
        with self.lock:
            unchanged = self.state["process"] is process and item["status"] == "running" and item.get("activeStage") == captured["activeStage"]
        return report if unchanged else _load_latest_findings_json(directory / "latest.json")

    def current_run_id(self, *, active_only=False):
        with self.lock:
            if active_only and self.state["findings_dir"] is None:
                return None
            return self.state["run_id"]

    def record_test_output(self, run_id: str, record: dict) -> None:
        with self.lock:
            matching = next((item for item in self.state["queue"] if item.get("runId") == run_id), None)
            if matching is None or not matching.get("showExtensionTestOutput"):
                return
            records = self.state["test_output"].setdefault(run_id, [])
            if len(records) < 20:
                records.append(record)

    def test_output(self, run_id: str) -> list | None:
        with self.lock:
            matching = next((item for item in self.state["queue"] if item.get("runId") == run_id), None)
            if matching is None or not matching.get("showExtensionTestOutput"):
                return None
            return list(self.state["test_output"].get(run_id, []))

    def has_active_item_for_environment(self, environment_id: str) -> bool:
        with self.lock:
            return any(
                item.get("environmentId") == environment_id and item["status"] in ("pending", "running")
                for item in self.state["queue"]
            )

    def _record_scan_end_locked(self, item):
        now = time.monotonic()
        started = item.get("_scanStarted")
        if started is not None:
            item["elapsedMs"] = round((now - started) * 1000)
        scan_started = self.state["scan_started_monotonic"]
        if scan_started is not None:
            self.state["scan_elapsed_ms"] = round((now - scan_started) * 1000)

    def cancel(self, current_only: bool = False, *, target_id=None, require_target=False) -> bool:
        """Terminates the active subprocess and, unless current_only, drops the rest of the
        queue - a browser-side cancel actually stops the server-side run instead of only
        resetting the tab's own isRunning flag. With current_only, the completion watcher
        advances remaining pending items."""
        with self.lock:
            if require_target:
                active = any(item["status"] in ("pending", "running") for item in self.state["queue"])
                if not active:
                    return False
                current_key = "run_id" if current_only else "batch_id"
                if not target_id or target_id != self.state[current_key]:
                    return False
                if current_only and (self.state["process"] is None or self.state["process"].poll() is not None):
                    return False
            report = self._terminate_locked()
            self._domain_report_cache.clear()
            for item in self.state["queue"]:
                if item["status"] == "running" or (item["status"] == "pending" and not current_only):
                    item["status"] = "cancelled"
                    self._record_scan_end_locked(item)
                    if "_telemetryStarted" in item:
                        _telemetry_scan_completed(report, item)
                    _clear_run_credentials(item)
            self.state["process"] = None
            self._report_journal_cache = ReportJournalCache()
            self.state["reader_thread"] = None
            self.state["current_index"] = None
            self._completion_event.set()
            return True

    def force_clear(self, base_directory: Path, *, expected_batch_id=None, require_target=False) -> bool:
        """Stop owned and orphaned launchers, retaining queue state if release is unconfirmed.

        POSIX orphan ownership is established by the held file lock, so a stale PID alone
        never authorizes a signal. Windows falls back to bounded PID liveness checks.
        """
        with self.lock:
            if require_target and expected_batch_id != self.state["batch_id"]:
                return False
            if require_target and expected_batch_id is None and (self.state["process"] is not None or self._unreleased_process is not None):
                return False
            process = self.state["process"] or self._unreleased_process
            if process is not None:
                self._unreleased_process = process
                try:
                    if process.poll() is None:
                        process.kill()
                except ProcessLookupError:
                    pass
                finally:
                    cleanup_ok = release_scan_process(process) is not False
                if not cleanup_ok:
                    raise OSError("The previous Windows scan job could not be released; replacement scans remain blocked.")
                process.wait(timeout=5)
                self._unreleased_process = None
            findings_dirs = {self.state["findings_dir"]} if self.state["findings_dir"] is not None else set()
            for item in self.state["queue"]:
                if item.get("findingsSlug"):
                    findings_dirs.add(_findings_dir(base_directory) / item["findingsSlug"])
            for findings_dir in findings_dirs:
                _stop_active_run_lock_owner(findings_dir, process.pid if process else None)
            for item in self.state["queue"]:
                if "_telemetryStarted" in item and item["status"] in {"pending", "running"}:
                    _telemetry_scan_completed(None, item, outcome="cancelled")
                _clear_run_credentials(item)
            self._domain_report_cache.clear()
            self.state.update({
                "process": None, "reader_thread": None, "current_index": None, "queue": [],
                "run_id": None, "batch_id": None, "total_checks": None, "started_at": None, "findings_dir": None,
                "scan_started_monotonic": None, "scan_elapsed_ms": None, "test_output": {},
            })
            return True

    def terminate(self) -> None:
        """Stop unattended advancement before terminating the active child and joining its watcher."""
        with self.lock:
            thread = self._completion_thread
            if thread is not None:
                self._completion_stop.set()
                self._completion_event.set()
            report = self._terminate_locked()
            self._domain_report_cache.clear()
            for item in self.state["queue"]:
                if "_telemetryStarted" in item and item["status"] in {"pending", "running"}:
                    _telemetry_scan_completed(report, item, outcome="cancelled")
                _clear_run_credentials(item)
        if thread is not None and thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=5)

    def _terminate_locked(self) -> dict | None:
        process = self.state["process"]
        if process is not None and process.poll() is None:
            logger.warning(
                "Terminating active run %s subprocess (pid %s) as part of server shutdown/cancel.",
                self.state["run_id"], process.pid,
            )
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if release_scan_process(process) is False:
            self._unreleased_process = process
        findings_dir = self.state["findings_dir"]
        report = None
        if findings_dir is not None:
            index = self.state["current_index"]
            item = self.state["queue"][index] if index is not None else None
            try:
                _finalize_findings_journals(findings_dir, self.state["run_id"])
                if item and item.get("domainExecution") and item.get("domainStages") is not None:
                    for stage in item["domainStages"]:
                        if stage["status"] in {"running", "pending"}:
                            stage["status"] = "cancelled"
                    _finalize_findings_journals(stage_directory(findings_dir, item), item["runId"])
                    report = publish_domain_results(findings_dir, item, cancelled=True, stage_cache=self._domain_report_cache)
                elif item and item.get("runId"):
                    report = record_process_cancellation(findings_dir, item)
            except (OSError, ValueError, TypeError, KeyError):
                logger.exception("Could not record cancellation in the report; existing findings retained")
            finally:
                _clear_active_run_lock(findings_dir)
                self.state["findings_dir"] = None
        return report

    def _reap_locked(self, process, base_directory=None) -> None:
        cleanup_ok = release_scan_process(process) is not False
        if not cleanup_ok:
            self._unreleased_process = process
        logger.info("Run %s launcher exited: pid=%s exit code=%s", self.state["run_id"], process.pid, process.returncode)
        if base_directory is not None and self.state["current_index"] is not None:
            item = self.state["queue"][self.state["current_index"]]
            if item.get("domainExecution"):
                self._reap_domain_locked(process, base_directory, item, cleanup_ok)
                return
        current_index = self.state["current_index"]
        queue = self.state["queue"]
        completed = False
        pressure = None
        report = None
        report_read_failed = False
        findings_dir = self.state["findings_dir"]
        if findings_dir is not None:
            _finalize_findings_journals(findings_dir, self.state["run_id"])
        if current_index is not None and current_index < len(queue) and queue[current_index]["status"] != "cancelled":
            completed = cleanup_ok and process.returncode in _LAUNCHER_COMPLETED_EXIT_CODES
            item = queue[current_index]
            if findings_dir is not None:
                pressure = read_memory_pressure_event(findings_dir, item, process.pid) or native_memory_pressure_event(item, process.returncode)
            incomplete = None if cleanup_ok else "The previous Windows scan job could not be released; replacement scans are blocked."
            if pressure is not None:
                completed = False
                item["activeCheckId"] = pressure["CheckId"]
                item.update(memory_backoff_update(item, pressure))
                if cleanup_ok:
                    incomplete = "Hardware collection paused for memory pressure; completed host checkpoints were preserved."
                    if pressure["Workers"] <= 1:
                        incomplete = "Hardware collection reached memory pressure at one worker; unfinished hosts remain unassessed and no further reduction is possible."
                    elif item.get("crashRetryCounts", {}).get(pressure["CheckId"], 0) >= 1:
                        incomplete = "Hardware collection reached memory pressure after its retry allowance was consumed; unfinished hosts remain unassessed."
            if completed:
                try:
                    report = _load_latest_findings_json(findings_dir / "latest.json") if findings_dir else None
                    catalog = _load_check_catalog(base_directory) if base_directory is not None else {}
                    incomplete = launch_completion_failure(item, report, catalog)
                except (OSError, ValueError) as exc:
                    report_read_failed = True
                    incomplete = f"Could not verify scan completion: {exc}. Existing findings were retained."
                    logger.warning("Run %s: %s", item["runId"], incomplete)
                completed = incomplete is None
            if completed and base_directory is not None and item.get("launchedCheckIds"):
                try:
                    if self._continue_process_batch_locked(base_directory, item):
                        return
                except (OSError, ValueError, TypeError) as exc:
                    logger.exception("Could not checkpoint the completed process batch; findings retained")
                    completed = False
                    incomplete = (f"Scan continuation stopped: {exc} "
                                  f"Export a support bundle and contact support with run ID {item['runId']} before rerunning.")
            item["status"] = "success" if completed else "failed"
            if not completed:
                item["failureReason"] = incomplete or item.get("attemptFailureReason") or process_failure_reason(process.returncode)
        self.state["process"] = None
        self._report_journal_cache = ReportJournalCache()
        self.state["reader_thread"] = None
        if findings_dir is not None:
            if current_index is not None and current_index < len(queue) and queue[current_index]["status"] != "cancelled":
                item = queue[current_index]
                if not completed and not report_read_failed:
                    try:
                        report, active, crashes, reason = record_process_failure(
                            findings_dir, item, process.returncode,
                            _load_check_catalog(base_directory) if base_directory is not None else {},
                            reason=item["failureReason"], persist=False,
                        )
                        snapshots = persist_reports(findings_dir, report)
                        if cleanup_ok and base_directory is not None:
                            if pressure is not None:
                                if self._recover_locked(base_directory, item, report, active, crashes, allow_retry=pressure["Workers"] > 1):
                                    return
                            elif process.returncode not in (*_LAUNCHER_COMPLETED_EXIT_CODES, 2):
                                if self._recover_locked(base_directory, item, report, active, crashes):
                                    return
                        item["crashedCheckIds"] = crashes
                        _refresh_final_report_html(base_directory or findings_dir.parent, snapshots, item["runId"])
                    except (OSError, ValueError, TypeError, KeyError):
                        logger.exception("Could not preserve crash evidence; existing findings retained")
                elif completed and (item.get("crashedCheckIds") or item.get("crashRetryCounts")):
                    try:
                        report = _load_latest_findings_json(findings_dir / "latest.json")
                        if isinstance(report, dict) and report.get("runId") == item["runId"]:
                            annotate_recovered_report(report, item)
                            snapshots = persist_reports(findings_dir, report)
                            _refresh_final_report_html(base_directory or findings_dir.parent, snapshots, item["runId"])
                            if not item.get("crashedCheckIds"):
                                item.pop("failureReason", None)
                    except (OSError, ValueError):
                        logger.exception("Could not annotate the continued report; retained Error findings still identify the failure")
            if completed and not queue[current_index].get("crashedCheckIds"):
                _discard_completed_scan_state(findings_dir, item)
            _clear_active_run_lock(findings_dir)
            self.state["findings_dir"] = None

        if current_index is not None and queue[current_index]["status"] not in ("pending", "running"):
            item = queue[current_index]
            self._record_scan_end_locked(item)
            if item["status"] in {"success", "failed"}:
                _telemetry_scan_completed(report, item, findings_dir=findings_dir)
            _clear_run_credentials(item)

    def _reap_domain_locked(self, process, base_directory, item, cleanup_ok):
        """Release one scope before publishing its findings and admitting the next scope."""
        directory = self.state["findings_dir"]
        self.state["process"] = None
        self._report_journal_cache = ReportJournalCache()
        self.state["reader_thread"] = None
        reports_finalized = False
        report = None
        try:
            if item["status"] == "cancelled":
                return
            if not cleanup_ok:
                raise OSError("The previous scan job could not be released; no replacement domain was started.")
            if item.get("activeStage") == "render":
                item["reportExportStatus"] = "completed" if process.returncode == 0 else "failed"
                report = publish_domain_export_outcome(directory, item["runId"], item["reportExportStatus"])
                if item["reportExportStatus"] == "completed":
                    try:
                        finalize_domain_report_files(directory, item, report)
                        reports_finalized = True
                        logger.info("Completed run %s reports renamed using the environment and completion timestamp", item["runId"])
                    except OSError:
                        logger.warning("Could not rename completed domain report files; findings retained", exc_info=True)
            elif item.get("domainStages") is None:
                if process.returncode != 0:
                    raise ValueError(item.get("attemptFailureReason") or
                                     "Live workload domain discovery failed; no domain checks were started.")
                domains = read_domain_plan(directory, item)
                item["domainStages"] = build_domain_stages(item, _load_check_catalog(base_directory), domains)
                item["totalChecks"] = sum(len(stage["checkIds"]) for stage in item["domainStages"])
                report = publish_domain_results(directory, item, stage_cache=self._domain_report_cache)
            else:
                stage_path = stage_directory(directory, item)
                _finalize_findings_journals(stage_path, item["runId"])
                self._complete_domain_attempt(base_directory, item, process, stage_path)
                report = publish_domain_results(directory, item, stage_cache=self._domain_report_cache)
            for stage, evidence in zip(item["domainStages"], report["execution"]["domains"]):
                if evidence.get("evidenceUnavailable"):
                    missing = evidence["unassessedCheckIds"]
                    stage.update(status="incomplete",
                                 completedCheckIds=[check for check in stage["checkIds"] if check not in missing],
                                 evidenceUnavailable=True, unavailableEvidenceCheckIds=missing)
                    item["failureReason"] = report["execution"]["reason"]
            pending = any(stage["status"] == "pending" for stage in item["domainStages"]) or not item.get("reportExportStatus")
            item["status"] = "pending" if pending else "failed" if any(stage["status"] == "incomplete" for stage in item["domainStages"]) else "success"
            item["activeCheckId"] = None
            item["crashedCheckIds"] = sorted({check for stage in item["domainStages"] for check in stage.get("crashedCheckIds", [])})
            if not pending and item["status"] == "success":
                _discard_completed_scan_state(directory, item, discard_domains=reports_finalized)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            logger.exception("Domain execution stopped; committed findings retained")
            item["status"] = "failed"
            item["failureReason"] = str(exc)
            active_stage = item.get("activeStage")
            stages = item.get("domainStages") or []
            if type(active_stage) is int and 0 <= active_stage < len(stages) and stages[active_stage]["status"] == "running":
                stages[active_stage]["status"] = "incomplete"
        finally:
            if item["status"] in {"success", "failed"}:
                self._record_scan_end_locked(item)
                _telemetry_scan_completed(report, item, findings_dir=directory)
            if item["status"] not in {"pending", "running"}:
                self._domain_report_cache.clear()
            _clear_active_run_lock(directory)
            self.state["findings_dir"] = None
        if item["status"] == "pending":
            self._start_next_locked(base_directory)
        else:
            _clear_run_credentials(item)

    def _complete_domain_attempt(self, base_directory, item, process, directory):
        """Retry only this scope, without importing earlier domains into its recovery seed."""
        stage = item["domainStages"][item["activeStage"]]
        launched = item["_domainLaunch"]
        scoped = {**launched, "checkIds": stage["checkIds"], "activeCheckId": item.get("activeCheckId"),
                  "_plannedVCenterFqdns": stage.get("vCenterFqdns", []),
                  "crashRetryCounts": stage.get("crashRetryCounts", {}), "crashedCheckIds": stage.get("crashedCheckIds", [])}
        pressure = read_memory_pressure_event(self.state["findings_dir"], item, process.pid) or native_memory_pressure_event(scoped, process.returncode)
        report = _load_latest_findings_json(directory / "latest.json")
        valid = isinstance(report, dict) and report.get("runId") == item["runId"]
        if valid and not domain_stage_report_matches(item, stage, report):
            stage.update(status="incomplete", completedCheckIds=[], evidenceUnavailable=True,
                         unavailableEvidenceCheckIds=list(stage["checkIds"]))
            item["failureReason"] = f"Domain {stage['name']}: The report does not match the execution scope."
            return
        finished = completed_ids(scoped, report) if valid else set()
        excluded = {entry["area"] for entry in scope_exclusions(report.get("scope", {}))} if valid else set()
        catalog = _load_check_catalog(base_directory)
        incomplete = incomplete_vcenter_check_ids(report["results"], scoped["_plannedVCenterFqdns"]) if excluded else set()
        excluded_checks = {
            check: entry["area"] for check in stage["checkIds"]
            if check not in finished and check not in incomplete and (entry := catalog.get(check, {})).get("area") in excluded
        }
        missing = [check for check in launched["checkIds"] if check not in finished and check not in excluded_checks]
        if not pressure and process.returncode in _LAUNCHER_COMPLETED_EXIT_CODES and not missing and not item.get("activeCheckId"):
            stage["completedCheckIds"] = [check for check in stage["checkIds"] if check in finished or check in excluded_checks]
            stage["requiredEvidenceCheckIds"] = [check for check in stage["checkIds"] if check in finished]
            stage["excludedEvidenceCheckAreas"] = excluded_checks
            stage["status"] = "incomplete" if stage.get("crashedCheckIds") else "completed"
            return
        if pressure:
            scoped["activeCheckId"] = pressure["CheckId"]
            item.update(memory_backoff_update(item, pressure))
        reason = "Hardware collection paused for memory pressure; completed host checkpoints were preserved." if pressure else item.get("attemptFailureReason") or process_failure_reason(process.returncode)
        if not pressure and missing and process.returncode in _LAUNCHER_COMPLETED_EXIT_CODES:
            reason = "PowerShell exited before every selected check returned complete evidence."
        report, active, crashes, reason = record_process_failure(directory, scoped, process.returncode, catalog, reason=reason)
        recoverable = bool(pressure) or process.returncode not in (*_LAUNCHER_COMPLETED_EXIT_CODES, 2)
        plan = crash_recovery_plan(scoped, report, active, crashes, allow_retry=bool(recoverable and (not pressure or pressure["Workers"] > 1)))
        if plan:
            retained = load_domain_retry_findings(directory, item, stage)
            seed = retry_report_seed(report, plan["recoveryCheckIds"],
                                     vcenters=scoped["_plannedVCenterFqdns"], retained=retained)
            write_report(directory / f".recovery-{item['runId']}.json", seed)
            stage.update(plan)
            stage["hasRetainedVCenterResults"] = bool(seed.get("retainedVCenterResults"))
            stage["status"] = "pending"
            logger.warning("Run %s: domain %s recovery; %d checks remain", item["runId"], stage["name"], len(plan["recoveryCheckIds"]))
        else:
            stage["status"] = "incomplete"
            stage["completedCheckIds"] = sorted(finished)
            stage["crashedCheckIds"] = crashes
            item["failureReason"] = f"Domain {stage['name']}: {reason}"

    def _continue_process_batch_locked(self, base_directory, item):
        """Restart only after a completed launcher and verified durable results for its batch."""
        directory = self.state["findings_dir"]
        report = _load_latest_findings_json(directory / "latest.json")
        if not isinstance(report, dict) or report.get("runId") != item["runId"]:
            return False
        finished = completed_ids(item, report) | set(item.get("crashedCheckIds", []))
        if set(item.get("completedBatchCheckIds", [])) - finished:
            raise ValueError("A later group of checks omitted completion records from an earlier group. This is an internal reporting error.")
        item["completedBatchCheckIds"] = [check_id for check_id in item["checkIds"] if check_id in finished]
        if item.get("retryingCheckId") in finished:
            item.pop("retryingCheckId", None)
        exclusions = scope_exclusions(report.get("scope", {}))
        if exclusions is None:
            raise ValueError("A completed batch reported malformed scope exclusions.")
        excluded = {row["area"] for row in exclusions}
        catalog = _load_check_catalog(base_directory)
        outstanding = [check_id for check_id in item["checkIds"] if check_id not in finished
                       and catalog.get(check_id, {}).get("area") not in excluded]
        if not outstanding or any(check_id not in finished and catalog.get(check_id, {}).get("area") not in excluded
                                  for check_id in item["launchedCheckIds"]):
            return False
        report["checkIds"] = item["checkIds"]
        report["completedAt"] = None
        write_report(directory / f".recovery-{item['runId']}.json", report)
        item["recoveryCheckIds"] = outstanding
        item["activeCheckId"] = None
        item["status"] = "pending"
        item["processBatchesCompleted"] = item.get("processBatchesCompleted", 0) + 1
        self.state["process"] = None
        self._report_journal_cache = ReportJournalCache()
        self.state["reader_thread"] = None
        _clear_active_run_lock(directory)
        self.state["findings_dir"] = None
        logger.debug("Run %s: checkpoint retained; releasing PowerCLI process memory before continuing %d checks",
                    item["runId"], len(outstanding))
        self._start_next_locked(base_directory)
        return True

    def _recover_locked(self, base_directory, item, report, active, crashes, *, allow_retry=True):
        plan = crash_recovery_plan(item, report, active, crashes, allow_retry=allow_retry)
        if plan is None:
            return False
        remaining = plan["recoveryCheckIds"]
        directory = self.state["findings_dir"]
        event = item.get("crashRecoveryEvents", 0) + 1
        write_report(directory / f".interrupted-{event}-{item['runId']}.json", report)
        seed = retry_report_seed(report, remaining)
        seed["checkIds"] = item["checkIds"]
        seed["execution"] = {**report["execution"], "crashRetryCounts": plan["crashRetryCounts"]}
        write_report(directory / f".recovery-{item['runId']}.json", seed)
        item.update(plan)
        item["crashRecoveryEvents"] = event
        item["activeCheckId"] = None
        item["status"] = "pending"
        item["failureReason"] = report["execution"]["reason"]
        _clear_active_run_lock(directory)
        self.state["findings_dir"] = None
        action = "retrying interrupted check once" if plan["retryingCheckId"] else "retry exhausted; retaining Error and continuing"
        if item.get("memoryBackoffEvents"):
            logger.warning("Run %s emergency hardware worker ceiling: %d; the saved setting and memory maximum are unchanged", item["runId"], item["hostWorkerCeiling"])
        log_recovery = logger.warning if plan["retryingCheckId"] else logger.error
        log_recovery("Run %s: %s: %s; %d check(s) pending in a fresh process",
                     item["runId"], action, active, len(remaining))
        return self._start_next_locked(base_directory)

    def _start_next_locked(self, base_directory: Path) -> bool:
        """Advance pending items iteratively; callers must hold the queue lock."""
        for index, item in enumerate(self.state["queue"]):
            if self.state["process"] is not None:
                return False
            if item["status"] != "pending":
                continue
            if self._unreleased_process is not None:
                if release_scan_process(self._unreleased_process) is False:
                    for pending in self.state["queue"][index:]:
                        if pending["status"] == "pending":
                            pending["status"] = "blocked"
                            self._record_scan_end_locked(pending)
                            if "_telemetryStarted" in pending:
                                _telemetry_scan_completed(None, pending, outcome="failed")
                            _clear_run_credentials(pending)
                            pending["blockReason"] = "The previous Windows scan job could not be released; no replacement process was started."
                    return False
                self._unreleased_process = None
            if self._start_item_locked(base_directory, index):
                return True
        if self.state["process"] is None:
            self.state["current_index"] = None
        return False

    def _prepare_launch_locked(self, base_directory, item, findings_dir):
        """Build the selected batch and launcher inputs before spawning a process."""
        recovering = bool(item.get("recoveryCheckIds")) or bool(item.get("domainExecution") and item.get("runId"))
        run_id = item["runId"] if recovering else uuid.uuid4().hex[:12]
        started_at = item["runStartedAt"] if recovering else datetime.now(timezone.utc).isoformat()
        item["runId"] = run_id
        item["runStartedAt"] = started_at
        settings = item.get("_launchSettings")
        if settings is None:
            settings = item["_launchSettings"] = _load_settings(base_directory)
        if not recovering:
            item["_telemetryTargetRelease"] = _get_vcf_destination_release(base_directory, settings=settings)

        latest_findings_file = findings_dir / "latest.json"

        logger.info("===== Run %s started %s - %s (%d check(s)) =====", run_id, started_at, item['name'], len(item['checkIds']))
        logger.info("Findings will be written to: %s", latest_findings_file)

        domain_launch = prepare_domain_launch(findings_dir, item, _load_check_catalog(base_directory)) if item.get("domainExecution") else None
        if domain_launch:
            item["_domainLaunch"] = domain_launch
        env = _build_launcher_env(base_directory)
        if item.get("environmentType") in {"VCF9", "VCF9.1"}:
            credentials = {"VCF_UPGRADE_PRECHECK_VCF9_RUN_JSON": json.dumps((domain_launch or item)["vcf9Run"])}
        else:
            credentials = _build_launcher_credentials(
                item["password"], item.get("rootPassword", ""),
                item.get("ariaOpsCredentials"), item.get("ariaAutomationCredentials"),
                item.get("ariaOpsForLogsCredentials"), item.get("ariaVCenterCredentials"),
                environment_type=item.get("environmentType", "VCF5"), nsx_password=item.get("nsxPassword", ""),
                aria_ops_for_networks_credentials=item.get("ariaOpsForNetworksCredentials"),
                vidm_credentials=item.get("vidmCredentials")
            )
            if item.get("importSddcManagerPassword"):
                credentials["VCF_UPGRADE_PRECHECK_SDDC_PASSWORD"] = item["importSddcManagerPassword"]
        if item.get("extensionTestTarget"):
            env["VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID"] = item["extensionTestTarget"]
            if item.get("showExtensionTestOutput"):
                env["VCF_UPGRADE_PRECHECK_EXTENSION_TEST_RAW_OUTPUT"] = "1"
        pending_checks = item.get("recoveryCheckIds", item["checkIds"]) if recovering else item["checkIds"]
        batch = domain_launch["checkIds"] if domain_launch else [item["retryingCheckId"]] if item.get("retryingCheckId") in pending_checks else process_check_batch(pending_checks)
        item["launchedCheckIds"] = batch
        launch_item = domain_launch or {**item, "checkIds": batch}
        if not domain_launch and not recovering and len(batch) < len(pending_checks):
            write_report(findings_dir / f".recovery-{run_id}.json", {
                "runId": run_id, "startedAt": started_at, "checkIds": item["checkIds"], "results": [],
            })
        args = _build_run_launcher_args(base_directory, launch_item, run_id, settings=settings)
        env["VCF_UPGRADE_PRECHECK_SUPERVISED_RUN"] = run_id
        if _telemetry is not None and _telemetry.is_enabled():
            env["VCF_UPGRADE_PRECHECK_COLLECT_VCENTER_UUID"] = "1"
        for key in ("VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN", "VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_ROOT", "VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_POLL_ATTEMPTS"):
            env.pop(key, None)
        if "sddc_check_health_summary" in item["checkIds"]:
            env["VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN"] = run_id
            env["VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_ROOT"] = str(findings_dir.resolve() / f".health-summary-{run_id}")
            env["VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_POLL_ATTEMPTS"] = str(_get_health_summary_max_poll_attempts(base_directory, settings=settings))
        for key in ("VCF_UPGRADE_PRECHECK_CHECK_UI_RUN", "VCF_UPGRADE_PRECHECK_CHECK_UI_ROOT", "VCF_UPGRADE_PRECHECK_CHECK_UI_POLL_ATTEMPTS"):
            env.pop(key, None)
        if "sddc_pre_check_ui" in item["checkIds"]:
            env["VCF_UPGRADE_PRECHECK_CHECK_UI_RUN"] = run_id
            env["VCF_UPGRADE_PRECHECK_CHECK_UI_ROOT"] = str(findings_dir.resolve() / f".check-ui-{run_id}")
            env["VCF_UPGRADE_PRECHECK_CHECK_UI_POLL_ATTEMPTS"] = str(_get_pre_upgrade_check_set_max_poll_attempts(base_directory, settings=settings))
        if domain_launch and not domain_launch.get("_domainDiscovery") and not domain_launch.get("_domainRender"):
            env["VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION"] = run_id
        else:
            env.pop("VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION", None)
        env["VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT"] = str(findings_dir.resolve() / f".host-evidence-{run_id}")
        item.pop("memoryPressureEvent", None)
        item.pop("memoryPressureObservedAt", None)
        if any(check_id in RESUMABLE_HARDWARE_CHECK_IDS for check_id in batch):
            pressure_path = findings_dir.resolve() / f".memory-pressure-{run_id}-{uuid.uuid4().hex}.json"
            item["memoryPressurePath"] = str(pressure_path)
            env["VCF_UPGRADE_PRECHECK_MEMORY_PRESSURE_PATH"] = str(pressure_path)
        else:
            item.pop("memoryPressurePath", None)
            env.pop("VCF_UPGRADE_PRECHECK_MEMORY_PRESSURE_PATH", None)
        if "hostWorkerCeiling" not in item:
            item["hostWorkerCeiling"] = _get_vsan_hcl_max_concurrent_hosts(base_directory, settings=settings)
        env["VCF_UPGRADE_PRECHECK_HOST_WORKER_CEILING"] = str(item["hostWorkerCeiling"])
        memory_limit_mib = item.setdefault("scanMemoryLimitMiB", _get_scan_memory_limit_mib(base_directory, settings=settings))
        automatic_memory = item.setdefault("scanMemoryAutomatic", _get_scan_memory_automatic(base_directory, settings=settings))
        env["VCF_UPGRADE_PRECHECK_SCAN_MEMORY_AUTOMATIC"] = "true" if automatic_memory else "false"
        env["VCF_UPGRADE_PRECHECK_SCAN_MEMORY_LIMIT_MIB"] = str(memory_limit_mib)
        env.pop("VCF_UPGRADE_PRECHECK_SCAN_MEMORY_BUDGET_BYTES", None)
        if not recovering:
            logger.info("Run %s scan memory mode: %s; manual/non-Windows maximum: %d MiB. Windows logs the effective budget after host admission.",
                        run_id, "automatic" if automatic_memory else "manual", memory_limit_mib)
        env["VCF_UPGRADE_PRECHECK_PROCESS_BATCH_FINAL"] = "true" if len(batch) == len(pending_checks) else "false"
        if domain_launch:
            env["VCF_UPGRADE_PRECHECK_PROCESS_BATCH_FINAL"] = "false" if domain_launch.get("_domainDiscovery") or (type(item.get("activeStage")) is int and item["domainStages"][item["activeStage"]]["kind"] == "shared") else "true"
        env.pop("VCF_UPGRADE_PRECHECK_RECOVERY_RUN", None)
        if domain_launch:
            if domain_launch.get("_executionVCenters"):
                env["VCF_UPGRADE_PRECHECK_EXECUTION_VCENTERS"] = json.dumps(domain_launch["_executionVCenters"])
            else:
                env.pop("VCF_UPGRADE_PRECHECK_EXECUTION_VCENTERS", None)
            if domain_launch.get("_domainRender"):
                env["VCF_UPGRADE_PRECHECK_DOMAIN_RENDER"] = run_id
            else:
                env.pop("VCF_UPGRADE_PRECHECK_DOMAIN_RENDER", None)
            if domain_launch.get("_domainDiscovery"):
                env["VCF_UPGRADE_PRECHECK_DOMAIN_DISCOVERY"] = run_id
            else:
                env.pop("VCF_UPGRADE_PRECHECK_DOMAIN_DISCOVERY", None)
            if domain_launch.get("_domainRecovery"):
                env["VCF_UPGRADE_PRECHECK_RECOVERY_RUN"] = run_id
        elif recovering or len(batch) < len(pending_checks):
            env["VCF_UPGRADE_PRECHECK_RECOVERY_RUN"] = run_id
        hardware_settings = item.setdefault("hardwareCollectionSettings", _get_hardware_collection_settings(base_directory, settings=settings))
        env["VCF_UPGRADE_PRECHECK_HARDWARE_SETTINGS_JSON"] = json.dumps({
            "HardwareCollectionMode": hardware_settings["hardwareCollectionMode"],
            "HardwareCollectionBatchSize": hardware_settings["hardwareCollectionBatchSize"],
            "HardwareCollectionMaxProcesses": hardware_settings["hardwareCollectionMaxProcesses"],
        })

        return args, env, credentials, launch_item, recovering

    def _start_item_locked(self, base_directory, index):
        """Own launch resources until tracking and output collection are established."""
        item = self.state["queue"][index]
        findings_dir = _findings_dir(base_directory)
        if item.get("findingsSlug"):
            findings_dir /= item["findingsSlug"]
        lock_fd = None
        process = None
        self.state["current_index"] = index
        if "_telemetryStarted" not in item:
            item["_telemetryStarted"] = time.monotonic()
        try:
            findings_dir.mkdir(parents=True, exist_ok=True)
            lock_fd, blocking_pid = _acquire_active_run_lock(findings_dir)
            if lock_fd is None:
                item["status"] = "blocked"
                self._record_scan_end_locked(item)
                _telemetry_scan_completed(None, item, outcome="failed" if item.get("_telemetryLaunched") else "launch_failed")
                _clear_run_credentials(item)
                item["blockReason"] = f"another process (pid {blocking_pid}) is still holding the run lock for this environment"
                return False
            item["status"] = "running"
            if "_scanStarted" not in item:
                item["_scanStarted"] = time.monotonic()
            args, env, credentials, launch_item, recovering = self._prepare_launch_locked(base_directory, item, findings_dir)
            run_id = item["runId"]
            lock_options = {"pass_fds": (lock_fd,)} if fcntl is not None else {
                "on_admit": lambda pid: _write_active_run_lock(findings_dir, pid, run_id),
            }
            process = _launch_process(
                args, env=env, credential_input=_credential_input(credentials).encode("ascii"),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **lock_options, **_NO_WINDOW_KWARGS,
            )
            self.state.update(process=process, reader_thread=None, run_id=run_id,
                              total_checks=item["totalChecks"], started_at=item["runStartedAt"], findings_dir=findings_dir)
            if fcntl is not None:
                _write_active_run_lock_fd(lock_fd, process.pid, run_id)
            item["attemptFailureReason"] = None

            def record_failure_reason(reason, queue_item=item):
                with self.lock:
                    if self.state["process"] is process:
                        queue_item["failureReason"] = reason
                        queue_item["attemptFailureReason"] = reason

            def record_check_start(check_id, queue_item=item):
                with self.lock:
                    if self.state["process"] is process and (check_id is None or check_id in launch_item["checkIds"]):
                        queue_item["activeCheckId"] = check_id
                        queue_item["supervisedProtocolSeen"] = True

            def record_vcenter_uuid(instance_uuid, queue_item=item):
                with self.lock:
                    if self.state["process"] is process:
                        queue_item.setdefault("_telemetryVcenterUuids", set()).add(instance_uuid)

            reader = threading.Thread(target=_stream_pipe_to_logger,
                                      args=(process.stdout, run_id, record_failure_reason, self.record_test_output, record_check_start),
                                      kwargs={"on_vcenter_uuid": record_vcenter_uuid}
                                      if env.get("VCF_UPGRADE_PRECHECK_COLLECT_VCENTER_UUID") == "1" else {},
                                      daemon=True)
            reader.start()
            self.state["reader_thread"] = reader
            logger.info("Started run %s for %r (pid %s, %d check(s))", run_id, item["name"], process.pid, len(item["checkIds"]))
            if not recovering:
                item["_telemetryLaunched"] = True
                _telemetry_scan_started(item.get("environmentType", "VCF5"))
            return True
        except Exception as exc:
            item["status"] = "failed"
            _clear_run_credentials(item)
            item["_insufficientHostMemory"] = isinstance(exc, InsufficientHostMemoryError)
            detail = str(exc).strip() or type(exc).__name__
            item["blockReason"] = f"failed to launch PowerShell (pwsh): {detail}"
            logger.error("Could not start VcfUpgradePrecheck run for %r: %s", item["name"], detail)
            self._rollback_launch_locked(process, findings_dir, lock_fd)
            self._record_scan_end_locked(item)
            _telemetry_scan_completed(None, item, outcome="failed" if item.get("_telemetryLaunched") else "launch_failed")
            return False
        finally:
            if lock_fd is not None:
                if fcntl is None:
                    lock_fd.__exit__(None, None, None)
                else:
                    os.close(lock_fd)

    def _rollback_launch_locked(self, process, findings_dir, lock_fd):
        """Stop a partially started child before releasing its environment lock."""
        try:
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                if release_scan_process(process) is False:
                    self._unreleased_process = process
                if process.stdout is not None and self.state["reader_thread"] is None:
                    process.stdout.close()
        except Exception:
            logger.error("Could not stop the partially started launcher; replacement scans remain blocked.")
            return
        self.state.update(process=None, reader_thread=None, findings_dir=None)
        if lock_fd is not None:
            _clear_active_run_lock(findings_dir)


_run_queue = RunQueue()
_credential_attempts = CredentialAttempts()
_extension_vcenter_target_cache = {}
_extension_nsx_target_cache = {}
_extension_target_sequences = {}
_extension_vcenter_target_lock = threading.RLock()

# Compatibility aliases during the transition off direct _run_state/_run_lock access (still used
# by a handful of call sites below and by the existing Python test suite) - these are the exact
# same Lock and dict objects _run_queue uses internally, not copies, so mutating them through
# either name mutates the one real state RunQueue's own methods also see.
_run_lock = _run_queue.lock
_run_state = _run_queue.state


_ACTIVE_RUN_LOCK_FILENAME = ".active-run.json"

# The launchers use 0 for a completed run without blocking findings, 1 for a completed
# run with findings or per-instance errors, and 2 for a startup failure.
_LAUNCHER_COMPLETED_EXIT_CODES = (0, 1)


def _discard_completed_scan_state(directory, item, *, discard_domains=False):
    run_id = item["runId"]
    discard_sddc_check_state(directory, run_id)
    try:
        discard_host_checkpoints(directory, run_id)
    except (OSError, ValueError):
        logger.warning("Could not remove redundant host checkpoints for scan %s", run_id, exc_info=True)
    if discard_domains:
        try:
            discard_domain_reports(directory, item)
        except (OSError, ValueError):
            logger.warning("Could not remove redundant domain findings for scan %s", run_id, exc_info=True)
    discard_archived_scan_state(directory, run_id)


def _active_run_lock_path(findings_dir: Path) -> Path:
    return findings_dir / _ACTIVE_RUN_LOCK_FILENAME


def _windows_run_claim(findings_dir: Path):
    return exclusive_file_lock(findings_dir / ".active-run.claim")


def _read_active_run_lock_payload(findings_dir: Path) -> dict | None:
    try:
        payload = json.loads(_active_run_lock_path(findings_dir).read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else None
    except (OSError, ValueError):
        return None


def _write_active_run_lock(findings_dir: Path, pid: int, run_id: str) -> None:
    """Publish Windows child ownership; write failures must abort the launch."""
    lock_path = _active_run_lock_path(findings_dir)
    payload = {"pid": pid, "runId": run_id}
    if os.name == "nt":
        payload["processCreatedAt"] = _windows_run_creation_time(pid)
        if payload["processCreatedAt"] is None:
            raise OSError("The Windows launcher exited before publishing scan ownership.")
    temporary = lock_path.with_suffix(f".{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(payload, output)
        os.replace(temporary, lock_path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_active_run_lock_fd(fd: int, pid: int, run_id: str) -> None:
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, json.dumps({"pid": pid, "runId": run_id}).encode("utf-8"))


def _clear_active_run_lock(findings_dir: Path) -> None:
    """Clear idle ownership metadata. POSIX must retain the inode used by flock."""
    path = _active_run_lock_path(findings_dir)
    try:
        if fcntl is None:
            with _windows_run_claim(findings_dir):
                if _active_run_lock_holder_pid(findings_dir) is None:
                    path.unlink(missing_ok=True)
            return
        descriptor = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.ftruncate(descriptor, 0)
        finally:
            os.close(descriptor)
    except (FileNotFoundError, BlockingIOError):
        pass
    except OSError as exc:
        logger.warning("Could not clear active-run metadata at %s: %s", path, exc)


def _stop_active_run_lock_owner(findings_dir: Path, owned_pid=None) -> None:
    """Keep orphan ownership intact until its held lock or Windows process is gone."""
    lock_path = _active_run_lock_path(findings_dir)
    if fcntl is None:
        with _windows_run_claim(findings_dir):
            _stop_windows_run_lock_owner(findings_dir)
        return
    try:
        descriptor = os.open(lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            os.ftruncate(descriptor, 0)
            return
        payload = _read_active_run_lock_payload(findings_dir)
        pid = payload.get("pid") if isinstance(payload, dict) else None
        if type(pid) is not int or pid <= 0 or pid == os.getpid():
            raise OSError("Cannot confirm the run lock owner; replacement scans remain blocked.")
        if pid != owned_pid:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                raise OSError("Could not terminate the run lock owner; replacement scans remain blocked.") from exc
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                os.ftruncate(descriptor, 0)
                return
            if time.monotonic() >= deadline:
                raise OSError("The run lock owner has not released ownership; replacement scans remain blocked.")
            time.sleep(0.05)
    finally:
        os.close(descriptor)


@contextmanager
def _windows_run_process(pid: int, *, terminate=False):
    """Open a stable Windows process handle and read its creation time."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    filetime = ctypes.POINTER(wintypes.FILETIME)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = (wintypes.HANDLE, filetime, filetime, filetime, filetime)
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL

    access = 0x1000 | 0x100000  # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
    if terminate:
        access |= 0x1  # PROCESS_TERMINATE
    handle = kernel.OpenProcess(access, False, pid)
    if not handle:
        if ctypes.get_last_error() != 87:  # ERROR_INVALID_PARAMETER indicates a nonexistent PID
            raise OSError("Cannot open the Windows run owner to confirm its identity.")
        yield None
        return
    try:
        status = kernel.WaitForSingleObject(handle, 0)
        if status == 0:
            yield None
            return
        creation, exit_time, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
        if status != 258 or not kernel.GetProcessTimes(
            handle, ctypes.byref(creation), ctypes.byref(exit_time), ctypes.byref(kernel_time), ctypes.byref(user_time),
        ):
            raise OSError("Cannot confirm the Windows run owner's creation time.")
        yield kernel, handle, (creation.dwHighDateTime << 32) | creation.dwLowDateTime
    finally:
        kernel.CloseHandle(handle)


def _windows_run_creation_time(pid: int) -> int | None:
    with _windows_run_process(pid) as process:
        return process[2] if process is not None else None


def _stop_windows_run_lock_owner(findings_dir: Path) -> None:
    try:
        _active_run_lock_path(findings_dir).stat()
    except FileNotFoundError:
        return
    payload = _read_active_run_lock_payload(findings_dir) or {}
    pid = payload.get("pid")
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF or pid == os.getpid():
        raise OSError("Cannot confirm the run lock owner; replacement scans remain blocked.")
    with _windows_run_process(pid, terminate=True) as process:
        if process is not None:
            kernel, handle, created_at = process
            expected = payload.get("processCreatedAt")
            if type(expected) is not int or expected <= 0:
                raise OSError("The run lock has no verified process creation time. Verify that the launcher has exited before retrying.")
            if created_at == expected:
                if not kernel.TerminateProcess(handle, 1) and kernel.WaitForSingleObject(handle, 0) != 0:
                    raise OSError("Could not terminate the run lock owner; replacement scans remain blocked.")
                if kernel.WaitForSingleObject(handle, 5000) != 0:
                    raise OSError("The run lock owner has not released ownership; replacement scans remain blocked.")
    _active_run_lock_path(findings_dir).unlink(missing_ok=True)


def _pid_is_alive(pid: int) -> bool:
    """Best-effort liveness check for the Windows fallback path only.

    CONFIRMED BUG, FIXED (2026-08-11, live customer report): os.kill(pid, 0) does not reliably
    raise ProcessLookupError on Windows for a dead pid - Python's implementation there is limited
    to a handful of signals, and passing 0 raises a generic OSError ([WinError 87] "the parameter
    is incorrect") regardless of whether the pid exists. The previous "any other OSError -> assume
    alive" fallback therefore always reported a Windows pid as alive, so a stale lock file left
    over from a crashed/restarted server could never self-heal - it blocked every run until someone
    used Force Clear. Uses the Win32 OpenProcess/GetExitCodeProcess API instead, which actually
    distinguishes a live pid from a dead/nonexistent one.
    """
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_INVALID_PARAMETER = 87
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel.GetExitCodeProcess.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.CloseHandle.restype = wintypes.BOOL
        handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return kernel.GetLastError() != ERROR_INVALID_PARAMETER
        try:
            exit_code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True  # Can't tell - assume alive rather than allowing a duplicate run.
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _active_run_lock_holder_pid(findings_dir: Path) -> int | None:
    """Return the live Windows launcher recorded in the ownership file, if any."""
    holder_pid = _read_active_run_lock_payload(findings_dir)
    if holder_pid is None:
        return None
    try:
        pid = int(holder_pid["pid"])
    except (KeyError, TypeError, ValueError):
        return None
    if _pid_is_alive(pid):
        expected = holder_pid.get("processCreatedAt")
        if fcntl is not None or type(expected) is not int or expected <= 0:
            return pid
        try:
            if _windows_run_creation_time(pid) == expected:
                return pid
        except OSError:
            return pid
    return None


def _acquire_active_run_lock(findings_dir: Path) -> tuple:
    """Claim launch admission and return the lock plus any known blocking PID.

    POSIX transfers the descriptor to the launcher. Windows holds a file lock through
    publication of the launcher's identity before opening its job admission gate.
    """
    if fcntl is None:
        claim = _windows_run_claim(findings_dir)
        try:
            claim.__enter__()
        except BlockingIOError:
            return None, None
        try:
            holder_pid = _active_run_lock_holder_pid(findings_dir)
            if holder_pid is None:
                _active_run_lock_path(findings_dir).unlink(missing_ok=True)
                return claim, None
        except BaseException:
            claim.__exit__(None, None, None)
            raise
        claim.__exit__(None, None, None)
        return None, holder_pid

    lock_path = _active_run_lock_path(findings_dir)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        payload = _read_active_run_lock_payload(findings_dir)
        os.close(fd)
        return None, (payload.get("pid") if payload else None)
    except OSError:
        os.close(fd)
        raise
    try:
        os.ftruncate(fd, 0)
    except OSError:
        os.close(fd)
        raise
    return fd, None


def _release_active_run_lock(findings_dir: Path, fd) -> None:
    """Releases a lock acquired by _acquire_active_run_lock that will never be handed to a
    subprocess (the Popen call itself failed) - as opposed to the normal path, where the fd is
    closed in RunQueue._start_item_locked right after a successful Popen and release happens later,
    automatically, when the subprocess exits."""
    if fd is not None and fcntl is None:
        fd.__exit__(None, None, None)
    elif fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)
    _clear_active_run_lock(findings_dir)


def _merge_settings(base_directory: Path, updates: dict) -> dict:
    """Serialize partial saves and atomically publish the merged settings snapshot."""
    with _settings_lock:
        path = _config_dir(base_directory) / "settings.json"
        existing = _load_json_file(path)
        if existing is None:
            existing = {}
        if not isinstance(existing, dict):
            raise ValueError("settings.json must contain a JSON object")
        existing.update(updates)
        _write_config_json_atomically(base_directory, path, existing)
        return existing


def _load_settings(base_directory: Path, settings: dict | None = None) -> dict:
    if settings is not None:
        return settings
    return _load_json_file(_config_dir(base_directory) / "settings.json") or {}


def _settings_revision(settings: dict) -> str:
    return sha256(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _vmware_tools_minimum_versions(floors) -> dict:
    if not isinstance(floors, dict):
        return {}
    return {
        family: version for family, version in floors.items()
        if family in ("11", "12", "13") and isinstance(version, str)
        and version.startswith(f"{family}.")
        and re.fullmatch(r"[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}", version)
    }


def _vm_hardware_catalog() -> dict | None:
    try:
        with _VM_HARDWARE_CATALOG_PATH.open(encoding="utf-8") as stream:
            catalog = json.load(stream)
        levels = catalog["versions"]
        features = catalog["features"]
        guidance = catalog["upgradeGuidance"]
        if (not isinstance(levels, list) or not levels
                or any(type(level["version"]) is not int or not isinstance(level["minimumEsx"], str) for level in levels)
                or catalog["defaultVersion"] not in {level["version"] for level in levels}
                or not isinstance(features, list) or not features or not isinstance(catalog["notes"], dict)
                or any(not isinstance(feature["name"], str) or not isinstance(feature["values"], dict)
                       or not isinstance(feature.get("notes", []), list) for feature in features)
                or not isinstance(catalog["source"], str) or not isinstance(catalog["minimumScanEsx"], str)
                or not isinstance(catalog["maximumVerifiedEsxFamily"], str)
                or not isinstance(guidance["text"], str) or not isinstance(guidance["links"], list)
                or any(not isinstance(link["label"], str) or not isinstance(link["url"], str)
                       for link in guidance["links"])):
            raise ValueError("Missing or invalid virtual hardware compatibility fields")
        return catalog
    except (OSError, ValueError, KeyError, TypeError) as exc:
        logger.warning("Could not load the virtual hardware compatibility catalog: %s", exc)
        return None


def _vm_hardware_minimum(settings: dict, catalog: dict) -> int:
    selected = settings.get("VmHardwareMinimumVersion")
    if type(selected) is int and any(level["version"] == selected for level in catalog["versions"]):
        return selected
    return catalog["defaultVersion"]


def _get_tcp_timeout_seconds(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    return settings.get("TcpTimeoutSeconds") or 30


CREDENTIAL_CHECK_TIMEOUT_SECONDS_DEFAULT = 300
CREDENTIAL_CHECK_TIMEOUT_SECONDS_FLOOR = 60
CREDENTIAL_CHECK_TIMEOUT_SECONDS_CEILING = 1800


def _get_credential_check_timeout_seconds(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("CredentialCheckTimeoutSeconds")
    if (
        isinstance(value, int) and not isinstance(value, bool)
        and CREDENTIAL_CHECK_TIMEOUT_SECONDS_FLOOR <= value <= CREDENTIAL_CHECK_TIMEOUT_SECONDS_CEILING
    ):
        return value
    return CREDENTIAL_CHECK_TIMEOUT_SECONDS_DEFAULT


VSAN_HCL_MAX_CONCURRENT_HOSTS_DEFAULT = 10
VSAN_HCL_MAX_CONCURRENT_HOSTS_CEILING = 50


EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULT = 30
EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULTS = {
    "CertificateWarningThresholdDays": 45,
    "LicenseWarningThresholdDays": 90,
}
EXPIRATION_WARNING_THRESHOLD_DAYS_CEILING = 365
EXPIRATION_WARNING_THRESHOLD_DAYS_MINIMUMS = {
    "CertificateWarningThresholdDays": 31,
    "LicenseWarningThresholdDays": 90,
}
EXPIRATION_WARNING_THRESHOLD_SETTINGS = (
    ("passwordWarningThresholdDays", "PasswordWarningThresholdDays"),
    ("certificateWarningThresholdDays", "CertificateWarningThresholdDays"),
    ("licenseWarningThresholdDays", "LicenseWarningThresholdDays"),
)


def _get_expiration_warning_threshold_days(base_directory: Path, settings_key: str, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    minimum = EXPIRATION_WARNING_THRESHOLD_DAYS_MINIMUMS.get(settings_key, 1)
    value = settings.get(settings_key)
    if isinstance(value, int) and not isinstance(value, bool) and minimum <= value <= EXPIRATION_WARNING_THRESHOLD_DAYS_CEILING:
        return value
    return EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULTS.get(settings_key, EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULT)


DATASTORE_FREE_THRESHOLD_SETTINGS = (
    ("datastoreFreeThresholdPercent", "DatastoreFreeThresholdPercent", 10),
    ("vsanDatastoreFreeThresholdPercent", "VsanDatastoreFreeThresholdPercent", 20),
)


def _get_datastore_free_thresholds(base_directory: Path, *, settings: dict | None = None) -> dict:
    settings = _load_settings(base_directory, settings)
    return {
        json_key: value if type(value) is int and 1 <= value <= 100 else default
        for json_key, settings_key, default in DATASTORE_FREE_THRESHOLD_SETTINGS
        for value in (settings.get(settings_key, default),)
    }


def _vmfs_minimum_version(settings: dict) -> int:
    value = settings.get("VmfsMinimumVersion")
    return 6 if type(value) is int and value == 6 else 5


MEMORY_WARNING_THRESHOLD_PERCENT_DEFAULT = 80
MEMORY_CRITICAL_THRESHOLD_PERCENT_DEFAULT = 95
MEMORY_THRESHOLD_PERCENT_CEILING = 99


def _is_valid_memory_threshold_percent(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MEMORY_THRESHOLD_PERCENT_CEILING


def _get_memory_threshold_percents(base_directory: Path, *, settings: dict | None = None) -> tuple:
    """Returns (warning, critical); falls back to both defaults unless the saved pair is valid and warning < critical."""
    settings = _load_settings(base_directory, settings)
    warning = settings.get("MemoryWarningThresholdPercent", MEMORY_WARNING_THRESHOLD_PERCENT_DEFAULT)
    critical = settings.get("MemoryCriticalThresholdPercent", MEMORY_CRITICAL_THRESHOLD_PERCENT_DEFAULT)
    if _is_valid_memory_threshold_percent(warning) and _is_valid_memory_threshold_percent(critical) and warning < critical:
        return warning, critical
    return MEMORY_WARNING_THRESHOLD_PERCENT_DEFAULT, MEMORY_CRITICAL_THRESHOLD_PERCENT_DEFAULT


LICENSE_UTILIZATION_WARNING_PERCENT_DEFAULT = 85
LICENSE_UTILIZATION_CRITICAL_PERCENT_DEFAULT = 95


def _get_license_utilization_thresholds(base_directory: Path, *, settings: dict | None = None) -> tuple:
    settings = _load_settings(base_directory, settings)
    warning = settings.get("LicenseUtilizationWarningPercent", LICENSE_UTILIZATION_WARNING_PERCENT_DEFAULT)
    critical = settings.get("LicenseUtilizationCriticalPercent", LICENSE_UTILIZATION_CRITICAL_PERCENT_DEFAULT)
    if type(warning) is int and type(critical) is int and 1 <= warning < critical <= 100:
        return warning, critical
    return LICENSE_UTILIZATION_WARNING_PERCENT_DEFAULT, LICENSE_UTILIZATION_CRITICAL_PERCENT_DEFAULT


SNAPSHOT_THRESHOLD_SETTINGS = (
    ("snapshotSizeWarningGb", "SnapshotSizeWarningGb", 5, 999),
    ("snapshotSizeCriticalGb", "SnapshotSizeCriticalGb", 50, 999),
    ("snapshotCountWarning", "SnapshotCountWarning", 3, 32),
    ("snapshotCountCritical", "SnapshotCountCritical", 10, 32),
    ("snapshotAgeWarningHours", "SnapshotAgeWarningHours", 72, 999),
    ("snapshotAgeCriticalHours", "SnapshotAgeCriticalHours", 168, 999),
)


def _get_snapshot_thresholds(base_directory: Path, *, settings: dict | None = None) -> dict:
    settings = _load_settings(base_directory, settings)
    values = {}
    for json_key, settings_key, default, maximum in SNAPSHOT_THRESHOLD_SETTINGS:
        value = settings.get(settings_key, default)
        values[json_key] = value if type(value) is int and 1 <= value <= maximum else default
    for warning_key, critical_key in (
        ("snapshotSizeWarningGb", "snapshotSizeCriticalGb"),
        ("snapshotCountWarning", "snapshotCountCritical"),
        ("snapshotAgeWarningHours", "snapshotAgeCriticalHours"),
    ):
        if values[warning_key] >= values[critical_key]:
            defaults = {key: default for key, _, default, _ in SNAPSHOT_THRESHOLD_SETTINGS}
            values[warning_key], values[critical_key] = defaults[warning_key], defaults[critical_key]
    return values


def _get_scan_memory_limit_mib(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("ScanMemoryLimitMiB", DEFAULT_SCAN_MEMORY_MIB)
    return value if type(value) is int and MIN_SCAN_MEMORY_MIB <= value <= MAX_SCAN_MEMORY_MIB else DEFAULT_SCAN_MEMORY_MIB


def _get_scan_memory_automatic(base_directory: Path, *, settings: dict | None = None) -> bool:
    settings = _load_settings(base_directory, settings)
    return settings.get("ScanMemoryAutomatic", "ScanMemoryLimitMiB" not in settings) is True


def _get_hardware_collection_settings(base_directory: Path, *, settings: dict | None = None) -> dict:
    settings = _load_settings(base_directory, settings)
    mode = settings.get("HardwareCollectionMode", "Automatic")
    if mode not in ("Automatic", "Isolated", "InProcess"):
        mode = "Automatic"
    batch = settings.get("HardwareCollectionBatchSize", 16)
    workers = settings.get("HardwareCollectionMaxProcesses", 4)
    return {
        "hardwareCollectionMode": mode,
        "hardwareCollectionBatchSize": batch if type(batch) is int and 1 <= batch <= 64 else 16,
        "hardwareCollectionMaxProcesses": workers if type(workers) is int and 1 <= workers <= 8 else 4,
    }


def _get_vsan_hcl_max_concurrent_hosts(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("VsanHclMaxConcurrentHosts")
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= VSAN_HCL_MAX_CONCURRENT_HOSTS_CEILING:
        return value
    return VSAN_HCL_MAX_CONCURRENT_HOSTS_DEFAULT


ARIA_OPS_ALERT_LOOKBACK_DAYS_DEFAULT = 30
ARIA_OPS_ALERT_LOOKBACK_DAYS_CEILING = 365


def _get_aria_ops_alert_lookback_days(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("AriaOpsAlertLookbackDays")
    if type(value) is int and 1 <= value <= ARIA_OPS_ALERT_LOOKBACK_DAYS_CEILING:
        return value
    return ARIA_OPS_ALERT_LOOKBACK_DAYS_DEFAULT


def _telemetry_settings_view(base_directory: Path, *, settings: dict | None = None) -> dict:
    settings = _load_settings(base_directory, settings)
    recorded = telemetry_consent_recorded(settings)
    target = telemetry_delivery_configuration(os.environ)
    return {
        "telemetry": recorded and settings.get("Telemetry") is True,
        "telemetryConsentRequired": not recorded,
        "telemetryConsentVersion": TELEMETRY_CONSENT_VERSION,
        "telemetryConfigurationValid": target is not None,
        "telemetryDestination": target["destination"] if target else "unavailable",
        "telemetryEnvironmentDisabled": telemetry_environment_disables(os.environ),
    }


def _get_vsan_hcl_auto_check_for_updates(base_directory: Path, *, settings: dict | None = None) -> bool:
    settings = _load_settings(base_directory, settings)
    return settings.get("VsanHclAutoCheckForUpdates") is True


_INTEROP_ZIP_SIGNATURE = b"PK\x03\x04"
_interop_probe_lock = threading.Lock()
_interop_probe_etag = None


def _shipped_interop_version() -> str | None:
    """Version recorded for the interop data that ships with the module, or None when unrecorded."""
    marker = _load_json_file(_MODULE_PSD1.parent / "Data" / "Interoperability" / "BundleVersion.json")
    version = marker.get("version") if isinstance(marker, dict) else None
    return version if isinstance(version, str) else None


def _get_interop_update_base_url_setting(base_directory: Path, *, settings: dict | None = None) -> str | None:
    settings = _load_settings(base_directory, settings)
    value = settings.get("InteropUpdateBaseUrl")
    return value if isinstance(value, str) and value.strip() else None


def _run_interop_probe(base_directory: Path, apply: bool) -> dict:
    """Probe the interop update channel. The ETag is sent only when the last result was upToDate, so a 304 can never hide a pending update. Callers gate on the opt-in setting."""
    global _interop_probe_etag
    with _interop_probe_lock:
        conditional_etag = _interop_probe_etag if _get_interop_update_state().get("status") == "upToDate" else None
        try:
            state = _check_and_update_interop_data(
                base_directory,
                _module_version(),
                _shipped_interop_version(),
                apply=apply,
                setting_value=_get_interop_update_base_url_setting(base_directory),
                etag=conditional_etag,
            )
        except Exception:
            logger.exception("Interoperability data update request failed unexpectedly.")
            state = _set_interop_update_state(
                status="error", detail="The interoperability data update request did not complete.",
                remoteVersion=None, channelPublishedAt=None, checkedAt=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )
        _interop_probe_etag = state.pop("etag", None)
        if state.get("status") in ("unreachable", "error"):
            _telemetry_server_error("update_channel_failed")
        if state.get("status") == "updated":
            _interop_probe_etag = None
        return state


_telemetry = None


def _telemetry_scan_completed(report: dict | None, item: dict, *, findings_dir: Path | None = None,
                              outcome: str | None = None) -> None:
    """Project a terminal report snapshot after all recovery attempts finish."""
    if _telemetry is None or item.get("_telemetryFinished"):
        return
    if not isinstance(report, dict) or not item.get("runId") or report.get("runId") != item["runId"]:
        report = None
    if outcome is None:
        outcome = {"success": "completed", "failed": "failed", "cancelled": "cancelled"}[item["status"]]
    item["_telemetryFinished"] = True
    environment_type = item.get("environmentType", "VCF5")
    recheck_directory = None
    if report is not None and item.get("environmentId") and item.get("findingsSlug"):
        recheck_directory = findings_dir
    started = item.get("_telemetryStarted")
    vcenter_instance_uuids = tuple(item.pop("_telemetryVcenterUuids", ()))
    try:
        threading.Thread(
            target=_telemetry.record_scan,
            args=(report, environment_type, item.get("_telemetryTargetRelease")),
            kwargs={"multiple_managers": len(item.get("vcf9Run", {}).get("sddcManagers", [])) > 1,
                    "recheck_directory": recheck_directory, "scan_outcome": outcome,
                    "scan_intent": item.get("_telemetryScanIntent", "custom"),
                    "vcenter_instance_uuids": vcenter_instance_uuids,
                    "duration_seconds": None if started is None else time.monotonic() - started},
            daemon=True, name="VcfUpgradePrecheck-TelemetryScan",
        ).start()
    except RuntimeError:
        logger.debug("Usage telemetry scan projection unavailable")


def _start_telemetry(base_directory: Path) -> None:
    global _telemetry
    _telemetry = Telemetry(base_directory, _MODULE_PSD1.parent, os.environ)
    _telemetry.log_state()
    _telemetry.record_launch()


def _telemetry_settings_saved() -> None:
    if _telemetry is not None:
        _telemetry.record_launch_if_pending()


def _telemetry_scan_started(environment_type: str) -> None:
    if _telemetry is not None:
        _telemetry.record_scan_started(environment_type)


def _telemetry_server_error(category: str) -> None:
    if _telemetry is not None:
        _telemetry.record_server_error(category)


class _PrefixedReader:
    """File-like source that yields already-consumed leading bytes before the rest of a stream."""

    def __init__(self, prefix: bytes, stream):
        self._prefix = prefix
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        prefix, self._prefix = self._prefix, b""
        if size is None or size < 0:
            return prefix + self._stream.read()
        if not prefix:
            return self._stream.read(size)
        if size >= len(prefix):
            return prefix + self._stream.read(size - len(prefix))
        self._prefix = prefix[size:]
        return prefix[:size]


def _scan_vsan_hcl_feed_in_background(base_directory: Path) -> None:
    """Probe the vSAN HCL feed off the calling thread when the user has opted in. Never raises."""
    if not _get_vsan_hcl_auto_check_for_updates(base_directory):
        return

    def _scan():
        try:
            _check_vsan_hcl_feed_for_update(base_directory, _MODULE_PSD1.parent)
        except Exception:
            logger.exception("vSAN HCL update check failed unexpectedly.")

    threading.Thread(target=_scan, name="vsan-hcl-update-check", daemon=True).start()


def _scan_interop_channel_in_background(base_directory: Path) -> None:
    if not _get_vsan_hcl_auto_check_for_updates(base_directory):
        return
    threading.Thread(
        target=_run_interop_probe, args=(base_directory,), kwargs={"apply": False},
        name="interop-update-check", daemon=True,
    ).start()


# Selectable poll-budget presets for the two "very long running" SDDC Manager checks that can
# sit blocking a run for minutes while SDDC Manager works through them - a fixed, validated set
# of choices rather than free numeric entry, so the poll delay/attempt math a user could pick
# stays within ranges that have actually been exercised against a live environment.
HEALTH_SUMMARY_MAX_POLL_ATTEMPTS_CHOICES = (12, 24, 48, 60)
PRE_UPGRADE_CHECK_SET_MAX_POLL_ATTEMPTS_CHOICES = (20, 40, 60, 80)


def _get_health_summary_max_poll_attempts(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("HealthSummaryMaxPollAttempts")
    return value if value in HEALTH_SUMMARY_MAX_POLL_ATTEMPTS_CHOICES else 24


def _get_pre_upgrade_check_set_max_poll_attempts(base_directory: Path, *, settings: dict | None = None) -> int:
    settings = _load_settings(base_directory, settings)
    value = settings.get("PreUpgradeCheckSetMaxPollAttempts")
    return value if value in PRE_UPGRADE_CHECK_SET_MAX_POLL_ATTEMPTS_CHOICES else 40


def _get_skip_all_checks(base_directory: Path, *, settings: dict | None = None) -> bool:
    settings = _load_settings(base_directory, settings)
    return settings.get("SkipAllChecks") is True


_PIPE_LINE_LEVEL_RE = re.compile(r'^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\] \[(\w+)\] ')

_ADVISORY_LOG_LEVEL = 25
logging.addLevelName(_ADVISORY_LOG_LEVEL, 'ADVISORY')

_PIPE_LINE_LOG_METHODS = {
    'DEBUG': logging.Logger.debug,
    'INFO': logging.Logger.info,
    'ADVISORY': lambda log, message: log.log(_ADVISORY_LOG_LEVEL, message),
    'WARNING': logging.Logger.warning,
    'ERROR': logging.Logger.error,
}


_FAILURE_REASON_PREFIX = "VCF_UPGRADE_PRECHECK_FAILURE_REASON: "
_FAILURE_REASON_MAX_LENGTH = 1000
_TEST_OUTPUT_PREFIX = "VCF_UPGRADE_PRECHECK_EXTENSION_TEST_OUTPUT: "


def _stream_pipe_to_logger(pipe, run_id: str, on_failure_reason=None, on_test_output=None, on_check_start=None,
                           *, on_vcenter_uuid=None):
    """Thread target: reads lines from a subprocess pipe and logs them through the Python logger.

    Lines tagged INFO/DEBUG by Write-LogMessage are already written verbatim to that run's
    VcfUpgradePrecheckEngine log file, so re-logging them here would duplicate every line across both
    log files. Only ADVISORY/WARNING/ERROR-tagged lines (worth surfacing in the server log even though
    the engine log also has them) and untagged lines (the "[N/Total] Running..."/"->"/summary
    progress output, which is Write-Host-only and exists nowhere else) are logged here.

    A line starting with _FAILURE_REASON_PREFIX is the launcher's own account of why it aborted;
    it is handed to on_failure_reason (when given) so the run status can show it."""
    active_check = None
    try:
        for line in iter(pipe.readline, b''):
            if line:
                try:
                    text = line.decode('utf-8', errors='replace').rstrip('\n\r')
                    if text.startswith(CHECK_END_PREFIX):
                        if active_check == text[len(CHECK_END_PREFIX):].strip():
                            active_check = None
                            if on_check_start is not None:
                                on_check_start(None)
                    elif text.startswith(CHECK_START_PREFIX):
                        active_check = text[len(CHECK_START_PREFIX):].strip()
                        if on_check_start is not None:
                            on_check_start(active_check)
                    elif text.startswith(VCENTER_UUID_PREFIX):
                        instance_uuid = normalize_vcenter_uuid(text[len(VCENTER_UUID_PREFIX):])
                        if instance_uuid is not None and on_vcenter_uuid is not None:
                            on_vcenter_uuid(instance_uuid)
                    elif text.startswith(_TEST_OUTPUT_PREFIX):
                        try:
                            encoded = text[len(_TEST_OUTPUT_PREFIX):]
                            payload = base64.b64decode(encoded, validate=True)
                            if len(payload) <= 32768 and on_test_output is not None:
                                record = json.loads(payload)
                                if isinstance(record, dict) and record.get("engine") in ("REST", "GuestOS"):
                                    allowed = ("engine", "endpointId", "statusCode", "rawBody", "nodeName", "exitCode", "stdout", "errorDetails")
                                    if all(isinstance(record[key], (str, int, float, bool)) for key in allowed if key in record):
                                        safe_record = {key: scrub_text(str(record[key])[:8192], {}) for key in allowed if key in record}
                                        on_test_output(run_id, safe_record)
                        except (ValueError, json.JSONDecodeError):
                            pass
                    elif text.startswith(_FAILURE_REASON_PREFIX):
                        reason = redact_credentials(text[len(_FAILURE_REASON_PREFIX):].strip())[:_FAILURE_REASON_MAX_LENGTH]
                        logger.error("Run %s aborted: %s", run_id, reason)
                        if on_failure_reason is not None:
                            on_failure_reason(reason)
                    elif text:
                        match = _PIPE_LINE_LEVEL_RE.match(text)
                        text = _PIPE_LINE_LEVEL_RE.sub('', text)
                        if text:
                            level = match.group(1).upper() if match else None
                            if level in ('INFO', 'DEBUG'):
                                continue
                            log_method = _PIPE_LINE_LOG_METHODS.get(level, logging.Logger.info) if level else logging.Logger.info
                            log_method(logger, redact_credentials(text))
                except Exception as e:
                    logger.error("Error processing pipe output: %s", redact_credentials(str(e)))
        pipe.close()
    except Exception as e:
        logger.error("Error reading subprocess pipe: %s", redact_credentials(str(e)))


def _terminate_run_process() -> None:
    """Compatibility wrapper around RunQueue._terminate_locked. Must be called with _run_lock
    already held - same contract as before this became a RunQueue method. Prefer
    _run_queue.terminate() (which acquires the lock itself) in new code."""
    _run_queue._terminate_locked()


def _list_findings_files(base_directory: Path, environment_id: str) -> list:
    """JSON and HTML findings files to include in the log bundle (JSON run/estimate data plus any
    standalone HTML reports, such as the resource estimator's own report - see
    _render_sizing_estimate_html). Scoped to one environment's own Findings/<slug>/ subdirectory
    when environment_id is given (caller has already validated it against
    ENVIRONMENT_ID_PATTERN); otherwise every matching file under Findings/ (recursively), covering
    both the legacy flat single-environment layout and every saved environment's own
    subdirectory."""
    findings_dir = _findings_dir(base_directory)
    if not findings_dir.is_dir():
        return []
    if environment_id:
        slug = _findings_slug_for_environment_id(base_directory, environment_id)
        if not slug:
            return []
        matching_files = (findings_dir / slug).glob
    else:
        matching_files = findings_dir.rglob
    return sorted(path for pattern in ("*.json", "*.html") for path in matching_files(pattern)
                  if path.name != _ACTIVE_RUN_LOCK_FILENAME)


def _finalize_findings_journals(directory: Path, run_id: str):
    if not isinstance(run_id, str) or not run_id:
        return
    try:
        journals = list(directory.glob("*.json.journal"))
    except OSError:
        logger.error("Could not inspect interrupted report journals; recovery files retained")
        return
    for journal in journals:
        if journal.name != "latest.json.journal" and run_id not in journal.name:
            continue
        report = journal.with_name(journal.name.removesuffix(".journal"))
        try:
            _finalize_report_journal(report, run_id)
        except (OSError, ValueError, UnicodeError):
            logger.error("Could not finalize interrupted report %s; recovery journal retained", report.name)


@contextmanager
def _export_text_source(path):
    if path.suffix == ".json" and path.with_name(f"{path.name}.journal").is_file():
        payload = _load_latest_findings_json(path)
        if payload is None:
            raise ValueError("Committed findings are temporarily unavailable")
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as source:
            json.dump(payload, source, ensure_ascii=False)
            del payload
            source.seek(0)
            yield source
    else:
        with snapshot_text(path) as source:
            yield source


def _iter_export_texts(paths):
    for path in paths:
        with _export_text_source(path) as source:
            if path.suffix != ".json":
                yield from text_batches(source)
                continue
            parts, size, context = [], 0, ""
            for raw, value, key, is_key, properties in json_events(source):
                parts.append(raw)
                size += len(raw)
                if properties:
                    yield json.dumps(properties)
                if size >= CHUNK_BYTES:
                    text = context + "".join(parts)
                    yield text
                    context = text[-200:]
                    parts, size = [], 0
            if parts:
                yield context + "".join(parts)


def _scrubbed_export_chunks(source, is_json, options):
    if is_json:
        hidden_depth = 0
        for raw, value, key, is_key, properties in json_events(source):
            if hidden_depth:
                hidden_depth += int(raw in ("{", "[")) - int(raw in ("}", "]"))
                continue
            if not is_key and raw not in (":", ",", "}", "]") and is_credential_field(key):
                options["irreversible_redactions"].add("Credential values and Authorization headers")
                hidden_depth = int(raw in ("{", "["))
                yield b'"REDACTED"'
                continue
            if isinstance(value, str):
                raw = json.dumps(scrub_text(value, **options), ensure_ascii=False)
            yield raw.encode("utf-8")
    else:
        for record in text_batches(source):
            yield scrub_text(record, **options).encode("utf-8")


def _write_scrubbed_export(archive, path, arcname, options):
    options.setdefault("identifier_patterns", {})
    with _export_text_source(path) as source, archive.open(arcname, "w", force_zip64=True) as target:
        pending = bytearray()
        for chunk in _scrubbed_export_chunks(source, path.suffix == ".json", options):
            offset = 0
            while offset < len(chunk):
                count = min(CHUNK_BYTES - len(pending), len(chunk) - offset)
                pending.extend(chunk[offset:offset + count])
                offset += count
                if len(pending) == CHUNK_BYTES:
                    target.write(pending)
                    pending.clear()
        if pending:
            target.write(pending)


def _latest_json_mismatch_grace_expired(item: dict) -> bool:
    """True once item["runStartedAt"] is far enough in the past that a runId mismatch in
    latest.json is no longer explained by "the subprocess just hasn't flushed its first partial
    report yet" - see _LATEST_JSON_MISMATCH_GRACE_SECONDS. Treats a missing/unparseable
    runStartedAt as already-expired (fail toward surfacing the warning, not hiding it)."""
    run_started_at = item.get("runStartedAt")
    if not run_started_at:
        return True
    try:
        started = datetime.fromisoformat(run_started_at)
    except ValueError:
        return True
    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    return elapsed >= _LATEST_JSON_MISMATCH_GRACE_SECONDS


# A freshly started subprocess needs a moment to connect and flush its first partial report -
# until then, latest.json still legitimately holds this same environment's *previous* run's
# runId. A mismatch inside this window is expected, not evidence of a second writer, so
# _completed_check_count only escalates to a WARNING once a mismatch has outlasted it.
_LATEST_JSON_MISMATCH_GRACE_SECONDS = 15

# /api/run/status is polled every couple of seconds while a run is active - without this,
# _completed_check_count would re-log the same mismatch on every single poll for as long as the
# mismatch persists (confirmed live: dozens of near-identical lines a minute apart, for a run
# that was not actually stuck on anything other than a slow first check). Keyed by runId so a
# later run against the same environment logs its own mismatch again if it hits one.
_logged_latest_json_mismatch_run_ids: set = set()


def _load_sub_progress(base_directory: Path, item: dict):
    """Reads the current check's optional progress.json (Write-VcfUpgradePrecheckSubProgress), if any -
    e.g. {"current": 3, "total": 12, "label": "esx-04.rainpole.io"} while a long-running check
    like ESX Hardware Summary is iterating hosts. Returns None when the current check never
    reports sub-progress, or hasn't yet, or already finished (Clear-VcfUpgradePrecheckSubProgress
    removes the file after every check)."""
    if item["status"] != "running":
        return None
    progress_directory = _findings_dir_for_item(base_directory, item)
    if item.get("domainExecution") and item.get("runId"):
        progress_directory = stage_directory(progress_directory, item)
    progress_path = progress_directory / "progress.json"
    return _load_latest_findings_json(progress_path)


_REPORT_NOT_LOADED = object()


def _completed_check_count(base_directory: Path, item: dict, current_process_pid: int | None = None,
                           payload=_REPORT_NOT_LOADED) -> int:
    """Counts completed checks for a queue item from its partial/final latest.json, scoped to
    this item's own runId - without that check, a stale latest.json left over from this same
    environment's previous run would be miscounted as this run's progress before the new
    subprocess has flushed its first partial report.

    `current_process_pid` is the PID of whatever subprocess this server itself currently has
    running for this queue (or None) - passed in explicitly by the caller (RunQueue.snapshot)
    rather than this function reaching into RunQueue's state itself, so it has no locking contract
    of its own to get wrong. Defaults to None so direct callers (including the existing test
    suite) that don't have - or don't care about - a live process still get the same "no live
    process of ours" behavior as before this became an explicit parameter."""
    if item["status"] == "pending" or not item.get("runId"):
        return 0
    findings_dir = _findings_dir_for_item(base_directory, item)
    if payload is _REPORT_NOT_LOADED:
        payload = _load_latest_findings_json(findings_dir / "latest.json")
    if not isinstance(payload, dict):
        return 0
    payload_run_id = payload.get("runId")
    if payload_run_id != item["runId"]:
        run_id = item["runId"]
        if payload_run_id and _latest_json_mismatch_grace_expired(item) and run_id not in _logged_latest_json_mismatch_run_ids:
            _logged_latest_json_mismatch_run_ids.add(run_id)
            # A genuine second writer is only possible if some other, still-alive process holds
            # this environment's active-run lock - the lock is an exclusive flock, so our own
            # subprocess could not have started (item["status"] would be "blocked", not
            # "running") while another holder was still alive. Check for that explicitly instead
            # of always blaming "another process": far more often, this run's own subprocess
            # simply hasn't finished (and flushed) its first check yet, and latest.json is just
            # showing the previous run's leftover content - not a race at all.
            holder_pid = _active_run_lock_holder_pid(findings_dir)
            if holder_pid and holder_pid != current_process_pid:
                logger.warning(
                    "latest.json at %s carries runId %r, not the expected %r for %r - PID %s "
                    "still holds this environment's active-run lock (likely an orphaned launcher "
                    "subprocess from a previous run that outlived a server restart). It will "
                    "release the lock on its own once it exits; terminate PID %s directly if it "
                    "appears to be stuck.",
                    findings_dir / "latest.json", payload_run_id, run_id, item["name"], holder_pid, holder_pid,
                )
            else:
                logger.info(
                    "%r: latest.json still has previous runId %r (expected %r) - first check "
                    "still running, no lock conflict.",
                    item["name"], payload_run_id, run_id,
                )
        return 0
    _logged_latest_json_mismatch_run_ids.discard(item["runId"])
    results = payload.get("results")
    if not isinstance(results, list):
        return 0
    planned = set(item["checkIds"]) if "checkIds" in item else None
    active_check = item.get("activeCheckId") if item["status"] == "running" else None
    verified = (row for row in results if is_valid_result(row) and row["CheckId"] != active_check
                and (planned is None or row["CheckId"] in planned))
    if item.get("environmentType") not in {"VCF9", "VCF9.1"}:
        completed = {row["CheckId"] for row in verified}
        if planned is not None:
            excluded = {entry["area"] for entry in scope_exclusions(payload.get("scope", {})) or ()}
            completed.update(scope_completed_check_ids(payload, planned, excluded))
            completed.discard(active_check)
        return len(completed)
    environment_check_ids = set(item.get("environmentCheckIds", []))
    completed = set()
    for row in verified:
        component, target = row.get("Component"), row.get("TargetComponent")
        if any(value is not None and not isinstance(value, str) for value in (component, target)):
            continue
        check_id = row["CheckId"]
        completed.add((check_id, None if check_id in environment_check_ids else component or target))
    return len(completed)


def _scoped_total_check_count(base_directory: Path, item: dict, payload=_REPORT_NOT_LOADED) -> int:
    """The item's selected check count minus the checks in areas the run reported as out of scope
    (scope.excludedAreas[].checkCount), so the progress total matches the run's own [i/N] log
    numbering. Falls back to the selected count until this run's first report is flushed.
    VCF 9 items select explicit check IDs, so catalog-wide excluded areas never apply."""
    selected = item["totalChecks"]
    if item.get("environmentType") in {"VCF9", "VCF9.1"} or item["status"] == "pending" or not item.get("runId"):
        return selected
    if payload is _REPORT_NOT_LOADED:
        payload = _load_latest_findings_json(_findings_dir_for_item(base_directory, item) / "latest.json")
    if not isinstance(payload, dict) or payload.get("runId") != item["runId"]:
        return selected
    excluded_areas = scope_exclusions(payload.get("scope", {}))
    if excluded_areas is None:
        return selected
    counts_by_area = {}
    for exclusion in excluded_areas:
        area, count = exclusion["area"], exclusion.get("checkCount", 0)
        if counts_by_area.setdefault(area, count) != count:
            return selected
    return max(selected - sum(counts_by_area.values()), 0)


def _active_server_log_path(base_directory: Path) -> Path:
    """Return the handler's current file, including after daily rollover."""
    for handler in logger.handlers:
        if isinstance(handler, logging.FileHandler):
            return Path(handler.baseFilename)
    return _logs_dir(base_directory) / f"VcfUpgradePrecheckServer-{datetime.now().strftime('%Y-%m-%d')}.log"


def _tail_launcher_log(base_directory: Path, since: int) -> dict:
    """Tails the Live Log source for the current run. The engine log holds every message at every
    level (DEBUG included) plus the per-check progress lines, so it is the Live Log source while a
    run is active; the browser filters by level. The text is scoped to the run's own start marker.
    Until the engine has logged that marker the result is empty rather than a previous run's lines.
    With no active run, falls back to today's server log, as before."""
    run_id = _run_queue.current_run_id()
    if not run_id:
        return _tail_log_file(_active_server_log_path(base_directory), since)
    engine_log = _find_run_engine_log(base_directory, run_id)
    if engine_log is None:
        return {"text": "", "offset": 0}
    return _tail_log_file(engine_log, since, marker=_run_start_marker(run_id))


def _launcher_target_args(item: dict) -> list:
    """Launcher arguments that name the run target: the SDDC Manager for VCF5, the directly
    connected vCenter (plus optional NSX Manager and SSO domains) for vSphere."""
    if item.get("environmentType", "VCF5") != "vSphere":
        return ["-SddcManagerFqdn", item["fqdn"], "-SddcManagerUser", item["username"]]
    args = ["-EnvironmentType", "vSphere", "-VCenterFqdn", item["fqdn"], "-VCenterUser", item["username"]]
    if item.get("ssoDomains"):
        args.extend(["-SsoDomain", ",".join(item["ssoDomains"])])
    if item.get("nsxManagerFqdn"):
        args.extend(["-NsxManagerFqdn", item["nsxManagerFqdn"], "-NsxManagerUser", item["nsxManagerUser"]])
    if item.get("importSddcManagerFqdn"):
        args.extend(["-SddcManagerFqdn", item["importSddcManagerFqdn"], "-SddcManagerUser", item["importSddcManagerUser"]])
    return args


def _build_run_launcher_args(base_directory: Path, item: dict, run_id: str, *, settings=None) -> list:
    """Build the scan launch specification using the launcher scripts' comma-separated parameters."""
    if settings is None:
        settings = _load_settings(base_directory)
    adapter_warning_args = ["-WarnOnE1000Adapters"] if settings.get("WarnOnE1000Adapters") is True else []
    skip_check_args = ["-SkipAllChecks"] if _get_skip_all_checks(base_directory, settings=settings) else []
    check_args = [] if skip_check_args else ["-CheckId", ",".join(item["checkIds"])]
    vm_hardware_args = []
    if _VM_HARDWARE_CHECK_ID in item["checkIds"]:
        catalog = _vm_hardware_catalog()
        if catalog is not None:
            vm_hardware_args = ["-VmHardwareMinimumVersion", str(_vm_hardware_minimum(settings, catalog))]
    vmware_tools_args = []
    if "vcenter_vmware_tools_compatibility" in item["checkIds"]:
        floors = _vmware_tools_minimum_versions(settings.get("VmwareToolsMinimumVersions"))
        if floors:
            vmware_tools_args = ["-VmwareToolsMinimumVersionsJson", json.dumps(floors)]
    vmfs_args = ["-VmfsMinimumVersion", str(_vmfs_minimum_version(settings))]
    if item.get("environmentType") in {"VCF9", "VCF9.1"}:
        license_warning, license_critical = _get_license_utilization_thresholds(base_directory, settings=settings)
        memory_warning, memory_critical = _get_memory_threshold_percents(base_directory, settings=settings)
        destination_release = _get_vcf_destination_release(base_directory, settings=settings) or "latest"
        datastore_free = _get_datastore_free_thresholds(base_directory, settings=settings)
        args = [
            "pwsh", "-NoProfile", "-NonInteractive", "-File", str(VCF9_LAUNCHER_SCRIPT),
            *check_args, "-RunId", run_id,
            "-OutputPath", str(item.get("_stageOutputPath") or (_findings_dir(base_directory) / item["findingsSlug"])),
            "-EnvironmentName", item["name"],
            *adapter_warning_args, *skip_check_args, *vm_hardware_args, *vmware_tools_args, *vmfs_args,
            "-VcfDestinationRelease", destination_release,
            "-AriaOpsAlertLookbackDays", str(_get_aria_ops_alert_lookback_days(base_directory, settings=settings)),
            "-DatastoreFreeThresholdPercent", str(datastore_free["datastoreFreeThresholdPercent"]),
            "-VsanDatastoreFreeThresholdPercent", str(datastore_free["vsanDatastoreFreeThresholdPercent"]),
            "-MemoryWarningThresholdPercent", str(memory_warning),
            "-MemoryCriticalThresholdPercent", str(memory_critical),
            "-LicenseWarningPercent", str(license_warning),
            "-LicenseCriticalPercent", str(license_critical),
            "-HealthSummaryMaxPollAttempts", str(_get_health_summary_max_poll_attempts(base_directory, settings=settings)),
            "-PreUpgradeCheckSetMaxPollAttempts", str(_get_pre_upgrade_check_set_max_poll_attempts(base_directory, settings=settings)),
            "-VsanHclMaxConcurrentHosts", str(_get_vsan_hcl_max_concurrent_hosts(base_directory, settings=settings)),
            "-CertificateWarningThresholdDays", str(_get_expiration_warning_threshold_days(base_directory, "CertificateWarningThresholdDays", settings=settings)),
            "-LicenseWarningThresholdDays", str(_get_expiration_warning_threshold_days(base_directory, "LicenseWarningThresholdDays", settings=settings)),
        ]
        snapshot_thresholds = _get_snapshot_thresholds(base_directory, settings=settings)
        for json_key, settings_key, _, _ in SNAPSHOT_THRESHOLD_SETTINGS:
            args.extend([f"-{settings_key}", str(snapshot_thresholds[json_key])])
        if not item.get("guestOsEnabled", False):
            args.append("-DisableGuestOsChecks")
        return args
    args = [
        "pwsh", "-NoProfile", "-NonInteractive", "-File", str(LAUNCHER_SCRIPT),
        *_launcher_target_args(item),
        *adapter_warning_args, *vm_hardware_args, *vmware_tools_args, *vmfs_args,
        *check_args,
        "-RunId", run_id,
        "-ConnectivityTimeoutSeconds", str(_get_tcp_timeout_seconds(base_directory, settings=settings)),
        "-HealthSummaryMaxPollAttempts", str(_get_health_summary_max_poll_attempts(base_directory, settings=settings)),
        "-PreUpgradeCheckSetMaxPollAttempts", str(_get_pre_upgrade_check_set_max_poll_attempts(base_directory, settings=settings)),
        "-VsanHclMaxConcurrentHosts", str(_get_vsan_hcl_max_concurrent_hosts(base_directory, settings=settings)),
    ]
    for _, settings_key in EXPIRATION_WARNING_THRESHOLD_SETTINGS:
        args.extend([f"-{settings_key}", str(_get_expiration_warning_threshold_days(base_directory, settings_key, settings=settings))])
    datastore_free_thresholds = _get_datastore_free_thresholds(base_directory, settings=settings)
    for json_key, settings_key, _ in DATASTORE_FREE_THRESHOLD_SETTINGS:
        args.extend([f"-{settings_key}", str(datastore_free_thresholds[json_key])])
    memory_warning_percent, memory_critical_percent = _get_memory_threshold_percents(base_directory, settings=settings)
    args.extend(["-MemoryWarningThresholdPercent", str(memory_warning_percent), "-MemoryCriticalThresholdPercent", str(memory_critical_percent)])
    snapshot_thresholds = _get_snapshot_thresholds(base_directory, settings=settings)
    for json_key, settings_key, _, _ in SNAPSHOT_THRESHOLD_SETTINGS:
        args.extend([f"-{settings_key}", str(snapshot_thresholds[json_key])])
    args.extend(["-AriaOpsAlertLookbackDays", str(_get_aria_ops_alert_lookback_days(base_directory, settings=settings))])
    vcf_destination_release = _get_vcf_destination_release(base_directory, settings=settings)
    if vcf_destination_release:
        args.extend(["-VcfDestinationRelease", vcf_destination_release])
    args.extend(skip_check_args)
    if item.get("domains"):
        args.extend(["-Domain", ",".join(item["domains"])])
    if item.get("findingsSlug") or item.get("_stageOutputPath"):
        args.extend(["-EnvironmentName", item["name"]])
        args.extend(["-OutputPath", str(item.get("_stageOutputPath") or (_findings_dir(base_directory) / item["findingsSlug"]))])
    return args


def _environment_run_target(environment: dict, raw_item: dict) -> dict:
    """Run-queue fields describing an environment's target. VCF5 keeps the flat SDDC Manager
    fields; a vSphere environment contributes its vCenter endpoint (fqdn, SSO user, SSO domains)
    and, when configured, its NSX Manager endpoint plus the browser-supplied NSX password."""
    environment_type = environment.get("environmentType", "VCF5")
    if environment_type != "vSphere":
        return {"environmentType": environment_type, "fqdn": environment["sddcManagerFqdn"], "username": environment["sddcManagerUser"]}
    endpoints = environment.get("endpoints") or {}
    vcenter = endpoints.get("vcenter") or {}
    nsx_manager = endpoints.get("nsx_manager") or {}
    target = {
        "environmentType": environment_type,
        "fqdn": vcenter.get("fqdn", ""), "username": vcenter.get("username", ""),
        "ssoDomains": [str(domain) for domain in vcenter.get("ssoDomains") or []],
    }
    if nsx_manager.get("fqdn"):
        target.update({
            "nsxManagerFqdn": nsx_manager["fqdn"], "nsxManagerUser": nsx_manager.get("username", ""),
            "nsxPassword": str(raw_item.get("nsxPassword", "") or ""),
        })
    return target


def _vsphere_missing_password(run_target: dict, root_password: str, *, requires_root: bool = True) -> str:
    if requires_root and not root_password:
        return "The vCenter root password is required"
    if run_target.get("nsxManagerFqdn") and not run_target.get("nsxPassword"):
        return "The NSX Manager password is required"
    return ""


def _vsphere_requires_root(check_ids: list[str], catalog: dict, *, skip_all_checks: bool) -> bool:
    return not skip_all_checks and (not check_ids or any(
        not vsphere_check_omits_root(check_id, catalog.get(check_id, {})) for check_id in check_ids
    ))


def _vcf5_requires_root(check_ids: list[str], catalog: dict) -> bool:
    return not check_ids or any(
        check_id not in catalog or catalog[check_id].get("requiresSddcManagerRootCredential") is True
        for check_id in check_ids
    )


_CHECKS_USING_MANAGEMENT_VCENTER_INVENTORY = {
    "vcenter_appliance_size_check", "vcenter_filesystem_usage", "vcenter_upgrade_placement_capacity",
}


def _vcf9_stored_credential_scope(check_ids: list[str], catalog: dict, mode: str, skip_all_checks: bool) -> dict:
    scope = {"vcenter": False, "nsx": False, "includeManagement": False}
    if skip_all_checks:
        return scope
    management_only = False
    for check_id in check_ids:
        entry = catalog.get(check_id)
        if not entry:
            scope.update(vcenter=True, nsx=True, includeManagement=True)
            continue
        if check_id == "password_complexity":
            scope["vcenter"] = True
            continue
        if vcf9_check_group(check_id, entry, mode) != "manager":
            continue
        if check_id in {"sddc_manager_tools_disk_reporting", "sddc_operations_upgrade_sequence"}:
            management_only = True
            scope["includeManagement"] |= check_id == "sddc_operations_upgrade_sequence"
            continue
        connections = set(entry.get("requiresConnections") or [])
        root_only = entry.get("area") == "SDDC Manager" and entry.get("requiresSddcManagerRootCredential") is True
        scope["vcenter"] |= "VCenter" in connections and not root_only
        scope["nsx"] |= "NsxManager" in connections or check_id in {"cross_component_time_skew", "esx_maintenance_readiness"}
        scope["includeManagement"] |= (entry.get("requiresVcenterRootCredential") is True
                                       or check_id in _CHECKS_USING_MANAGEMENT_VCENTER_INVENTORY)
        if check_id == "vcenter_snapshot_size":
            scope.update(nsx=True, nsxAllDomains=True)
    if management_only and not scope["vcenter"]:
        scope.update(vcenter=True, managementVCenterOnly=True)
    return scope


def _vcf9_preflight_roles(check_ids: list[str], catalog: dict, mode: str, skip_all_checks: bool) -> set[str] | None:
    if skip_all_checks:
        return {"sddc_manager"}
    if not check_ids or any(check_id not in catalog for check_id in check_ids):
        return None
    roles = {"sddc_manager"}
    for check_id in check_ids:
        group = vcf9_check_group(check_id, catalog[check_id], mode)
        roles.update(vcf9_check_credential_roles(check_id, group))
    return roles


def _vcf9_scope_check_groups(groups: dict[str, str], environment: dict, manager_domains: dict) -> dict[str, str]:
    managers = environment.get("endpoints", {}).get("sddc_manager") or []
    if (managers and "manager" in groups.values() and any(group != "manager" for group in groups.values())
            and all(manager_domains.get(manager["fqdn"].strip().rstrip(".").lower()) == [] for manager in managers)):
        return {check_id: group for check_id, group in groups.items() if group != "manager"}
    return groups


def _vcf5_preflight_parameters(check_ids: list[str], catalog: dict, domains: list[str], *,
                               skip_all_checks: bool, root_password: str) -> dict:
    if skip_all_checks:
        return {"SkipStoredVCenterCheck": True, "SkipLifecycleCheck": True}
    parameters = {}
    entries = [(check_id, catalog.get(check_id, {})) for check_id in check_ids]
    management_required = "sddc_operations_upgrade_sequence" in check_ids
    if entries and all(vcf5_check_omits_stored_vcenter(check_id, entry) for check_id, entry in entries):
        parameters["ManagementVCenterOnly" if management_required else "SkipStoredVCenterCheck"] = True
    elif domains:
        parameters["VCenterDomain"] = domains
        if management_required or root_password or any(
            not entry or entry.get("requiresVcenterRootCredential") or check_id in _CHECKS_USING_MANAGEMENT_VCENTER_INVENTORY
            or "AriaVCenter" in (entry.get("requiresConnections") or []) for check_id, entry in entries
        ):
            parameters["IncludeManagementVCenter"] = True
    if entries and not any(vcf5_check_uses_lifecycle(check_id, entry) for check_id, entry in entries):
        parameters["SkipLifecycleCheck"] = True
    return parameters


def _legacy_domain_selection(body: dict) -> dict:
    raw_domains = body.get("domains")
    raw_owned = body.get("domainsByEnvironment")
    raw_selected = body.get("selectedDomainsByEnvironment")
    return {
        "selected_domains": [str(name) for name in raw_domains] if isinstance(raw_domains, list) else [],
        "domains_by_environment": {
            str(env_id): [str(name) for name in names]
            for env_id, names in raw_owned.items() if isinstance(names, list)
        } if isinstance(raw_owned, dict) else {},
        "selected_domains_by_environment": {
            str(env_id): [str(name) for name in names] if isinstance(names, list) else None
            for env_id, names in raw_selected.items() if names is None or isinstance(names, list)
        } if isinstance(raw_selected, dict) else None,
    }


def _import_sddc_manager_target(environment: dict, raw_item: dict) -> dict:
    is_import = (environment.get("environmentType"), environment.get("migrationPath")) == ("vSphere", "Import")
    destination = environment.get("importDestination") if is_import else None
    if "importDestination" in raw_item and (not destination or raw_item["importDestination"] != destination):
        raise ValueError("The destination SDDC Manager has changed. Reload the page and enter its password again.")
    if not is_import:
        return {}
    values = {key: raw_item.get(key, "") for key in (
        "importSddcManagerFqdn", "importSddcManagerUser", "importSddcManagerPassword",
    )}
    if "importDestination" in raw_item:
        values.update(importSddcManagerFqdn=destination["fqdn"], importSddcManagerUser=destination["username"])
    if not all(isinstance(value, str) and "\x00" not in value for value in values.values()):
        raise ValueError("Invalid destination SDDC Manager credentials.")
    fqdn = values["importSddcManagerFqdn"].strip()
    username = values["importSddcManagerUser"].strip()
    password = values["importSddcManagerPassword"]
    if not (fqdn or username or password):
        return {}
    if not (_is_valid_host_or_ip(fqdn) and username and password):
        raise ValueError("Enter the destination SDDC Manager FQDN, username, and password together.")
    unsafe_user = reject_unsafe_cli_value(username, "Destination SDDC Manager username")
    if unsafe_user:
        raise ValueError(unsafe_user)
    if destination and (fqdn, username) != (destination.get("fqdn"), destination.get("username")):
        raise ValueError("The destination SDDC Manager has changed. Reload the page and enter its password again.")
    return {**values, "importSddcManagerFqdn": fqdn, "importSddcManagerUser": username}


def _selection_for_environment_type(selection: dict, catalog: dict, environment_type: str) -> dict:
    """Return the selection narrowed to checks that support environment_type; entries without supportedEnvironmentTypes stay in."""
    packages = {package["id"]: package for package in (selection.get("extensions") or {}).get("validPackages", [])}
    partner_ids = set(selection["partner_ids"])

    def supports(check_id: str) -> bool:
        entry = packages.get(check_id) if check_id in partner_ids else catalog.get(check_id)
        return entry is not None and ("supportedEnvironmentTypes" not in entry or environment_type in entry["supportedEnvironmentTypes"])

    candidate_ids = [check_id for check_id in selection["candidate_ids"] if supports(check_id)]
    return {**selection, "candidate_ids": candidate_ids,
            "partner_ids": [check_id for check_id in selection["partner_ids"] if check_id in candidate_ids]}


def _scope_legacy_credentials(environment: dict, item: dict, check_ids: list[str], catalog: dict, *,
                              skip_all_checks: bool = False) -> tuple[dict, dict]:
    """Limit credential resolution to integrations and endpoints used by the selected checks."""
    mode = environment.get("environmentType", "VCF5")
    entries = [(check_id, catalog.get(check_id, {})) for check_id in check_ids]
    if mode == "vSphere" and (skip_all_checks or (entries and all(
        vsphere_check_omits_nsx(check_id, entry) for check_id, entry in entries
    ))):
        environment = {**environment, "endpoints": {
            key: endpoint for key, endpoint in (environment.get("endpoints") or {}).items() if key != "nsx_manager"
        }}
    if not skip_all_checks and (not entries or any(
        not legacy_integration_type(check_id, entry) and mode not in integration_independent_environment_types(check_id, entry)
        for check_id, entry in entries
    )):
        return environment, item
    access_by_type = {}
    if not skip_all_checks:
        for check_id, entry in entries:
            integration_type = legacy_integration_type(check_id, entry)
            if integration_type:
                access_by_type.setdefault(integration_type, set()).add(legacy_integration_access(check_id, entry))
    integrations = environment.get("integrations") or []
    api_indices = set()
    guest_indices = set()
    credential_integrations = []
    for index, integration in enumerate(integrations):
        access = access_by_type.get(integration.get("type"))
        if not access:
            credential_integrations.append({})
            continue
        if access - {"guest", "guestOnly"}:
            api_indices.add(index)
        elif "guest" in access:
            api_endpoints = _integration_api_fallback_endpoints(integration)
            if api_endpoints:
                api_indices.add(index)
                integration = {**integration, "_scopedApiEndpoints": frozenset(api_endpoints)}
        if access != {"api"}:
            guest_indices.add(index)
            credential_integrations.append(integration)
        else:
            credential_integrations.append({**integration, "enableGuestOsChecks": False})
    environment = {**environment, "integrations": credential_integrations}
    item = dict(item)
    for key, allowed_indices in (("integrationCredentials", api_indices), ("ariaVCenterCredentials", guest_indices)):
        supplied = item.get(key)
        item[key] = [
            entry for entry in supplied if isinstance(entry, dict)
            and type(entry.get("integrationIndex")) is int and entry["integrationIndex"] in allowed_indices
        ] if isinstance(supplied, list) else []
    return environment, item


def _integration_api_fallback_endpoints(integration: dict) -> set[int]:
    endpoints = integration.get("endpoints") or []
    if not integration.get("enableGuestOsChecks"):
        return set(range(len(endpoints)))
    if integration.get("ariaVCenterSharedAcrossEndpoints") is False:
        return {index for index, endpoint in enumerate(endpoints) if not endpoint.get("vCenterFqdn")}
    return set() if integration.get("ariaVCenterFqdn") else set(range(len(endpoints)))


def _telemetry_scan_intent(item, selection):
    if selection["rerun_issues"]:
        return "issue_rerun"
    chosen_managers = selection.get("selected_domains_by_manager", {}).get(item.get("environmentId"), {})
    if item.get("domains") or any(domains is not None for domains in chosen_managers.values()):
        return "custom"
    mode = item.get("environmentType", "VCF5")
    root_enabled = bool(item.get("rootPassword") or item.get("guestOsEnabled"))
    standard = {
        check_id for check_id, entry in selection.get("catalog", {}).items()
        if isinstance(entry, dict) and entry.get("area") and entry["area"] != "Sample"
        and not entry.get("disabled") and not entry.get("optionalDiagnostic")
        and mode in entry.get("supportedEnvironmentTypes", [mode])
        and (root_enabled or not entry.get("requiresSddcManagerRootCredential"))
    }
    return "broad" if standard and standard.issubset(item.get("checkIds", [])) else "custom"


def _build_vcf9_queue_item(base_directory: Path, environment: dict, raw_item: dict, selection: dict) -> dict:
    """Build one saved-environment run for the currently validated VCF 9 checks."""
    environment_type = environment.get("environmentType", "VCF9")
    partner_ids = set(selection["partner_ids"])
    packages = {package["id"]: package for package in (selection.get("extensions") or {}).get("validPackages", [])}
    partner_scopes = {}
    for partner_id in partner_ids:
        package = packages.get(partner_id)
        if package is None or "VCF9" not in package["supportedEnvironmentTypes"]:
            raise ValueError(f"Partner check {partner_id!r} is not enabled for VCF 9.0 scans.")
        partner_scopes[partner_id] = VCF9_MANAGEMENT_PARTNER_TARGETS.get(package["targetType"], "manager")
    check_ids = selection["candidate_ids"]
    if selection["rerun_issues"] and not selection.get("skip_all_checks"):
        findings_path = _findings_dir(base_directory) / _findings_slug_for_name(base_directory, environment["name"]) / "latest.json"
        check_ids = _issue_check_ids(_load_latest_findings_json(findings_path), check_ids, selection.get("rerun_skipped_hosts", False))
        if not check_ids:
            raise ValueError("No selected checks match the rerun options in the previous report.")
    catalog = _load_check_catalog(base_directory)
    groups = {
        check_id: partner_scopes[check_id] if check_id in partner_scopes
        else vcf9_check_group(check_id, catalog[check_id], environment_type)
        for check_id in check_ids
    }
    manager_domains = _vcf9_manager_domains(selection, environment["id"]) if "manager" in groups.values() else {}
    groups = _vcf9_scope_check_groups(groups, environment, manager_domains)
    check_ids = list(groups)
    sddc_check_count = 0
    fleet_check_count = 0
    automation_check_count = 0
    networks_check_count = 0
    operations_check_count = 0
    environment_check_ids = []
    credential_roles = set()
    for check_id, scope in groups.items():
        credential_roles.update(vcf9_check_credential_roles(check_id, scope))
        if scope == "manager":
            sddc_check_count += 1
            continue
        operations_check_count += scope == "operations"
        fleet_check_count += scope == "fleet"
        automation_check_count += scope == "automation" and check_id not in partner_ids
        networks_check_count += scope == "networks"
        environment_check_ids.append(check_id)
    guest_os_enabled = environment.get("enableRootCredentialChecks") is True and not selection.get("skip_all_checks")
    partner_credentials = _partner_credential_catalog(list(packages.values()))
    include_manager_root = guest_os_enabled and any(
        (partner_credentials if check_id in partner_ids else catalog).get(check_id, {}).get("requiresSddcManagerRootCredential") is True
        for check_id in check_ids
    )
    if sddc_check_count == 0:
        manager_domains = {}
    run_payload = build_vcf9_run_payload(
        environment, raw_item, include_fleet="fleet_management" in credential_roles,
        include_operations="vcf_ops" in credential_roles, include_manager_root=include_manager_root,
        include_automation=automation_check_count > 0, include_networks=networks_check_count > 0,
        manager_domains=manager_domains,
    )
    if sddc_check_count > 0:
        scoped_managers = []
        for manager in run_payload["sddcManagers"]:
            names = manager_domains.get(manager["fqdn"].strip().rstrip(".").lower())
            if names is None:
                scoped_managers.append(manager)
            elif names:
                scoped_managers.append({**manager, "domains": names})
        if not scoped_managers:
            raise ValueError("None of the selected domains belong to this environment's SDDC Managers.")
        run_payload["sddcManagers"] = scoped_managers
    return {
        "environmentId": environment["id"], "name": environment["name"],
        "environmentType": environment_type, "findingsSlug": _findings_slug_for_name(base_directory, environment["name"]),
        "vcf9Run": run_payload, "checkIds": check_ids, "environmentCheckIds": environment_check_ids, "domains": [],
        "domainExecution": True, "guestOsEnabled": guest_os_enabled,
        "status": "pending", "runId": None,
        "totalChecks": (sddc_check_count * len(run_payload["sddcManagers"]) + fleet_check_count + automation_check_count
                        + networks_check_count + operations_check_count + int("vcenter_snapshot_size" in check_ids)),
    }


def _parse_domains_by_manager(raw, allow_all: bool = False) -> dict:
    """{environmentId: {manager fqdn: [domain names]}}; with allow_all, null means every domain."""
    if not isinstance(raw, dict):
        return {}
    parsed = {}
    for environment_id, managers in raw.items():
        if not isinstance(managers, dict):
            continue
        parsed[str(environment_id)] = {
            str(fqdn): ([str(name) for name in names] if isinstance(names, list) else None)
            for fqdn, names in managers.items() if isinstance(names, list) or (allow_all and names is None)
        }
    return parsed


def _extension_vcenter_cache_key(base_directory: Path, environment: dict) -> tuple:
    return (str(base_directory.resolve()), environment["id"],
            str(environment.get("sddcManagerFqdn") or "").lower(), str(environment.get("sddcManagerUser") or ""))


def _prune_extension_target_caches_locked() -> None:
    now = time.monotonic()
    for cache in (_extension_vcenter_target_cache, _extension_nsx_target_cache, _extension_target_sequences):
        for key, (expires_at, _) in list(cache.items()):
            if expires_at <= now:
                del cache[key]


def _clear_extension_target_caches(base_directory: Path, environment_id: str) -> None:
    prefix = (str(base_directory.resolve()), environment_id)
    with _extension_vcenter_target_lock:
        for cache in (_extension_vcenter_target_cache, _extension_nsx_target_cache, _extension_target_sequences):
            for key in list(cache):
                if key[:2] == prefix:
                    del cache[key]


def _cache_extension_vcenter_targets(base_directory: Path, environment: dict, validation: dict) -> None:
    """Keep credential-discovered VCF 5 vCenters in memory for targeted tests."""
    key = _extension_vcenter_cache_key(base_directory, environment)
    targets = []
    seen = set()
    if validation.get("success"):
        for domain in validation.get("domains") or []:
            if not isinstance(domain, dict):
                continue
            vcenters = domain.get("vcenters")
            if not isinstance(vcenters, list):
                continue
            for fqdn in vcenters:
                address = str(fqdn or "").strip()
                if not address or address.lower() in seen:
                    continue
                seen.add(address.lower())
                targets.append({"id": address.lower(), "name": f"{domain.get('name') or 'VCF'} vCenter", "address": address})
    with _extension_vcenter_target_lock:
        _prune_extension_target_caches_locked()
        if targets:
            _extension_vcenter_target_cache[key] = (time.monotonic() + 900, targets)
        else:
            _extension_vcenter_target_cache.pop(key, None)


def _cached_extension_vcenter_targets(base_directory: Path, environment: dict) -> list[dict]:
    key = _extension_vcenter_cache_key(base_directory, environment)
    with _extension_vcenter_target_lock:
        _prune_extension_target_caches_locked()
        cached = _extension_vcenter_target_cache.get(key)
        if not cached:
            return []
        return list(cached[1])


def _cache_extension_nsx_target(base_directory: Path, environment: dict, validation: dict) -> None:
    """Keep the credential-discovered management NSX Manager VIP in memory for package tests."""
    key = _extension_vcenter_cache_key(base_directory, environment)
    targets = []
    if validation.get("success"):
        for domain in validation.get("domains") or []:
            if not isinstance(domain, dict) or str(domain.get("type") or "").upper() != "MANAGEMENT":
                continue
            address = str(domain.get("nsxManager") or "").strip()
            if address:
                targets.append({"id": address.lower(), "name": "NSX Manager", "address": address})
            break
    with _extension_vcenter_target_lock:
        _prune_extension_target_caches_locked()
        if targets:
            _extension_nsx_target_cache[key] = (time.monotonic() + 900, targets)
        else:
            _extension_nsx_target_cache.pop(key, None)


def _cached_extension_nsx_target(base_directory: Path, environment: dict) -> list[dict]:
    key = _extension_vcenter_cache_key(base_directory, environment)
    with _extension_vcenter_target_lock:
        _prune_extension_target_caches_locked()
        cached = _extension_nsx_target_cache.get(key)
        if not cached:
            return []
        return list(cached[1])


def _extension_test_targets(environment: dict, target_type: str, base_directory: Path = None) -> list[dict]:
    """List the runnable target addresses in one saved environment."""
    if target_type == "sddcManager":
        address = str(environment.get("sddcManagerFqdn") or "").strip()
        return [{"id": address.lower(), "name": "SDDC Manager", "address": address}] if address else []
    if target_type == "vCenter" and environment.get("environmentType") == "vSphere":
        address = str(((environment.get("endpoints") or {}).get("vcenter") or {}).get("fqdn") or "").strip()
        return [{"id": address.lower(), "name": "vCenter", "address": address}] if address else []
    if target_type == "vCenter" and environment.get("environmentType", "VCF5") == "VCF5" and base_directory is not None:
        return _cached_extension_vcenter_targets(base_directory, environment)
    if target_type == "nsxManager" and environment.get("environmentType") == "vSphere":
        address = str(((environment.get("endpoints") or {}).get("nsx_manager") or {}).get("fqdn") or "").strip()
        return [{"id": address.lower(), "name": "NSX Manager", "address": address}] if address else []
    if target_type == "nsxManager" and environment.get("environmentType", "VCF5") == "VCF5" and base_directory is not None:
        return _cached_extension_nsx_target(base_directory, environment)
    integration_types = {"ariaOperations": "AriaOperations", "ariaOperationsForNetworks": "AriaOpsForNetworks",
                         "ariaOperationsForLogs": "AriaOpsForLogs", "ariaAutomation": "AriaAutomation", "vidm": "Vidm"}
    if target_type in integration_types:
        integration_type = integration_types[target_type]
        return [
            {"id": address.lower(), "name": endpoint.get("name") or address, "address": address}
            for integration in environment.get("integrations") or []
            if integration.get("type") == integration_type
            for endpoint in integration.get("endpoints") or []
            if (address := str(endpoint.get("fqdn") or "").strip())
        ]
    return []


def _build_launcher_env(base_directory: Path, *, aria_guestos_endpoints=None) -> dict:
    env = {name: os.environ[name] for name in _SUBPROCESS_ENV_ALLOWLIST if name in os.environ}
    env["VcfUpgradePrecheckBaseDirectory"] = str(base_directory)
    env["VCF_UPGRADE_PRECHECK_MODULE_PSD1"] = str(_MODULE_PSD1)
    env["VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS"] = _ALLOW_INSECURE_TLS
    env["VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN"] = "1"
    if aria_guestos_endpoints:
        env["VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON"] = json.dumps(aria_guestos_endpoints)
    return env


def _refresh_final_report_html(base_directory, snapshots, run_id):
    """Replace autosaved HTML after the supervisor changes the terminal findings."""
    pairs = {}
    for snapshot in snapshots:
        if snapshot.name.endswith("-findings.json"):
            html = snapshot.with_name(snapshot.name.removesuffix("-findings.json") + "-report.html")
        elif snapshot.name.startswith("run-"):
            html = snapshot.with_name("report-" + snapshot.stem.removeprefix("run-") + ".html")
        else:
            continue
        if html.is_file():
            pairs[html] = snapshot
    if not pairs:
        return

    snapshot = next(iter(pairs.values()))
    pending = list(pairs)
    try:
        with tempfile.TemporaryDirectory(prefix=".report-refresh-", dir=snapshot.parent) as directory:
            rendered = Path(directory) / "report.html"
            env = _build_launcher_env(base_directory)
            env.update(VCF_UPGRADE_PRECHECK_REPORT_JSON=str(snapshot),
                       VCF_UPGRADE_PRECHECK_REPORT_HTML=str(rendered),
                       VCF_UPGRADE_PRECHECK_SUPERVISED_RUN=run_id)
            _run_powershell(
                ["pwsh", "-NoProfile", "-NonInteractive", "-Command", """
                    $ErrorActionPreference = 'Stop'
                    Import-Module -Name $env:VCF_UPGRADE_PRECHECK_MODULE_PSD1
                    $report = Get-Content -LiteralPath $env:VCF_UPGRADE_PRECHECK_REPORT_JSON -Raw | ConvertFrom-Json -Depth 100
                    if ($report.runId -cne $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
                        throw [IO.InvalidDataException]::new('Findings do not match the supervised run.')
                    }
                    Export-VcfUpgradePrecheckReportHtml -FindingsPath $env:VCF_UPGRADE_PRECHECK_REPORT_JSON -Report $report -Path $env:VCF_UPGRADE_PRECHECK_REPORT_HTML | Out-Null
                """], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                check=True, timeout=60, **_NO_WINDOW_KWARGS,
            )
            while len(pending) > 1:
                path = pending[-1]
                copy = rendered.with_name("copy.html")
                shutil.copyfile(rendered, copy)
                copy.replace(path)
                pending.pop()
            rendered.replace(pending[0])
            pending.pop()
    except (OSError, subprocess.SubprocessError):
        logger.warning("Could not regenerate autosaved HTML for run %s; finalized JSON retained.", run_id, exc_info=True)
        for path in pending:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not remove stale autosaved HTML for run %s.", run_id, exc_info=True)


def _credential_input(credentials: dict) -> str:
    return json.dumps(credentials, ensure_ascii=True) + "\n"


def _build_launcher_credentials(
    sddc_password: str, root_password: str, aria_ops_credentials: list = None,
    aria_automation_credentials: list = None, aria_ops_for_logs_credentials: list = None,
    aria_vcenter_credentials: list = None, environment_type: str = "VCF5", nsx_password: str = "",
    aria_ops_for_networks_credentials: list = None, vidm_credentials: list = None
) -> dict:
    credentials = {}
    password_variable = "VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD" if environment_type == "vSphere" else "VCF_UPGRADE_PRECHECK_SDDC_PASSWORD"
    credentials[password_variable] = sddc_password
    if nsx_password:
        credentials["VCF_UPGRADE_PRECHECK_NSX_PASSWORD"] = nsx_password
    if root_password:
        credentials["VCF_UPGRADE_PRECHECK_ROOT_PASSWORD"] = root_password
    if aria_ops_credentials:
        credentials["VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON"] = json.dumps(aria_ops_credentials)
    if aria_automation_credentials:
        credentials["VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON"] = json.dumps(aria_automation_credentials)
    if aria_ops_for_logs_credentials:
        credentials["VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON"] = json.dumps(aria_ops_for_logs_credentials)
    if aria_ops_for_networks_credentials:
        credentials["VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON"] = json.dumps(aria_ops_for_networks_credentials)
    if vidm_credentials:
        credentials["VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON"] = json.dumps(vidm_credentials)
    if aria_vcenter_credentials:
        credentials["VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON"] = json.dumps(aria_vcenter_credentials)
    return credentials

def _resolve_integration_credentials(environment: dict, integration_credentials, integration_type: str) -> list:
    """Resolves the browser-supplied per-endpoint passwords (environment.integrations[].endpoints[]
    indices) against the environment's stored Integrations of the given type, into the
    {Name, Fqdn, Username, Password} list Invoke-VcfUpgradePrecheckValidateCredentials.ps1 expects on
    VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON / VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON."""
    resolved = []
    if not isinstance(integration_credentials, list):
        return resolved
    integrations = environment.get("integrations") or []
    for entry in integration_credentials:
        if not isinstance(entry, dict):
            continue
        password = str(entry.get("password", "") or "")
        if not password:
            continue
        integration_index = entry.get("integrationIndex")
        endpoint_index = entry.get("endpointIndex")
        if not isinstance(integration_index, int):
            continue
        if integration_index < 0 or integration_index >= len(integrations):
            continue
        integration = integrations[integration_index] or {}
        if integration.get("type") != integration_type:
            continue
        endpoints = integration.get("endpoints") or []
        api_scope = integration.get("_scopedApiEndpoints")
        if not isinstance(api_scope, frozenset):
            api_scope = None

        # A shared-credential integration sends one password entry with endpointIndex omitted -
        # it applies to every endpoint under that integration, not just one.
        if integration.get("sharedCredentials"):
            target_endpoints = endpoints if api_scope is None else [endpoint for index, endpoint in enumerate(endpoints) if index in api_scope]
        elif (isinstance(endpoint_index, int) and 0 <= endpoint_index < len(endpoints)
              and (api_scope is None or endpoint_index in api_scope)):
            target_endpoints = [endpoints[endpoint_index]]
        else:
            continue

        for endpoint in target_endpoints:
            endpoint = endpoint or {}
            username = integration.get("username") if integration.get("sharedCredentials") else endpoint.get("username")
            if not endpoint.get("fqdn") or not username:
                continue
            resolved.append({
                "Name": endpoint.get("name") or endpoint.get("fqdn"),
                "Fqdn": endpoint.get("fqdn"),
                "Username": username,
                "Password": password,
            })
    return resolved


def _resolve_aria_ops_credentials(environment: dict, integration_credentials) -> list:
    return _resolve_integration_credentials(environment, integration_credentials, "AriaOperations")


def _resolve_aria_automation_credentials(environment: dict, integration_credentials) -> list:
    return _resolve_integration_credentials(environment, integration_credentials, "AriaAutomation")


def _resolve_aria_ops_for_logs_credentials(environment: dict, integration_credentials) -> list:
    return _resolve_integration_credentials(environment, integration_credentials, "AriaOpsForLogs")


def _resolve_aria_ops_for_networks_credentials(environment: dict, integration_credentials) -> list:
    return _resolve_integration_credentials(environment, integration_credentials, "AriaOpsForNetworks")


def _resolve_vidm_credentials(environment: dict, integration_credentials) -> list:
    return _resolve_integration_credentials(environment, integration_credentials, "Vidm")


def _endpoint_vm_names(endpoints: list, integration_type: str) -> list:
    """Flattens the declared VM tiers across endpoints into one distinct list."""
    names = []
    for endpoint in endpoints:
        for name in _aria_vm_names_for_endpoint(integration_type, endpoint or {}):
            if name not in names:
                names.append(name)
    return names


def _validate_aria_shell_overrides(environment: dict, entries) -> None:
    """Require complete, unambiguous appliance identities before any credential probe."""
    integrations = environment.get("integrations") or []
    expected = set()
    overridden = set()
    split = set()
    targets = {}
    for index, integration in enumerate(integrations):
        endpoints = integration.get("endpoints") or []
        groups = [_aria_guest_vm_groups(integration, endpoint) for endpoint in endpoints]
        vm_count = sum(len(group["vmNames"]) for endpoint_groups in groups for group in endpoint_groups)
        override = integration.get("enableGuestOsChecks") and integration.get("perApplianceShellCredentials") is True and vm_count > 1
        if override:
            overridden.add(index)
        if not integration.get("enableGuestOsChecks"):
            continue
        if any(len(endpoint_groups) > 1 for endpoint_groups in groups):
            split.add(index)
        for endpoint_index, endpoint in enumerate(endpoints):
            for group in groups[endpoint_index]:
                vcenter = group["vCenterFqdn"]
                for name in group["vmNames"]:
                    physical = (str(vcenter or "").rstrip(".").casefold(), name.casefold())
                    targets.setdefault(physical, []).append(index)
                    if override:
                        if not vcenter:
                            raise ValueError("Configure a vCenter for every appliance using separate shell passwords.")
                        expected.add((index, endpoint_index, integration.get("type"), endpoint.get("fqdn"), vcenter, name))
    for physical, owners in targets.items():
        if len(owners) > 1 and any(owner in overridden or owner in split for owner in owners):
            raise ValueError(f"Appliance VM names must be unique on each vCenter. {physical[1]} is listed more than once on {physical[0]}.")
    supplied = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        index = entry.get("integrationIndex")
        if entry.get("credentialType") != "vCenterRoot":
            continue
        if type(index) is not int:
            raise ValueError("Invalid appliance shell credential identity.")
        if "vmName" not in entry and index not in overridden:
            continue
        identity = (index, entry.get("endpointIndex"), entry.get("integrationType"), entry.get("endpointFqdn"), entry.get("vCenterFqdn"), entry.get("vmName"))
        if any(not isinstance(value, str) for value in identity[2:]) or type(index) is not int or type(identity[1]) is not int:
            raise ValueError("Invalid appliance shell credential identity. Re-enter the appliance passwords.")
        if identity not in expected or identity in supplied:
            raise ValueError("Unknown, stale, or duplicate appliance shell credential. Re-enter the appliance passwords.")
        password = entry.get("password")
        if not isinstance(password, str) or not password or "\x00" in password:
            raise ValueError("Enter a shell password for every configured appliance.")
        supplied.add(identity)
    if supplied != expected:
        raise ValueError("Enter a shell password for every configured appliance.")


def _resolve_aria_vcenter_credentials(environment: dict, aria_vcenter_credentials) -> list:
    """Scope browser-supplied passwords to vCenter logins and guest VMs in the saved environment."""
    _validate_aria_shell_overrides(environment, aria_vcenter_credentials)
    resolved = []
    integrations = environment.get("integrations") or []
    for entry in aria_vcenter_credentials if isinstance(aria_vcenter_credentials, list) else []:
        if not isinstance(entry, dict):
            continue
        password = str(entry.get("password", "") or "")
        credential_type = entry.get("credentialType")
        if not password or credential_type not in ("vCenterUser", "vCenterRoot"):
            continue
        integration_index = entry.get("integrationIndex")
        endpoint_index = entry.get("endpointIndex")
        if not isinstance(integration_index, int) or integration_index < 0 or integration_index >= len(integrations):
            continue
        integration = integrations[integration_index] or {}
        if not integration.get("enableGuestOsChecks"):
            continue
        endpoints = integration.get("endpoints") or []
        endpoint_in_range = isinstance(endpoint_index, int) and 0 <= endpoint_index < len(endpoints)
        if credential_type == "vCenterRoot" and any(endpoint.get("proxyVCenterGroups") for endpoint in endpoints):
            scoped_endpoints = [endpoints[endpoint_index]] if endpoint_in_range else endpoints
            guest_username = "support" if integration.get("type") == "AriaOpsForNetworks" else "root"
            for endpoint in scoped_endpoints:
                for group in _aria_guest_vm_groups(integration, endpoint):
                    names = group["vmNames"]
                    if "vmName" in entry:
                        if entry["vCenterFqdn"] != group["vCenterFqdn"] or entry["vmName"] not in names:
                            continue
                        names = [entry["vmName"]]
                    if group["vCenterFqdn"] and names:
                        resolved.append({"Fqdn": group["vCenterFqdn"], "Username": guest_username, "Password": password,
                                         "CredentialType": credential_type, "VmNames": names,
                                         **({"PerApplianceShell": True} if "vmName" in entry else {})})
            continue
        if credential_type == "vCenterUser" and "proxyVCenterGroupIndex" in entry:
            group_index = entry["proxyVCenterGroupIndex"]
            groups = (endpoints[endpoint_index].get("proxyVCenterGroups") or []) if endpoint_in_range else []
            if type(group_index) is not int or not 0 <= group_index < len(groups):
                raise ValueError("The proxy or collector vCenter assignment changed. Re-enter the vCenter password.")
            group = groups[group_index]
            if (entry.get("vCenterFqdn"), entry.get("vCenterUsername")) != (group["vCenterFqdn"], group["vCenterUsername"]):
                raise ValueError("The proxy or collector vCenter assignment changed. Re-enter the vCenter password.")
            resolved.append({"Fqdn": group["vCenterFqdn"], "Username": group["vCenterUsername"],
                             "Password": password, "CredentialType": credential_type})
            continue
        if integration.get("ariaVCenterSharedAcrossEndpoints", True):
            fqdn = integration.get("ariaVCenterFqdn")
            vcenter_username = integration.get("ariaVCenterUsername")
        else:
            if not endpoint_in_range:
                continue
            endpoint = endpoints[endpoint_index] or {}
            fqdn = endpoint.get("vCenterFqdn")
            vcenter_username = endpoint.get("vCenterUsername")
        if not fqdn:
            continue
        guest_username = "support" if integration.get("type") == "AriaOpsForNetworks" else "root"
        username = guest_username if credential_type == "vCenterRoot" else vcenter_username
        if not username:
            continue
        credential = {"Fqdn": fqdn, "Username": username, "Password": password, "CredentialType": credential_type}
        if credential_type == "vCenterRoot":
            scoped_endpoints = [endpoints[endpoint_index]] if endpoint_index is not None and endpoint_in_range else endpoints
            credential["VmNames"] = [entry["vmName"]] if "vmName" in entry else _endpoint_vm_names(scoped_endpoints, integration.get("type"))
            if "vmName" in entry:
                credential["PerApplianceShell"] = True
        resolved.append(credential)
    return _validate_aria_vcenter_credentials(environment, resolved)


def _validate_aria_vcenter_credentials(environment: dict, credentials: list) -> list:
    """Check coverage for split deployments and reuse a single login per vCenter."""
    integrations = [item for item in environment.get("integrations") or [] if item.get("enableGuestOsChecks")]
    endpoints = [(integration, endpoint) for integration in integrations for endpoint in integration.get("endpoints") or []]
    split_inventory = any(endpoint.get("proxyVCenterGroups") for _, endpoint in endpoints)
    source = (environment.get("endpoints") or {}).get("vcenter") or []
    if isinstance(source, list):
        source = source[0] if source else {}
    logins, guests, result = {}, set(), []
    for entry in credentials:
        server = entry["Fqdn"].rstrip(".").casefold()
        if entry["CredentialType"] == "vCenterUser":
            if (split_inventory and server == str(source.get("fqdn") or "").rstrip(".").casefold()
                    and entry["Username"].casefold() != str(source.get("username") or "").casefold()):
                raise ValueError(f"Use the configured source vCenter login for {server}.")
            if server in logins:
                previous = logins[server]
                if (entry["Username"].casefold(), entry["Password"]) != (previous["Username"].casefold(), previous["Password"]):
                    raise ValueError(f"Conflicting vCenter credentials for {server}. Use one vCenter login for its Aria VMs.")
                continue
            logins[server] = entry
        else:
            guests.update((server, name.casefold(), entry["Username"]) for name in entry.get("VmNames", []))
        result.append(entry)
    for integration, endpoint in endpoints:
        if not endpoint.get("proxyVCenterGroups"):
            continue
        account = "support" if integration.get("type") == "AriaOpsForNetworks" else "root"
        for group in _aria_guest_vm_groups(integration, endpoint):
            server = (group["vCenterFqdn"] or "").rstrip(".").casefold()
            if server != "@management-vcenter" and (server not in logins or
                    logins[server]["Username"].casefold() != str(group["vCenterUsername"] or "").casefold()):
                raise ValueError(f"Enter the configured vCenter login for {server or 'the default vCenter'}.")
            missing = [name for name in group["vmNames"] if (server, name.casefold(), account) not in guests]
            if missing:
                raise ValueError(f"Enter the {account} password for {', '.join(missing)} on {server}.")
    return result


_ARIA_COMPONENT_LABELS = {
    "AriaOperations": "Aria Operations",
    "AriaAutomation": "Aria Automation",
    "AriaOpsForLogs": "Aria Operations for Logs",
    "AriaOpsForNetworks": "Aria Operations for Networks",
    "Vidm": "VMware Identity Manager (vIDM)",
}


def _resolve_aria_guestos_endpoints(environment: dict) -> list:
    """Build the per-vCenter VM lists used to verify guest access before a scan."""
    resolved = []
    integrations = environment.get("integrations") or []
    for integration in integrations:
        if not isinstance(integration, dict) or not integration.get("enableGuestOsChecks"):
            continue
        for endpoint in integration.get("endpoints") or []:
            for group_index, group in enumerate(_aria_guest_vm_groups(integration, endpoint or {})):
                if group["vCenterFqdn"] and group["vmNames"]:
                    resolved.append({"VCenterFqdn": group["vCenterFqdn"], "VmNames": group["vmNames"],
                                     "Component": _ARIA_COMPONENT_LABELS.get(integration.get("type"), ""),
                                     **({"ExplicitProxyInventory": True} if group_index else {})})
    return resolved


def _execute_credential_check(base_directory, command, env, credential_input, attempt_id):
    env["VCF_UPGRADE_PRECHECK_CREDENTIAL_ATTEMPT_ID"] = attempt_id
    timeout = _get_credential_check_timeout_seconds(base_directory)
    if attempt_id:
        return _credential_attempts.run(base_directory, attempt_id, command, env=env, input=credential_input,
                                        timeout=timeout, **_NO_WINDOW_KWARGS)
    _reset_credential_progress(base_directory)
    return _run_powershell(command, env=env, input=credential_input, capture_output=True, text=True,
                           timeout=timeout, **_NO_WINDOW_KWARGS)


class VcfUpgradePrecheckRequestHandler(BaseHTTPRequestHandler):
    timeout = 30
    base_directory: Path = Path.home() / "VcfUpgradePrecheck"
    port: int = 8766
    auth_token: "str | None" = None
    container_listener: bool = False

    def log_message(self, format_str, *args):  # noqa: A002 - stdlib signature
        logger.debug("%s %s", self.command, urlparse(self.path).path)

    def send_response(self, code, message=None):
        self._response_status = int(code)
        super().send_response(code, message)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")

    def _send_json(self, status: HTTPStatus, payload) -> None:
        payload = _redact_response_errors(payload)
        if isinstance(payload, dict):
            run_id = payload.get("runId")
            if isinstance(run_id, str) and RUN_ID_PATTERN.fullmatch(run_id):
                self._event_run_id = run_id
        read_ms = self.__dict__.pop("_report_read_ms", None)
        encode_started = time.perf_counter()
        with tempfile.SpooledTemporaryFile(max_size=CHUNK_BYTES) as body:
            pending = []
            pending_size = 0
            for token in json.JSONEncoder().iterencode(payload):
                token_size = len(token)
                if pending_size + token_size > CHUNK_BYTES and pending:
                    body.write("".join(pending).encode("utf-8"))
                    pending = []
                    pending_size = 0
                if token_size > CHUNK_BYTES:
                    for offset in range(0, len(token), CHUNK_BYTES):
                        body.write(token[offset:offset + CHUNK_BYTES].encode("utf-8"))
                else:
                    pending.append(token)
                    pending_size += token_size
            if pending:
                body.write("".join(pending).encode("utf-8"))
            body_size = body.tell()
            encoded_at = time.perf_counter()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(body_size))
            self.end_headers()
            body.seek(0)
            while chunk := body.read(CHUNK_BYTES):
                self.wfile.write(chunk)
        sent_at = time.perf_counter()
        if body_size >= 1024 * 1024 or sent_at - encode_started >= 1:
            logger.info("VCF_PERF %s", json.dumps({
                "Stage": "json-response", "Pid": os.getpid(), "BodyBytes": body_size,
                "EncodeMs": round((encoded_at - encode_started) * 1000, 2),
                "WriteMs": round((sent_at - encoded_at) * 1000, 2),
                "ReadMs": read_ms,
                "ActiveThreads": threading.active_count(),
            }, separators=(",", ":")))

    def _send_html(self, status: HTTPStatus, content: bytes, *, script_nonce: str | None = None) -> None:
        if b'src="/ui/session-auth.js"' not in content:
            content = content.replace(b"<head>", b'<head><script src="/ui/session-auth.js"></script>', 1)
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        script_source = "'self'" if script_nonce is None else f"'self' 'nonce-{script_nonce}'"
        self.send_header(
            "Content-Security-Policy",
            f"frame-ancestors 'none'; base-uri 'none'; object-src 'none'; script-src {script_source}; script-src-attr 'none'",
        )
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _send_js(self, status: HTTPStatus, content: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _resolve_findings_dir_for_request(self, environment_id):
        """Resolves the Findings/ directory scoped to an optional ?environmentId= query param.

        Returns (findings_dir, already_sent) - mirrors _read_json_body's "response already sent"
        convention so callers can `if already_sent: return` without duplicating the invalid-id /
        unknown-id checks that were previously copy-pasted across /api/runs/latest, /api/runs/<id>,
        and /api/export/logbundle. When environment_id is falsy, returns the root Findings/
        directory unscoped (already_sent=False, matching every one of those routes' original
        behavior when no environmentId was supplied).
        """
        findings_dir = _findings_dir(self.base_directory)
        if not environment_id:
            return findings_dir, False
        if not ENVIRONMENT_ID_PATTERN.match(environment_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid environment id"})
            return None, True
        slug = _findings_slug_for_environment_id(self.base_directory, environment_id)
        if not slug:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"No environment found with id {environment_id!r}"})
            return None, True
        return findings_dir / slug, False

    def _same_origin(self) -> bool:
        """Require a loopback Host and reject foreign Origins, including rebinding hosts."""
        allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        host = self.headers.get("Host", "")
        if host not in allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        if origin is not None:
            origin_host = urlparse(origin).netloc
            if urlparse(origin).scheme != "http" or origin_host != host:
                return False
        return True

    def _reject_cross_origin(self) -> bool:
        """Send 403 for a rejected Host/Origin and return whether the request was rejected."""
        if self._same_origin():
            return False
        self._send_json(HTTPStatus.FORBIDDEN, {"error": "Origin/Host mismatch"})
        return True

    def _authenticate(self):
        """Return (authenticated, candidate_token, came_from_cookie) for this request."""
        candidate, from_cookie = session_auth.request_credentials(self.headers, self.port)
        return session_auth.tokens_match(self.auth_token, candidate), candidate, from_cookie

    def _send_unauthorized(self, candidate, from_cookie: bool) -> None:
        code, message = session_auth.rejection(candidate, from_cookie, container=self.container_listener)
        if not (self.command == "GET" and urlparse(self.path).path == "/"):
            _telemetry_server_error("auth_failure")
        allowed, previous_count = self.server.rejection_budget.reject()
        if previous_count is not None:
            logger.warning("Rejected local API authentication: %s; previous interval count=%d", code, previous_count)
            try:
                record_event(self.base_directory, "authentication", "local-api", "rejected", self._request_id,
                             reason=code, previousIntervalCount=previous_count)
            except OSError:
                logger.error("Authentication rejection summary could not be persisted")
        status = HTTPStatus.UNAUTHORIZED if allowed else HTTPStatus.TOO_MANY_REQUESTS
        if self.command == "GET" and "text/html" in self.headers.get("Accept", ""):
            self._send_html(status, session_auth.rejection_page(message, container=self.container_listener))
            return
        self._send_json(status, {"error": message, "code": code})

    def _handle_session_exchange(self, parsed) -> bool:
        """Trade a valid ?token= for origin-scoped browser storage; return whether handled."""
        if parsed.path != "/":
            return False
        supplied = parse_qs(parsed.query).get(session_auth.EXCHANGE_PARAMETER)
        if not supplied:
            return False
        if not session_auth.tokens_match(self.auth_token, supplied[0]):
            self._send_unauthorized(supplied[0], False)
            return True
        self._get_index(parsed, sign_in_token=self.auth_token)
        return True

    def _reject_unauthorized(self) -> bool:
        """Send 403 for a bad Host/Origin or 401 for a missing/invalid session token; True if rejected."""
        if self._reject_cross_origin():
            return True
        authenticated, candidate, from_cookie = self._authenticate()
        if authenticated:
            return False
        self._send_unauthorized(candidate, from_cookie)
        return True

    def _caller_identity(self) -> str:
        authenticated, _candidate, _from_cookie = self._authenticate()
        return session_auth.CALLER_IDENTITY if authenticated else "not-authenticated"

    def _run_safely(self, dispatch) -> None:
        """Runs a do_GET/do_POST/do_PUT/do_DELETE dispatch method, turning any unexpected
        exception into a 500 JSON response instead of letting it propagate out of the method.
        An uncaught exception there gets logged by ThreadingHTTPServer's default error handler
        but never sends any HTTP response at all - the browser's fetch() then sees the
        connection drop and reports a bare "Failed to fetch"/"NetworkError" with no indication
        of what actually went wrong server-side. Every route below already returns a proper
        error response for the failure modes it anticipates; this is the backstop for the ones
        it doesn't."""
        path = urlparse(self.path).path
        authenticated = self._same_origin() and self._authenticate()[0]
        auditable = authenticated and (self.command in ("POST", "PUT", "DELETE") or path == "/api/export/logbundle")
        self._request_id = os.urandom(16).hex()
        self._response_status = 500
        request_started = time.monotonic()
        if auditable:
            try:
                record_event(self.base_directory, self.command, path, "requested", self._request_id,
                             callerIdentity=self._caller_identity())
            except OSError:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Cannot record the security event; request refused"})
                return
        bounded = path.startswith("/api/runs/") or path in ("/api/run/status", "/api/export/logbundle", "/api/environments")
        acquired = not bounded or _report_request_gate.acquire(blocking=False)
        try:
            if not acquired:
                self.send_response(HTTPStatus.TOO_MANY_REQUESTS)
                self.send_header("Retry-After", "2")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            dispatch()
        except ResourceLimitError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
        except Exception as exc:
            logger.exception("Unhandled error handling %s %s", self.command, path)
            _telemetry_server_error("unhandled_exception")
            try:
                log_file = _active_server_log_path(self.base_directory)
                error_msg = f"Internal server error: {exc}. Check the server log at: {log_file}"
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": error_msg})
            except Exception:
                pass
        finally:
            if bounded and acquired:
                _report_request_gate.release()
            elapsed = time.monotonic() - request_started
            if elapsed >= 5:
                logger.warning("Slow HTTP request: %s %s status=%s elapsed=%.1fs request=%s",
                               self.command, path, self._response_status, elapsed, self._request_id)
            if auditable:
                try:
                    record_event(self.base_directory, self.command, path,
                                 "completed" if self._response_status < 400 else "rejected-or-failed",
                                 self._request_id, status=self._response_status, runId=getattr(self, "_event_run_id", None),
                                 callerIdentity=self._caller_identity())
                except OSError:
                    logger.error("Security outcome event could not be persisted; independent review required (request %s)", self._request_id)

    def do_GET(self):  # noqa: N802 - stdlib method name
        self._run_safely(self._dispatch_get)

    # Exact-path GET routes, keyed by path -> handler method name (looked up via getattr, so
    # method definition order below doesn't matter). Replaces the long if/elif chain this used
    # to be - one more branch no longer means one more `if path == "...": ... return` to read
    # past to find the one you actually want. Each handler takes the already-parsed
    # urllib.parse.ParseResult for the request.
    _GET_ROUTES = {
        "/": "_get_index",
        "/index.html": "_get_index",
        "/docs": "_get_docs",
        "/docs/checks": "_get_check_reference",
        "/docs/developer": "_get_developer_docs",
        "/docs/developer/examples": "_get_developer_examples",
        "/docs/developer/schema": "_get_developer_schema",
        "/api/runs": "_get_runs_list",
        "/api/runs/latest": "_get_runs_latest",
        "/api/runs/delta": "_get_runs_delta",
        "/api/settings": "_get_settings",
        "/api/version": "_get_version",
        "/api/checks": "_get_checks",
        "/api/extensions/test-targets": "_get_extension_test_targets",
        "/api/extensions/builder/availability": "_get_extension_builder_availability",
        "/api/extensions/test-output": "_get_extension_test_output",
        "/api/sizing/options": "_get_sizing_options",
        "/api/run/status": "_get_run_status",
        "/api/run/log": "_get_run_log",
        "/api/validate-credentials/log": "_get_validate_credentials_log",
        "/api/validate-credentials/progress": "_get_validate_credentials_progress",
        "/api/export/logbundle": "_get_logbundle_export",
        "/api/environments": "_get_environments_list",
        "/api/discovered-domains": "_get_discovered_domains",
        "/api/environment-types": "_get_environment_types",
        "/api/vcf-destination-releases": "_get_vcf_destination_releases",
        "/api/vmware-tools-floor-options": "_get_vmware_tools_floor_options",
        "/api/powercli-tls-status": "_get_powercli_tls_status",
        "/api/vsan-hcl-update": "_get_vsan_hcl_update",
        "/api/interop-update": "_get_interop_update",
        **{path: "_get_ui_asset" for path in _UI_ASSET_FILES},
    }

    # Parameterized GET routes tried, in order, only after _GET_ROUTES has no exact match.
    _GET_PARAM_ROUTES = (
        (re.compile(r"^/api/runs/([0-9A-Za-z_-]+)$"), "_get_run_by_id"),
        (ENVIRONMENT_NOTES_ROUTE_PATTERN, "_get_environment_notes"),
    )

    def _dispatch_get(self):
        if self._reject_cross_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/ui/session-auth.js":
            self._get_ui_asset(parsed)
            return
        if self._handle_session_exchange(parsed):
            return
        if path in _UI_ASSET_FILES:
            self._get_ui_asset(parsed)
            return
        if re.fullmatch(r"/api/export/reports/[0-9a-f]{32}", path):
            self._report_export_response(parsed)
            return
        if self._reject_unauthorized():
            return

        handler_name = self._GET_ROUTES.get(path)
        if handler_name:
            getattr(self, handler_name)(parsed)
            return

        for pattern, handler_name in self._GET_PARAM_ROUTES:
            match = pattern.match(path)
            if match:
                getattr(self, handler_name)(parsed, *match.groups())
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _report_export_response(self, parsed):
        try:
            self._handle_report_export(parsed)
        except ValueError as exc:
            self.close_connection = True
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _handle_report_export(self, parsed):
        token = parsed.path.rsplit("/", 1)[-1]
        if self.command == "POST" and parsed.path == "/api/export/reports":
            body, failed = self._read_json_body()
            if failed:
                return
            if body != {}:
                raise ValueError("Report export creation requires an empty object")
            self._send_json(HTTPStatus.OK, {"token": _report_exports.start(self.base_directory)})
        elif self.command == "POST":
            length = int(self.headers.get("Content-Length", "-1"))
            name = parse_qs(parsed.query).get("name", [""])[0]
            _report_exports.append(token, self.base_directory, name, self.rfile, length)
            self._send_json(HTTPStatus.OK, {"stored": True})
        elif self.command == "DELETE":
            _report_exports.cancel(token, self.base_directory)
            self._send_json(HTTPStatus.OK, {"cancelled": True})
        else:
            name = parse_qs(parsed.query).get("filename", ["vcf-upgrade-precheck-reports.zip"])[0]
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,180}\.zip", name):
                raise ValueError("Invalid report download filename")
            archive = _report_exports.finish(token, self.base_directory)
            try:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/zip")
                header_name = name.replace("\n", "").replace("\r", "")
                self.send_header("Content-Disposition", f'attachment; filename="{header_name}"')
                self.send_header("Content-Length", str(os.fstat(archive.fileno()).st_size))
                self.end_headers()
                while chunk := archive.read(CHUNK_BYTES):
                    self.wfile.write(chunk)
            finally:
                _report_exports.cancel(token, self.base_directory, claimed=True)

    def _get_index(self, parsed, *, sign_in_token: str | None = None) -> None:
        if not UI_FILE.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI file not found"})
            return
        content = UI_FILE.read_bytes()
        nonce = None
        if sign_in_token is not None:
            nonce = session_auth.generate_token()
            bootstrap = session_auth.exchange_script(sign_in_token, nonce=nonce)
            content = content.replace(b"<head>", b"<head>" + bootstrap, 1)
        self._send_html(HTTPStatus.OK, content, script_nonce=nonce)

    def _get_docs(self, parsed) -> None:
        self._send_docs_html("README.html")

    def _get_check_reference(self, parsed) -> None:
        self._send_docs_html("CheckReference.html")

    def _get_developer_docs(self, parsed) -> None:
        self._send_docs_html("PartnerCheckAuthoring.html")

    def _get_developer_examples(self, parsed) -> None:
        self._send_docs_html("PartnerCheckExamples.html")

    def _send_docs_html(self, filename: str) -> None:
        document = _docs_dir(self.base_directory) / filename
        if not document.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Documentation not found"})
            return
        self._send_html(HTTPStatus.OK, document.read_bytes())

    def _get_developer_schema(self, parsed) -> None:
        schema = self.base_directory / "Data" / "ExtensionManifest.schema.json"
        if not schema.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Documentation not found"})
            return
        self._send_json(HTTPStatus.OK, json.loads(schema.read_text(encoding="utf-8")))

    def _get_ui_asset(self, parsed) -> None:
        asset_file = _UI_ASSET_FILES.get(parsed.path)
        if asset_file is None or not asset_file.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI asset not found"})
            return
        self._send_js(HTTPStatus.OK, asset_file.read_bytes())

    def _get_runs_list(self, parsed) -> None:
        findings_dir = _findings_dir(self.base_directory)
        run_ids = [run_id for run_id in _report_run_ids(findings_dir) if RUN_ID_PATTERN.fullmatch(run_id)]
        self._send_json(HTTPStatus.OK, {"runs": run_ids})

    def _get_runs_latest(self, parsed) -> None:
        environment_id = parse_qs(parsed.query).get("environmentId", [None])[0]
        findings_dir, already_sent = self._resolve_findings_dir_for_request(environment_id)
        if already_sent:
            return
        read_started = time.perf_counter()
        payload = _run_queue.live_domain_report(self.base_directory, findings_dir)
        self._report_read_ms = round((time.perf_counter() - read_started) * 1000, 2)
        if payload is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "No runs found yet"})
            return
        rerun_metadata = {"skippedHostCheckIds": _skipped_host_check_ids(payload)}
        try:
            rerun_metadata["issueCheckIds"] = _rerun_eligible_check_ids(payload)
        except ValueError:
            pass
        self._send_json(HTTPStatus.OK, {**payload, **rerun_metadata})

    def _get_runs_delta(self, parsed) -> None:
        environment_id = parse_qs(parsed.query).get("environmentId", [None])[0]
        findings_dir, already_sent = self._resolve_findings_dir_for_request(environment_id)
        if already_sent:
            return
        requested_run = parse_qs(parsed.query).get("runId", [None])[0]
        current, previous = _report_comparison_pair(
            findings_dir, _compact_delta_report(_run_queue.live_domain_report(self.base_directory, findings_dir)), requested_run)
        if current is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "No runs found yet"})
            return
        if previous is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "No previous run to compare with"})
            return
        self._send_json(HTTPStatus.OK, {"runId": current.get("runId"), **_compute_run_delta(current, previous)})

    def _get_settings(self, parsed) -> None:
        payload = _load_settings(self.base_directory)
        vm_hardware_catalog = _vm_hardware_catalog()
        default_check_ids = _current_check_ids(payload.get("DefaultCheckIds"))
        if default_check_ids is not None:
            logger.info("Loading UI with a customized default health check selection (%d checks saved).", len(default_check_ids))
        datastore_free_thresholds = _get_datastore_free_thresholds(self.base_directory, settings=payload)
        memory_warning_percent, memory_critical_percent = _get_memory_threshold_percents(self.base_directory, settings=payload)
        license_warning_percent, license_critical_percent = _get_license_utilization_thresholds(self.base_directory, settings=payload)
        snapshot_thresholds = _get_snapshot_thresholds(self.base_directory, settings=payload)
        self._send_json(
            HTTPStatus.OK,
            {
                "settingsRevision": _settings_revision(payload),
                "fqdn": payload.get("SddcManagerFqdn"),
                "username": payload.get("SddcManagerUser"),
                "baseDirectory": str(self.base_directory),
                "theme": payload.get("Theme") or "light",
                "logViewLevel": payload.get("LogViewLevel") or "INFO",
                "reportExportNotes": payload.get("ReportExportNotes", "all"),
                "tcpTimeoutSeconds": payload.get("TcpTimeoutSeconds") or 30,
                "vcfDestinationRelease": payload.get("VcfDestinationRelease") or "",
                "healthSummaryMaxPollAttempts": _get_health_summary_max_poll_attempts(self.base_directory, settings=payload),
                "preUpgradeCheckSetMaxPollAttempts": _get_pre_upgrade_check_set_max_poll_attempts(self.base_directory, settings=payload),
                "vsanHclMaxConcurrentHosts": _get_vsan_hcl_max_concurrent_hosts(self.base_directory, settings=payload),
                "vmHardwareCompatibility": vm_hardware_catalog,
                "vmHardwareMinimumVersion": _vm_hardware_minimum(payload, vm_hardware_catalog) if vm_hardware_catalog else None,
                "vmwareToolsMinimumVersions": _vmware_tools_minimum_versions(payload.get("VmwareToolsMinimumVersions")),
                "warnOnE1000Adapters": payload.get("WarnOnE1000Adapters") is True,
                **_get_hardware_collection_settings(self.base_directory, settings=payload),
                "scanMemoryLimitMiB": _get_scan_memory_limit_mib(self.base_directory, settings=payload),
                "scanMemoryAutomatic": _get_scan_memory_automatic(self.base_directory, settings=payload),
                "vsanHclAutoCheckForUpdates": _get_vsan_hcl_auto_check_for_updates(self.base_directory, settings=payload),
                **_telemetry_settings_view(self.base_directory, settings=payload),
                "ariaOpsAlertLookbackDays": _get_aria_ops_alert_lookback_days(self.base_directory, settings=payload),
                **{
                    json_key: _get_expiration_warning_threshold_days(self.base_directory, settings_key, settings=payload)
                    for json_key, settings_key in EXPIRATION_WARNING_THRESHOLD_SETTINGS
                },
                **datastore_free_thresholds,
                "vmfsMinimumVersion": _vmfs_minimum_version(payload),
                "memoryWarningThresholdPercent": memory_warning_percent,
                "memoryCriticalThresholdPercent": memory_critical_percent,
                "licenseUtilizationWarningPercent": license_warning_percent,
                "licenseUtilizationCriticalPercent": license_critical_percent,
                **snapshot_thresholds,
                "credentialCheckTimeoutSeconds": _get_credential_check_timeout_seconds(self.base_directory, settings=payload),
                "skipAllChecks": _get_skip_all_checks(self.base_directory, settings=payload),
                "sizingEstimatorEnabled": _sizing_estimator_enabled(),
                "defaultCheckIds": default_check_ids,
                "defaultAreaIds": payload.get("DefaultAreaIds"),
                "defaultCheckCatalogIds": _current_check_ids(payload.get("DefaultCheckCatalogIds")),
            },
        )

    def _get_vcf_destination_releases(self, parsed) -> None:
        versions = _fetch_vcf_destination_release_options(
            self.base_directory, _module_version(), _shipped_interop_version(),
        )
        families = _families_from_versions(versions) if versions is not None else []
        self._send_json(
            HTTPStatus.OK,
            {"available": versions is not None, "versions": ["latest"] + families},
        )

    def _vmware_tools_floor_options(self, destination: str) -> dict:
        return _vmware_tools_floor_options(
            self.base_directory, destination, _module_version(), _shipped_interop_version(),
        )

    def _get_vmware_tools_floor_options(self, parsed) -> None:
        destination = parse_qs(parsed.query).get("destination", [None])[0]
        if destination is None:
            destination = _get_vcf_destination_release(self.base_directory)
        elif destination != "latest" and not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){2,3}", destination):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Choose a valid VCF target release."})
            return
        self._send_json(HTTPStatus.OK, self._vmware_tools_floor_options(destination))

    def _validate_vmware_tools_floors(self, floors, existing: dict, destination: str) -> str:
        if not isinstance(floors, dict) or floors != _vmware_tools_minimum_versions(floors):
            return "Choose a VMware Tools minimum from its own release family."
        saved = _vmware_tools_minimum_versions(existing.get("VmwareToolsMinimumVersions"))
        changed = {version for family, version in floors.items() if version != saved.get(family)}
        if changed:
            options = {entry["version"] for entry in self._vmware_tools_floor_options(destination)["versions"]}
            if changed - options:
                return "Choose VMware Tools minimum versions that are compatible with both destinations."
        return ""

    def _get_vsan_hcl_update(self, parsed) -> None:
        self._send_json(
            HTTPStatus.OK,
            {
                "enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory),
                **_get_vsan_hcl_update_state(self.base_directory, _MODULE_PSD1.parent),
            },
        )

    def _interop_update_payload(self) -> dict:
        return {
            "enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory),
            "shippedVersion": _shipped_interop_version(),
            "updatesPageUrl": _interop_updates_page_url(None, _get_interop_update_base_url_setting(self.base_directory)),
            **interop_status_snapshot(self.base_directory),
        }

    def _get_interop_update(self, parsed) -> None:
        self._send_json(HTTPStatus.OK, self._interop_update_payload())

    def _handle_interop_update_probe(self, apply: bool) -> None:
        if not _get_vsan_hcl_auto_check_for_updates(self.base_directory):
            self._send_json(HTTPStatus.CONFLICT, {"error": "Automatic update checks are turned off."})
            return
        state = _run_interop_probe(self.base_directory, apply)
        failed = apply and state.get("status") == "error"
        payload = self._interop_update_payload()
        if failed:
            payload["detail"] = state.get("detail")
        self._send_json(HTTPStatus.BAD_GATEWAY if failed else HTTPStatus.OK, payload)

    def _handle_interop_update_revert(self, body: dict) -> None:
        if not isinstance(body, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "The revert request must be a JSON object."})
            return
        expected = body.get("expectedInstalledVersion")
        revision = body.get("expectedInstalledRevision")
        if "expectedInstalledVersion" in body and (not isinstance(expected, str) or not expected):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid installed interoperability data version."})
            return
        if "expectedInstalledRevision" in body and (not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{32}", revision)):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid installed interoperability data revision."})
            return
        expected = expected or _installed_interop_version(self.base_directory)
        if expected is None:
            self._send_json(HTTPStatus.CONFLICT, {"error": "No downloaded interoperability data is installed."})
            return
        try:
            _revert_interop_bundle(self.base_directory, expected_version=expected, expected_revision=revision)
        except BundleChangedError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, {"reverted": True, **self._interop_update_payload()})

    def _handle_data_side_load(self, interop_only: bool = False) -> None:
        expected_sha256 = self.headers.get("X-Interop-SHA256")
        interop_only = interop_only or expected_sha256 is not None
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0
        if content_length <= 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No file was uploaded."})
            return
        limit = INTEROP_MAX_ZIP_BYTES if interop_only else max(INTEROP_MAX_ZIP_BYTES, VSAN_HCL_SIDE_LOAD_MAX_BYTES)
        if content_length > limit:
            self.close_connection = True
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "The file is too large to be an update file."})
            return
        source = self.rfile
        signature = None
        if not interop_only:
            signature = source.read(min(len(_INTEROP_ZIP_SIGNATURE), content_length))
            source = _PrefixedReader(signature, source)
        if interop_only or signature == _INTEROP_ZIP_SIGNATURE:
            kind = "interop"
            succeeded, message = _side_load_interop_bundle(
                self.base_directory, source, content_length, _module_version(), _shipped_interop_version(),
                expected_sha256=expected_sha256 or "",
            )
            if not succeeded:
                self.close_connection = True
        else:
            kind = "vsanHcl"
            succeeded, message = _store_side_loaded_vsan_hcl_feed(
                self.base_directory, _MODULE_PSD1.parent, source, content_length,
            )
        status = HTTPStatus.OK if succeeded else HTTPStatus.BAD_REQUEST
        self._send_json(status, {
            "updated": succeeded, "kind": kind, "message": message,
            "interop": self._interop_update_payload(),
            "vsanHcl": {"enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory), **_get_vsan_hcl_update_state()},
        })

    def _handle_vsan_hcl_update_check(self) -> None:
        if not _get_vsan_hcl_auto_check_for_updates(self.base_directory):
            self._send_json(HTTPStatus.CONFLICT, {"error": "Automatic vSAN HCL update checks are turned off."})
            return
        state = _check_vsan_hcl_feed_for_update(self.base_directory, _MODULE_PSD1.parent)
        self._send_json(HTTPStatus.OK, {"enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory), **state})

    def _handle_vsan_hcl_update_apply(self) -> None:
        if not _get_vsan_hcl_auto_check_for_updates(self.base_directory):
            self._send_json(HTTPStatus.CONFLICT, {"error": "Automatic vSAN HCL update checks are turned off."})
            return
        updated, message = _download_vsan_hcl_feed(self.base_directory, _MODULE_PSD1.parent)
        status = HTTPStatus.BAD_GATEWAY if updated is False else HTTPStatus.OK
        self._send_json(status, {
            "updated": updated is True, "message": message,
            "enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory), **_get_vsan_hcl_update_state(),
        })

    def _handle_vsan_hcl_side_load(self) -> None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0
        if content_length <= 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No file was uploaded."})
            return
        if content_length > VSAN_HCL_SIDE_LOAD_MAX_BYTES:
            self.close_connection = True
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "The file is too large to be a vSAN HCL feed."})
            return
        succeeded, message = _store_side_loaded_vsan_hcl_feed(
            self.base_directory, _MODULE_PSD1.parent, self.rfile, content_length,
        )
        status = HTTPStatus.OK if succeeded else HTTPStatus.BAD_REQUEST
        self._send_json(status, {"updated": succeeded, "message": message, "enabled": _get_vsan_hcl_auto_check_for_updates(self.base_directory), **_get_vsan_hcl_update_state()})

    def _get_powercli_tls_status(self, parsed) -> None:
        """Reports the insecure-TLS decision this server pinned at startup from PowerCLI's
        InvalidCertificateAction (see Resolve-VcfUpgradePrecheckAllowInsecureTls in Private/Settings.ps1).
        Every check run uses that pinned value, so this reads it from memory rather than
        spawning a pwsh process that would load PowerCLI and report an unrelated session."""
        pinned = _ALLOW_INSECURE_TLS.lower()
        allow_insecure_tls = {"true": True, "false": False}.get(pinned)
        self._send_json(HTTPStatus.OK, {"allowInsecureTls": allow_insecure_tls})

    def _get_version(self, parsed) -> None:
        server_script = Path(__file__).resolve()
        self._send_json(
            HTTPStatus.OK,
            {
                "version": _module_version(),
                "serverScriptModifiedAt": datetime.fromtimestamp(
                    server_script.stat().st_mtime
                ).isoformat(timespec="seconds"),
            },
        )

    def _get_checks(self, parsed) -> None:
        catalog = _load_check_catalog(self.base_directory)
        descriptions = _load_check_descriptions(self.base_directory)
        areas = _checks_by_area(catalog, descriptions)
        extensions = {"settings": {"status": "Valid", "issues": []}, "validPackages": [], "diagnostics": []}
        validator_error = None
        try:
            extensions = validate_extensions(self.base_directory, "Discover")
        except ExtensionValidatorError as exc:
            validator_error = str(exc)
            logger.warning("Partner extension discovery unavailable: %s", exc)
        credential_catalog = _partner_credential_catalog(extensions["validPackages"])
        if extensions["validPackages"]:
            areas["Custom"] = [
                {
                    "id": package["id"],
                    "displayName": package["displayName"],
                    "blocking": package["blocking"],
                    "description": package["validationCriteria"],
                    "subArea": None,
                    "supportedEnvironmentTypes": package["supportedEnvironmentTypes"],
                    "domainIndependentEnvironmentTypes": [
                        mode for mode in package["supportedEnvironmentTypes"]
                        if mode == "vSphere" or (mode == "VCF9" and package["targetType"] in VCF9_MANAGEMENT_PARTNER_TARGETS)
                    ],
                    "vcf9CredentialRoles": {
                        "VCF9": list(vcf9_check_credential_roles(
                            package["id"], VCF9_MANAGEMENT_PARTNER_TARGETS.get(package["targetType"], "manager"),
                        ))
                    } if "VCF9" in package["supportedEnvironmentTypes"] else {},
                    "requiresEndpoints": [],
                    **legacy_credential_metadata(package["id"], credential_catalog.get(package["id"], {})),
                    "executionAvailable": extensions.get("trust", {}).get("enabled") is True and _partner_adapter_available(package),
                    "parameters": package.get("parameters", []),
                    "parameterValues": package.get("parameterValues", {}),
                }
                for package in extensions["validPackages"]
            ]
        response = {
            "areas": areas,
            "rootCredentialCheckIds": _root_credential_check_ids({**catalog, **credential_catalog}),
            "sddcManagerRootCredentialCheckIds": _root_credential_check_ids({**catalog, **credential_catalog}, sddc_manager_only=True),
            "extensionSettings": extensions["settings"],
            "extensionTrust": extensions.get("trust", {}),
            "extensionDiagnostics": extensions["diagnostics"],
            "extensionEnabledCheckIds": self._extension_enabled_ids(extensions) if validator_error is None else [],
        }
        if extensions["settings"]["status"] == "Valid" and validator_error is None:
            try:
                response["extensionRoot"] = str(extension_root(self.base_directory))
            except (OSError, ValueError, ExtensionPackageConfigurationError):
                pass
            response["extensionPackagePaths"] = sorted({
                package["packagePath"] for package in extensions["validPackages"]
            } | {
                diagnostic["packagePath"] for diagnostic in extensions["diagnostics"]
                if diagnostic.get("packagePath")
            })
        if validator_error:
            response["extensionValidatorError"] = validator_error
        self._send_json(HTTPStatus.OK, response)

    def _get_extension_builder_availability(self, parsed) -> None:
        enabled = os.environ.get("VCF_UPGRADE_PRECHECK_ENABLE_EXTENSION_BUILDER", "").lower() == "true"
        self._send_json(HTTPStatus.OK, {"enabled": enabled})

    def _get_extension_test_targets(self, parsed) -> None:
        query = parse_qs(parsed.query)
        package_path = query.get("packagePath", [""])[0]
        if not package_path or package_path in (".", "..") or any(char in package_path for char in ("/", "\\", ":")):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "packagePath must name one package directory."})
            return
        try:
            validation = validate_extensions(self.base_directory, "ValidatePackage", packagePath=package_path)
        except ExtensionValidatorError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        if validation["settings"]["status"] != "Valid" or validation["diagnostics"] or len(validation["validPackages"]) != 1:
            self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Validate the package before selecting a test endpoint."})
            return
        descriptor = validation["validPackages"][0]
        environments = _load_environments(self.base_directory)
        targets = [
            {"environmentId": environment["id"], "environmentName": environment["name"], **target}
            for environment in environments
            if environment.get("environmentType", "VCF5") in descriptor["supportedEnvironmentTypes"]
            for target in _extension_test_targets(environment, descriptor["targetType"], self.base_directory)
        ]
        self._send_json(HTTPStatus.OK, {"targets": targets})

    def _get_extension_test_output(self, parsed) -> None:
        run_id = parse_qs(parsed.query).get("runId", [""])[0]
        if not re.fullmatch(r"[0-9a-f]{12}", run_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "runId is invalid."})
            return
        records = _run_queue.test_output(run_id)
        if records is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Test output is unavailable for this run."})
            return
        self._send_json(HTTPStatus.OK, {"runId": run_id, "records": records})

    def _extension_enabled_ids(self, validation: dict) -> list[str]:
        if validation["settings"]["status"] != "Valid":
            return []
        try:
            settings = _load_json_file(_config_dir(self.base_directory) / "extensions.json") or {}
        except (OSError, ValueError):
            return []
        return settings.get("enabledCheckIds", [])

    def _get_sizing_options(self, parsed) -> None:
        reference_data = _load_sizing_reference_data(self.base_directory)
        treatment_data = _load_sizing_treatment_data(self.base_directory)
        self._send_json(
            HTTPStatus.OK,
            {
                "components": treatment_data.get("components", {}),
                "reference": reference_data,
                "vcenterSizeThresholds": treatment_data.get("vcenterSizeThresholds", {}),
            },
        )

    def _get_run_status(self, parsed) -> None:
        _run_queue.is_active(self.base_directory)
        self._send_json(HTTPStatus.OK, _run_queue.snapshot(self.base_directory))

    def _get_run_log(self, parsed) -> None:
        query = parse_qs(parsed.query)
        try:
            since = int(query.get("since", ["0"])[0])
        except ValueError:
            since = 0
        self._send_json(HTTPStatus.OK, _tail_launcher_log(self.base_directory, since))

    def _get_validate_credentials_log(self, parsed) -> None:
        query = parse_qs(parsed.query)
        try:
            since = int(query.get("since", ["0"])[0])
        except ValueError:
            since = 0
        attempt_id = query.get("attemptId", [None])[0]
        if attempt_id is None:
            self._send_json(HTTPStatus.OK, _tail_credential_log(self.base_directory, since))
            return
        if not CREDENTIAL_ATTEMPT_ID.fullmatch(attempt_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Credential Check attempt ID."})
            return
        directory = _credential_attempts.output_directory(self.base_directory, attempt_id)
        log = next(directory.glob("VcfUpgradePrecheckEngine-*.log"), None) if directory is not None else None
        try:
            payload = _tail_log_file(log, since) if log is not None else {"text": "", "offset": 0}
        except FileNotFoundError:
            payload = {"text": "", "offset": 0}
        self._send_json(HTTPStatus.OK, payload)

    def _get_validate_credentials_progress(self, parsed) -> None:
        attempt_id = parse_qs(parsed.query).get("attemptId", [None])[0]
        if attempt_id is None:
            self._send_json(HTTPStatus.OK, _read_credential_progress(self.base_directory))
            return
        if not CREDENTIAL_ATTEMPT_ID.fullmatch(attempt_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Credential Check attempt ID."})
            return
        directory = _credential_attempts.output_directory(self.base_directory, attempt_id)
        payload = _read_credential_progress(directory) if directory is not None else {"phases": []}
        self._send_json(HTTPStatus.OK, {**payload, "attemptId": attempt_id})

    def _get_logbundle_export(self, parsed) -> None:
        # Format-only validation, not _resolve_findings_dir_for_request: an unknown (but
        # well-formed) environment id here falls through to _list_findings_files returning no
        # files, which the "no logs or findings" 404 below already covers - no separate
        # "unknown environment" 404 needed for a bundle export.
        environment_id = parse_qs(parsed.query).get("environmentId", [None])[0]
        if environment_id and not ENVIRONMENT_ID_PATTERN.match(environment_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid environment id"})
            return
        scrub_value = parse_qs(parsed.query).get("scrub", ["1"])[0].lower()
        if scrub_value not in ("0", "1", "false", "true"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "scrub must be 0, 1, false or true"})
            return
        scrub = scrub_value in ("1", "true")
        try:
            disclosure_id = _disclosure_approvals.consume(self.base_directory, self.headers.get("X-VcfUpgradePrecheck-Export-Approval", ""), environment_id, scrub)
        except ValueError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        log_files = _list_log_files(self.base_directory)
        findings_files = _list_findings_files(self.base_directory, environment_id)
        extension_files = list_extension_export_files(self.base_directory)
        if not log_files and not findings_files:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "No logs or findings found to bundle."})
            return
        findings_root = _findings_dir(self.base_directory)
        # Pooled across every known environment (not just environment_id) since Logs/ is shared -
        # an unrelated environment's FQDN/username can still appear in a log line from a prior run.
        environments = _load_environments(self.base_directory) if scrub else []
        identifier_map = build_identifier_map(environments) if scrub else {}
        check_target_types = build_check_target_types(_load_check_catalog(self.base_directory)) if scrub else {}
        # Domain suffixes cover per-domain vCenter/NSX/host FQDNs discovered at check run-time -
        # never persisted to environments.json, so identifier_map's literal pass never learns them.
        domain_suffixes = build_domain_suffixes(environments) if scrub else set()
        export_files = log_files + findings_files + extension_files
        discovered_types, original_addresses = discover_export_metadata(_iter_export_texts(export_files), domain_suffixes, check_target_types) if scrub else ({}, set())
        try:
            ipv4_map = build_ipv4_map((), originals=original_addresses) if scrub else {}
            del original_addresses
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        irreversible_redactions = set()
        scrub_options = dict(identifier_map=identifier_map, domain_suffixes=domain_suffixes,
                             discovered_types=discovered_types, ipv4_map=ipv4_map,
                             check_target_types=check_target_types, irreversible_redactions=irreversible_redactions)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        zip_name = f"VcfUpgradePrecheck-logbundle-{stamp}.zip"
        with tempfile.TemporaryFile() as archive:
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
                for log_file in log_files:
                    arcname = f"Logs/{log_file.name}"
                    if scrub:
                        _write_scrubbed_export(zf, log_file, arcname, scrub_options)
                    else:
                        zf.write(log_file, arcname)
                for findings_file in findings_files:
                    arcname = f"Findings/{findings_file.relative_to(findings_root)}"
                    if scrub:
                        _write_scrubbed_export(zf, findings_file, arcname, scrub_options)
                    elif findings_file.suffix == ".json" and findings_file.with_name(f"{findings_file.name}.journal").is_file():
                        with _export_text_source(findings_file) as source, zf.open(arcname, "w", force_zip64=True) as target:
                            while chunk := source.read(CHUNK_BYTES):
                                target.write(chunk.encode("utf-8"))
                    else:
                        zf.write(findings_file, arcname)
                if extension_files:
                    extensions_dir = extension_root(self.base_directory)
                    for extension_file in extension_files:
                        arcname = f"Extensions/{extension_file.relative_to(extensions_dir).as_posix()}"
                        if scrub:
                            _write_scrubbed_export(zf, extension_file, arcname, scrub_options)
                        else:
                            zf.write(extension_file, arcname)
                if scrub:
                    try:
                        metadata = persist_identifier_lookup(self.base_directory, {**ipv4_map, **identifier_map}, irreversible_redactions)
                    except OSError:
                        logger.error("Scrubbed log bundle export failed: unable to save the local identifier lookup")
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to save the local identifier lookup. No bundle was downloaded."})
                        return
                    zf.writestr("scrub-info.json", json.dumps(metadata, indent=2))
            archive.seek(0, os.SEEK_END)
            archive_size = archive.tell()
            archive.seek(0)
            client = f"{self.client_address[0]}:{self.client_address[1]}" if self.client_address else "unknown"
            logger.info("Log bundle export streamed to %s (scrubbing %s)", client, "enabled" if scrub else "disabled")
            record_event(self.base_directory, "support-export", environment_id or "workspace", "stream-started",
                         self._request_id, disclosureId=disclosure_id, scrub=scrub, bytes=archive_size)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="{zip_name}"')
            self.send_header("Content-Length", str(archive_size))
            self.end_headers()
            try:
                while chunk := archive.read(1024 * 1024):
                    self.wfile.write(chunk)
            except OSError:
                record_event(self.base_directory, "support-export", environment_id or "workspace", "stream-failed",
                             self._request_id, disclosureId=disclosure_id)
                raise
            record_event(self.base_directory, "support-export", environment_id or "workspace", "stream-written",
                         self._request_id, disclosureId=disclosure_id, deliveryStatus="not-verified")

    def _get_environments_list(self, parsed) -> None:
        saved_environments = _load_environments(self.base_directory)
        if parse_qs(parsed.query).get("includeLastScan") == ["false"]:
            self._send_json(HTTPStatus.OK, {"environments": saved_environments})
            return
        directory_lookup = _findings_directory_lookup(self.base_directory) if saved_environments else None
        active_run_id = _run_queue.current_run_id(active_only=True) if saved_environments else None
        environments = [
            {**environment, "lastScan": _last_scan_summary(
                self.base_directory, environment, directory_lookup, active_run_id=active_run_id)}
            for environment in saved_environments
        ]
        self._send_json(HTTPStatus.OK, {"environments": environments})

    def _get_environment_notes(self, parsed, environment_id: str) -> None:
        self._send_json(*environment_notes_response(self.base_directory, environment_id))

    def _get_discovered_domains(self, parsed) -> None:
        discovered = _load_discovered_domains(self.base_directory, _load_environments(self.base_directory))
        self._send_json(HTTPStatus.OK, {"environments": discovered})

    def _remember_discovered_domains(self, environment: dict, domains: list, discovery_sequence: int, *, publish: bool = True) -> bool:
        try:
            return _store_discovered_domains(self.base_directory, environment, domains, discovery_sequence, publish=publish)
        except OSError as exc:
            logger.warning("Could not cache discovered domains for %s: %s", environment.get("name"), exc)
        return True

    def _publish_vcf5_discovery(self, environment: dict, outcome: dict, discovery_sequence: int, *,
                                worker_scope: dict) -> None:
        if outcome.get("cancelled"):
            return
        with environments_transaction(self.base_directory):
            key = _extension_vcenter_cache_key(self.base_directory, environment)
            if outcome.get("success") and outcome["domains"]:
                if not self._remember_discovered_domains(environment, outcome["domains"], discovery_sequence):
                    outcome.update(
                        success=False, phases=[], domains=[],
                        error="The environment changed or a newer discovery finished during Credential Check. Run Credential Check again.",
                    )
                    return
            else:
                current = next((entry for entry in _load_environments(self.base_directory) if entry["id"] == environment["id"]), None)
                if current is None or current.get("updatedAt") != environment.get("updatedAt") or _extension_vcenter_cache_key(
                    self.base_directory, current,
                ) != key:
                    return
            with _extension_vcenter_target_lock:
                _prune_extension_target_caches_locked()
                _, previous_sequence = _extension_target_sequences.get(key, (0, -1))
                if previous_sequence > discovery_sequence:
                    return
                _extension_target_sequences[key] = (time.monotonic() + 900, discovery_sequence)
                if not worker_scope.get("SkipStoredVCenterCheck"):
                    vcenter_outcome = outcome
                    selected = {name.casefold() for name in worker_scope.get("VCenterDomain", [])}
                    if worker_scope.get("ManagementVCenterOnly"):
                        vcenter_outcome = {**outcome, "domains": [
                            domain for domain in outcome["domains"] if str(domain.get("type") or "").upper() == "MANAGEMENT"
                        ]}
                    elif selected:
                        vcenter_outcome = {**outcome, "domains": [
                            domain for domain in outcome["domains"]
                            if str(domain["name"]).casefold() in selected or
                            (worker_scope.get("IncludeManagementVCenter") and str(domain.get("type") or "").upper() == "MANAGEMENT")
                        ]}
                    _cache_extension_vcenter_targets(self.base_directory, environment, vcenter_outcome)
                _cache_extension_nsx_target(self.base_directory, environment, outcome)

    def _get_environment_types(self, parsed) -> None:
        environment_types = self._load_environment_types_or_error()
        if environment_types is not None:
            self._send_json(HTTPStatus.OK, {"types": environment_types})

    def _get_run_by_id(self, parsed, run_id: str) -> None:
        if not RUN_ID_PATTERN.match(run_id):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid run id"})
            return
        environment_id = parse_qs(parsed.query).get("environmentId", [None])[0]
        findings_dir, already_sent = self._resolve_findings_dir_for_request(environment_id)
        if already_sent:
            return
        payload = _load_finalized_run_report(findings_dir, run_id)
        if payload is None:
            checkpoint = _load_latest_findings_json(findings_dir / f"run-{run_id}.json")
            if isinstance(checkpoint, dict) and checkpoint.get("runId") == run_id:
                payload = checkpoint
        if payload is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Run '{run_id}' not found"})
            return
        self._send_json(HTTPStatus.OK, payload)

    def _read_json_body(self):
        """Reads and parses this request's body. Returns (body, None) on success, or
        (None, error_response_already_sent=True) after writing a 400 response itself."""
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Content-Length must be an integer"})
            self.close_connection = True
            return None, True
        if content_length < 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Content-Length must be nonnegative"})
            self.close_connection = True
            return None, True
        if content_length > MAX_JSON_REQUEST_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "JSON request body exceeds the 8 MB limit"})
            self.close_connection = True
            return None, True
        raw_body = self.rfile.read(content_length) if content_length > 0 else b""

        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body is not valid JSON"})
            return None, True
        return body, False

    def do_POST(self):  # noqa: N802 - stdlib method name
        self._run_safely(self._dispatch_post)

    def _dispatch_post(self):
        parsed = urlparse(self.path)
        notebook = ENVIRONMENT_NOTES_ROUTE_PATTERN.fullmatch(parsed.path)
        if notebook:
            if not self._reject_unauthorized():
                body, already_sent = self._read_json_body()
                if not already_sent:
                    self._send_json(*environment_notes_response(self.base_directory, notebook[1], body=body, write=True))
            return
        if parsed.path == "/api/export/reports" or re.fullmatch(r"/api/export/reports/[0-9a-f]{32}", parsed.path):
            if not self._reject_unauthorized():
                self._report_export_response(parsed)
            return
        if parsed.path not in (
            "/api/run/start",
            "/api/run/cancel",
            "/api/run/force-clear",
            "/api/validate-credentials",
            "/api/validate-credentials/cancel",
            "/api/settings",
            "/api/vsan-hcl-update/check",
            "/api/vsan-hcl-update/apply",
            "/api/vsan-hcl-update/side-load",
            "/api/interop-update/check",
            "/api/interop-update/apply",
            "/api/interop-update/revert",
            "/api/interop-update/side-load",
            "/api/data-update/side-load",
            "/api/environments",
            "/api/vcf9/discover/operations",
            "/api/vcf9/discover/fleet",
            "/api/vcf9/discover/cancel",
            "/api/export/logbundle-ack",
            "/api/sizing/estimate",
            "/api/sizing/detect",
            "/api/sizing/save-estimate",
            "/api/extensions/validate",
            "/api/extensions/trust",
            "/api/extensions/selection",
            "/api/extensions/parameters",
            "/api/extensions/builder/validate",
            "/api/extensions/builder/create",
        ):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        if self._reject_unauthorized():
            return

        if parsed.path in ("/api/run/cancel", "/api/run/force-clear"):
            body, already_sent = self._read_json_body()
            if already_sent:
                return
            if parsed.path == "/api/run/cancel":
                self._handle_run_cancel(body)
            else:
                self._handle_run_force_clear(body)
            return

        if parsed.path == "/api/vsan-hcl-update/check":
            self._handle_vsan_hcl_update_check()
            return

        if parsed.path == "/api/vsan-hcl-update/apply":
            self._handle_vsan_hcl_update_apply()
            return

        if parsed.path == "/api/vsan-hcl-update/side-load":
            self._handle_vsan_hcl_side_load()
            return

        if parsed.path in ("/api/interop-update/check", "/api/interop-update/apply"):
            self._handle_interop_update_probe(parsed.path.endswith("/apply"))
            return

        if parsed.path == "/api/interop-update/revert":
            body, already_sent = self._read_json_body()
            if not already_sent:
                self._handle_interop_update_revert(body)
            return

        if parsed.path in ("/api/data-update/side-load", "/api/interop-update/side-load"):
            self._handle_data_side_load(interop_only=parsed.path == "/api/interop-update/side-load")
            return

        body, already_sent = self._read_json_body()
        if already_sent:
            return

        if parsed.path == "/api/validate-credentials":
            self._handle_validate_credentials(body)
        elif parsed.path == "/api/validate-credentials/cancel":
            attempt_id = body.get("attemptId")
            if not isinstance(attempt_id, str) or not CREDENTIAL_ATTEMPT_ID.fullmatch(attempt_id):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Credential Check attempt ID."})
            else:
                _credential_attempts.cancel(self.base_directory, attempt_id)
                self._send_json(HTTPStatus.OK, {"cancelled": True})
        elif parsed.path in ("/api/vcf9/discover/operations", "/api/vcf9/discover/fleet"):
            self._handle_vcf9_discovery(body, "Operations" if parsed.path.endswith("operations") else "Fleet")
        elif parsed.path == "/api/vcf9/discover/cancel":
            request_id = body.get("requestId") if isinstance(body, dict) else None
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid discovery request ID."})
            else:
                self._send_json(HTTPStatus.OK, {"cancelled": _vcf9_discovery_processes.cancel(request_id)})
        elif parsed.path == "/api/extensions/validate":
            self._handle_extension_validate(body)
        elif parsed.path == "/api/extensions/trust":
            self._handle_extension_trust(body)
        elif parsed.path == "/api/extensions/selection":
            self._handle_extension_selection(body)
        elif parsed.path == "/api/extensions/parameters":
            self._handle_extension_parameters(body)
        elif parsed.path == "/api/extensions/builder/validate":
            self._handle_extension_builder_validate(body)
        elif parsed.path == "/api/extensions/builder/create":
            self._handle_extension_builder_create(body)
        elif parsed.path == "/api/settings":
            self._handle_settings_update(body)
        elif parsed.path == "/api/environments":
            self._handle_environment_create(body)
        elif parsed.path == "/api/export/logbundle-ack":
            self._handle_logbundle_ack(body)
        elif parsed.path == "/api/sizing/estimate":
            self._handle_sizing_estimate(body)
        elif parsed.path == "/api/sizing/detect":
            self._handle_sizing_detect(body)
        elif parsed.path == "/api/sizing/save-estimate":
            self._handle_sizing_save_estimate(body)
        else:
            self._handle_run_start(body)

    def _handle_vcf9_discovery(self, body: dict, stage: str) -> None:
        error = validate_discovery_request(stage, body)
        if error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": error})
            return
        try:
            result = _vcf9_discovery_processes.discover(stage, body, _MODULE_PSD1,
                                                        _ALLOW_INSECURE_TLS.lower() in ("true", "1"), self.base_directory)
        except (OSError, ValueError) as exc:
            detail = redact_credentials(str(exc).replace(body["password"], "<redacted>"))[:_CREDENTIAL_LOG_TAIL_CHARS]
            logger.warning("VCF 9 %s discovery could not start (%s). Details: %r", stage, type(exc).__name__, detail)
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Could not start VCF discovery. Check the server log for details."})
            return
        self._send_json(HTTPStatus.OK if result["success"] else HTTPStatus.BAD_GATEWAY, result)

    def _handle_extension_validate(self, body: dict) -> None:
        package_path = body.get("packagePath")
        if (not isinstance(package_path, str) or not package_path.strip() or package_path in (".", "..")
                or any(separator in package_path for separator in ("/", "\\", ":"))):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "packagePath must name one package directory."})
            return
        try:
            response = validate_extensions(self.base_directory, "ValidatePackage", packagePath=package_path)
        except ExtensionValidatorError as exc:
            logger.warning("Partner package validation unavailable: %s", exc)
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, response)

    def _extension_builder_draft(self, body: dict) -> dict | None:
        if not isinstance(body, dict) or not isinstance(body.get("manifest"), dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "manifest must be a JSON object."})
            return None
        try:
            return validate_extensions(self.base_directory, "ValidateDraft", manifest=body["manifest"])
        except ExtensionValidatorError as exc:
            logger.warning("Partner draft validation unavailable: %s", exc)
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return None

    def _handle_extension_builder_validate(self, body: dict) -> None:
        response = self._extension_builder_draft(body)
        if response is not None:
            if response["settings"]["status"] == "Valid":
                try:
                    response["extensionRoot"] = str(extension_root(self.base_directory))
                except (OSError, ValueError, ExtensionPackageConfigurationError):
                    pass
            self._send_json(HTTPStatus.OK, response)

    def _handle_extension_builder_create(self, body: dict) -> None:
        response = self._extension_builder_draft(body)
        if response is None:
            return
        if response["settings"]["status"] != "Valid" or response["diagnostics"] or len(response["validPackages"]) != 1:
            self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {**response, "error": "Fix the draft issues before creating the package."})
            return
        package_id = response["validPackages"][0]["id"]
        try:
            directory = create_extension_package(self.base_directory, body["manifest"], package_id)
        except ExtensionPackageConflict as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        except ExtensionPackageConfigurationError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        except OSError as exc:
            logger.warning("Could not create partner package: %s", exc)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Could not create partner package."})
            return
        try:
            validation = validate_extensions(self.base_directory, "ValidatePackage", packagePath=package_id)
        except ExtensionValidatorError as exc:
            logger.warning("Created partner package but post-create validation was unavailable: %s", exc)
            self._send_json(HTTPStatus.CREATED, {"id": package_id, "packagePath": package_id, "path": str(directory), "validatorError": str(exc)})
            return
        self._send_json(HTTPStatus.CREATED, {"id": package_id, "packagePath": package_id, "path": str(directory), "validation": validation})

    def _handle_extension_trust(self, body: dict) -> None:
        with _extensions_lock:
            response = self._extension_trust_response(body)
        if response is not None:
            self._send_json(*response)

    def _extension_trust_response(self, body: dict):
        enabled = body.get("enabled")
        fingerprint = body.get("fingerprint")
        if not isinstance(enabled, bool) or not isinstance(fingerprint, str) or not re.fullmatch(r"[A-F0-9]{64}", fingerprint):
            return HTTPStatus.BAD_REQUEST, {"error": "A Yes/No decision and package fingerprint are required."}
        try:
            validation = validate_extensions(self.base_directory, "Discover")
            trust = validation.get("trust", {})
            if validation["settings"]["status"] != "Valid" or trust.get("fingerprint") != fingerprint:
                return HTTPStatus.CONFLICT, {"error": "Partner updates changed. Refresh and review them again."}
            path = _config_dir(self.base_directory) / "extensions.json"
            settings = _load_json_file(path) or {"schemaVersion": 1}
            settings.update(thirdPartyUpdatesEnabled=enabled, reviewedPackageFingerprint=fingerprint)
            _write_config_json_atomically(self.base_directory, path, settings)
        except ExtensionValidatorError as exc:
            return HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)}
        except (OSError, ValueError):
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Could not save your third-party update decision."}
        return HTTPStatus.OK, {"thirdPartyUpdatesEnabled": enabled}

    def _handle_extension_selection(self, body: dict) -> None:
        with _extensions_lock:
            response = self._extension_selection_response(body)
        if response is not None:
            self._send_json(*response)

    def _extension_selection_response(self, body: dict):
        ids = body.get("enabledCheckIds")
        if not isinstance(ids, list) or any(not isinstance(item, str) or not EXTENSION_ID_PATTERN.fullmatch(item) for item in ids) or len(ids) != len(set(ids)):
            return HTTPStatus.BAD_REQUEST, {"error": "enabledCheckIds must be unique partner check IDs."}
        try:
            validation = validate_extensions(self.base_directory, "Discover")
        except ExtensionValidatorError as exc:
            return HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)}
        if validation["settings"]["status"] != "Valid":
            return HTTPStatus.CONFLICT, {"error": "Fix extensions.json before saving partner selections.", "extensionSettings": validation["settings"]}
        path = _config_dir(self.base_directory) / "extensions.json"
        settings = _load_json_file(path) or {"schemaVersion": 1}
        settings["enabledCheckIds"] = ids
        try:
            _write_config_json_atomically(self.base_directory, path, settings)
        except OSError as exc:
            logger.warning("Could not save partner check selections: %s", exc)
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Could not save partner check selections."}
        return HTTPStatus.OK, {"enabledCheckIds": ids}

    def _handle_extension_parameters(self, body: dict) -> None:
        with _extensions_lock:
            response = self._extension_parameters_response(body)
        if response is not None:
            self._send_json(*response)

    def _extension_parameters_response(self, body: dict):
        check_id = body.get("checkId")
        if not isinstance(check_id, str) or not EXTENSION_ID_PATTERN.fullmatch(check_id):
            return HTTPStatus.BAD_REQUEST, {"error": "checkId must be a partner check ID."}
        try:
            validation = validate_extensions(self.base_directory, "Discover")
        except ExtensionValidatorError as exc:
            return HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)}
        if validation["settings"]["status"] != "Valid":
            return HTTPStatus.CONFLICT, {"error": "Fix extensions.json before saving partner settings.", "extensionSettings": validation["settings"]}
        package = next((item for item in validation["validPackages"] if item["id"] == check_id), None)
        if package is None and body.get("values") == {} and has_only_invalid_parameter_overrides(validation["diagnostics"], check_id):
            failure = self._write_parameter_overrides(check_id, {})
            if failure:
                return failure
            return HTTPStatus.OK, {"checkId": check_id, "parameterValues": {}}
        if package is None or not package.get("parameters"):
            return HTTPStatus.NOT_FOUND, {"error": "This partner check declares no settings."}
        overrides, errors = validate_parameter_values(package["parameters"], body.get("values"))
        if errors:
            return HTTPStatus.BAD_REQUEST, {"error": " ".join(errors), "errors": errors}
        failure = self._write_parameter_overrides(check_id, overrides)
        if failure:
            return failure
        effective = {definition["name"]: overrides.get(definition["name"], definition["default"]) for definition in package["parameters"]}
        return HTTPStatus.OK, {"checkId": check_id, "parameterValues": effective}

    def _write_parameter_overrides(self, check_id: str, overrides: dict) -> tuple | None:
        path = _config_dir(self.base_directory) / "extensions.json"
        settings = _load_json_file(path) or {"schemaVersion": 1}
        stored = settings.get("parameterValues") if isinstance(settings.get("parameterValues"), dict) else {}
        if overrides:
            stored[check_id] = overrides
        else:
            stored.pop(check_id, None)
        if stored:
            settings["parameterValues"] = stored
        else:
            settings.pop("parameterValues", None)
        try:
            _write_config_json_atomically(self.base_directory, path, settings)
        except OSError as exc:
            logger.warning("Could not save partner check settings: %s", exc)
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Could not save partner check settings."}
        return None

    def do_PUT(self):  # noqa: N802 - stdlib method name
        self._run_safely(self._dispatch_put)

    def _dispatch_put(self):
        parsed = urlparse(self.path)
        match = ENVIRONMENT_ID_ROUTE_PATTERN.match(parsed.path)
        if not match:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        if self._reject_unauthorized():
            return

        body, already_sent = self._read_json_body()
        if already_sent:
            return
        self._handle_environment_update(match.group(1), body)

    def do_DELETE(self):  # noqa: N802 - stdlib method name
        self._run_safely(self._dispatch_delete)

    def _dispatch_delete(self):
        parsed = urlparse(self.path)
        if re.fullmatch(r"/api/export/reports/[0-9a-f]{32}", parsed.path):
            if not self._reject_unauthorized():
                self._report_export_response(parsed)
            return
        match = ENVIRONMENT_ID_ROUTE_PATTERN.match(parsed.path)
        if not match:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        if self._reject_unauthorized():
            return

        self._handle_environment_delete(match.group(1))

    def _handle_logbundle_ack(self, body: dict) -> None:
        try:
            result = _disclosure_approvals.approve(self.base_directory, body, self._request_id)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_sizing_estimate(self, body: dict) -> None:
        """Computes the VCF 9.1.1 management domain sizing/upgrade-delta estimate via the
        long-lived _sizing_worker process (Invoke-VcfUpgradePrecheckSizingWorker.ps1), which calls
        Get-VcfUpgradePrecheckManagementDomainSizingEstimate - kept as the single source of truth for
        this arithmetic rather than reimplementing it here. A fresh `pwsh -File` subprocess per
        request (the original implementation) paid the module-import cost - about 1 second - on
        every "Calculate" click even though the estimate itself is pure arithmetic over static
        data; the worker pays that cost once and answers subsequent requests over its stdin/stdout
        pipe instead."""
        selections = body.get("selections")
        if not isinstance(selections, list):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'selections' must be an array"})
            return

        try:
            estimate = _sizing_worker.request(selections)
        except (RuntimeError, TimeoutError, OSError) as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Could not run the sizing estimator: {exc}"})
            return
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Sizing estimator returned invalid JSON"})
            return

        if isinstance(estimate, dict) and "error" in estimate and "Components" not in estimate:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": estimate["error"]})
            return

        self._send_json(HTTPStatus.OK, estimate)

    def _handle_sizing_save_estimate(self, body: dict) -> None:
        """Persists the sizing wizard's Refinement-step estimate as a JSON file plus a standalone
        HTML report (_render_sizing_estimate_html) under the requesting Environment's own
        Findings/<slug>/ subdirectory, so both ride along automatically with that environment's
        ZIP export (client-side) and /api/export/logbundle (server-side, which picks up every
        *.json and *.html under Findings/<slug>/ - see _list_findings_files)."""
        environment_id = body.get("environmentId")
        estimate = body.get("estimate")
        if not isinstance(environment_id, str) or not environment_id:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'environmentId' is required"})
            return
        if not isinstance(estimate, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'estimate' must be an object"})
            return

        json_content = json.dumps(estimate, indent=2)
        html_content = _render_sizing_estimate_html(estimate)
        with environments_transaction(self.base_directory):
            findings_dir, already_sent = self._resolve_findings_dir_for_request(environment_id)
            if already_sent:
                return
            findings_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            stem = f"resource-estimation-{stamp}-{uuid.uuid4().hex}"
            json_path = findings_dir / f"{stem}.json"
            html_path = findings_dir / f"{stem}.html"
            json_staging = json_path.with_suffix(".json.tmp")
            html_staging = html_path.with_suffix(".html.tmp")
            try:
                with html_staging.open("x", encoding="utf-8") as output:
                    output.write(html_content)
                with json_staging.open("x", encoding="utf-8") as output:
                    output.write(json_content)
                os.replace(html_staging, html_path)
                os.replace(json_staging, json_path)
                self._update_environment_resource_estimate(environment_id, estimate)
            except Exception:
                json_path.unlink(missing_ok=True)
                html_path.unlink(missing_ok=True)
                raise
            finally:
                json_staging.unlink(missing_ok=True)
                html_staging.unlink(missing_ok=True)
        self._send_json(HTTPStatus.OK, {"ok": True, "fileName": json_path.name, "htmlFileName": html_path.name})

    def _update_environment_resource_estimate(self, environment_id: str, estimate: dict) -> None:
        with environments_transaction(self.base_directory):
            self._update_environment_resource_estimate_locked(environment_id, estimate)

    def _update_environment_resource_estimate_locked(self, environment_id: str, estimate: dict) -> None:
        """Records the Refinement step's physical vCPU/memory/disk totals onto the environment's
        own entry in environments.json (managementResourcesForVcf9Upgrade), so a later feature -
        e.g. a management-domain resource-utilization view - can read the environment's most
        recent estimate without re-running the wizard. Created on the first save, overwritten on
        every subsequent one; failure to update it (e.g. environment deleted mid-wizard) is
        logged and swallowed rather than failing the estimate save that already succeeded."""
        totals = estimate.get("totals") or {}
        environments = _load_environments(self.base_directory)
        environment = next((env for env in environments if env.get("id") == environment_id), None)
        if environment is None:
            logger.warning("Could not record resource estimate: unknown environment id %r", environment_id)
            return
        environment["managementResourcesForVcf9Upgrade"] = {
            "CPU": round(float(totals.get("physicalVCpu", 0))),
            "memoryGB": round(float(totals.get("physicalMemoryGb", 0))),
            "diskGB": round(float(totals.get("storageGb", 0))),
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        }
        _save_environments(self.base_directory, environments)

    def _handle_sizing_detect(self, body: dict) -> None:
        """Live auto-detection for the sizing wizard: connects to the given saved Environment's
        SDDC Manager, resolves its management domain vCenter and every workload domain vCenter,
        and returns live host/VM counts plus Supervisor presence for each via
        Invoke-VcfUpgradePrecheckSizingDetect.ps1. A one-shot `pwsh -File`
        subprocess (like /api/validate-credentials, not the persistent /api/sizing/estimate
        worker) - this is an occasional user-triggered action, not a per-keystroke hot path, so
        the ~1s module-import cost is an acceptable trade for not holding a live SDDC
        Manager/vCenter connection open in a long-lived process."""
        environment_id = str(body.get("environmentId", "")).strip()
        password = str(body.get("password", "") or "")
        if not environment_id or not password:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "environmentId and password are required"})
            return

        environment = next((env for env in _load_environments(self.base_directory) if env["id"] == environment_id), None)
        if environment is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown environment id: {environment_id!r}"})
            return

        if environment.get("environmentType", "VCF5") != "VCF5":
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Sizing detection is not available for environmentType {environment['environmentType']!r}."})
            return

        env = _build_launcher_env(self.base_directory)
        credentials = _build_launcher_credentials(password, "")
        tcp_timeout_seconds = _get_tcp_timeout_seconds(self.base_directory)

        # Invoke-VcfUpgradePrecheckSizingDetect.ps1 writes its current step to this file (via
        # Write-VcfUpgradePrecheckSizingProgress) as it goes, so if the subprocess below is killed for
        # exceeding subprocess_timeout_seconds, we can still report which check it was stuck on
        # instead of just "timed out" - the killed process never gets to log that itself.
        run_dir = self.base_directory / "Run"
        run_dir.mkdir(parents=True, exist_ok=True)
        progress_file = run_dir / f"sizing-detect-progress-{uuid.uuid4().hex}.json"
        env["VCF_UPGRADE_PRECHECK_SIZING_PROGRESS_FILE"] = str(progress_file)

        args = [
            "pwsh", "-NoProfile", "-NonInteractive", "-File", str(SIZING_DETECT_SCRIPT),
            "-SddcManagerFqdn", environment["sddcManagerFqdn"],
            "-SddcManagerUser", environment["sddcManagerUser"],
            "-ConnectivityTimeoutSeconds", str(tcp_timeout_seconds),
        ]

        # +30s buffer over the TCP timeout, same rationale as _run_validate_credentials_script:
        # a user-raised TCP timeout could otherwise exceed this subprocess wait and get killed
        # before the PowerShell-side connect attempt itself gives up.
        subprocess_timeout_seconds = tcp_timeout_seconds + 30
        try:
            completed = _run_powershell(
                args, env=env, input=_credential_input(credentials), capture_output=True, text=True,
                timeout=subprocess_timeout_seconds, **_NO_WINDOW_KWARGS,
            )
        except subprocess.TimeoutExpired:
            stuck_on = _describe_sizing_detect_progress(progress_file)
            logger.error(
                "Sizing detection for %s timed out after %s seconds; last recorded step: %s",
                environment["sddcManagerFqdn"], subprocess_timeout_seconds, stuck_on or "none recorded",
            )
            message = f"Sizing detection timed out after {subprocess_timeout_seconds} seconds"
            message += f" while {stuck_on}." if stuck_on else "."
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": message})
            return
        except OSError as exc:
            logger.error("Could not start sizing detection: %s", exc)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Could not start pwsh: {exc}"})
            return
        finally:
            progress_file.unlink(missing_ok=True)

        result = _extract_json_object(completed.stdout, "managementDomainVCenter") or _extract_json_object(completed.stdout, "error")
        if result is not None and "error" in result:
            logger.info("Sizing detection for %s failed", environment["sddcManagerFqdn"])
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": result["error"]})
            return
        if result is None or completed.returncode != 0:
            diagnostic = redact_credentials((completed.stderr or "").replace(password, "<redacted>"))
            logger.warning("Sizing detection for %s failed (PowerShell exit code %s). stderr: %r",
                           environment["sddcManagerFqdn"], completed.returncode,
                           diagnostic.strip()[:_CREDENTIAL_LOG_TAIL_CHARS] or "no stderr output")
            detail = "did not return a result" if result is None else "did not complete successfully"
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Sizing detection {detail}. Check the server log for details."})
            return

        management_snapshot = result.get("managementDomainVCenter") or {}
        workload_snapshots = result.get("workloadDomainVCenters") or []
        logger.info("Sizing detection for %s: managementHostCount=%s managementVirtualMachineCount=%s workloadDomainVCenterCount=%s",
                     environment["sddcManagerFqdn"], management_snapshot.get("hostCount"),
                     management_snapshot.get("virtualMachineCount"), len(workload_snapshots))
        self._send_json(HTTPStatus.OK, {
            "managementDomainVCenter": management_snapshot,
            "workloadDomainVCenters": workload_snapshots,
        })

    def _handle_settings_update(self, body: dict) -> None:
        with _settings_lock:
            status, payload = self._settings_update_response(body)
        self._send_json(status, payload)

    def _settings_update_response(self, body: dict):
        """Validate and merge a partial settings update under the settings lock."""
        updates = {}

        ui_action = body.get("uiAction")
        if ui_action not in (None, "save", "resetDefaults"):
            return HTTPStatus.BAD_REQUEST, {"error": "uiAction is not recognized"}
        if "expectedSettingsRevision" in body:
            expected_revision = body["expectedSettingsRevision"]
            if not isinstance(expected_revision, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_revision):
                return HTTPStatus.BAD_REQUEST, {"error": "Invalid settings revision."}
            if expected_revision != _settings_revision(_load_settings(self.base_directory)):
                return HTTPStatus.CONFLICT, {
                    "error": "Settings changed after you opened them. Use Cancel to reload the saved settings before editing again."
                }

        if "theme" in body:
            theme = body.get("theme")
            if theme not in ("light", "dark"):
                return HTTPStatus.BAD_REQUEST, {"error": "theme must be 'light' or 'dark'"}
            updates["Theme"] = theme

        if "logViewLevel" in body:
            log_view_level = body.get("logViewLevel")
            if log_view_level not in ("DEBUG", "INFO", "WARNING"):
                return HTTPStatus.BAD_REQUEST, {"error": "logViewLevel must be 'DEBUG', 'INFO', or 'WARNING'"}
            updates["LogViewLevel"] = log_view_level

        if "reportExportNotes" in body:
            report_export_notes = body["reportExportNotes"]
            if report_export_notes not in ("all", "scan", "none"):
                return HTTPStatus.BAD_REQUEST, {"error": "reportExportNotes must be 'all', 'scan', or 'none'"}
            updates["ReportExportNotes"] = report_export_notes

        if "tcpTimeoutSeconds" in body:
            tcp_timeout_seconds = body.get("tcpTimeoutSeconds")
            if not isinstance(tcp_timeout_seconds, int) or isinstance(tcp_timeout_seconds, bool) or not (1 <= tcp_timeout_seconds <= 300):
                return HTTPStatus.BAD_REQUEST, {"error": "tcpTimeoutSeconds must be an integer between 1 and 300"}
            updates["TcpTimeoutSeconds"] = tcp_timeout_seconds

        if "vcfDestinationRelease" in body:
            vcf_destination_release = body.get("vcfDestinationRelease") or ""
            if vcf_destination_release and vcf_destination_release != "latest":
                parsed_release = _parse_dotted_version(vcf_destination_release)
                if parsed_release is None:
                    return HTTPStatus.BAD_REQUEST, {"error": "vcfDestinationRelease must be 'latest', a release family (e.g. 9.1.0), a full dotted version (e.g. 9.1.0.0300), or empty"}
                if parsed_release < VCF_DESTINATION_RELEASE_FLOOR[: len(parsed_release)]:
                    return HTTPStatus.BAD_REQUEST, {"error": f"vcfDestinationRelease must be {'.'.join(map(str, VCF_DESTINATION_RELEASE_FLOOR))} or newer"}
                if len(parsed_release) == 4:
                    # Interop Matrix snapshots (Data/Interoperability/*.json) always zero-pad the
                    # 4th segment to 4 digits (e.g. "9.1.0.0400"); the Interop Matrix lookup does an
                    # exact-string match against that format, so a differently-padded build number
                    # (e.g. "9.1.0.040") would silently never match.
                    vcf_destination_release = "{}.{}.{}.{:04d}".format(*parsed_release)
            updates["VcfDestinationRelease"] = vcf_destination_release

        if "vmwareToolsMinimumVersions" in body:
            floors = body["vmwareToolsMinimumVersions"]
            existing = _load_settings(self.base_directory)
            destination = _get_vcf_destination_release(self.base_directory, settings={**existing, **updates})
            error = self._validate_vmware_tools_floors(floors, existing, destination)
            if error:
                return HTTPStatus.BAD_REQUEST, {"error": error}
            updates["VmwareToolsMinimumVersions"] = floors

        if "healthSummaryMaxPollAttempts" in body:
            health_summary_max_poll_attempts = body.get("healthSummaryMaxPollAttempts")
            if health_summary_max_poll_attempts not in HEALTH_SUMMARY_MAX_POLL_ATTEMPTS_CHOICES:
                return HTTPStatus.BAD_REQUEST, {"error": f"healthSummaryMaxPollAttempts must be one of {HEALTH_SUMMARY_MAX_POLL_ATTEMPTS_CHOICES}"}
            updates["HealthSummaryMaxPollAttempts"] = health_summary_max_poll_attempts

        if "preUpgradeCheckSetMaxPollAttempts" in body:
            pre_upgrade_check_set_max_poll_attempts = body.get("preUpgradeCheckSetMaxPollAttempts")
            if pre_upgrade_check_set_max_poll_attempts not in PRE_UPGRADE_CHECK_SET_MAX_POLL_ATTEMPTS_CHOICES:
                return HTTPStatus.BAD_REQUEST, {"error": f"preUpgradeCheckSetMaxPollAttempts must be one of {PRE_UPGRADE_CHECK_SET_MAX_POLL_ATTEMPTS_CHOICES}"}
            updates["PreUpgradeCheckSetMaxPollAttempts"] = pre_upgrade_check_set_max_poll_attempts

        if "vsanHclMaxConcurrentHosts" in body:
            vsan_hcl_max_concurrent_hosts = body.get("vsanHclMaxConcurrentHosts")
            if (
                not isinstance(vsan_hcl_max_concurrent_hosts, int)
                or isinstance(vsan_hcl_max_concurrent_hosts, bool)
                or not (1 <= vsan_hcl_max_concurrent_hosts <= VSAN_HCL_MAX_CONCURRENT_HOSTS_CEILING)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": f"vsanHclMaxConcurrentHosts must be an integer between 1 and {VSAN_HCL_MAX_CONCURRENT_HOSTS_CEILING}"}
            logger.info("Saved vSAN HCL check concurrency setting: MaxConcurrentHosts=%d (default is %d).", vsan_hcl_max_concurrent_hosts, VSAN_HCL_MAX_CONCURRENT_HOSTS_DEFAULT)
            updates["VsanHclMaxConcurrentHosts"] = vsan_hcl_max_concurrent_hosts

        if "scanMemoryLimitMiB" in body:
            value = body["scanMemoryLimitMiB"]
            if type(value) is not int or not MIN_SCAN_MEMORY_MIB <= value <= MAX_SCAN_MEMORY_MIB:
                return HTTPStatus.BAD_REQUEST, {"error": f"scanMemoryLimitMiB must be an integer between {MIN_SCAN_MEMORY_MIB} and {MAX_SCAN_MEMORY_MIB}"}
            updates["ScanMemoryLimitMiB"] = value

        if "scanMemoryAutomatic" in body:
            if type(body["scanMemoryAutomatic"]) is not bool:
                return HTTPStatus.BAD_REQUEST, {"error": "scanMemoryAutomatic must be a boolean"}
            updates["ScanMemoryAutomatic"] = body["scanMemoryAutomatic"]

        if "vmHardwareMinimumVersion" in body:
            catalog = _vm_hardware_catalog()
            if catalog is None:
                return HTTPStatus.SERVICE_UNAVAILABLE, {"error": "The virtual hardware compatibility catalog is unavailable"}
            version = body["vmHardwareMinimumVersion"]
            if type(version) is not int or not any(level["version"] == version for level in catalog["versions"]):
                return HTTPStatus.BAD_REQUEST, {"error": "vmHardwareMinimumVersion must be a supported virtual hardware version"}
            updates["VmHardwareMinimumVersion"] = version

        if "warnOnE1000Adapters" in body:
            if type(body["warnOnE1000Adapters"]) is not bool:
                return HTTPStatus.BAD_REQUEST, {"error": "warnOnE1000Adapters must be a boolean"}
            updates["WarnOnE1000Adapters"] = body["warnOnE1000Adapters"]

        if "hardwareCollectionMode" in body:
            if body["hardwareCollectionMode"] not in ("Automatic", "Isolated", "InProcess"):
                return HTTPStatus.BAD_REQUEST, {"error": "hardwareCollectionMode must be Automatic, Isolated, or InProcess"}
            updates["HardwareCollectionMode"] = body["hardwareCollectionMode"]
        for key, stored, maximum in (("hardwareCollectionBatchSize", "HardwareCollectionBatchSize", 64),
                                     ("hardwareCollectionMaxProcesses", "HardwareCollectionMaxProcesses", 8)):
            if key in body:
                if type(body[key]) is not int or not 1 <= body[key] <= maximum:
                    return HTTPStatus.BAD_REQUEST, {"error": f"{key} must be an integer between 1 and {maximum}"}
                updates[stored] = body[key]

        if "ariaOpsAlertLookbackDays" in body:
            aria_ops_alert_lookback_days = body.get("ariaOpsAlertLookbackDays")
            if (
                type(aria_ops_alert_lookback_days) is not int
                or not (1 <= aria_ops_alert_lookback_days <= ARIA_OPS_ALERT_LOOKBACK_DAYS_CEILING)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": f"ariaOpsAlertLookbackDays must be an integer between 1 and {ARIA_OPS_ALERT_LOOKBACK_DAYS_CEILING}"}
            logger.info("Saved alert and alarm window setting: AlertLookbackDays=%d (default is %d).", aria_ops_alert_lookback_days, ARIA_OPS_ALERT_LOOKBACK_DAYS_DEFAULT)
            updates["AriaOpsAlertLookbackDays"] = aria_ops_alert_lookback_days

        if "vsanHclAutoCheckForUpdates" in body:
            vsan_hcl_auto_check_for_updates = body.get("vsanHclAutoCheckForUpdates")
            if not isinstance(vsan_hcl_auto_check_for_updates, bool):
                return HTTPStatus.BAD_REQUEST, {"error": "vsanHclAutoCheckForUpdates must be a boolean"}
            logger.info("Saved setting: VsanHclAutoCheckForUpdates=%s.", vsan_hcl_auto_check_for_updates)
            updates["VsanHclAutoCheckForUpdates"] = vsan_hcl_auto_check_for_updates

        if "telemetry" in body:
            if not isinstance(body["telemetry"], bool):
                return HTTPStatus.BAD_REQUEST, {"error": "telemetry must be a boolean"}
            if body.get("telemetryConsentVersion") != TELEMETRY_CONSENT_VERSION or type(body.get("telemetryConsentVersion")) is not int:
                return HTTPStatus.BAD_REQUEST, {"error": "Current telemetry disclosure must be acknowledged"}
            updates["Telemetry"] = body["telemetry"]
            updates["TelemetryConsentVersion"] = TELEMETRY_CONSENT_VERSION
        elif "telemetryConsentVersion" in body:
            return HTTPStatus.BAD_REQUEST, {"error": "telemetry is required with telemetryConsentVersion"}

        for json_key, settings_key in EXPIRATION_WARNING_THRESHOLD_SETTINGS:
            if json_key not in body:
                continue
            minimum = EXPIRATION_WARNING_THRESHOLD_DAYS_MINIMUMS.get(settings_key, 1)
            warning_threshold_days = body.get(json_key)
            if (
                not isinstance(warning_threshold_days, int)
                or isinstance(warning_threshold_days, bool)
                or not (minimum <= warning_threshold_days <= EXPIRATION_WARNING_THRESHOLD_DAYS_CEILING)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": f"{json_key} must be an integer between {minimum} and {EXPIRATION_WARNING_THRESHOLD_DAYS_CEILING}"}
            logger.info("Saved %s=%d (default is %d).", settings_key, warning_threshold_days, EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULTS.get(settings_key, EXPIRATION_WARNING_THRESHOLD_DAYS_DEFAULT))
            updates[settings_key] = warning_threshold_days

        for json_key, settings_key, default in DATASTORE_FREE_THRESHOLD_SETTINGS:
            if json_key not in body:
                continue
            value = body[json_key]
            if type(value) is not int or not 1 <= value <= 100:
                return HTTPStatus.BAD_REQUEST, {"error": f"{json_key} must be an integer between 1 and 100"}
            logger.info("Saved %s=%d (default %d).", settings_key, value, default)
            updates[settings_key] = value

        if "vmfsMinimumVersion" in body:
            value = body["vmfsMinimumVersion"]
            if type(value) is not int or value not in (5, 6):
                return HTTPStatus.BAD_REQUEST, {"error": "vmfsMinimumVersion must be 5 or 6"}
            updates["VmfsMinimumVersion"] = value

        if "memoryWarningThresholdPercent" in body or "memoryCriticalThresholdPercent" in body:
            saved_warning, saved_critical = _get_memory_threshold_percents(self.base_directory)
            memory_warning_percent = body.get("memoryWarningThresholdPercent", saved_warning)
            memory_critical_percent = body.get("memoryCriticalThresholdPercent", saved_critical)
            if not (_is_valid_memory_threshold_percent(memory_warning_percent) and _is_valid_memory_threshold_percent(memory_critical_percent)):
                return HTTPStatus.BAD_REQUEST, {"error": f"memoryWarningThresholdPercent and memoryCriticalThresholdPercent must be integers between 1 and {MEMORY_THRESHOLD_PERCENT_CEILING}"}
            if memory_warning_percent >= memory_critical_percent:
                return HTTPStatus.BAD_REQUEST, {"error": "memoryWarningThresholdPercent must be lower than memoryCriticalThresholdPercent"}
            logger.info(
                "Saved ESX host memory utilization thresholds: warning=%d%% (default %d%%), critical=%d%% (default %d%%).",
                memory_warning_percent, MEMORY_WARNING_THRESHOLD_PERCENT_DEFAULT, memory_critical_percent, MEMORY_CRITICAL_THRESHOLD_PERCENT_DEFAULT,
            )
            updates["MemoryWarningThresholdPercent"] = memory_warning_percent
            updates["MemoryCriticalThresholdPercent"] = memory_critical_percent

        if "licenseUtilizationWarningPercent" in body or "licenseUtilizationCriticalPercent" in body:
            saved_warning, saved_critical = _get_license_utilization_thresholds(self.base_directory)
            warning = body.get("licenseUtilizationWarningPercent", saved_warning)
            critical = body.get("licenseUtilizationCriticalPercent", saved_critical)
            if type(warning) is not int or type(critical) is not int or not 1 <= warning < critical <= 100:
                return HTTPStatus.BAD_REQUEST, {"error": "License utilization thresholds must be integers between 1 and 100, with warning lower than critical."}
            updates["LicenseUtilizationWarningPercent"] = warning
            updates["LicenseUtilizationCriticalPercent"] = critical

        if any(json_key in body for json_key, _, _, _ in SNAPSHOT_THRESHOLD_SETTINGS):
            snapshot_thresholds = _get_snapshot_thresholds(self.base_directory)
            for json_key, _, _, _ in SNAPSHOT_THRESHOLD_SETTINGS:
                if json_key in body:
                    snapshot_thresholds[json_key] = body[json_key]
            for json_key, settings_key, _, maximum in SNAPSHOT_THRESHOLD_SETTINGS:
                value = snapshot_thresholds[json_key]
                if type(value) is not int or not 1 <= value <= maximum:
                    return HTTPStatus.BAD_REQUEST, {"error": f"{json_key} must be an integer between 1 and {maximum}"}
            for warning_key, critical_key in (
                ("snapshotSizeWarningGb", "snapshotSizeCriticalGb"),
                ("snapshotCountWarning", "snapshotCountCritical"),
                ("snapshotAgeWarningHours", "snapshotAgeCriticalHours"),
            ):
                if snapshot_thresholds[warning_key] >= snapshot_thresholds[critical_key]:
                    return HTTPStatus.BAD_REQUEST, {"error": f"{warning_key} must be lower than {critical_key}"}
            for json_key, settings_key, _, _ in SNAPSHOT_THRESHOLD_SETTINGS:
                updates[settings_key] = snapshot_thresholds[json_key]

        if "credentialCheckTimeoutSeconds" in body:
            credential_check_timeout_seconds = body.get("credentialCheckTimeoutSeconds")
            if (
                not isinstance(credential_check_timeout_seconds, int)
                or isinstance(credential_check_timeout_seconds, bool)
                or not (CREDENTIAL_CHECK_TIMEOUT_SECONDS_FLOOR <= credential_check_timeout_seconds <= CREDENTIAL_CHECK_TIMEOUT_SECONDS_CEILING)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": f"credentialCheckTimeoutSeconds must be an integer between {CREDENTIAL_CHECK_TIMEOUT_SECONDS_FLOOR} and {CREDENTIAL_CHECK_TIMEOUT_SECONDS_CEILING}"}
            updates["CredentialCheckTimeoutSeconds"] = credential_check_timeout_seconds

        if "skipAllChecks" in body:
            skip_all_checks = body.get("skipAllChecks")
            if not isinstance(skip_all_checks, bool):
                return HTTPStatus.BAD_REQUEST, {"error": "skipAllChecks must be a boolean"}
            if skip_all_checks:
                logger.warning("Saved setting: SkipAllChecks=true - no validation checks will run until this is unchecked.")
            updates["SkipAllChecks"] = skip_all_checks

        if "defaultCheckIds" in body:
            default_check_ids = body.get("defaultCheckIds")
            if default_check_ids is not None and (
                not isinstance(default_check_ids, list) or not all(isinstance(check_id, str) for check_id in default_check_ids)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": "defaultCheckIds must be a list of strings or null"}
            updates["DefaultCheckIds"] = _current_check_ids(default_check_ids)

        if "defaultAreaIds" in body:
            default_area_ids = body.get("defaultAreaIds")
            if default_area_ids is not None and (
                not isinstance(default_area_ids, list) or not all(isinstance(area_id, str) for area_id in default_area_ids)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": "defaultAreaIds must be a list of strings or null"}
            updates["DefaultAreaIds"] = default_area_ids

        if "defaultCheckCatalogIds" in body:
            default_check_catalog_ids = body.get("defaultCheckCatalogIds")
            if default_check_catalog_ids is not None and (
                not isinstance(default_check_catalog_ids, list) or not all(isinstance(check_id, str) for check_id in default_check_catalog_ids)
            ):
                return HTTPStatus.BAD_REQUEST, {"error": "defaultCheckCatalogIds must be a list of strings or null"}
            updates["DefaultCheckCatalogIds"] = _current_check_ids(default_check_catalog_ids)

        if "DefaultCheckIds" in updates:
            logger.info(
                "Saved default health check selection: %d checks across %d components.",
                len(updates.get("DefaultCheckIds") or []), len(updates.get("DefaultAreaIds") or []),
            )

        if not updates:
            if ui_action == "resetDefaults":
                logger.info("Advanced settings defaults loaded by user; changes remain staged until Save.")
                return HTTPStatus.OK, {"ok": True}
            return HTTPStatus.BAD_REQUEST, {"error": "No recognized setting provided"}

        try:
            existing = _merge_settings(self.base_directory, updates)
        except (OSError, ValueError) as exc:
            logger.warning("Could not write settings.json: %s", exc)
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Could not save settings: {exc}"}

        if ui_action == "save":
            logger.info("Advanced settings saved by user; changes are now active.")

        if "Telemetry" in updates:
            _telemetry_settings_saved()

        return HTTPStatus.OK, {
            "settingsRevision": _settings_revision(existing),
            "theme": existing.get("Theme"),
            "logViewLevel": existing.get("LogViewLevel"),
            "reportExportNotes": existing.get("ReportExportNotes", "all"),
            "tcpTimeoutSeconds": existing.get("TcpTimeoutSeconds"),
            "vcfDestinationRelease": existing.get("VcfDestinationRelease"),
            "healthSummaryMaxPollAttempts": existing.get("HealthSummaryMaxPollAttempts"),
            "preUpgradeCheckSetMaxPollAttempts": existing.get("PreUpgradeCheckSetMaxPollAttempts"),
            "vsanHclMaxConcurrentHosts": existing.get("VsanHclMaxConcurrentHosts"),
            "vmHardwareMinimumVersion": existing.get("VmHardwareMinimumVersion"),
            "vmwareToolsMinimumVersions": _vmware_tools_minimum_versions(existing.get("VmwareToolsMinimumVersions")),
            "warnOnE1000Adapters": existing.get("WarnOnE1000Adapters") is True,
            **_get_hardware_collection_settings(self.base_directory, settings=existing),
            "scanMemoryLimitMiB": _get_scan_memory_limit_mib(self.base_directory, settings=existing),
            "scanMemoryAutomatic": _get_scan_memory_automatic(self.base_directory, settings=existing),
            "vsanHclAutoCheckForUpdates": existing.get("VsanHclAutoCheckForUpdates") is True,
            **_telemetry_settings_view(self.base_directory, settings=existing),
            "ariaOpsAlertLookbackDays": existing.get("AriaOpsAlertLookbackDays"),
            **{json_key: existing.get(settings_key) for json_key, settings_key in EXPIRATION_WARNING_THRESHOLD_SETTINGS},
            **{json_key: existing.get(settings_key) for json_key, settings_key, _ in DATASTORE_FREE_THRESHOLD_SETTINGS},
            "vmfsMinimumVersion": _vmfs_minimum_version(existing),
            "memoryWarningThresholdPercent": existing.get("MemoryWarningThresholdPercent"),
            "memoryCriticalThresholdPercent": existing.get("MemoryCriticalThresholdPercent"),
            "licenseUtilizationWarningPercent": existing.get("LicenseUtilizationWarningPercent"),
            "licenseUtilizationCriticalPercent": existing.get("LicenseUtilizationCriticalPercent"),
            **{json_key: existing.get(settings_key) for json_key, settings_key, _, _ in SNAPSHOT_THRESHOLD_SETTINGS},
            "credentialCheckTimeoutSeconds": existing.get("CredentialCheckTimeoutSeconds"),
            "skipAllChecks": _get_skip_all_checks(self.base_directory, settings=existing),
            "defaultCheckIds": existing.get("DefaultCheckIds"),
            "defaultAreaIds": existing.get("DefaultAreaIds"),
            "defaultCheckCatalogIds": existing.get("DefaultCheckCatalogIds"),
        }

    def _load_environment_types_or_error(self):
        try:
            return _load_environment_types(self.base_directory)
        except ValueError as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return None

    def _handle_environment_create(self, body: dict) -> None:
        with environments_transaction(self.base_directory):
            response = self._environment_create_response(body)
        if response is not None:
            self._send_json(*response)

    def _environment_create_response(self, body: dict):
        environment_types = self._load_environment_types_or_error()
        if environment_types is None:
            return
        environments = _load_environments(self.base_directory)
        error = _validate_environment_body(body, environments, environment_types)
        if error:
            return HTTPStatus.BAD_REQUEST, {"error": error}

        now = datetime.now(timezone.utc).isoformat()
        new_environment = {
            "id": _new_environment_id(),
            **_environment_fields_from_body(body, environment_types),
            "createdAt": now,
            "updatedAt": now,
        }
        environments.append(new_environment)
        _save_environments(self.base_directory, environments)
        return HTTPStatus.CREATED, new_environment

    def _handle_environment_update(self, environment_id: str, body: dict) -> None:
        with environments_transaction(self.base_directory):
            response = self._environment_update_response(environment_id, body)
        if response is not None:
            self._send_json(*response)

    def _environment_update_response(self, environment_id: str, body: dict):
        if _run_queue.has_active_item_for_environment(environment_id):
            return HTTPStatus.CONFLICT, {"error": "Cannot edit an environment while a run against it is queued or in progress"}
        environment_types = self._load_environment_types_or_error()
        if environment_types is None:
            return
        environments = _load_environments(self.base_directory)
        existing = next((env for env in environments if env["id"] == environment_id), None)
        if existing is None:
            return HTTPStatus.NOT_FOUND, {"error": f"No environment found with id {environment_id!r}"}

        if "expectedUpdatedAt" in body:
            expected = body["expectedUpdatedAt"]
            if expected is not None and not isinstance(expected, str):
                return HTTPStatus.BAD_REQUEST, {"error": "expectedUpdatedAt must be a timestamp string or null."}
            if expected != existing.get("updatedAt"):
                return HTTPStatus.CONFLICT, {
                    "error": "This environment changed after you opened it. Reopen the editor to review the saved changes before editing again."
                }

        error = _validate_environment_body(body, environments, environment_types, exclude_id=environment_id)
        if error:
            return HTTPStatus.BAD_REQUEST, {"error": error}

        existing.update(_environment_fields_from_body(body, environment_types))
        if body.get("migrationPath") != "Import" or ("importDestination" in body and body["importDestination"] is None):
            existing.pop("importDestination", None)
        updated_at = datetime.now(timezone.utc)
        try:
            previous = datetime.fromisoformat(existing.get("updatedAt", ""))
            if previous.tzinfo is not None and updated_at <= previous:
                updated_at = previous + timedelta(microseconds=1)
        except (TypeError, ValueError, OverflowError):
            pass
        existing["updatedAt"] = updated_at.isoformat()

        _save_environments(self.base_directory, environments)
        _clear_extension_target_caches(self.base_directory, environment_id)
        return HTTPStatus.OK, existing

    def _handle_environment_delete(self, environment_id: str) -> None:
        with environments_transaction(self.base_directory):
            response = self._environment_delete_response(environment_id)
        if response is not None:
            self._send_json(*response)

    def _environment_delete_response(self, environment_id: str):
        if _run_queue.has_active_item_for_environment(environment_id):
            return HTTPStatus.CONFLICT, {"error": "Cannot delete an environment while a run against it is queued or in progress"}

        environments = _load_environments(self.base_directory)
        remaining = [env for env in environments if env["id"] != environment_id]
        if len(remaining) == len(environments):
            return HTTPStatus.NOT_FOUND, {"error": f"No environment found with id {environment_id!r}"}

        _save_environments(self.base_directory, remaining)
        _clear_extension_target_caches(self.base_directory, environment_id)
        return HTTPStatus.OK, {"deleted": environment_id, "artifactsRetained": True, "erasureStatus": "not-requested"}

    def _run_validate_credentials_script(
        self, fqdn: str, username: str, password: str, root_password: str, aria_ops_credentials: list = None,
        aria_automation_credentials: list = None, aria_ops_for_logs_credentials: list = None,
        aria_vcenter_credentials: list = None, aria_guestos_endpoints: list = None,
        aria_ops_for_networks_credentials: list = None, run_target: dict = None, nsx_password: str = "",
        credential_attempt_id: str = "", vidm_credentials: list = None, vcf5_scope: dict | None = None
    ) -> dict:
        """Runs Invoke-VcfUpgradePrecheckValidateCredentials.ps1 (or, when run_target names a vSphere
        environment, Invoke-VcfUpgradePrecheckValidateVSphereCredentials.ps1 against its vCenter) once and returns its parsed result (or a
        synthesized failure dict on a timeout/start/parse failure) - shared by both the
        back-compat single-target body and the multi-environment items body in
        _handle_validate_credentials below."""
        is_vsphere = bool(run_target) and run_target.get("environmentType") == "vSphere"
        env = _build_launcher_env(self.base_directory, aria_guestos_endpoints=aria_guestos_endpoints)
        credentials = _build_launcher_credentials(
            password, root_password, aria_ops_credentials, aria_automation_credentials,
            aria_ops_for_logs_credentials, aria_vcenter_credentials,
            environment_type="vSphere" if is_vsphere else "VCF5", nsx_password=nsx_password,
            aria_ops_for_networks_credentials=aria_ops_for_networks_credentials, vidm_credentials=vidm_credentials
        )
        parameters = {"ConnectivityTimeoutSeconds": str(_get_tcp_timeout_seconds(self.base_directory))}
        if is_vsphere:
            script = VALIDATE_VSPHERE_CREDENTIALS_SCRIPT
            parameters.update(VCenterFqdn=fqdn, VCenterUser=username)
            if run_target.get("importSddcManagerPassword"):
                parameters.update(
                    ImportSddcManagerFqdn=run_target["importSddcManagerFqdn"],
                    ImportSddcManagerUser=run_target["importSddcManagerUser"],
                )
                credentials["VCF_UPGRADE_PRECHECK_SDDC_PASSWORD"] = run_target["importSddcManagerPassword"]
            if run_target.get("nsxManagerFqdn"):
                parameters.update(NsxManagerFqdn=run_target["nsxManagerFqdn"], NsxManagerUser=run_target["nsxManagerUser"])
        else:
            script = VALIDATE_CREDENTIALS_SCRIPT
            parameters.update(SddcManagerFqdn=fqdn, SddcManagerUser=username)
            parameters.update(vcf5_scope or {})
        env = powershell_script_env(env, script, parameters)

        # User-configurable rather than derived from the TCP timeout - this run walks SDDC
        # Manager, NSX Manager, every Aria endpoint, and guestOS root credential probes across
        # potentially several appliance nodes, so a single TCP-connect budget is too small to
        # size the whole sequence's timeout off of.
        try:
            completed = _execute_credential_check(self.base_directory, POWERSHELL_SCRIPT_COMMAND, env, _credential_input(credentials), credential_attempt_id)
        except CredentialCheckCancelled:
            return {"success": False, "cancelled": True, "error": "Credential Check was cancelled.", "phases": [], "domains": []}
        except subprocess.TimeoutExpired as exc:
            return {
                "success": False, "error": f"Credential validation timed out after {exc.timeout} seconds.",
                "rootCredentialTested": False, "rootCredentialSuccess": None, "rootCredentialError": None,
                "domains": [],
            }
        except OSError as exc:
            logger.error("Could not start credential validation: %s", redact_credentials(str(exc)))
            return {
                "success": False, "error": f"Could not start pwsh: {exc}",
                "rootCredentialTested": False, "rootCredentialSuccess": None, "rootCredentialError": None,
                "domains": [],
            }

        result = _extract_json_object(completed.stdout, "success")
        if result is None or not isinstance(result["success"], bool):
            logger.warning(
                "Credential validation for %s produced no parseable result (exit code %s). stdout tail: %r stderr tail: %r",
                fqdn, completed.returncode, redact_credentials(completed.stdout or "")[-_CREDENTIAL_LOG_TAIL_CHARS:],
                redact_credentials(completed.stderr or "")[-_CREDENTIAL_LOG_TAIL_CHARS:]
            )
            return {
                "success": False,
                "error": f"Credential validation did not return a result (pwsh exit code {completed.returncode}). Check the server log for details.",
                "rootCredentialTested": False, "rootCredentialSuccess": None, "rootCredentialError": None,
                "domains": [],
            }

        if completed.returncode != 0 and result.get("success"):
            logger.warning("Credential validation for %s reported success but PowerShell exited with code %s.",
                           fqdn, completed.returncode)
            return {
                "success": False,
                "error": f"Credential Check did not complete successfully (pwsh exit code {completed.returncode}).",
                "rootCredentialTested": False, "rootCredentialSuccess": None, "rootCredentialError": None,
                "phases": [], "domains": [],
            }

        if not result.get("success") and not result.get("error"):
            failures = [
                f"{phase.get('name') or 'Credential check'}: {phase.get('error') or 'Failed'}"
                for phase in (result.get("phases") or [])
                if isinstance(phase, dict) and phase.get("status") == "fail"
            ]
            result["error"] = "; ".join(failures) or "Credential validation failed. Check the live log for details."

        logger.info("Credential validation for %s: success=%s error=%s", fqdn, bool(result.get("success")), redact_credentials(str(result.get("error") or "")))
        response = {
            "success": bool(result.get("success")),
            "error": result.get("error"),
            "rootCredentialTested": bool(result.get("rootCredentialTested", False)),
            "rootCredentialSuccess": result.get("rootCredentialSuccess"),
            "rootCredentialError": result.get("rootCredentialError"),
        }
        # Preserve phases array from PowerShell if present (phase-based credential validation)
        if "phases" in result:
            response["phases"] = result.get("phases")
        response["domains"] = result.get("domains", [])
        return response

    def _validate_vsphere_credentials(self, environment: dict, raw_item: dict, password: str, root_password: str, *,
                                      requires_root: bool = True) -> dict:
        """Check a vSphere source and any optional destination or Aria credentials supplied."""
        environment_id = environment["id"]
        run_target = _environment_run_target(environment, raw_item)
        error = _vsphere_missing_password(run_target, root_password, requires_root=requires_root)
        if error:
            return {"environmentId": environment_id, "success": False, "error": error, "domains": []}
        if "importDestination" in raw_item or "importSddcManagerPassword" in raw_item:
            try:
                if "importDestination" not in raw_item:
                    raise ValueError("Select a saved destination SDDC Manager before verifying its password.")
                run_target.update(_import_sddc_manager_target(environment, raw_item))
            except ValueError as exc:
                return {"environmentId": environment_id, "success": False, "error": str(exc), "domains": []}
        integration_credentials = raw_item.get("integrationCredentials")
        outcome = self._run_validate_credentials_script(
            run_target["fqdn"], run_target["username"], password, root_password if requires_root else "",
            _resolve_aria_ops_credentials(environment, integration_credentials),
            _resolve_aria_automation_credentials(environment, integration_credentials),
            _resolve_aria_ops_for_logs_credentials(environment, integration_credentials),
            _resolve_aria_vcenter_credentials(environment, raw_item.get("ariaVCenterCredentials")),
            _resolve_aria_guestos_endpoints(environment),
            aria_ops_for_networks_credentials=_resolve_aria_ops_for_networks_credentials(environment, integration_credentials),
            vidm_credentials=_resolve_vidm_credentials(environment, integration_credentials),
            run_target=run_target, nsx_password=run_target.get("nsxPassword", ""),
            credential_attempt_id=str(raw_item.get("credentialAttemptId", "") or "")
        )
        outcome["environmentId"] = environment_id
        return outcome

    def _validate_vcf9_credentials(self, environment: dict, raw_item: dict, discovery_sequence: int, *,
                                   for_scan: bool = False, domain_selection: dict | None = None,
                                   skip_all_checks: bool = False, check_ids: list[str] | None = None,
                                   catalog: dict | None = None) -> dict:
        environment_id = environment["id"]
        is_vcf91 = environment.get("environmentType") == "VCF9.1"
        release = "VCF 9.1" if is_vcf91 else "VCF 9.0"
        try:
            use_catalog = catalog or {}
            selected_ids = [] if skip_all_checks else (check_ids or [])
            manager_domains = {}
            if for_scan and not skip_all_checks:
                if selected_ids and all(check_id in use_catalog for check_id in selected_ids):
                    groups = {check_id: vcf9_check_group(check_id, use_catalog[check_id], environment["environmentType"])
                              for check_id in selected_ids}
                    if "manager" in groups.values():
                        manager_domains = _vcf9_manager_domains(domain_selection or {}, environment_id)
                    groups = _vcf9_scope_check_groups(groups, environment, manager_domains)
                    selected_ids = list(groups)
                    if "manager" not in groups.values():
                        manager_domains = {}
                else:
                    manager_domains = _vcf9_manager_domains(domain_selection or {}, environment_id)
            roles = _vcf9_preflight_roles(
                selected_ids, use_catalog, environment["environmentType"], skip_all_checks,
            ) if for_scan else None
            partial_discovery = any(domains == [] for domains in manager_domains.values())
            supplied = [entry for entry in (raw_item.get("credentials") or []) if isinstance(entry, dict) and entry.get("role") == "sddc_manager"]
            include_root = environment.get("enableRootCredentialChecks") is True and (
                bool(supplied) and all(entry.get("rootPassword") for entry in supplied) if not for_scan
                else not skip_all_checks and any(use_catalog.get(check_id, {}).get("requiresSddcManagerRootCredential") is True
                                                 for check_id in selected_ids)
            )
            credentials = resolve_vcf9_run_credentials(environment, raw_item, include_manager_root=include_root,
                                                       include_supplied_manager_roots=for_scan and roles is None,
                                                       manager_domains=manager_domains,
                                                       required_roles=(roles or {"sddc_manager"}) if for_scan else None)
            if roles is not None:
                credentials = [entry for entry in credentials if entry["role"] in roles]
            if for_scan and not any(entry["role"] == "sddc_manager" for entry in credentials):
                raise ValueError("Select at least one SDDC Manager domain for Credential Check.")
            if for_scan and (skip_all_checks or selected_ids or any(manager_domains.values())):
                scope = _vcf9_stored_credential_scope(
                    selected_ids, use_catalog, environment["environmentType"], skip_all_checks,
                ) if skip_all_checks or selected_ids else {"vcenter": True, "nsx": True, "includeManagement": False}
                for entry in credentials:
                    if entry["role"] == "sddc_manager":
                        manager = entry["fqdn"].strip().rstrip(".").lower()
                        entry["storedCredentialScope"] = {**scope, "domains": manager_domains.get(manager)}
        except ValueError as exc:
            return {"environmentId": environment_id, "success": False, "error": str(exc), "phases": [], "domains": []}
        env = _build_launcher_env(self.base_directory)
        credential_input = _credential_input({"VCF_UPGRADE_PRECHECK_VCF9_CREDENTIALS_JSON": json.dumps(credentials)})
        attempt_id = raw_item.get("credentialAttemptId") or ""
        try:
            completed = _execute_credential_check(
                self.base_directory,
                ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(VALIDATE_VCF9_CREDENTIALS_SCRIPT),
                 *(["-EnvironmentType", "VCF9.1"] if is_vcf91 else [])],
                env, credential_input, attempt_id,
            )
        except CredentialCheckCancelled:
            return {"environmentId": environment_id, "success": False, "cancelled": True,
                    "error": "Credential Check was cancelled.", "phases": [], "domains": []}
        except subprocess.TimeoutExpired as exc:
            logger.warning(f"{release} credential validation for environment %s timed out after %s seconds.", environment_id, exc.timeout)
            return {"environmentId": environment_id, "success": False,
                    "error": f"{release} credential validation timed out after {exc.timeout} seconds.", "phases": [], "domains": []}
        except OSError as exc:
            logger.error(f"Could not start {release} credential validation for environment %s: %s", environment_id, redact_credentials(str(exc)))
            return {"environmentId": environment_id, "success": False,
                    "error": f"Could not start {release} credential validation.", "phases": [], "domains": []}
        result = _extract_json_object(completed.stdout, "success")
        if result is None or not isinstance(result["success"], bool):
            logger.warning(
                f"{release} credential validation for environment %s produced no parseable result (exit code %s). stdout tail: %r stderr tail: %r",
                environment_id, completed.returncode, redact_credentials(completed.stdout or "")[-_CREDENTIAL_LOG_TAIL_CHARS:],
                redact_credentials(completed.stderr or "")[-_CREDENTIAL_LOG_TAIL_CHARS:]
            )
            return {"environmentId": environment_id, "success": False,
                    "error": f"{release} credential validation did not return a result (pwsh exit code {completed.returncode}). Check the server log for details.",
                    "phases": [], "domains": []}
        if completed.returncode != 0 and result.get("success"):
            logger.warning("%s credential validation for environment %s reported success but PowerShell exited with code %s.",
                           release, environment_id, completed.returncode)
            return {"environmentId": environment_id, "success": False,
                    "error": f"{release} Credential Check did not complete successfully (pwsh exit code {completed.returncode}).",
                    "phases": [], "domains": []}
        success = completed.returncode == 0 and bool(result.get("success"))
        logger.info(
            f"{release} credential validation for environment %s: success=%s exit code=%s error=%s",
            environment_id, success, completed.returncode, redact_credentials(str(result.get("error") or ""))
        )
        domains = _enrich_discovered_domains(environment, result.get("domains") or [])
        if success and domains and not self._remember_discovered_domains(
            environment, domains, discovery_sequence, publish=not partial_discovery,
        ):
            return {"environmentId": environment_id, "success": False,
                    "error": "The environment changed or a newer discovery finished during Credential Check. Run Credential Check again.",
                    "phases": [], "domains": []}
        return {"environmentId": environment_id, "success": success,
                "error": None if success else (result.get("error") or f"{release} credential validation failed."),
                "phases": result.get("phases") or [], "domains": domains}

    def _handle_validate_credentials(self, body: dict) -> None:
        if body.get("environmentType") in ("VCF9", "VCF9.1"):
            self._send_json(HTTPStatus.CONFLICT, {"error": "VCF 9.0 scans are not available yet." if body.get("environmentType") == "VCF9" else "Choose a saved VCF 9.1 environment for this scan."})
            return
        raw_items = body.get("items")
        if isinstance(raw_items, list) and raw_items:
            for_scan = body.get("forScan", False)
            if not isinstance(for_scan, bool):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "forScan must be a boolean."})
                return
            raw_check_ids = body.get("checkIds", []) if for_scan else []
            if not isinstance(raw_check_ids, list) or not all(isinstance(check_id, str) for check_id in raw_check_ids):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "checkIds must be a list of check IDs."})
                return
            check_ids = _current_check_ids(raw_check_ids)
            catalog = _load_check_catalog(self.base_directory) if check_ids else {}
            skip_all_checks = for_scan and _get_skip_all_checks(self.base_directory)
            partner_ids = [check_id for check_id in check_ids if check_id.startswith("custom.")]
            if partner_ids and not skip_all_checks:
                try:
                    extensions = validate_extensions(self.base_directory, "ValidateSelected", selectedIds=partner_ids)
                    catalog.update(_partner_credential_catalog(extensions["validPackages"]))
                except ExtensionValidatorError as exc:
                    logger.warning("Partner credential scope unavailable: %s", exc)
            legacy_domains = _legacy_domain_selection(body if for_scan else {})
            domain_selection = {
                "domains_by_manager": _parse_domains_by_manager(body.get("domainsByManager")),
                "selected_domains_by_manager": _parse_domains_by_manager(body.get("selectedDomainsByManager"), allow_all=True),
            } if for_scan else None
            for item in raw_items:
                if not isinstance(item, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Credential Check items must be objects."})
                    return
                attempt = item.get("credentialAttemptId", "")
                if not isinstance(attempt, str) or (attempt and not CREDENTIAL_ATTEMPT_ID.fullmatch(attempt)):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Credential Check attempt ID."})
                    return
            discovery_sequence = _next_discovery_sequence()
            environments = {env["id"]: env for env in _load_environments(self.base_directory)}
            results = []
            for raw_item in raw_items:
                environment_id = str(raw_item.get("environmentId", "")).strip()
                environment = environments.get(environment_id)
                if not environment:
                    results.append({"environmentId": environment_id, "success": False, "error": f"Unknown environment id: {environment_id!r}"})
                    continue
                if environment.get("environmentType") in {"VCF9", "VCF9.1"}:
                    results.append(self._validate_vcf9_credentials(
                        environment, raw_item, discovery_sequence, for_scan=for_scan, domain_selection=domain_selection,
                        skip_all_checks=skip_all_checks, check_ids=check_ids, catalog=catalog,
                    ))
                    continue
                password = str(raw_item.get("password", "") or "")
                if not password:
                    results.append({"environmentId": environment_id, "success": False, "error": "A password is required"})
                    continue
                try:
                    root_password = str(raw_item.get("rootPassword", "") or "")
                    credential_environment, raw_item = _scope_legacy_credentials(
                        environment, raw_item, [] if skip_all_checks else check_ids, catalog,
                        skip_all_checks=skip_all_checks,
                    )
                    if environment.get("environmentType", "VCF5") == "vSphere":
                        requires_root = _vsphere_requires_root(check_ids, catalog, skip_all_checks=skip_all_checks)
                        if skip_all_checks or (check_ids and "vcenter_adoption_appliance_placement" not in check_ids):
                            raw_item = {key: value for key, value in raw_item.items()
                                        if key not in {"importDestination", "importSddcManagerPassword"}}
                        results.append(self._validate_vsphere_credentials(
                            credential_environment, raw_item, password, root_password, requires_root=requires_root,
                        ))
                        continue
                    if skip_all_checks or (for_scan and not _vcf5_requires_root(check_ids, catalog)):
                        root_password = ""
                    aria_vcenter_credentials = _resolve_aria_vcenter_credentials(credential_environment, raw_item.get("ariaVCenterCredentials"))
                except ValueError as exc:
                    results.append({"environmentId": environment_id, "success": False, "error": str(exc)})
                    continue
                integration_credentials = raw_item.get("integrationCredentials")
                aria_ops_credentials = _resolve_aria_ops_credentials(credential_environment, integration_credentials)
                aria_automation_credentials = _resolve_aria_automation_credentials(credential_environment, integration_credentials)
                aria_ops_for_logs_credentials = _resolve_aria_ops_for_logs_credentials(credential_environment, integration_credentials)
                aria_ops_for_networks_credentials = _resolve_aria_ops_for_networks_credentials(credential_environment, integration_credentials)
                vidm_credentials = _resolve_vidm_credentials(credential_environment, integration_credentials)
                aria_guestos_endpoints = _resolve_aria_guestos_endpoints(credential_environment)
                domains, _ = _domains_for_run_item(legacy_domains, environment_id)
                worker_scope = _vcf5_preflight_parameters(
                    check_ids, catalog, domains, skip_all_checks=skip_all_checks, root_password=root_password,
                )
                outcome = self._run_validate_credentials_script(
                    environment["sddcManagerFqdn"], environment["sddcManagerUser"], password, root_password,
                    aria_ops_credentials, aria_automation_credentials, aria_ops_for_logs_credentials,
                    aria_vcenter_credentials, aria_guestos_endpoints,
                    aria_ops_for_networks_credentials=aria_ops_for_networks_credentials,
                    vidm_credentials=vidm_credentials,
                    credential_attempt_id=str(raw_item.get("credentialAttemptId", "") or ""),
                    **({"vcf5_scope": worker_scope} if worker_scope else {}),
                )
                outcome["environmentId"] = environment_id
                outcome["domains"] = _enrich_discovered_domains(environment, outcome.get("domains") or [])
                self._publish_vcf5_discovery(environment, outcome, discovery_sequence, worker_scope=worker_scope)
                results.append(outcome)
            self._send_json(HTTPStatus.OK, {"results": results})
            return

        fqdn = str(body.get("fqdn", "")).strip()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", "") or "")
        root_password = str(body.get("rootPassword", "") or "")

        if not fqdn or not username or not password:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "fqdn, username, and password are required"})
            return
        cli_error = reject_unsafe_cli_value(fqdn, "fqdn") or reject_unsafe_cli_value(username, "username")
        if cli_error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": cli_error})
            return

        self._send_json(HTTPStatus.OK, self._run_validate_credentials_script(fqdn, username, password, root_password))

    def _handle_run_cancel(self, body: dict) -> None:
        """Terminates the active launcher subprocess and drops the rest of the queue, so a
        browser-side cancel actually stops the server-side run instead of only resetting the
        tab's own isRunning flag - previously the orphaned pwsh process (and RunQueue's own
        process reference) lived on, failing the next /api/run/start with "A run is already in
        progress" until it happened to exit on its own. A body of {"scope": "current"} cancels
        only the running item and lets the rest of the queue continue."""
        current_only = body.get("scope") == "current"
        target_id = body.get("runId" if current_only else "batchId")
        if not isinstance(target_id, str) or not target_id:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "A scan identity is required to cancel."})
            return
        if not _run_queue.cancel(current_only=current_only, target_id=target_id, require_target=True):
            self._send_json(HTTPStatus.CONFLICT, {"error": "That scan has already ended or changed. Refreshing scan status."})
            return
        self._send_json(HTTPStatus.OK, {"cancelled": True})

    def _handle_run_force_clear(self, body: dict) -> None:
        """Clear queue state only after every launcher has released ownership."""
        target = body.get("batchId")
        if "batchId" not in body or (target is not None and (not isinstance(target, str) or not target)):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "The current scan batch identity is required to force clear."})
            return
        try:
            matched = _run_queue.force_clear(self.base_directory, expected_batch_id=target, require_target=True)
        except OSError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        if not matched:
            self._send_json(HTTPStatus.CONFLICT, {"error": "The scan batch has changed. Refresh scan status before using Force Clear."})
            return
        self._send_json(HTTPStatus.OK, {"forcedCleared": True, "message": "Run state cleared. You can now start a new scan."})

    def _run_check_selection(self, body: dict, *, skip_all_checks: bool = False) -> dict | None:
        catalog = _load_check_catalog(self.base_directory)
        root_credential_ids = set(_root_credential_check_ids(catalog, sddc_manager_only=True))
        rerun_issues = body.get("rerunIssues", False)
        if not isinstance(rerun_issues, bool):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "rerunIssues must be a boolean"})
            return None
        rerun_skipped_hosts = body.get("rerunSkippedHosts", False)
        if not isinstance(rerun_skipped_hosts, bool) or (rerun_skipped_hosts and not rerun_issues):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "rerunSkippedHosts must be a boolean and requires rerunIssues"})
            return None
        explicit_check_ids = body.get("checkIds")
        if isinstance(explicit_check_ids, list) and (explicit_check_ids or skip_all_checks):
            candidate_ids = _current_check_ids([str(check_id) for check_id in explicit_check_ids])
        else:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "A non-empty checkIds array is required"})
            return None
        partner_ids = [check_id for check_id in candidate_ids if check_id.startswith("custom.")]
        unknown_ids = [check_id for check_id in candidate_ids if check_id not in catalog and check_id not in partner_ids]
        if unknown_ids:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown check id(s): {', '.join(unknown_ids)}"})
            return None
        if skip_all_checks:
            candidate_ids = []
            partner_ids = []
        extensions = None
        if partner_ids:
            try:
                extensions = validate_extensions(self.base_directory, "ValidateSelected", selectedIds=partner_ids)
            except ExtensionValidatorError as exc:
                logger.warning("Partner extension run validation unavailable: %s", exc)
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
                return None
            valid_ids = {package["id"] for package in extensions["validPackages"]}
            invalid_ids = [check_id for check_id in partner_ids if check_id not in valid_ids]
            if extensions["settings"]["status"] != "Valid" or invalid_ids:
                self._send_json(HTTPStatus.BAD_REQUEST, {
                    "error": "Selected partner extensions are missing or invalid.",
                    "extensionSettings": extensions["settings"],
                    "extensionDiagnostics": extensions["diagnostics"],
                })
                return None
            unavailable = [package["id"] for package in extensions["validPackages"] if not _partner_adapter_available(package)]
            if unavailable:
                self._send_json(HTTPStatus.CONFLICT, {
                    "error": "Runtime adapter is unavailable for partner check(s): " + ", ".join(unavailable)
                })
                return None
        domains_by_manager = _parse_domains_by_manager(body.get("domainsByManager"))
        selected_domains_by_manager = _parse_domains_by_manager(body.get("selectedDomainsByManager"), allow_all=True)
        return {"candidate_ids": candidate_ids, "partner_ids": partner_ids, "catalog": catalog,
                "root_credential_ids": root_credential_ids, "skip_all_checks": skip_all_checks, "rerun_issues": rerun_issues,
                "rerun_skipped_hosts": rerun_skipped_hosts,
                **_legacy_domain_selection(body),
                "domains_by_manager": domains_by_manager, "selected_domains_by_manager": selected_domains_by_manager,
                "extensions": extensions}

    def _saved_run_items(self, raw_items: list, selection: dict) -> list | None:
        environments = {env["id"]: env for env in _load_environments(self.base_directory)}
        catalog = _load_check_catalog(self.base_directory)
        credential_catalog = {**catalog, **_partner_credential_catalog((selection.get("extensions") or {}).get("validPackages", []))}
        queue_items = []
        skipped_for_checks = 0
        skip_all_checks = selection.get("skip_all_checks", False)
        for raw_item in raw_items:
            environment_id = str(raw_item.get("environmentId", "")).strip()
            environment = environments.get(environment_id)
            if not environment:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown environment id: {environment_id!r}"})
                return None
            environment_type = environment.get("environmentType", "VCF5")
            environment_selection = _selection_for_environment_type(selection, catalog, environment_type)
            if not environment_selection["candidate_ids"] and not skip_all_checks:
                logger.info("Skipping environment %s: none of the selected checks support its environment type.", environment["name"])
                skipped_for_checks += 1
                continue
            if environment_type in {"VCF9", "VCF9.1"}:
                try:
                    queue_items.append(_build_vcf9_queue_item(self.base_directory, environment, raw_item, environment_selection))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{environment['name']}: {exc}"})
                    return None
                continue
            item_domains, skip_environment = ([], False) if skip_all_checks or environment_type == "vSphere" \
                else _domains_for_run_item(selection, environment_id)
            if skip_environment:
                logger.info("Skipping environment %s: none of the selected domains belong to it.", environment["name"])
                continue
            password = str(raw_item.get("password", "") or "")
            if not password:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"A password is required for environment {environment['name']!r}"})
                return None
            root_password = str(raw_item.get("rootPassword", "") or "")
            environment_candidates = environment_selection["candidate_ids"]
            if selection["rerun_issues"] and not skip_all_checks:
                findings_path = _findings_dir(self.base_directory) / _findings_slug_for_name(self.base_directory, environment["name"]) / "latest.json"
                try:
                    environment_candidates = _issue_check_ids(_load_latest_findings_json(findings_path), environment_selection["candidate_ids"], selection.get("rerun_skipped_hosts", False))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{environment['name']}: {exc}"})
                    return None
                if not environment_candidates:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{environment['name']}: No selected checks match the rerun options in the previous report."})
                    return None
            if environment_type == "VCF5" and (skip_all_checks or not _vcf5_requires_root(environment_candidates, catalog)):
                root_password = ""
            item_check_ids = environment_candidates if root_password or environment_type == "vSphere" else [
                check_id for check_id in environment_candidates if check_id not in selection["root_credential_ids"]]
            if not item_check_ids and not skip_all_checks:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"No checks to run for environment {environment['name']!r} - every selected check requires the SDDC Manager root password, which was not provided"})
                return None
            credential_environment, raw_item = _scope_legacy_credentials(
                environment, raw_item, item_check_ids, credential_catalog, skip_all_checks=skip_all_checks,
            )
            run_target = _environment_run_target(credential_environment, raw_item)
            if environment_type == "vSphere":
                requires_root = _vsphere_requires_root(item_check_ids, credential_catalog, skip_all_checks=skip_all_checks)
                if not requires_root:
                    root_password = ""
                error = _vsphere_missing_password(run_target, root_password, requires_root=requires_root)
                if error:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{error} for environment {environment['name']!r}"})
                    return None
            try:
                aria_vcenter_credentials = _resolve_aria_vcenter_credentials(credential_environment, raw_item.get("ariaVCenterCredentials"))
                if "vcenter_adoption_appliance_placement" in item_check_ids:
                    run_target.update(_import_sddc_manager_target(environment, raw_item))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return None
            integration_credentials = raw_item.get("integrationCredentials")
            queue_items.append({
                "environmentId": environment_id, "name": environment["name"],
                "findingsSlug": _findings_slug_for_name(self.base_directory, environment["name"]),
                **run_target,
                "password": password, "rootPassword": root_password,
                "ariaOpsCredentials": _resolve_aria_ops_credentials(credential_environment, integration_credentials),
                "ariaAutomationCredentials": _resolve_aria_automation_credentials(credential_environment, integration_credentials),
                "ariaOpsForLogsCredentials": _resolve_aria_ops_for_logs_credentials(credential_environment, integration_credentials),
                "ariaOpsForNetworksCredentials": _resolve_aria_ops_for_networks_credentials(credential_environment, integration_credentials),
                "vidmCredentials": _resolve_vidm_credentials(credential_environment, integration_credentials),
                "ariaVCenterCredentials": aria_vcenter_credentials,
                "checkIds": item_check_ids,
                "domains": item_domains, "domainExecution": True,
                "status": "pending", "runId": None, "totalChecks": len(item_check_ids),
            })
        if not queue_items:
            message = "None of the selected checks support the selected environment types." if skipped_for_checks == len(raw_items) \
                else "None of the selected domains belong to the selected environments."
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": message})
            return None
        return queue_items

    def _flat_run_item(self, body: dict, selection: dict) -> dict | None:
        fqdn = str(body.get("fqdn", "")).strip()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", "") or "")
        root_password = str(body.get("rootPassword", "") or "")
        if not fqdn or not username or not password:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "fqdn, username, and password are required"})
            return None
        cli_error = reject_unsafe_cli_value(fqdn, "fqdn") or reject_unsafe_cli_value(username, "username")
        if cli_error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": cli_error})
            return None
        if selection["rerun_issues"]:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Rerun requires a saved environment. Select an environment in Run Scan."})
            return None
        item_check_ids = selection["candidate_ids"] if root_password else [
            check_id for check_id in selection["candidate_ids"] if check_id not in selection["root_credential_ids"]]
        if not item_check_ids and not selection.get("skip_all_checks"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No checks to run - every selected check requires the SDDC Manager root password, which was not provided"})
            return None
        if bool(body.get("saveUsername", False)):
            try:
                _merge_settings(self.base_directory, {"SddcManagerFqdn": fqdn, "SddcManagerUser": username})
            except (OSError, ValueError) as exc:
                logger.warning("Could not write settings.json: %s", exc)
        return {
            "environmentId": None, "name": fqdn, "fqdn": fqdn, "username": username,
            "password": password, "rootPassword": root_password,
            "checkIds": item_check_ids, "domains": [] if selection.get("skip_all_checks") else selection["selected_domains"],
            "status": "pending", "runId": None, "totalChecks": len(item_check_ids),
        }

    def _handle_run_start(self, body: dict) -> None:
        with environments_transaction(self.base_directory), _extensions_lock:
            response = self._run_start_response(body)
        if response is not None:
            self._send_json(*response)

    def _run_start_response(self, body: dict):
        if body.get("environmentType") in ("VCF9", "VCF9.1"):
            return HTTPStatus.CONFLICT, {"error": "VCF 9.0 scans are not available yet." if body.get("environmentType") == "VCF9" else "Choose a saved VCF 9.1 environment for this scan."}
        if isinstance(body.get("items"), list) and body["items"]:
            for raw_item in body["items"]:
                if isinstance(raw_item, dict) and raw_item.get("environmentType") in ("VCF9", "VCF9.1"):
                    return HTTPStatus.CONFLICT, {"error": "VCF 9.0 scans are not available yet." if raw_item.get("environmentType") == "VCF9" else "Choose a saved VCF 9.1 environment for this scan."}
        try:
            settings = _load_settings(self.base_directory)
            if not isinstance(settings, dict):
                raise ValueError("settings.json must contain a JSON object")
        except (OSError, ValueError) as exc:
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Could not start any queued run - Could not load scan settings: {exc}",
                                                      "batchId": None}
        skip_all_checks = _get_skip_all_checks(self.base_directory, settings=settings)
        extension_test = body.get("extensionTest")
        if skip_all_checks and extension_test is not None:
            return HTTPStatus.CONFLICT, {"error": "Turn off Skip all validation checks to run a partner extension test."}
        selection = self._run_check_selection(body, skip_all_checks=skip_all_checks)
        if selection is None:
            return
        candidate_ids = selection["candidate_ids"]
        partner_ids = selection["partner_ids"]
        rerun_issues = selection["rerun_issues"]
        extensions = selection["extensions"]
        raw_items = body.get("items")
        if isinstance(raw_items, list) and raw_items:
            queue_items = self._saved_run_items(raw_items, selection)
            if queue_items is None:
                return
        else:
            flat_item = self._flat_run_item(body, selection)
            if flat_item is None:
                return
            queue_items = [flat_item]

        if extension_test is not None:
            if (not isinstance(extension_test, dict) or len(candidate_ids) != 1 or len(partner_ids) != 1
                    or len(queue_items) != 1 or rerun_issues or not queue_items[0].get("environmentId")
                    or not isinstance(extension_test.get("endpointId"), str)
                    or not isinstance(extension_test.get("showEngineOutput", False), bool)):
                return HTTPStatus.BAD_REQUEST, {"error": "A package test requires one saved environment, one partner check, and one endpoint."}
            environment = next((env for env in _load_environments(self.base_directory) if env["id"] == queue_items[0]["environmentId"]), None)
            descriptor = next((package for package in extensions["validPackages"] if package["id"] == candidate_ids[0]), None)
            endpoint_id = extension_test["endpointId"]
            if (environment is None or descriptor is None or
                    endpoint_id not in {target["id"] for target in _extension_test_targets(environment, descriptor["targetType"], self.base_directory)}):
                return HTTPStatus.BAD_REQUEST, {"error": "The selected endpoint does not match this package and environment."}
            queue_items[0]["extensionTestTarget"] = endpoint_id
            queue_items[0]["showExtensionTestOutput"] = extension_test.get("showEngineOutput", False)

        _run_queue.is_active(self.base_directory)

        for item in queue_items:
            item["_telemetryScanIntent"] = _telemetry_scan_intent(item, selection)
        result = _run_queue.start(self.base_directory, queue_items, settings=settings)

        if result.get("conflict"):
            return HTTPStatus.CONFLICT, {"error": "A run is already in progress", "batchId": result["batchId"]}
        if not result["started"]:
            detail = "; ".join(result["blockReasons"])
            if result.get("insufficientHostMemory"):
                error = (
                    "There isn’t enough available memory on the computer running VCF Upgrade PreCheck to start a scan. "
                    "Close unused applications on that computer, then run the scan again. "
                    "If the scan still won’t start, add RAM to the computer or give the virtual machine more memory."
                )
                if detail:
                    error += f" Other startup errors also affected the queue. {detail}"
            else:
                error = f"Could not start any queued run - {detail or 'no reason was recorded'}"
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": error, "batchId": result.get("batchId")}

        # Never log the request body/env - only run metadata.
        return HTTPStatus.ACCEPTED, {
            "runId": result["runId"],
            "batchId": result["batchId"],
            "totalChecks": queue_items[0]["totalChecks"],
            "startedAt": result["startedAt"],
            "queueLength": len(queue_items),
            }


def _in_windows_job_object() -> "bool | None":
    """Return whether this process is inside a Windows job object, or None when it cannot be determined."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        in_job = wintypes.BOOL()
        if not ctypes.windll.kernel32.IsProcessInJob(ctypes.windll.kernel32.GetCurrentProcess(), None, ctypes.byref(in_job)):
            return None
        return bool(in_job.value)
    except (AttributeError, OSError):
        return None


_HOST_DETAILS_COMMAND = r"""
$ErrorActionPreference = 'Stop'
$details = @{ memoryBytes = $null; physicalCores = $null; powerCliVersion = 'not installed' }
try {
    $module = Get-Module -ListAvailable -Name VCF.PowerCLI |
        Sort-Object -Property Version -Descending | Select-Object -First 1
    if ($module) { $details.powerCliVersion = $module.Version.ToString() }
} catch { $details.powerCliVersion = 'unknown' }
try {
    if ($IsWindows) {
        $details.memoryBytes = (Get-CimInstance -ClassName Win32_ComputerSystem).TotalPhysicalMemory
    } elseif ($IsMacOS) {
        $value = & /usr/sbin/sysctl -n hw.memsize
        if ($LASTEXITCODE -eq 0) { $details.memoryBytes = [long]$value }
    } elseif ($IsLinux) {
        $memory = [IO.File]::ReadAllText('/proc/meminfo')
        if ($memory -match '(?m)^MemTotal:\s+(\d+)\s+kB') {
            $details.memoryBytes = [long]$Matches[1] * 1024
        }
    }
} catch { $details.memoryBytes = $null }
try {
    if ($IsWindows) {
        $details.physicalCores = (Get-CimInstance -ClassName Win32_Processor |
            Measure-Object -Property NumberOfCores -Sum).Sum
    } elseif ($IsMacOS) {
        $value = & /usr/sbin/sysctl -n hw.physicalcpu
        if ($LASTEXITCODE -eq 0) { $details.physicalCores = [int]$value }
    } elseif ($IsLinux) {
        $cpuinfo = [IO.File]::ReadAllText('/proc/cpuinfo')
        $processorIds = [regex]::Matches($cpuinfo, '(?m)^processor[ \t]*:[ \t]*([0-9]+)[ \t]*\r?$')
        $processors = $cpuinfo -split '(?:\r?\n){2,}'
        $cores = @(foreach ($processor in $processors) {
            if ($processor -match '(?m)^physical id\s*:\s*(\d+)') {
                $socket = $Matches[1]
                if ($processor -match '(?m)^core id\s*:\s*(\d+)') { "$socket-$($Matches[1])" }
            }
        })
        if ($cores.Count -ne $processorIds.Count) {
            $cores = @(foreach ($processorId in $processorIds) {
                $id = $processorId.Groups[1].Value
                $siblings = [IO.File]::ReadAllText("/sys/devices/system/cpu/cpu$id/topology/core_cpus_list").Trim()
                if ($siblings -notmatch '^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$') { break }
                $siblings
            })
        }
        if ($cores.Count -gt 0 -and $cores.Count -eq $processorIds.Count) {
            $details.physicalCores = @($cores | Sort-Object -Unique).Count
        }
    }
} catch { $details.physicalCores = $null }
$details | ConvertTo-Json -Compress
"""


def _execution_host_details() -> dict:
    """Probe local hardware and installed PowerCLI without importing the PowerCLI modules."""
    try:
        completed = _run_powershell(
            ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _HOST_DETAILS_COMMAND],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=True,
            timeout=10, **_NO_WINDOW_KWARGS,
        )
        details = json.loads(completed.stdout)
        if isinstance(details, dict):
            return details
        logger.info("Execution host hardware and PowerCLI probe returned an unexpected result.")
    except subprocess.CalledProcessError as exc:
        detail = redact_credentials(exc.stderr or "").strip()[-_CREDENTIAL_LOG_TAIL_CHARS:]
        logger.info("Execution host hardware and PowerCLI probe exited with code %s. stderr: %r",
                    exc.returncode, detail or "no stderr output")
    except subprocess.TimeoutExpired as exc:
        logger.info("Execution host hardware and PowerCLI probe timed out after %s seconds.", exc.timeout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        detail = redact_credentials(str(exc))[:_CREDENTIAL_LOG_TAIL_CHARS]
        logger.info("Execution host hardware and PowerCLI detection unavailable (%s). Details: %r",
                    type(exc).__name__, detail)
    return {}


def _positive_host_number(value):
    """Keep unavailable or invalid measurements distinct from real hardware counts."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _log_startup_environment(base_directory: Path, port: int) -> None:
    """Record the process environment so a server that later disappears can be diagnosed from its log."""
    container_detected = os.environ.get("VCF_UPGRADE_PRECHECK_IN_CONTAINER") == "1" or (
        sys.platform.startswith("linux")
        and (os.path.isfile("/.dockerenv") or os.path.isfile("/run/.containerenv"))
    )
    logger.info(
        "Process: pid=%s ppid=%s python=%s (%s) platform=%s cwd=%s container=%s",
        os.getpid(), os.getppid(), sys.version.split()[0], sys.executable, sys.platform, Path.cwd(),
        "detected" if container_detected else "not-detected",
    )
    logger.info(
        "Workspace: base_directory=%s port=%s windows_job_object=%s",
        base_directory, port, _in_windows_job_object(),
    )
    os_release = platform.platform()
    if sys.platform.startswith("linux"):
        try:
            distribution = platform.freedesktop_os_release().get("PRETTY_NAME", "")
            if distribution:
                os_release = f"{distribution} ({os_release})"
        except OSError:
            pass
    logger.info("Execution host OS: %s", os_release)


def _log_execution_host_details() -> None:
    details = _execution_host_details()
    memory_bytes = _positive_host_number(details.get("memoryBytes"))
    memory_gib = f"{memory_bytes / (1024 ** 3):.2f}" if memory_bytes else "unknown"
    logger.info(
        "Execution host: physical_memory_gib=%s physical_cpu_cores=%s logical_processors=%s "
        "installed_VCF.PowerCLI=%s",
        memory_gib, _positive_host_number(details.get("physicalCores")) or "unknown",
        os.cpu_count() or "unknown", details.get("powerCliVersion") or "unknown",
    )


def _install_exit_diagnostics() -> None:
    """Route uncaught exceptions and interpreter exit to the server log."""
    previous_hook = sys.excepthook

    def _log_uncaught(exc_type, exc_value, exc_traceback):
        logger.critical("Uncaught exception - server is exiting.", exc_info=(exc_type, exc_value, exc_traceback))
        _telemetry_server_error("unhandled_exception")
        previous_hook(exc_type, exc_value, exc_traceback)

    sys.excepthook = _log_uncaught
    atexit.register(lambda: logger.info("Server process %s exiting.", os.getpid()))


def main() -> None:
    parser = argparse.ArgumentParser(description="VcfUpgradePrecheck local report viewer and launcher")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument(
        "--container-listener",
        action="store_true",
        help="Listen on the container's network interface for Docker loopback port publishing",
    )
    parser.add_argument(
        "--base-directory",
        type=Path,
        default=None,
        help="VcfUpgradePrecheck user working directory (contains Findings/, Logs/, Run/, etc.)",
    )
    parser.add_argument(
        "--pid-file",
        type=Path,
        default=None,
        help="Path to write the server PID after binding (used by Manage-VcfUpgradePrecheckServer.py)",
    )
    args = parser.parse_args()
    if args.pid_file is not None and args.base_directory is None:
        parser.error("--base-directory is required when --pid-file is supplied")
    if args.base_directory is None:
        args.base_directory = Path.home() / "VcfUpgradePrecheck"
    # Resolve to an absolute path unconditionally, even though the default is already
    # absolute - argparse's type=Path does not resolve a relative --base-directory value
    # passed explicitly, and this directory is embedded verbatim into the launcher
    # subprocess's VcfUpgradePrecheckBaseDirectory env var (_build_launcher_env below). A relative
    # value there would resolve against the pwsh subprocess's inherited CWD instead of this
    # server's intended data directory, scattering Findings/Logs wherever the server happened
    # to be started from.
    args.base_directory = args.base_directory.expanduser().resolve()
    try:
        with server_workspace_lock(args.base_directory):
            try:
                _serve_workspace(args, parser)
            finally:
                session_auth.remove_token_file(args.base_directory)
    except BlockingIOError as exc:
        if exc.filename != os.fspath(args.base_directory / "Run" / ".server.lock"):
            raise
        parser.error("Another server already owns this VCF Upgrade PreCheck workspace.")


def _serve_workspace(args, parser):
    pid_file_path = args.pid_file
    spawned_at = os.environ.get("VCF_UPGRADE_PRECHECK_SERVER_SPAWNED_AT", "")
    if spawned_at.replace(".", "", 1).isdigit():
        print(f"Server process reached startup {time.time() - float(spawned_at):.2f}s after launch.", flush=True)
    permission_started = time.monotonic()
    print("Verifying workspace permissions before server startup...", flush=True)
    prepare_token = sys.platform == "win32"
    try:
        if prepare_token:
            secure_workspace(args.base_directory, token_file_name=session_auth.TOKEN_FILE_NAME)
        else:
            secure_workspace(args.base_directory)
    except (OSError, subprocess.SubprocessError) as exc:
        parser.error(f'Cannot secure the VcfUpgradePrecheck workspace: {exc}')
    print(f"Workspace permissions verified in {time.monotonic() - permission_started:.2f}s.", flush=True)

    global _ALLOW_INSECURE_TLS
    _ALLOW_INSECURE_TLS = os.environ.get("VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS", "")

    logs_dir = args.base_directory / "Logs"
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    file_handler = DailyServerLogHandler(logs_dir)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    _install_exit_diagnostics()
    _log_startup_environment(args.base_directory, args.port)

    _start_telemetry(args.base_directory)

    VcfUpgradePrecheckRequestHandler.base_directory = args.base_directory
    VcfUpgradePrecheckRequestHandler.container_listener = args.container_listener
    bind_address = "0.0.0.0" if args.container_listener else "127.0.0.1"
    server = ThreadingHTTPServer((bind_address, args.port), VcfUpgradePrecheckRequestHandler)
    VcfUpgradePrecheckRequestHandler.port = server.server_port
    logger.info("VcfUpgradePrecheck report viewer listening on %s:%s", bind_address, server.server_port)
    logger.info("Module PSD1: %s (exists: %s)", _MODULE_PSD1, _MODULE_PSD1.is_file())
    logger.info(
        "AllowInsecureTls resolved to %r at startup - pinned for every check run until this "
        "server process is stopped.",
        _ALLOW_INSECURE_TLS,
    )
    logger.info(
        "Server script: %s (last modified: %s) - restart this process after pulling code "
        "changes; a running process keeps serving whatever routes/logic it loaded at startup.",
        Path(__file__).resolve(),
        datetime.fromtimestamp(Path(__file__).resolve().stat().st_mtime).isoformat(timespec="seconds"),
    )

    interop_started = time.monotonic()
    try:
        _repair_installed_interop_bundle(args.base_directory)
    except Exception:
        logger.exception("Installed interoperability data could not be verified at startup.")
    logger.info("Installed interoperability data check took %.2fs.", time.monotonic() - interop_started)
    _scan_vsan_hcl_feed_in_background(args.base_directory)
    _scan_interop_channel_in_background(args.base_directory)

    token_started = time.monotonic()
    session_token = session_auth.generate_token()
    try:
        session_auth.write_token_file(args.base_directory, session_token, workspace_verified=prepare_token)
    except OSError as exc:
        logger.critical("Cannot write the session token file; refusing to start without authentication: %s", exc)
        server.server_close()
        raise SystemExit(f"Cannot write the session token file: {exc}") from exc
    VcfUpgradePrecheckRequestHandler.auth_token = session_token
    logger.info("Session authentication enabled (token file: %s)", session_auth.token_file_path(args.base_directory))
    logger.info("Session token setup took %.2fs.", time.monotonic() - token_started)

    def _handle_sigterm(signum, frame):  # noqa: ARG001 - required signal handler signature
        # Manage-VcfUpgradePrecheckServer.py's `stop` command (and Stop-VcfUpgradePrecheckServer /
        # Start-VcfUpgradePrecheckServer -Force in Tools.ps1) only ever os.kill()/Stop-Process the
        # server's own PID - server.shutdown() must run off the thread that's blocked in
        # serve_forever(), so it is dispatched from here rather than called directly.
        logger.info("Received SIGTERM, shutting down.")
        threading.Thread(target=server.shutdown, daemon=True).start()

    def _log_and_stop(signum, frame):
        logger.info("Received signal %s.", signum)
        _handle_sigterm(signum, frame)

    signal.signal(signal.SIGTERM, _log_and_stop)
    if sys.platform == "win32":
        # os.kill(pid, signal.SIGTERM) on Windows calls TerminateProcess() directly - it never
        # reaches a Python signal handler, so SIGTERM alone left this finally block (and the
        # _run_queue.terminate() that kills an in-progress check's pwsh launcher) unreachable
        # from Stop-VcfUpgradePrecheckServer/Manage-VcfUpgradePrecheckServer.py on Windows. CTRL_BREAK_EVENT is
        # deliverable to a real Python handler, but only to processes started with
        # CREATE_NEW_PROCESS_GROUP (see Manage-VcfUpgradePrecheckServer.py's _start_background) and only
        # via SIGBREAK, not SIGTERM.
        signal.signal(signal.SIGBREAK, _log_and_stop)

    try:
        _run_queue.enable_completion_watcher(args.base_directory)
        threading.Thread(target=_log_execution_host_details, name="execution-host-details", daemon=True).start()
        if pid_file_path:
            try:
                publish_server_pid(pid_file_path)
                logger.info("PID file: %s", pid_file_path)
            except OSError as exc:
                logger.critical("Could not publish server ownership at %s: %s", pid_file_path, exc)
                raise SystemExit("Could not publish server process identity.") from exc
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down.")
    finally:
        logger.info("Server loop exited; releasing resources.")
        _run_queue.terminate()
        _credential_attempts.close(args.base_directory)
        _sizing_worker.terminate()
        if pid_file_path:
            try:
                pid_file_path.unlink(missing_ok=True)
                identity_path(pid_file_path).unlink(missing_ok=True)
            except OSError:
                pass
        server.server_close()


if __name__ == "__main__":
    main()
