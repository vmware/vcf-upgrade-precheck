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
"""Check-catalog loading/grouping helpers for Start-VcfUpgradePrecheckServer.py."""

from pathlib import Path

from vcf_upgrade_precheck_server.json_utils import _load_json_file
from vcf_upgrade_precheck_server.paths import _data_dir


CHECK_CATALOG_SCHEMA_VERSION = 1
CHECK_CATALOG_MIN_SCHEMA_VERSION = 1


_REPLACEMENT_CHECK_IDS = {
    "aria_ops_for_networks_fleet_certificate_san": "aria_ops_for_networks_certificate_expiration",
}


def _current_check_ids(check_ids: list[str] | None) -> list[str] | None:
    """Map retired check IDs to the checks that now cover them."""
    if not isinstance(check_ids, list) or not all(isinstance(check_id, str) for check_id in check_ids):
        return check_ids
    return list(dict.fromkeys(_REPLACEMENT_CHECK_IDS.get(check_id, check_id) for check_id in check_ids))


def _load_check_catalog(base_directory: Path) -> dict:
    """Return the catalog's checks map; raise ValueError for an unsupported schemaVersion."""
    envelope = _load_json_file(_data_dir(base_directory) / "CheckCatalog.json")
    if not envelope:
        return {}
    version = envelope.get("schemaVersion") if isinstance(envelope, dict) else None
    supported = (
        isinstance(version, int)
        and not isinstance(version, bool)
        and CHECK_CATALOG_MIN_SCHEMA_VERSION <= version <= CHECK_CATALOG_SCHEMA_VERSION
    )
    if not supported or not isinstance(envelope.get("checks"), dict):
        required = (
            str(CHECK_CATALOG_SCHEMA_VERSION)
            if CHECK_CATALOG_MIN_SCHEMA_VERSION == CHECK_CATALOG_SCHEMA_VERSION
            else f"{CHECK_CATALOG_MIN_SCHEMA_VERSION} through {CHECK_CATALOG_SCHEMA_VERSION}"
        )
        raise ValueError(
            f"CheckCatalog.json has schema version {version!r} but this server requires "
            f"{required}. Re-run Initialize-VcfUpgradePrecheck -RefreshData."
        )
    return envelope["checks"]


def _load_check_descriptions(base_directory: Path) -> dict:
    return _load_json_file(_data_dir(base_directory) / "CheckDescription.json") or {}


def vcf9_check_group(check_id, entry, environment_type="VCF9"):
    """Classify a first-party check for admission and evidence counting."""
    if environment_type in entry.get("supportedEnvironmentTypes", []):
        area = entry.get("area")
        required = set(entry.get("requiresConnections", []))
        if area in {"VCF Management Services", "SDDC Manager"} and required == {"VcfOperations"}:
            return "operations"
        if area == "VCF Management Services":
            if required in ({"FleetManager"}, {"FleetLifecycle"}, {"FleetLifecycle", "SddcManager", "VCenter"}):
                return "fleet"
            if required == {"VcfAutomation"}:
                return "automation"
            if required == {"VcfOperationsForNetworks"}:
                return "networks"
        if check_id == "password_complexity" and area == "vCenter" and not required:
            return "manager"
        if area in {"SDDC Manager", "ESX", "vCenter", "vSAN"} and required and required <= {"SddcManager", "VCenter"}:
            return "manager"
        if area == "NSX" and required and required <= {"SddcManager", "NsxManager"}:
            return "manager"
    release = "VCF 9.1" if environment_type == "VCF9.1" else "VCF 9.0"
    raise ValueError(f"Check {check_id!r} is not enabled for {release} scans.")


def _checks_by_area(catalog: dict, descriptions: dict) -> dict:
    """Group real (non-Sample, non-disabled) catalog checks by area for the browser's check picker.

    The browser lists individual checks straight from the catalog, grouped by area,
    defaulting to all selected. Entries with "disabled": true are omitted entirely.
    supportedEnvironmentTypes/requiresEndpoints are passed through (empty list = no restriction)
    so the picker can mark a check unavailable for the active environment type.
    """
    areas: dict = {}
    for check_id, entry in sorted(catalog.items()):
        if not isinstance(entry, dict):
            continue
        area = entry.get("area")
        if not area or area == "Sample" or entry.get("disabled") is True:
            continue
        display_name = entry.get("displayName") or check_id
        areas.setdefault(area, []).append(
            {
                "id": check_id,
                "displayName": display_name,
                "blocking": bool(entry.get("blocking")),
                "optionalDiagnostic": bool(entry.get("optionalDiagnostic")),
                "description": descriptions.get(area, {}).get(display_name, ""),
                "subArea": entry.get("subArea"),
                "supportedEnvironmentTypes": list(entry.get("supportedEnvironmentTypes") or []),
                "requiresEndpoints": list(entry.get("requiresEndpoints") or []),
            }
        )
    return areas


def _root_credential_check_ids(catalog: dict) -> list:
    root_keys = ("requiresSddcManagerRootCredential", "requiresVcenterRootCredential")
    return sorted(
        check_id
        for check_id, entry in catalog.items()
        if isinstance(entry, dict) and any(entry.get(key) is True for key in root_keys)
    )
