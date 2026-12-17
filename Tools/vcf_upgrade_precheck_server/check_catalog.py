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

_VCENTER_CHECKS_USING_ARIA = {
    "vcenter_disk_space_inode_and_hprof_check",
    "vcenter_ntp_status",
    "vcenter_snapshot_size",
}

_VSPHERE_CHECKS_USING_NSX = {
    "esx_maintenance_readiness",
    "vcenter_adoption_appliance_placement",
    "vcenter_snapshot_size",
    "vsphere_component_upgrade_path",
}

_LEGACY_INTEGRATION_TYPES_BY_TARGET = {
    "ariaautomation": "AriaAutomation",
    "arialogs": "AriaOpsForLogs",
    "ariaoperations": "AriaOperations",
    "ariaopsfornetworks": "AriaOpsForNetworks",
    "vidm": "Vidm",
}

_ARIA_API_ONLY_CHECKS = {
    "aria_automation_cloud_account_health",
    "aria_automation_project_zone_configuration",
    "aria_automation_vro_integration_health",
    "aria_ops_certificate_expiration",
    "aria_ops_critical_alert",
    "aria_ops_for_logs_cluster_vip_status",
    "aria_ops_for_logs_log_forwarder_status",
    "aria_ops_for_logs_license",
    "aria_ops_for_logs_smtp_configuration",
    "aria_ops_for_networks_data_source_health",
    "aria_ops_for_networks_license",
    "aria_ops_for_networks_node_service_health",
    "aria_ops_license",
    "aria_ops_collector_status",
    "aria_ops_collector_type",
    "aria_ops_adapter_collection_status",
    "sddc_operations_upgrade_sequence",
}

_ARIA_GUEST_ONLY_CHECKS = {"vidm_disk_space", "vidm_ntp_status", "vidm_ssh_server_status"}

_VSPHERE_CHECKS_USING_OPTIONAL_GUEST_ACCESS = {"vcenter_update_readiness"}

_CHECKS_USING_ARIA_LIFECYCLE = {
    "aria_ops_lifecycle_status",
    "vcenter_snapshot_size",
}


def vcf5_check_uses_lifecycle(check_id: str, entry: dict) -> bool:
    return (not entry or entry.get("targetType") == "vrslcm"
            or check_id in _CHECKS_USING_ARIA_LIFECYCLE)


def legacy_integration_access(check_id: str, entry: dict) -> str | None:
    if entry.get("integrationAccess"):
        return entry["integrationAccess"]
    if check_id in _ARIA_API_ONLY_CHECKS:
        return "api"
    if check_id in _ARIA_GUEST_ONLY_CHECKS:
        return "guest"
    return None


def vsphere_check_omits_root(check_id: str, entry: dict) -> bool:
    if not isinstance(entry, dict) or entry.get("requiresVcenterRootCredential") or check_id in _VSPHERE_CHECKS_USING_OPTIONAL_GUEST_ACCESS:
        return False
    return (_standalone_vcenter_check(entry) or _standalone_nsx_check(entry)
            or bool(legacy_integration_type(check_id, entry) and legacy_integration_access(check_id, entry)))


def _standalone_vcenter_check(entry: dict) -> bool:
    return (entry.get("area") in {"vCenter", "ESX", "vSAN"} and entry.get("targetType") in {None, "", "esx", "vCenter"}
            and not entry.get("requiresEndpoints")
            and set(entry.get("requiresConnections") or []) - {"SddcManager"} == {"VCenter"})


def _standalone_nsx_check(entry: dict) -> bool:
    return (entry.get("area") == "NSX" and not entry.get("targetType")
            and set(entry.get("requiresConnections") or []) == {"NsxManager"})


def legacy_integration_type(check_id: str, entry: dict) -> str | None:
    if not isinstance(entry, dict) or entry.get("disabled"):
        return None
    if check_id == "sddc_operations_upgrade_sequence":
        return "AriaOperations"
    if entry.get("area") == "Aria Suite":
        return _LEGACY_INTEGRATION_TYPES_BY_TARGET.get(entry.get("targetType"))
    return None


def vsphere_check_omits_nsx(check_id: str, entry: dict) -> bool:
    return isinstance(entry, dict) and (
        _standalone_vcenter_check(entry) and check_id not in _VSPHERE_CHECKS_USING_NSX
        or bool(legacy_integration_type(check_id, entry) and legacy_integration_access(check_id, entry))
    )


def integration_independent_environment_types(check_id: str, entry: dict) -> tuple[str, ...]:
    """Identify legacy checks whose preflight does not need integration credentials."""
    if not isinstance(entry, dict) or entry.get("requiresEndpoints") or entry.get("disabled"):
        return ()
    connections = set(entry.get("requiresConnections") or [])
    if entry.get("area") == "SDDC Manager" and not entry.get("targetType") and connections == {"SddcManager"}:
        return ("VCF5",)
    if _standalone_nsx_check(entry):
        return ("VCF5", "vSphere")
    if _standalone_vcenter_check(entry) and check_id not in _VCENTER_CHECKS_USING_ARIA:
        return ("VCF5", "vSphere")
    return ()


def vcf5_check_omits_stored_vcenter(check_id: str, entry: dict) -> bool:
    return (integration_independent_environment_types(check_id, entry) == ("VCF5",)
            or _standalone_nsx_check(entry) or legacy_integration_access(check_id, entry) == "api")


def legacy_credential_metadata(check_id: str, entry: dict) -> dict:
    independent_types = integration_independent_environment_types(check_id, entry)
    integration_type = legacy_integration_type(check_id, entry)
    access = legacy_integration_access(check_id, entry)
    return {
        **({"integrationIndependentEnvironmentTypes": list(independent_types)} if independent_types else {}),
        **({"legacyIntegrationType": integration_type} if integration_type else {}),
        **({"legacyIntegrationAccess": access} if access else {}),
        **({"vSphereOmitsNsx": True} if vsphere_check_omits_nsx(check_id, entry) else {}),
        **({"vSphereOmitsRoot": True} if vsphere_check_omits_root(check_id, entry) else {}),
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
        if check_id.startswith("custom.") and entry.get("credentialGroup"):
            return entry["credentialGroup"]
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


_VCF9_CREDENTIAL_ROLE_BY_GROUP = {
    "manager": "sddc_manager", "fleet": "fleet_management", "operations": "vcf_ops",
    "automation": "vcf_automation", "networks": "vcf_ops_for_networks",
}
_VCF9_OPERATIONS_CONTEXT_CHECKS = {
    "fleet91_runtime_health", "sddc_certificate_expiration",
    "vcenter_verify_certificate_expirationdate", "nsxt_certificate_expiration", "sddc_operations_upgrade_sequence",
}


def vcf9_check_credential_roles(check_id, group):
    if check_id == "vcenter_snapshot_size":
        return (_VCF9_CREDENTIAL_ROLE_BY_GROUP[group], "fleet_management", "vcf_ops")
    if check_id in _VCF9_OPERATIONS_CONTEXT_CHECKS:
        return (_VCF9_CREDENTIAL_ROLE_BY_GROUP[group], "vcf_ops")
    return (_VCF9_CREDENTIAL_ROLE_BY_GROUP[group],)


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
        blocking_components = entry.get("blockingComponent")
        supported_types = list(entry.get("supportedEnvironmentTypes") or [])
        domain_independent_types = []
        vcf9_roles = {}
        for environment_type in supported_types:
            if environment_type == "vSphere":
                domain_independent_types.append(environment_type)
            elif environment_type in {"VCF9", "VCF9.1"}:
                try:
                    group = vcf9_check_group(check_id, entry, environment_type)
                except ValueError:
                    continue
                vcf9_roles[environment_type] = list(vcf9_check_credential_roles(check_id, group))
                if group != "manager":
                    domain_independent_types.append(environment_type)
        areas.setdefault(area, []).append(
            {
                "id": check_id,
                "displayName": display_name,
                "blocking": bool(entry.get("blocking")),
                "blockingComponent": blocking_components if entry.get("blocking") and isinstance(blocking_components, list) else [],
                "optionalDiagnostic": bool(entry.get("optionalDiagnostic")),
                "description": descriptions.get(area, {}).get(display_name, ""),
                "subArea": entry.get("subArea"),
                "supportedEnvironmentTypes": supported_types,
                "domainIndependentEnvironmentTypes": domain_independent_types,
                "requiresEndpoints": list(entry.get("requiresEndpoints") or []),
                **legacy_credential_metadata(check_id, entry),
                **({"vcf9CredentialRoles": vcf9_roles} if vcf9_roles else {}),
            }
        )
    return areas


def _root_credential_check_ids(catalog: dict, *, sddc_manager_only: bool = False) -> list:
    root_keys = ("requiresSddcManagerRootCredential",) if sddc_manager_only else (
        "requiresSddcManagerRootCredential", "requiresVcenterRootCredential",
    )
    return sorted(
        check_id
        for check_id, entry in catalog.items()
        if isinstance(entry, dict) and any(entry.get(key) is True for key in root_keys)
    )
