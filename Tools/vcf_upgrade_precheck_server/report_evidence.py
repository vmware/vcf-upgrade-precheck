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
"""Shared validation rules for serialized check findings."""

RESULT_VERDICTS = ("pass", "warning", "fail", "error", "skipped")
DIAGNOSTIC_CHECK_IDS = frozenset({
    "domain_scope_validation", "sddc_manager_connection", "sddc_manager_root_validation", "scan_execution",
})
LEGACY_PER_VCENTER_CHECK_IDS = frozenset({
    "esx_host_connectivity", "vsan_check_disk_and_group", "vsan_inaccessible_object",
})
DIRECT_VCENTER_DISCOVERY_CHECK_IDS = frozenset({
    "esx_boot_storage_readiness", "esx_hardware_detail", "esx_image_profile", "esx_io_device_compatibility",
    "esx_lockdown_status", "esx_maintenance_readiness", "esx_server_compatibility", "esx_stored_credential_validity",
    "vcenter_CRL", "vcenter_detect_hcxplugin", "vcenter_detect_iwa", "vcenter_machine_id_check",
    "vcenter_password_policy_expiry", "vcenter_port_mirroring_uplink_traffic", "vcenter_root_credentials_validity",
    "vcenter_upgrade_placement_capacity", "vcenter_uplink_netflow_readiness", "vcenter_verify_certificate_expirationdate",
    "vcenter_vmdir_database_size_check", "vcenter_vmdir_local_state_check", "vcenter_vum_db_consistency",
    "vcenter_workload_domain_cluster_folder", "vsan_hcl_compliance",
})


def is_per_vcenter_result(row):
    check_id = result_check_id(row)
    return (row.get("PerVCenter") is True or check_id in LEGACY_PER_VCENTER_CHECK_IDS
            or (check_id in DIRECT_VCENTER_DISCOVERY_CHECK_IDS and result_verdict(row) == "error"))


def result_verdict(row):
    """Return the canonical verdict for a recognized top-level finding."""
    value = row.get("Status") if isinstance(row, dict) else None
    if isinstance(value, str):
        verdict = value.casefold()
        if verdict in RESULT_VERDICTS:
            return verdict
    return None


def is_unavailable_evidence(row):
    detail = row.get("Detail")
    return (row.get("EvidenceUnavailable") is True
            or (isinstance(detail, str) and detail.startswith("The vCenter API rejected the session.")))


def result_check_id(row):
    value = row.get("CheckId") if isinstance(row, dict) else None
    return value if isinstance(value, str) and value.strip() else None


def is_valid_result(row):
    return result_check_id(row) is not None and result_verdict(row) is not None


def result_matches_plan(row, planned):
    check_id = result_check_id(row)
    verdict = result_verdict(row)
    return verdict is not None and (check_id in planned or
                                   (check_id in DIAGNOSTIC_CHECK_IDS and verdict == "error"))


def scope_exclusions(scope):
    """Return validated exclusions, or None when the scope is malformed."""
    if not isinstance(scope, dict):
        return None
    exclusions = scope.get("excludedAreas", [])
    if not isinstance(exclusions, list):
        return None
    for exclusion in exclusions:
        if not isinstance(exclusion, dict):
            return None
        area, count = exclusion.get("area"), exclusion.get("checkCount", 0)
        if not isinstance(area, str) or not area.strip() or type(count) is not int or count < 0:
            return None
    return exclusions


def is_blocking_failure(row):
    """Recognize Boolean and historical string flags consistently across reports."""
    if result_verdict(row) != "fail":
        return False
    flag = row.get("Blocking")
    return flag is True or (isinstance(flag, str) and flag.casefold() == "true")
