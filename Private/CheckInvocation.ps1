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
# =============================================================================
#region Check invocation parameters

$Script:VcfUpgradePrecheckInvocationBindings = @(
    @{ Parameter = 'VcfDestinationRelease'; Setting = 'VcfDestinationRelease'; Mode = 'Applicable'; CheckIds = @(
        'aria_automation_import_sizing', 'aria_automation_database_health', 'aria_automation_export_capacity', 'aria_automation_stored_vidm_connectivity',
        'aria_automation_ssh_server_status', 'aria_automation_ssh_hardening', 'aria_automation_lifecycle_status', 'aria_automation_appliance_health', 'aria_vm_cluster_placement', 'aria_automation_disk_space',
        'esx_hardware_detail', 'esx_server_compatibility', 'esx_io_device_compatibility', 'esx_vlcm_depot_readiness', 'esx_boot_storage_readiness', 'esx_image_profile', 'vcenter_upgrade_placement_capacity',
        'vcenter_operations_plugin_prerequisite', 'vcenter_license_upgrade_readiness', 'vcenter_supervisor_health', 'vcenter_vkr_compatibility', 'vcenter_update_readiness', 'vcenter_patch_timezone', 'vcenter_vum_db_consistency', 'vidm_lifecycle_status', 'sddc_manifest_target_release', 'sddc_domain_draft_upgrade_plan', 'sddc_manager_update_precheck_path', 'sddc_manager_tools_disk_reporting', 'sddc_operations_upgrade_sequence', 'nsxt_certificate_expiration', 'nsxt_distributed_load_balancer_compatibility', 'nsxt_manager_to_policy_readiness', 'nsxt_manager_sizing_consistency',
        'vcenter_vmware_tools_compatibility', 'vcenter_supervisor_upgrade_path', 'vcenter_datastore_transfer_advisory', 'sddc_check_vlcm_vum',
        'vsan_health_check', 'vsan_hcl_compliance', 'vsan_diskformat_version_check', 'ops_upgrade_path', 'sddc_component_upgrade_path', 'vsphere_component_upgrade_path',
        'aria_ops_lifecycle_status', 'aria_ops_appliance_readiness', 'aria_ops_legacy_collector', 'aria_ops_upgrade_health', 'ops_upgrade_health', 'aria_ops_for_networks_node_service_health', 'aria_ops_for_networks_certificate_expiration') }
    @{ Parameter = 'MaxConcurrentHosts'; Setting = 'VsanHclMaxConcurrentHosts'; Mode = 'Applicable'; CheckIds = @(
        'esx_hardware_detail', 'esx_io_device_compatibility', 'esx_boot_storage_readiness', 'esx_image_profile', 'esx_lockdown_status', 'esx_distributed_networking', 'esx_uplink_redundancy',
        'esx_maintenance_readiness', 'esx_stored_credential_validity', 'sddc_version_alias_check', 'sddc_component_upgrade_path', 'vsan_check_disk_and_group',
        'vsan_diskformat_version_check', 'vsan_hcl_compliance', 'password_complexity') }
    @{ Parameter = 'MaxPollAttempts'; Setting = 'HealthSummaryMaxPollAttempts'; Mode = 'Applicable'; CheckIds = @('sddc_check_health_summary') }
    @{ Parameter = 'MaxPollAttempts'; Setting = 'PreUpgradeCheckSetMaxPollAttempts'; Mode = 'Applicable'; CheckIds = @('sddc_pre_check_ui') }
    @{ Parameter = 'Operations'; Setting = 'Operations'; Mode = 'Always'; CheckIds = @(
        'sddc_certificate_expiration', 'vcenter_verify_certificate_expirationdate', 'nsxt_certificate_expiration', 'nsxt_password_expiration', 'sddc_operations_upgrade_sequence') }
    @{ Parameter = 'DatastoreFreeThresholdPercent'; Setting = 'DatastoreFreeThresholdPercent'; Mode = 'Always'; CheckIds = @('vcenter_check_datastore_space') }
    @{ Parameter = 'VsanDatastoreFreeThresholdPercent'; Setting = 'VsanDatastoreFreeThresholdPercent'; Mode = 'Always'; CheckIds = @('vcenter_check_datastore_space') }
    @{ Parameter = 'MinimumVersion'; Setting = 'VmfsMinimumVersion'; Mode = 'Always'; CheckIds = @('vcenter_vmfs_datastore_version') }
    @{ Parameter = 'IdentityState'; Setting = 'SnapshotIdentityState'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'SizeWarningGb'; Setting = 'SnapshotSizeWarningGb'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'SizeCriticalGb'; Setting = 'SnapshotSizeCriticalGb'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'CountWarning'; Setting = 'SnapshotCountWarning'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'CountCritical'; Setting = 'SnapshotCountCritical'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'AgeWarningHours'; Setting = 'SnapshotAgeWarningHours'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'AgeCriticalHours'; Setting = 'SnapshotAgeCriticalHours'; Mode = 'Always'; CheckIds = @('vcenter_snapshot_size') }
    @{ Parameter = 'MinimumVersion'; Setting = 'VmHardwareMinimumVersion'; Mode = 'Applicable'; CheckIds = @('vcenter_vm_hardware_compatibility') }
    @{ Parameter = 'WarnOnE1000Adapters'; Setting = 'WarnOnE1000Adapters'; Mode = 'Always'; CheckIds = @('vcenter_deprecated_vm_network_adapters') }
    @{ Parameter = 'AlertLookbackDays'; Setting = 'AriaOpsAlertLookbackDays'; Mode = 'Applicable'; CheckIds = @('aria_ops_critical_alert', 'nsxt_alarm', 'ops_active_critical_alert') }
)

function Test-VcfUpgradePrecheckInvocationSettingApplicable {

    <#
        .SYNOPSIS
        Tests whether a setting value should be forwarded to a check.

        .PARAMETER Value
        The setting value.

        .PARAMETER Mode
        'Always' forwards any non-null value. 'Applicable' also drops blank strings and numbers at or below zero, which mean "use the check default".

        .OUTPUTS
        [Bool]
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value,
        [Parameter(Mandatory = $true)] [ValidateSet('Always', 'Applicable')] [String]$Mode
    )

    if ($null -eq $Value) { return $false }
    if ($Mode -eq 'Always') { return $true }
    if ($Value -is [String]) { return -not [String]::IsNullOrWhiteSpace($Value) }
    if ($Value -is [ValueType]) { return ($Value -gt 0) }
    return $true
}
function Resolve-VcfUpgradePrecheckInvocationArgument {

    <#
        .SYNOPSIS
        Builds the optional parameters to splat into a check function from the run settings.

        .DESCRIPTION
        Single source of truth shared by the legacy orchestrator and the VCF 9 scan. Settings absent from the hashtable, blank, or at or below zero (for 'Applicable' bindings) are omitted so the check default applies.

        .PARAMETER CheckId
        The check ID.

        .PARAMETER Setting
        Hashtable of run settings keyed by setting name (see $Script:VcfUpgradePrecheckInvocationBindings plus the threshold-override settings).

        .OUTPUTS
        [PSCustomObject] with Argument (hashtable), WarningOverride and MemoryOverride (each possibly $null).

        .EXAMPLE
        Resolve-VcfUpgradePrecheckInvocationArgument -CheckId 'sddc_manifest_target_release' -Setting @{ VcfDestinationRelease = '9.0.1' }
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $false)] [Hashtable]$Setting = @{}
    )

    $argument = @{}
    foreach ($binding in $Script:VcfUpgradePrecheckInvocationBindings) {
        if ($CheckId -notin $binding.CheckIds) { continue }
        $value = $Setting[$binding.Setting]
        if (-not (Test-VcfUpgradePrecheckInvocationSettingApplicable -Value $value -Mode $binding.Mode)) { continue }
        $argument[$binding.Parameter] = $value
        if ($binding.Setting -eq 'VsanHclMaxConcurrentHosts' -and [Int]$value -ne 10) {
            Write-LogMessage -Type INFO -Message "${CheckId}: using advanced-setting override MaxConcurrentHosts=$value (default is 10)."
        }
    }

    $warningParameter = @{ CheckId = $CheckId }
    foreach ($name in 'PasswordWarningThresholdDays', 'CertificateWarningThresholdDays', 'LicenseWarningThresholdDays') {
        if ($Setting.ContainsKey($name)) { $warningParameter[$name] = $Setting[$name] }
    }
    $warningOverride = Resolve-VcfUpgradePrecheckWarningThresholdOverride @warningParameter
    if ($null -ne $warningOverride) {
        $argument.WarningThresholdDays = $warningOverride.Days
        Write-LogMessage -Type INFO -Message "${CheckId}: using advanced-setting override WarningThresholdDays=$($warningOverride.Days) (default is $($warningOverride.DefaultDays))."
    }

    $memoryParameter = @{ CheckId = $CheckId }
    foreach ($name in 'MemoryWarningThresholdPercent', 'MemoryCriticalThresholdPercent') {
        if ($Setting.ContainsKey($name)) { $memoryParameter[$name] = $Setting[$name] }
    }
    $memoryOverride = Resolve-VcfUpgradePrecheckMemoryThresholdOverride @memoryParameter
    if ($null -ne $memoryOverride) {
        $argument.WarningThresholdPercent = $memoryOverride.WarningPercent
        $argument.CriticalThresholdPercent = $memoryOverride.CriticalPercent
        Write-LogMessage -Type INFO -Message "${CheckId}: using advanced-setting override WarningThresholdPercent=$($memoryOverride.WarningPercent), CriticalThresholdPercent=$($memoryOverride.CriticalPercent) (defaults are $($memoryOverride.DefaultWarningPercent) and $($memoryOverride.DefaultCriticalPercent))."
    }

    return [PSCustomObject]@{ Argument = $argument; WarningOverride = $warningOverride; MemoryOverride = $memoryOverride }
}

#endregion
