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
#region VCenterApplianceSizeCheck
function Get-VcfUpgradePrecheckVCenterApplianceUpgradeApiStep {

    <#
        .SYNOPSIS
        Returns the fixed-width, numbered SDDC Manager API call sequence for resizing a vCenter
        appliance's disk tier during an upgrade.

        .DESCRIPTION
        Describes the SDDC Manager reduced-downtime upgrade workflow for selecting a target
        appliance storage preset. KB326287 describes installer size detection and migration
        behavior; differing source disk allocations alone do not establish upgrade failure.

        .OUTPUTS
        [String] the numbered steps, one per line.

        .EXAMPLE
        Get-VcfUpgradePrecheckVCenterApplianceUpgradeApiStep

        .NOTES
        Reference-preset comparison does not replace target-installer capacity validation.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    return @(
        '1. GET /v1/domains - determine the domain ID for the domain in question.'
        '2. GET /v1/upgradables/domains/{domainId} - check what''s upgradable for the domain.'
        '3. GET /v1/upgradables/domains/{domainId}/vcenter-upgrade-mechanisms - determine whether InPlace or ReducedDowntimeMigration (RDU) is eligible for this vCenter. Size selection only matters for the RDU path.'
        '4. GET /v1/upgradables/domains/{domainId}/vcenter-sizing-infos?targetVersion=<version> - fetch available applianceSize/storageSize combos with isRecommended and resource-requirement fields; select the next larger storageSize than the appliance''s current preset.'
        '5. POST /v1/upgrades with UpgradeSpec.draftMode = true - stages the upgrade without executing, so it can be precheck''d first.'
        '6. POST /v1/upgrades/{upgradeId}/prechecks - kicks off precheck validation, returns a Task.'
        '7. GET /v1/upgrades/{upgradeId}/prechecks/{precheckId} - poll until precheck completes.'
        '8. PATCH /v1/upgrades/{upgradeId} - commits the DRAFT upgrade to SCHEDULED, actually running it. Alternatively, skip draft mode entirely and call POST /v1/upgrades once with resourceUpgradeSpecs[].upgradeNow: true to run immediately, with no separate precheck/commit step.'
        '9. GET /v1/upgrades/{upgradeId} or GET /v1/tasks/{id} - poll status.'
        ''
        'The sizing choice is carried in vcenterUpgradeUserInputSpecs[].targetVcenterAppliance (applianceSize, storageSize), alongside upgradeMechanism, switchoverType, and a required temporaryNetwork (a temporary IP is needed during appliance switchover).'
    ) -join "`n"
}
function Get-VcfUpgradePrecheckVCenterApplianceSizeEvaluation {

    <#
        .SYNOPSIS
        Evaluates a vCenter appliance sizing snapshot for undersizing and disjoint disk conditions.

        .DESCRIPTION
        Reuses Get-VcfUpgradePrecheckSizingSnapshotForVCenter's output (recommendedSizeTier, actualSizeTier,
        actualStorageSizeKey) to decide the Status/Detail/Rows for Test-VcfVcenterApplianceSizeCheck.

        Undersized (recommendedSizeTier ranks above actualSizeTier - the appliance is currently
        running smaller than its live host/VM count now calls for): non-blocking, since
        Get-VcfUpgradePrecheckSizingSnapshotForVCenter never recommends a tier below the appliance's actual
        size, this only ever suggests sizing up.

        A disk total outside the known presets reports Warning for capacity review. The total
        does not establish source partition utilization or a target installer's required layout.
        Missing appliance sizing evidence reports Fail.

        .PARAMETER Snapshot
        Output of Get-VcfUpgradePrecheckSizingSnapshotForVCenter.

        .PARAMETER ReferenceData
        Output of Get-VcfUpgradePrecheckSizingReferenceData.

        .PARAMETER VSphereMode
        Use remediation text that does not depend on SDDC Manager.

        .OUTPUTS
        [PSObject] with Status, Detail, and Rows.

        .EXAMPLE
        Get-VcfUpgradePrecheckVCenterApplianceSizeEvaluation -Snapshot $snapshot -ReferenceData (Get-VcfUpgradePrecheckSizingReferenceData)

        .NOTES
        Reference-preset comparison does not replace target-installer capacity validation.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Snapshot,
        [Parameter(Mandatory = $true)] [Hashtable]$ReferenceData,
        [Parameter(Mandatory = $false)] [Switch]$VSphereMode
    )

    $vcenterFqdn = $Snapshot['vcenterFqdn']
    $resourceWarning = 'Verify available CPU, memory and storage before resizing.'
    if (-not $Snapshot['actualSizeTier']) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = "Could not determine `"$vcenterFqdn`"'s actual VCSA appliance size tier from its measured vCPU/RAM - cannot evaluate its sizing."; Rows = @() }
    }

    $isUndersized = $Snapshot['recommendedSizeTier'] -ne $Snapshot['actualSizeTier']
    $isDisjointDisk = -not $Snapshot['actualStorageSizeKey']

    if (-not $isUndersized -and -not $isDisjointDisk) {
        $passRow = [PSCustomObject]@{
            Condition       = 'Right-Sized'
            ActualSizeTier  = $Snapshot['actualSizeTier']
            ActualVCpu      = $Snapshot['actualCpuCores']
            ActualMemoryGb  = $Snapshot['actualMemoryGb']
            ActualStorageGb = $Snapshot['actualStorageGb']
            StoragePreset   = $Snapshot['actualStorageSizeKey']
            HostCount       = $Snapshot['hostCount']
            VmCount         = $Snapshot['virtualMachineCount']
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "`"$vcenterFqdn`": $($Snapshot['actualSizeTier']) tier, $($Snapshot['actualCpuCores']) vCPU, $($Snapshot['actualMemoryGb']) GB RAM, $($Snapshot['actualStorageGb']) GB disk; standard $($Snapshot['actualStorageSizeKey']) preset for $($Snapshot['hostCount']) hosts and $($Snapshot['virtualMachineCount']) VMs."; Rows = @($passRow) }
    }

    $vcenterRef = $ReferenceData['vcenter']
    $rows = @()
    $detailParts = @()

    if ($isUndersized) {
        $recommendedTierKey = $Snapshot['recommendedSizeTier'].ToLowerInvariant()
        $recommendedVCpu = $vcenterRef['cpuCores'][$recommendedTierKey]
        $recommendedMemoryGb = $vcenterRef['memoryGb'][$recommendedTierKey]
        $recommendedStorageGb = $vcenterRef['storageGb']["$($recommendedTierKey)Default"]
        $rows += [PSCustomObject]@{
            Condition            = 'Undersized'
            CurrentSizeTier      = $Snapshot['actualSizeTier']
            CurrentVCpu          = $Snapshot['actualCpuCores']
            CurrentMemoryGb      = $Snapshot['actualMemoryGb']
            CurrentStorageGb     = $Snapshot['actualStorageGb']
            RecommendedSizeTier  = $Snapshot['recommendedSizeTier']
            RecommendedVCpu      = $recommendedVCpu
            RecommendedMemoryGb  = $recommendedMemoryGb
            RecommendedStorageGb = $recommendedStorageGb
        }
        $detailParts += "`"$vcenterFqdn`": $($Snapshot['actualSizeTier']) tier is undersized; recommend $($Snapshot['recommendedSizeTier']).$(if ($VSphereMode) { " $resourceWarning" } else { ' Review resizing through the SDDC Manager API.' })"
    }

    if ($isDisjointDisk) {
        $rows += [PSCustomObject]@{
            Condition       = 'Disjoint Disk'
            ActualSizeTier  = $Snapshot['actualSizeTier']
            ActualVCpu      = $Snapshot['actualCpuCores']
            ActualMemoryGb  = $Snapshot['actualMemoryGb']
            ActualStorageGb = $Snapshot['actualStorageGb']
        }
        $diskPresetDetail = "`"$vcenterFqdn`": $($Snapshot['actualStorageGb']) GB disk matches no $($Snapshot['actualSizeTier']) preset. Review partition usage and target-installer sizing using [KB 326287](https://knowledge.broadcom.com/external/article/326287). $resourceWarning"
        $detailParts += $diskPresetDetail
    }

    return [PSCustomObject]@{ Status = 'Warning'; Detail = ($detailParts -join "`n`n"); Rows = $rows }
}
function Test-VcfVcenterApplianceSizeCheck {

    <#
        .SYNOPSIS
        Evaluates whether each vCenter appliance is correctly sized for its live host/VM inventory
        and its VCSA disk preset.

        .DESCRIPTION
        Reuses the Upgrade Resource Estimator's sizing snapshot (Get-VcfUpgradePrecheckSizingSnapshotForVCenter)
        for every vCenter in the run (the directly connected vCenter in vSphere Mode, where the
        vCenter FQDN stands in for the domain name):
        - Undersized appliance: non-blocking Warning suggesting a manual resize to the recommended
          size tier at upgrade time, with that tier's vCPU/RAM/disk requirements. Never suggests
          sizing down - the appliance's own actual tier is always the floor.
        - Disk total outside known presets: Warning requiring review of source partition usage
          and target-installer storage recommendations, without inferring an upgrade blocker.
        - Missing appliance size evidence: Fail.
        - Right-sized appliance on a standard disk preset: Pass with one row of its measured figures.

        Delegates execution across vCenter domains to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .EXAMPLE
        Test-VcfVcenterApplianceSizeCheck -Context $context

        .NOTES
        Reference-preset comparison does not replace target-installer capacity validation.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_appliance_size_check' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $isVSphereMode = $Context.Mode -eq 'vSphere'
        $domainName = if ($isVSphereMode) { $VCenterFqdn } else { Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $VCenterFqdn }
        $managementVCenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        $applianceInventoryServers = @($managementVCenterFqdn, $VCenterFqdn) | Select-Object -Unique
        $treatmentData = Get-VcfUpgradePrecheckBrownfieldTreatmentData
        $snapshot = Get-VcfUpgradePrecheckSizingSnapshotForVCenter -DomainName $domainName -VCenterFqdn $VCenterFqdn -ApplianceInventoryServers $applianceInventoryServers -TreatmentData $treatmentData

        return Get-VcfUpgradePrecheckVCenterApplianceSizeEvaluation -Snapshot $snapshot -ReferenceData (Get-VcfUpgradePrecheckSizingReferenceData) -VSphereMode:$isVSphereMode
    }
}
