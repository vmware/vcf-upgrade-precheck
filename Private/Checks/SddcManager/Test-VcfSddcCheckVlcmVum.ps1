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
#region Lifecycle management mode
function New-VcfUpgradePrecheckLifecycleRow {
    <#
        .SYNOPSIS
        Creates consistent lifecycle evidence columns.
        .DESCRIPTION
        Keeps each cluster's management-mode finding visible in reports.
        .PARAMETER Cluster
        Cluster name or vCenter scope label.
        .PARAMETER Management
        Observed management mode, or the reason it could not be determined.
        .PARAMETER Status
        Row verdict.
        .EXAMPLE
        New-VcfUpgradePrecheckLifecycleRow -Cluster 'cluster-01' -Management 'vLCM Image Managed' -Status Pass
        .NOTES
        Returns the cluster name, observed management mode, and status.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Cluster,
        [Parameter()] [String]$Management = '',
        [Parameter(Mandatory = $true)] [ValidateSet('Pass','Warning','Fail','Error','Skipped')] [String]$Status
    )

    return [PSCustomObject]@{ Cluster = $Cluster; Management = $Management; Status = $Status }
}
function Get-VcfUpgradePrecheckLifecycleDomainOutcome {
    <#
        .SYNOPSIS
        Evaluates image or baseline (VUM) management for every cluster that has one or more hosts.
        .DESCRIPTION
        Reads cluster inventory once and omits clusters with no hosts. A failed enablement read for one cluster cannot discard other cluster findings.
        .PARAMETER EsxTargetVersion
        Resolved ESX destination, or an empty string when unavailable.
        .PARAMETER Server
        Explicit owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckLifecycleDomainOutcome -Server 'vc.example.com' -EsxTargetVersion '9.1.0'
        .NOTES
        Native enablement is a per-cluster operation; the installed API has no bulk enablement read.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$EsxTargetVersion = '',
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $Server)
    if ($clusters.Count -eq 0) { return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No clusters found.'; SkipReasonTag = 'no clusters'; Rows = @() } }
    $rows = [Collections.Generic.List[Object]]::new()
    $groups = @($clusters | Group-Object { [String]$_.ExtensionData.MoRef.Value })
    $baselineManagement = 'vLCM Baseline (VUM) Managed'
    $baselineStatus = if ($EsxTargetVersion -match '^9\.') { 'Fail' } else { 'Warning' }
    foreach ($group in $groups) {
        $cluster = $group.Group[0]
        $clusterName = [String]$cluster.Name
        if ([String]::IsNullOrWhiteSpace($clusterName)) { $clusterName = 'Unidentified cluster' }
        $row = New-VcfUpgradePrecheckLifecycleRow -Cluster $clusterName -Management 'The cluster identifier is missing or duplicated. Resolve the inventory issue and rerun the check.' -Status Warning
        if ($group.Count -eq 1 -and $group.Name -match '^domain-c.+') {
            try {
                if (@(Get-VcfUpgradePrecheckClusterVMHostInventory -Server $Server -Cluster $cluster).Count -eq 0) { continue }
                $enablement = Get-VcfUpgradePrecheckClusterEnablementSoftware -Server $Server -Cluster $group.Name
                if ($enablement.Enabled -isnot [Bool]) { throw [IO.InvalidDataException]::new('Missing Boolean image-management state.') }
                $row.Management = $baselineManagement
                $row.Status = $baselineStatus
                if ($enablement.Enabled) { $row.Management = 'vLCM Image Managed'; $row.Status = 'Pass' }
            } catch { $row.Management = 'Could not verify host membership or Boolean image-management state. Restore owning-vCenter API access and rerun.' }
        }
        $rows.Add($row)
    }
    if ($rows.Count -eq 0) { return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No clusters with hosts found.'; SkipReasonTag = 'no clusters with hosts'; Rows = @() } }
    $status = 'Skipped'
    foreach ($candidate in @('Fail','Warning','Pass')) { if ($candidate -in $rows.Status) { $status = $candidate; break } }
    $baselineCount = @($rows | Where-Object Management -EQ $baselineManagement).Count
    $detail = "Baseline-managed clusters: $baselineCount of $($rows.Count)."
    $blocking = $status -eq 'Fail'
    $blockedUpgradeSteps = @()
    if ($blocking) {
        $detail = "$detail Follow the applicable transition procedure for these clusters before starting the standard ESX $EsxTargetVersion upgrade."
        $blockedUpgradeSteps = @('ESX upgrade')
    } elseif ($baselineCount -gt 0 -and -not $EsxTargetVersion) {
        $detail = "$detail The check could not verify the ESX upgrade target."
    }
    return [PSCustomObject]@{
        Status = $status
        Detail = $detail
        Blocking = $blocking
        BlockedUpgradeSteps = $blockedUpgradeSteps
        Rows = @($rows | Sort-Object Cluster)
    }
}
function Test-VcfSddcCheckVlcmVum {
    <#
        .SYNOPSIS
        Checks whether each cluster uses vLCM image or baseline (VUM) management.
        .DESCRIPTION
        Image-managed clusters pass. Baseline-managed clusters block the standard ESX 9.x upgrade.
        The same vCenter read-only path runs in every environment mode.
        .PARAMETER Context
        Current manager and selected-domain context.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination used to resolve the target ESX release.
        .EXAMPLE
        Test-VcfSddcCheckVlcmVum -Context $context
        .NOTES
        Read-only; no lifecycle settings, depots or tasks are changed.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $esxTargetVersion = ''
    if (-not [String]::IsNullOrWhiteSpace($VcfDestinationRelease)) {
        $esxTargetVersion = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $VcfDestinationRelease
    }
    $results = Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'sddc_check_vlcm_vum' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        return Get-VcfUpgradePrecheckLifecycleDomainOutcome -Server $VCenterFqdn -EsxTargetVersion $esxTargetVersion
    }
    foreach ($result in $results) {
        $result.Blocking = 'ESX upgrade' -in $result.BlockedUpgradeSteps
    }
    return $results
}
#endregion
