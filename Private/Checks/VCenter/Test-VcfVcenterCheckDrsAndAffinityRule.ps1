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
function Get-VcfUpgradePrecheckClusterDrsReadinessRow {
    <#
        .SYNOPSIS
        Evaluates the native advisory DRS automation prerequisite for one cluster.
        .DESCRIPTION
        Enabled fully automated DRS passes; disabled, manual or partially automated DRS warns.
        Missing or malformed evidence reports Fail. HA is evaluated separately.
        .PARAMETER Cluster
        Owning PowerCLI cluster inventory with DrsEnabled and DrsAutomationLevel.
        .EXAMPLE
        Get-VcfUpgradePrecheckClusterDrsReadinessRow -Cluster $cluster
        .NOTES
        This advisory is separate from mandatory rule constraints and actual evacuation simulation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster
    )

    $row = [PSCustomObject]@{ Cluster = $Cluster.Name; Name = 'DRS automation'; Mandatory = 'Not applicable'; Enabled = $Cluster.DrsEnabled; Automation = 'Unknown'; Status = 'Fail'; Detail = 'Could not verify DRS configuration.' }
    $mode = $Cluster.DrsAutomationLevel
    if ($mode -is [String] -or $mode -is [Enum]) { $row.Automation = $mode.ToString() }
    if ($Cluster.DrsEnabled -isnot [Bool]) { return $row }
    if (-not $Cluster.DrsEnabled) {
        $row.Status = 'Warning'; $row.Detail = 'DRS is disabled. Running VMs do not migrate automatically when a host enters maintenance mode.'
    } elseif ($row.Automation -ieq 'FullyAutomated') {
        $row.Status = 'Pass'; $row.Detail = 'DRS is enabled and fully automated.'
    } elseif ($row.Automation -iin @('Manual', 'PartiallyAutomated')) {
        $row.Status = 'Warning'; $row.Detail = 'DRS is not fully automated. Running VMs may not migrate automatically when a host enters maintenance mode.'
    }
    return $row
}
function Get-VcfUpgradePrecheckClusterHaReadinessRow {
    <#
        .SYNOPSIS
        Evaluates the vSphere HA prerequisite for one cluster.
        .DESCRIPTION
        Enabled HA passes and disabled HA warns. Missing or malformed evidence reports Fail.
        .PARAMETER Cluster
        Owning PowerCLI cluster inventory with HAEnabled.
        .EXAMPLE
        Get-VcfUpgradePrecheckClusterHaReadinessRow -Cluster $cluster
        .NOTES
        This advisory does not evaluate admission control capacity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster
    )

    $row = [PSCustomObject]@{ Cluster = $Cluster.Name; Name = 'vSphere HA'; Mandatory = 'Not applicable'; Enabled = $Cluster.HAEnabled; Automation = 'Not applicable'; Status = 'Fail'; Detail = 'Could not verify vSphere HA configuration.' }
    if ($Cluster.HAEnabled -isnot [Bool]) { return $row }
    if ($Cluster.HAEnabled) {
        $row.Status = 'Pass'; $row.Detail = 'vSphere HA is enabled.'
    } else {
        $row.Status = 'Warning'; $row.Detail = 'vSphere HA is disabled. VMs on a host that fails during the upgrade are not restarted.'
    }
    return $row
}
function Test-VcfVcenterCheckDrsAndAffinityRule {

    <#
        .SYNOPSIS
        Checks DRS automation, vSphere HA, and mandatory affinity rules across all vCenter domains.

        .DESCRIPTION
        Reuses each vCenter's cluster inventory for DRS and HA configuration and all three affinity-rule types.

        Evaluates rule configurations:
        - Pass: DRS is fully automated, vSphere HA is enabled, and no enabled mandatory affinity rules are present.
        - Warning: One or more rules have both Mandatory and Enabled set to true. Mandatory rules
          must be honored during placement and can constrain host evacuations during lifecycle operations.
          Disabled, manual or partially automated DRS and disabled vSphere HA also warn.
        - Fail: DRS or HA configuration evidence is missing or malformed.

        All discovered clusters and rules are included in the result's Rows table
        regardless of status. Execution across all vCenters is handled via Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .EXAMPLE
        Test-VcfVcenterCheckDrsAndAffinityRule -Context $context

        .NOTES
        This read-only advisory does not simulate evacuations or change cluster settings.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_check_drs_and_affinity_rule' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $VCenterFqdn)
        $rules = @(Get-VcfUpgradePrecheckDrsRule -Server $VCenterFqdn -Cluster $clusters)
        if ($clusters.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No clusters found for DRS configuration or affinity-rule assessment.'; SkipReasonTag = 'no clusters'; Rows = @() }
        }
        $activeMandatoryRules = @($rules | Where-Object { $_.Mandatory -and $_.Enabled })

        $rows = @($clusters | ForEach-Object { Get-VcfUpgradePrecheckClusterDrsReadinessRow -Cluster $_; Get-VcfUpgradePrecheckClusterHaReadinessRow -Cluster $_ })
        $rows += @($rules | ForEach-Object {
            [PSCustomObject]@{
                Cluster     = $_.Cluster.Name
                Name        = $_.Name
                Mandatory   = $_.Mandatory
                Enabled     = $_.Enabled
                Automation  = 'Not applicable'
                Status      = if ($_.Mandatory -and $_.Enabled) { 'Warning' } else { 'Pass' }
                Detail      = 'Review rule constraints against native maintenance recommendations.'
            }
        })
        $rows = @($rows | Sort-Object -Property Cluster, @{ Expression = { @('DRS automation', 'vSphere HA').IndexOf($_.Name) -ge 0 ? @('DRS automation', 'vSphere HA').IndexOf($_.Name) : 2 } }, Name)

        $status = 'Pass'
        if (@($rows | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
        elseif (@($rows | Where-Object Status -eq 'Warning').Count -gt 0) { $status = 'Warning' }
        return [PSCustomObject]@{ Status = $status; Detail = "$($activeMandatoryRules.Count) enabled mandatory DRS rule(s) configured. DRS, HA, and rule findings are listed per cluster. This check does not simulate evacuation."; Rows = $rows }
    }
}
