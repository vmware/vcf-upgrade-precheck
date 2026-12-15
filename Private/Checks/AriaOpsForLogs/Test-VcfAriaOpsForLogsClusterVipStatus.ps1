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
#
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
# =============================================================================
#region AriaOpsForLogs
function Test-VcfAriaOpsForLogsClusterVipStatus {

    <#
        .SYNOPSIS
        Checks the status of configured Aria Operations for Logs cluster VIPs.

        .DESCRIPTION
        Reads GET /api/v2/cluster/vips for every declared Aria Operations for Logs endpoint.
        Configured VIPs must have an IP address and report AVAILABLE. An empty VIP list is skipped
        as Not Configured because a single-node deployment may not require a VIP; this result
        does not establish whether HA is required or correctly deployed.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaOpsForLogsClusterVipStatus -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        VIP status comes from the appliance API. Cluster topology is outside this check.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs endpoint.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_cluster_vip_status'
    $component = 'Aria Operations for Logs'
    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $vips = Get-VcfUpgradePrecheckAriaOpsForLogsClusterVip -Session $target.Session
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read the cluster VIP inventory on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component cluster VIPs: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($vips.Count -eq 0) {
            $row = [PSCustomObject]@{ IpAddress = 'Not Configured'; Fqdn = 'Not Configured'; Status = 'Not Configured' }
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -TargetComponent $target.Fqdn `
                -Detail 'No cluster VIP is configured; HA requirement is not assessed.' -SkipReasonTag 'no cluster VIP' -Rows @($row) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
        $flagged = [System.Collections.Generic.List[String]]::new()
        foreach ($vip in $vips) {
            $ipAddress = if ($vip.ipAddress) { [String]$vip.ipAddress } else { 'Not Configured' }
            $fqdn = if ($vip.fqdn) { [String]$vip.fqdn } else { 'Not Configured' }
            $status = if ($vip.status) { [String]$vip.status } else { 'UNKNOWN' }
            if ($ipAddress -eq 'Not Configured' -or $status -ne 'AVAILABLE') {
                $flagged.Add("VIP $ipAddress reports status $status")
            }
            $rows.Add([PSCustomObject]@{ IpAddress = $ipAddress; Fqdn = $fqdn; Status = $status })
        }

        if ($flagged.Count -eq 0) {
            $resultStatus = 'Pass'
            $detail = "All $($vips.Count) configured cluster VIP(s) are available."
        } else {
            $resultStatus = 'Warning'
            $detail = $flagged.ToArray() -join '; '
        }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $resultStatus -TargetComponent $target.Fqdn `
            -Detail $detail -Rows $rows.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) `
            -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
