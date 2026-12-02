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
#region Operations node and HA readiness
function Test-VcfOpsClusterReadiness {

    <#
        .SYNOPSIS
        Checks Operations node availability and HA degradation through CASA.
        .DESCRIPTION
        Matches every configured node to its online state, reads the cluster snapshot, and
        checks HA configuration. Known native node error states fail; OFFLINE, transitions,
        and HA degradation warn. Missing evidence reports Fail.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER Credential
        Session-only Operations credential for CASA.
        .PARAMETER Fqdn
        Operations endpoint used as the result target.
        .OUTPUTS
        [PSCustomObject] One environment-level readiness result.
        .EXAMPLE
        Test-VcfOpsClusterReadiness -Credential $credential -Fqdn 'ops.example.com'
        .NOTES
        Internal CASA schema verified against Operations 9.0. A single node with HA disabled
        is valid. Offline HA clusters also require verified replica membership. Target-package
        capacity remains a separate validation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_cluster_readiness'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    $queryArgs = @{ Fqdn = $Fqdn; Credential = $Credential; AllowInsecureTls = $AllowInsecureTls }
    $rows = [System.Collections.Generic.List[Object]]::new()
    try {
        $nodes = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path '/casa/deployment/cluster/current')
        $online = Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path '/casa/sysadmin/cluster/online_state'
        $nodeRows = @(Get-VcfUpgradePrecheckOperationsNodeReadinessRow -Inventory $nodes -OnlineState $online)
        $rows.AddRange(@($nodeRows | Sort-Object -Property Node))
        $snapshot = [String]$online.cluster_online_state_snapshot
        $clusterStatus = switch ($snapshot) {
            'ONLINE' { 'Pass' }
            'FAILURE' { 'Fail' }
            { $_ -in @('OFFLINE', 'GOING_ONLINE', 'GOING_OFFLINE', 'NOT_INITIALIZED') } { 'Warning' }
            default { 'Fail' }
        }
        $rows.Add([PSCustomObject]@{ Node = 'Cluster'; State = $snapshot; Status = $clusterStatus })
    } catch {
        $rows.Add([PSCustomObject]@{ Node = 'Node inventory'; State = 'Could not verify node availability'; Status = 'Fail' })
    }
    try {
        $ha = Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path '/casa/config/cluster/ha'
        $haStatus = 'Fail'
        $haText = [String]$ha.ha_state
        if ($haText -eq 'DISABLED') { $haStatus = 'Pass' }
        elseif ($haText -eq 'ENABLED' -and $ha.ha_details.is_ha_degraded -is [Bool]) {
            $haStatus = 'Pass'
            if ($ha.ha_details.is_ha_degraded) { $haStatus = 'Warning'; $haText = 'ENABLED, degraded' }
        }
        $rows.Add([PSCustomObject]@{ Node = 'High availability'; State = $haText; Status = $haStatus })
        if ($snapshot -eq 'OFFLINE' -and $ha.ha_state -eq 'ENABLED') {
            $rows.Add((Get-VcfUpgradePrecheckOperationsHaReplicaRow @queryArgs -Inventory $nodes))
        }
    } catch {
        $rows.Add([PSCustomObject]@{ Node = 'High availability'; State = 'Could not verify HA configuration'; Status = 'Fail' })
    }
    $statuses = @($rows | ForEach-Object { $_.Status })
    $status = if ('Fail' -in $statuses) { 'Fail' } elseif ('Warning' -in $statuses) { 'Warning' } else { 'Pass' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail 'Checked node states, cluster state and HA; offline HA requires verified replica membership. HA disabled is valid. Target-package capacity requires separate validation.'
}
#endregion
