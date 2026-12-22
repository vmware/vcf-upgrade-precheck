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
function Get-VcfUpgradePrecheckNsxEdgeClusterAssessment {
    <#
        .SYNOPSIS
        Evaluates verified Edge cluster membership and failover readiness.
        .DESCRIPTION
        Requires unique configured transport-node IDs and exactly one status per configured
        node. Unknown, missing, duplicate or unexpected members fail with counts unverified.
        A healthy single member warns. All members must be UP for this failover assessment.
        .PARAMETER ConfiguredMembers
        Native EdgeCluster members, each containing transport_node_id.
        .PARAMETER Name
        Edge cluster display name.
        .PARAMETER Status
        Native EdgeClusterStatus response or normalized Policy status with collection errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxEdgeClusterAssessment -ConfiguredMembers $cluster.members -Name 'edge-cluster' -Status $status
        .NOTES
        This failover policy is stricter than native upgrade node-status acceptance of ADMIN_DOWN.
        .OUTPUTS
        [PSCustomObject] Scalar cluster readiness evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$ConfiguredMembers,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter()] [AllowNull()] [PSObject]$Status
    )

    $failures = [System.Collections.Generic.List[String]]::new()
    $warnings = [System.Collections.Generic.List[String]]::new()
    $configured = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $membersVerified = $null -ne $ConfiguredMembers -and $ConfiguredMembers.Count -gt 0 -and $Status.member_status -is [Array]
    foreach ($member in $ConfiguredMembers) {
        $id = $member.transport_node_id
        if ($id -isnot [String] -or [String]::IsNullOrWhiteSpace($id) -or -not $configured.Add($id)) { $membersVerified = $false }
    }
    $clusterState = ([String]$Status.edge_cluster_status).Trim().ToUpperInvariant()
    $statusVerified = $clusterState -in @('UP', 'DOWN', 'DEGRADED')
    if (-not $statusVerified) {
        $failures.Add('Edge cluster status could not be verified.')
        if ($Status.collection_error) { $failures.Add([String]$Status.collection_error) }
    }
    elseif ($clusterState -ne 'UP') { $failures.Add("Edge cluster is $clusterState.") }
    $membersUp = 0
    foreach ($member in @($Status.member_status)) {
        $id = $member.transport_node.target_id
        if ($null -eq $id) { $id = $member.transport_node_id }
        elseif ($null -ne $member.transport_node_id -and $id -cne $member.transport_node_id) { $membersVerified = $false; continue }
        if ($id -isnot [String] -or [String]::IsNullOrWhiteSpace($id) -or -not $configured.Contains($id) -or -not $seen.Add($id)) {
            $membersVerified = $false
            continue
        }
        $memberState = ([String]$member.status).Trim().ToUpperInvariant()
        if ($memberState -notin @('UP', 'DOWN', 'ADMIN_DOWN', 'PARTIALLY_DISCONNECTED')) { $membersVerified = $false; continue }
        if ($memberState -eq 'UP') { $membersUp++; continue }
        $memberName = $id
        if ($member.transport_node.target_display_name -is [String] -and $member.transport_node.target_display_name) { $memberName = $member.transport_node.target_display_name }
        $failures.Add("Edge node $memberName is $memberState.")
    }
    if (-not $seen.SetEquals($configured)) { $membersVerified = $false }
    $membersUpDisplay = 'Unknown'
    $memberCountDisplay = 'Unknown'
    if ($configured.Count -gt 0 -and $configured.Count -eq $ConfiguredMembers.Count) { $memberCountDisplay = $configured.Count }
    if (-not $membersVerified) {
        $failures.Add('Edge membership could not be verified: configured IDs and status IDs must be complete, unique and matching, with known states.')
    } elseif ($statusVerified) {
        $membersUpDisplay = $membersUp
        if ($configured.Count -lt 2) { $warnings.Add('Edge cluster has a single member, so no failover target exists during upgrade.') }
        elseif ($membersUp -lt 2) { $failures.Add("Only $membersUp of $($configured.Count) Edge nodes are UP, so no failover target exists during upgrade.") }
    }
    $rowStatus = 'Pass'
    if ($warnings.Count -gt 0) { $rowStatus = 'Warning' }
    if ($failures.Count -gt 0) { $rowStatus = 'Fail' }
    return [PSCustomObject]@{
        Scope = 'Edge cluster'; Name = $Name; Members = $memberCountDisplay; MembersUp = $membersUpDisplay
        State = $clusterState; Status = $rowStatus; Finding = (@($failures) + @($warnings)) -join ' '
    }
}
function Get-VcfUpgradePrecheckNsxGatewayHaAssessment {

    <#
        .SYNOPSIS
        Evaluates a Tier-0 or Tier-1 gateway's per-node service router HA state.

        .DESCRIPTION
        Requires a unique native transport_node_id for each service-router state. Missing,
        duplicate or conflicting identities fail with redundancy counts unverified. Recognized
        unhealthy states fail; single-router deployments and synchronizing routers warn.
        An explicitly empty list means no service routers; missing or null evidence fails.

        .PARAMETER Name
        Gateway display name.

        .PARAMETER Tier
        Tier-0 or Tier-1.

        .PARAMETER HaMode
        ACTIVE_ACTIVE or ACTIVE_STANDBY; empty uses the active-standby default. Other modes fail.

        .PARAMETER PerNodeStatus
        Native per_node_status entries; each requires a transport_node_id and HA state.

        .OUTPUTS
        [PSCustomObject] Scalar readiness evidence; null only for an explicitly empty list.

        .EXAMPLE
        Get-VcfUpgradePrecheckNsxGatewayHaAssessment -Name 'gateway-1' -Tier Tier-0 -HaMode ACTIVE_STANDBY -PerNodeStatus $nodes

        .NOTES
        Repeated records never establish separate failover targets.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter(Mandatory = $true)] [ValidateSet('Tier-0', 'Tier-1')] [String]$Tier,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$HaMode = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$PerNodeStatus
    )

    if ($null -ne $PerNodeStatus -and $PerNodeStatus.Count -eq 0) { return $null }
    $nodes = @($PerNodeStatus)
    $failures = [System.Collections.Generic.List[String]]::new()
    $warnings = [System.Collections.Generic.List[String]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $counts = @{ ACTIVE = 0; STANDBY = 0; SYNC = 0 }
    $mode = $HaMode.Trim().ToUpperInvariant()
    $verified = $null -ne $PerNodeStatus -and $mode -in @('', 'ACTIVE_ACTIVE', 'ACTIVE_STANDBY')
    foreach ($node in $nodes) {
        $identity = $node.transport_node_id
        if ($identity -isnot [String] -or [String]::IsNullOrWhiteSpace($identity) -or $identity -cne $identity.Trim() -or -not $seen.Add($identity)) {
            $verified = $false
            continue
        }
        $state = ([String]$node.high_availability_status).Trim().ToUpperInvariant()
        $nodeName = ([String]$node.edge_path -split '/')[-1]
        if ([String]::IsNullOrWhiteSpace($nodeName)) { $nodeName = $identity }
        switch ($state) {
            'ACTIVE' { $counts.ACTIVE++ }
            'STANDBY' { $counts.STANDBY++ }
            'SYNC' { $counts.SYNC++; $warnings.Add("Service router on $nodeName is still synchronizing.") }
            { $_ -in 'DOWN', 'ADMIN_DOWN' } { $failures.Add("Service router on $nodeName is $state.") }
            default { $verified = $false }
        }
    }
    $membersUp = 'Unknown'
    $memberCount = 'Unknown'
    $stateText = 'Unknown'
    if (-not $verified) {
        $failures.Add('Service router identity, HA mode or state could not be verified. Each transport-node ID must be present and unique; conflicting or duplicate records cannot establish redundancy.')
    } else {
        $membersUp = $counts.ACTIVE + $counts.STANDBY
        $memberCount = $seen.Count
        $stateText = "$($counts.ACTIVE) active, $($counts.STANDBY) standby"
        if ($counts.ACTIVE -eq 0) { $failures.Add('No service router is ACTIVE.') }
        elseif ($mode -eq 'ACTIVE_ACTIVE') {
            if ($counts.ACTIVE -lt 2) { $warnings.Add('Only one service router is ACTIVE.') }
        } elseif ($counts.STANDBY + $counts.SYNC -eq 0 -and $seen.Count -ge 2) {
            $failures.Add('No service router is STANDBY, so there is no failover target.')
        } elseif ($counts.STANDBY + $counts.SYNC -eq 0) { $warnings.Add('Gateway has a single service router, so there is no failover target.') }
    }
    $rowStatus = 'Pass'
    if ($warnings.Count -gt 0) { $rowStatus = 'Warning' }
    if ($failures.Count -gt 0) { $rowStatus = 'Fail' }
    return [PSCustomObject]@{
        Scope = $Tier; Name = $Name; Members = $memberCount; MembersUp = $membersUp
        State = $stateText; Status = $rowStatus; Finding = (@($failures) + @($warnings)) -join ' '
    }
}
function Get-VcfUpgradePrecheckNsxEdgeClusterStatus {

    <#
        .SYNOPSIS
        Reads realtime Edge cluster status, falling back to the Policy API.

        .DESCRIPTION
        Normalizes Policy members using native UUIDs from the cluster's Edge node inventory.
        Preserves failed requests in collection evidence when neither API returns usable status.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Server
        NSX Manager FQDN.

        .PARAMETER ClusterId
        Edge cluster identifier.

        .OUTPUTS
        [PSObject] Status evidence or collection_error when neither API returned usable evidence.

        .EXAMPLE
        Get-VcfUpgradePrecheckNsxEdgeClusterStatus -ClusterId $cluster.id -Context $context -Server $nsxFqdn

        .NOTES
        Policy resource IDs are not assumed to equal Manager transport-node UUIDs.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $id = [Uri]::EscapeDataString($ClusterId)
    $policyClusterPath = "/policy/api/v1/infra/sites/default/enforcement-points/default/edge-clusters/$id"
    $paths = @(
        "/api/v1/edge-clusters/$id/status?source=realtime"
        "$policyClusterPath/status?source=realtime"
    )
    $errors = [System.Collections.Generic.List[String]]::new()
    foreach ($path in $paths) {
        try {
            $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path $path -ErrorAction Stop
            if ($null -eq $response -or $response.edge_cluster_status -isnot [String] -or $response.member_status -isnot [Array]) {
                throw [System.InvalidOperationException]::new('Response has no valid cluster state and member status array.')
            }
            if ($path -ceq $paths[1]) {
                $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path "$policyClusterPath/edge-nodes")
                $nodeMap = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
                foreach ($node in $nodes) {
                    if ([String]::IsNullOrWhiteSpace($node.path) -or $nodeMap.ContainsKey($node.path)) {
                        throw [System.InvalidOperationException]::new('Policy Edge node inventory has missing or duplicate paths.')
                    }
                    $nodeMap.Add($node.path, $node)
                }
                $members = [System.Collections.Generic.List[Object]]::new()
                foreach ($member in $response.member_status) {
                    $node = $null
                    if ($member.policy_edge_node_path -isnot [String] -or -not $nodeMap.TryGetValue($member.policy_edge_node_path, [Ref]$node)) {
                        throw [System.InvalidOperationException]::new('Policy member has no matching Edge node inventory record.')
                    }
                    if ($member.edge_transport_node_path -and $member.edge_transport_node_path -cne $node.edge_transport_node_path) {
                        throw [System.InvalidOperationException]::new('Policy member transport path conflicts with Edge node inventory.')
                    }
                    $nodeId = $node.edge_transport_node_uuid
                    if ($null -eq $nodeId) { $nodeId = $node.nsx_id }
                    $members.Add([PSCustomObject]@{ status = $member.status; transport_node = [PSCustomObject]@{ target_id = $nodeId; target_display_name = $member.display_name } })
                }
                return [PSCustomObject]@{ edge_cluster_status = $response.edge_cluster_status; member_status = $members.ToArray() }
            }
            return $response
        } catch {
            $message = "Edge cluster status request to $path failed: $($_.Exception.Message)"
            if ($_.ErrorDetails.Message) { $message = "$message $($_.ErrorDetails.Message)" }
            $errors.Add($message)
            Write-LogMessage -Type DEBUG -Message $message
        }
    }
    return [PSCustomObject]@{ collection_error = $errors -join ' ' }
}
function Get-VcfUpgradePrecheckNsxGatewayHaRow {

    <#
        .SYNOPSIS
        Builds HA rows for every Tier-0 or Tier-1 gateway that has service router nodes.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Server
        NSX Manager FQDN.

        .PARAMETER Tier
        Tier-0 or Tier-1.

        .OUTPUTS
        [Object[]] assessment rows; unreadable gateways produce Fail rows.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateSet('Tier-0', 'Tier-1')] [String]$Tier
    )

    $collection = 'tier-0s'
    $statusProperty = 'tier0_status'
    if ($Tier -eq 'Tier-1') {
        $collection = 'tier-1s'
        $statusProperty = 'tier1_status'
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    try {
        $gateways = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path "/policy/api/v1/infra/$collection")
    } catch {
        $rows.Add([PSCustomObject]@{ Scope = $Tier; Name = '(all)'; Members = ''; MembersUp = ''; State = ''; Status = 'Fail'; Finding = "$Tier gateways could not be listed: $($_.Exception.Message)" })
        return $rows.ToArray()
    }
    foreach ($gateway in $gateways) {
        $name = [String]$gateway.display_name
        if ([String]::IsNullOrWhiteSpace($name)) { $name = [String]$gateway.id }
        try {
            $state = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path "/policy/api/v1/infra/$collection/$([Uri]::EscapeDataString([String]$gateway.id))/state"
            if ($state -is [Array] -or $state.$statusProperty -is [Array] -or $state.$statusProperty.per_node_status -isnot [Array]) {
                throw [System.IO.InvalidDataException]::new('Gateway per-node HA status is missing or malformed.')
            }
            $row = Get-VcfUpgradePrecheckNsxGatewayHaAssessment -Name $name -Tier $Tier -HaMode ([String]$gateway.ha_mode) -PerNodeStatus @($state.$statusProperty.per_node_status)
        } catch {
            $row = [PSCustomObject]@{ Scope = $Tier; Name = $name; Members = ''; MembersUp = ''; State = ''; Status = 'Fail'; Finding = "HA state could not be verified: $($_.Exception.Message)" }
        }
        if ($null -ne $row) { $rows.Add($row) }
    }
    return $rows.ToArray()
}
function Test-VcfNsxtEdgeClusterReadiness {

    <#
        .SYNOPSIS
        Checks Edge cluster health and Tier-0/Tier-1 service router HA state before an NSX upgrade.

        .DESCRIPTION
        Lists Edge clusters (GET /api/v1/edge-clusters) and reads each cluster's status (Manager API, falling
        back to the Policy API edge-clusters status). Then lists Tier-0 and Tier-1 gateways
        (GET /policy/api/v1/infra/tier-0s and tier-1s) and reads each gateway's per-node service router HA
        status from GET /policy/api/v1/infra/{tier-0s|tier-1s}/{id}/state.

        Fails when a cluster is DOWN or DEGRADED, an Edge node or service router is down or unverifiable, a
        multi-member cluster has fewer than two UP nodes, or a gateway has no ACTIVE or no STANDBY service router.
        Warns for single-node clusters or gateways, a single ACTIVE active-active node, and nodes still in SYNC.
        Identifies clusters with physical Edge members for manual target hardware review.
        This check does not evaluate BGP/BFD neighbors or upstream reachability.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_edge_cluster_readiness'

    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $clusters = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $nsxFqdn -Path '/api/v1/edge-clusters')
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if ($clusters.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -TargetComponent $nsxFqdn -Detail 'No Edge clusters are configured in NSX Manager.' -SkipReasonTag 'no edge clusters' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($cluster in $clusters) {
        $name = [String]$cluster.display_name
        if ([String]::IsNullOrWhiteSpace($name)) { $name = [String]$cluster.id }
        $status = Get-VcfUpgradePrecheckNsxEdgeClusterStatus -Context $Context -Server $nsxFqdn -ClusterId ([String]$cluster.id)
        $row = Get-VcfUpgradePrecheckNsxEdgeClusterAssessment -Name $name -ConfiguredMembers @($cluster.members) -Status $status
        if ($cluster.deployment_type -cin @('PHYSICAL_MACHINE', 'HYBRID') -and $cluster.members) {
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            $row.Finding = "$($row.Finding) This cluster has bare-metal Edge members. Verify each physical Edge server, NIC, driver, and firmware against the requirements for the selected NSX target. [Verify bare-metal Edge compatibility (KB 455158)](https://knowledge.broadcom.com/external/article/455158/guidelines-for-bare-metal-edge-compatibi.html)".Trim()
        }
        $rows.Add($row)
    }
    foreach ($tier in 'Tier-0', 'Tier-1') {
        foreach ($row in @(Get-VcfUpgradePrecheckNsxGatewayHaRow -Context $Context -Server $nsxFqdn -Tier $tier)) { $rows.Add($row) }
    }

    $failRows = @($rows | Where-Object { $_.Status -eq 'Fail' })
    $warningRows = @($rows | Where-Object { $_.Status -eq 'Warning' })
    $overall = 'Pass'
    $detail = "Checked $($clusters.Count) Edge cluster(s) and $($rows.Count - $clusters.Count) gateway(s) with service routers; all are healthy with a failover target."
    if ($warningRows.Count -gt 0) {
        $overall = 'Warning'
        $detail = "$($warningRows.Count) item(s) need review before upgrade: $((@($warningRows | ForEach-Object { "$($_.Scope) $($_.Name)" })) -join '; ')"
    }
    if ($failRows.Count -gt 0) {
        $overall = 'Fail'
        $detail = "$($failRows.Count) item(s) are not ready for upgrade: $((@($failRows | ForEach-Object { "$($_.Scope) $($_.Name): $($_.Finding)" })) -join ' | ')"
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $overall `
        -TargetComponent $nsxFqdn -Detail $detail -Rows $rows.ToArray() `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
