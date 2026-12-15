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
#region Scoped ESX pending reboot readiness
function Get-VcfUpgradePrecheckRebootNsxInventory {
    <#
        .SYNOPSIS
        Reads complete NSX compute-manager and ESX transport-node membership.
        .DESCRIPTION
        Uses cursor-aware inventory helpers and retains scalar identities only.
        Malformed records cannot establish absence of managed hosts.
        .PARAMETER Context
        Current manager credentials and TLS policy.
        .PARAMETER Fqdn
        Selected NSX Manager endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckRebootNsxInventory -Context $context -Fqdn 'nsx.example.com'
        .NOTES
        No NSX state or credentials are included in report rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $inventory = [PSCustomObject]@{ Complete = $false; Managers = @(); Hosts = @() }
    try {
        $managers = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Fqdn -Path '/api/v1/fabric/compute-managers' -ReuseTopology)
        $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Fqdn -Path '/api/v1/transport-nodes' -ReuseTopology)
    } catch { return $inventory }
    $inventory.Complete = $true
    $managerRows = [Collections.Generic.List[Object]]::new()
    $hostRows = [Collections.Generic.List[Object]]::new()
    $managerIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $nodeIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $ambiguousManagers = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $ambiguousNodes = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($manager in $managers) {
        if ([String]::IsNullOrWhiteSpace($manager.id) -or [String]::IsNullOrWhiteSpace($manager.server)) { $inventory.Complete = $false; continue }
        if (-not $managerIds.Add([String]$manager.id)) { $null = $ambiguousManagers.Add([String]$manager.id); $inventory.Complete = $false; continue }
        if ($manager.origin_type -ine 'vCenter') { $inventory.Complete = $false; continue }
        $managerRows.Add([PSCustomObject]@{ Id = [String]$manager.id; Server = ([String]$manager.server).TrimEnd('.') })
    }
    foreach ($node in $nodes) {
        if ([String]::IsNullOrWhiteSpace($node.id)) { $inventory.Complete = $false; continue }
        if (-not $nodeIds.Add([String]$node.id)) { $null = $ambiguousNodes.Add([String]$node.id); $inventory.Complete = $false; continue }
        $hostNode = $node.node_deployment_info
        if ($hostNode.resource_type -in @('EdgeNode', 'PublicCloudGatewayNode')) { continue }
        if ($hostNode.resource_type -cne 'HostNode' -or -not $hostNode.os_type) { $inventory.Complete = $false; continue }
        if ($hostNode.os_type -cne 'ESXI') { continue }
        $managerId = [String]$hostNode.managed_by_server
        if ($hostNode.discovered_node_id) {
            $discovered = ([String]$hostNode.discovered_node_id).Split(':')
            if ($discovered.Count -ne 2 -or $discovered[1] -cnotmatch '^host-[0-9]+$' -or -not $managerIds.Contains($discovered[0])) { $inventory.Complete = $false; continue }
            if ($managerIds.Contains($managerId) -and $managerId -cne $discovered[0]) { $inventory.Complete = $false; continue }
            $managerId = $discovered[0]
        }
        if ([String]::IsNullOrWhiteSpace($hostNode.fqdn) -or -not $managerIds.Contains($managerId)) { $inventory.Complete = $false; continue }
        $hostRows.Add([PSCustomObject]@{ NodeId = [String]$node.id; ManagerId = $managerId; Name = ([String]$hostNode.fqdn).TrimEnd('.') })
    }
    $inventory.Managers = @($managerRows | Where-Object { -not $ambiguousManagers.Contains($_.Id) })
    $inventory.Hosts = @($hostRows | Where-Object { -not $ambiguousNodes.Contains($_.NodeId) -and -not $ambiguousManagers.Contains($_.ManagerId) })
    return $inventory
}
function Get-VcfUpgradePrecheckEsxRebootScope {
    <#
        .SYNOPSIS
        Resolves NSX membership for one explicit owning vCenter.
        .DESCRIPTION
        Uses the configured direct NSX endpoint or the owning manager's exact domain
        mapping. NSX snapshots are reused only within this check invocation.
        .PARAMETER Context
        Current owning manager or standalone connection context.
        .PARAMETER InventoryCache
        Invocation-scoped NSX inventory map.
        .PARAMETER Server
        Selected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxRebootScope -Context $context -InventoryCache @{} -Server 'vc.example.com'
        .NOTES
        Exact endpoint names are required; short names and IP aliases are not guessed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$InventoryCache,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $scope = [PSCustomObject]@{ Server = $Server; State = 'Unknown'; Complete = $false; Names = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase) }
    $fqdn = [String]$Context.NsxManagerFqdn
    if (-not $fqdn -and $Context.Mode -eq 'vSphere') { $scope.State = 'Absent'; return $scope }
    if (-not $fqdn) {
        if ($null -eq $Context.SddcManagerConnection) { return $scope }
        try {
            $response = Invoke-VcfGetDomains -Server $Context.SddcManagerConnection -VcFqdn $Server -ErrorAction Stop
            Assert-VcfUpgradePrecheckSddcInventoryPage -Page $response -AllowEmpty
            $domains = @($response.Elements | Where-Object { @($_.Vcenters | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -ieq $Server.TrimEnd('.') }).Count -gt 0 })
            if ($domains.Count -ne 1) { return $scope }
            if ($null -eq $domains[0].NsxtCluster) { $scope.State = 'Absent'; return $scope }
            $fqdn = [String]$domains[0].NsxtCluster.VipFqdn
            if ([String]::IsNullOrWhiteSpace($fqdn)) { return $scope }
        } catch { return $scope }
    }
    $key = $fqdn.TrimEnd('.').ToLowerInvariant()
    if (-not $InventoryCache.ContainsKey($key)) { $InventoryCache[$key] = Get-VcfUpgradePrecheckRebootNsxInventory -Context $Context -Fqdn $fqdn }
    $inventory = $InventoryCache[$key]
    $managers = @($inventory.Managers | Where-Object { $_.Server -ieq $Server.TrimEnd('.') })
    if ($managers.Count -ne 1) { return $scope }
    $scope.State = 'Known'
    $scope.Complete = $inventory.Complete
    foreach ($hostNode in @($inventory.Hosts | Where-Object { $_.ManagerId -ceq $managers[0].Id })) {
        if (-not $scope.Names.Add($hostNode.Name)) { $scope.Complete = $false }
    }
    return $scope
}
function Get-VcfUpgradePrecheckEsxRebootState {
    <#
        .SYNOPSIS
        Reads current reboot flags for scoped hosts in bounded inventory batches.
        .DESCRIPTION
        Deduplicates host IDs and stops subsequent requests after a failed batch.
        Missing, duplicate, mismatched or non-Boolean observations remain unknown.
        .PARAMETER BatchSize
        Maximum host references per request.
        .PARAMETER Scope
        NSX membership for the selected vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Current selected-domain host inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxRebootState -Scope $scope -Server 'vc.example.com' -VMHost $hosts
        .NOTES
        No reboot tasks are invoked. Returned state is read-only in host workers.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [PSObject]$Scope,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $snapshot = [PSCustomObject]@{ Server = $Server; Scope = $Scope; States = @{} }
    if ($Scope.Server -ine $Server -or $Scope.State -ne 'Known') { return $snapshot }
    $ids = @($VMHost | Where-Object { $_.ConnectionState -in @('Connected', 'Maintenance') -and $Scope.Names.Contains(([String]$_.Name).TrimEnd('.')) } | ForEach-Object {
        $id = [String]$_.ExtensionData.MoRef.Value
        if ($id) { "HostSystem-$id" }
    } | Sort-Object -Unique)
    for ($offset = 0; $offset -lt $ids.Count; $offset += $BatchSize) {
        $last = [Math]::Min($offset + $BatchSize, $ids.Count) - 1
        $batch = @($ids[$offset..$last])
        try { $views = @(Get-View -Id $batch -Server $Server -Property Summary.RebootRequired -ErrorAction Stop) }
        catch { break }
        foreach ($group in @($views | Group-Object { "$($_.MoRef.Type)-$($_.MoRef.Value)" })) {
            if ($group.Name -in $batch -and $group.Count -eq 1 -and $group.Group[0].Summary.RebootRequired -is [Bool]) {
                $snapshot.States[$group.Name] = $group.Group[0].Summary.RebootRequired
            }
        }
    }
    return $snapshot
}
function Get-VcfUpgradePrecheckEsxRebootFinding {
    <#
        .SYNOPSIS
        Projects independent NSX-managed host reboot findings in the host worker.
        .DESCRIPTION
        Boolean true fails for proven NSX membership. False passes only with complete
        scope. Unknown scope or flags report Fail; verified nonmembers are Skipped.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER Snapshot
        Invocation-scoped membership and reboot flag evidence.
        .PARAMETER VMHost
        Current host inventory identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxRebootFinding -Server 'vc.example.com' -Snapshot $snapshot -VMHost $hostObject
        .NOTES
        This standalone diagnostic does not infer native bundle-precheck delegation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowNull()] [PSObject]$Snapshot,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $status = 'Fail'; $detail = 'NSX host membership or pending-reboot evidence is unavailable; verify owning-manager inventory, credentials and connectivity.'
    $coverage = $false
    if ($null -ne $Snapshot -and $Snapshot.Server -ieq $Server -and $Snapshot.Scope.Server -ieq $Server) {
        $scope = $Snapshot.Scope
        if ($scope.State -eq 'Absent') { $status = 'Skipped'; $detail = 'No NSX Manager is configured for this vCenter scope; the NSX-specific reboot prerequisite is not assessed.' }
        elseif ($scope.State -eq 'Known') {
            if ($scope.Names.Contains(([String]$VMHost.Name).TrimEnd('.'))) {
                $key = "HostSystem-$($VMHost.ExtensionData.MoRef.Value)"
                if ($VMHost.ConnectionState -in @('Connected', 'Maintenance') -and $Snapshot.States.ContainsKey($key) -and $Snapshot.States[$key] -is [Bool]) {
                    if ($Snapshot.States[$key] -eq $true) { $status = 'Fail'; $detail = 'NSX-managed ESX host reports Summary.RebootRequired=true. Resolve the pending reboot before upgrading; schedule maintenance and follow the product procedure.'; $coverage = -not $scope.Complete }
                    elseif ($Snapshot.States[$key] -eq $false -and $scope.Complete) { $status = 'Pass'; $detail = 'NSX-managed ESX host reports Summary.RebootRequired=false.' }
                }
            } elseif ($scope.Complete) { $status = 'Skipped'; $detail = 'Complete owning-NSX inventory does not identify this host as an ESX transport node; the NSX-specific reboot prerequisite is not applicable.' }
        }
    }
    [PSCustomObject]@{ Object = "$($VMHost.Name) / pending reboot"; Status = $status; FaultType = 'PendingReboot'; Detail = $detail }
    if ($coverage) {
        [PSCustomObject]@{ Object = "$($VMHost.Name) / reboot scope"; Status = 'Fail'; FaultType = 'PendingReboot'; Detail = 'NSX inventory is incomplete; the confirmed pending reboot is retained independently.' }
    }
}
#endregion
