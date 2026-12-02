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
#region Supervisor topology and software inventory
function Get-VcfUpgradePrecheckSupervisorTopologyInventory {
    <#
        .SYNOPSIS
        Maps every Supervisor zone to its backing vSphere clusters.
        .DESCRIPTION
        Uses public summary and topology GET operations introduced in vSphere8.0.0.1.
        Rejects missing or ambiguous mappings instead of inferring Supervisor absence.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [PSObject[]] Whitelisted Supervisor, zone and cluster identities.
        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorTopologyInventory -Server 'vc.example.com'
        .NOTES
        Cluster identifiers remain exact; names are display metadata only.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $response = Invoke-ListNamespaceManagementSupervisorsSummaries -Server $Server -ErrorAction Stop
    if ($null -eq $response -or $response.Items -isnot [System.Collections.IList]) {
        throw [IO.InvalidDataException]::new('Supervisor summary inventory is unavailable or malformed.')
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $supervisors = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $clusterIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($item in $response.Items) {
        $id = [String]$item.Supervisor
        if ([String]::IsNullOrWhiteSpace($id) -or -not $supervisors.Add($id)) {
            throw [IO.InvalidDataException]::new('Supervisor identity is missing or duplicated.')
        }
        $zones = @(Invoke-GetSupervisorNamespaceManagementTopology -Server $Server -Supervisor $id -ErrorAction Stop)
        if ($zones.Count -eq 0) {
            throw [IO.InvalidDataException]::new('A reported Supervisor has no topology inventory.')
        }
        $zoneIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($zone in $zones) {
            if ([String]::IsNullOrWhiteSpace([String]$zone.Zone) -or -not $zoneIds.Add([String]$zone.Zone) -or
                $zone.Clusters -isnot [System.Collections.IList] -or $zone.Clusters.Count -eq 0) {
                throw [IO.InvalidDataException]::new('Supervisor zone identity or cluster mapping is missing or ambiguous.')
            }
            foreach ($cluster in $zone.Clusters) {
                if ($cluster -isnot [String] -or [String]::IsNullOrWhiteSpace($cluster) -or -not $clusterIds.Add($cluster)) {
                    throw [IO.InvalidDataException]::new('Supervisor cluster identity is missing or ambiguous.')
                }
                $rows.Add([PSCustomObject]@{ Supervisor = $id; SupervisorName = [String]$item.Info.Name
                    Zone = [String]$zone.Zone; Cluster = $cluster })
            }
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckSupervisorTopologySoftware {
    <#
        .SYNOPSIS
        Joins Supervisor topology to current cluster software versions.
        .DESCRIPTION
        Queries every Supervisor and zone, then uses exact cluster IDs with the existing
        SDK software inventory and resolves display names from vCenter cluster inventory.
        Unmatched, duplicate or missing versions remain Fail rows.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [PSObject[]] Per-cluster version findings with Supervisor and zone identities.
        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorTopologySoftware -Server 'vc.example.com'
        .NOTES
        This is current-version inventory, not selected-target compatibility validation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $topology = @(Get-VcfUpgradePrecheckSupervisorTopologyInventory -Server $Server)
    if ($topology.Count -eq 0) { return @() }
    $software = @(Get-VcfUpgradePrecheckSupervisorClusterSoftware -Server $Server)
    $clusterNames = [System.Collections.Generic.Dictionary[String, String]]::new([StringComparer]::Ordinal)
    foreach ($cluster in @(Get-VcfUpgradePrecheckClusterInventory -Server $Server)) {
        $clusterId = [String]$cluster.ExtensionData.MoRef.Value
        if ($clusterId) { $clusterNames[$clusterId] = [String]$cluster.Name }
    }
    foreach ($node in $topology) {
        $matchedItem = @($software | Where-Object { [String]$_.Cluster -ceq $node.Cluster })
        $version = ''
        $name = 'Unknown'
        if ($clusterNames.ContainsKey($node.Cluster)) { $name = $clusterNames[$node.Cluster] }
        $status = 'Fail'
        if ($matchedItem.Count -eq 1) {
            $version = [String]$matchedItem[0].CurrentVersion
            if (-not [String]::IsNullOrWhiteSpace($version)) { $status = 'Pass' }
        }
        [PSCustomObject]@{ Supervisor = $node.Supervisor; SupervisorName = $node.SupervisorName
            Zone = $node.Zone; Cluster = $node.Cluster; ClusterName = $name
            CurrentVersion = $version; Status = $status }
    }
}
function Get-VcfUpgradePrecheckSupervisorHealth {
    <#
        .SYNOPSIS
        Reads Supervisor configuration status, Kubernetes status and condition details.
        .DESCRIPTION
        Lists Supervisor summaries and then reads the conditions of each Supervisor.
        Both operations were introduced in vSphere 8.0.0.1. A missing or duplicated
        Supervisor identity is rejected instead of being inferred.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [PSObject[]] Per-Supervisor status values and whitelisted condition fields.
        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorHealth -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $response = Invoke-ListNamespaceManagementSupervisorsSummaries -Server $Server -ErrorAction Stop
    if ($null -eq $response -or $response.Items -isnot [System.Collections.IList]) {
        throw [IO.InvalidDataException]::new('Supervisor summary inventory is unavailable or malformed.')
    }
    $supervisors = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($item in $response.Items) {
        $id = [String]$item.Supervisor
        if ([String]::IsNullOrWhiteSpace($id) -or -not $supervisors.Add($id)) {
            throw [IO.InvalidDataException]::new('Supervisor identity is missing or duplicated.')
        }
        $conditions = @(Invoke-GetSupervisorNamespaceManagementConditions -Server $Server -Supervisor $id -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{
                Type     = [String]$_.Type
                Status   = [String]$_.Status
                Severity = [String]$_.Severity
                Reason   = [String]$_.Reason
                Message  = (@($_.Messages | ForEach-Object { [String]$_.DefaultMessage } | Where-Object { $_ }) -join ' ')
            }
        })
        [PSCustomObject]@{
            Supervisor       = $id
            SupervisorName   = [String]$item.Info.Name
            ConfigStatus     = [String]$item.Info.ConfigStatus
            KubernetesStatus = [String]$item.Info.KubernetesStatus
            Conditions       = $conditions
        }
    }
}
#endregion Supervisor topology and software inventory
