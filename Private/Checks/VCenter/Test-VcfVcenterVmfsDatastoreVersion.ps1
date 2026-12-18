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
#region VMFS datastore version and storage path checks
function Get-VcfUpgradePrecheckVmfsDatastoreViews {

    <#
        .SYNOPSIS
        Reads datastore views for a set of datastore references.
        .DESCRIPTION
        Retrieves each datastore once per vCenter in bounded requests. Each completed batch can be consumed before the next request.
        .PARAMETER Context
        The scan context for retrying an expired vCenter session.
        .PARAMETER DatastoreId
        Datastore managed object IDs.
        .PARAMETER Server
        The connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmfsDatastoreViews -Context $context -Server 'vc.example.com' -DatastoreId 'Datastore-datastore-42'
        .NOTES
        Mount information is host-specific even though a datastore is shared.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$DatastoreId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $ids = @($DatastoreId | Sort-Object -CaseSensitive -Unique)
    $properties = @('Name', 'Summary.Type', 'Summary.Accessible', 'Info', 'Host')
    $batchSize = 100
    for ($offset = 0; $offset -lt $ids.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $ids.Count) - 1
        $batch = $ids[$offset..$last]
        Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $Server -Request {
            Get-View -Id $batch -Server $Server -Property $properties -ErrorAction Stop
        }
    }
}
function ConvertTo-VcfUpgradePrecheckVmfsDatastoreRow {

    <#
        .SYNOPSIS
        Evaluates one cluster datastore against the VMFS version and path requirements.
        .DESCRIPTION
        Reports one finding for a datastore and lists every cluster host that reports all paths down.
        Non-VMFS datastores are included when a cluster host reports All Paths Down or Permanent Device Loss.
        .PARAMETER ClusterHostId
        Managed object IDs of the hosts in the cluster.
        .PARAMETER ClusterName
        Name of the cluster.
        .PARAMETER Datastore
        The datastore view, or null if vCenter did not return the requested view.
        .PARAMETER DatastoreId
        The datastore's managed object ID.
        .PARAMETER MinimumVersion
        Minimum VMFS major version.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVmfsDatastoreRow -ClusterHostId $clusterHostIds -ClusterName 'Cluster A' -Datastore $datastore -DatastoreId 'datastore-42' -MinimumVersion 6
        .NOTES
        Aggregate datastore accessibility can remain true when an individual host has no storage paths.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Collections.Generic.HashSet[String]]$ClusterHostId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ClusterName,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Datastore,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DatastoreId,
        [Parameter(Mandatory = $true)] [ValidateRange(5, 6)] [Int]$MinimumVersion
    )

    $clusterMounts = @($Datastore.Host | Where-Object { $_ -and $ClusterHostId.Contains($_.Key.Value) })
    $apdHosts = [Collections.Generic.List[String]]::new()
    $pdlHosts = [Collections.Generic.List[String]]::new()
    $inaccessibleHosts = [Collections.Generic.List[String]]::new()
    $apdReasons = @('AllPathsDown_Start', 'AllPathsDown_Timeout')
    $hasMountedHost = $false
    foreach ($mount in $clusterMounts) {
        $isMounted = $null -ne $mount.MountInfo -and $mount.MountInfo.Mounted -ne $false
        $hasMountedHost = $hasMountedHost -or $isMounted
        switch ($mount.MountInfo.InaccessibleReason) {
            { $_ -in $apdReasons } { $apdHosts.Add($mount.Key.Value) }
            'PermanentDeviceLoss' { $pdlHosts.Add($mount.Key.Value) }
            default {
                if ($isMounted -and $mount.MountInfo.Accessible -eq $false) {
                    $inaccessibleHosts.Add($mount.Key.Value)
                }
            }
        }
    }
    $type = [String]$Datastore.Summary.Type
    $isVmfs = $type -eq 'VMFS'
    if ($type -and -not $isVmfs -and $apdHosts.Count -eq 0 -and $pdlHosts.Count -eq 0) { return }

    $detail = [Collections.Generic.List[String]]::new()
    $status = 'Pass'
    $version = $Datastore.Info.Vmfs.MajorVersion
    $name = $Datastore.Name
    if (-not $name) { $name = $DatastoreId }

    if (-not $type -or ($isVmfs -and ($version -isnot [Int] -or $version -lt 1))) {
        $status = 'Warning'
        $detail.Add('Could not verify the datastore type or VMFS version from vCenter.')
    } elseif ($isVmfs -and $version -lt $MinimumVersion) {
        $status = 'Fail'
        $detail.Add("VMFS$version is below the VMFS$MinimumVersion minimum.")
    }
    if ($isVmfs -and ($clusterMounts.Count -eq 0 -or
            @($clusterMounts | Where-Object { $null -eq $_.MountInfo }).Count -gt 0)) {
        if ($status -eq 'Pass') { $status = 'Warning' }
        $detail.Add('Could not verify datastore mount information for this cluster.')
    }
    if ($isVmfs -and $inaccessibleHosts.Count -gt 0) {
        $status = 'Fail'
        $affectedHosts = ($inaccessibleHosts | Sort-Object -Unique) -join ', '
        $detail.Add("Datastore inaccessible on $affectedHosts. vCenter did not report a recognized cause.")
    } elseif ($isVmfs -and $hasMountedHost -and $Datastore.Summary.Accessible -eq $false -and
            $apdHosts.Count -eq 0 -and $pdlHosts.Count -eq 0) {
        $status = 'Fail'
        $detail.Add('vCenter reports this datastore as inaccessible without a recognized cause for this cluster.')
    }
    if ($pdlHosts.Count -gt 0) {
        $status = 'Fail'
        $affectedHosts = ($pdlHosts | Sort-Object -Unique) -join ', '
        $detail.Add("Permanent Device Loss (PDL) on $affectedHosts. Verify the device and its presentation to these hosts.")
    }
    if ($apdHosts.Count -gt 0) {
        $status = 'Fail'
        $affectedHosts = ($apdHosts | Sort-Object -Unique) -join ', '
        $detail.Add("All Paths Down (APD) on $affectedHosts. Restore storage connectivity using KB 318850.")
    }
    return [PSCustomObject]@{
        Cluster = $ClusterName; Datastore = $name; 'Datastore ID' = $DatastoreId; 'Storage Type' = $type
        'VMFS Version' = $version; Status = $status; Detail = $detail -join ' '
    }
}
function Get-VcfUpgradePrecheckVmfsClusterDatastoreRows {

    <#
        .SYNOPSIS
        Associates datastore evidence with the clusters that use it.
        .DESCRIPTION
        Includes datastores referenced by the cluster or attached to one of its hosts.
        Reports mounts on hosts claimed by multiple clusters with unverified cluster ownership.
        .PARAMETER Cluster
        Cluster inventory with datastore and host references.
        .PARAMETER DatastoreView
        Datastore views keyed by managed object ID.
        .PARAMETER MinimumVersion
        Minimum VMFS major version.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmfsClusterDatastoreRows -Cluster $clusters -DatastoreView $views -MinimumVersion 5
        .NOTES
        A datastore can disappear from the cluster's aggregate list during a storage outage.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Cluster,
        [Parameter(Mandatory = $true)] [Collections.Generic.Dictionary[String, Object]]$DatastoreView,
        [Parameter(Mandatory = $true)] [ValidateRange(5, 6)] [Int]$MinimumVersion
    )

    $datastoreIdsByHost = [Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
    $ambiguousHostsByDatastore = [Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
    $scopes = @(foreach ($clusterView in ($Cluster | Sort-Object -Property Name)) {
        $hostIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $datastoreIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($hostId in $clusterView.Host.Value) {
            if (-not $hostId -or -not $hostIds.Add($hostId)) { continue }
            if ($datastoreIdsByHost.ContainsKey($hostId)) { $datastoreIdsByHost[$hostId] = $null }
            else { $datastoreIdsByHost[$hostId] = $datastoreIds }
        }
        foreach ($id in $clusterView.Datastore.Value) { $null = $datastoreIds.Add($id) }
        [PSCustomObject]@{ Name = $clusterView.Name; HostIds = $hostIds; DatastoreIds = $datastoreIds }
    })
    $ambiguousHosts = @($datastoreIdsByHost.Keys | Where-Object { $null -eq $datastoreIdsByHost[$_] })
    foreach ($view in $DatastoreView.Values) {
        $datastoreId = [String]$view.MoRef.Value
        if (-not $datastoreId) { continue }
        foreach ($mount in $view.Host) {
            $hostId = [String]$mount.Key.Value
            if (-not $datastoreIdsByHost.ContainsKey($hostId)) { continue }
            if ($null -ne $datastoreIdsByHost[$hostId]) {
                $null = $datastoreIdsByHost[$hostId].Add($datastoreId)
            } else {
                if (-not $ambiguousHostsByDatastore.ContainsKey($datastoreId)) {
                    $ambiguousHostsByDatastore[$datastoreId] = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
                }
                $null = $ambiguousHostsByDatastore[$datastoreId].Add($hostId)
            }
        }
    }
    foreach ($scope in $scopes) {
        $scope.HostIds.ExceptWith([String[]]$ambiguousHosts)
        foreach ($id in ($scope.DatastoreIds | Sort-Object -CaseSensitive)) {
            ConvertTo-VcfUpgradePrecheckVmfsDatastoreRow -ClusterHostId $scope.HostIds -ClusterName $scope.Name `
                -Datastore $DatastoreView[$id] -DatastoreId $id -MinimumVersion $MinimumVersion
        }
    }
    foreach ($id in ($ambiguousHostsByDatastore.Keys | Sort-Object -CaseSensitive)) {
        $row = ConvertTo-VcfUpgradePrecheckVmfsDatastoreRow -ClusterHostId $ambiguousHostsByDatastore[$id] `
            -ClusterName 'Unverified cluster ownership' -Datastore $DatastoreView[$id] -DatastoreId $id -MinimumVersion $MinimumVersion
        if ($row) {
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            $hosts = ($ambiguousHostsByDatastore[$id] | Sort-Object) -join ', '
            $row.Detail = "Multiple clusters claim datastore mount host(s) $hosts. $($row.Detail)".Trim()
            $row
        }
    }
}
function Test-VcfVcenterVmfsDatastoreVersion {

    <#
        .SYNOPSIS
        Checks VMFS versions and All Paths Down conditions for cluster datastores.
        .DESCRIPTION
        Reports each VMFS datastore once in each cluster that uses it and checks for All Paths Down on
        every reported cluster mount. Keeps findings from completed batches when inventory is incomplete.
        .PARAMETER Context
        The scan context with vCenter connection information.
        .PARAMETER DisplayName
        Overrides the report title from the check catalog.
        .PARAMETER MinimumVersion
        Minimum VMFS major version. Defaults to 5.
        .EXAMPLE
        Test-VcfVcenterVmfsDatastoreVersion -Context $context -MinimumVersion 6
        .NOTES
        Reads current vCenter inventory without changing storage or host state.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(5, 6)] [Int]$MinimumVersion = 5
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_vmfs_datastore_version' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)

        $clusters = @(Get-View -ViewType ClusterComputeResource -Server $VCenterFqdn -Property Name, Datastore, Host -ErrorAction Stop)
        $views = [Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
        $inventoryFailure = $null
        if ($clusters.Count -gt 0) {
            $ids = @(
                foreach ($clusterView in $clusters) {
                    foreach ($reference in $clusterView.Datastore) { "Datastore-$($reference.Value)" }
                }
                Get-View -ViewType Datastore -Server $VCenterFqdn -Property Name -ErrorAction Stop |
                    ForEach-Object { "Datastore-$($_.MoRef.Value)" }
            )
            try {
                Get-VcfUpgradePrecheckVmfsDatastoreViews -Context $Context -DatastoreId $ids -Server $VCenterFqdn |
                    ForEach-Object { $views[$_.MoRef.Value] = $_ }
            } catch {
                if ($views.Count -eq 0) { throw }
                $inventoryFailure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $VCenterFqdn -Evidence 'VMFS inventory'
            }
        }
        $rows = @(Get-VcfUpgradePrecheckVmfsClusterDatastoreRows -Cluster $clusters -DatastoreView $views -MinimumVersion $MinimumVersion)

        $status = 'Pass'
        $detail = "Minimum version: VMFS$MinimumVersion."
        $remediation = $null
        if ($MinimumVersion -eq 6) { $detail = 'This scan requires VMFS6 or later.' }
        if ($rows.Count -eq 0 -and -not $inventoryFailure) {
            return [PSCustomObject]@{
                Status = 'Skipped'
                Detail = 'vCenter reported no cluster VMFS datastores or confirmed storage path failures.'
                SkipReasonTag = 'No cluster VMFS datastores'
                Rows = @()
            }
        } elseif ('Fail' -in $rows.Status) {
            $status = 'Fail'
            if ($MinimumVersion -eq 6 -and 5 -in $rows.'VMFS Version') {
                $remediation = 'VMFS6 uses a different metadata layout for 4K alignment. ESX cannot upgrade VMFS5 to VMFS6 in place, online or offline. Move the virtual machines permanently to a new VMFS6 datastore. To reuse the same storage, evacuate the virtual machines and verify the VMFS5 datastore is empty. Unmount it from every host, delete it, and create a VMFS6 datastore. [VMFS migration instructions](https://knowledge.broadcom.com/external/article/316475). For All Paths Down, restore storage connectivity using [KB 318850](https://knowledge.broadcom.com/external/article/318850/vcenter-server-alarm-cannot-connect-to-s.html).'
            }
        } elseif ($inventoryFailure) {
            $status = $inventoryFailure.Status
            $remediation = $inventoryFailure.Remediation
        } elseif ('Warning' -in $rows.Status) {
            $status = 'Warning'
        }
        if ($inventoryFailure) { $detail = "$detail Datastore inventory is incomplete. Findings from completed batches are shown. $($inventoryFailure.Detail)" }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows; Remediation = $remediation }
    }
}
#endregion
