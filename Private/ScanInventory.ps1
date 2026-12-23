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
#region Scanned resource inventory

function Get-VcfUpgradePrecheckScanWitnessTopology {
    <#
        .SYNOPSIS
        Collects configured witness references, served cluster architecture, and appliance status.
        .DESCRIPTION
        Witness references are scoped to the owning vCenter. A shared witness can serve several clusters.
        .PARAMETER Cluster
        Projected PowerCLI cluster inventory from the owning vCenter.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckScanWitnessTopology -Cluster $clusterViews -Server 'vc.example.com'
        .NOTES
        The vSAN discovery call accepts one cluster per request. Appliance status accepts batches.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result = [PSCustomObject]@{ hosts = @{}; partial = $false }
    $vsanClusters = @($Cluster | Where-Object { $_.VsanEnabled -eq $true })
    if ($vsanClusters.Count -eq 0) { return $result }
    try {
        $witnessView = Get-VsanView -Id 'VimClusterVsanVcStretchedClusterSystem-vsan-stretched-cluster-system' -Server $Server -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "[$Server] vSAN witness inventory is unavailable: $($_.Exception.Message)"
        $result.partial = $true
        return $result
    }
    $configView = $null
    $configViewRequested = $false
    foreach ($currentCluster in $vsanClusters) {
        try {
            $witnesses = @($witnessView.VSANVcGetWitnessHosts($currentCluster.MoRef) | Where-Object { $null -ne $_ -and $_.MetadataMode -ne $true })
        } catch {
            $result.partial = $true
            Write-LogMessage -Type DEBUG -Message "[$Server] Could not read witnesses for '$($currentCluster.Name)': $($_.Exception.Message)"
            break
        }
        if ($witnesses.Count -eq 0) { continue }
        $architecture = 'Unknown'
        try {
            if (-not $configViewRequested) {
                $configViewRequested = $true
                $configView = Get-VsanView -Id 'VsanVcClusterConfigSystem-vsan-cluster-config-system' -Server $Server -ErrorAction Stop
            }
            if ($configView) {
                $config = $configView.VsanClusterGetConfig($currentCluster.MoRef)
                if ($config.VsanEsaEnabled -eq $true) { $architecture = 'ESA' }
                elseif ($config.Enabled -eq $true -and $config.VsanEsaEnabled -eq $false) { $architecture = 'OSA' }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$Server] Could not read vSAN architecture for '$($currentCluster.Name)': $($_.Exception.Message)"
        }
        foreach ($witness in $witnesses) {
            $id = [String]$witness.Host.Value
            if (-not $id) { $result.partial = $true; continue }
            if (-not $result.hosts.ContainsKey($id)) {
                $result.hosts[$id] = [PSCustomObject]@{
                    reference = $witness.Host
                    virtual = $null
                    clusters = [Collections.Generic.List[Object]]::new()
                }
            }
            $result.hosts[$id].clusters.Add([PSCustomObject]@{
                id = $currentCluster.MoRef.Value; name = $currentCluster.Name; architecture = $architecture
            })
        }
    }
    $references = @($result.hosts.Values | ForEach-Object { $_.reference })
    $batchSize = 64
    for ($offset = 0; $offset -lt $references.Count; $offset += $batchSize) {
        $end = [Math]::Min($offset + $batchSize, $references.Count) - 1
        try {
            foreach ($status in $witnessView.VSANIsWitnessVirtualAppliance(@($references[$offset..$end]))) {
                if ($status.HostKey.Value -and $result.hosts.ContainsKey($status.HostKey.Value) -and $status.IsVirtualApp -is [Bool]) {
                    $result.hosts[$status.HostKey.Value].virtual = $status.IsVirtualApp
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$Server] Could not verify vSAN witness appliance status: $($_.Exception.Message)"
            break
        }
    }
    if ($result.hosts.Values.Where({ $null -eq $_.virtual }, 'First').Count) { $result.partial = $true }
    return $result
}
function Get-VcfUpgradePrecheckScannedVCenter {
    <#
        .SYNOPSIS
        Builds report inventory for one vCenter using projected cluster and host views.
        .DESCRIPTION
        Preserves vCenter inventory parentage independently of the clusters served by each witness.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckScannedVCenter -Server 'vc.example.com'
        .NOTES
        Host hardware and inventory membership are read together without per-host hardware queries.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $clusterInventory = @(Invoke-VcfUpgradePrecheckVCenterRequestWithRetry -Server $Server -Request {
        Get-VcfUpgradePrecheckClusterInventory -Server $Server
    })
    $clusters = @(foreach ($cluster in $clusterInventory) {
        $reference = [VMware.Vim.ManagedObjectReference]::new()
        $reference.Type = 'ClusterComputeResource'
        $reference.Value = $cluster.Id -replace '^ClusterComputeResource-', ''
        [PSCustomObject]@{ Name = $cluster.Name; MoRef = $reference; VsanEnabled = $cluster.VsanEnabled }
    })
    $hostProperties = @('Name', 'Parent', 'Hardware.SystemInfo', 'Summary.Hardware', 'Runtime.ConnectionState', 'ConfigManager.AdvancedOption')
    $hostViews = @(Invoke-VcfUpgradePrecheckVCenterRequestWithRetry -Server $Server -Request {
        Get-View -ViewType HostSystem -Property $hostProperties -Server $Server -ErrorAction Stop
    })
    $topology = Get-VcfUpgradePrecheckScanWitnessTopology -Server $Server -Cluster $clusters
    $groups = @{}
    $standalone = [Collections.Generic.List[Object]]::new()
    $hostIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $virtualWitnesses = [Collections.Generic.List[Object]]::new()
    $total = 0L
    $missing = 0
    $count = 0
    $excluded = 0
    foreach ($clusterView in $clusters) {
        $groups[$clusterView.MoRef.Value] = [PSCustomObject]@{
            id = $clusterView.MoRef.Value; name = $clusterView.Name; physicalCores = 0L; missingCoreCounts = 0
            hosts = [Collections.Generic.List[Object]]::new()
        }
    }
    foreach ($hostView in $hostViews) {
        $hostId = [String]$hostView.MoRef.Value
        if (-not $hostId -or -not $hostIds.Add($hostId)) { continue }
        $witness = $topology.hosts[$hostId]
        $systemInfo = $hostView.Hardware.SystemInfo
        $hardware = $hostView.Summary.Hardware
        $model = $systemInfo.Model
        if (-not $model) { $model = $hardware.Model }
        $vendor = $systemInfo.Vendor
        if (-not $vendor) { $vendor = $hardware.Vendor }
        $cores = $hardware.NumCpuCores
        if (($cores -isnot [Int16] -and $cores -isnot [Int32] -and $cores -isnot [Int64]) -or $cores -le 0) { $cores = $null }
        $kind = 'Unknown'
        $evidence = 'Hardware model unavailable'
        if ($model -match '^VMware(?: Virtual Platform|[0-9]+,[0-9]+)$') {
            $kind = 'Nested ESXi'
            $evidence = 'VMware virtual hardware model'
        } elseif ($model -and $vendor -and $vendor -notmatch '^VMware\b') {
            $kind = 'Physical'
            $evidence = 'Host hardware vendor and model'
        }
        if ($witness.virtual -eq $true) { $kind = 'Virtual vSAN witness'; $evidence = 'VSANIsWitnessVirtualAppliance' }
        if ($witness.virtual -eq $false) { $kind = 'Physical vSAN witness'; $evidence = 'VSANIsWitnessVirtualAppliance' }
        if ($witness -and $null -eq $witness.virtual) { $kind = 'vSAN witness (type unverified)'; $evidence = 'VSANVcGetWitnessHosts' }
        $isHcx = $model -eq 'VMware Mobility Platform'
        if ($isHcx) { $kind = 'HCX Mobility Agent'; $evidence = 'Host hardware model'; $excluded++ }
        else { $count++ }
        $row = [PSCustomObject]@{
            id = $hostId; name = $hostView.Name; model = $model; vendor = $vendor
            inventoryParentId = $hostView.Parent.Value; inventoryParentType = $hostView.Parent.Type
            connectionState = [String]$hostView.Runtime.ConnectionState
            type = $kind; typeEvidence = $evidence; physicalCores = $cores; included = -not $isHcx
        }
        if ($witness) {
            $row | Add-Member -NotePropertyMembers @{ servedClusters = $witness.clusters.ToArray(); witnessVirtual = $witness.virtual }
            if ($witness.virtual -ne $false -and -not $isHcx) {
                $virtualWitnesses.Add([PSCustomObject]@{
                    row = $row; uuid = $systemInfo.Uuid; optionManager = $hostView.ConfigManager.AdvancedOption; server = $Server
                })
            }
        }
        $group = $null
        if ($hostView.Parent.Type -eq 'ClusterComputeResource' -and $hostView.Parent.Value) { $group = $groups[$hostView.Parent.Value] }
        if ($group) { $group.hosts.Add($row) } else { $standalone.Add($row) }
        if ($isHcx) { continue }
        if ($null -eq $cores) {
            $missing++
            if ($group) { $group.missingCoreCounts++ }
        } else {
            $total += $cores
            if ($group) { $group.physicalCores += $cores }
        }
    }
    foreach ($group in $groups.Values) { $group.hosts = $group.hosts.ToArray() }
    if ($topology.hosts.Keys.Where({ -not $hostIds.Contains($_) }, 'First').Count) { $topology.partial = $true }
    return [PSCustomObject]@{
        detail = [PSCustomObject]@{
            name = $Server; physicalCores = $total; missingCoreCounts = $missing; hosts = $count
            excludedHosts = $excluded; clusters = @($groups.Values | Sort-Object -Property name, id)
            standaloneHosts = $standalone.ToArray()
        }
        witnesses = $virtualWitnesses.ToArray()
        witnessPartial = $topology.partial
    }
}
function Get-VcfUpgradePrecheckScanWitnessDeployment {
    <#
        .SYNOPSIS
        Reads the deployment mode of a configured virtual witness.
        .DESCRIPTION
        Uses the ESXi advanced option on available hosts when backing VM metadata has no mode.
        .PARAMETER Witness
        Witness inventory row and its OptionManager reference.
        .EXAMPLE
        Get-VcfUpgradePrecheckScanWitnessDeployment -Witness $witness
        .NOTES
        The advanced option read addresses a single ESXi OptionManager.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Witness
    )

    if ($Witness.optionManager -and $Witness.row.connectionState -notin @('disconnected', 'notResponding')) {
        try {
            $options = Get-View -Id $Witness.optionManager -Server $Witness.server -ErrorAction Stop
            $setting = $options.QueryOptions('VSAN.HostDeployedFromWitnessOVF')
            switch ($setting.Value) {
                1 { return 'OSA' }
                2 { return 'ESA' }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$($Witness.server)] Witness deployment mode is unavailable for '$($Witness.row.name)': $($_.Exception.Message)"
        }
    }
    return 'Unknown'
}
function Get-VcfUpgradePrecheckScanWitnessCandidate {
    <#
        .SYNOPSIS
        Collects backing VM and OVF witness candidates from one vCenter.
        .PARAMETER KnownUuid
        Index of configured witness BIOS UUIDs.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckScanWitnessCandidate -KnownUuid @{} -Server 'vc.example.com'
        .NOTES
        Publishes candidates only after a complete retrieval so a retry cannot duplicate them.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$KnownUuid,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    return Invoke-VcfUpgradePrecheckVCenterRequestWithRetry -Server $Server -Request {
        $coverage = @{ Partial = $false }
        $candidates = [Collections.Generic.List[Object]]::new()
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -ForWitnessDiscovery -Coverage $coverage | ForEach-Object {
            $vm = $_
            if ($vm.MissingPaths.Count) { $coverage.Partial = $true }
            $uuid = [Guid]::Empty
            $key = ''
            if ([Guid]::TryParse($vm.BiosUuid, [Ref]$uuid) -and $uuid -ne [Guid]::Empty) { $key = $uuid.ToString() }
            $ovf = $vm.OvfProperties | Where-Object { $_.Id -ceq 'guestinfo.vsan_type' } | Select-Object -First 1
            $mode = 'Unknown'
            if ($ovf.Value -like 'osa_*') { $mode = 'OSA' }
            if ($ovf.Value -like 'esa_*') { $mode = 'ESA' }
            $productMatch = 'VMware vSAN Witness Appliance' -in @($vm.OvfProducts.Name)
            if ($mode -eq 'Unknown' -and -not $productMatch -and -not $KnownUuid.ContainsKey($key)) { return }

            $vmRow = [PSCustomObject]@{ id = $vm.Id; name = $vm.Name; vCenter = $Server; biosUuid = $key; deploymentMode = $mode }
            if ($mode -ne 'Unknown') {
                $vmRow | Add-Member -NotePropertyName deploymentEvidence -NotePropertyValue ([String]$ovf.Value)
            }
            if ($productMatch) {
                $vmRow | Add-Member -NotePropertyName applianceProduct -NotePropertyValue 'VMware vSAN Witness Appliance'
            }
            $candidates.Add($vmRow)
        }
        if ($coverage.PageError) { throw [System.InvalidOperationException]::new($coverage.PageError) }
        return [PSCustomObject]@{ candidates = $candidates.ToArray(); partial = $coverage.Partial }
    }
}
function Find-VcfUpgradePrecheckScanWitnessVM {
    <#
        .SYNOPSIS
        Resolves configured witness VMs and discovers unified witness VMs from OVF metadata.
        .DESCRIPTION
        Matches host BIOS UUIDs to VM BIOS UUIDs across vCenters and retains ambiguity.
        .PARAMETER Partial
        Indicates that configured witness inventory could not be collected in full.
        .PARAMETER Server
        Connected vCenter FQDNs to search.
        .PARAMETER Witness
        Configured witness host evidence across those vCenters.
        .EXAMPLE
        Find-VcfUpgradePrecheckScanWitnessVM -Partial $false -Server 'vc.example.com' -Witness $witnesses
        .NOTES
        A partial topology cannot establish that an unmatched VM is unassigned.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Partial,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Witness
    )

    $byUuid = @{}
    $unmatched = [Collections.Generic.List[Object]]::new()
    $ovfCandidates = [Collections.Generic.List[Object]]::new()
    foreach ($configured in $Witness) {
        $uuid = [Guid]::Empty
        if (-not [Guid]::TryParse($configured.uuid, [Ref]$uuid) -or $uuid -eq [Guid]::Empty) {
            $Partial = $true
            continue
        }
        $key = $uuid.ToString()
        if (-not $byUuid.ContainsKey($key)) { $byUuid[$key] = [Collections.Generic.List[Object]]::new() }
    }
    foreach ($fqdn in $Server) {
        try {
            $result = Get-VcfUpgradePrecheckScanWitnessCandidate -KnownUuid $byUuid -Server $fqdn
        } catch {
            $Partial = $true
            Write-LogMessage -Type DEBUG -Message "[$fqdn] Witness VM inventory is unavailable: $($_.Exception.Message)"
            continue
        }
        $Partial = $Partial -or $result.partial
        foreach ($candidate in $result.candidates) {
            if ($byUuid.ContainsKey($candidate.biosUuid)) { $byUuid[$candidate.biosUuid].Add($candidate) }
            else { $ovfCandidates.Add($candidate) }
        }
    }
    foreach ($configured in $Witness) {
        $uuid = [Guid]::Empty
        $status = 'Host BIOS UUID unavailable'
        $backing = $null
        if ([Guid]::TryParse($configured.uuid, [Ref]$uuid) -and $uuid -ne [Guid]::Empty) {
            $matchesForHost = $byUuid[$uuid.ToString()]
            $status = 'Backing VM not found'
            if ($matchesForHost.Count -gt 1) {
                $status = 'Ambiguous BIOS UUID'
                $configured.row | Add-Member -NotePropertyName backingVmCandidates -NotePropertyValue $matchesForHost.ToArray()
            }
            if ($matchesForHost.Count -eq 1 -and $configured.row.witnessVirtual -eq $true) {
                $backing = $matchesForHost[0]
                $status = 'Matched by BIOS UUID'
            }
            if ($configured.row.witnessVirtual -ne $true) { $status = 'Witness appliance status unverified' }
        }
        $deployment = $backing.deploymentMode ?? 'Unknown'
        $source = $backing.deploymentEvidence
        if ($deployment -eq 'Unknown' -and $configured.row.witnessVirtual -eq $true) {
            $deployment = Get-VcfUpgradePrecheckScanWitnessDeployment -Witness $configured
            if ($deployment -ne 'Unknown') { $source = 'VSAN.HostDeployedFromWitnessOVF' }
        }
        $configured.row | Add-Member -NotePropertyMembers @{
            biosUuid = $configured.uuid; backingVm = $backing; backingVmStatus = $status
            deploymentMode = $deployment; deploymentEvidence = $source
        }
    }
    foreach ($candidate in $ovfCandidates) {
        $assignment = 'unassigned'
        if ($Partial -or -not $candidate.biosUuid) { $assignment = 'unverified' }
        $candidate | Add-Member -NotePropertyName assignment -NotePropertyValue $assignment
        $unmatched.Add($candidate)
    }
    return [PSCustomObject]@{ vms = $unmatched.ToArray(); partial = $Partial }
}
function Get-VcfUpgradePrecheckScanInventoryCount {
    <#
        .SYNOPSIS
        Records the scan's vCenter, cluster, and host inventory and reported physical cores.
        .DESCRIPTION
        Counts each non-HCX ESXi host within the selected vCenters once, including nested ESXi and
        configured vSAN witnesses. Searches other accessible vCenters for witness VM evidence.
        .PARAMETER Context
        Run context used for vCenter selection and connection.
        .EXAMPLE
        Get-VcfUpgradePrecheckScanInventoryCount -Context $context
        .NOTES
        Inventory and witness discovery are independent of the check verdicts.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    try {
        $selected = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context -ErrorAction Stop | Sort-Object -Unique)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not determine which vCenters to count in the scan inventory: $($_.Exception.Message)"
        return $null
    }
    $scope = [PSCustomObject]@{ vCenters = 0; clusters = 0; hosts = 0; physicalCores = 0L; missingCoreCounts = 0; excludedHosts = 0 }
    $details = [Collections.Generic.List[Object]]::new()
    $witnesses = [Collections.Generic.List[Object]]::new()
    $connected = [Collections.Generic.List[String]]::new()
    $unavailable = [Collections.Generic.List[String]]::new()
    $witnessPartial = $false
    $servers = $selected
    if ($selected.Count) {
        try {
            $servers = @(($selected + @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context -ErrorAction Stop)) | Sort-Object -Unique)
        } catch {
            $witnessPartial = $true
            Write-LogMessage -Type DEBUG -Message "Could not determine all vCenters for witness VM inventory: $($_.Exception.Message)"
        }
    }
    foreach ($server in $servers) {
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server -Quiet
            $connected.Add($server)
            $entry = Get-VcfUpgradePrecheckScannedVCenter -Server $server
        } catch {
            $witnessPartial = $true
            if ($server -in $selected) { $unavailable.Add($server) }
            Write-LogMessage -Type DEBUG -Message "Scan inventory skipped $server`: $($_.Exception.Message)"
            continue
        }
        $witnesses.AddRange($entry.witnesses)
        $witnessPartial = $witnessPartial -or $entry.witnessPartial
        if ($server -notin $selected) { continue }
        $details.Add($entry.detail)
        $scope.vCenters++
        $scope.clusters += $entry.detail.clusters.Count
        $scope.hosts += $entry.detail.hosts
        $scope.physicalCores += $entry.detail.physicalCores
        $scope.missingCoreCounts += $entry.detail.missingCoreCounts
        $scope.excludedHosts += $entry.detail.excludedHosts
    }
    if ($unavailable.Count -gt 0 -and $scope.vCenters -eq 0) {
        return [PSCustomObject]@{ partial = $true; unavailableVCenters = $unavailable.ToArray() }
    }
    $vmEvidence = Find-VcfUpgradePrecheckScanWitnessVM -Partial $witnessPartial -Server $connected.ToArray() -Witness $witnesses.ToArray()
    $scope | Add-Member -NotePropertyMembers @{
        vCenterDetails = $details.ToArray(); witnessVms = $vmEvidence.vms; witnessPartial = $vmEvidence.partial
    }
    if ($unavailable.Count) { $scope | Add-Member -NotePropertyMembers @{ partial = $true; unavailableVCenters = $unavailable.ToArray() } }
    return $scope
}
function Merge-VcfUpgradePrecheckScanInventory {
    <#
        .SYNOPSIS
        Combines resource inventories from multiple SDDC Managers.
        .DESCRIPTION
        Uses unique vCenter inventories for totals and retains older count-only results.
        .PARAMETER Inventory
        Report inventories keyed by manager at the call site.
        .EXAMPLE
        Merge-VcfUpgradePrecheckScanInventory -Inventory @($byManager.Values)
        .NOTES
        A missing manager inventory makes the combined coverage partial.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Inventory
    )

    $counts = @{ vCenters = 0; clusters = 0; hosts = 0 }
    $partial = $false
    $legacy = $false
    $hasInventory = $false
    $hasDetails = $false
    $witnessPartial = $false
    $details = @{}
    $witnessVms = @{}
    $unavailable = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($source in $Inventory) {
        if ($null -eq $source) { $partial = $true; continue }
        $partial = $partial -or $source.partial -eq $true
        foreach ($server in $source.unavailableVCenters) { $null = $unavailable.Add($server) }
        if ($null -eq $source.vCenters -and $null -eq $source.clusters -and $null -eq $source.hosts) { continue }
        $hasInventory = $true
        $counts.vCenters += $source.vCenters
        $counts.clusters += $source.clusters
        $counts.hosts += $source.hosts
        if ($null -eq $source.vCenterDetails) { $legacy = $true; continue }
        $hasDetails = $true
        $witnessPartial = $witnessPartial -or $source.witnessPartial
        foreach ($entry in $source.vCenterDetails) { $details[$entry.name.TrimEnd('.')] = $entry }
        foreach ($vm in $source.witnessVms) {
            $key = "$($vm.vCenter.TrimEnd('.'))/$($vm.id)"
            if (-not $witnessVms.ContainsKey($key) -or $vm.assignment -eq 'unassigned') { $witnessVms[$key] = $vm }
        }
    }
    if (-not $hasInventory) {
        if ($unavailable.Count) { return [PSCustomObject]@{ partial = $true; unavailableVCenters = @($unavailable | Sort-Object) } }
        return $null
    }
    if ($partial) { $counts.partial = $true }
    if ($hasDetails) {
        if (-not $legacy) {
            $counts.vCenters = $details.Count
            $counts.clusters = 0
            $counts.hosts = 0
        }
        $counts.physicalCores = 0L
        $counts.missingCoreCounts = 0
        $counts.excludedHosts = 0
        foreach ($entry in $details.Values) {
            if (-not $legacy) {
                $counts.clusters += $entry.clusters.Count
                $counts.hosts += $entry.hosts
            }
            $counts.physicalCores += $entry.physicalCores
            $counts.missingCoreCounts += $entry.missingCoreCounts
            $counts.excludedHosts += $entry.excludedHosts
            if ($witnessVms.Count) {
                $hosts = @($entry.standaloneHosts) + @($entry.clusters | ForEach-Object { $_.hosts })
                foreach ($vm in $hosts.backingVm) {
                    if ($vm.vCenter -and $vm.id) { $witnessVms.Remove("$($vm.vCenter.TrimEnd('.'))/$($vm.id)") }
                }
            }
        }
        if ($legacy) { $counts.corePartial = $true }
        $counts.vCenterDetails = @($details.Values | Sort-Object -Property name)
        $counts.witnessVms = @($witnessVms.Values | Sort-Object -Property vCenter, name, id)
        $counts.witnessPartial = $legacy -or $partial -or $witnessPartial
    }
    if ($unavailable.Count) { $counts.unavailableVCenters = @($unavailable | Sort-Object) }
    return [PSCustomObject]$counts
}
#endregion
