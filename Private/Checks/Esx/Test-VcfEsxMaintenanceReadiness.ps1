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
#region EsxMaintenanceReadiness
function Invoke-VcfUpgradePrecheckEsxMaintenanceSimulation {
    <#
        .SYNOPSIS
        Requests a read-only cluster evacuation recommendation through the vSphere JSON API.
        .DESCRIPTION
        Queries one selected host per request with default cluster options. The endpoint returns recommendations;
        entering maintenance mode requires a separate operation that this check never invokes.
        .PARAMETER ClusterId
        The owning ClusterComputeResource managed object ID.
        .PARAMETER Context
        Current environment, TLS policy, and vCenter connections.
        .PARAMETER HostId
        The selected HostSystem managed object ID.
        .PARAMETER Server
        The host's owning vCenter FQDN.
        .OUTPUTS
        [PSObject] ClusterEnterMaintenanceResult JSON response.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckEsxMaintenanceSimulation -ClusterId 'domain-c1' -Context $context -HostId 'host-1' -Server 'vc.example.com'
        .NOTES
        Requires the Virtual Infrastructure JSON API available with vCenter 8.0 Update 1 or later.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $timer = [Diagnostics.Stopwatch]::StartNew()
    [System.Threading.Monitor]::Enter($Context.VCenterApiSessions)
    try {
        Write-LogMessage -Type DEBUG -Message "[$Server] Host '$HostId' VIM session lock wait: $($timer.ElapsedMilliseconds) ms."
        $token = Get-VcfUpgradePrecheckVcenterVimSessionToken -Context $Context -Fqdn $Server
    } finally { [System.Threading.Monitor]::Exit($Context.VCenterApiSessions) }
    $clusterPath = [Uri]::EscapeDataString($ClusterId)
    $uri = "https://$Server/sdk/vim25/8.0.1.0/ClusterComputeResource/$clusterPath/ClusterEnterMaintenanceMode"
    $body = @{ host = @(@{ type = 'HostSystem'; value = $HostId }) } | ConvertTo-Json -Depth 5 -Compress
    try {
        return Invoke-RestMethod -Uri $uri -Method Post -Headers @{ 'vmware-api-session-id' = $token } `
            -Body $body -ContentType 'application/json' -MaximumRedirection 0 -TimeoutSec 120 -SkipCertificateCheck:$Context.AllowInsecureTls -ErrorAction Stop
    } catch {
        $message = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'vCenter' -Fqdn $Server -ErrorMessage $_.Exception.Message
        if (-not $message) { $message = 'The evacuation simulation request failed. Verify vCenter JSON API support (8.0 Update 1 or later), permissions, and connectivity.' }
        throw [System.InvalidOperationException]::new($message)
    }
}
function Get-VcfUpgradePrecheckEsxMaintenanceObjectName {
    <#
        .SYNOPSIS
        Resolves a simulation fault object through its owning vCenter.
        .DESCRIPTION
        A name lookup failure retains the managed object ID so a proven fault is never lost.
        .PARAMETER Reference
        Fault object reference from the JSON response.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        [String] Object name or stable managed object ID.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMaintenanceObjectName -Reference $fault.vm -Server 'vc.example.com'
        .NOTES
        Performs inventory reads only.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Reference,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $identity = "$($Reference.type)-$($Reference.value)"
    try {
        $view = Get-View -Id $identity -Server $Server -Property Name -ErrorAction Stop
        if (-not [String]::IsNullOrWhiteSpace($view.Name)) { return [String]$view.Name }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not resolve fault object $identity on $Server; retaining its ID."
    }
    return $identity
}
function Get-VcfUpgradePrecheckEsxMaintenanceClusterState {
    <#
        .SYNOPSIS
        Reads each eligible host cluster's vSAN state once per vCenter invocation.
        .DESCRIPTION
        Deduplicates cluster IDs and bounds inventory requests. Failed requests stop later
        batches; absent or ambiguous evidence remains unknown and cannot pass vSAN assessment.
        .PARAMETER BatchSize
        Maximum cluster IDs per inventory request.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Current inventory hosts.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMaintenanceClusterState -Server 'vc.example.com' -VMHost $hosts
        .NOTES
        The returned map is read-only during host collection and is never reused across scans.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $states = @{}
    $ids = @($VMHost | Where-Object {
        $_.ConnectionState -eq 'Connected' -and $_.ExtensionData.Runtime.InMaintenanceMode -ne $true
    } | ForEach-Object {
        $parent = $_.ExtensionData.Parent
        if ($null -eq $parent) { $parent = $_.Parent.ExtensionData.MoRef }
        if ($parent.Type -eq 'ClusterComputeResource' -and $parent.Value -and $_.ExtensionData.MoRef.Value) {
            "ClusterComputeResource-$($parent.Value)"
        }
    } | Sort-Object -Unique)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    for ($offset = 0; $offset -lt $ids.Count; $offset += $BatchSize) {
        $last = [Math]::Min($offset + $BatchSize, $ids.Count) - 1
        $batch = @($ids[$offset..$last])
        try {
            $clusters = @(Get-Cluster -Id $batch -Server $Server -ErrorAction Stop)
            foreach ($group in @($clusters | Group-Object -Property Id)) {
                if ($group.Name -in $batch -and $group.Count -eq 1 -and $group.Group[0].VsanEnabled -is [Bool]) {
                    $states[$group.Name] = $group.Group[0].VsanEnabled
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$Server] Evacuation cluster inventory failed; remaining cluster states are unknown."
            break
        }
    }
    Write-LogMessage -Type DEBUG -Message "[$Server] Evacuation cluster inventory: $($ids.Count) clusters in $($timer.ElapsedMilliseconds) ms."
    return $states
}
function Resolve-VcfUpgradePrecheckEsxMaintenanceObjectName {
    <#
        .SYNOPSIS
        Resolves unique fault object IDs in bounded inventory requests.
        .DESCRIPTION
        Updates all affected rows after host collection. Missing names retain stable IDs.
        A failed batch stops subsequent requests without discarding proven faults.
        .PARAMETER BatchSize
        Maximum unique IDs per request.
        .PARAMETER Row
        Collected host findings with optional deferred object references.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxMaintenanceObjectName -Row $rows -Server 'vc.example.com'
        .NOTES
        Removes internal references before the rows enter the report.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Row,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $ids = @($Row | ForEach-Object { $_.ObjectReference } | Where-Object { $_ } | Sort-Object -Unique)
    $names = @{}
    $timer = [Diagnostics.Stopwatch]::StartNew()
    for ($offset = 0; $offset -lt $ids.Count; $offset += $BatchSize) {
        $last = [Math]::Min($offset + $BatchSize, $ids.Count) - 1
        $batch = @($ids[$offset..$last])
        try {
            $views = @(Get-View -Id $batch -Server $Server -Property Name -ErrorAction Stop)
            foreach ($view in $views) {
                $identity = "$($view.MoRef.Type)-$($view.MoRef.Value)"
                if ($identity -in $batch -and -not [String]::IsNullOrWhiteSpace($view.Name)) {
                    $names[$identity] = [String]$view.Name
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$Server] Evacuation fault name batch failed; unresolved objects retain their IDs."
            break
        }
    }
    foreach ($finding in $Row) {
        if ($finding.ObjectReference -and $names.ContainsKey($finding.ObjectReference)) {
            $finding.Object = $names[$finding.ObjectReference]
        }
        $finding.PSObject.Properties.Remove('ObjectReference')
    }
    Write-LogMessage -Type DEBUG -Message "[$Server] Evacuation fault name resolution: $($ids.Count) unique objects in $($timer.ElapsedMilliseconds) ms."
}
function ConvertFrom-VcfUpgradePrecheckEsxMaintenanceSimulation {
    <#
        .SYNOPSIS
        Evaluates faults and recommendations for one selected host.
        .DESCRIPTION
        Proven faults fail even when other evidence is incomplete. Pass requires a recommendation
        referencing the selected host. Empty responses and unrelated recommendations report Fail.
        .PARAMETER DeferObjectNames
        Retain fault object IDs for deduplicated resolution after host collection.
        .PARAMETER HostId
        Selected HostSystem ID.
        .PARAMETER Response
        ClusterEnterMaintenanceResult JSON object.
        .PARAMETER Server
        Owning vCenter for fault-object name resolution.
        .OUTPUTS
        [Object[]] Status, Object, FaultType, and Detail findings.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckEsxMaintenanceSimulation -HostId 'host-1' -Response $response -Server 'vc.example.com'
        .NOTES
        This is compute evacuation evidence, not a vSAN data evacuation validation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$DeferObjectNames,
        [Parameter(Mandatory = $true)] [String]$HostId,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Response,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $findings = [System.Collections.Generic.List[Object]]::new()
    foreach ($group in @($Response.fault.faultsByVm)) {
        if ($null -eq $group) { continue }
        $objectReference = ''
        $objectName = $HostId
        if ($group.vm -and $group.vm.value) {
            if ($DeferObjectNames) {
                $objectReference = "$($group.vm.type)-$($group.vm.value)"
                $objectName = $objectReference
            } else {
                $objectName = Get-VcfUpgradePrecheckEsxMaintenanceObjectName -Reference $group.vm -Server $Server
            }
        }
        $faults = @($group.fault | Where-Object { $null -ne $_ })
        if ($faults.Count -eq 0) {
            $findings.Add([PSCustomObject]@{ Status = 'Fail'; Object = $objectName; ObjectReference = $objectReference; FaultType = ''; Detail = 'A fault group contained no evaluable faults.' })
        }
        foreach ($fault in $faults) {
            $faultType = [String]$fault._typeName
            if ($fault.fault._typeName) { $faultType = [String]$fault.fault._typeName }
            if ([String]::IsNullOrWhiteSpace($faultType)) { $faultType = 'UnclassifiedFault' }
            $message = [String]$fault.localizedMessage
            if ([String]::IsNullOrWhiteSpace($message)) { $message = [String]$fault.message }
            if ([String]::IsNullOrWhiteSpace($message)) {
                $message = (@($fault.faultMessage) + @($fault.fault.faultMessage) | ForEach-Object message | Where-Object { $_ }) -join '; '
            }
            if ([String]::IsNullOrWhiteSpace($message)) { $message = "vCenter reported $faultType without a localized description." }
            if ($faultType -ceq 'InsufficientFailoverResourcesFault') {
                $message = 'vSphere HA reports insufficient failover capacity after evacuating this host. Add cluster capacity or reduce active workloads while preserving the HA policy. Rerun the evacuation check. [Restore HA failover capacity (KB 439134)](https://knowledge.broadcom.com/external/article/439134/vcf-cluster-upgrade-precheck-fails-at-es.html)'
            }
            $findings.Add([PSCustomObject]@{ Status = 'Fail'; Object = $objectName; ObjectReference = $objectReference; FaultType = $faultType; Detail = $message })
        }
    }
    if ($findings.Count -gt 0) { return $findings.ToArray() }
    if ($null -ne $Response.fault) {
        return @([PSCustomObject]@{ Status = 'Fail'; Object = $HostId; FaultType = ''; Detail = 'Cluster fault evidence was returned without evaluable fault groups.' })
    }
    $recommendations = @($Response.recommendations | Where-Object {
        $targets = @($_.target) + @($_.action | ForEach-Object target)
        @($targets | Where-Object { $_.type -eq 'HostSystem' -and $_.value -eq $HostId }).Count -gt 0
    })
    if ($recommendations.Count -eq 0) {
        return @([PSCustomObject]@{ Status = 'Fail'; Object = $HostId; FaultType = ''; Detail = 'No evacuation recommendation for the selected host was returned.' })
    }
    $warnings = @($recommendations | ForEach-Object { $_.warningText; $_.warningDetails.message } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    $status = if ($warnings.Count -gt 0) { 'Warning' } else { 'Pass' }
    $detail = if ($warnings.Count -gt 0) { $warnings -join '; ' } else { 'vCenter recommends this host for evacuation under current cluster constraints.' }
    return @([PSCustomObject]@{ Status = $status; Object = $HostId; FaultType = ''; Detail = $detail })
}
function Merge-VcfUpgradePrecheckVsanEvacuationIdentity {
    <#
        .SYNOPSIS
        Reconciles vSAN identity records for each affected object.
        .DESCRIPTION
        Keeps consistent object metadata and any VM associations reported for a UUID.
        .PARAMETER Identity
        Native vSAN identity records for the requested objects.
        .EXAMPLE
        $merged = @(Merge-VcfUpgradePrecheckVsanEvacuationIdentity -Identity $response.Identities)
        .NOTES
        Native vSAN can return separate records for each VM using a shared disk.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Identity
    )

    foreach ($group in ($Identity | Group-Object -Property Uuid)) {
        $entries = $group.Group
        $fields = @{
            Type = $entries.Type
            Description = $entries.Description
            VmNsObjectUuid = $entries.VmNsObjectUuid
            SpbmProfileUuid = $entries.SpbmProfileUuid
            SpbmProfileName = $entries.SpbmProfileName
        }
        $owners = @(foreach ($entry in $entries) {
            $vmId = $null
            if ($entry.Vm.Type -eq 'VirtualMachine' -and $entry.Vm.Value) { $vmId = "VirtualMachine-$($entry.Vm.Value)" }
            if ($vmId -or $entry.VmInstanceUuid) {
                [PSCustomObject]@{ VmId = $vmId; VmInstanceUuid = $entry.VmInstanceUuid }
            }
        })
        $merged = @{ Uuid = $group.Name; VmOwners = $owners; PolicyConflict = $false }
        foreach ($field in $fields.Keys) {
            $values = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
            $value = $null
            foreach ($candidate in $fields[$field]) {
                if (-not [String]::IsNullOrWhiteSpace($candidate) -and $values.Add($candidate)) { $value = $candidate }
            }
            $merged[$field] = $null
            if ($values.Count -eq 1) { $merged[$field] = [String]$value }
            if ($values.Count -gt 1 -and $field -eq 'SpbmProfileUuid') { $merged.PolicyConflict = $true }
        }
        [PSCustomObject]$merged
    }
}
function Resolve-VcfUpgradePrecheckVsanEvacuationNamespaceOwner {
    <#
        .SYNOPSIS
        Resolves VM associations through exact vSAN VM home UUIDs.
        .DESCRIPTION
        Reuses VM home records from the current identity batch and queries uncached VM homes
        on the same cluster for objects without direct VM associations.
        .PARAMETER Cluster
        Owning cluster reference.
        .PARAMETER Identity
        Reconciled vSAN identities to enrich.
        .PARAMETER NamespaceOwners
        Cluster-scoped cache of VM home associations, including misses.
        .PARAMETER View
        Native vSAN object system view.
        .OUTPUTS
        [PSCustomObject] VM associations inferred from VM home records.
        .EXAMPLE
        $owners = @(Resolve-VcfUpgradePrecheckVsanEvacuationNamespaceOwner -Cluster $cluster -Identity $identities -NamespaceOwners @{} -View $view)
        .NOTES
        Each identity batch is bounded by the caller, and each object exposes at most one VM home UUID.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Cluster,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Identity,
        [Parameter(Mandatory)] [Hashtable]$NamespaceOwners,
        [Parameter(Mandatory)] [PSObject]$View
    )

    foreach ($entry in $Identity) {
        if ($entry.Type -eq 'namespace' -and $entry.VmOwners.Count -gt 0) { $NamespaceOwners[$entry.Uuid] = $entry.VmOwners }
    }
    $children = @($Identity | Where-Object {
        $_.VmOwners.Count -eq 0 -and $_.VmNsObjectUuid -ne $_.Uuid -and
        $_.VmNsObjectUuid -match '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z'
    })
    $ids = @($children | ForEach-Object VmNsObjectUuid | Sort-Object -Unique |
        Where-Object { -not $NamespaceOwners.ContainsKey($_) })
    if ($ids.Count -gt 0) {
        $response = $View.VsanQueryObjectIdentities($Cluster, [String[]]$ids, $null, $false, $true, $false)
        if ($null -eq $response -or $null -eq $response.PSObject.Properties['Identities']) { throw [IO.InvalidDataException]::new('Native vSAN VM home identity response is incomplete.') }
        foreach ($id in $ids) { $NamespaceOwners[$id] = @() }
        $homes = @(Merge-VcfUpgradePrecheckVsanEvacuationIdentity -Identity @($response.Identities | Where-Object { $_.Uuid -in $ids }))
        foreach ($vmHome in $homes) {
            if ($vmHome.Type -eq 'namespace') { $NamespaceOwners[$vmHome.Uuid] = $vmHome.VmOwners }
        }
    }
    foreach ($child in $children) {
        $child.VmOwners = $NamespaceOwners[$child.VmNsObjectUuid]
        $child.VmOwners
    }
}
function Update-VcfUpgradePrecheckVsanEvacuationVmNameCache {
    <#
        .SYNOPSIS
        Resolves VM names from vSAN inventory references and instance UUIDs.
        .DESCRIPTION
        Looks up managed object references first, then queries exact instance UUIDs for
        objects whose VM names are still missing. VM properties are read in bounded batches.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER State
        Invocation-owned VM name cache and SearchIndex view.
        .PARAMETER VmOwner
        VM associations reported for the affected vSAN objects.
        .EXAMPLE
        Update-VcfUpgradePrecheckVsanEvacuationVmNameCache -Server $server -State $state -VmOwner $identities.VmOwners
        .NOTES
        FindAllByUuid accepts one UUID per call and exposes multiple matches for an ambiguous UUID.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [Hashtable]$State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$VmOwner
    )

    $vmNames = $State.VmNames
    $vmIds = @($VmOwner | Where-Object VmId | ForEach-Object VmId |
        Sort-Object -Unique | Where-Object { -not $vmNames.ContainsKey($_) })
    $batchSize = 100
    for ($offset = 0; $offset -lt $vmIds.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $vmIds.Count) - 1
        $batch = @($vmIds[$offset..$last])
        foreach ($id in $batch) { $vmNames[$id] = $null }
        $views = @(Get-View -Id $batch -Property Name -Server $Server -ErrorAction Stop)
        foreach ($group in ($views | Group-Object -Property { "$($_.MoRef.Type)-$($_.MoRef.Value)" })) {
            if ($group.Name -notin $batch) { continue }
            if ($group.Count -gt 1) { throw [IO.InvalidDataException]::new('VM name lookup returned duplicate identities.') }
            $name = [String]$group.Group[0].Name
            if (-not [String]::IsNullOrWhiteSpace($name)) { $vmNames[$group.Name] = $name }
        }
    }

    $instanceUuids = @($VmOwner | Where-Object {
        $_.VmInstanceUuid -match '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' -and
        (-not $_.VmId -or -not $vmNames[$_.VmId])
    } | ForEach-Object VmInstanceUuid | Sort-Object -Unique | Where-Object { -not $vmNames.ContainsKey($_) })
    if ($instanceUuids.Count -eq 0) { return }
    if ($null -eq $State.SearchIndex) {
        $services = @(Get-View -Id ServiceInstance -Property Content.SearchIndex -Server $Server -ErrorAction Stop)
        if ($services.Count -ne 1 -or -not $services[0].Content.SearchIndex) {
            throw [IO.InvalidDataException]::new('vCenter service instance does not identify a unique SearchIndex.')
        }
        $indexes = @(Get-View -Id $services[0].Content.SearchIndex -Server $Server -ErrorAction Stop)
        if ($indexes.Count -ne 1) { throw [IO.InvalidDataException]::new('vCenter SearchIndex view is missing or ambiguous.') }
        $State.SearchIndex = $indexes[0]
    }
    for ($offset = 0; $offset -lt $instanceUuids.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $instanceUuids.Count) - 1
        $batch = @($instanceUuids[$offset..$last])
        $idsByUuid = @{}
        foreach ($uuid in $batch) {
            $references = @($State.SearchIndex.FindAllByUuid($null, $uuid, $true, $true))
            $vmNames[$uuid] = $null
            if ($references.Count -eq 1 -and $references[0].Type -eq 'VirtualMachine' -and $references[0].Value) {
                $idsByUuid[$uuid] = "VirtualMachine-$($references[0].Value)"
            }
        }
        if ($idsByUuid.Count -eq 0) { continue }
        $ids = @($idsByUuid.Values | Sort-Object -Unique)
        $views = @(Get-View -Id $ids -Property Name, Config.InstanceUuid -Server $Server -ErrorAction Stop)
        foreach ($group in ($views | Group-Object -Property { $_.Config.InstanceUuid })) {
            if ($group.Count -ne 1 -or -not $idsByUuid.ContainsKey($group.Name)) { continue }
            $view = $group.Group[0]
            if ("$($view.MoRef.Type)-$($view.MoRef.Value)" -eq $idsByUuid[$group.Name] -and
                -not [String]::IsNullOrWhiteSpace($view.Name)) { $vmNames[$group.Name] = $view.Name }
        }
    }
}
function Update-VcfUpgradePrecheckVsanEvacuationMetadataCache {
    <#
        .SYNOPSIS
        Resolves requested VM names and storage-policy versions in bounded batches.
        .DESCRIPTION
        Keeps scalar caches across object batches within one vCenter. Missing identities remain
        unknown; failed reads stop further enrichment through the caller's failure handling.
        .PARAMETER Identity
        Reconciled vSAN identities for one bounded response.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER State
        Invocation-owned VM name and policy caches.
        .EXAMPLE
        Update-VcfUpgradePrecheckVsanEvacuationMetadataCache -Identity $identities -Server $server -State $state
        .NOTES
        Policy versions are required for accurate native SPBM generation comparison.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Identity,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [Hashtable]$State
    )

    $vmOwners = @($Identity | ForEach-Object { $_.VmOwners })
    Update-VcfUpgradePrecheckVsanEvacuationVmNameCache -Server $Server -State $State -VmOwner $vmOwners
    $policyIds = @($Identity | Where-Object { -not $_.PolicyConflict -and $_.SpbmProfileUuid } | ForEach-Object SpbmProfileUuid |
        Sort-Object -Unique | Where-Object { -not $State.Policies.ContainsKey($_) })
    $batchSize = 100
    for ($offset = 0; $offset -lt $policyIds.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $policyIds.Count) - 1
        $batch = @($policyIds[$offset..$last])
        foreach ($id in $batch) { $State.Policies[$id] = [PSCustomObject]@{Name='Unknown';Version=$null} }
        $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($policy in @(Get-SpbmStoragePolicy -Id $batch -Server $Server -ErrorAction Stop)) {
            if ($policy.Id -notin $batch) { continue }
            if (-not $seen.Add([String]$policy.Id)) { throw [IO.InvalidDataException]::new('Storage policy lookup returned duplicate identities.') }
            $name = 'Unknown'
            if (-not [String]::IsNullOrWhiteSpace([String]$policy.Name)) { $name = [String]$policy.Name }
            $version = $null
            if (($policy.Version -is [Int64] -or $policy.Version -is [Int32]) -and $policy.Version -ge 0) { $version = $policy.Version }
            $State.Policies[$policy.Id] = [PSCustomObject]@{Name=$name;Version=$version}
        }
    }
}
function Set-VcfUpgradePrecheckVsanEvacuationNativeCompliance {
    <#
        .SYNOPSIS
        Adds current SPBM compliance using exact object UUIDs and policy generations.
        .DESCRIPTION
        Requests at most 100 object records per call. Managed policies with unknown current
        versions retain Unknown rather than reporting potentially outdated compliance.
        .PARAMETER Cluster
        Verified owning cluster reference.
        .PARAMETER ContextByUuid
        Scalar report context keyed by requested UUID.
        .PARAMETER Identity
        Reconciled identities from one object batch.
        .PARAMETER State
        Invocation-owned native view and scalar policy cache.
        .EXAMPLE
        Set-VcfUpgradePrecheckVsanEvacuationNativeCompliance -Cluster $cluster -ContextByUuid $contexts -Identity $identities -State $state
        .NOTES
        Availability health is never substituted for policy compliance.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [PSObject]$Cluster,
        [Parameter(Mandatory)] [Hashtable]$ContextByUuid,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Identity,
        [Parameter(Mandatory)] [Hashtable]$State
    )

    $specs = [Collections.Generic.List[VMware.Vsan.Views.VsanObjectQuerySpec]]::new()
    foreach ($entry in $Identity) {
        if ($entry.PolicyConflict) { continue }
        $spec = [VMware.Vsan.Views.VsanObjectQuerySpec]::new()
        $spec.Uuid = [String]$entry.Uuid
        if ($entry.SpbmProfileUuid) {
            $policy = $State.Policies[$entry.SpbmProfileUuid]
            if ($null -eq $policy.Version) { continue }
            $spec.SpbmProfileGenerationId = [String]$policy.Version
        }
        $specs.Add($spec)
    }
    $batchSize = 100
    for ($offset = 0; $offset -lt $specs.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $specs.Count) - 1
        $batch = @($specs[$offset..$last])
        $ids = @($batch.Uuid)
        $statuses = @{}
        foreach ($info in @($State.View.VosQueryVsanObjectInformation($Cluster, [VMware.Vsan.Views.VsanObjectQuerySpec[]]$batch))) {
            $uuid = [String]$info.VsanObjectUuid
            if ($uuid -notin $ids) { continue }
            $compliance = $info.SpbmComplianceResult
            if ($null -eq $compliance -or $compliance.Mismatch -eq $true) { continue }
            if ($compliance.ObjectUUID -and $compliance.ObjectUUID -ne $uuid) { continue }
            $status = [String]$compliance.ComplianceStatus
            if ($status -notin @('compliant', 'nonCompliant', 'unknown', 'notApplicable')) { continue }
            if ($statuses.ContainsKey($uuid) -and $statuses[$uuid] -ne $status) { $status = 'Unknown' }
            $statuses[$uuid] = $status
            $ContextByUuid[$uuid].Compliance = if ($status -eq 'unknown') { 'Unknown' } else { $status.ToLowerInvariant() }
        }
    }
}
function Get-VcfUpgradePrecheckVsanEvacuationClusterObjectContext {
    <#
        .SYNOPSIS
        Reads only affected objects through the owning cluster's native vSAN view.
        .DESCRIPTION
        Batches identity and VM home UUIDs at 1000, and compliance records at 100. Scalar VM
        and policy caches are shared across clusters. A failed request stops subsequent enrichment.
        .PARAMETER ClusterId
        Exact ClusterComputeResource identity obtained from current host inventory.
        .PARAMETER ObjectUuid
        Affected object UUIDs for this cluster.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER State
        Invocation-owned view, caches and failure signal.
        .OUTPUTS
        [Hashtable] Scalar object context including explicit Unknown metadata.
        .EXAMPLE
        $contexts = Get-VcfUpgradePrecheckVsanEvacuationClusterObjectContext -ClusterId 'ClusterComputeResource-domain-c1' -ObjectUuid $uuids -Server $server -State $state
        .NOTES
        Larger identity batches avoid repeating the backend's internal cluster enumeration.
        Requests still filter returned identities; full object inventory is never requested.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [ValidatePattern('^ClusterComputeResource-.+')] [String]$ClusterId,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$ObjectUuid,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [Hashtable]$State
    )

    $contexts = @{}
    $uuids = @($ObjectUuid | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    foreach ($uuid in $uuids) { $contexts[$uuid] = [PSCustomObject]@{ObjectName=$uuid;ParentVm='Unknown';Type='Unknown';Policy='Unknown';Compliance='Unknown'} }
    if ($uuids.Count -eq 0 -or $State.Failed) { return $contexts }
    $typeNames = @{vdisk='Virtual disk';namespace='VM home';vmswap='VM swap';vmem='VM memory';stats='Statistics database';iscsiLun='iSCSI LUN';iscsiTarget='iSCSI target';iscsiHome='iSCSI home'}
    $cluster = [VMware.Vim.ManagedObjectReference]::new()
    $cluster.Type = 'ClusterComputeResource'
    $cluster.Value = $ClusterId -replace '^ClusterComputeResource-', ''
    $batchSize = 1000
    $namespaceOwners = @{}
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($null -eq $State.View) {
            $views = @(Get-VsanView -Id 'VsanObjectSystem-vsan-cluster-object-system' -Server $Server -ErrorAction Stop)
            if ($views.Count -ne 1) { throw [IO.InvalidDataException]::new('vSAN object view is missing or ambiguous.') }
            $State.View = $views[0]
        }
        for ($offset = 0; $offset -lt $uuids.Count; $offset += $batchSize) {
            $last = [Math]::Min($offset + $batchSize, $uuids.Count) - 1
            $batch = @($uuids[$offset..$last])
            $response = $State.View.VsanQueryObjectIdentities($cluster, [String[]]$batch, $null, $false, $true, $false)
            if ($null -eq $response -or $null -eq $response.PSObject.Properties['Identities']) { throw [IO.InvalidDataException]::new('Native vSAN identity response is incomplete.') }
            $identities = @(Merge-VcfUpgradePrecheckVsanEvacuationIdentity -Identity @($response.Identities | Where-Object { $_.Uuid -in $batch }))
            try {
                Update-VcfUpgradePrecheckVsanEvacuationMetadataCache -Identity $identities -Server $Server -State $State
                Set-VcfUpgradePrecheckVsanEvacuationNativeCompliance -Cluster $cluster -ContextByUuid $contexts -Identity $identities -State $State
                $namespaceVmOwners = @(Resolve-VcfUpgradePrecheckVsanEvacuationNamespaceOwner -Cluster $cluster -Identity $identities -NamespaceOwners $namespaceOwners -View $State.View)
                if ($namespaceVmOwners.Count -gt 0) {
                    Update-VcfUpgradePrecheckVsanEvacuationVmNameCache -Server $Server -State $State -VmOwner $namespaceVmOwners
                }
            } finally {
                foreach ($entry in $identities) {
                    $context = $contexts[$entry.Uuid]
                    if ($entry.Type) { $context.Type = $entry.Type }
                    if ($typeNames.ContainsKey($context.Type)) { $context.Type = $typeNames[$context.Type] }
                    $vmNames = @(foreach ($owner in $entry.VmOwners) {
                        $vmName = $null
                        if ($owner.VmId) { $vmName = $State.VmNames[$owner.VmId] }
                        if (-not $vmName -and $owner.VmInstanceUuid) { $vmName = $State.VmNames[$owner.VmInstanceUuid] }
                        if ($vmName) { $vmName }
                    })
                    if ($vmNames.Count -gt 0) { $context.ParentVm = ($vmNames | Sort-Object -Unique) -join ', ' }
                    if ($entry.Description) { $context.ObjectName = $entry.Description }
                    if (-not $entry.PolicyConflict) {
                        if ($entry.SpbmProfileName) { $context.Policy = $entry.SpbmProfileName }
                        if ($entry.SpbmProfileUuid) {
                            $policyName = $State.Policies[$entry.SpbmProfileUuid].Name
                            if ($policyName -and $policyName -ne 'Unknown') { $context.Policy = $policyName }
                        }
                    }
                }
            }
            Write-LogMessage -Type DEBUG -Message "[$Server/$ClusterId] vSAN object context: $($last + 1)/$($uuids.Count) objects in $($timer.ElapsedMilliseconds) ms."
        }
    } catch {
        $State.Failed = $true
        $State.Failure = $_.Exception.Message
        Write-LogMessage -Type DEBUG -Message "[$Server/$ClusterId] Native vSAN object context failed after $($timer.ElapsedMilliseconds) ms: $($State.Failure). Unresolved metadata remains Unknown and evacuation verdicts are retained."
    }
    return $contexts
}
function Get-VcfUpgradePrecheckVsanEvacuationObjectContext {
    <#
        .SYNOPSIS
        Reads report-safe context for affected vSAN objects in bounded batches.
        .DESCRIPTION
        Deduplicates UUIDs across host simulations. Stops lookups after the first failed batch;
        missing context remains unknown without changing evacuation verdicts.
        .PARAMETER ObjectUuid
        Affected object UUIDs from evacuation plans.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanEvacuationObjectContext -ObjectUuid @('object-1') -Server 'vc.example.com'
        .NOTES
        Current compliance is separate from predicted maintenance compliance.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$ObjectUuid,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $contextByUuid = @{}
    $uniqueUuids = @($ObjectUuid | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    $batchSize = 100
    $typeNames = @{ VDisk = 'Virtual disk'; VmNamespace = 'VM home'; VmSwap = 'VM swap'; VMem = 'VM memory'; StatsDb = 'Statistics database'; IscsiLun = 'iSCSI LUN'; IscsiTarget = 'iSCSI target'; IscsiHome = 'iSCSI home' }
    foreach ($uuid in $uniqueUuids) {
        $contextByUuid[$uuid] = [PSCustomObject]@{ ObjectName = $uuid; ParentVm = 'Unknown'; Type = 'Unknown'; Policy = 'Unknown'; Compliance = 'Unknown' }
    }
    for ($offset = 0; $offset -lt $uniqueUuids.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $uniqueUuids.Count) - 1
        $batch = @($uniqueUuids[$offset..$last])
        try {
            $objects = @(Get-VsanObject -Id $batch -Server $Server -ErrorAction Stop)
            foreach ($object in $objects) {
                $uuid = [String]$object.VsanUuid
                if ([String]::IsNullOrWhiteSpace($uuid)) { $uuid = [String]$object.Id }
                if ($uuid -notin $batch) { continue }
                $context = $contextByUuid[$uuid]
                $names = @(@($object.VMs) + @($object.VM) | ForEach-Object { $_.Name } | Where-Object { $_ } | Sort-Object -Unique)
                if ($names.Count -gt 0) { $context.ParentVm = $names -join ', ' }
                if (-not [String]::IsNullOrWhiteSpace([String]$object.Type)) {
                    $context.Type = [String]$object.Type
                    if ($typeNames.ContainsKey($context.Type)) { $context.Type = $typeNames[$context.Type] }
                }
                if ($object.StoragePolicy.Name) { $context.Policy = [String]$object.StoragePolicy.Name }
                if ($object.ComplianceStatus) { $context.Compliance = [String]$object.ComplianceStatus }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "[$Server] vSAN object context lookup failed; remaining object context is unknown. Evacuation findings are retained."
            break
        }
    }
    return $contextByUuid
}
function Get-VcfUpgradePrecheckVsanEvacuationScopedObjectContext {
    <#
        .SYNOPSIS
        Assigns affected object lookups to exact clusters from current host inventory.
        .DESCRIPTION
        Deduplicates UUIDs across host findings. Missing or conflicting cluster ownership remains
        Unknown. Native view and scalar caches belong only to this vCenter enrichment invocation.
        .PARAMETER Row
        Collected host findings for one vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Current host inventory supplying verified parent cluster references.
        .OUTPUTS
        [Hashtable] Context for every requested object UUID.
        .EXAMPLE
        $contexts = Get-VcfUpgradePrecheckVsanEvacuationScopedObjectContext -Row $rows -Server $server -VMHost $hosts
        .NOTES
        No broad Get-VsanObject fallback runs when ownership or metadata is unavailable.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Row,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $clusterByHost = @{}
    foreach ($entry in $VMHost) {
        $hostName = [String]$entry.Name
        if ([String]::IsNullOrWhiteSpace($hostName)) { continue }
        $parent = $entry.ExtensionData.Parent
        if ($null -eq $parent) { $parent = $entry.Parent.ExtensionData.MoRef }
        $clusterId = ''
        if ($parent.Type -eq 'ClusterComputeResource' -and $parent.Value) { $clusterId = "ClusterComputeResource-$($parent.Value)" }
        if ($clusterByHost.ContainsKey($hostName) -and $clusterByHost[$hostName] -cne $clusterId) { $clusterId = '' }
        $clusterByHost[$hostName] = $clusterId
    }
    $contexts = @{}
    $ownerByUuid = @{}
    $byCluster = @{}
    foreach ($finding in $Row) {
        if ($finding.FaultType -ne 'VsanCapacitySimulation' -or $finding.Detail.kind -ne 'details') { continue }
        $clusterId = [String]$clusterByHost[[String]$finding.Host]
        $groups = @($finding.Detail.groups | Where-Object { $_.label -match '^(Inaccessible objects|Objects predicted noncompliant during maintenance) \(' })
        foreach ($uuid in @($groups | ForEach-Object { $_.items } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })) {
            $uuid = [String]$uuid
            $contexts[$uuid] = [PSCustomObject]@{ObjectName=$uuid;ParentVm='Unknown';Type='Unknown';Policy='Unknown';Compliance='Unknown'}
            if ($ownerByUuid.ContainsKey($uuid) -and $ownerByUuid[$uuid] -ne $clusterId) { $ownerByUuid[$uuid] = ''; continue }
            $ownerByUuid[$uuid] = $clusterId
            if (-not $clusterId) { continue }
            if (-not $byCluster.ContainsKey($clusterId)) { $byCluster[$clusterId] = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase) }
            $null = $byCluster[$clusterId].Add($uuid)
        }
    }
    $state = @{View=$null;VmNames=@{};Policies=@{};Failed=$false}
    Write-LogMessage -Type DEBUG -Message "[$Server] Resolving context for $($contexts.Count) affected vSAN objects across $($byCluster.Count) clusters."
    foreach ($clusterId in @($byCluster.Keys | Sort-Object)) {
        $ids = @($byCluster[$clusterId] | Where-Object { $ownerByUuid[$_] -eq $clusterId })
        if ($ids.Count -eq 0) { continue }
        $resolved = Get-VcfUpgradePrecheckVsanEvacuationClusterObjectContext -ClusterId $clusterId -ObjectUuid $ids -Server $Server -State $state
        foreach ($uuid in $resolved.Keys) { $contexts[$uuid] = $resolved[$uuid] }
    }
    return $contexts
}
function Resolve-VcfUpgradePrecheckVsanEvacuationObjectContext {
    <#
        .SYNOPSIS
        Adds policy and VM context to evacuation object findings.
        .DESCRIPTION
        Resolves affected UUIDs once per vCenter and projects scalar table cells into report
        details. Retains all UUIDs in collapsed technical details and preserves verdicts.
        .PARAMETER Row
        Collected host findings for one vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Optional current inventory selecting cluster-scoped native metadata reads.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVsanEvacuationObjectContext -Row $rows -Server 'vc.example.com'
        .NOTES
        Metadata lookup failure does not invalidate successful simulation evidence.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Row,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $objectGroups = @($Row | Where-Object { $_.FaultType -eq 'VsanCapacitySimulation' -and $_.Detail.kind -eq 'details' } |
        ForEach-Object { $_.Detail.groups } | Where-Object { $_.label -match '^(Inaccessible objects|Objects predicted noncompliant during maintenance) \(' })
    $uuids = @($objectGroups | ForEach-Object { $_.items })
    $contextByUuid = @{}
    if ($PSBoundParameters.ContainsKey('VMHost')) {
        $contextByUuid = Get-VcfUpgradePrecheckVsanEvacuationScopedObjectContext -Row $Row -Server $Server -VMHost $VMHost
    } else { $contextByUuid = Get-VcfUpgradePrecheckVsanEvacuationObjectContext -ObjectUuid $uuids -Server $Server }
    foreach ($group in $objectGroups) {
        $tableRows = [System.Collections.Generic.List[Object]]::new()
        foreach ($uuid in $group.items) {
            $context = $contextByUuid[[String]$uuid]
            $tableRows.Add(@($context.ParentVm, $context.ObjectName, $context.Type, $context.Policy, $context.Compliance))
        }
        $group.columns = @('Parent VM', 'vSAN object', 'Type', 'Storage policy', 'Current compliance')
        $group.rows = $tableRows.ToArray()
    }
    foreach ($rowItem in $Row) {
        if ($rowItem.FaultType -ne 'VsanCapacitySimulation' -or $rowItem.Detail.kind -ne 'details') { continue }
        $groups = @($rowItem.Detail.groups | ForEach-Object {
            $_
            if ($_.columns) {
                @{ label = "$($_.label): object UUIDs"; items = @($_.items); collapsed = $true }
            }
        })
        $rowItem.Detail.groups = $groups
    }
}
function Set-VcfUpgradePrecheckVsanFullMigrationPlan {

    <#
        .SYNOPSIS
        Retains a successful full-migration plan with complete headroom evidence.
        .DESCRIPTION
        Stores only the capacity fields required by vSAN Resync Headroom.
        .PARAMETER Cache
        Run-scoped plan cache.
        .PARAMETER Key
        vCenter, cluster, and host identity.
        .PARAMETER Plan
        A PowerCLI Full evacuation plan whose maintenance verdict was verified.
        .EXAMPLE
        Set-VcfUpgradePrecheckVsanFullMigrationPlan -Cache $cache -Key 'vc.example.com|domain-c1|host-1' -Plan $plan
        .NOTES
        Optional extra space may be absent. The headroom reader still verifies current host state.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]$Cache,
        [Parameter(Mandatory = $true)] [String]$Key,
        [Parameter(Mandatory = $true)] [PSObject]$Plan
    )

    $capacity = @($Plan.DataToSyncGB, $Plan.FreeCapacityGB, $Plan.TotalCapacityGB)
    foreach ($value in $capacity) {
        if ($null -eq $value -or $value -isnot [ValueType] -or $value -is [Bool]) { return }
        $number = 0.0
        if (-not [Double]::TryParse([String]$value, [Ref]$number) -or -not [Double]::IsFinite($number) -or $number -lt 0) { return }
    }
    if ($Plan.TotalCapacityGB -le 0) { return }
    $Cache[$Key] = @{
        CollectedAt = [DateTime]::UtcNow
        Plan = $Plan | Select-Object @{ n = 'HostName'; e = { '' } }, @{ n = 'HostId'; e = { '' } },
            EvacuationSuccess, DataToSyncGB, FreeCapacityGB, TotalCapacityGB, ExtraSpaceNeededGB
    }
}
function Get-VcfUpgradePrecheckVsanEvacuationHostFinding {
    <#
        .SYNOPSIS
        Reads vSAN capacity evacuation plans for a host in both migration modes.
        .DESCRIPTION
        Uses Get-VsanEvacuationPlan through the owning vCenter. Explicit native success accepts
        omitted failure-only fields. Missing/ambiguous success or malformed reported fields
        report Fail. Proven capacity or accessibility failures fail; compliance loss warns.
        .PARAMETER ClusterStates
        Optional invocation-scoped map of cluster IDs to verified vSAN state.
        .PARAMETER FullMigrationPlanCache
        Optional store for verified scalar full-migration evidence used by vSAN Resync Headroom.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Connected clustered host being assessed.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanEvacuationHostFinding -Server 'vc.example.com' -VMHost $hostObject
        .NOTES
        The native what-if API evaluates capacity; it does not certify fault-domain/policy placement.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Hashtable]$ClusterStates,
        [Parameter()] [AllowNull()] [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]$FullMigrationPlanCache,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $parent = $VMHost.ExtensionData.Parent
    if ($null -eq $parent) { $parent = $VMHost.Parent.ExtensionData.MoRef }
    $clusterId = "ClusterComputeResource-$($parent.Value)"
    $enabled = $null
    if ($null -ne $ClusterStates) {
        $enabled = $ClusterStates[$clusterId]
    } else {
        $cluster = @(Get-Cluster -Id $clusterId -Server $Server -ErrorAction Stop)
        if ($cluster.Count -eq 1) { $enabled = $cluster[0].VsanEnabled }
    }
    if ($enabled -isnot [Bool]) {
        throw [System.InvalidOperationException]::new('The hosting cluster vSAN state is unavailable.')
    }
    if (-not $enabled) { return @() }
    $plans = @(Get-VsanEvacuationPlan -Entity $VMHost -Server $Server -EvacuationMode Full,EnsureAccessibility -ErrorAction Stop)
    $numericTypes = @([Byte], [SByte], [Int16], [UInt16], [Int32], [UInt32], [Int64], [UInt64], [Single], [Double], [Decimal])
    $scope = 'This query does not establish full fault-domain or storage-policy placement readiness. Current compliance is the reported state before maintenance; the simulation does not identify the specific policy rule affected. Unknown context means the object or policy could not be resolved.'
    foreach ($mode in @('Full', 'EnsureAccessibility')) {
        $modeLabel = if ($mode -ceq 'Full') { 'full data migration' } else { 'workload availability' }
        $groups = @()
        $matchingPlans = @($plans | Where-Object { [String]$_.EvacuationMode -ceq $mode })
        $status = 'Fail'
        $detail = "vSAN $modeLabel returned $($matchingPlans.Count) matching capacity plans; exactly one is required."
        if ($matchingPlans.Count -eq 1) {
            $plan = $matchingPlans[0]
            $inaccessible = @($plan.InaccessibleObjectUuid | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
            $noncompliant = @($plan.NonCompliantObjectUuid | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
            if ($inaccessible.Count -gt 0) {
                $groups += @{ label = "Inaccessible objects ($($inaccessible.Count))"; items = $inaccessible }
            }
            if ($noncompliant.Count -gt 0) {
                $groups += @{ label = "Objects predicted noncompliant during maintenance ($($noncompliant.Count))"; items = $noncompliant }
            }
            $extraSpace = $plan.ExtraSpaceNeededGB
            $spaceReported = $null -ne $extraSpace
            $validSpace = -not $spaceReported -or ($extraSpace.GetType() -in $numericTypes -and [Double]::IsFinite([Double]$extraSpace) -and $extraSpace -ge 0)
            $validFailureFlag = $null -eq $plan.FailedDueToInaccessibleObject -or $plan.FailedDueToInaccessibleObject -is [Bool]
            $invalidFields = @(
                if ($plan.EvacuationSuccess -isnot [Bool]) { 'EvacuationSuccess must be an explicit Boolean' }
                if (-not $validSpace) { 'ExtraSpaceNeededGB must be a finite nonnegative number when reported' }
                if (-not $validFailureFlag) { 'FailedDueToInaccessibleObject must be a Boolean when reported' }
            )
            $detail = "vSAN $modeLabel capacity evacuation evidence is incomplete: $($invalidFields -join '; ')."
            $knownFailure = ($plan.EvacuationSuccess -is [Bool] -and -not $plan.EvacuationSuccess) -or
                ($plan.FailedDueToInaccessibleObject -is [Bool] -and $plan.FailedDueToInaccessibleObject) -or $inaccessible.Count -gt 0 -or
                ($spaceReported -and $validSpace -and $extraSpace -gt 0)
            if ($null -ne $FullMigrationPlanCache -and $mode -ceq 'Full' -and $invalidFields.Count -eq 0 -and -not $knownFailure) {
                $planKey = Get-VcfUpgradePrecheckVsanFullMigrationPlanKey -ClusterId ([String]$parent.Value) -Server $Server -VMHost $VMHost
                if ($planKey) {
                    Set-VcfUpgradePrecheckVsanFullMigrationPlan -Cache $FullMigrationPlanCache -Key $planKey -Plan $plan
                }
            }
            if ($knownFailure) {
                $status = 'Fail'
                $detail = "vSAN $modeLabel explicitly reports an evacuation capacity/accessibility failure."
                if ($null -eq $plan.FailedDueToInaccessibleObject -or -not $spaceReported -or -not $validSpace -or -not $validFailureFlag) {
                    $detail += ' Additional supporting evidence is incomplete.'
                } else {
                    $detail += " Additional capacity: $extraSpace GB; inaccessible objects: $($inaccessible.Count)."
                }
            } elseif ($plan.EvacuationSuccess -is [Bool] -and $plan.EvacuationSuccess -and $validSpace -and $validFailureFlag) {
                $status = 'Pass'
                $detail = "vSAN $modeLabel reports successful capacity evacuation."
                if ($noncompliant.Count -gt 0) {
                    $status = 'Warning'
                    $objectLabel = if ($noncompliant.Count -eq 1) { '1 object' } else { "$($noncompliant.Count) objects" }
                    $detail = "$objectLabel would be outside storage-policy compliance during maintenance. vSAN predicts successful evacuation."
                }
            }
        }
        if ($groups.Count -gt 0) {
            $detail = [PSCustomObject]@{ kind = 'details'; open = $false; summary = $detail; groups = @(@{ label = 'Maintenance mode'; items = @($(if ($mode -ceq 'Full') { 'Full data migration' } else { 'Ensure accessibility' })) }) + @($groups) + @(@{ label = 'Scope'; items = @($scope) }) }
        } else {
            $detail = "$detail $scope"
        }
        [PSCustomObject]@{ Object = "$($VMHost.Name) / vSAN $mode"; Status = $status; FaultType = 'VsanCapacitySimulation'; Detail = $detail }
    }
}
function Invoke-VcfUpgradePrecheckEsxMaintenanceRequestBatch {
    <#
        .SYNOPSIS
        Overlaps independent single-host compute simulations without PowerCLI runspaces.
        .DESCRIPTION
        Drains every admitted request and returns compact findings. A transport or parsing
        failure prevents the caller from submitting another batch; no requests are retried.
        .PARAMETER Client
        Invocation-owned HTTP client with bounded buffering and a 120-second timeout.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER Target
        At most fifty validated host and cluster identities, bounded by configured concurrency.
        .PARAMETER Token
        Existing VIM session token, retained only in request headers.
        .EXAMPLE
        $batch = Invoke-VcfUpgradePrecheckEsxMaintenanceRequestBatch -Client $client -Server $server -Target $targets -Token $token
        .NOTES
        Multiple hosts in one native request have simultaneous-maintenance semantics, so each request contains one host.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [ValidateCount(1, 50)] [Object[]]$Target,
        [Parameter(Mandatory)] [String]$Token
    )

    $pending = [Collections.Generic.List[Object]]::new()
    $findings = @{}
    $failed = $false
    try {
        foreach ($entry in $Target) {
            $path = [Uri]::EscapeDataString($entry.ClusterId)
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, "https://$Server/sdk/vim25/8.0.1.0/ClusterComputeResource/$path/ClusterEnterMaintenanceMode")
            $item = @{ Request = $request; Response = $null; Task = $null; HostId = $entry.HostId }
            $pending.Add($item)
            $null = $request.Headers.TryAddWithoutValidation('vmware-api-session-id', $Token)
            $body = @{ host = @(@{ type = 'HostSystem'; value = $entry.HostId }) } | ConvertTo-Json -Depth 5 -Compress
            $request.Content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
            $item.Task = $Client.SendAsync($request)
        }
        foreach ($item in $pending) {
            try {
                $item.Response = $item.Task.GetAwaiter().GetResult()
                $null = $item.Response.EnsureSuccessStatusCode()
                $body = $item.Response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $response = $body | ConvertFrom-Json -Depth 100 -ErrorAction Stop
                $findings[$item.HostId] = @(ConvertFrom-VcfUpgradePrecheckEsxMaintenanceSimulation -DeferObjectNames -HostId $item.HostId -Response $response -Server $Server)
            } catch {
                $failed = $true
                $findings[$item.HostId] = @([PSCustomObject]@{ Status = 'Fail'; Object = $item.HostId; FaultType = ''; Detail = 'Cluster compute evacuation evidence could not be read.' })
                Write-LogMessage -Type DEBUG -Message "[$Server] Compute evacuation request failed for '$($item.HostId)'; later batches will not be requested."
            }
        }
    } catch {
        $Client.CancelPendingRequests()
        throw
    } finally {
        foreach ($item in $pending) {
            if ($null -eq $item.Response -and $null -ne $item.Task) {
                try { $item.Response = $item.Task.GetAwaiter().GetResult() }
                catch { Write-LogMessage -Type DEBUG -Message "[$Server] Compute request cleanup completed without a response for '$($item.HostId)'." }
            }
            if ($null -ne $item.Response) { $item.Response.Dispose() }
            $item.Request.Dispose()
        }
    }
    return [PSCustomObject]@{ Findings = $findings; Failed = $failed }
}
function Get-VcfUpgradePrecheckEsxMaintenanceComputeFinding {
    <#
        .SYNOPSIS
        Collects bounded compute simulations centrally before SDK host assessments.
        .DESCRIPTION
        Shares one VIM token and HTTP client, deduplicates eligible hosts, and overlaps up to
        the configured number of independent requests without extra SDK workers.
        .PARAMETER Context
        Current manager, credentials and TLS policy.
        .PARAMETER MaxConcurrentHosts
        Maximum simultaneous host HTTP requests; shares the configured host concurrency limit.
        .PARAMETER MessageHandler
        Optional in-process transport for validation.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Current selected-domain inventory.
        .EXAMPLE
        $findings = Get-VcfUpgradePrecheckEsxMaintenanceComputeFinding -Context $context -Server $server -VMHost $hosts
        .NOTES
        Queued hosts remain explicitly unassessed after a request failure. Findings never cache across invocations.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [Net.Http.HttpMessageHandler]$MessageHandler,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $targets = @{}
    $findings = @{}
    foreach ($entry in $VMHost) {
        if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $entry)) { continue }
        if ($entry.ConnectionState -eq 'Maintenance' -or $entry.ExtensionData.Runtime.InMaintenanceMode -eq $true) { continue }
        $parent = $entry.ExtensionData.Parent
        if ($null -eq $parent) { $parent = $entry.Parent.ExtensionData.MoRef }
        $hostId = [String]$entry.ExtensionData.MoRef.Value
        if ($parent.Type -ne 'ClusterComputeResource' -or -not $parent.Value -or -not $hostId) { continue }
        $targets[$hostId] = [PSCustomObject]@{ HostId = $hostId; ClusterId = [String]$parent.Value }
        $findings[$hostId] = @([PSCustomObject]@{ Status = 'Fail'; Object = $hostId; FaultType = ''; Detail = 'Cluster compute evacuation evidence could not be read; collection stopped before this host was assessed.' })
    }
    $ordered = @($targets.Values | Sort-Object HostId)
    if ($ordered.Count -eq 0) { return $findings }
    $client = $null
    try {
        if ($null -eq $MessageHandler -and ($ordered.Count -eq 1 -or $MaxConcurrentHosts -eq 1)) {
            foreach ($entry in $ordered) {
                $response = Invoke-VcfUpgradePrecheckEsxMaintenanceSimulation -ClusterId $entry.ClusterId -Context $Context -HostId $entry.HostId -Server $Server
                $findings[$entry.HostId] = @(ConvertFrom-VcfUpgradePrecheckEsxMaintenanceSimulation -DeferObjectNames -HostId $entry.HostId -Response $response -Server $Server)
            }
            return $findings
        }
        [Threading.Monitor]::Enter($Context.VCenterApiSessions)
        try { $token = Get-VcfUpgradePrecheckVcenterVimSessionToken -Context $Context -Fqdn $Server }
        finally { [Threading.Monitor]::Exit($Context.VCenterApiSessions) }
        if ($null -eq $MessageHandler) {
            $MessageHandler = [Net.Http.HttpClientHandler]::new()
            $MessageHandler.AllowAutoRedirect = $false
            $MessageHandler.MaxConnectionsPerServer = $MaxConcurrentHosts
            if ($Context.AllowInsecureTls) { $MessageHandler.ServerCertificateCustomValidationCallback = [Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator }
        }
        $client = [Net.Http.HttpClient]::new($MessageHandler)
        $client.Timeout = [TimeSpan]::FromSeconds(120)
        $client.MaxResponseContentBufferSize = 16MB
        $concurrent = [Math]::Min($ordered.Count, $MaxConcurrentHosts)
        $startedAt = [DateTime]::UtcNow
        $timer = [Diagnostics.Stopwatch]::StartNew()
        Write-LogMessage -Type INFO -Message "[$Server] Compute evacuation: $($ordered.Count) hosts, up to $concurrent concurrent HTTP requests sharing one session; no additional PowerCLI workers."
        for ($offset = 0; $offset -lt $ordered.Count; $offset += $concurrent) {
            $last = [Math]::Min($offset + $concurrent, $ordered.Count) - 1
            $batch = Invoke-VcfUpgradePrecheckEsxMaintenanceRequestBatch -Client $client -Server $Server -Target @($ordered[$offset..$last]) -Token $token
            foreach ($key in $batch.Findings.Keys) { $findings[$key] = $batch.Findings[$key] }
            Write-VcfUpgradePrecheckSubProgress -Context $Context -Current ($last + 1) -Total $ordered.Count -Label 'Compute evacuation' -ScanStartedAt $startedAt
            if ($batch.Failed) { break }
        }
        Write-LogMessage -Type DEBUG -Message "[$Server] Central compute evacuation collection completed in $($timer.ElapsedMilliseconds) ms."
    } catch [InsufficientMemoryException] { throw }
    catch { Write-LogMessage -Type DEBUG -Message "[$Server] Central compute evacuation collection stopped; unresolved hosts remain unassessed." }
    finally { if ($null -ne $client) { $client.Dispose() } }
    return $findings
}
function Get-VcfUpgradePrecheckEsxMaintenanceHostFinding {
    <#
        .SYNOPSIS
        Collects evacuation readiness for one inventory host without changing its state.
        .DESCRIPTION
        Existing maintenance mode warns. Disconnected, standalone, and incomplete host evidence
        reports Fail. Clustered connected hosts use the read-only REST recommendation endpoint.
        .PARAMETER CollectionState
        Invocation-scoped cluster/EAM/reboot evidence and dedicated vSAN SDK lock.
        .PARAMETER Context
        Current check context.
        .PARAMETER Server
        Owning vCenter FQDN.
        .PARAMETER VMHost
        Inventory host with its parent and managed object references.
        .OUTPUTS
        [Object[]] Host findings; exceptions are handled by the per-host check loop.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMaintenanceHostFinding -Context $context -Server 'vc.example.com' -VMHost $hostObject
        .NOTES
        Does not invoke host maintenance or migration tasks.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Hashtable]$CollectionState,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $VMHost)) {
        return @([PSCustomObject]@{ Status = 'Skipped'; Object = $VMHost.Name; FaultType = ''; Detail = (Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server $Server -VMHost $VMHost) })
    }
    if ($VMHost.ConnectionState -eq 'Maintenance' -or $VMHost.ExtensionData.Runtime.InMaintenanceMode -eq $true) {
        return @([PSCustomObject]@{ Status = 'Warning'; Object = $VMHost.Name; FaultType = ''; Detail = 'Host is already in maintenance mode; evacuation was not simulated.' })
    }
    $parent = $VMHost.ExtensionData.Parent
    if ($null -eq $parent) { $parent = $VMHost.Parent.ExtensionData.MoRef }
    $hostId = [String]$VMHost.ExtensionData.MoRef.Value
    if ($parent.Type -ne 'ClusterComputeResource' -or -not $parent.Value -or -not $hostId) {
        return @([PSCustomObject]@{ Status = 'Fail'; Object = $VMHost.Name; FaultType = ''; Detail = 'Cluster simulation requires a clustered host and valid host/cluster object references; standalone hosts are not covered.' })
    }
    $findings = @()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($null -ne $CollectionState -and $CollectionState.ContainsKey('ComputeFindings')) {
            if (-not $CollectionState.ComputeFindings.ContainsKey($hostId)) { throw [IO.InvalidDataException]::new('No centrally collected compute evidence for this host.') }
            $findings += @($CollectionState.ComputeFindings[$hostId])
        } else {
            $response = Invoke-VcfUpgradePrecheckEsxMaintenanceSimulation -ClusterId $parent.Value -Context $Context -HostId $hostId -Server $Server
            $findings += @(ConvertFrom-VcfUpgradePrecheckEsxMaintenanceSimulation -DeferObjectNames:($null -ne $CollectionState) -HostId $hostId -Response $response -Server $Server)
        }
    } catch { $findings += [PSCustomObject]@{ Status = 'Fail'; Object = $VMHost.Name; FaultType = ''; Detail = 'Cluster compute evacuation evidence could not be read.' } }
    Write-LogMessage -Type DEBUG -Message "[$Server] Host '$($VMHost.Name)' compute evacuation evidence prepared in $($timer.ElapsedMilliseconds) ms."
    $vsanLock = $Context.VCenterApiSessions
    $vsanParameters = @{}
    if ($null -ne $CollectionState) {
        $vsanLock = $CollectionState.VsanLock
        $vsanParameters.ClusterStates = $CollectionState.ClusterStates
        if ($null -ne $CollectionState.FullMigrationPlanCache) {
            $vsanParameters.FullMigrationPlanCache = $CollectionState.FullMigrationPlanCache
        }
    }
    $timer.Restart()
    try {
        [System.Threading.Monitor]::Enter($vsanLock)
        try {
            Write-LogMessage -Type DEBUG -Message "[$Server] Host '$($VMHost.Name)' vSAN SDK lock wait: $($timer.ElapsedMilliseconds) ms."
            $timer.Restart()
            $findings += @(Get-VcfUpgradePrecheckVsanEvacuationHostFinding -Server $Server -VMHost $VMHost @vsanParameters)
        } finally {
            [System.Threading.Monitor]::Exit($vsanLock)
            Write-LogMessage -Type DEBUG -Message "[$Server] Host '$($VMHost.Name)' vSAN evacuation completed in $($timer.ElapsedMilliseconds) ms."
        }
    } catch {
        $reason = Protect-VcfUpgradePrecheckLogMessage -Message (Get-VcfExceptionDetail -ErrorRecord $_).Message
        $findings += [PSCustomObject]@{ Status = 'Fail'; Object = "$($VMHost.Name) / vSAN"; FaultType = 'VsanCapacitySimulation'; Detail = "vSAN cluster state or capacity evacuation evidence could not be read: $reason" }
    }
    return $findings
}
function Get-VcfUpgradePrecheckEsxMaintenanceHostRow {
    <#
        .SYNOPSIS
        Collects one host's evacuation, host-configuration, EAM, and reboot findings in the shared worker pool.
        .DESCRIPTION
        Projects report-safe host rows and retains an explicit Fail for failed or empty
        simulation evidence. The indexed envelope lets the caller detect omitted workers.
        .PARAMETER CollectionState
        Invocation-scoped cluster/EAM/reboot evidence and dedicated vSAN SDK lock.
        .PARAMETER Context
        Current manager, credentials, and TLS policy.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER WorkItem
        Indexed item with the inventory VMHost object.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMaintenanceHostRow -Context $context -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Invoked in the caller runspace for one host or when parallelism is set to one.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Hashtable]$CollectionState,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $vmHost = $WorkItem.VMHost
    try {
        $findings = @(Get-VcfUpgradePrecheckEsxMaintenanceHostFinding -CollectionState $CollectionState -Context $Context -Server $Server -VMHost $vmHost)
        if ($findings.Count -eq 0) {
            $findings = @([PSCustomObject]@{ Status = 'Fail'; Object = $vmHost.Name; FaultType = ''; Detail = 'No host simulation evidence was returned.' })
        }
    } catch {
        $findings = @([PSCustomObject]@{ Status = 'Error'; Object = $vmHost.Name; FaultType = ''; Detail = $_.Exception.Message })
    }
    if (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $vmHost) {
        $configurationParameters = @{}
        if ($null -ne $CollectionState -and $CollectionState.ContainsKey('HostConfiguration')) { $configurationParameters.Snapshot = $CollectionState.HostConfiguration }
        $includePasswordAging = $Context.Mode -in @('VCF9', 'VCF9.1')
        $findings += @(Get-VcfUpgradePrecheckEsxHostConfigurationFinding -IncludeHostnameSyntax:($Context.Mode -eq 'VCF9') -IncludePasswordAging:$includePasswordAging -Server $Server -VMHost $vmHost @configurationParameters)
        $findings += @(Get-VcfUpgradePrecheckEsxEamFinding -Inventory $CollectionState.EamInventory -Server $Server -UpgradeReadiness:($Context.Mode -eq 'VCF9') -VMHost $vmHost)
        $findings += @(Get-VcfUpgradePrecheckEsxRebootFinding -Server $Server -Snapshot $CollectionState.RebootSnapshot -VMHost $vmHost)
    }
    $hostId = [String]$vmHost.ExtensionData.MoRef.Value
    $rows = @($findings | ForEach-Object {
        $objectName = [String]$_.Object
        if ($hostId -and $objectName -eq $hostId) { $objectName = [String]$vmHost.Name }
        [PSCustomObject]@{
            Cluster = [String]$vmHost.Parent.Name; Host = [String]$vmHost.Name; ConnectionState = [String]$vmHost.ConnectionState
            ObjectReference = [String]$_.ObjectReference
            Object = $objectName; FaultType = [String]$_.FaultType; Detail = $_.Detail; Status = [String]$_.Status
        }
    })
    return [PSCustomObject]@{ Index = $WorkItem.Index; Rows = $rows }
}
function Test-VcfEsxMaintenanceReadiness {
    <#
        .SYNOPSIS
        Simulates ESX host evacuation through each owning vCenter's REST API.
        .DESCRIPTION
        Overlaps independent single-host HTTP simulations through one client, batches host configuration,
        and projects shared EAM evidence. Native SDK assessments run in the caller because their vSAN
        operations already require serialization. Proven
        faults fail; incomplete evidence reports Fail; existing maintenance and API warnings warn.
        The result names hosts skipped because of connection issues and excludes them from the checked count.
        Cluster state and fault object names use bounded inventory batches. vSAN SDK calls remain
        serialized independently of the API token cache. Requires an explicit recommendation for
        each host to pass. Selected domains are filtered
        before connecting. This check never enters maintenance mode or applies recommendations.
        .PARAMETER Context
        Environment, selected domains, credentials, and TLS policy.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER MaxConcurrentHosts
        Configured host concurrency upper bound, from 1 through 50. Defaults to 10. Compute HTTP
        concurrency follows the configured host limit without additional SDK workers.
        .OUTPUTS
        [PSObject[]] Per-vCenter domain results with host and fault evidence.
        .EXAMPLE
        Test-VcfEsxMaintenanceReadiness -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        Uses the public cluster simulation underlying VCF's cluster validator, not its unavailable
        host-level internal API. Adds native vSAN capacity what-if plans for Full and EnsureAccessibility;
        neither query establishes full storage-policy or fault-domain placement readiness.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $checkId = 'esx_maintenance_readiness'
    $startedAt = Get-Date
    try {
        $vcenters = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        if ($vcenters.Count -eq 0) { throw [System.InvalidOperationException]::new('No vCenters match the selected scope.') }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    Write-LogMessage -Type DEBUG -Message "Maintenance readiness vCenter scope resolved in $([Int]((Get-Date) - $startedAt).TotalMilliseconds) ms."
    $rebootInventoryCache = @{}
    $outcomes = foreach ($server in $vcenters) {
        $iterationStartedAt = Get-Date
        $rows = [System.Collections.Generic.List[Object]]::new()
        try {
            $setupTimer = [Diagnostics.Stopwatch]::StartNew()
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: vCenter connection in $($setupTimer.ElapsedMilliseconds) ms."
            $setupTimer.Restart()
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $server)
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: host inventory ($($hosts.Count) hosts) in $($setupTimer.ElapsedMilliseconds) ms."
            if ($hosts.Count -eq 0) {
                [PSCustomObject]@{ VCenterFqdn = $server; Status = 'Fail'; Detail = 'No ESX hosts were returned for this vCenter.'; Rows = @(); StartedAt = $iterationStartedAt; CompletedAt = Get-Date }
                continue
            }
            $setupTimer.Restart()
            $rebootScope = Get-VcfUpgradePrecheckEsxRebootScope -Context $Context -InventoryCache $rebootInventoryCache -Server $server
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: reboot scope in $($setupTimer.ElapsedMilliseconds) ms."
            $setupTimer.Restart()
            $rebootSnapshot = Get-VcfUpgradePrecheckEsxRebootState -Scope $rebootScope -Server $server -VMHost $hosts
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: reboot state in $($setupTimer.ElapsedMilliseconds) ms."
            $setupTimer.Restart()
            $clusterStates = Get-VcfUpgradePrecheckEsxMaintenanceClusterState -Server $server -VMHost $hosts
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: cluster state in $($setupTimer.ElapsedMilliseconds) ms."
            $setupTimer.Restart()
            $eamInventory = Get-VcfUpgradePrecheckEamInventory -Context $Context -Server $server
            Write-LogMessage -Type DEBUG -Message "[$server] Setup: EAM inventory in $($setupTimer.ElapsedMilliseconds) ms."
            $collectionState = @{
                RebootSnapshot = $rebootSnapshot
                ClusterStates = $clusterStates
                EamInventory = $eamInventory
                HostConfiguration = Get-VcfUpgradePrecheckEsxHostConfigurationSnapshot -Server $server -VMHost $hosts
                VsanLock = [Object]::new()
            }
            if ('vsan_resync_headroom' -in $Context.RunCheckIds) {
                $collectionState.FullMigrationPlanCache = $Context.VsanFullMigrationPlanCache
            }
            $collectionState.ComputeFindings = Get-VcfUpgradePrecheckEsxMaintenanceComputeFinding -Context $Context -Server $server -VMHost $hosts -MaxConcurrentHosts $MaxConcurrentHosts
            $workItems = @(for ($index = 0; $index -lt $hosts.Count; $index++) {
                [PSCustomObject]@{ Index = $index; VMHost = $hosts[$index] }
            })
            # The remaining SDK calls share VsanLock, so run them in the existing session without another runspace.
            $hostResults = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $server -WorkItem $workItems `
                -CommandName 'Get-VcfUpgradePrecheckEsxMaintenanceHostRow' -CommandParameters @{ CollectionState = $collectionState; Context = $Context; Server = $server } -MaxConcurrentHosts 1)
            $unassessedHosts = [System.Collections.Generic.List[String]]::new()
            foreach ($item in $workItems) {
                $matchingResults = @($hostResults | Where-Object { $_.Index -eq $item.Index })
                if ($matchingResults.Count -eq 1 -and @($matchingResults[0].Rows).Count -gt 0) {
                    $hostRows = @($matchingResults[0].Rows)
                    if ($hostRows.Count -eq 1 -and $hostRows[0].Status -eq 'Skipped') {
                        $unassessedHosts.Add([String]$item.VMHost.Name)
                    }
                    foreach ($row in $hostRows) { $rows.Add($row) }
                } else {
                    $rows.Add([PSCustomObject]@{
                        Cluster = [String]$item.VMHost.Parent.Name; Host = [String]$item.VMHost.Name
                        ConnectionState = [String]$item.VMHost.ConnectionState; Object = [String]$item.VMHost.Name
                        FaultType = ''; Detail = 'The host worker returned missing, duplicate, or empty evidence.'; Status = 'Fail'
                    })
                }
            }
            Resolve-VcfUpgradePrecheckEsxMaintenanceObjectName -Row @($rows) -Server $server
            Resolve-VcfUpgradePrecheckVsanEvacuationObjectContext -Row @($rows) -Server $server -VMHost $hosts
            $states = @($rows | ForEach-Object Status)
            $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status $states
            $inventoryNoun = if ($hosts.Count -eq 1) { 'host' } else { 'hosts' }
            $detail = "$($hosts.Count) $inventoryNoun checked. Expand a cluster to review host readiness and evacuation findings."
            if ($unassessedHosts.Count -gt 0) {
                $checkedCount = $hosts.Count - $unassessedHosts.Count
                $unassessedNoun = if ($unassessedHosts.Count -eq 1) { 'host' } else { 'hosts' }
                $hostNames = ($unassessedHosts | Sort-Object) -join ', '
                $detail = "$checkedCount of $($hosts.Count) $inventoryNoun checked. $($unassessedHosts.Count) $unassessedNoun could not be assessed due to host connectivity ($hostNames). See ESX Host Connectivity."
            }
        } catch {
            $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status (@($rows | ForEach-Object Status) + 'Error')
            $detail = $_.Exception.Message
        }
        [PSCustomObject]@{ VCenterFqdn = $server; Status = $status; Detail = $detail; Rows = @($rows | Sort-Object -Property Cluster, Object, Host -Stable); StartedAt = $iterationStartedAt; CompletedAt = Get-Date }
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $checkId -Area ESX `
        -StartedAt $startedAt -DisplayName $DisplayName
}
#endregion
