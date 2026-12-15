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
#region ESX and witness distributed networking readiness
function New-VcfUpgradePrecheckDistributedNetworkRow {
    <#
        .SYNOPSIS
        Creates scalar distributed-networking evidence.
        .DESCRIPTION
        Keeps interface, traffic role, switch identity and remediation separate from SDK objects.
        .PARAMETER HostName
        ESX host or witness appliance name.
        .PARAMETER Kind
        Host or witness VM scope.
        .PARAMETER Interface
        Interface device name.
        .PARAMETER Traffic
        Selected VMkernel traffic type or witness VM adapter scope.
        .PARAMETER Verdict
        Scalar backing verdict.
        .OUTPUTS
        [PSCustomObject] Creates scalar distributed-networking evidence.
        .EXAMPLE
        New-VcfUpgradePrecheckDistributedNetworkRow -HostName 'esx01' -Kind 'ESX host VMkernel' -Traffic 'Management' -Verdict $verdict
        .NOTES
        Remediation remains scalar text and distinguishes confirmed placement failures from incomplete evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$HostName,
        [Parameter()] [String]$Interface,
        [Parameter(Mandatory = $true)] [String]$Kind,
        [Parameter(Mandatory = $true)] [String]$Traffic,
        [Parameter(Mandatory = $true)] [PSObject]$Verdict
    )

    $remediation=[String]$Verdict.Remediation
    if (-not $remediation -and $Verdict.Status -eq 'Fail' -and $Kind -ceq 'Collection') { $remediation='Confirm the host is connected and responding in vCenter, then rerun the check.' }
    elseif (-not $remediation -and $Verdict.Status -eq 'Fail' -and $Verdict.SwitchType -eq 'VSS') { $remediation='Move this interface to a vSphere Distributed Switch (vDS). See [KB 430625](https://knowledge.broadcom.com/external/article/430625/upgrading-to-vcf-90-requires-distributed.html).' }
    elseif (-not $remediation -and $Verdict.Status -eq 'Fail') { $remediation='Confirm vCenter can read this interface and its switch inventory, resolve missing or conflicting evidence, then rerun the check.' }
    $assessment = [String]$Verdict.Assessment
    if (-not $assessment) {
        $assessment = [String]$Verdict.Status
        if ($Verdict.Status -eq 'Fail') {
            $assessment = 'Could not verify'
            if ($Verdict.SwitchType -eq 'VSS') { $assessment = 'Requires changes' }
        }
    }
    return [PSCustomObject]@{
        Assessment=$assessment
        Host=$HostName;Cluster='';TargetType=$Kind;Interface=$Interface;TrafficType=$Traffic;SwitchType=[String]$Verdict.SwitchType
        Switch=[String]$Verdict.Switch;PortGroup=[String]$Verdict.PortGroup;Status=[String]$Verdict.Status;Detail=[String]$Verdict.Detail;Remediation=$remediation
    }
}
function Get-VcfUpgradePrecheckDistributedNetworkLookup {
    <#
        .SYNOPSIS
        Reads qualified vDS and port-group identities once per owning vCenter.
        .DESCRIPTION
        Switch UUID and port-group key pairs prevent name or cross-switch collisions.
        .PARAMETER Server
        Explicit owning vCenter.
        .OUTPUTS
        [PSCustomObject] Reads qualified vDS and port-group identities once per owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkLookup -Server $server
        .NOTES
        Inventory keys are qualified by switch UUID rather than display name.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $switches=@{}
    $groups=@{}
    $inventory = @(Get-VcfUpgradePrecheckVDSwitchInventory -Server $Server)
    foreach ($switch in $inventory) {
        $uuid=[String]$switch.ExtensionData.Uuid
        if ([String]::IsNullOrWhiteSpace($uuid) -or $switches.ContainsKey($uuid)) { throw [FormatException]::new('Distributed switch UUID inventory is missing or duplicated.') }
        $switches[$uuid]=[String]$switch.Name
    }
    foreach ($entry in @(Get-VcfUpgradePrecheckVDSwitchPortGroupInventory -Server $Server -VDSwitch $inventory)) {
        $uuid = [String]$entry.Switch.ExtensionData.Uuid
        $key = [String]$entry.PortGroup.ExtensionData.Key
        $groups["$uuid/$key"] = [String]$entry.PortGroup.Name
    }
    return [PSCustomObject]@{Switches=$switches;PortGroups=$groups}
}
function Get-VcfUpgradePrecheckDistributedNetworkBacking {
    <#
        .SYNOPSIS
        Classifies one interface backing using owning-host and vCenter evidence.
        .DESCRIPTION
        Only a verified standard backing fails; incomplete, opaque or conflicting metadata reports Fail.
        .PARAMETER DistributedPort
        Native distributed virtual port connection.
        .PARAMETER Lookup
        Scalar switch and port-group maps.
        .PARAMETER Network
        Owning host network inventory.
        .PARAMETER StandardPortGroup
        Native standard port-group name.
        .OUTPUTS
        [PSCustomObject] Classifies one interface backing using owning-host and vCenter evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkBacking -DistributedPort $port -Lookup $lookup -Network $network
        .NOTES
        Distributed backing requires both owning-vCenter inventory and host membership.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$DistributedPort,
        [Parameter(Mandatory = $true)] [PSObject]$Lookup,
        [Parameter(Mandatory = $true)] [PSObject]$Network,
        [Parameter()] [AllowEmptyString()] [String]$StandardPortGroup
    )

    $row=[PSCustomObject]@{Status='Fail';SwitchType='Unknown';Switch='';PortGroup=$StandardPortGroup;Detail='vCenter did not return enough data to confirm which switch this interface uses.'}
    if ($null -ne $DistributedPort) {
        if ($StandardPortGroup) { $row.Detail='This interface reports both a standard switch and a vDS as its backing.';return $row }
        $uuid=[String]$DistributedPort.SwitchUuid
        $key=[String]$DistributedPort.PortgroupKey
        if (-not $uuid -or @($Network.ProxySwitch | Where-Object { $_.DvsUuid -ieq $uuid }).Count -ne 1 -or -not $Lookup.Switches.ContainsKey($uuid)) { return $row }
        if ($key) {
            if (-not $Lookup.PortGroups.ContainsKey("$uuid/$key")) { $row.Detail='The port group this interface uses does not belong to the reported vDS.';return $row }
            $row.PortGroup=$Lookup.PortGroups["$uuid/$key"]
        } elseif ($DistributedPort.PortKey) { $row.PortGroup="Standalone dvPort $($DistributedPort.PortKey)" }
        else { $row.Detail='This interface uses a vDS but reports no port group or port key.';return $row }
        $row.Status='Pass';$row.SwitchType='vDS';$row.Switch=$Lookup.Switches[$uuid];$row.Detail='This interface uses a vDS port group.'
        return $row
    }
    if ($StandardPortGroup) {
        $groups=@($Network.Portgroup | Where-Object { $_.Spec.Name -ceq $StandardPortGroup })
        if ($groups.Count -eq 1 -and $groups[0].Spec.VswitchName -and @($Network.Vswitch | Where-Object { $_.Name -ceq $groups[0].Spec.VswitchName }).Count -eq 1) {
            $row.Status='Fail';$row.SwitchType='VSS';$row.Switch=[String]$groups[0].Spec.VswitchName;$row.Detail='This traffic uses a standard switch. VCF 9 requires a vDS.'
        }
    }
    return $row
}
function ConvertFrom-VcfUpgradePrecheckVmkDistributedNetwork {
    <#
        .SYNOPSIS
        Evaluates management, vMotion, vSAN and vSAN witness VMkernel bindings.
        .DESCRIPTION
        Selected service references resolve through their native candidates to exact device identities. Dedicated vMotion stacks are included; unconfigured optional services are reported separately.
        .PARAMETER HostName
        ESX host name.
        .PARAMETER Lookup
        Qualified distributed networking maps.
        .PARAMETER NetConfig
        Native VirtualNicManager NetConfig entries.
        .PARAMETER Network
        Native HostNetworkInfo snapshot.
        .OUTPUTS
        [Object[]] Evaluates management, vMotion, vSAN and vSAN witness VMkernel bindings.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckVmkDistributedNetwork -HostName 'esx01' -Lookup $lookup -NetConfig $configs -Network $network
        .NOTES
        Native service candidate keys can differ from HostNetworkInfo interface keys.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$HostName,
        [Parameter(Mandatory = $true)] [PSObject]$Lookup,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$NetConfig,
        [Parameter(Mandatory = $true)] [PSObject]$Network
    )

    $roles=[Ordered]@{management='Management';vmotion='vMotion';vsan='vSAN';vsanWitness='vSAN witness'}
    $vnics=@($Network.Vnic)
    foreach ($role in $roles.Keys) {
        $configs=@($NetConfig | Where-Object { $_.NicType -ceq $role })
        $errorDetail='vCenter did not return a clear list of VMkernel services for this host.'
        $devices=[Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $valid=$configs.Count -eq 1
        if ($valid) {
            $selected=@($configs[0].SelectedVnic | Where-Object { $null -ne $_ })
            $seen=[Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
            foreach ($reference in $selected) {
                $candidate=@($configs[0].CandidateVnic | Where-Object { $_.Key -ceq $reference })
                if ($reference -isnot [String] -or -not $reference -or -not $seen.Add($reference) -or $candidate.Count -ne 1 -or -not $candidate[0].Device) { $valid=$false;continue }
                $null=$devices.Add([String]$candidate[0].Device)
            }
            if ($role -ceq 'vmotion') { foreach ($nic in @($vnics | Where-Object { $_.Spec.NetStackInstanceKey -ceq 'vmotion' })) { $null=$devices.Add([String]$nic.Device) } }
        }
        foreach ($device in $devices) {
            $matchedItem=@($vnics | Where-Object { $_.Device -ceq $device })
            $verdict=[PSCustomObject]@{Status='Fail';Detail='vCenter did not return exactly one VMkernel interface for this traffic type.'}
            if ($matchedItem.Count -eq 1) { $verdict=Get-VcfUpgradePrecheckDistributedNetworkBacking -DistributedPort $matchedItem[0].Spec.DistributedVirtualPort -StandardPortGroup ([String]$matchedItem[0].Spec.Portgroup) -Lookup $Lookup -Network $Network }
            New-VcfUpgradePrecheckDistributedNetworkRow -HostName $HostName -Kind 'ESX host VMkernel' -Interface $device -Traffic $roles[$role] -Verdict $verdict
        }
        if (-not $valid -or ($role -ceq 'management' -and $devices.Count -eq 0)) {
            if ($valid) { $errorDetail='No VMkernel interface is enabled for management traffic on this host.' }
            $verdict = @{Status='Fail';Detail=$errorDetail}
            if ($valid) {
                $verdict.Assessment = 'Requires changes'
                $verdict.Remediation = 'Restore a management VMkernel interface, then rerun the check.'
            }
            New-VcfUpgradePrecheckDistributedNetworkRow -HostName $HostName -Kind 'ESX host VMkernel' -Traffic $roles[$role] -Verdict $verdict
        } elseif ($devices.Count -eq 0) {
            New-VcfUpgradePrecheckDistributedNetworkRow -HostName $HostName -Kind 'ESX host VMkernel' -Traffic $roles[$role] -Verdict @{Status='Skipped';Assessment='Not applicable';Detail='This optional traffic type is not configured on this host.'}
        }
    }
}
function Get-VcfUpgradePrecheckDistributedNetworkHostRow {
    <#
        .SYNOPSIS
        Evaluates one host or identified witness VM from current network properties.
        .DESCRIPTION
        Uses explicit owning-vCenter reads for independent interface and assigned-uplink findings. Retains collected evidence after partial failures; no networking configuration changes are made.
        .PARAMETER Lookup
        Owning-vCenter distributed-network maps.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER Context
        Optional run context sharing confirmed host unavailability.
        .PARAMETER WorkItem
        Indexed VMHost and optional WitnessVm target.
        .PARAMETER Views
        Optional owning-vCenter property maps retained only for the active batch.
        .OUTPUTS
        [PSCustomObject] Indexed scalar interface findings.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkHostRow -Lookup $lookup -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Direct calls read properties individually when no batch maps are supplied.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Lookup,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [PSObject]$Views,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $rows=@()
    if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $WorkItem.VMHost)) {
        $notAssessed=New-VcfUpgradePrecheckDistributedNetworkRow -HostName $WorkItem.VMHost.Name -Kind 'Collection' -Traffic 'Inventory' -Verdict @{Status='Skipped';Detail=(Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server $Server -VMHost $WorkItem.VMHost)}
        $notAssessed.Cluster=[String]$WorkItem.VMHost.Parent.Name
        return [PSCustomObject]@{Index=$WorkItem.Index;Rows=@($notAssessed)}
    }
    try {
        $hostView=$null
        if ($null -ne $Views) { $hostView=$Views.Hosts[[String]$WorkItem.VMHost.Id] }
        else { $hostView=Get-View -Id $WorkItem.VMHost.Id -Server $Server -Property Config.Network,ConfigManager.VirtualNicManager -ErrorAction Stop }
        if ($null -eq $hostView.Config.Network) { throw [FormatException]::new('Host network inventory is missing.') }
        if ($null -ne $WorkItem.WitnessVm) {
            $vm=$null
            if ($null -ne $Views) { $vm=$Views.Vms[[String]$WorkItem.WitnessVm.Id] }
            else { $vm=Get-View -Id $WorkItem.WitnessVm.Id -Server $Server -Property Config.Hardware.Device -ErrorAction Stop }
            $adapters=@($vm.Config.Hardware.Device | Where-Object { $_.PSObject.Properties.Name -contains 'MacAddress' -and $null -ne $_.Backing })
            if ($adapters.Count -eq 0) { throw [FormatException]::new('Identified witness VM has no readable network adapters.') }
            $rows=@(foreach ($adapter in $adapters) {
                $standard=''
                if ($adapter.Backing.Network.Type -ceq 'Network') { $standard=[String]$adapter.Backing.DeviceName }
                $verdict=Get-VcfUpgradePrecheckDistributedNetworkBacking -DistributedPort $adapter.Backing.Port -StandardPortGroup $standard -Lookup $Lookup -Network $hostView.Config.Network
                New-VcfUpgradePrecheckDistributedNetworkRow -HostName $WorkItem.WitnessVm.Name -Kind 'Witness VM adapter' -Interface ([String]$adapter.DeviceInfo.Label) -Traffic 'Witness VM network' -Verdict $verdict
            })
        } else {
            $rows=@(Get-VcfUpgradePrecheckDvsPnicHostRow -Inventory $Lookup.PnicInventory -Network $hostView.Config.Network -RequirePhysicalLink:($Context.Mode -eq 'VCF9') -Server $Server -VMHost $WorkItem.VMHost)
            $nicManager=$null
            if ($null -ne $Views) {
                $reference=$hostView.ConfigManager.VirtualNicManager
                $nicManager=$Views.Nics["$($reference.Type)-$($reference.Value)"]
            } else { $nicManager=Get-View -Id $hostView.ConfigManager.VirtualNicManager -Server $Server -Property Info.NetConfig -ErrorAction Stop }
            if ($null -eq $nicManager.Info.NetConfig) { throw [FormatException]::new('Host VMkernel service inventory is missing.') }
            $rows+=@(ConvertFrom-VcfUpgradePrecheckVmkDistributedNetwork -HostName $WorkItem.VMHost.Name -Lookup $Lookup -Network $hostView.Config.Network -NetConfig @($nicManager.Info.NetConfig))
        }
    } catch {
        $detail='vCenter did not return network inventory for this host or its witness VM.'
        if ($_.Exception -is [InvalidOperationException] -or $_.Exception -is [FormatException]) { $detail='vCenter did not return network inventory for this host or its witness VM.' }
        $rows+=@(New-VcfUpgradePrecheckDistributedNetworkRow -HostName $WorkItem.VMHost.Name -Kind 'Collection' -Traffic 'Inventory' -Verdict @{Status='Fail';Detail=$detail})
    }
    foreach ($row in $rows) { $row.Cluster=[String]$WorkItem.VMHost.Parent.Name }
    return [PSCustomObject]@{Index=$WorkItem.Index;Rows=$rows}
}
function Get-VcfUpgradePrecheckDistributedNetworkViewMap {
    <#
        .SYNOPSIS
        Reads and validates selected network property views from one owning vCenter.
        .DESCRIPTION
        Deduplicates requested references and rejects unexpected or duplicate returned identities.
        Missing references remain absent so assessment can retain independently verified peers.
        .PARAMETER Id
        Exact managed-object identities for the active batch; empty input performs no request.
        .PARAMETER Property
        Required property paths for this object type.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .OUTPUTS
        [Hashtable] Property views keyed by complete managed-object identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkViewMap -Id @('HostSystem-host-1') -Property @('Config.Network') -Server 'vc.example.com'
        .NOTES
        The caller releases the map before the next batch. No views enter report output.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$Id,
        [Parameter(Mandatory)] [String[]]$Property,
        [Parameter(Mandatory)] [String]$Server
    )

    $requested=[Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($reference in $Id) {
        if ([String]::IsNullOrWhiteSpace($reference)) { throw [IO.InvalidDataException]::new('Network property collection requires an object identity.') }
        $null=$requested.Add($reference)
    }
    $views=@{}
    if ($requested.Count -eq 0) { return $views }
    foreach ($view in @(Get-View -Id @($requested) -Server $Server -Property $Property -ErrorAction Stop)) {
        $key="$($view.MoRef.Type)-$($view.MoRef.Value)"
        if (-not $requested.Contains($key) -or $views.ContainsKey($key)) { throw [IO.InvalidDataException]::new('Network property collection returned an unexpected or duplicate object identity.') }
        $views[$key]=$view
    }
    return $views
}
function Get-VcfUpgradePrecheckDistributedNetworkHostBatch {
    <#
        .SYNOPSIS
        Evaluates network targets using bounded property batches without worker sessions.
        .DESCRIPTION
        Reads host, VMkernel service and optional witness-adapter properties once per batch.
        Completed scalar findings stream to the caller; a failed request stops subsequent batches.
        .PARAMETER BatchSize
        Maximum targets in each sequential property batch, independent of host worker concurrency.
        .PARAMETER Context
        Scan context sharing confirmed host unavailability.
        .PARAMETER Lookup
        Owning-vCenter distributed switch and physical-uplink maps.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER WorkItem
        Indexed targets already resolved to this owning vCenter.
        .OUTPUTS
        [PSCustomObject[]] Indexed scalar interface findings.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkHostBatch -Context $context -Lookup $lookup -Server 'vc.example.com' -WorkItem $items
        .NOTES
        SDK views remain scoped to one batch and are never cached across checks.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter()] [ValidateRange(1,16)] [Int]$BatchSize=16,
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [PSObject]$Lookup,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$WorkItem
    )

    for ($offset=0; $offset -lt $WorkItem.Count; $offset+=$BatchSize) {
        $last=[Math]::Min($offset+$BatchSize,$WorkItem.Count)-1
        $batch=@($WorkItem[$offset..$last])
        $active=@($batch | Where-Object { Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $_.VMHost })
        $views=[PSCustomObject]@{Hosts=@{};Nics=@{};Vms=@{}}
        try {
            $collectionError=$null
            try {
                $views.Hosts=Get-VcfUpgradePrecheckDistributedNetworkViewMap -Id @($active | ForEach-Object { $_.VMHost.Id }) -Property Config.Network,ConfigManager.VirtualNicManager -Server $Server
                $nicIds=@($active | Where-Object { $null -eq $_.WitnessVm } | ForEach-Object {
                    $reference=$views.Hosts[[String]$_.VMHost.Id].ConfigManager.VirtualNicManager
                    if ($null -ne $reference) { "$($reference.Type)-$($reference.Value)" }
                })
                $views.Nics=Get-VcfUpgradePrecheckDistributedNetworkViewMap -Id $nicIds -Property Info.NetConfig -Server $Server
                $views.Vms=Get-VcfUpgradePrecheckDistributedNetworkViewMap -Id @($active | Where-Object { $null -ne $_.WitnessVm } | ForEach-Object { $_.WitnessVm.Id }) -Property Config.Hardware.Device -Server $Server
            } catch { $collectionError=$_ }
            foreach ($item in $batch) { Get-VcfUpgradePrecheckDistributedNetworkHostRow -Context $Context -Lookup $Lookup -Server $Server -Views $views -WorkItem $item }
            if ($null -ne $collectionError) { throw $collectionError }
        } finally {
            $views.Hosts.Clear(); $views.Nics.Clear(); $views.Vms.Clear()
            $reference=$null
        }
    }
}
function Get-VcfUpgradePrecheckDistributedNetworkWitnessTarget {
    <#
        .SYNOPSIS
        Identifies configured witness appliances through host and VM BIOS UUIDs.
        .DESCRIPTION
        Scans VM identity metadata only when a witness reference exists. Name guesses are excluded. Identified appliance VM adapters are inspected at their owning host network layer.
        .PARAMETER Context
        Current run context and owning manager topology.
        .PARAMETER Hosts
        Managed ESX hosts in the selected vCenter.
        .PARAMETER InventoryCache
        Check-local VM identity cache keyed by owning vCenter.
        .PARAMETER Server
        Selected vCenter whose configured witnesses are examined.
        .OUTPUTS
        [PSCustomObject] Identifies configured witness appliances through host and VM BIOS UUIDs.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkWitnessTarget -Context $context -Hosts $hosts -InventoryCache @{} -Server 'vc.example.com'
        .NOTES
        Identified appliances are evaluated at the outer VM adapter layer.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Object[]]$Hosts,
        [Parameter(Mandatory = $true)] [Hashtable]$InventoryCache,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $items=[Collections.Generic.List[Object]]::new()
    $excluded=[Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $seen=[Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows=[Collections.Generic.List[Object]]::new()
    try {
        $configs=@(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server)
        if (@($configs | Where-Object { $_.StretchedClusterEnabled -isnot [Bool] }).Count) { throw [FormatException]::new('Witness topology state is incomplete.') }
        foreach ($config in @($configs | Where-Object StretchedClusterEnabled -EQ $true)) {
            try {
                $witness=$config.WitnessHost
                if ($null -eq $witness -or -not $witness.Id) { throw [FormatException]::new('Configured witness host reference is missing.') }
                if (-not $seen.Add($witness.Id)) { continue }
                $owner=Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $witness
                if ($owner.TrimEnd('.') -ine $Server.TrimEnd('.')) { throw [FormatException]::new('Witness host belongs to an unavailable inventory endpoint.') }
                $view=Get-View -Id $witness.Id -Server $Server -Property Hardware.SystemInfo.Uuid -ErrorAction Stop
                $uuid=[Guid]::Empty
                if (-not [Guid]::TryParse([String]$view.Hardware.SystemInfo.Uuid,[Ref]$uuid) -or $uuid -eq [Guid]::Empty) { throw [FormatException]::new('Witness host BIOS UUID is unavailable.') }
                $candidates=@(foreach ($candidateServer in @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context)) {
                    if (-not $InventoryCache.ContainsKey($candidateServer)) {
                        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $candidateServer
                        $InventoryCache[$candidateServer]=@(Get-View -ViewType VirtualMachine -Server $candidateServer -Property Name,Config.Uuid,Runtime.Host -ErrorAction Stop | ForEach-Object {
                            [PSCustomObject]@{Name=[String]$_.Name;Id="VirtualMachine-$($_.MoRef.Value)";Uuid=[String]$_.Config.Uuid;HostId="HostSystem-$($_.Runtime.Host.Value)"}
                        })
                    }
                    foreach ($vm in $InventoryCache[$candidateServer]) {
                        $vmUuid=[Guid]::Empty
                        if ([Guid]::TryParse($vm.Uuid,[Ref]$vmUuid) -and $uuid -eq $vmUuid) { [PSCustomObject]@{VM=$vm;Server=$candidateServer} }
                    }
                })
                if ($candidates.Count -gt 1) { throw [FormatException]::new('Witness VM identity is ambiguous across vCenters.') }
                if ($candidates.Count -eq 1) {
                    $target=$candidates[0]
                    $hosting=@(Get-VMHost -Id $target.VM.HostId -Server $target.Server -ErrorAction Stop)
                    if ($hosting.Count -ne 1 -or $target.VM.Id -eq 'VirtualMachine-') { throw [FormatException]::new('Witness VM hosting identity is incomplete.') }
                    $items.Add([PSCustomObject]@{VMHost=$hosting[0];WitnessVm=$target.VM;Server=$target.Server})
                    $null=$excluded.Add($witness.Id)
                } elseif ($witness.Id -notin @($Hosts.Id)) {
                    $items.Add([PSCustomObject]@{VMHost=$witness;WitnessVm=$null;Server=$Server})
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Witness discovery could not resolve a configured target: $($_.Exception.Message)"
                $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName ([String]$config.Cluster.Name) -Kind 'Witness discovery' -Traffic 'Witness coverage' -Verdict @{
                    Status = 'Warning'
                    Detail = 'vCenter could not identify a single witness appliance for this cluster, so its VM adapters were not checked.'
                    Remediation = 'Verify the configured witness VM and its hosting vCenter, then rerun the check.'
                }))
            }
        }
    } catch {
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $Server -Kind 'Witness discovery' -Traffic 'Witness coverage' -Verdict @{Status='Warning';Detail='vCenter did not return the full witness configuration. ESX host interfaces were still checked.'}))
    }
    return [PSCustomObject]@{Items=$items.ToArray();ExcludedHostIds=@($excluded);Rows=$rows.ToArray()}
}
function Get-VcfUpgradePrecheckDistributedNetworkOutcome {
    <#
        .SYNOPSIS
        Checks one selected vCenter and its identified witness networking dependencies.
        .DESCRIPTION
        Reads bounded property batches from each explicit owning vCenter. Missing or duplicate
        assessment evidence remains Fail and verified standard-switch failures retain precedence.
        .PARAMETER Context
        Current environment and credentials.
        .PARAMETER InventoryCache
        Check-local witness VM identity cache.
        .PARAMETER MaxConcurrentHosts
        Accepted shared check setting; this check uses sequential property batches without host workers.
        .PARAMETER Server
        Selected vCenter endpoint.
        .OUTPUTS
        [PSCustomObject] Checks one selected vCenter and its identified witness networking dependencies.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedNetworkOutcome -Context $context -InventoryCache @{} -MaxConcurrentHosts 10 -Server 'vc.example.com'
        .NOTES
        Verified failures retain precedence over collection errors and discovery warnings.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$InventoryCache,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $rows=[Collections.Generic.List[Object]]::new()
    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Server
    $hosts=@(Get-VcfUpgradePrecheckVMHostInventory -IncludeWitness -Server $Server)
    if ($hosts.Count -eq 0) { throw [InvalidOperationException]::new('No ESX hosts were returned for the selected vCenter.') }
    $witness=Get-VcfUpgradePrecheckDistributedNetworkWitnessTarget -Context $Context -Hosts $hosts -Server $Server -InventoryCache $InventoryCache
    foreach ($row in $witness.Rows) { $rows.Add($row) }
    $targets=@(foreach ($hostObject in $hosts) {
        if ($hostObject.Id -notin $witness.ExcludedHostIds) { [PSCustomObject]@{VMHost=$hostObject;WitnessVm=$null;Server=$Server} }
    })+@($witness.Items)
    $items=@(for ($index=0;$index -lt $targets.Count;$index++) {
        [PSCustomObject]@{Index=$index;VMHost=$targets[$index].VMHost;WitnessVm=$targets[$index].WitnessVm;Server=$targets[$index].Server}
    })
    foreach ($group in @($items | Group-Object Server)) {
        $results=[Collections.Generic.List[Object]]::new()
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $group.Name
            $lookup=[PSCustomObject]@{Switches=@{};PortGroups=@{}}
            try { $lookup=Get-VcfUpgradePrecheckDistributedNetworkLookup -Server $group.Name }
            catch { $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $group.Name -Kind 'Collection' -Traffic 'Distributed inventory' -Verdict @{Status='Fail';Detail='vCenter did not return a complete list of vDS switches and port groups.'})) }
            $pnicInventory=$null
            if (@($group.Group | Where-Object { $null -eq $_.WitnessVm }).Count -gt 0) { $pnicInventory=Get-VcfUpgradePrecheckDvsPnicInventory -Server $group.Name }
            $lookup | Add-Member -NotePropertyName PnicInventory -NotePropertyValue $pnicInventory -Force
            Get-VcfUpgradePrecheckDistributedNetworkHostBatch -Context $Context -Lookup $lookup -Server $group.Name -WorkItem @($group.Group) | ForEach-Object { $results.Add($_) }
        } catch {
            $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $group.Name -Kind 'Collection' -Traffic 'Worker coverage' -Verdict @{Status='Fail';Detail='Checks for some hosts did not finish. Results for other hosts still apply.'}))
        }
        foreach ($item in $group.Group) {
            $matchedItem=@($results | Where-Object { $_.Index -eq $item.Index })
            if ($matchedItem.Count -eq 1 -and @($matchedItem[0].Rows).Count -gt 0) { foreach ($row in $matchedItem[0].Rows) { $rows.Add($row) } }
            else { $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $item.VMHost.Name -Kind 'Collection' -Traffic 'Worker coverage' -Verdict @{Status='Fail';Detail='The check for this host returned no usable data.'})) }
        }
    }
    $states=@($rows | ForEach-Object Status)
    $status='Pass'
    if ('Fail' -in $states) { $status='Fail' }
    elseif ('Warning' -in $states) { $status='Warning' }
    elseif ($states.Count -gt 0 -and @($states | Where-Object { $_ -ne 'Skipped' }).Count -eq 0) { $status='Skipped' }
    return [PSCustomObject]@{Status=$status;Rows=@($rows | Sort-Object Host,TargetType,TrafficType,Interface)}
}
function Test-VcfEsxDistributedNetworking {
    <#
        .SYNOPSIS
        Checks required ESX traffic and identified witness VM adapters for vDS backing.
        .DESCRIPTION
        Uses selected-domain host inventory and bounded sequential property batches. VSS traffic fails with KB 430625 guidance, unknown backing errors, and incomplete optional witness discovery warns. This is a VCF 9 networking prerequisite assessment; the existing switch-version check is separate.
        .PARAMETER Context
        Current environment and selected-domain context.
        .PARAMETER DisplayName
        Optional display name override.
        .PARAMETER MaxConcurrentHosts
        Accepted shared check setting; this check does not start host workers.
        .OUTPUTS
        [PSObject[]] Checks required ESX traffic and identified witness VM adapters for vDS backing.
        .EXAMPLE
        Test-VcfEsxDistributedNetworking -Context $context
        .NOTES
        Each property batch covers at most 16 targets through their owning vCenter.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName,
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $cache=@{}
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'esx_distributed_networking' -Area ESX -DisplayName $DisplayName -Body {
        Param($Context,$VCenterFqdn)
        Get-VcfUpgradePrecheckDistributedNetworkOutcome -Context $Context -InventoryCache $cache -MaxConcurrentHosts $MaxConcurrentHosts -Server $VCenterFqdn
    }
}
#endregion
