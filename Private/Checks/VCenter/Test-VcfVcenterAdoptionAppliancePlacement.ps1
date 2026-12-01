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
#region AdoptionAppliancePlacement
function Get-VcfUpgradePrecheckAdoptionVmMatch {

    <#
        .SYNOPSIS
        Finds appliance VMs by exact inventory name, guest hostname, or management IP.
        .PARAMETER Inventory
        VMs managed by the candidate vCenter.
        .PARAMETER Fqdn
        Appliance FQDN or node name.
        .PARAMETER IpAddress
        NSX node management address, optionally with a port, used when its name does not identify a VM.
        .OUTPUTS
        [Object[]] matching VMs.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [String]$IpAddress = ''
    )

    $shortName = ($Fqdn -split '\.')[0]
    $matchedItem = @($Inventory | Where-Object {
        $_.Name -ieq $Fqdn -or $_.ExtensionData.Guest.HostName -ieq $Fqdn -or
        ($_.Name -ieq $shortName -and
            ([String]::IsNullOrWhiteSpace([String]$_.ExtensionData.Guest.HostName) -or $_.ExtensionData.Guest.HostName -ieq $shortName))
    })
    if ($matchedItem.Count -ne 0 -or [String]::IsNullOrWhiteSpace($IpAddress)) {
        return $matchedItem
    }
    $managementAddress = $IpAddress.Trim()
    $parsedAddress = $null
    if (-not [System.Net.IPAddress]::TryParse($managementAddress, [Ref]$parsedAddress)) {
        $parsedUri = $null
        if ([Uri]::TryCreate("https://$managementAddress", [UriKind]::Absolute, [Ref]$parsedUri)) {
            $managementAddress = $parsedUri.Host
        }
    }
    return @($Inventory | Where-Object {
        $_.ExtensionData.Guest.IpAddress -eq $managementAddress -or
        $_.ExtensionData.Summary.Guest.IpAddress -eq $managementAddress -or
        @($_.ExtensionData.Guest.Net | ForEach-Object { $_.IpAddress }) -contains $managementAddress
    })
}
function Get-VcfUpgradePrecheckAdoptionNodeVmMatch {

    <#
        .SYNOPSIS
        Finds an NSX Manager VM using cluster node identities.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .PARAMETER Server
        NSX Manager endpoint.
        .PARAMETER Node
        NSX cluster node from Get-VcfUpgradePrecheckNsxNode.
        .PARAMETER Inventory
        VMs managed by the candidate vCenter.
        .OUTPUTS
        [Object[]] matching VMs.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$Node,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory
    )

    $nodeFqdn = if ($Node.Fqdn) { [String]$Node.Fqdn } else { [String]$Node.Name }
    $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $nodeFqdn -IpAddress ([String]$Node.IpAddress))
    if ($matchedItem.Count -eq 0) {
        foreach ($address in @($Node.ApiListenIpAddress, $Node.ApplianceConnectionIpAddress)) {
            if (-not $address) { continue }
            $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $nodeFqdn -IpAddress ([String]$address))
            if ($matchedItem.Count -ne 0) { break }
        }
    }
    if ($matchedItem.Count -ne 0) {
        return $matchedItem
    }
    try {
        $cluster = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/cluster' -ErrorAction Stop
        $nodeDetails = @($cluster.nodes | Where-Object {
            ($Node.ExternalId -and $_.node_uuid -ieq $Node.ExternalId) -or
            ($Node.Id -and $_.node_uuid -ieq $Node.Id) -or
            ($Node.Name -and $_.display_name -ieq $Node.Name)
        })
        if ($nodeDetails.Count -eq 1) {
            $details = $nodeDetails[0]
            if ($details.fqdn) {
                $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn ([String]$details.fqdn))
            }
            if ($matchedItem.Count -eq 0) {
                foreach ($address in @($details.api_listen_addr.ip_address, $details.appliance_connection_info.ip_address)) {
                    if (-not $address) { continue }
                    $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $nodeFqdn -IpAddress ([String]$address))
                    if ($matchedItem.Count -ne 0) { break }
                }
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read NSX Manager cluster identity for $nodeFqdn`: $($_.Exception.Message)"
    }
    if ($matchedItem.Count -eq 0) {
        $matchedItem = @(Get-VcfUpgradePrecheckAdoptionStatusVmMatch -Context $Context -Server $Server -Node $Node -Inventory $Inventory)
    }
    if ($matchedItem.Count -eq 0 -and $Node.Id) {
        try {
            $interfaces = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server `
                -Path "/api/v1/cluster/nodes/$($Node.Id)/network/interfaces" -ErrorAction Stop
            $macAddresses = @($interfaces.results | ForEach-Object { $_.interface_alias } |
                ForEach-Object { [String]$_.physical_address } | Where-Object { $_ -match '^(?i:[0-9a-f]{2}:){5}(?i:[0-9a-f]{2})$' })
            if ($macAddresses.Count -gt 0) {
                $matchedItem = @($Inventory | Where-Object {
                    $vm = $_
                    @($vm.ExtensionData.Config.Hardware.Device | Where-Object {
                        $_.MacAddress -and $macAddresses -contains [String]$_.MacAddress
                    }).Count -gt 0
                })
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read NSX Manager node interfaces for $nodeFqdn`: $($_.Exception.Message)"
        }
    }
    return $matchedItem
}
function Get-VcfUpgradePrecheckAdoptionStatusVmMatch {

    <#
        .SYNOPSIS
        Finds an NSX Manager VM using the cluster status member record or the node UUID.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .PARAMETER Server
        NSX Manager endpoint.
        .PARAMETER Node
        NSX cluster node from Get-VcfUpgradePrecheckNsxNode.
        .PARAMETER Inventory
        VMs managed by the candidate vCenter.
        .OUTPUTS
        [Object[]] matching VMs.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$Node,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory
    )

    $nodeIds = @($Node.Id, $Node.ExternalId) | Where-Object { $_ } | ForEach-Object { [String]$_ }
    if ($nodeIds.Count -eq 0) {
        return @()
    }
    $matchedItem = @($Inventory | Where-Object {
        $_.ExtensionData.Config.InstanceUuid -in $nodeIds -or $_.ExtensionData.Config.Uuid -in $nodeIds
    })
    if ($matchedItem.Count -ne 0) {
        return $matchedItem
    }
    try {
        $status = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/cluster/status' -ErrorAction Stop
        $members = @($status.detailed_cluster_status.groups | ForEach-Object { $_.members } |
            Where-Object { $_.member_uuid -and $_.member_uuid -in $nodeIds })
        foreach ($member in $members) {
            $fqdn = if ($member.member_fqdn) { [String]$member.member_fqdn } else { [String]$Node.Name }
            $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $fqdn -IpAddress ([String]$member.member_ip))
            if ($matchedItem.Count -ne 0) { break }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read NSX Manager cluster status for $($Node.Name)`: $($_.Exception.Message)"
    }
    return $matchedItem
}
function Get-VcfUpgradePrecheckAdoptionNetworkLookup {

    <#
        .SYNOPSIS
        Resolves distributed port group keys to switch and port group names.
        .PARAMETER Server
        The candidate vCenter.
        .OUTPUTS
        [Hashtable] keyed by distributed port group key.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $lookup = @{}
    $switches = @(Get-VcfUpgradePrecheckVDSwitchInventory -Server $Server)
    foreach ($entry in @(Get-VcfUpgradePrecheckVDSwitchPortGroupInventory -Server $Server -VDSwitch $switches)) {
        $lookup[[String]$entry.PortGroup.ExtensionData.Key] = [PSCustomObject]@{
            Switch = [String]$entry.Switch.Name
            PortGroup = [String]$entry.PortGroup.Name
        }
    }
    return $lookup
}
function Get-VcfUpgradePrecheckAdoptionVmNetwork {

    <#
        .SYNOPSIS
        Reports whether an appliance VM has a distributed port group connection.
        .PARAMETER VM
        PowerCLI VM object.
        .PARAMETER NetworkLookup
        Distributed port group names from the candidate vCenter.
        .OUTPUTS
        [PSCustomObject] with distributed-port-group evidence and a network summary.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VM,
        [Parameter(Mandatory = $true)] [Hashtable]$NetworkLookup
    )

    $adapters = @($VM.ExtensionData.Config.Hardware.Device | Where-Object {
        $_.PSObject.Properties.Name -contains 'Backing' -and
        ($_.PSObject.Properties.Name -contains 'MacAddress' -or $_.GetType().Name -like 'Virtual*EthernetCard')
    })
    if ($adapters.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Network = 'Unknown'; Detail = 'No VM network adapters were available.' }
    }
    $networks = @($adapters | ForEach-Object {
        if ($_.Backing.Port.PortgroupKey) {
            $portGroup = $NetworkLookup[[String]$_.Backing.Port.PortgroupKey]
            if ($portGroup) { "dvSwitch: $($portGroup.Switch) / dvPortGroup: $($portGroup.PortGroup)" }
            else { 'dvSwitch: port group name unavailable' }
        }
        else { "Standard or unknown: $($_.DeviceInfo.Summary)" }
    })
    $distributed = @($adapters | Where-Object { $_.Backing.Port.PortgroupKey })
    if ($distributed.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Network = ($networks -join '; '); Detail = 'No distributed port group connection was found.' }
    }
    return [PSCustomObject]@{ Status = 'Pass'; Network = ($networks -join '; '); Detail = 'VCF validation must confirm management traffic classification.' }
}
function New-VcfUpgradePrecheckAdoptionPlacementRow {

    <#
        .SYNOPSIS
        Builds one appliance placement result from a located VM.
        .PARAMETER VM
        Located appliance VM.
        .PARAMETER Server
        vCenter managing the VM.
        .PARAMETER Component
        Appliance type shown in the report.
        .PARAMETER NetworkLookup
        Distributed port group names from the candidate vCenter.
        .OUTPUTS
        [PSCustomObject] report row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VM,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [Hashtable]$NetworkLookup
    )

    $vmHost = Get-VcfUpgradePrecheckVMHostForVM -VM $VM -Server $Server
    $cluster = Get-VcfUpgradePrecheckClusterForVMHost -VMHost $vmHost -Server $Server
    $network = Get-VcfUpgradePrecheckAdoptionVmNetwork -VM $VM -NetworkLookup $NetworkLookup
    $status = $network.Status
    $action = $network.Detail
    if ($Component -eq 'NSX Manager') {
        $status = 'Pass'
        $action = ''
    }
    if (-not $cluster) {
        $status = 'Fail'
        $action = 'Place the appliance on a host in a vSphere cluster.'
    }
    return [PSCustomObject]@{
        Component = $Component; VM = [String]$VM.Name; VCenter = $Server
        Cluster = if ($cluster) { [String]$cluster.Name } else { '' }
        Network = $network.Network; Status = $status; Action = $action
    }
}
function Get-VcfUpgradePrecheckAdoptionComputeManagerRow {

    <#
        .SYNOPSIS
        Checks the imported vCenter registration in an existing NSX Manager.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .PARAMETER VCenterFqdn
        vCenter being imported.
        .OUTPUTS
        [PSCustomObject] placement report row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Context.NsxManagerFqdn -Path '/api/v1/fabric/compute-managers' -ErrorAction Stop
    $computeManagerMatches = @($response.results | Where-Object { $_.server -ieq $VCenterFqdn })
    $status = 'Warning'
    $network = 'Connection unverified'
    $action = 'Verify the imported vCenter is registered and connected under NSX Fabric > Compute Managers.'
    if ($computeManagerMatches.Count -gt 1) {
        $status = 'Fail'
        $action = 'Resolve duplicate NSX compute-manager registrations for this vCenter.'
    } elseif ($computeManagerMatches.Count -eq 1) {
        $state = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Context.NsxManagerFqdn -Path "/api/v1/fabric/compute-managers/$($computeManagerMatches[0].id)/status" -ErrorAction Stop
        $network = "Connection: $($state.connection_status); registration: $($state.registration_status)"
        if ($state.connection_status -eq 'UP' -and $state.registration_status -eq 'REGISTERED') {
            $status = 'Pass'
            $action = ''
        } elseif ($state.connection_status -eq 'DOWN' -or $state.registration_status -in @('UNREGISTERED', 'REGISTERED_WITH_ERRORS')) {
            $status = 'Fail'
            $action = 'Restore the imported vCenter compute-manager connection in NSX.'
        }
    }
    return [PSCustomObject]@{
        Component = 'NSX compute manager'; VM = $VCenterFqdn; VCenter = $VCenterFqdn
        Cluster = ''; Network = $network; Status = $status; Action = $action
    }
}
function Test-VcfVcenterAdoptionAppliancePlacement {

    <#
        .SYNOPSIS
        Checks appliance placement for the selected Converge or Import path.
        .DESCRIPTION
        Converge requires the candidate vCenter VM in its own inventory. Import permits the
        vCenter and NSX Manager VMs in either the candidate or VCF management vCenter.
        Placement outside the candidate inventory is unverified when the management vCenter
        is not connected to this vSphere environment.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional result title.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck.Result with one row per appliance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_adoption_appliance_placement'
    $path = [String]$Context.MigrationPath
    if ($path -notin @('Converge', 'Import')) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -DisplayName $DisplayName `
            -Detail 'Select Converge or Import on the vSphere environment.' -SkipReasonTag 'migration path not selected' `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        $inventory = @(Get-VcfUpgradePrecheckVMInventory -Server $vcenterFqdn)
        $networkLookup = Get-VcfUpgradePrecheckAdoptionNetworkLookup -Server $vcenterFqdn
        $rows = [System.Collections.Generic.List[Object]]::new()
        $vcenterMatches = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $inventory -Fqdn $vcenterFqdn)
        if ($vcenterMatches.Count -eq 1) {
            $rows.Add((New-VcfUpgradePrecheckAdoptionPlacementRow -VM $vcenterMatches[0] -Server $vcenterFqdn -Component 'vCenter' -NetworkLookup $networkLookup))
        } else {
            $status = if ($vcenterMatches.Count -gt 1) { 'Fail' } elseif ($path -eq 'Converge') { 'Fail' } else { 'Warning' }
            $action = if ($vcenterMatches.Count -gt 1) { 'Resolve the ambiguous vCenter VM identity.' } elseif ($path -eq 'Converge') {
                'The vCenter VM must be managed by the vCenter being converged.'
            } else { 'Verify the vCenter VM is managed by the VCF management-domain vCenter.' }
            $rows.Add([PSCustomObject]@{
                Component = 'vCenter'; VM = $vcenterFqdn; VCenter = 'Not found in candidate vCenter'
                Cluster = ''; Network = 'Unknown'; Status = $status; Action = $action
            })
        }

        if ($Context.NsxManagerFqdn) {
            $nodes = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $Context.NsxManagerFqdn | Where-Object NodeType -eq 'Manager')
            if ($nodes.Count -eq 0) {
                $rows.Add([PSCustomObject]@{
                    Component = 'NSX Manager'; VM = $Context.NsxManagerFqdn; VCenter = 'Unknown'
                    Cluster = ''; Network = 'Unknown'; Status = 'Fail'
                    Action = 'NSX Manager did not return any manager nodes.'
                })
            }
            foreach ($node in $nodes) {
                $nodeFqdn = if ($node.Fqdn) { [String]$node.Fqdn } else { [String]$node.Name }
                $vmMatches = @(Get-VcfUpgradePrecheckAdoptionNodeVmMatch -Context $Context -Server $Context.NsxManagerFqdn -Node $node -Inventory $inventory)
                if ($vmMatches.Count -eq 1) {
                    $rows.Add((New-VcfUpgradePrecheckAdoptionPlacementRow -VM $vmMatches[0] -Server $vcenterFqdn -Component 'NSX Manager' -NetworkLookup $networkLookup))
                } else {
                    $status = if ($vmMatches.Count -gt 1) { 'Fail' } else { 'Warning' }
                    $isOpaqueNode = -not $node.Fqdn -and -not $node.IpAddress -and -not $node.ApiListenIpAddress -and
                        -not $node.ApplianceConnectionIpAddress -and $node.Name -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                    $action = if ($vmMatches.Count -gt 1) { 'Resolve the ambiguous NSX Manager VM identity.' } elseif ($isOpaqueNode) {
                        'NSX returned no hostname or address for this cluster node. Review its cluster membership before verifying VM placement.'
                    } else {
                        'Verify this NSX Manager VM is managed by a supported vCenter for the selected workflow.'
                    }
                    $rows.Add([PSCustomObject]@{
                        Component = 'NSX Manager'; VM = $nodeFqdn
                        VCenter = if ($isOpaqueNode) { 'Unknown' } else { 'Not found in candidate vCenter' }
                        Cluster = ''; Network = 'Unknown'; Status = $status; Action = $action
                    })
                }
            }
            if ($path -eq 'Import') {
                $rows.Add((Get-VcfUpgradePrecheckAdoptionComputeManagerRow -Context $Context -VCenterFqdn $vcenterFqdn))
            }
        }

        $status = 'Pass'
        foreach ($candidate in @('Warning', 'Fail')) {
            if (@($rows | Where-Object Status -eq $candidate).Count -gt 0) { $status = $candidate }
        }
        $workflow = $path
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -DisplayName $DisplayName `
            -TargetComponent $vcenterFqdn -Detail "Checked $($rows.Count) appliance VM(s) for $workflow placement." `
            -Rows $rows.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -DisplayName $DisplayName `
            -Detail 'Could not verify appliance placement.' -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }
}
#endregion
