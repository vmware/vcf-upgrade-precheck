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
        [Parameter(Mandatory = $false)] [String[]]$IpAddress = @()
    )

    $shortName = ($Fqdn -split '\.')[0]
    $matchedItem = @($Inventory | Where-Object {
        $_.Name -ieq $Fqdn -or $_.ExtensionData.Guest.HostName -ieq $Fqdn -or
        ($_.Name -ieq $shortName -and
            ([String]::IsNullOrWhiteSpace([String]$_.ExtensionData.Guest.HostName) -or $_.ExtensionData.Guest.HostName -ieq $shortName))
    })
    if ($matchedItem.Count -ne 0) {
        return $matchedItem
    }
    $managementAddresses = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($address in $IpAddress) {
        if ([String]::IsNullOrWhiteSpace($address)) { continue }
        $managementAddress = $address.Trim()
        $parsedAddress = $null
        if (-not [System.Net.IPAddress]::TryParse($managementAddress, [Ref]$parsedAddress)) {
            $parsedUri = $null
            if ([Uri]::TryCreate("https://$managementAddress", [UriKind]::Absolute, [Ref]$parsedUri)) {
                $managementAddress = $parsedUri.Host
            }
        }
        $null = $managementAddresses.Add($managementAddress)
    }
    if ($managementAddresses.Count -eq 0) { return @() }
    return @($Inventory | Where-Object {
        $managementAddresses.Contains([String]$_.ExtensionData.Guest.IpAddress) -or
        $managementAddresses.Contains([String]$_.ExtensionData.Summary.Guest.IpAddress) -or
        $managementAddresses.Overlaps([String[]]@($_.ExtensionData.Guest.Net | ForEach-Object { $_.IpAddress }))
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
    $nodeAddresses = @($Node.IpAddress, $Node.ApiListenIpAddress, $Node.ApplianceConnectionIpAddress)
    $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $nodeFqdn -IpAddress $nodeAddresses)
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
                $detailAddresses = @($details.api_listen_addr.ip_address, $details.appliance_connection_info.ip_address)
                $matchedItem = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $nodeFqdn -IpAddress $detailAddresses)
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
        $matchesByReference = [Collections.Generic.HashSet[Object]]::new([Collections.Generic.ReferenceEqualityComparer]::Instance)
        foreach ($member in $members) {
            $fqdn = if ($member.member_fqdn) { [String]$member.member_fqdn } else { [String]$Node.Name }
            foreach ($vm in @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $Inventory -Fqdn $fqdn -IpAddress ([String]$member.member_ip))) {
                $null = $matchesByReference.Add($vm)
            }
        }
        $matchedItem = @($matchesByReference)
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
        [Hashtable] of switch and port group candidates by distributed port group key.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $lookup = @{}
    $switches = @(Get-VcfUpgradePrecheckVDSwitchInventory -Server $Server)
    foreach ($entry in @(Get-VcfUpgradePrecheckVDSwitchPortGroupInventory -Server $Server -VDSwitch $switches)) {
        $key = [String]$entry.PortGroup.ExtensionData.Key
        if ([String]::IsNullOrWhiteSpace($key)) { continue }
        if (-not $lookup.ContainsKey($key)) { $lookup[$key] = [Collections.Generic.List[Object]]::new() }
        $lookup[$key].Add([PSCustomObject]@{
            Switch = [String]$entry.Switch.Name
            SwitchUuid = [String]$entry.Switch.ExtensionData.Uuid
            PortGroup = [String]$entry.PortGroup.Name
        })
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
        $port = $_.Backing.Port
        if (-not $port.PortgroupKey) { return "Standard or unknown: $($_.DeviceInfo.Summary)" }
        $candidates = $NetworkLookup[[String]$port.PortgroupKey]
        $portGroups = @($candidates | Where-Object { $_ -and (-not $port.SwitchUuid -or $_.SwitchUuid -eq $port.SwitchUuid) })
        if ($portGroups.Count -eq 1) { return "dvSwitch: $($portGroups[0].Switch) / dvPortGroup: $($portGroups[0].PortGroup)" }
        return 'dvSwitch: port group name unavailable'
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
function Get-VcfUpgradePrecheckImportManagementNetwork {

    <#
        .SYNOPSIS
        Verifies a connected vCenter VM adapter against the destination cluster's VCF port groups.
        .DESCRIPTION
        Matches the vSphere port group ID to SDDC Manager inventory for the hosting cluster.
        .PARAMETER Cluster
        The VM's hosting cluster in SDDC Manager.
        .PARAMETER Connection
        Scoped destination SDDC Manager connection.
        .PARAMETER Device
        The VM's hardware devices.
        .EXAMPLE
        Get-VcfUpgradePrecheckImportManagementNetwork -Connection $manager -Cluster $cluster -Device $vm.Config.Hardware.Device
        .NOTES
        Ambiguous connected adapters or incomplete SDDC Manager inventory remain unverified.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Cluster,
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Device
    )

    $outcome = [PSCustomObject]@{ Network = 'Unknown'; Status = 'Warning'; Action = 'The vCenter VM needs exactly one connected network adapter for this check. Review its network adapters.' }
    $adapters = @($Device | Where-Object { $_.MacAddress -and $_.Connectable.Connected -eq $true })
    if ($adapters.Count -ne 1) { return $outcome }

    $backing = $adapters[0].Backing
    if (-not $backing) {
        $outcome.Action = 'Could not identify the network for the vCenter VM adapter. Verify the network in VCF import validation.'
        return $outcome
    }
    $portGroupId = [String]$backing.Port.PortgroupKey
    if (-not $portGroupId) {
        $outcome.Network = [String]$adapters[0].DeviceInfo.Summary
        if ($backing.Port.SwitchUuid) {
            $outcome.Action = 'The vCenter VM adapter has a distributed switch but no port group ID. Verify its network in VCF import validation.'
            return $outcome
        }
        $outcome.Status = 'Fail'
        $outcome.Action = 'Connect the vCenter VM to a distributed port group with the VM_MANAGEMENT traffic type. See Broadcom KB 420920.'
        return $outcome
    }

    $outcome.Network = $portGroupId
    $outcome.Action = 'SDDC Manager inventory did not confirm a traffic type for this port group. Verify the network in VCF import validation.'
    $switches = @(Invoke-VcfGetVdses -Server $Connection -ClusterId $Cluster.Id -ErrorAction Stop)
    $portGroups = @($switches | ForEach-Object { $_.PortGroups } | Where-Object { $null -ne $_ })
    $matchedGroups = @($portGroups | Where-Object Id -CEQ $portGroupId)
    if ($matchedGroups.Count -eq 1 -and $matchedGroups[0].TransportType) {
        $portGroup = $matchedGroups[0]
        $outcome.Network = "$($portGroup.Name) ($portGroupId, $($portGroup.TransportType))"
        if ($portGroup.TransportType -eq 'VM_MANAGEMENT') {
            $outcome.Status = 'Pass'
            $outcome.Action = 'SDDC Manager lists the connected port group as VM_MANAGEMENT.'
        } elseif ($portGroup.TransportType -eq 'MANAGEMENT') {
            $outcome.Action = 'SDDC Manager lists this port group as MANAGEMENT (host management). Run VCF import validation to check whether the VM can use it.'
        } else {
            $outcome.Status = 'Fail'
            $outcome.Action = 'Connect the vCenter VM to a distributed port group with the VM_MANAGEMENT traffic type. See Broadcom KB 420920.'
        }
    } elseif ($matchedGroups.Count -eq 0 -and @($portGroups | Where-Object TransportType -EQ 'VM_MANAGEMENT').Count -gt 0 -and
        @($portGroups | Where-Object { $_.Id -cnotmatch '^dvportgroup-\d+$' -or -not $_.TransportType }).Count -eq 0) {
        $outcome.Status = 'Fail'
        $outcome.Action = 'SDDC Manager does not list this port group for the destination cluster. Connect the vCenter VM to a distributed port group with the VM_MANAGEMENT traffic type. See Broadcom KB 420920.'
    }
    return $outcome
}
function Get-VcfUpgradePrecheckImportManagementPlacement {

    <#
        .SYNOPSIS
        Checks a non-colocated vCenter VM in the selected VCF destination.
        .DESCRIPTION
        Uses isolated sessions to read the destination management domain and hosting cluster.
        .PARAMETER Context
        Source vSphere scan context with optional destination SDDC Manager credentials.
        .PARAMETER Fqdn
        Source vCenter FQDN used to locate the appliance VM by its guest hostname.
        .EXAMPLE
        Get-VcfUpgradePrecheckImportManagementPlacement -Context $context -Fqdn 'source-vc.example.com'
        .NOTES
        A destination connection or inventory failure leaves placement unverified.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$Fqdn
    )

    $row = [PSCustomObject]@{
        Component = 'vCenter'; VM = $Fqdn; VCenter = 'Not found in candidate vCenter'
        Cluster = ''; Network = 'Unknown'; Status = 'Warning'
        Action = 'Enter the destination SDDC Manager hostname and credentials to check placement in the management domain.'
    }
    if (-not $Context.ImportSddcManagerFqdn -or -not $Context.ImportSddcManagerCredential) { return $row }

    $manager = $null
    $vcenter = $null
    $stage = 'connect to the destination SDDC Manager'
    try {
        $connectParams = @{
            Server = $Context.ImportSddcManagerFqdn; Credential = $Context.ImportSddcManagerCredential
            NotDefault = $true; IgnoreInvalidCertificate = ($Context.AllowInsecureTls -eq $true); ErrorAction = 'Stop'
        }
        $manager = Connect-VcfSddcManagerServer @connectParams
        if (@($manager).Count -ne 1 -or -not $manager) {
            throw [InvalidOperationException]::new('The destination SDDC Manager did not return one active session.')
        }
        $stage = 'identify the destination management domain and vCenter'
        $domainPage = Invoke-VcfGetDomains -Server $manager -Type MANAGEMENT -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage -AllowEmpty
        $domains = @($domainPage.Elements)
        if ($domains.Count -ne 1 -or -not $domains[0].Id -or -not $domains[0].Name) {
            $row.Action = "Could not $stage. Verify the destination SDDC Manager inventory."
            return $row
        }
        $domain = $domains[0]
        $servers = @($domain.VCenters | Where-Object Fqdn)
        if ($servers.Count -ne 1 -or $servers[0].Fqdn -ieq $Fqdn) {
            $row.Action = "Could not $stage. Verify the destination SDDC Manager inventory."
            return $row
        }
        $row.VCenter = $servers[0].Fqdn
        $stage = 'read the destination management vCenter credential'
        $credentialPage = Invoke-VcfGetCredentials -Server $manager -ResourceType PSC -AccountType SYSTEM -DomainName $domain.Name -ErrorAction Stop
        $credentials = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $credentialPage -MaximumRecords 1)
        if ($credentials.Count -ne 1 -or -not $credentials[0].Password) {
            $row.Action = "Could not $stage. Use an account that can read the Platform Services Controller (PSC) credential for the management domain."
            return $row
        }
        $credential = [PSCredential]::new($credentials[0].Username, (ConvertTo-SecureStringForCredential -PlainText $credentials[0].Password))
        $credentials = $null
        $credentialPage = $null
        $stage = 'connect to the destination management vCenter'
        $vcenter = Connect-VIServer -Server $row.VCenter -Credential $credential -NotDefault -ErrorAction Stop
        if (@($vcenter).Count -ne 1 -or -not $vcenter) {
            throw [InvalidOperationException]::new('The destination management vCenter did not return one active session.')
        }
        $stage = 'locate the vCenter appliance VM in the destination management vCenter'
        $normalizedFqdn = $Fqdn.TrimEnd('.')
        $guestNames = @($normalizedFqdn, "$normalizedFqdn.")
        $candidate = [PSCustomObject]@{ Count = 0; Reference = $null; Incomplete = $false }
        $coverage = @{}
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $vcenter -ForAppliancePlacement -Coverage $coverage -ErrorAction Stop |
            Where-Object {
                $guestMatches = $_.Guest.HostName -iin $guestNames
                if ($_.Config.Template -ne $true -and ('guest.hostName' -in $_.MissingPaths -or ($guestMatches -and 'config.template' -in $_.MissingPaths))) {
                    $candidate.Incomplete = $true
                }
                $_.Config.Template -eq $false -and $guestMatches
            } |
            Select-Object -First 2 | ForEach-Object {
                $candidate.Count++
                $candidate.Reference = $_.MoRef
            }
        if ($candidate.Count -lt 2 -and ($candidate.Incomplete -or $coverage.PageError)) {
            $row.Action = 'Skipped destination port group verification because the VM inventory was incomplete and a unique match could not be verified. Check inventory permissions in the destination management vCenter.'
            return $row
        }
        if ($candidate.Count -eq 0) {
            $row.Action = 'Skipped destination port group verification because no VM matched the source vCenter guest hostname. Check the VM hostname and VMware Tools status.'
            return $row
        }
        if ($candidate.Count -gt 1) {
            $row.Action = 'Skipped destination port group verification because multiple VMs matched the source vCenter guest hostname. Resolve the duplicate matches.'
            return $row
        }
        $vm = Get-View -Server $vcenter -Id $candidate.Reference -Property Name, Runtime.Host, Config.Hardware.Device -ErrorAction Stop
        if ($null -eq $vm -or -not $vm.Runtime.Host) {
            $row.Action = 'Skipped destination port group verification because the inventory did not identify the vCenter VM host. Check the VM host in the destination vCenter.'
            return $row
        }
        $row.VM = $vm.Name
        $stage = 'verify the VM hosting cluster in the destination management domain'
        $vmHost = Get-View -Server $vcenter -Id $vm.Runtime.Host -Property Parent -ErrorAction Stop
        $clusterRef = $vmHost.Parent
        if ($clusterRef.Type -ne 'ClusterComputeResource' -or -not $clusterRef.Value) {
            $row.Action = "Could not $stage. Verify that the VM runs in a management-domain cluster."
            return $row
        }
        $clusterPage = Invoke-VcfGetClusters -Server $manager -DomainId $domain.Id -ManagedObjectReferenceId $clusterRef.Value -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $clusterPage -AllowEmpty
        $clusters = @($clusterPage.Elements | Where-Object { $_.ManagedObjectReferenceId -ceq $clusterRef.Value -and $_.Id })
        if ($clusters.Count -ne 1) {
            $row.Action = "Could not $stage. Confirm that the destination SDDC Manager lists the cluster."
            return $row
        }
        $row.Cluster = $clusters[0].Name
        $stage = 'read the destination cluster port group inventory'
        $devices = @($vm.Config.Hardware.Device | Where-Object { $_ })
        $network = Get-VcfUpgradePrecheckImportManagementNetwork -Connection $manager -Cluster $clusters[0] -Device $devices
        $row.Network = $network.Network
        $row.Status = $network.Status
        $row.Action = $network.Action
    } catch {
        $row.Action = "Could not $stage. Verify destination connectivity, credentials, and inventory access."
    } finally {
        if ($vcenter) {
            try { Disconnect-VIServer -Server $vcenter -Confirm:$false -ErrorAction Stop }
            catch { Write-LogMessage -Type DEBUG -Message 'Could not close the destination management vCenter session.' }
        }
        if ($manager) {
            try { Disconnect-VcfSddcManagerServer -Server $manager -Force -ErrorAction Stop }
            catch { Write-LogMessage -Type DEBUG -Message 'Could not close the destination SDDC Manager session.' }
        }
    }
    return $row
}
function Test-VcfVcenterAdoptionAppliancePlacement {

    <#
        .SYNOPSIS
        Checks appliance placement for the selected Converge or Import path.
        .DESCRIPTION
        Converge requires the candidate vCenter VM in its own inventory. Import permits the
        vCenter and NSX Manager VMs in either the candidate or VCF management vCenter.
        For Import, use destination SDDC Manager credentials to verify the source vCenter VM port group in the destination management domain.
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
        $networkLookup = $null
        $rowsCaption = ''
        $rows = [System.Collections.Generic.List[Object]]::new()
        $vcenterMatches = @(Get-VcfUpgradePrecheckAdoptionVmMatch -Inventory $inventory -Fqdn $vcenterFqdn)
        if ($vcenterMatches.Count -eq 1) {
            $networkLookup = Get-VcfUpgradePrecheckAdoptionNetworkLookup -Server $vcenterFqdn
            $rows.Add((New-VcfUpgradePrecheckAdoptionPlacementRow -VM $vcenterMatches[0] -Server $vcenterFqdn -Component 'vCenter' -NetworkLookup $networkLookup))
            if ($path -eq 'Import') {
                $rowsCaption = 'Skipped destination port group verification because the source vCenter manages its own appliance VM.'
            }
        } elseif ($vcenterMatches.Count -eq 0 -and $path -eq 'Import') {
            $rows.Add((Get-VcfUpgradePrecheckImportManagementPlacement -Context $Context -Fqdn $vcenterFqdn))
        } else {
            $action = if ($vcenterMatches.Count -gt 1) { 'Resolve the ambiguous vCenter VM identity.' } else {
                'Place the vCenter VM on a host that this vCenter manages before you converge.'
            }
            $rows.Add([PSCustomObject]@{
                Component = 'vCenter'; VM = $vcenterFqdn; VCenter = 'Not found in candidate vCenter'
                Cluster = ''; Network = 'Unknown'; Status = 'Fail'; Action = $action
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
                    if ($null -eq $networkLookup) {
                        $networkLookup = Get-VcfUpgradePrecheckAdoptionNetworkLookup -Server $vcenterFqdn
                    }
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
            -Rows $rows.ToArray() -RowsCaption $rowsCaption -StartedAt $startedAt -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -DisplayName $DisplayName `
            -Detail 'Could not verify appliance placement.' -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }
}
#endregion
