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
#region Physical uplink redundancy
function Get-VcfUpgradePrecheckUplinkRedundancyRow {
    <#
        .SYNOPSIS
        Evaluates assigned distributed-switch physical links.
        .DESCRIPTION
        Warns on disconnected assigned NICs and fewer than two connected NICs per host/vDS.
        Missing link evidence warns. Unused NICs and standard switches are excluded.
        .PARAMETER Inventory
        Owning-vCenter scalar assignment inventory.
        .PARAMETER Network
        Host network inventory.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Host identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckUplinkRedundancyRow -Inventory $inventory -Network $network -Server 'vc.example.com' -VMHost $vmHost
        .NOTES
        Does not prove teaming policy, physical switch diversity, or end-to-end failover.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [PSObject]$Network,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $rows = [Collections.Generic.List[Object]]::new()
    $hasIdentity = $VMHost.Id -cmatch '^HostSystem-.+' -and $Inventory.Server -ieq $Server
    $hostId = [String]$VMHost.Id -replace '^HostSystem-', ''
    $selected = @()
    if ($hasIdentity) {
        if ($null -ne $Inventory.AssignmentsByHost) {
            if ($Inventory.AssignmentsByHost.ContainsKey($hostId)) { $selected = @($Inventory.AssignmentsByHost[$hostId].ToArray()) }
        } else { $selected = @($Inventory.Assignments | Where-Object { $_.HostId -ceq $hostId }) }
    }
    $pnics = @{}
    foreach ($nic in @($Network.Pnic)) {
        if ($null -ne $nic -and $nic.Device) { $pnics[$nic.Device] = @($pnics[$nic.Device]) + @($nic) }
    }
    $repair = 'Restore the cable, transceiver, or physical switch port and verify the intended uplink configuration.'
    foreach ($group in @($selected | Group-Object SwitchUuid)) {
        $connected = 0
        $verified = $Inventory.Complete -eq $true
        foreach ($assignment in $group.Group) {
            $matchedItems = @($pnics[$assignment.Device] | Where-Object { $null -ne $_ })
            $status = 'Warning'; $detail = 'Physical link state could not be verified from vCenter inventory.'
            $remediation = 'Restore complete host NIC inventory in vCenter and rerun the check.'
            if ($matchedItems.Count -eq 1 -and $null -ne $matchedItems[0].PSObject.Properties['LinkSpeed']) {
                $status = 'Warning'; $detail = 'Assigned vDS uplink has no physical link, reducing available network redundancy.'; $remediation = $repair
                if ($null -ne $matchedItems[0].LinkSpeed) {
                    $status = 'Pass'; $detail = 'Assigned vDS uplink has a physical link.'; $remediation = ''; $connected++
                }
            } else { $verified = $false }
            $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Interface $assignment.Device -Traffic 'vDS physical uplink' -Verdict @{
                Status = $status; SwitchType = 'vDS'; Switch = $assignment.Switch; PortGroup = $assignment.PortGroup; Detail = $detail; Remediation = $remediation
            }))
        }
        if ($verified -and $connected -lt 2) {
            $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Traffic 'Physical uplink redundancy' -Verdict @{
                Status = 'Warning'; SwitchType = 'vDS'; Switch = $group.Group[0].Switch
                Detail = "Only $connected physically connected uplinks are assigned to this host on this vDS. At least two are needed for physical uplink redundancy."
                Remediation = 'Provide at least two physically connected uplinks and verify active/standby teaming and physical path diversity for VMkernel networks.'
            }))
        }
    }
    if (-not $hasIdentity -or $Inventory.Complete -ne $true -or $null -eq $Network.PSObject.Properties['Pnic']) {
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'Collection' -Traffic 'Inventory' -Verdict @{
            Status = 'Warning'; Detail = 'Complete owning-vCenter switch and host NIC inventory could not be verified. Available NIC findings still apply.'
        }))
    } elseif ($rows.Count -eq 0) {
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Traffic 'vDS physical uplink' -Verdict @{
            Status = 'Skipped'; Detail = 'No physical NICs on this host are assigned to a vDS. Unassigned NICs are excluded.'
        }))
    }
    foreach ($row in $rows) { $row.Cluster = [String]$VMHost.Parent.Name }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckUplinkRedundancyHostRow {
    <#
        .SYNOPSIS
        Collects physical link evidence for one host in the shared worker pool.
        .DESCRIPTION
        Performs one host network read and keeps unavailable hosts as Skipped. Missing inventory and known access failures warn.
        .PARAMETER Context
        Shared run context.
        .PARAMETER Inventory
        Fresh vCenter assignment inventory.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER WorkItem
        Indexed host target.
        .EXAMPLE
        Get-VcfUpgradePrecheckUplinkRedundancyHostRow -Context $context -Inventory $inventory -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Reads network configuration without changing it.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $vmHost = $WorkItem.VMHost
    $rows = @()
    if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $vmHost)) {
        $rows = @(New-VcfUpgradePrecheckDistributedNetworkRow -HostName $vmHost.Name -Kind 'Collection' -Traffic 'Inventory' -Verdict @{
            Status = 'Skipped'; Detail = (Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server $Server -VMHost $vmHost)
        })
    } else {
        try {
            $view = Get-View -Id $vmHost.Id -Server $Server -Property Config.Network -ErrorAction Stop
        } catch {
            if (-not (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) { throw }
            $view = $null
        }
        if ($null -eq $view.Config.Network) {
            $rows = @(New-VcfUpgradePrecheckDistributedNetworkRow -HostName $vmHost.Name -Kind 'Collection' -Traffic 'Inventory' -Verdict @{
                Status = 'Warning'; Detail = 'Physical uplink connectivity could not be verified. Restore host network inventory access in vCenter and rerun the check.'
            })
        } else {
            $rows = @(Get-VcfUpgradePrecheckUplinkRedundancyRow -Inventory $Inventory -Network $view.Config.Network -Server $Server -VMHost $vmHost)
        }
    }
    foreach ($row in $rows) { $row.Cluster = [String]$vmHost.Parent.Name }
    return [PSCustomObject]@{ Index = $WorkItem.Index; Rows = $rows }
}
function Get-VcfUpgradePrecheckUplinkRedundancyOutcome {
    <#
        .SYNOPSIS
        Assesses physical uplink redundancy for one selected vCenter.
        .DESCRIPTION
        Shares one bulk vDS assignment read across bounded host workers and verifies worker coverage.
        .PARAMETER Context
        Current selected-domain context.
        .PARAMETER MaxConcurrentHosts
        Shared host concurrency limit.
        .PARAMETER Server
        Selected owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckUplinkRedundancyOutcome -Context $context -MaxConcurrentHosts 10 -Server 'vc.example.com'
        .NOTES
        No witness VM identity or VMkernel service-manager queries are required.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Server
    $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $Server)
    if ($hosts.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Warning'; Detail = 'No ESX hosts were visible. Verify vCenter inventory access, then rerun the check.'; Rows = @() }
    }
    $inventory = Get-VcfUpgradePrecheckDvsPnicInventory -Server $Server
    $items = @(for ($index = 0; $index -lt $hosts.Count; $index++) { [PSCustomObject]@{ Index = $index; VMHost = $hosts[$index] } })
    $results = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $Server -WorkItem $items -CommandName 'Get-VcfUpgradePrecheckUplinkRedundancyHostRow' -CommandParameters @{ Context = $Context; Inventory = $inventory; Server = $Server } -MaxConcurrentHosts $MaxConcurrentHosts)
    $byIndex = @{}
    foreach ($result in $results) { $byIndex[$result.Index] = @($byIndex[$result.Index]) + @($result) }
    $rows = @(foreach ($item in $items) {
        $matchedItems = @($byIndex[$item.Index] | Where-Object { $null -ne $_ })
        if ($matchedItems.Count -eq 1 -and @($matchedItems[0].Rows).Count -gt 0) { $matchedItems[0].Rows }
        else {
            New-VcfUpgradePrecheckDistributedNetworkRow -HostName $item.VMHost.Name -Kind 'Collection' -Traffic 'Worker coverage' -Verdict @{
                Status = 'Error'; Detail = 'This host returned missing or duplicate worker evidence. Rerun the check.'
            }
        }
    })
    $status = 'Pass'
    if ('Error' -in $rows.Status) { $status = 'Error' }
    elseif ('Warning' -in $rows.Status) { $status = 'Warning' }
    elseif (@($rows | Where-Object Status -NE 'Skipped').Count -eq 0) { $status = 'Skipped' }
    return [PSCustomObject]@{ Status = $status; Rows = @($rows | Sort-Object Cluster,Host,Switch,Interface) }
}
function Test-VcfEsxUplinkRedundancy {
    <#
        .SYNOPSIS
        Reports non-blocking physical uplink redundancy findings.
        .DESCRIPTION
        Checks all physical NICs assigned to a vDS, including switches carrying VMkernel networks.
        Disconnected uplinks and fewer than two connected uplinks warn; unknown inventory errors.
        .PARAMETER Context
        Current environment and selected-domain context.
        .PARAMETER DisplayName
        Optional display name override.
        .PARAMETER MaxConcurrentHosts
        Shared host concurrency, from 1 through 50.
        .EXAMPLE
        Test-VcfEsxUplinkRedundancy -Context $context
        .NOTES
        Physical connectivity alone does not establish working VMkernel failover.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName,
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'esx_uplink_redundancy' -Area ESX -DisplayName $DisplayName -Body {
        Param($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckUplinkRedundancyOutcome -Context $Context -MaxConcurrentHosts $MaxConcurrentHosts -Server $VCenterFqdn
    }
}
#endregion
