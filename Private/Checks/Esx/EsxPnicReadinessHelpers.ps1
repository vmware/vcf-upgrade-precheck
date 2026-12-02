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
#region Distributed physical uplink readiness
function Get-VcfUpgradePrecheckDvsPnicInventory {
    <#
        .SYNOPSIS
        Reads vDS host pNIC assignments once through the owning vCenter.
        .DESCRIPTION
        Projects scalar assignments for the shared host workers. Partial or ambiguous
        inventory retains known assignments and cannot establish a clean result.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckDvsPnicInventory -Server 'vc.example.com'
        .NOTES
        Uses one bulk read per invocation and never caches evidence across scans.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $assignments = [Collections.Generic.List[Object]]::new()
    $byHost = [Collections.Generic.Dictionary[String,Collections.Generic.List[Object]]]::new([StringComparer]::Ordinal)
    $snapshot = [PSCustomObject]@{ Server = $Server; Complete = $false; Assignments = $assignments; AssignmentsByHost = $byHost }
    try { $switches = @(Get-View -ViewType DistributedVirtualSwitch -Server $Server -Property Name,Uuid,Config.Host -ErrorAction Stop) }
    catch { return $snapshot }
    $snapshot.Complete = $true
    $switchIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $members = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $devices = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($switch in $switches) {
        $uuid = [String]$switch.Uuid
        if (-not $uuid -or -not $switchIds.Add($uuid) -or $null -eq $switch.Config) { $snapshot.Complete = $false; continue }
        foreach ($member in @($switch.Config.Host | Where-Object { $null -ne $_ })) {
            $config = $member.Config
            $hostId = [String]$config.Host.Value
            if ($config.Host.Type -ne 'HostSystem' -or -not $hostId -or -not $members.Add("$uuid/$hostId")) { $snapshot.Complete = $false; continue }
            if ($null -eq $config.Backing) { continue }
            if ($null -eq $config.Backing.PSObject.Properties['PnicSpec']) { $snapshot.Complete = $false; continue }
            foreach ($spec in @($config.Backing.PnicSpec | Where-Object { $null -ne $_ })) {
                $device = [String]$spec.PnicDevice
                if (-not $device -or -not $devices.Add("$uuid/$hostId/$device")) { $snapshot.Complete = $false; continue }
                $assignment = [PSCustomObject]@{
                    HostId = $hostId; Device = $device; SwitchUuid = $uuid; Switch = [String]$switch.Name
                    PortGroup = [String]$spec.UplinkPortgroupKey
                }
                $assignments.Add($assignment)
                if (-not $byHost.ContainsKey($hostId)) { $byHost[$hostId] = [Collections.Generic.List[Object]]::new() }
                $byHost[$hostId].Add($assignment)
            }
        }
    }
    return $snapshot
}
function Get-VcfUpgradePrecheckDvsPnicHostRow {
    <#
        .SYNOPSIS
        Checks physical switch assignments and reports vDS uplink connectivity.
        .DESCRIPTION
        Standard-switch assignments fail. Disconnected vDS uplinks are informational;
        missing or ambiguous evidence reports Fail. Single connected uplinks are logged.
        .PARAMETER Inventory
        Fresh scalar vDS assignment snapshot.
        .PARAMETER Network
        Current HostSystem.Config.Network evidence.
        .PARAMETER RequirePhysicalLink
        Fails an assigned vDS uplink with no physical link during VCF upgrade readiness.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VMHost
        Current host inventory identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckDvsPnicHostRow -Inventory $inventory -Network $network -Server 'vc.example.com' -VMHost $hostObject
        .NOTES
        Does not evaluate unused NICs or change physical/distributed network configuration.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [PSObject]$Network,
        [Parameter()] [Switch]$RequirePhysicalLink,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $rows = [Collections.Generic.List[Object]]::new()
    $hostId = [String]$VMHost.Id -replace '^HostSystem-', ''
    $hasIdentity = $VMHost.Id -cmatch '^HostSystem-.+' -and $Inventory.Server -ieq $Server
    $complete = $null -ne $Inventory -and $Inventory.Complete -eq $true -and $hasIdentity
    $hasPnics = $null -ne $Network.PSObject.Properties['Pnic']
    $selected = @()
    if ($hasIdentity) {
        if ($null -ne $Inventory.AssignmentsByHost) {
            if ($Inventory.AssignmentsByHost.ContainsKey($hostId)) { $selected = @($Inventory.AssignmentsByHost[$hostId].ToArray()) }
        } else { $selected = @($Inventory.Assignments | Where-Object { $_.HostId -ceq $hostId }) }
    }
    $linkRemediation = 'Check the cable and physical switch port, restore the link, and rerun the check. [Troubleshoot a down uplink](https://knowledge.broadcom.com/external/article/324540).'
    $inventoryRemediation = 'Confirm vCenter can read this host''s network inventory, then rerun the check.'
    foreach ($assignment in $selected) {
        $matchedItem = @($Network.Pnic | Where-Object { $_.Device -ceq $assignment.Device })
        $status = 'Fail'; $detail = 'vCenter did not return link status for this NIC, or the host lists it more than once.'; $remediation = $inventoryRemediation
        if ($matchedItem.Count -eq 1 -and $null -ne $matchedItem[0].PSObject.Properties['LinkSpeed']) {
            if ($null -eq $matchedItem[0].LinkSpeed) {
                $status = 'Informational'
                $detail = 'This vDS uplink has no physical link.'
                if ($RequirePhysicalLink) {
                    $status = 'Fail'
                    $detail += ' VCF upgrade readiness requires a physical link on every assigned vDS uplink.'
                }
                $remediation = $linkRemediation
            }
            else { $status = 'Pass'; $detail = 'This NIC is assigned to the vDS and has a link. Link speed is not assessed.'; $remediation = '' }
        }
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Interface $assignment.Device -Traffic 'vDS physical uplink' -Verdict @{
            Status = $status; SwitchType = 'vDS'; Switch = $assignment.Switch
            PortGroup = $assignment.PortGroup; Detail = $detail; Remediation = $remediation
        }))
    }
    foreach ($group in @($selected | Group-Object SwitchUuid)) {
        $connected = @($group.Group | Where-Object {
            $device = $_.Device
            $matchedNics = @($Network.Pnic | Where-Object { $_.Device -ceq $device })
            $matchedNics.Count -eq 1 -and $null -ne $matchedNics[0].LinkSpeed
        })
        if ($connected.Count -eq 1) {
            Write-LogMessage -Type INFO -Message "Host '$($VMHost.Name)' has only one physically connected NIC ($($connected[0].Device)) on vDS '$($group.Group[0].Switch)' ($($group.Name)); physical uplink redundancy is unavailable."
        }
    }
    foreach ($standardSwitch in @($Network.Vswitch | Where-Object { $null -ne $_ })) {
        foreach ($reference in @($standardSwitch.Pnic | Select-Object -Unique)) {
            $nic = @($Network.Pnic | Where-Object { $_.Key -ceq $reference -or $_.Device -ceq $reference })
            $device = [String]$reference
            if ($nic.Count -eq 1) { $device = [String]$nic[0].Device }
            $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Interface $device -Traffic 'Standard switch physical uplink' -Verdict @{
                Status = 'Fail'; SwitchType = 'VSS'; Switch = $standardSwitch.Name
                Detail = 'This physical NIC is assigned to a standard switch. VCF 9 requires a vDS.'
            }))
        }
    }
    if (-not $complete -or -not $hasPnics) {
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Traffic 'vDS physical uplink' -Verdict @{
            Status = 'Fail'; Detail = 'vCenter did not return complete vDS, host, or NIC data. Results for the NICs listed above still apply.'; Remediation = $inventoryRemediation
        }))
    } elseif ($rows.Count -eq 0) {
        $rows.Add((New-VcfUpgradePrecheckDistributedNetworkRow -HostName $VMHost.Name -Kind 'ESX host pNIC' -Traffic 'vDS physical uplink' -Verdict @{
            Status = 'Pass'; Detail = 'No NICs on this host are assigned to a vDS or standard switch. Unassigned NICs are not checked.'
        }))
    }
    return $rows.ToArray()
}
#endregion
