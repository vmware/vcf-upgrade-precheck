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
#region Workload domain vCenter hosting cluster folder
function Get-VcfUpgradePrecheckComputeFolderInventory {
    <#
        .SYNOPSIS
        Indexes folder ancestry and the built-in compute folder of each datacenter.
        .DESCRIPTION
        Reads two inventory views on the vCenter hosting the appliance.
        .PARAMETER Server
        Connected hosting vCenter.
        .OUTPUTS
        [PSCustomObject] Folder and datacenter indexes.
        .EXAMPLE
        Get-VcfUpgradePrecheckComputeFolderInventory -Server 'vc.example.com'
        .NOTES
        Managed object references are scoped to the hosting vCenter.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$Server
    )

    $datacenters = @{}
    foreach ($datacenter in @(Get-View -Server $Server -ViewType ([VMware.Vim.Datacenter]) -Property Name, HostFolder -ErrorAction Stop)) {
        $id = [String]$datacenter.HostFolder.Value
        if (-not $id -or $datacenter.HostFolder.Type -ne 'Folder' -or -not $datacenter.Name -or $datacenters.ContainsKey($id)) {
            throw [IO.InvalidDataException]::new('vCenter returned an incomplete or ambiguous datacenter compute folder.')
        }
        $datacenters[$id] = [String]$datacenter.Name
    }
    $folders = @{}
    foreach ($folder in @(Get-View -Server $Server -ViewType ([VMware.Vim.Folder]) -Property Name, Parent -ErrorAction Stop)) {
        $id = [String]$folder.MoRef.Value
        if (-not $id -or $folders.ContainsKey($id)) {
            throw [IO.InvalidDataException]::new('vCenter returned an incomplete or duplicate folder identity.')
        }
        $folders[$id] = @{ Name = [String]$folder.Name; Parent = $folder.Parent }
    }
    return [PSCustomObject]@{ Datacenters = $datacenters; Folders = $folders }
}
function Get-VcfUpgradePrecheckClusterFolderEvidence {
    <#
        .SYNOPSIS
        Resolves the cluster path relative to the datacenter's built-in compute folder.
        .DESCRIPTION
        A direct child of the built-in compute folder has no custom folder in its path.
        .PARAMETER Cluster
        The hosting cluster view.
        .PARAMETER Inventory
        Folder and datacenter indexes from the same vCenter.
        .OUTPUTS
        [PSCustomObject] Inventory path and custom folder verdict.
        .EXAMPLE
        Get-VcfUpgradePrecheckClusterFolderEvidence -Cluster $cluster -Inventory $inventory
        .NOTES
        Incomplete or cyclic ancestry cannot establish a verdict.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Cluster,
        [Parameter(Mandatory)] [PSObject]$Inventory
    )

    $names = [Collections.Generic.List[String]]::new()
    $names.Add([String]$Cluster.Name)
    $visited = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $parent = $Cluster.Parent
    while ($parent.Type -eq 'Folder' -and $parent.Value -and $visited.Add($parent.Value)) {
        if ($Inventory.Datacenters.ContainsKey($parent.Value)) {
            $insideFolder = $names.Count -gt 1
            $names.Add($Inventory.Datacenters[$parent.Value])
            $names.Reverse()
            return [PSCustomObject]@{ Path = $names -join ' / '; InCustomFolder = $insideFolder }
        }
        $folder = $Inventory.Folders[$parent.Value]
        if (-not $folder.Name) { break }
        $names.Add($folder.Name)
        $parent = $folder.Parent
    }
    throw [IO.InvalidDataException]::new('Could not trace the hosting cluster to the datacenter compute folder.')
}
function Test-VcfVcenterWorkloadDomainClusterFolder {
    <#
        .SYNOPSIS
        Detects the nested compute cluster condition in Broadcom KB 446163.
        .DESCRIPTION
        Checks registered workload-domain vCenter VMs on SDDC Manager 9.1.0.
        Searches the vCenter inventories known to the same SDDC Manager for the hosting VM.
        .PARAMETER Context
        The owning SDDC Manager context, including the selected workload domains.
        .OUTPUTS
        [PSObject[]] Per-domain check results.
        .EXAMPLE
        Test-VcfVcenterWorkloadDomainClusterFolder -Context $context
        .NOTES
        Reads inventory through vCenter and reports the path for each confirmed hosting cluster.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_workload_domain_cluster_folder'
    try {
        $version = Get-VcfUpgradePrecheckVcfVersion -Context $Context
        if ($version -notmatch '^\d+\.\d+\.\d+(?:\.\d+){0,2}(?:-\d+)?$') {
            throw [IO.InvalidDataException]::new('Could not verify the SDDC Manager release.')
        }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -Detail 'Unverified. Check the SDDC Manager connection and confirm its installed release.' -StartedAt $startedAt -CompletedAt (Get-Date)
    }

    $applianceInventory = @{}
    $computeInventory = @{}
    $domainTypes = @{}
    $targets = @()
    $inventoryReadFailed = $false
    $isAffected = $version -match '^9\.1\.0(?:[.-]|$)'
    try {
        $servers = @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context)
        $targets = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        if ($targets.Count -eq 0) { throw [IO.InvalidDataException]::new('No vCenters match the selected domains.') }
        if ($isAffected) {
            foreach ($target in $targets) {
                $domainTypes[$target] = Get-VcfUpgradePrecheckVCenterDomainType -Context $Context -Fqdn $target
            }
        }
        if ($domainTypes.Values -contains 'VI') {
            foreach ($server in $servers) {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server -Quiet
                $applianceInventory[$server] = Get-VcfUpgradePrecheckVcenterPlacementInventory -Server $server
            }
        }
    } catch {
        $inventoryReadFailed = $true
        Write-LogMessage -Type DEBUG -Message 'Could not read workload-domain vCenter placement inventory.'
        if (-not $targets) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -Detail 'Unverified. Could not read the selected domain inventory from SDDC Manager.' -StartedAt $startedAt -CompletedAt (Get-Date)
        }
    }
    $outcomes = foreach ($target in $targets) {
        $outcome = [PSCustomObject]@{ VCenterFqdn = $target; Status = 'Skipped'; SkipReasonTag = ''; Detail = ''; Rows = @() }
        if (-not $isAffected) {
            $outcome.SkipReasonTag = 'Outside affected release'
            $outcome.Detail = "This issue affects SDDC Manager 9.1.0. The installed release is $version."
        } elseif ($domainTypes[$target] -ne 'VI') {
            if ($domainTypes[$target] -ne 'MANAGEMENT') {
                $outcome.Status = 'Warning'
                $outcome.Detail = 'Unverified. Could not confirm the workload-domain inventory.'
            } else {
                $outcome.SkipReasonTag = 'Workload domains only'
                $outcome.Detail = 'This check applies to workload-domain vCenter appliances.'
            }
        } else {
            try {
                if ($inventoryReadFailed) { throw [IO.InvalidDataException]::new('Hosting vCenter inventory is incomplete.') }
                $appliance = Get-VcfUpgradePrecheckVcenterPlacementAppliance -Context $Context -InventoryCache $applianceInventory -Servers $servers -VCenterFqdn $target
                $cluster = $appliance.VM.VMHost.Parent.ExtensionData
                if ($cluster.MoRef.Type -ne 'ClusterComputeResource' -or -not $cluster.Name) {
                    throw [IO.InvalidDataException]::new('Could not verify the appliance hosting cluster.')
                }
                if (-not $computeInventory.ContainsKey($appliance.Server)) {
                    $computeInventory[$appliance.Server] = $null
                    $computeInventory[$appliance.Server] = Get-VcfUpgradePrecheckComputeFolderInventory -Server $appliance.Server
                }
                $evidence = Get-VcfUpgradePrecheckClusterFolderEvidence -Cluster $cluster -Inventory $computeInventory[$appliance.Server]
                $outcome.Status = 'Pass'
                $outcome.Detail = 'The hosting cluster is directly under the datacenter.'
                if ($evidence.InCustomFolder) {
                    $outcome.Status = 'Fail'
                    $outcome.Detail = 'The hosting cluster is in a custom folder. Workload-domain import or inventory sync can fail on SDDC Manager 9.1.0.'
                }
                $outcome.Rows = @([PSCustomObject]@{
                    'Hosting vCenter' = $appliance.Server; 'Cluster inventory path' = $evidence.Path; 'SDDC Manager release' = $version; Status = $outcome.Status
                })
            } catch {
                $outcome.Status = 'Warning'
                $outcome.Detail = 'Unverified. Confirm the vCenter VM identity and the inventory path of its hosting cluster.'
                Write-LogMessage -Type DEBUG -Message "Could not verify the hosting cluster folder for $target ($($_.Exception.GetType().Name))."
            }
        }
        $outcome
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $checkId -StartedAt $startedAt
}
#endregion Workload domain vCenter hosting cluster folder
