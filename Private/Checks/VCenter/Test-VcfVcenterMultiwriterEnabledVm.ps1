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
function Get-VcfUpgradePrecheckMultiwriterInventoryView {

    <#
        .SYNOPSIS
        Reads the VM disk properties needed for multiwriter evidence.
        .DESCRIPTION
        Selects VM hardware devices on the explicit vCenter.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [Object[]] vSphere views with explicitly selected properties.
        .EXAMPLE
        Get-VcfUpgradePrecheckMultiwriterInventoryView -Server $server
        .NOTES
        Returned SDK views remain internal to evidence collection.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    Get-View -Server $Server -ViewType VirtualMachine -Property 'Config.Hardware.Device' -ErrorAction Stop
}
function ConvertTo-VcfUpgradePrecheckMultiwriterViewEvidence {
    <#
        .SYNOPSIS
        Projects a VM hardware view into disk counts and shared-disk labels.
        .DESCRIPTION
        Retains no SDK devices or backing graphs. A missing device collection remains distinct
        from a successful empty collection so callers preserve per-VM fallback behavior.
        .PARAMETER View
        One vSphere VM view with Config.Hardware.Device.
        .OUTPUTS
        [PSCustomObject] Hardware availability, disk-sharing evidence, and coverage.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckMultiwriterViewEvidence -View $view
        .NOTES
        Only VirtualDisk devices contribute to the count or sharing evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$View
    )

    $sharedDisks = [Collections.Generic.List[String]]::new()
    $diskCount = 0
    $incomplete = $false
    foreach ($disk in $View.Config.Hardware.Device) {
        if ($null -eq $disk) { $incomplete = $true; continue }
        if ($disk -isnot [VMware.Vim.VirtualDisk]) { continue }
        $diskCount++
        if ($null -eq $disk.Backing) { $incomplete = $true; continue }
        if ($disk.Backing.Sharing -eq 'sharingMultiWriter') { $sharedDisks.Add($disk.DeviceInfo.Label) }
    }
    return [PSCustomObject]@{
        HasHardware = $null -ne $View.Config.Hardware.Device
        DiskCount = $diskCount
        SharedDisks = $sharedDisks.ToArray()
        Incomplete = $incomplete
    }
}
function Get-VcfUpgradePrecheckMultiwriterFallbackDiskEvidence {

    <#
        .SYNOPSIS
        Reads disks for a VM missing from the bulk view and tolerates deletion.
        .DESCRIPTION
        Preserves the existing PowerCLI disk reader and propagates failures other than VM deletion.
        .PARAMETER VM
        VM object from the run's inventory.
        .OUTPUTS
        [PSCustomObject] Disk count and at most one row listing the VM's multiwriter disks.
        .EXAMPLE
        Get-VcfUpgradePrecheckMultiwriterFallbackDiskEvidence -VM $vm
        .NOTES
        A successful empty read remains distinct from a failed lookup.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$VM
    )

    $disks = @()
    try {
        $disks = @(Get-VcfUpgradePrecheckHardDiskInventoryForVM -VM $VM)
    } catch {
        if ($_.Exception.Message -notmatch "The object 'vim\.VirtualMachine:[^']+' has already been deleted or has not been completely created") { throw }
    }
    $shared = @($disks | Where-Object { $_.ExtensionData.Backing.Sharing -eq 'sharingMultiWriter' })
    $rows = @()
    if ($shared.Count -gt 0) {
        $rows = @([PSCustomObject]@{ VMName = $shared[0].Parent.Name; SharedDisks = (@($shared | ForEach-Object { $_.Name }) -join ', ') })
    }
    $incomplete = $disks.Where({ $null -eq $_.ExtensionData.Backing }, 'First').Count -gt 0
    return [PSCustomObject]@{ DiskCount = $disks.Count; Rows = $rows; Incomplete = $incomplete }
}
function Get-VcfUpgradePrecheckMultiwriterDiskEvidence {

    <#
        .SYNOPSIS
        Collects disk-sharing evidence with one bulk VM hardware read.
        .DESCRIPTION
        Keeps the run inventory's VM membership and order. Missing or incomplete views use
        the existing per-VM reader, preserving deletion tolerance and visible lookup failures.
        Projects each hardware view immediately rather than retaining every SDK device graph.
        .PARAMETER Context
        Run context providing the stable VM inventory.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] Disk count, findings, and collection coverage.
        .EXAMPLE
        Get-VcfUpgradePrecheckMultiwriterDiskEvidence -Context $context -Server $server
        .NOTES
        Hardware is read fresh; only run inventory membership is reused.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $vms = @(Get-VcfUpgradePrecheckVMInventory -Context $Context -Server $Server)
    $rows = [System.Collections.Generic.List[Object]]::new()
    $diskCount = 0
    $incomplete = $false
    $collectionError = ''
    if ($vms.Count -eq 0) { return [PSCustomObject]@{ VmCount = 0; DiskCount = 0; Rows = @(); Incomplete = $false; CollectionError = '' } }
    $viewsById = @{}
    try {
        Get-VcfUpgradePrecheckMultiwriterInventoryView -Server $Server | ForEach-Object {
            if (-not [String]::IsNullOrEmpty($_.MoRef.Value)) {
                $id = "VirtualMachine-$($_.MoRef.Value)"
                $view = ConvertTo-VcfUpgradePrecheckMultiwriterViewEvidence -View $_
                if ($viewsById.ContainsKey($id)) {
                    $previous = $viewsById[$id]
                    $view.SharedDisks = @($previous.SharedDisks + $view.SharedDisks | Select-Object -Unique)
                    $view.DiskCount = [Math]::Max($previous.DiskCount, $view.DiskCount)
                    $view.HasHardware = $previous.HasHardware -or $view.HasHardware
                    $view.Incomplete = $true
                }
                $viewsById[$id] = $view
            }
        }
    } catch {
        $collectionError = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        $incomplete = $true
    }
    $seenVm = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($vm in $vms) {
        $view = $null
        if (-not [String]::IsNullOrEmpty($vm.Id)) {
            if (-not $seenVm.Add($vm.Id)) { $incomplete = $true; continue }
            $view = $viewsById[$vm.Id]
        }
        $incomplete = $incomplete -or $view.Incomplete
        if ($null -eq $view -or -not $view.HasHardware) {
            if ($collectionError) { continue }
            try {
                $fallback = Get-VcfUpgradePrecheckMultiwriterFallbackDiskEvidence -VM $vm
                $diskCount += $fallback.DiskCount
                $incomplete = $incomplete -or $fallback.Incomplete
                foreach ($row in $fallback.Rows) { $rows.Add($row) }
            } catch {
                $collectionError = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
                $incomplete = $true
            }
            continue
        }
        $diskCount += $view.DiskCount
        if ($view.SharedDisks.Count -gt 0) { $rows.Add([PSCustomObject]@{ VMName = $vm.Name; SharedDisks = ($view.SharedDisks -join ', ') }) }
    }
    return [PSCustomObject]@{ VmCount = $vms.Count; DiskCount = $diskCount; Rows = $rows.ToArray(); Incomplete = $incomplete; CollectionError = $collectionError }
}
function Test-VcfVcenterMultiwriterEnabledVm {

    <#
        .SYNOPSIS
        Lists virtual machines configured with multi-writer virtual disk sharing across all vCenter appliances attached to SDDC Manager.

        .DESCRIPTION
        Queries virtual disk inventory across all vCenter appliances connected to SDDC Manager using
        a bulk VM hardware view. Missing views fall back to per-VM disk retrieval.

        Inspects the underlying vSphere API disk backing property (`ExtensionData.Backing.Sharing`)
        to identify virtual disks configured with `sharingMultiWriter`. Multi-writer sharing restricts
        live Storage vMotion. Compute vMotion support depends on the application and disk
        configuration; this inventory does not prove that host evacuation will fail.

        Evaluation logic:
        - Pass: Assessed visible VMs and found no virtual disks with multi-writer sharing.
        - Skipped: The scan account sees no VMs on the target vCenter.
        - Warning: One or more virtual disks have multi-writer sharing enabled.
        - Error: Disk ownership or backing evidence is incomplete. Confirmed findings remain visible.

        Populates a structured Rows table with one row per VM: VMName and SharedDisks.
        Delegates per-vCenter execution and per-domain outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
        .EXAMPLE
        Test-VcfVcenterMultiwriterEnabledVm -Context $context
        .NOTES
        Deleted VMs are skipped during fallback; other retrieval failures remain visible as Fail outcomes.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_multiwriter_enabled_vm' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $evidence = Get-VcfUpgradePrecheckMultiwriterDiskEvidence -Context $Context -Server $VCenterFqdn
        if ($evidence.Incomplete) {
            $detail = 'Disk sharing could not be fully verified because VM hardware evidence was duplicated or incomplete. Confirmed findings are shown.'
            if ($evidence.CollectionError) { $detail += " $($evidence.CollectionError)" }
            return [PSCustomObject]@{ Status = 'Error'; Detail = $detail; Rows = $evidence.Rows }
        }
        if ($evidence.VmCount -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'The scan account sees no VMs on this vCenter. Disk sharing could not be assessed.'; SkipReasonTag = 'No visible VMs'; Rows = @() }
        }
        if ($evidence.Rows.Count -gt 0) {
            $rows = $evidence.Rows
            $vmNames = ($rows | ForEach-Object { $_.VMName } | Select-Object -Unique) -join '; '
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "Multiwriter-enabled disk(s) found on: $vmNames"; Rows = $rows }
        }
        $diskCount = if ($evidence.DiskCount -eq 1) { '1 virtual disk' } else { "$($evidence.DiskCount) virtual disks" }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "The check inspected $diskCount and found no multiwriter-enabled disks."; Rows = @() }
    }
}
