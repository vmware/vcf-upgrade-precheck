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
        [PSCustomObject] HasHardware, DiskCount, and SharedDisks.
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
    foreach ($disk in $View.Config.Hardware.Device) {
        if ($disk -isnot [VMware.Vim.VirtualDisk]) { continue }
        $diskCount++
        if ($disk.Backing.Sharing -eq 'sharingMultiWriter') { $sharedDisks.Add($disk.DeviceInfo.Label) }
    }
    return [PSCustomObject]@{
        HasHardware = $null -ne $View.Config.Hardware.Device
        DiskCount = $diskCount
        SharedDisks = $sharedDisks.ToArray()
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
    return [PSCustomObject]@{ DiskCount = $disks.Count; Rows = $rows }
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
        [PSCustomObject] Disk count and one row per VM that has multiwriter disks.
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
    if ($vms.Count -eq 0) { return [PSCustomObject]@{ DiskCount = 0; Rows = @() } }
    $viewsById = @{}
    Get-VcfUpgradePrecheckMultiwriterInventoryView -Server $Server | ForEach-Object {
        if (-not [String]::IsNullOrEmpty($_.MoRef.Value)) {
            $viewsById["VirtualMachine-$($_.MoRef.Value)"] = ConvertTo-VcfUpgradePrecheckMultiwriterViewEvidence -View $_
        }
    }
    foreach ($vm in $vms) {
        $view = $null
        if (-not [String]::IsNullOrEmpty($vm.Id)) { $view = $viewsById[$vm.Id] }
        if ($null -eq $view -or -not $view.HasHardware) {
            $fallback = Get-VcfUpgradePrecheckMultiwriterFallbackDiskEvidence -VM $vm
            $diskCount += $fallback.DiskCount
            foreach ($row in $fallback.Rows) { $rows.Add($row) }
            continue
        }
        $diskCount += $view.DiskCount
        if ($view.SharedDisks.Count -gt 0) { $rows.Add([PSCustomObject]@{ VMName = $vm.Name; SharedDisks = ($view.SharedDisks -join ', ') }) }
    }
    return [PSCustomObject]@{ DiskCount = $diskCount; Rows = $rows.ToArray() }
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
        - Pass: No virtual disks are configured with multi-writer sharing.
        - Warning: One or more virtual disks have multi-writer sharing enabled.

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
        if ($evidence.Rows.Count -gt 0) {
            $rows = $evidence.Rows
            $vmNames = ($rows | ForEach-Object { $_.VMName } | Select-Object -Unique) -join '; '
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "Multiwriter-enabled disk(s) found on: $vmNames"; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "Checked $($evidence.DiskCount) virtual disk(s); none are multiwriter-enabled."; Rows = @() }
    }
}
