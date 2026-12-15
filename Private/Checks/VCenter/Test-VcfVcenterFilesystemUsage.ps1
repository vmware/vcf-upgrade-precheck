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
#region FilesystemUsage
function Get-VcfUpgradePrecheckVcenterFilesystemUsageOutcome {
    <#
        .SYNOPSIS
        Evaluates Tools-reported vCenter filesystem usage for every mounted partition.
        .DESCRIPTION
        Requires a powered-on appliance, running VMware Tools, exactly one root disk and valid
        byte counts for every reported partition. Uses native half-up two-decimal used percentage;
        partitions at or above the warning threshold warn. The archive partition is reported but
        exempt because it is designed to fill.
        .PARAMETER VM
        Exact appliance identity resolved in the owning inventory.
        .PARAMETER WarningUsedPercent
        Used-space percentage at or above which a partition warns.
        .PARAMETER ExemptMount
        Mount points reported without a usage verdict.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterFilesystemUsageOutcome -VM $appliance.VM
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VM,
        [Parameter(Mandatory = $false)] [Int]$WarningUsedPercent = 80,
        [Parameter(Mandatory = $false)] [String[]]$ExemptMount = @('/storage/archive')
    )

    $unverifiedOutcome = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify vCenter partition capacity from a powered-on appliance with running VMware Tools. Verify appliance identity and guest disk reporting, then rerun.'; Rows = @() }
    if ([String]$VM.PowerState -ine 'PoweredOn' -or [String]$VM.ExtensionData.Guest.ToolsRunningStatus -cne 'guestToolsRunning') { return $unverifiedOutcome }
    $disks = @($VM.ExtensionData.Guest.Disk)
    $mounts = @($disks | ForEach-Object { [String]$_.DiskPath })
    if (@($mounts | Where-Object { $_ -ceq '/' }).Count -ne 1 -or @($mounts | Select-Object -Unique).Count -ne $mounts.Count) { return $unverifiedOutcome }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $style = [Globalization.NumberStyles]::None
    $rows = [System.Collections.Generic.List[PSObject]]::new()
    foreach ($disk in $disks) {
        $capacity = 0L; $free = 0L
        if (-not [Long]::TryParse([String]$disk.Capacity, $style, $culture, [Ref]$capacity) -or
            -not [Long]::TryParse([String]$disk.FreeSpace, $style, $culture, [Ref]$free) -or
            $capacity -le 0 -or $free -lt 0 -or $free -gt $capacity) { return $unverifiedOutcome }
        $usedPercent = [Math]::Round([Decimal]100 * ($capacity - $free) / $capacity, 2, [MidpointRounding]::AwayFromZero)
        $status = 'Pass'
        if ($disk.DiskPath -cin $ExemptMount) { $status = 'Exempt' }
        elseif ($usedPercent -ge $WarningUsedPercent) { $status = 'Warning' }
        $rows.Add([PSCustomObject]@{ Mount = [String]$disk.DiskPath; CapacityGiB = [Math]::Round($capacity / 1GB, 2); FreeGiB = [Math]::Round($free / 1GB, 2); UsedPercent = $usedPercent; Status = $status })
    }
    Write-LogMessage -Type DEBUG -Message "Read $($rows.Count) partitions from VMware Tools guest disk inventory for $($VM.Name)."
    $sortedRows = @($rows | Sort-Object -Property Mount)
    $warnMounts = @($sortedRows | Where-Object { $_.Status -ceq 'Warning' } | ForEach-Object { $_.Mount })
    if ($warnMounts.Count -gt 0) {
        return [PSCustomObject]@{ Status = 'Warning'; Detail = "Tools reports partitions at or above $WarningUsedPercent% used: $($warnMounts -join ', '). Free space on these partitions before upgrading or patching."; Rows = $sortedRows }
    }
    return [PSCustomObject]@{ Status = 'Pass'; Detail = "Tools reports every checked partition below $WarningUsedPercent% used. Exempt partitions are listed without a verdict. Inodes and heap dumps remain unassessed."; Rows = $sortedRows }
}
function Test-VcfVcenterFilesystemUsage {
    <#
        .SYNOPSIS
        Checks VCF9 vCenter partition usage through the existing vCenter API connection.
        .DESCRIPTION
        Reuses exact appliance identity resolution across management and owning inventories.
        Reads Tools guest disk capacity for all partitions with no GuestOS command or appliance root credential.
        .PARAMETER Context
        Owning manager context and selected vCenter domains.
        .PARAMETER DisplayName
        Optional result display name.
        .EXAMPLE
        Test-VcfVcenterFilesystemUsage -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_filesystem_usage' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        try {
            $managementServer = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
            $servers = @($managementServer, $VCenterFqdn) | Select-Object -Unique
            $appliance = Get-VcfUpgradePrecheckVcenterPlacementAppliance -Context $Context -InventoryCache @{} -Servers @($servers) -VCenterFqdn $VCenterFqdn
            return Get-VcfUpgradePrecheckVcenterFilesystemUsageOutcome -VM $appliance.VM
        } catch {
            Write-LogMessage -Type DEBUG -FileOnly -Message "vCenter filesystem usage failed for '$VCenterFqdn' ($($_.Exception.GetType().FullName)). $($_.Exception.Message) PowerShell stack: $($_.ScriptStackTrace)"

            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not identify one vCenter appliance and read its guest disk inventory. Verify hosting-vCenter access and VMware Tools reporting, then rerun.'; Rows = @() }
        }
    }
}
#endregion
