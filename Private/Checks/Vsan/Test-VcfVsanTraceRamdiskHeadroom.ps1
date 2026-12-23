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
#region vSAN trace ramdisk headroom
function Get-VcfUpgradePrecheckVsanTraceRamdiskRow {

    <#
        .SYNOPSIS
        Assesses the trace ramdisk on one vSAN host.
        .DESCRIPTION
        Reads VisorFS usage and reports the mount and measured headroom.
        .PARAMETER Context
        The scan context.
        .PARAMETER Server
        The owning vCenter.
        .PARAMETER VMHost
        The vSAN host from vCenter inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanTraceRamdiskRow -Context $context -Server 'vc.example.com' -VMHost $vmHost
        .NOTES
        The ramdisk mount and the configured trace destination can differ.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject], [Object[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    $row = [PSCustomObject]@{
        Host = $VMHost.Name; Ramdisk = ''; Mount = ''; TraceDestination = ''; UsedPercent = $null; Status = 'Warning'
        Finding = ''
    }
    if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $VMHost)) {
        $row.Status = 'Skipped'
        $row.Finding = Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server $Server -VMHost $VMHost
        return $row
    }
    try {
        $session = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
        $ramdisks = @(Invoke-VcfUpgradePrecheckWithTimeout -ArgumentList $session -OperationName 'vSAN trace ramdisk inventory' -ScriptBlock {
            Param ($EsxCli)
            $EsxCli.system.visorfs.ramdisk.list.Invoke()
        })
    } catch {
        $row.Finding = 'Could not read VisorFS usage. Verify host access and rerun the check.'
        return $row
    }

    $traceDisks = @($ramdisks | Where-Object { ($_.RamdiskName ?? $_.'Ramdisk Name') -cin @('vsantraces', 'vsantraceFailover') })
    if ($traceDisks.Count -eq 0) {
        if ($ramdisks.Count -gt 0 -and $null -notin $ramdisks -and
            -not ($ramdisks | Where-Object { -not ($_.RamdiskName ?? $_.'Ramdisk Name') })) {
            $row.Status = 'Pass'
            $row.Finding = 'VisorFS reports no vSAN trace ramdisk.'
        } else {
            $row.Finding = 'VisorFS returned no usable ramdisk inventory.'
        }
        return $row
    }
    $capacityPattern = '\A\s*([0-9]{1,19})\s*(?:KiB)?\s*\z'
    $rows = @(foreach ($group in ($traceDisks | Group-Object -Property { $_.RamdiskName ?? $_.'Ramdisk Name' })) {
        $disk = $group.Group[0]
        $diskRow = $row.PSObject.Copy()
        $diskRow.Ramdisk = $group.Name
        $diskRow.Mount = $disk.MountPoint ?? $disk.'Mount Point'
        $diskRow.Finding = 'VisorFS returned ambiguous or invalid vSAN trace ramdisk usage.'
        $diskRow
        if ($group.Count -ne 1 -or [String]$disk.Maximum -notmatch $capacityPattern) { continue }
        $maximum = [Decimal]$Matches[1]
        if ([String]$disk.Used -notmatch $capacityPattern) { continue }
        $used = [Decimal]$Matches[1]
        if ($maximum -le 0 -or $used -gt $maximum) { continue }
        $usage = 100 * $used / $maximum
        $diskRow.UsedPercent = [Math]::Round($usage, 2)
        $diskRow.Status = 'Pass'
        $diskRow.Finding = 'The vSAN trace ramdisk has free space.'
        if ($used -eq $maximum) {
            $diskRow.Status = 'Fail'
            $diskRow.Finding = 'The vSAN trace ramdisk is full. Free space before maintenance.'
        } elseif ($usage -ge 90) {
            $diskRow.Status = 'Warning'
            $diskRow.Finding = 'The vSAN trace ramdisk is at least 90% full. Review trace retention before maintenance.'
        }
    })
    if ('Fail' -in $rows.Status -or 'Warning' -in $rows.Status) {
        $destination = 'Unknown'
        try {
            $configuration = Invoke-VcfUpgradePrecheckWithTimeout -ArgumentList $session -OperationName 'vSAN trace configuration' -ScriptBlock {
                Param ($EsxCli)
                $EsxCli.vsan.trace.get.Invoke()
            }
            if ($configuration -is [String] -and $configuration.TrimStart().StartsWith('{')) {
                $configuration = ConvertFrom-Json -InputObject $configuration -ErrorAction Stop
            }
            $directory = $configuration.VSANTracesDirectory ?? $configuration.'VSAN Traces Directory' ?? $configuration.volume
            if ($directory -is [String] -and $directory.StartsWith('/')) { $destination = $directory }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read the trace destination for $($VMHost.Name)."
        }
        foreach ($diskRow in $rows) { $diskRow.TraceDestination = $destination }
    }
    return $rows
}
function Test-VcfVsanTraceRamdiskHeadroom {

    <#
        .SYNOPSIS
        Reports vSAN trace ramdisk headroom.
        .DESCRIPTION
        Reads vSAN host inventory through vCenter. Full ramdisks fail and space use of 90% or more warns.
        Unavailable hosts are named and excluded from the checked count.
        .PARAMETER Context
        The connected scan context.
        .PARAMETER DisplayName
        Optional report label.
        .EXAMPLE
        Test-VcfVsanTraceRamdiskHeadroom -Context $context
        .NOTES
        Each ESX host exposes its own VisorFS inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_trace_ramdisk_headroom' -Area vSAN -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $VCenterFqdn)
        $enabled = @($clusters | Where-Object { $_.VsanEnabled -is [Bool] -and $_.VsanEnabled })
        $unknown = @($clusters | Where-Object { $_.VsanEnabled -isnot [Bool] })
        $rows = [Collections.Generic.List[Object]]::new()
        foreach ($cluster in $unknown) {
            $rows.Add([PSCustomObject]@{ Cluster = $cluster.Name; Status = 'Warning'; Finding = 'vCenter returned no usable vSAN enablement status for this cluster.' })
        }
        if ($enabled.Count -eq 0 -and $unknown.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'vCenter reported no vSAN-enabled clusters.'; SkipReasonTag = 'No vSAN clusters'; Rows = @() }
        }
        $hosts = @()
        if ($enabled.Count -gt 0) {
            $hosts = @(Get-VMHost -Location $enabled -Server $VCenterFqdn -ErrorAction Stop | Sort-Object -Property Id -Unique)
            if ($hosts.Count -eq 0) {
                $rows.Add([PSCustomObject]@{ Status = 'Warning'; Finding = 'vCenter returned no hosts for the vSAN clusters.' })
            }
        }
        foreach ($vmHost in $hosts) {
            $rows.AddRange(@(Get-VcfUpgradePrecheckVsanTraceRamdiskRow -Context $Context -Server $VCenterFqdn -VMHost $vmHost))
        }
        $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status $rows.Status
        $hostNoun = if ($hosts.Count -eq 1) { 'host' } else { 'hosts' }
        $detail = "Reviewed vSAN trace ramdisk evidence for $($hosts.Count) $hostNoun."
        $unavailable = @($rows | Where-Object Status -eq 'Skipped')
        if ($unavailable.Count -gt 0) {
            $checked = $hosts.Count - $unavailable.Count
            $hostNames = ($unavailable.Host | Sort-Object) -join ', '
            $detail = "Checked vSAN trace ramdisk usage on $checked of $($hosts.Count) $hostNoun. Could not assess $hostNames due to host connectivity. See ESX Host Connectivity."
        }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows.ToArray() }
    }
}
#endregion
