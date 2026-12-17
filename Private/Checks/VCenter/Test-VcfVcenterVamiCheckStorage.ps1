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
function Get-VcfUpgradePrecheckVamiStorageSamplePair {
    <#
        .SYNOPSIS
        Selects comparable total and used filesystem samples for one partition.
        .DESCRIPTION
        Requires one named series per metric and matching time bounds, sampling interval,
        aggregation function, and sample count. Uses the last sample from each aligned series.
        .PARAMETER Series
        Series returned by one appliance monitoring request.
        .PARAMETER TotalName
        Monitoring item ID for total capacity.
        .PARAMETER UsedName
        Monitoring item ID for used capacity.
        .OUTPUTS
        [PSCustomObject] with Total and Used samples when the series are comparable.
        .EXAMPLE
        Get-VcfUpgradePrecheckVamiStorageSamplePair -Series $metrics -TotalName 'storage.totalsize.filesystem.root' -UsedName 'storage.used.filesystem.root'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Series,
        [Parameter(Mandatory)] [String]$TotalName,
        [Parameter(Mandatory)] [String]$UsedName
    )

    $total = @($Series | Where-Object Name -ceq $TotalName)
    $used = @($Series | Where-Object Name -ceq $UsedName)
    if ($total.Count -ne 1 -or $used.Count -ne 1) { return $null }
    $totalSeries = $total[0]
    $usedSeries = $used[0]
    if ($totalSeries.Interval -ne 'MINUTES30' -or $usedSeries.Interval -ne 'MINUTES30' -or
        $totalSeries.Function -ne 'MAX' -or $usedSeries.Function -ne 'MAX' -or
        $totalSeries.Data -isnot [Collections.IList] -or $usedSeries.Data -isnot [Collections.IList] -or
        $totalSeries.Data.Count -eq 0 -or $totalSeries.Data.Count -ne $usedSeries.Data.Count) { return $null }

    $culture = [Globalization.CultureInfo]::InvariantCulture
    $dateStyle = [Globalization.DateTimeStyles]::AssumeUniversal
    $totalStart = $totalEnd = $usedStart = $usedEnd = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(('{0:o}' -f $totalSeries.StartTime), $culture, $dateStyle, [Ref]$totalStart) -or
        -not [DateTimeOffset]::TryParse(('{0:o}' -f $totalSeries.EndTime), $culture, $dateStyle, [Ref]$totalEnd) -or
        -not [DateTimeOffset]::TryParse(('{0:o}' -f $usedSeries.StartTime), $culture, $dateStyle, [Ref]$usedStart) -or
        -not [DateTimeOffset]::TryParse(('{0:o}' -f $usedSeries.EndTime), $culture, $dateStyle, [Ref]$usedEnd)) { return $null }
    if ($totalStart -ne $usedStart -or $totalEnd -ne $usedEnd -or $totalEnd -le $totalStart) { return $null }

    return [PSCustomObject]@{ Total = $totalSeries.Data[-1]; Used = $usedSeries.Data[-1] }
}
function Test-VcfVcenterVamiCheckStorage {

    <#
        .SYNOPSIS
        Reports per-partition storage utilization across all vCenter appliances attached to SDDC Manager.

        .DESCRIPTION
        Queries system storage partitions across all vCenter appliances attached to SDDC Manager using
        Get-VcfUpgradePrecheckApplianceSystemStorage, excluding non-disk pseudo-filesystems (such as 'none').

        Retrieves paired filesystem total and used series in one request per valid partition
        to compute sampled usage and free space in gigabytes. The shared query uses MAX
        aggregation over 30-minute intervals during the last hour; this is not instantaneous
        filesystem headroom or target-upgrade disk-space validation.

        Evaluation logic:
        - Pass: Storage utilization metrics successfully retrieved for all valid partitions.
        - Warning: Some partition metrics could not be retrieved.
        - Fail: No partitions or no usable partition metrics were returned.

        Populates a structured Rows table detailing Partition, Used %, and Free Space (GB).
        Delegates per-vCenter execution and per-domain outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_vami_check_storage' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        # The "none" partition is a pseudo-filesystem entry with no backing disk; its usage query always fails.
        $partitions = @(Get-VcfUpgradePrecheckApplianceSystemStorage -Server $VCenterFqdn | Where-Object { $_.Partition -ne 'none' })

        if ($partitions.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No storage partitions returned.'; Rows = @() }
        }

        $rows = [System.Collections.Generic.List[PSObject]]::new()
        $unavailablePartitions = [System.Collections.Generic.List[String]]::new()
        $numericStyle = [Globalization.NumberStyles]::Float
        $culture = [Globalization.CultureInfo]::InvariantCulture
        foreach ($partition in $partitions) {
            $partitionName = $partition.Partition
            $partitionStartedAt = Get-Date
            $usedPercentage = $null
            $freeSpaceGB = $null
            $status = 'Unavailable'

            try {
                $totalName = "storage.totalsize.filesystem.$partitionName"
                $usedName = "storage.used.filesystem.$partitionName"
                $metrics = @(Get-VcfUpgradePrecheckApplianceStorageUsage -Server $VCenterFqdn -ItemName @($totalName, $usedName))
                $samples = Get-VcfUpgradePrecheckVamiStorageSamplePair -Series $metrics -TotalName $totalName -UsedName $usedName
                $totalValue = [Double]0
                $usedValue = [Double]0
                if ([Double]::TryParse([String]$samples.Total, $numericStyle, $culture, [Ref]$totalValue) -and
                    [Double]::TryParse([String]$samples.Used, $numericStyle, $culture, [Ref]$usedValue) -and
                    [Double]::IsFinite($totalValue) -and [Double]::IsFinite($usedValue) -and
                    $totalValue -gt 0 -and $usedValue -ge 0 -and $usedValue -le $totalValue) {
                    $usedPercentage = [Math]::Round(($usedValue / $totalValue) * 100, 2)
                    # storage.totalsize/used.filesystem.* return KB; divide by 1MB's byte count to get GB.
                    $freeSpaceGB = [Math]::Round(($totalValue - $usedValue) / 1MB, 2)
                    $status = 'OK'
                }
            } catch {
                $status = 'Query Failed'
            } finally {
                $partitionMs = ((Get-Date) - $partitionStartedAt).TotalMilliseconds
                Write-LogMessage -Type DEBUG -Message "[$VCenterFqdn] Partition `"$partitionName`" usage query took $(Format-VcfUpgradePrecheckDuration -Milliseconds $partitionMs); status: $status."
            }
            if ($status -ne 'OK') {
                $unavailablePartitions.Add($partitionName)
            }

            $rows.Add([PSCustomObject]@{
                Partition          = $partitionName
                'Used %'           = $usedPercentage
                'Free Space (GB)'  = $freeSpaceGB
            })
        }
        $rows = @($rows | Sort-Object -Property Partition)

        if ($unavailablePartitions.Count -eq $partitions.Count) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "Storage usage metrics were unavailable for every partition: $($unavailablePartitions -join ', ')."; Rows = $rows }
        }
        if ($unavailablePartitions.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "Storage usage metrics were unavailable for: $($unavailablePartitions -join ', ')."; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'All reported partitions have MAX storage samples from 30-minute intervals over the last hour. Current and target-upgrade free space require separate validation.'; Rows = $rows }
    }
}
