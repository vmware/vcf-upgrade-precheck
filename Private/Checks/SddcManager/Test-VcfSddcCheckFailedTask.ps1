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
function Get-VcfUpgradePrecheckRecentSddcTaskEvidence {
    <#
        .SYNOPSIS
        Reads a bounded window of recent SDDC Manager tasks and records gaps.
        .DESCRIPTION
        Uses the API's default ordering and validates each page before evaluating absence of failures.
        .NOTES
        The tasks endpoint accepts zero as an alias for page one and uses one-based continuation.
        .PARAMETER Count
        Maximum number of recent tasks to examine.
        .EXAMPLE
        Get-VcfUpgradePrecheckRecentSddcTaskEvidence -Count 100
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [ValidateRange(1, 1000)] [Int]$Count
    )

    $pageSize = [Math]::Min(100, $Count)
    $maximumPages = [Math]::Ceiling($Count / [Double]$pageSize)
    $total = $null
    $tasks = [Collections.Generic.List[Object]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $issue = ''
    for ($pageNumber = 1; $pageNumber -le $maximumPages; $pageNumber++) {
        try {
            $response = Get-VcfUpgradePrecheckSddcTaskPage -PageNumber $pageNumber -PageSize $pageSize
            $items = $response.Elements
            if ($response -is [Array] -or $items -isnot [Collections.IList] -or $items.Count -gt $pageSize) {
                throw [IO.InvalidDataException]::new('SDDC Manager task inventory is missing or malformed.')
            }
            $metadata = $response.PageMetadata
            $pageTotal = $metadata.TotalElements
            if ($null -eq $pageTotal) {
                if ($pageNumber -gt 1 -or ($Count -gt $pageSize -and $items.Count -gt 0) -or
                    $null -ne $metadata.PageNumber -or $null -ne $metadata.PageSize -or $null -ne $metadata.TotalPages) {
                    throw [IO.InvalidDataException]::new('SDDC Manager task pagination metadata is incomplete.')
                }
            } else {
                if ($pageNumber -eq 1) { $total = $pageTotal }
                if (($pageTotal -isnot [Int] -and $pageTotal -isnot [Int64]) -or $pageTotal -lt 0 -or
                    $pageTotal -ne $total -or $metadata.PageNumber -ne $pageNumber -or
                    ($null -ne $metadata.PageSize -and ($metadata.PageSize -lt $items.Count -or $metadata.PageSize -gt $pageSize)) -or
                    ($null -ne $metadata.TotalPages -and $pageTotal -gt 0 -and $metadata.TotalPages -ne [Math]::Ceiling($pageTotal / [Double]$pageSize)) -or
                    $items.Count -ne [Math]::Min($pageSize, $pageTotal - ($pageNumber - 1) * $pageSize)) {
                    $issue = 'SDDC Manager task inventory is incomplete or pagination is inconsistent.'
                }
            }

            foreach ($task in $items) {
                if ($tasks.Count -ge $Count) { break }
                if (($null -ne $total -and ($task.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($task.Id))) -or
                    $task.Status -isnot [String] -or [String]::IsNullOrWhiteSpace($task.Status) -or
                    ($task.Status -eq 'Failed' -and [String]::IsNullOrWhiteSpace([String]$task.Name))) {
                    $issue = 'SDDC Manager task inventory contains unreadable task records.'
                    continue
                }
                if ($task.Id -and -not $seen.Add([String]$task.Id)) {
                    $issue = 'SDDC Manager task inventory contains repeated task identities.'
                    continue
                }
                $tasks.Add($task)
            }
            if ($issue -or $null -eq $total -or $pageNumber * $pageSize -ge $total) { break }
        } catch {
            $issue = $_.Exception.Message
            break
        }
    }
    return [PSCustomObject]@{ Tasks = $tasks.ToArray(); Issue = $issue }
}
function Test-VcfSddcCheckFailedTask {

    <#
        .SYNOPSIS
        Checks for failed SDDC Manager tasks among the most recent tasks.

        .DESCRIPTION
        Inspects up to PageSize recent tasks from SDDC Manager. Missing or incomplete inventory
        fails the check while retaining any verified failed tasks.

        Filters tasks with a Status of "Failed" (case-insensitive). Failed tasks are grouped by task Name
        to synthesize recurring failures into clear summary rows. Each row details:
        - Total failure count for that task type
        - Earliest (FirstOccurred) and most recent (LastOccurred) timestamp
        - Consolidated list of distinct failed sub-task names (Task.SubTasks) causing the task failure

        Uses the API's default task order because explicit ordering parameters can be rejected.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER PageSize
        How many of the most recent tasks to inspect. Default 100.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Renaming would break existing callers, Pester tests, and the check catalog entry keyed on this function name.')]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$PageSize = 100
    )

    $startedAt = Get-Date
    $checkId = 'sddc_check_failed_task'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria

    $inventory = Get-VcfUpgradePrecheckRecentSddcTaskEvidence -Count $PageSize
    $tasks = $inventory.Tasks
    $failedTasks = @($tasks | Where-Object { $_.Status -eq 'Failed' })

    if ($failedTasks.Count -gt 0) {
        $rows = @($failedTasks | Group-Object -Property Name | ForEach-Object {
            $groupName = $_.Name
            $timestamps = @($_.Group | Where-Object { $_.CreationTimestamp } | ForEach-Object {
                $task = $_
                try {
                    [DateTime]$task.CreationTimestamp
                } catch {
                    Write-LogMessage -Type WARNING -Message "Could not parse CreationTimestamp `"$($task.CreationTimestamp)`" for failed task `"$groupName`": $($_.Exception.Message)"
                }
            } | Sort-Object)
            $failedSubTaskNames = @($_.Group | ForEach-Object { $_.SubTasks } | Where-Object { $_.Status -eq 'Failed' } |
                Select-Object -ExpandProperty Name -Unique)
            [PSCustomObject]@{
                Name           = $_.Name
                Count          = $_.Count
                FirstOccurred  = if ($timestamps.Count -gt 0) { $timestamps[0].ToString('o') } else { $null }
                LastOccurred   = if ($timestamps.Count -gt 0) { $timestamps[-1].ToString('o') } else { $null }
                FailedSubTasks = if ($failedSubTaskNames.Count -gt 0) { $failedSubTaskNames -join '; ' } else { $null }
            }
        } | Sort-Object -Property Count -Descending)

        $detail = "$($failedTasks.Count) failed task(s) found ($($rows.Count) unique task name(s))."
        if ($inventory.Issue) { $detail += " $($inventory.Issue)" }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn -Detail $detail -Rows $rows `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($inventory.Issue) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn -Exception $inventory.Issue `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    if ($tasks.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -TargetComponent $Context.SddcManagerFqdn -Detail 'SDDC Manager returned an empty task history.' -SkipReasonTag 'No recent tasks' `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
        -TargetComponent $Context.SddcManagerFqdn -Detail "No failed tasks found among the $($tasks.Count) most recent tasks." `
        -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
}
