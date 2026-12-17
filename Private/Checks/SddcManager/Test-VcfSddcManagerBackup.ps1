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
function Test-VcfSddcManagerBackup {

    <#
        .SYNOPSIS
        Checks SDDC Manager backup configuration and backup freshness.

        .DESCRIPTION
        Reads the backup configuration once (Invoke-VcfGetBackupConfiguration) and the most recent
        backup tasks (Invoke-VcfGetTasks). The result has three rows: Automated backups, Backup
        destination, and Last backup. Unscheduled backups fail. A destination on the current SDDC
        Manager warns. An unresolved destination identity fails. An unconfigured backup
        location warns. The Last backup row uses the NSX backup policy: the latest completed backup
        task passes within 24 hours, warns between 24 and 48 hours, and fails when older or failed.
        No backup task on record warns because SDDC Manager exposes no dedicated backup history API.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional result display name.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.

        .EXAMPLE
        Test-VcfSddcManagerBackup -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        Backup tasks are identified by name because the task API has no backup task type filter.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_manager_backup'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    $configResults = @()
    try {
        $now = [DateTime]::UtcNow
        $configResults = @(Get-VcfSddcManagerBackupConfigurationStatus -Config (Get-VcfSddcManagerBackupConfig) -Context $Context)
        $target = $configResults[0].'Backup Target'
        $freshness = Get-VcfSddcManagerBackupFreshnessStatus -Tasks @(Get-VcfSddcManagerBackupTask) -Now $now -Destination $target
        $findings = @($configResults) + @($freshness)
        $states = @($findings | ForEach-Object Status)
        $status = if ('Fail' -in $states) { 'Fail' } elseif ('Warning' -in $states) { 'Warning' } else { 'Pass' }
        $detail = 'Pass'
        if ($status -ne 'Pass') {
            $detail = ($findings | Where-Object { $_.Status -ne 'Pass' } | ForEach-Object { "$($_.Name): $($_.Status) - $($_.Detail)" }) -join ' | '
        }
        $rows = @($findings | Select-Object Name, 'Last Backup Date', 'Backup Target', Status, Detail)
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $Context.SddcManagerFqdn `
            -Detail $detail -Rows $rows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $Context.SddcManagerFqdn `
            -Exception $_.Exception.Message -Rows $configResults -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
}
function Get-VcfSddcManagerBackupConfig {
    <#
        .SYNOPSIS
        Reads the SDDC Manager backup configuration.
        .DESCRIPTION
        Thin, mockable wrapper around Invoke-VcfGetBackupConfiguration.
        .OUTPUTS
        [PSObject] The backup configuration.
        .EXAMPLE
        Get-VcfSddcManagerBackupConfig
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    return Invoke-VcfGetBackupConfiguration -ErrorAction Stop
}
function Get-VcfSddcManagerBackupTask {
    <#
        .SYNOPSIS
        Lists recent SDDC Manager tasks whose name mentions a backup.
        .DESCRIPTION
        Reads all matching pages with the server-side name filter, validates coverage, and drops restore tasks.
        .OUTPUTS
        [Object[]] Matching task objects.
        .NOTES
        SDDC Manager can leave all pagination values unset when an explicit task list is empty.
        The tasks endpoint accepts zero as an alias for page one and uses one-based continuation.
        .EXAMPLE
        Get-VcfSddcManagerBackupTask
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ()

    $pageSize = 100
    $maximumPages = 100
    $totalPages = 1
    $totalElements = $null
    $fields = @('PageNumber', 'PageSize', 'TotalElements', 'TotalPages')
    $seenIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $tasks = [Collections.Generic.List[Object]]::new()
    for ($pageNumber = 1; $pageNumber -le $totalPages; $pageNumber++) {
        $response = Get-VcfUpgradePrecheckSddcTaskPage -PageNumber $pageNumber -PageSize $pageSize -TaskName 'backup'
        $items = $response.Elements
        $metadata = $response.PageMetadata
        if ($response -is [Array] -or $items -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('SDDC Manager backup task history is missing or malformed.')
        }
        if ($pageNumber -eq 1 -and $items.Count -eq 0 -and $null -eq $metadata.PageNumber -and $null -eq $metadata.PageSize -and
            $null -eq $metadata.TotalElements -and $null -eq $metadata.TotalPages) {
            return @()
        }
        foreach ($field in $fields) {
            if (($metadata.$field -isnot [Int] -and $metadata.$field -isnot [Int64]) -or $metadata.$field -lt 0) {
                throw [IO.InvalidDataException]::new('SDDC Manager backup task pagination metadata is malformed.')
            }
        }
        if ($pageNumber -eq 1) {
            $totalPages = $metadata.TotalPages
            $totalElements = $metadata.TotalElements
        }
        $expectedCount = [Math]::Min($pageSize, $totalElements - ($pageNumber - 1) * $pageSize)
        if ($metadata.PageNumber -ne $pageNumber -or $metadata.TotalPages -ne $totalPages -or $metadata.TotalElements -ne $totalElements -or
            $metadata.PageSize -lt $items.Count -or $metadata.PageSize -gt $pageSize -or $totalPages -gt $maximumPages -or
            $items.Count -ne $expectedCount -or ($totalElements -gt 0 -and $totalPages -ne [Math]::Ceiling($totalElements / [Double]$pageSize)) -or
            ($totalElements -eq 0 -and $totalPages -gt 1)) {
            throw [IO.InvalidDataException]::new('SDDC Manager backup task history is incomplete or pagination is inconsistent.')
        }
        foreach ($task in $items) {
            if ($task.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($task.Id) -or -not $seenIds.Add($task.Id) -or
                $task.Name -isnot [String] -or [String]::IsNullOrWhiteSpace($task.Name) -or
                $task.Status -isnot [String] -or [String]::IsNullOrWhiteSpace($task.Status)) {
                throw [IO.InvalidDataException]::new('SDDC Manager backup task history contains malformed or repeated records.')
            }
            if ($task.Name -match 'backup' -and $task.Name -notmatch 'restore') { $tasks.Add($task) }
        }
    }
    return $tasks.ToArray()
}
function Get-VcfSddcManagerBackupConfigurationStatus {
    <#
        .SYNOPSIS
        Evaluates scheduled backups and destination isolation from the backup configuration.
        .DESCRIPTION
        Unscheduled backups fail. Missing or ambiguous configuration and a destination that
        matches the current SDDC Manager by name or IP address warn.
        .PARAMETER Config
        The BackupConfiguration, or null when unavailable.
        .PARAMETER Context
        Current environment and SDDC Manager identity.
        .OUTPUTS
        [Object[]] Two evidence rows: Automated backups and Backup destination.
        .EXAMPLE
        Get-VcfSddcManagerBackupConfigurationStatus -Config $config -Context $context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Config,
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $locations = @($Config.BackupLocations | Where-Object { $null -ne $_ })
    $schedules = @($Config.BackupSchedules | Where-Object { $_.ResourceType -eq 'SDDC_MANAGER' })
    $target = 'Not configured'
    $destination = [PSCustomObject]@{ Status = 'Warning'; Detail = 'No backup location is configured.' }
    if ($null -eq $Config -or $locations.Count -gt 1) {
        $target = 'Unverified'
        $destination.Detail = 'The backup configuration did not establish a unique destination.'
    } elseif ($locations.Count -eq 1 -and -not [String]::IsNullOrWhiteSpace($locations[0].Server)) {
        $location = $locations[0]
        $target = "$($location.Server):$($location.Port)$($location.DirectoryPath)"
        $destination = Get-VcfUpgradePrecheckNsxBackupDestinationStatus -Context $Context -Server $location.Server
    }
    $scheduleRow = [PSCustomObject]@{
        Name = 'Automated backups'; 'Last Backup Date' = ''; 'Backup Target' = $target
        Status = 'Fail'; Detail = 'Scheduled backups are not enabled.'
    }
    if ($null -eq $Config -or $schedules.Count -gt 1 -or ($schedules.Count -eq 1 -and $schedules[0].TakeScheduledBackups -isnot [Bool])) {
        $scheduleRow.Status = 'Warning'
        $scheduleRow.Detail = 'Could not verify a unique SDDC Manager backup schedule.'
    } elseif ($schedules.Count -eq 1 -and $schedules[0].TakeScheduledBackups) {
        $scheduleRow.Status = 'Pass'
        $scheduleRow.Detail = 'Scheduled backups are enabled.'
    }
    $destinationRow = [PSCustomObject]@{
        Name = 'Backup destination'; 'Last Backup Date' = ''; 'Backup Target' = $target
        Status = $destination.Status; Detail = $destination.Detail
    }
    return @($scheduleRow, $destinationRow)
}
function Get-VcfSddcManagerBackupFreshnessStatus {
    <#
        .SYNOPSIS
        Judges the latest completed backup task against the 24h/48h freshness thresholds.
        .DESCRIPTION
        Fails when the latest completed backup task failed or finished more than 48 hours ago.
        Warns between 24 and 48 hours, and when no completed backup task is on record.
        .PARAMETER Tasks
        Backup task objects with Status and CompletionTimestamp.
        .PARAMETER Now
        Current UTC time used to compute backup age.
        .PARAMETER Destination
        Backup target label shown on the row.
        .OUTPUTS
        [PSObject] Row with Name, Last Backup Date, Backup Target, Status, and Detail.
        .EXAMPLE
        Get-VcfSddcManagerBackupFreshnessStatus -Tasks $tasks -Now ([DateTime]::UtcNow) -Destination 'backup.example.com:22/vcf'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$Tasks,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    $completed = @(@($Tasks) | Where-Object { $_.Status -match '^(?i:successful|failed)$' } | ForEach-Object {
        $parsed = [DateTimeOffset]::MinValue
        if (-not [DateTimeOffset]::TryParse([String]$_.CompletionTimestamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [Ref]$parsed)) {
            throw [IO.InvalidDataException]::new('A completed SDDC Manager backup task has an unreadable completion time.')
        }
        [PSCustomObject]@{ Status = $_.Status; Time = $parsed.UtcDateTime }
    } | Sort-Object -Property Time -Descending)
    if ($completed.Count -eq 0) {
        $date = 'No backup on record.'; $status = 'Warning'; $detail = 'No completed backup task was found in SDDC Manager task history.'
    } else {
        $latest = $completed[0]
        $date = $latest.Time.ToString('o')
        $ageHours = ($Now - $latest.Time).TotalHours
        $status = 'Pass'; $detail = 'The last backup succeeded within 24 hours.'
        $latestStatuses = @($completed | Where-Object Time -EQ $latest.Time | Select-Object -ExpandProperty Status -Unique)
        if ('Failed' -in $latestStatuses -and 'Successful' -in $latestStatuses) {
            $status = 'Fail'; $detail = 'Backup tasks with the latest completion time report both success and failure.'
        }
        elseif ($latest.Status -imatch 'failed') { $status = 'Fail'; $detail = 'The most recent backup task failed.' }
        elseif ($ageHours -gt 48) { $status = 'Fail'; $detail = 'The last successful backup is more than 48 hours old.' }
        elseif ($ageHours -gt 24) { $status = 'Warning'; $detail = 'The last successful backup is more than 24 hours old.' }
    }
    return [PSCustomObject]@{ Name = 'Last backup'; 'Last Backup Date' = $date; 'Backup Target' = $Destination; Status = $status; Detail = $detail }
}
