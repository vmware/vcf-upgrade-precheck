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
function ConvertTo-VcfUpgradePrecheckBackupJobRow {
    <#
        .SYNOPSIS
        Projects complete backup metadata into safe, dated job rows.
        .DESCRIPTION
        Validates native task states and UTC timestamps. Uses the shared date parser and
        removes URI credentials, query and fragment from displayed backup locations.
        .PARAMETER JobDetails
        Complete native job-ID map.
        .PARAMETER Now
        UTC observation time after the API read.
        .OUTPUTS
        [Object[]] Normalized jobs without credentials or native diagnostics.
        .EXAMPLE
        $rows = @(ConvertTo-VcfUpgradePrecheckBackupJobRow -JobDetails $details -Now ([DateTime]::UtcNow))
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$JobDetails,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $nowUtc = $Now.ToUniversalTime()
    $dateFields = @('StartTime', 'EndTime')
    $knownStates = @('PENDING', 'RUNNING', 'BLOCKED', 'SUCCEEDED', 'FAILED')
    $completedStates = @('SUCCEEDED', 'FAILED')
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($entry in $JobDetails.GetEnumerator()) {
        $job = $entry.Value
        $status = ([String]$job.Status).ToUpperInvariant()
        if ([String]::IsNullOrWhiteSpace([String]$entry.Key) -or $null -eq $job -or
            $status -notin $knownStates) {
            throw [IO.InvalidDataException]::new('Backup identity or task status is unavailable.')
        }
        $dates = @{}
        foreach ($field in $dateFields) {
            $dates[$field] = $null
            if ($null -eq $job.$field) { continue }
            $text = [String]$job.$field
            if ($job.$field -is [DateTime] -or $job.$field -is [DateTimeOffset]) { $text = $job.$field.ToString('o', $culture) }
            $date = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $text
            if ($null -eq $date -or $date -gt $nowUtc -or $date -eq [DateTime]::MinValue) {
                throw [IO.InvalidDataException]::new('Backup timestamp is missing, invalid or in the future.')
            }
            $dates[$field] = $date
        }
        if ($null -ne $dates.StartTime -and $null -ne $dates.EndTime -and $dates.EndTime -lt $dates.StartTime) {
            throw [IO.InvalidDataException]::new('Backup end time precedes its start.')
        }
        $time = $dates.EndTime; $source = 'End time'
        if ($null -eq $time) { $time = $dates.StartTime; $source = 'Start time' }
        if ($null -eq $time) {
            $source = 'Not reported'
            if ($status -in $completedStates) { throw [IO.InvalidDataException]::new('A completed backup has no usable timestamp.') }
        }
        $target = 'Not reported'
        $uri = $null
        if ([Uri]::TryCreate([String]$job.Location, [UriKind]::Absolute, [Ref]$uri)) {
            $display = [UriBuilder]::new($uri)
            $display.UserName = ''; $display.Password = ''; $display.Query = ''; $display.Fragment = ''
            $target = $display.Uri.AbsoluteUri
        }
        $rows.Add([PSCustomObject]@{ JobId = [String]$entry.Key; Status = $status; Type = [String]$job.Type; Time = $time; TimeSource = $source; Target = $target })
    }
    return @($rows.ToArray() | Sort-Object Time -Descending)
}
function Get-VcfUpgradePrecheckVcenterBackupOutcome {
    <#
        .SYNOPSIS
        Evaluates reported vCenter backup completion and age without rounded boundaries.
        .DESCRIPTION
        Uses the configured legacy age or VCF9 default 24/72-hour warning/failure windows.
        No successful history warns in VCF9. A later failed job warns;
        unknown evidence throws for the caller to report Fail. Empty history proves no reported
        backup, not that a backup has never existed.
        .PARAMETER JobDetails
        Complete native backup job map.
        .PARAMETER MaxBackupAgeHours
        Legacy age policy in hours; default 24. VCF9 uses fixed 24/72-hour defaults.
        .PARAMETER Vcf9Policy
        Applies VCF9 backup readiness policy without asserting native NDU applicability.
        .PARAMETER Now
        UTC observation time after collection.
        .OUTPUTS
        [PSCustomObject] Status, detail and bounded report rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterBackupOutcome -JobDetails $details -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$JobDetails,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 8760)] [Int]$MaxBackupAgeHours = 24,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [Switch]$Vcf9Policy
    )

    $jobs = @(ConvertTo-VcfUpgradePrecheckBackupJobRow -JobDetails $JobDetails -Now $Now)
    $missingStatus = 'Fail'
    $criticalAgeHours = 72
    if ($Vcf9Policy) { $missingStatus = 'Warning'; $MaxBackupAgeHours = 24 }
    if ($jobs.Count -eq 0) { return [PSCustomObject]@{ Status = $missingStatus; Detail = 'vCenter reports no backup jobs. Verify a current recoverable backup before upgrading.'; Rows = @() } }
    $successes = @($jobs | Where-Object Status -eq 'SUCCEEDED')
    $lastSuccess = $successes | Select-Object -First 1
    $focus = $lastSuccess
    $status = $missingStatus; $detail = "None of the $($jobs.Count) reported vCenter backup job(s) completed successfully."
    if ($null -ne $lastSuccess) {
        $age = ($Now.ToUniversalTime() - $lastSuccess.Time).TotalHours
        $displayAge = [Math]::Round($age, 1)
        if ($age -gt $MaxBackupAgeHours) {
            $uncertain = $successes | Where-Object TimeSource -eq 'Start time' | Select-Object -First 1
            $detail = "The last successful vCenter backup is older than the $MaxBackupAgeHours-hour limit."
            if ($Vcf9Policy) {
                $status = 'Warning'
                $detail = "The last successful vCenter backup is $displayAge hours old: above the 24-hour warning limit and within the 72-hour failure limit."
                if ($age -gt $criticalAgeHours) {
                    $status = 'Fail'
                    $detail = "The last successful vCenter backup is older than the 72-hour failure limit. Obtain a current file-based backup before upgrading."
                }
            }
            if ($null -ne $uncertain) {
                $status = 'Fail'; $focus = $uncertain
                $detail = "A successful backup ($($uncertain.JobId)) has no completion time, and its start is outside the $MaxBackupAgeHours-hour window. Verify its completion time in VAMI."
            }
        } else {
            $uncertain = $jobs | Where-Object { $_.Status -eq 'FAILED' -and $_.TimeSource -eq 'Start time' -and $_.Time -le $lastSuccess.Time } | Select-Object -First 1
            $laterFailure = $jobs | Where-Object { $_.Status -eq 'FAILED' -and $_.Time -gt $lastSuccess.Time } | Select-Object -First 1
            $status = 'Pass'; $detail = "The last successful vCenter backup finished $displayAge hours ago."
            if ($lastSuccess.TimeSource -eq 'Start time') {
                $detail = "The last successful vCenter backup started $displayAge hours ago; its completion time was not reported."
            }
            if ($null -ne $uncertain) {
                $status = 'Fail'; $focus = $uncertain
                $detail = "A failed backup ($($uncertain.JobId)) has no completion time, so its order relative to the recent success is unknown. Verify backup history in VAMI."
            } elseif ($null -ne $laterFailure) {
                $status = 'Warning'; $detail = "The last successful vCenter backup was $displayAge hours ago, but a later backup job ($($laterFailure.JobId)) failed."
            }
        }
    }
    if ($Vcf9Policy -and @($successes | Where-Object TimeSource -ne 'End time').Count -gt 0) {
        $status = 'Fail'
        $detail = 'A successful backup has no completion time. Verify complete backup history in VAMI before assessing the 24/72-hour windows.'
    }
    $shown = @($jobs | Select-Object -First 5)
    foreach ($required in @($lastSuccess, $focus)) {
        if ($null -ne $required -and $required.JobId -notin $shown.JobId) { $shown += $required }
    }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $rows = @($shown | ForEach-Object {
        $completed = 'Not reported'
        if ($_.TimeSource -eq 'End time') { $completed = $_.Time.ToString('yyyy-MM-dd HH:mm:ss', $culture) }
        if ($_.TimeSource -eq 'Start time') { $completed = "Not reported; started $($_.Time.ToString('yyyy-MM-dd HH:mm:ss', $culture)) UTC" }
        [PSCustomObject]@{
            'Job ID' = $_.JobId; Status = $_.Status; Type = $_.Type
            'Completed (UTC)' = $completed; Target = $_.Target
        }
    })
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
}
function Get-VcfUpgradePrecheckVcenterBackupIsolationRow {
    <#
        .SYNOPSIS
        Evaluates current recovery destinations against the owning SDDC Manager.
        .DESCRIPTION
        Checks the newest reported attempt and latest successful backup, including tied
        timestamps and undated active attempts. Superseded destinations do not establish
        current isolation. Applies to VCF5 and VCF9; standalone vSphere has no manager
        comparison. Unusable history or destination evidence reports Fail.
        .PARAMETER Context
        The owning environment and SDDC Manager identity.
        .PARAMETER JobDetails
        Complete native backup job map from the existing history request.
        .PARAMETER Now
        UTC observation time shared with the history evaluation.
        .OUTPUTS
        [Object[]] Independent isolation evidence rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterBackupIsolationRow -Context $context -JobDetails $details -Now ([DateTime]::UtcNow)
        .NOTES
        Reuses the NSX backup endpoint identity comparator and bounded DNS resolver.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$JobDetails,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    if ($Context.Mode -notin @('VCF5', 'VCF9')) { return @() }
    try {
        $jobs = @(ConvertTo-VcfUpgradePrecheckBackupJobRow -JobDetails $JobDetails -Now $Now)
    } catch {
        return @([PSCustomObject]@{ 'Job ID' = ''; Status = 'Fail'; Type = 'Destination isolation'; Target = 'Not verified'; Detail = 'Backup ordering cannot be verified; destination isolation is unknown.' })
    }
    if ($jobs.Count -eq 0) { return @() }
    $latestTime = $jobs[0].Time
    $latestSuccess = $jobs | Where-Object Status -eq 'SUCCEEDED' | Select-Object -First 1
    $selected = @($jobs | Where-Object { $null -eq $_.Time -or $_.Time -eq $latestTime -or ($_.Status -eq 'SUCCEEDED' -and $_.Time -eq $latestSuccess.Time) })
    $identities = @{}
    return @(foreach ($job in $selected) {
        $uri = $null
        $finding = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Backup destination has no usable absolute URI with a server identity.' }
        if ([Uri]::TryCreate($job.Target, [UriKind]::Absolute, [Ref]$uri) -and -not [String]::IsNullOrWhiteSpace($uri.Host)) {
            $server = $uri.DnsSafeHost
            if (-not $identities.ContainsKey($server)) {
                $identities[$server] = Get-VcfUpgradePrecheckNsxBackupDestinationStatus -Context $Context -Server $server
            }
            $finding = $identities[$server]
        }
        [PSCustomObject]@{
            'Job ID' = $job.JobId; Status = $finding.Status; Type = 'Destination isolation'
            Target = $job.Target; Detail = $finding.Detail
        }
    })
}
function Get-VcfUpgradePrecheckVcenterBackupCombinedOutcome {
    <#
        .SYNOPSIS
        Preserves independent backup history and destination isolation findings.
        .DESCRIPTION
        Confirmed failures take precedence over unverifiable evidence, Warning and Pass. History parsing
        errors remain visible while destination evaluation uses the same collected response.
        .PARAMETER Context
        The owning environment and SDDC Manager identity.
        .PARAMETER JobDetails
        Complete native backup job map.
        .PARAMETER MaxBackupAgeHours
        Legacy backup age policy in hours.
        .PARAMETER Now
        UTC observation time after collection.
        .OUTPUTS
        [PSCustomObject] Combined status, detail and evidence rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterBackupCombinedOutcome -Context $context -JobDetails $details -Now ([DateTime]::UtcNow)
        .NOTES
        Standalone vSphere retains history-only evaluation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$JobDetails,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 8760)] [Int]$MaxBackupAgeHours = 24,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    try {
        $history = Get-VcfUpgradePrecheckVcenterBackupOutcome -JobDetails $JobDetails -MaxBackupAgeHours $MaxBackupAgeHours -Now $Now -Vcf9Policy:($Context.Mode -eq 'VCF9')
    } catch {
        $history = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Backup history cannot be verified. Review task states and timestamps in VAMI.'; Rows = @() }
    }
    $isolation = @(Get-VcfUpgradePrecheckVcenterBackupIsolationRow -Context $Context -JobDetails $JobDetails -Now $Now)
    if ($isolation.Count -eq 0) { return $history }
    $status = 'Pass'
    $states = @($history.Status) + @($isolation.Status)
    foreach ($severity in @('Fail', 'Warning')) {
        if ($severity -in $states) { $status = $severity; break }
    }
    $detail = "$($history.Detail) Destination isolation: $(($isolation | ForEach-Object { "$($_.'Job ID'): $($_.Status)" }) -join '; ')."
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = @($history.Rows) + $isolation }
}
function Get-VcfUpgradePrecheckVcenterBackupSchedule {
    <#
        .SYNOPSIS
        Reads the backup schedule map from the vCenter appliance SDK.
        .PARAMETER Server
        The connected vCenter FQDN.
        .OUTPUTS
        [System.Collections.IDictionary] The schedule map.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    return Invoke-ListRecoveryBackupSchedules -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVcenterBackupScheduleRow {
    <#
        .SYNOPSIS
        Reports whether vCenter has an active file-based backup schedule with a destination.
        .PARAMETER Server
        The connected vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] Backup configuration evidence without location or credential details.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $state = 'Not assessed'
    try {
        $schedules = Get-VcfUpgradePrecheckVcenterBackupSchedule -Server $Server
        if ($schedules -is [System.Collections.IDictionary]) {
            $state = 'Not configured'
            foreach ($schedule in $schedules.Values) {
                if ($schedule.Enable -is [Bool] -and -not $schedule.Enable) { continue }
                $location = $null
                if ($schedule.Enable -is [Bool] -and $schedule.Enable -and $null -ne $schedule.RecurrenceInfo -and
                    [Uri]::TryCreate([String]$schedule.Location, [UriKind]::Absolute, [Ref]$location) -and $location.Host) {
                    $state = 'Configured'
                    break
                }
                $state = 'Not assessed'
            }
        }
    } catch {
        $state = 'Not assessed'
    }
    return [PSCustomObject]@{ Type = 'Backup configuration'; Status = $state }
}
function Test-VcfVcenterRecentBackup {

    <#
        .SYNOPSIS
        Verifies that each vCenter has a reported successful backup within the age policy.

        .DESCRIPTION
        Reads the current and historical backup jobs from every vCenter
        (GET /api/appliance/recovery/backup/job/details) via Get-VcfUpgradePrecheckApplianceBackupJobDetail
        and evaluates the most recent job with a SUCCEEDED status. Reads the schedule for restore
        guidance. The job end time is used, falling
        back to the start time when it is missing.

        Outcome behavior (per vCenter):
        - Pass: The latest successful backup finished no more than MaxBackupAgeHours ago.
        - Warning: The latest successful backup is recent, but a later backup job failed.
        - Fail (VCF5/vSphere): No successful job or the latest success exceeds MaxBackupAgeHours.
        - VCF9: No successful history warns; age over 24 through 72 hours warns; over 72 fails.
          Requires completion timestamps. Uses default NDU age windows as readiness policy,
          without asserting ELM, effective custom settings or upgrade-method applicability.
        - Warning (VCF5/VCF9): The destination for a newest attempt or latest successful backup
          matches the owning SDDC Manager by normalized hostname or resolved IPv4/IPv6 address.
        - Fail: Backup history, task state, timestamps or destination identity cannot be verified.
          Fail takes precedence over Warning in the combined result.

        Applies to VCF5, vSphere and VCF9.0 through the public appliance API and existing vCenter connection.
        Delegates per-vCenter execution and result packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER MaxBackupAgeHours
        Legacy maximum backup age in hours. Default 24. VCF9 uses fixed 24/72-hour defaults.

        .OUTPUTS
        [PSObject] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
        .EXAMPLE
        Test-VcfVcenterRecentBackup -Context $context -MaxBackupAgeHours 24
        .NOTES
        VCF5 and vSphere use the configured legacy age policy; VCF9 uses its distinct policy.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 8760)] [Int]$MaxBackupAgeHours = 24
    )

    $results = Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_recent_backup' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        try {
            $details = Get-VcfUpgradePrecheckApplianceBackupJobDetail -Server $VCenterFqdn
            $outcome = Get-VcfUpgradePrecheckVcenterBackupCombinedOutcome -Context $Context -JobDetails $details -MaxBackupAgeHours $MaxBackupAgeHours -Now ([DateTime]::UtcNow)
        } catch {
            $outcome = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify complete vCenter backup history. Check API access and review backup jobs in VAMI, then rerun.'; Rows = @() }
        }
        $outcome.Rows = @($outcome.Rows) + (Get-VcfUpgradePrecheckVcenterBackupScheduleRow -Server $VCenterFqdn)
        return $outcome
    }
    foreach ($result in $results) {
        if ($result.Rows.'Job ID' -match '\S') {
            $result.RowsCaption = 'vCenter assigns a Job ID to each backup attempt. Use it to find the attempt in backup history. The backup configuration row has no Job ID.'
        }
    }
    return $results
}
