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
#region NsxtAlarm
function Get-VcfUpgradePrecheckNsxAlarmAssessment {
    <#
        .SYNOPSIS
        Evaluates native upgrade event rules separately from general alarm health.
        .DESCRIPTION
        OPEN and ACKNOWLEDGED native upgrade events have no age limit. Other OPEN
        alarms use the configured lookback and severity. Invalid state or time stays visible.
        .PARAMETER Alarm
        Native Manager alarm object.
        .PARAMETER CutoffMilliseconds
        Earliest reporting time for general health alarms.
        .PARAMETER UpgradeRules
        Exact feature.event identifiers and their native finding severities.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxAlarmAssessment -Alarm $alarm -CutoffMilliseconds $cutoff -UpgradeRules $rules
        .NOTES
        Returns a scalar evidence row or no output for an excluded alarm.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Alarm,
        [Parameter(Mandatory = $true)] [Int64]$CutoffMilliseconds,
        [Parameter(Mandatory = $true)] [Hashtable]$UpgradeRules
    )

    $state = ([String]$Alarm.status).Trim().ToUpperInvariant()
    if ($state -in @('RESOLVED', 'SUPPRESSED')) { return }
    $eventId = "$($Alarm.feature_name).$($Alarm.event_type)"
    $isUpgradeEvent = $UpgradeRules.ContainsKey($eventId)
    if ($state -eq 'ACKNOWLEDGED' -and -not $isUpgradeEvent) { return }
    $severity = ([String]$Alarm.severity).Trim().ToUpperInvariant()
    if (-not $severity) { $severity = 'Unknown' }
    $status = 'Warning'
    if ($severity -in @('CRITICAL', 'HIGH')) { $status = 'Fail' }
    $finding = 'General health'
    if ($isUpgradeEvent) { $status = $UpgradeRules[$eventId]; $finding = 'Native upgrade event' }
    $reportedAt = 0L
    $lastReported = ''
    $validTime = $true
    if ($null -ne $Alarm.last_reported_time) {
        $validTime = [Int64]::TryParse([String]$Alarm.last_reported_time, [Ref]$reportedAt) -and $reportedAt -ge 0
        if ($validTime) {
            try { $lastReported = [DateTimeOffset]::FromUnixTimeMilliseconds($reportedAt).UtcDateTime.ToString('yyyy-MM-dd') }
            catch { $validTime = $false }
        }
    }
    if ($state -notin @('OPEN', 'ACKNOWLEDGED') -or -not $validTime) {
        $status = 'Fail'; $finding = 'Alarm state or reporting time could not be verified'
    } elseif (-not $isUpgradeEvent -and $null -ne $Alarm.last_reported_time -and $reportedAt -lt $CutoffMilliseconds) { return }
    if (-not $eventId.Trim('.')) { $eventId = 'Unknown' }
    return [PSCustomObject]@{
        Node = [String]$Alarm.node_display_name; EventId = $eventId; AlarmState = $state
        Severity = $severity; Summary = [String]$Alarm.summary; LastReported = $lastReported; Status = $status; Finding = $finding
    }
}
function Test-VcfNsxtAlarm {
    <#
        .SYNOPSIS
        Checks upgrade-relevant and general NSX Manager alarms.
        .DESCRIPTION
        Retrieves paginated OPEN and ACKNOWLEDGED alarms. Native upgrade event rules use
        exact feature/event IDs without an age limit. Other OPEN alarms use severity and
        the configured lookback. The report keeps verified alarms when a later query fails.
        .PARAMETER AlertLookbackDays
        General OPEN alarm lookback in days; native upgrade events are never age-filtered.
        .PARAMETER Context
        Current NSX environment.
        .PARAMETER DisplayName
        Optional result display name.
        .EXAMPLE
        Test-VcfNsxtAlarm -Context $context -AlertLookbackDays 30
        .NOTES
        Native event severities follow the NSX QE 9.1.0 upgrade catalog. This read-only
        assessment does not acknowledge alarms or claim complete target-bundle coverage.
        .OUTPUTS
        [PSObject] Alarm assessment with grouped scalar evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [ValidateRange(1, 365)] [Int]$AlertLookbackDays = 30,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_alarm'
    $nsxFqdn = ''
    $cutoff = [DateTimeOffset]::UtcNow.AddDays(-$AlertLookbackDays).ToUnixTimeMilliseconds()
    $rules = @{
        'manager_health.duplicate_ip_address' = 'Fail'
        'manager_health.manager_config_disk_usage_very_high' = 'Fail'
        'password_management.password_expired' = 'Fail'
        'manager_health.manager_cpu_usage_very_high' = 'Warning'
        'manager_health.manager_disk_usage_very_high' = 'Warning'
        'manager_health.manager_memory_usage_very_high' = 'Warning'
        'password_management.password_is_about_to_expire' = 'Warning'
    }
    try { $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context }
    catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $coverage = @{ Complete = $false }
    try {
        $alarms = @(Get-VcfUpgradePrecheckNsxAlarm -Context $Context -Server $nsxFqdn -IncludeAcknowledged -Coverage $coverage)
        $assessments = @(foreach ($alarm in $alarms) {
            Get-VcfUpgradePrecheckNsxAlarmAssessment -Alarm $alarm -CutoffMilliseconds $cutoff -UpgradeRules $rules
        })
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $rows = @($assessments | Group-Object EventId, AlarmState, Summary, Severity, Status, Finding | ForEach-Object {
        $first = $_.Group[0]
        [PSCustomObject]@{
            Nodes = ($_.Group.Node | Where-Object { $_ } | Sort-Object -Unique) -join ', '
            EventId = $first.EventId; AlarmState = $first.AlarmState; Severity = $first.Severity; Summary = $first.Summary
            Count = $_.Count; LastReported = [String]($_.Group.LastReported | Sort-Object -Descending | Select-Object -First 1)
            Status = $first.Status; Finding = $first.Finding
        }
    })
    $states = @($rows | ForEach-Object Status)
    if (-not $coverage.Complete) { $states += 'Error' }
    elseif ($states.Count -eq 0) { $states += 'Pass' }
    $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status $states
    $detail = if ($coverage.Complete) { 'No applicable NSX Manager alarms were found.' } else { 'NSX Manager alarm coverage is incomplete. Restore inventory access and rerun the check.' }
    if ($rows.Count -gt 0) {
        $findings = ($rows | ForEach-Object { "$($_.Summary) (x$($_.Count)): $($_.Status)" }) -join '; '
        $detail = if ($coverage.Complete) { $findings } else { "$detail $findings" }
    }
    $detail = "$detail Upgrade event rules have no age limit; general OPEN alarms are last reported within the last $AlertLookbackDays day(s)."
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $nsxFqdn -Detail $detail `
        -Rows $rows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
#endregion
