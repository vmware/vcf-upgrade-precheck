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
#region vCenter memory exhaustion
function Get-VcfUpgradePrecheckVcenterMemoryAlarmEvidence {
    <#
        .SYNOPSIS
        Reads root-level alarm definitions and retained states from one vCenter.
        .DESCRIPTION
        Uses public AlarmManager read methods with explicit owning-server scope. Alarm
        inventory and state collection fail independently; incomplete definitions remain visible.
        Binds each definition through its alarm reference and normalizes Key to that reference ID.
        .PARAMETER Server
        Connected owning vCenter endpoint.
        .OUTPUTS
        [PSCustomObject] Normalized alarm metadata, native states and collection errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterMemoryAlarmEvidence -Server 'vc.example.com'
        .NOTES
        GetAlarm and GetAlarmState return complete arrays, not event-history pages.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [String]$Server)

    $service = @(Get-View -Id ServiceInstance -Server $Server -Property Content.RootFolder, Content.AlarmManager -ErrorAction Stop)
    if ($service.Count -ne 1 -or -not $service[0].Content.RootFolder.Value -or -not $service[0].Content.AlarmManager.Value) {
        throw [IO.InvalidDataException]::new('The owning root folder or alarm manager is unavailable.')
    }
    $manager = @(Get-View -Id $service[0].Content.AlarmManager -Server $Server -ErrorAction Stop)
    if ($manager.Count -ne 1) { throw [IO.InvalidDataException]::new('A unique owning alarm manager is required.') }
    $root = $service[0].Content.RootFolder
    $result = [PSCustomObject]@{ Alarms = @(); States = @(); AlarmError = ''; StateError = '' }
    try {
        $references = @()
        $nativeReferences = $manager[0].GetAlarm($root)
        if ($null -ne $nativeReferences) { $references = @($nativeReferences) }
        $ids = @($references | ForEach-Object { [String]$_.Value })
        if (@($ids | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or @($ids | Select-Object -Unique).Count -ne $ids.Count) {
            throw [IO.InvalidDataException]::new('Alarm identities are incomplete or duplicated.')
        }
        if ($references.Count -gt 0) {
            $views = @(Get-View -Id $references -Server $Server -Property Info -ErrorAction Stop)
            $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
            foreach ($view in $views) {
                $id = [String]$view.MoRef.Value
                if ($id -cnotin $ids -or -not $seen.Add($id) -or $null -eq $view.Info -or
                    $view.Info.Alarm.Type -cne 'Alarm' -or [String]$view.Info.Alarm.Value -cne $id) {
                    $result.AlarmError = 'Alarm definition coverage or identity is incomplete.'
                    continue
                }
                $result.Alarms += [PSCustomObject]@{
                    Key = $id; SystemName = $view.Info.SystemName
                    Enabled = $view.Info.Enabled; LastModifiedTime = $view.Info.LastModifiedTime
                }
            }
            if ($seen.Count -ne $references.Count) { $result.AlarmError = 'Alarm definition coverage is incomplete.' }
        }
    } catch { $result.AlarmError = 'Alarm definitions could not be completely read.' }
    try {
        $nativeStates = $manager[0].GetAlarmState($root)
        if ($null -ne $nativeStates) { $result.States = @($nativeStates) }
    }
    catch { $result.StateError = 'Retained alarm states could not be read.' }
    return $result
}
function ConvertTo-VcfUpgradePrecheckMemoryAlarmTime {
    <#
        .SYNOPSIS
        Validates a typed SOAP alarm timestamp and normalizes it to UTC.
        .DESCRIPTION
        Missing, malformed, minimum and future timestamps remain unknown. SOAP dateTime
        fields returned without a DateTime kind represent UTC server timestamps.
        .PARAMETER Now
        UTC observation time.
        .PARAMETER Value
        Typed timestamp from the vSphere API.
        .OUTPUTS
        [DateTime] Valid UTC time or null.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckMemoryAlarmTime -Value $alarm.Time -Now ([DateTime]::UtcNow)
        .NOTES
        Text and numeric coercion cannot establish a native alarm timestamp.
    #>

    [CmdletBinding()]
    [OutputType([DateTime])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter()] [AllowNull()] [Object]$Value
    )

    if ($Value -is [DateTimeOffset]) { $time = $Value.UtcDateTime }
    elseif ($Value -is [DateTime]) {
        $time = $Value
        if ($time.Kind -eq [DateTimeKind]::Unspecified) { $time = [DateTime]::SpecifyKind($time, [DateTimeKind]::Utc) }
        $time = $time.ToUniversalTime()
    } else { return $null }
    if ($time -eq [DateTime]::MinValue -or $time -gt $Now.ToUniversalTime()) { return $null }
    return $time
}
function Get-VcfUpgradePrecheckVcenterMemoryStateRow {
    <#
        .SYNOPSIS
        Evaluates one retained memory alarm state against the native whole-day boundary.
        .DESCRIPTION
        Excludes states within one epoch second of alarm modification. Remaining states
        warn through 30 whole days; 31 whole days passes. Color and acknowledgement do not
        suppress the native state-age predicate.
        .PARAMETER Alarm
        Matching memory-exhaustion alarm definition.
        .PARAMETER Now
        UTC observation time.
        .PARAMETER State
        Retained state bound to the alarm by exact managed-object ID.
        .OUTPUTS
        [PSCustomObject] Scalar state evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterMemoryStateRow -Alarm $alarm -State $state -Now ([DateTime]::UtcNow)
        .NOTES
        Retained state age is not an exhaustive event-history audit.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Alarm,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [PSObject]$State
    )

    $row = [PSCustomObject]@{
        Endpoint = 'memory-exhaustion/state'
        Status = 'Fail'; Message = 'Alarm trigger or modification time cannot be verified.'
    }
    $time = ConvertTo-VcfUpgradePrecheckMemoryAlarmTime -Value $State.Time -Now $Now
    $modified = ConvertTo-VcfUpgradePrecheckMemoryAlarmTime -Value $Alarm.LastModifiedTime -Now $Now
    if ($null -eq $time -or $null -eq $modified) { return $row }
    $stateSecond = ([DateTimeOffset]$time).ToUnixTimeSeconds()
    $modifiedSecond = ([DateTimeOffset]$modified).ToUnixTimeSeconds()
    if ([Math]::Abs($stateSecond - $modifiedSecond) -le 1L) {
        $row.Status = 'Skipped'; $row.Message = 'Excluded: retained state is within one epoch second of an alarm edit.'
        return $row
    }
    $wholeDays = [Int64][Math]::Floor(($Now.ToUniversalTime() - $time).TotalDays)
    $row.Status = 'Pass'
    $row.Message = 'Retained state is older than 30 whole days.'
    if ($wholeDays -le 30L) {
        $row.Status = 'Warning'
        $row.Message = 'Memory-exhaustion state is within 30 whole days; review appliance memory before upgrading.'
    }
    return $row
}
function Get-VcfUpgradePrecheckVcenterMemoryExhaustionRow {
    <#
        .SYNOPSIS
        Evaluates memory alarm enablement and retained states independently.
        .DESCRIPTION
        Matches the native case-sensitive SystemName marker. Repeated definition IDs leave
        retained states unverified. Missing definitions warn and incomplete collection reports Fail.
        .PARAMETER Now
        Optional fixed UTC observation time for deterministic evaluation.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .OUTPUTS
        [Object[]] Scalar rows for the existing appliance health check.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterMemoryExhaustionRow -Server 'vc.example.com'
        .NOTES
        Disabled/missing alarms and recent states warn. No alarm settings are changed.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    try { $evidence = Get-VcfUpgradePrecheckVcenterMemoryAlarmEvidence -Server $Server }
    catch {
        return @([PSCustomObject]@{ Endpoint = 'memory-exhaustion/collection'; Status = 'Fail'; Message = 'Owning vCenter alarm definitions and retained states could not be read.' })
    }
    if (-not $PSBoundParameters.ContainsKey('Now')) { $Now = [DateTime]::UtcNow }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $alarms = @($evidence.Alarms | Where-Object { $_.SystemName -is [String] -and $_.SystemName.Contains('Memory Exhaustion on ') })
    if ($evidence.AlarmError) {
        $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/definitions'; Status = 'Fail'; Message = $evidence.AlarmError })
    } elseif ($alarms.Count -eq 0) {
        $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/alarm-enabled'; Status = 'Warning'; Message = 'No native memory-exhaustion alarm definition was found.' })
    }
    $alarmIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $duplicateIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($definition in $evidence.Alarms) {
        $id = [String]$definition.Key
        if ($id -and -not $alarmIds.Add($id)) { $null = $duplicateIds.Add($id) }
    }
    $byId = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
    foreach ($alarm in $alarms) {
        $id = [String]$alarm.Key
        if ([String]::IsNullOrWhiteSpace($id)) {
            $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/alarm-enabled'; Status = 'Fail'; Message = 'Alarm identity or enabled state is unavailable.' })
            continue
        }
        if ($duplicateIds.Contains($id)) { $byId[$id] = $null }
        else { $byId[$id] = $alarm }
    }
    $unknownState = $false
    foreach ($alarm in $byId.Values) {
        if ($null -eq $alarm) {
            $unknownState = $true
            $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/alarm-enabled'; Status = 'Fail'; Message = 'Multiple definitions share a memory-exhaustion alarm identity. The definition and its retained states could not be verified.' })
            continue
        }
        $status = 'Fail'; $message = 'Alarm identity or enabled state is unavailable.'
        if ($alarm.Enabled -is [Bool]) {
            $status = 'Pass'; $message = 'Memory-exhaustion alarm is enabled.'
            if (-not $alarm.Enabled) { $status = 'Warning'; $message = 'Memory-exhaustion alarm is disabled.' }
        }
        $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/alarm-enabled'; Status = $status; Message = $message })
    }
    $stateRows = @()
    foreach ($state in $evidence.States) {
        $id = [String]$state.Alarm.Value
        if ([String]::IsNullOrWhiteSpace($id)) { $unknownState = $true; continue }
        if ($byId.ContainsKey($id) -and $null -ne $byId[$id]) { $stateRows += Get-VcfUpgradePrecheckVcenterMemoryStateRow -Alarm $byId[$id] -State $state -Now $Now }
    }
    foreach ($row in $stateRows) { $rows.Add($row) }
    if ($evidence.StateError -or $evidence.AlarmError -or $unknownState) {
        $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/state-coverage'; Status = 'Fail'; Message = 'Complete state coverage cannot be verified; independent findings remain visible.' })
    } elseif ($stateRows.Count -eq 0 -or @($stateRows | Where-Object Status -ne 'Skipped').Count -eq 0) {
        $rows.Add([PSCustomObject]@{ Endpoint = 'memory-exhaustion/state'; Status = 'Pass'; Message = 'No matching retained states remain after the native edit filter; this is not a complete event history.' })
    }
    return $rows.ToArray()
}
#endregion
