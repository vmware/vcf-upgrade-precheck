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
#region AriaOpsForLogs
function ConvertTo-VcfUpgradePrecheckLogsForwarderFinding {
    <#
        .SYNOPSIS
        Evaluates reported forwarder observations against the existing legacy policy.
        .DESCRIPTION
        Known IDLE/PENDING states, disabled SSL or a small cache warn. Missing or malformed
        evidence Fail; scalar known observations remain visible. The policy does not establish
        current destination health, complete worker coverage or native upgrade applicability.
        .PARAMETER Forwarder
        One projected forwarder observation from the collector.
        .PARAMETER MinimumDiskCacheBytes
        Existing decimal cache policy, default two billion bytes.
        .EXAMPLE
        $finding = ConvertTo-VcfUpgradePrecheckLogsForwarderFinding -Forwarder $forwarder
        .NOTES
        No destination connection, configuration write or statistic reset is performed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Forwarder,
        [Parameter()] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$MinimumDiskCacheBytes = 2000000000
    )

    $name = 'Unknown'
    $hostName = 'Unknown'
    if ($Forwarder.name -is [String]) { $name = $Forwarder.name }
    if ($Forwarder.host -is [String]) { $hostName = $Forwarder.host }
    $state = 'Unknown'
    $ssl = 'Unknown'
    $cacheBytes = 'Unknown'
    $cacheGB = 'Unknown'
    $forwarded = 'Unknown'
    $dropped = 'Unknown'
    $hasUnknown = $false
    $details = [Collections.Generic.List[String]]::new()
    $stats = $Forwarder.forwarderStats
    if (($stats -is [PSCustomObject] -or $stats -is [Collections.IDictionary]) -and $stats.state -is [String] -and $stats.state -cin @('ACTIVE','PENDING','IDLE')) {
        $state = $stats.state
        if ($state -cne 'ACTIVE') { $details.Add("`"$name`" reports forwarder status `"$state`"") }
    } else { $hasUnknown = $true; $details.Add("`"$name`" does not report a recognized forwarder state") }
    if ($Forwarder.sslEnabled -is [Bool]) {
        $ssl = $Forwarder.sslEnabled
        if (-not $ssl) { $details.Add("`"$name`" does not have SSL enabled") }
    } else { $hasUnknown = $true; $details.Add("`"$name`" does not report Boolean SSL enablement") }
    if (($Forwarder.diskCacheSize -is [Int] -or $Forwarder.diskCacheSize -is [Int64]) -and $Forwarder.diskCacheSize -ge 0) {
        $cacheBytes = $Forwarder.diskCacheSize
        $cacheGB = [Math]::Round($cacheBytes / 1000000000, 2)
        if ($cacheBytes -lt $MinimumDiskCacheBytes) { $details.Add("`"$name`" has $cacheBytes bytes of disk cache; at least 2 GB ($MinimumDiskCacheBytes bytes) is required") }
    } else { $hasUnknown = $true; $details.Add("`"$name`" does not report a disk cache size") }
    if (($stats.logsForwarded -is [Int] -or $stats.logsForwarded -is [Int64]) -and $stats.logsForwarded -ge 0) { $forwarded = $stats.logsForwarded }
    else { $hasUnknown = $true; $details.Add("`"$name`" does not report a valid forwarded-event counter") }
    if (($stats.logsDropped -is [Int] -or $stats.logsDropped -is [Int64]) -and $stats.logsDropped -ge 0) { $dropped = $stats.logsDropped }
    else { $hasUnknown = $true; $details.Add("`"$name`" does not report a valid dropped-event counter") }
    $status = 'Pass'
    if ($hasUnknown) { $status = 'Fail' }
    elseif ($details.Count -gt 0) { $status = 'Warning' }
    $detail = 'Reported activity and configured settings meet the legacy policy.'
    if ($details.Count -gt 0) { $detail = $details -join '; ' }
    return [PSCustomObject]@{ Name = $name; Host = $hostName; State = $state; LogsForwarded = $forwarded; LogsDropped = $dropped; SslEnabled = $ssl; DiskCacheGB = $cacheGB; DiskCacheBytes = $cacheBytes; Status = $status; Detail = $detail }
}
function Test-VcfAriaOpsForLogsLogForwarderStatus {
    <#
        .SYNOPSIS
        Evaluates configured legacy Logs forwarders and preserves unavailable observations.
        .DESCRIPTION
        Uses one extended-statistics read per configured endpoint and evaluates reported activity,
        Boolean SSL and the existing two-billion-byte cache policy. ACTIVE describes recent
        aggregate activity; IDLE may reflect ten minutes without traffic. These are legacy policy
        findings, not proof of current delivery or a native target upgrade prerequisite.
        .PARAMETER Context
        Current check context and declared legacy Logs endpoints.
        .PARAMETER DisplayName
        Optional result name.
        .EXAMPLE
        Test-VcfAriaOpsForLogsLogForwarderStatus -Context $context
        .NOTES
        VCF 5/vSphere only. Missing statistics can follow a native RPC failure and remain Fail.
        Does not call testConnection, trust certificates, reset statistics or edit configuration.
        .OUTPUTS
        [Object[]] One result per configured endpoint.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_log_forwarder_status'
    $component = 'Aria Operations for Logs'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy forwarding policy does not establish VCF 9.0 owned-node or target upgrade readiness.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $results = foreach ($target in $targets) {
        $resultDisplayName = $DisplayName
        if ($targets.Count -gt 1) { $resultDisplayName = "$DisplayName ($($target.Name))" }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Component $component -DisplayName $resultDisplayName `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError -StartedAt $startedAt -CompletedAt (Get-Date)
            continue
        }
        try { $forwarders = @(Get-VcfUpgradePrecheckAriaOpsForLogsLogForwarder -Session $target.Session) }
        catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Component $component -DisplayName $resultDisplayName `
                -TargetComponent $target.Fqdn -Remediation "Verify that the scan account can read the log forwarder configuration on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for log forwarder status: $($_.Exception.Message)" -StartedAt $startedAt -CompletedAt (Get-Date)
            continue
        }
        if ($forwarders.Count -eq 0) {
            $row = [PSCustomObject]@{ Name = 'Not Configured'; Host = 'Not Configured'; State = 'Not Configured'; LogsForwarded = 'Not Configured'; LogsDropped = 'Not Configured'; SslEnabled = 'Not Configured'; DiskCacheGB = 'Not Configured'; DiskCacheBytes = 'Not Configured'; Status = 'Skipped' }
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $resultDisplayName `
                -TargetComponent $target.Fqdn -Detail "No log forwarder is configured for $component." -SkipReasonTag 'no log forwarder' -Rows @($row) -StartedAt $startedAt -CompletedAt (Get-Date)
            continue
        }
        $rows = @($forwarders | ForEach-Object { ConvertTo-VcfUpgradePrecheckLogsForwarderFinding -Forwarder $_ })
        $problems = @($rows | Where-Object Status -ne 'Pass')
        $status = 'Pass'
        $detail = "All $($forwarders.Count) log forwarder(s) report forwarder status `"ACTIVE`", SSL enabled, and at least 2 GB of disk cache."
        if (@($rows | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
        elseif ($problems.Count -gt 0) { $status = 'Warning' }
        if ($problems.Count -gt 0) { $detail = ($problems.Detail) -join '; ' }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -Component $component -DisplayName $resultDisplayName `
            -TargetComponent $target.Fqdn -Detail $detail -Rows $rows -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    return @($results)
}
#endregion
