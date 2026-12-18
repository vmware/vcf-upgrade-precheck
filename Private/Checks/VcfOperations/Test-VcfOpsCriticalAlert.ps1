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
#region VCF Operations active critical alerts
function Test-VcfOpsCriticalAlert {

    <#
        .SYNOPSIS
        Reports active Critical and Immediate alerts in VCF Operations.
        .DESCRIPTION
        Reads alert pages for alerts started within the configured window (default 30 days) and resolves resource names through the public Operations API.
        Alerts reported with a state other than ACTIVE are excluded from the rows and counted in the detail.
        Includes every monitored resource returned by Operations, including Log Management resources.
        The report keeps verified alerts from completed pages when collection is incomplete.
        .PARAMETER AlertLookbackDays
        Only alerts started within this many days are evaluated (1 through 365, default 30).
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER EnvironmentType
        Installed VCF release family used in the report.
        .PARAMETER Fqdn
        Operations endpoint used as the report target.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception for resource-name requests.
        .OUTPUTS
        [PSCustomObject] One environment-level result with scalar alert rows.
        .EXAMPLE
        Test-VcfOpsCriticalAlert -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        Failed name resolution preserves the proven alert and its resource ID for review.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$AlertLookbackDays = 30,
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_active_critical_alert'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = $EnvironmentType; StartedAt = (Get-Date)
    }
    $coverage = @{ Complete = $false }
    try {
        $response = Get-VcfUpgradePrecheckOperationsCriticalAlert -Connection $Connection -LookbackDays $AlertLookbackDays -Coverage $coverage
        $returnedAlerts = @($response._Alerts)
    } catch {
        if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) {
            return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -CompletedAt (Get-Date) `
                -Detail 'Could not verify VCF Operations alert coverage.' `
                -Remediation 'Restore connectivity and read access to VCF Operations, then rerun the check to collect the alerts.'
        }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -CompletedAt (Get-Date) `
            -Exception 'Could not query VCF Operations alerts.' `
            -Remediation 'Restore connectivity and read access to VCF Operations, then rerun the check to collect the alerts.'
    }
    $alerts = @($returnedAlerts | Where-Object { [String]::IsNullOrWhiteSpace([String]$_.Status) -or [String]$_.Status -eq 'ACTIVE' })
    $ignoredAlerts = $returnedAlerts.Count - $alerts.Count
    $rows = [System.Collections.Generic.List[Object]]::new()
    $resourceNames = @{}
    $unresolvedNames = 0
    $unverifiedAlerts = 0
    $verifyAlert = 'Find the alert in VCF Operations by ID, resource, or start time. Confirm its status and criticality before applying a recommendation. If you cannot find it, restore alert visibility and rerun this check.'
    foreach ($alert in $alerts) {
        $resourceId = [String]$alert.ResourceId
        if (-not $resourceNames.ContainsKey($resourceId)) {
            $resourceNames[$resourceId] = $resourceId
            $parsedId = [Guid]::Empty
            if ([Guid]::TryParse($resourceId, [ref]$parsedId)) {
                try {
                    $resource = Get-VcfUpgradePrecheckOperationsResource -Connection $Connection -ResourceId $parsedId -AllowInsecureTls:$AllowInsecureTls
                    if (-not [String]::IsNullOrWhiteSpace([String]$resource.ResourceKey.Name)) {
                        $resourceNames[$resourceId] = [String]$resource.ResourceKey.Name
                    } else { $unresolvedNames++ }
                } catch { $unresolvedNames++ }
            } else {
                $resourceNames[$resourceId] = 'Resource unavailable'
                $unresolvedNames++
            }
        }
        $level = [String]$alert.AlertLevel
        $state = [String]$alert.Status
        $alertId = [Guid]::Empty
        $hasAlertId = [Guid]::TryParse([String]$alert.AlertId, [ref]$alertId) -and $alertId -ne [Guid]::Empty
        $action = ''
        $rowStatus = 'Fail'
        if (-not ($state -eq 'ACTIVE' -and $level -in @('CRITICAL', 'IMMEDIATE') -and $hasAlertId -and
                $resourceNames[$resourceId] -ne 'Resource unavailable' -and -not [String]::IsNullOrWhiteSpace([String]$alert.AlertDefinitionName))) {
            $unverifiedAlerts++
            $rowStatus = 'Warning'
            $action = $verifyAlert
        }
        $started = 'Not reported'
        try { $started = ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $alert.StartTimeUTC } catch { $started = 'Invalid timestamp' }
        $rows.Add([PSCustomObject]@{
            Alert = [String]$alert.AlertDefinitionName; Resource = $resourceNames[$resourceId]
            Criticality = $level; 'Started (UTC)' = $started
            'Alert ID' = $(if ($hasAlertId) { $alertId.ToString() } else { 'Unavailable' })
            Status = $rowStatus; Action = $action
        })
    }
    $states = @($rows | ForEach-Object Status)
    if (-not $coverage.Complete) {
        if ($coverage.RemoteFailure) { $states += 'Warning' }
        else { $states += 'Error' }
    }
    elseif ($states.Count -eq 0) { $states += 'Pass' }
    $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status $states
    $verifiedCount = $rows.Count - $unverifiedAlerts
    $detail = if ($coverage.Complete -and $unverifiedAlerts -eq 0) {
        "Operations reported $verifiedCount active Critical/Immediate alert(s) started within the last $AlertLookbackDays day(s) across all monitored resources."
    } elseif ($coverage.Complete) {
        "Operations verified $verifiedCount active Critical/Immediate alert(s). Other records need verification."
    } else {
        'VCF Operations alert coverage is incomplete. Restore connectivity and read access, then rerun the check.'
    }
    if (-not $coverage.Complete -and $verifiedCount -gt 0) { $detail += " The report shows $verifiedCount verified alert(s) from completed pages." }
    if ($unresolvedNames -gt 0) { $detail += " Names were unavailable for $unresolvedNames resource(s). The table shows their IDs when available." }
    if ($ignoredAlerts -gt 0) { $detail += " Ignored $ignoredAlerts returned alert(s) that are not active." }
    if ($unverifiedAlerts -gt 0) { $detail += " Open Alerts to verify for $unverifiedAlerts record(s) with incomplete identity, state, or criticality." }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows @($rows.ToArray() | Sort-Object Resource, Alert) `
        -Detail $detail -CompletedAt (Get-Date)
}
#endregion
