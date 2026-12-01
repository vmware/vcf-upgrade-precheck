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
        The scope includes every monitored resource in this Operations instance.
        .PARAMETER AlertLookbackDays
        Only alerts started within this many days are evaluated (1 through 365, default 30).
        .PARAMETER Connection
        Authenticated Operations SDK connection.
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
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_active_critical_alert'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $response = Get-VcfUpgradePrecheckOperationsCriticalAlert -Connection $Connection -LookbackDays $AlertLookbackDays
        $returnedAlerts = @($response._Alerts)
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read all VCF Operations alert pages. Check its connection and credentials.'
    }
    $alerts = @($returnedAlerts | Where-Object { [String]::IsNullOrWhiteSpace([String]$_.Status) -or [String]$_.Status -eq 'ACTIVE' })
    $ignoredAlerts = $returnedAlerts.Count - $alerts.Count
    $rows = [System.Collections.Generic.List[Object]]::new()
    $resourceNames = @{}
    $unresolvedNames = 0
    $unverifiedAlerts = 0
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
        $rowStatus = 'Fail'
        if (-not ($state -eq 'ACTIVE' -and $level -in @('CRITICAL', 'IMMEDIATE') -and [Guid]::TryParse([String]$alert.AlertId, [ref]$alertId))) {
            $unverifiedAlerts++
        }
        $started = 'Not reported'
        try { $started = ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $alert.StartTimeUTC } catch { $started = 'Invalid timestamp' }
        $rows.Add([PSCustomObject]@{
            Alert = [String]$alert.AlertDefinitionName; Resource = $resourceNames[$resourceId]
            Criticality = $level; 'Started (UTC)' = $started; Status = $rowStatus
        })
    }
    $states = @($rows | ForEach-Object { $_.Status })
    $status = if ('Fail' -in $states) { 'Fail' } else { 'Pass' }
    $detail = "Operations reported $($rows.Count) active Critical/Immediate alert(s) started within the last $AlertLookbackDays day(s) across all monitored resources."
    if ($unresolvedNames -gt 0) { $detail += " Names were unavailable for $unresolvedNames resource(s); their IDs remain visible." }
    if ($ignoredAlerts -gt 0) { $detail += " Ignored $ignoredAlerts returned alert(s) that are not active." }
    if ($unverifiedAlerts -gt 0) { $detail += ' Some alert identity or state data could not be verified.' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows @($rows.ToArray() | Sort-Object Resource, Alert) `
        -Detail $detail -CompletedAt (Get-Date)
}
#endregion
