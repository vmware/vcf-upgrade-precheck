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
#region AriaOps
function Test-VcfAriaOpsCriticalAlert {

    <#
        .SYNOPSIS
        Verifies that Aria Operations has no active Critical or Immediate alerts.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls Get-VcfUpgradePrecheckAriaOpsCriticalAlert (a thin wrapper
        around Invoke-VcfOpsQueryAlert) against each with a query for active alerts of
        'CRITICAL' or 'IMMEDIATE' criticality (using the Operations active-only filter, which excludes
        suspended and canceled alerts) whose start time is within the last AlertLookbackDays
        days (default 30), returning one result per target. The Detail states the window applied.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: Returns 'Pass' for a target if no active Critical/Immediate alerts are found.
        - Fail: Returns 'Fail' for a target if one or more active Critical/Immediate alerts are
          found.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        Builds a detailed breakdown table ('Rows') of every matching alert's definition name,
        resource name (resolved from the alert's ResourceId via Get-VcfUpgradePrecheckAriaOpsResource,
        since the alert itself only carries the raw id), criticality, and start time. Status is not
        listed because every row is Active by the query filter.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER AlertLookbackDays
        Only alerts that started within this many days are evaluated (1 through 365, default 30).

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$AlertLookbackDays = 30
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_critical_alert'
    $component = 'Aria Operations'
    $windowText = "started within the last $AlertLookbackDays day(s)"

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $collectionAction = 'Restore connectivity and read access to Aria Operations. Rerun the check to collect the alerts.'
    $locateAlert = 'Find the alert in Aria Operations by ID or by its definition and resource. Review its symptoms and recommendations to resolve the cause.'
    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Exception $target.ConnectError -Remediation $collectionAction `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $response = Get-VcfUpgradePrecheckAriaOpsCriticalAlert -Connection $target.Connection -LookbackDays $AlertLookbackDays
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "Failed to query $component for active critical alerts: $($_.Exception.Message)" -Remediation $collectionAction `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $alerts = @($response._Alerts)

        if ($alerts.Count -eq 0) {
            $status = 'Pass'
            $detail = "No open Critical or Immediate alerts $windowText were found in $component."
        } else {
            $status = 'Fail'
            $detail = "$($alerts.Count) Critical/Immediate alert(s) $windowText were found in $component."
        }

        $resourceNames = @{}
        foreach ($resourceId in @($alerts.ResourceId | Select-Object -Unique)) {
            $parsedResourceId = [Guid]::Empty
            if (-not [Guid]::TryParse($resourceId, [ref]$parsedResourceId)) {
                Write-LogMessage -Type DEBUG -Message "Skipping resource name resolution for $component resource id `"$resourceId`" - not a valid GUID (known VMware.Sdk.Vcf.Ops deserialization defect on Alert.ResourceId, see AriaOpsHelpers.ps1 file header)."
                continue
            }
            try {
                $resource = Get-VcfUpgradePrecheckAriaOpsResource -CredentialInfo $target.CredentialInfo -ResourceId $parsedResourceId
                $resourceName = [String]$resource.ResourceKey.Name
                $nameResourceId = [Guid]::Empty
                $lookupDetail = if ($null -eq $resource) { 'returned no resource object' }
                elseif ([String]::IsNullOrWhiteSpace($resourceName)) { 'returned a missing or blank resourceKey.name' }
                elseif ([Guid]::TryParse($resourceName, [ref]$nameResourceId) -and $nameResourceId -eq $parsedResourceId) { 'returned the resource ID as resourceKey.name' }
                if ($lookupDetail) {
                    Write-LogMessage -Type DEBUG -Message "$component resource lookup on `"$($target.Fqdn)`" for ID `"$resourceId`" $lookupDetail. Using the resource ID in the report."
                    continue
                }
                $resourceNames[$resourceId] = $resourceName
            } catch {
                $resourceNames[$resourceId] = $null
                Write-LogMessage -Type WARNING -Message "Could not resolve $component resource id `"$resourceId`" to a name: $($_.Exception.Message)"
            }
        }

        $rows = @(foreach ($alert in $alerts) {
            $resourceId = [String]$alert.ResourceId
            $resourceName = $resourceNames[$resourceId]
            $start = 'Not reported'
            $action = $locateAlert
            if ($null -ne $alert.StartTimeUTC) {
                try {
                    $start = (ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $alert.StartTimeUTC).Substring(0, 10)
                    $action = ''
                } catch { $start = 'Invalid timestamp' }
            }
            $alertId = [Guid]::Empty
            $hasAlertId = [Guid]::TryParse([String]$alert.AlertId, [ref]$alertId) -and $alertId -ne [Guid]::Empty
            [PSCustomObject]@{
                AlertDefinition = $alert.AlertDefinitionName
                Resource        = if ($resourceName) { $resourceName } else { $resourceId }
                Criticality     = $alert.AlertLevel
                StartTime       = $start
                'Alert ID'      = if ($hasAlertId) { $alertId.ToString() } else { 'Unavailable' }
                Action          = $action
            }
        })
        if ($rows.Action | Where-Object { $_ } | Select-Object -First 1) { $detail += ' Open Alerts to verify for alerts without a valid start time.' }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $target.Fqdn -Detail $detail -Rows $rows `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
