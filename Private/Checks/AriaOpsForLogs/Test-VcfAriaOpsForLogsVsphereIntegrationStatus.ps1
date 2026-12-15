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
function Test-VcfAriaOpsForLogsVsphereIntegrationStatus {

    <#
        .SYNOPSIS
        Reports the appliance's collection status for each configured vCenter integration.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForLogsTarget to connect to every Aria Operations for Logs instance
        declared on the environment (see Private/AriaOpsForLogsHelpers.ps1) and calls
        Get-VcfUpgradePrecheckAriaOpsForLogsVsphereIntegration (GET /api/v2/vsphere) against each.
        collectionStatus is reported text derived from stored event-monitor connection state.
        This read does not establish observation freshness or end-to-end ESX syslog ingestion.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations for Logs instance or vCenter Server integration is configured.
        - Pass: Returns 'Pass' if every configured integration reports collectionStatus 'Collecting'.
        - Warning: Returns 'Warning' for a target if any configured integration reports a
          collectionStatus other than 'Collecting', using collectionStatusDetails for the reason
          when present.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaOpsForLogsVsphereIntegrationStatus -Context $context
        .NOTES
        Compares the reported status with Collecting; localized text requires interpretation.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_vsphere_integration_status'
    $component = 'Aria Operations for Logs'

    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $integrations = Get-VcfUpgradePrecheckAriaOpsForLogsVsphereIntegration -Session $target.Session
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read vCenter integration status on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for vCenter Server integration status: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($integrations.Count -eq 0) {
            $row = [PSCustomObject]@{ Hostname = 'Not Configured'; CollectionStatus = 'Not Configured'; CollectionStatusDetails = 'Not Configured' }
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
                -TargetComponent $target.Fqdn -Detail "No vCenter Server integration is configured for $component." -SkipReasonTag 'no vCenter integration' -Rows @($row) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
        $flagged = [System.Collections.Generic.List[String]]::new()

        foreach ($integration in $integrations) {
            $status = if ($integration.collectionStatus) { $integration.collectionStatus } else { 'Not Configured' }
            $details = if ($integration.collectionStatusDetails) { $integration.collectionStatusDetails } else { 'Not Configured' }

            if ($status -ne 'Collecting') {
                $flagged.Add("`"$($integration.hostname)`" reports collection status `"$status`" ($details)")
            }

            $rows.Add([PSCustomObject]@{
                Hostname                = $integration.hostname
                CollectionStatus        = $status
                CollectionStatusDetails = $details
            })
        }

        if ($flagged.Count -eq 0) {
            $status = 'Pass'
            $detail = "All $($integrations.Count) vCenter Server integration(s) report collection status `"Collecting`"."
        } else {
            $status = 'Warning'
            $detail = ($flagged.ToArray()) -join '; '
        }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $target.Fqdn -Detail $detail -Rows $rows.ToArray() `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
