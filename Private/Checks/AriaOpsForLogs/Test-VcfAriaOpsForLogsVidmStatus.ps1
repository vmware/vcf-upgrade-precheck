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
function Test-VcfAriaOpsForLogsVidmStatus {

    <#
        .SYNOPSIS
        Verifies that Aria Operations for Logs' vIDM auth-source integration, if configured, is
        actually connected.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForLogsTarget to connect to every Aria Operations for Logs instance
        declared on the environment (see Private/AriaOpsForLogsHelpers.ps1) and calls
        Get-VcfUpgradePrecheckAriaOpsForLogsVidmStatus (GET /api/v2/vidm/status) against each. The endpoint's state
        field is the appliance's own live assessment of the vIDM connection, not a static
        configuration read.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations for Logs instance is known at all.
        - Pass: Returns 'Pass' for a target if vIDM is not configured (state 'UNCONFIGURED' - a
          valid deployment state, not a failure), or if state is 'CONNECTED'.
        - Warning: Returns 'Warning' for a target if state is 'DISCONNECTED'.
        - Fail: Returns 'Fail' for failed queries or missing/unrecognized API states.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs instance.
        .EXAMPLE
        Test-VcfAriaOpsForLogsVidmStatus -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        Aria 8.x vIDM state does not validate VCF 9 Identity Broker SSO.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_vidm_status'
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
            $state = Get-VcfUpgradePrecheckAriaOpsForLogsVidmStatus -Session $target.Session
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read VMware Identity Manager connection status on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for vIDM connection status: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($state -isnot [String] -or $state -cnotin @('CONNECTED', 'DISCONNECTED', 'UNCONFIGURED')) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $target.Fqdn `
                -Detail 'The authentication API did not return a recognized vIDM connection state. Verify API access and retry.' `
                -Remediation "Verify that the scan account can read VMware Identity Manager connection status on $($target.Fqdn), then rerun the check." `
                -Rows @([PSCustomObject]@{ State = 'Unknown' }) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }
        $row = [PSCustomObject]@{ State = $state }

        if ($state -eq 'UNCONFIGURED') {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
                -TargetComponent $target.Fqdn -Detail "vIDM is not configured as an auth source for $component." -Rows @($row) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($state -eq 'CONNECTED') {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
                -TargetComponent $target.Fqdn -Detail "$component reports vIDM connection status `"CONNECTED`"." -Rows @($row) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning `
            -TargetComponent $target.Fqdn -Detail "$component reports vIDM connection status `"$state`"." -Rows @($row) `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
