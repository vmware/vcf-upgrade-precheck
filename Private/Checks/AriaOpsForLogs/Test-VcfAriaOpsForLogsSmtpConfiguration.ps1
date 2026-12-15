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
function Test-VcfAriaOpsForLogsSmtpConfiguration {

    <#
        .SYNOPSIS
        Checks Aria Operations for Logs' SMTP email-channel configuration.

        .DESCRIPTION
        Reads GET /api/v2/notification/channels for each declared endpoint. Passes when at
        least one email channel is configured and every email channel has a server, a valid
        port, and a default sender. This check does not send email or prove delivery.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaOpsForLogsSmtpConfiguration -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        The API's password field is excluded from result rows.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs endpoint.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_smtp_configuration'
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
                -TargetComponent $target.Fqdn -Exception $target.ConnectError `
                -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $channels = Get-VcfUpgradePrecheckAriaOpsForLogsSmtpChannel -Session $target.Session
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "Failed to query $component SMTP configuration: $($_.Exception.Message)" `
                -Remediation "Verify that the scan account can read the SMTP configuration on $($target.Fqdn), then rerun the check." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($channels.Count -eq 0) {
            $row = [PSCustomObject]@{ Server = 'Not Configured'; Port = 'Not Configured'; DefaultSender = 'Not Configured'; Tls = 'Not Configured'; SslAuth = 'Not Configured' }
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -TargetComponent $target.Fqdn `
                -Detail 'No SMTP email channel is configured.' -Rows @($row) `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
        $flagged = [System.Collections.Generic.List[String]]::new()
        foreach ($channel in $channels) {
            $server = if ([String]::IsNullOrWhiteSpace($channel.Server)) { 'Not Configured' } else { $channel.Server.Trim() }
            $defaultSender = if ([String]::IsNullOrWhiteSpace($channel.DefaultSender)) { 'Not Configured' } else { $channel.DefaultSender.Trim() }
            $port = 0
            $hasPort = [Int]::TryParse([String]$channel.Port, [ref]$port) -and $port -ge 1 -and $port -le 65535
            if ($server -eq 'Not Configured' -or $defaultSender -eq 'Not Configured' -or -not $hasPort) {
                $flagged.Add("SMTP channel $server has an incomplete server, port, or default sender configuration")
            }
            $rows.Add([PSCustomObject]@{
                Server = $server
                Port = if ($hasPort) { $port } else { 'Not Configured' }
                DefaultSender = $defaultSender
                Tls = $channel.Tls
                SslAuth = $channel.SslAuth
            })
        }

        if ($flagged.Count -eq 0) {
            $status = 'Pass'
            $detail = "All $($channels.Count) configured SMTP email channel(s) have a server, valid port, and default sender. Delivery was not tested."
        } else {
            $status = 'Warning'
            $detail = $flagged.ToArray() -join '; '
        }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $target.Fqdn `
            -Detail $detail -Rows $rows.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) `
            -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
