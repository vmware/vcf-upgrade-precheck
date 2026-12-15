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
function Test-VcfAriaOpsCollectorStatus {

    <#
        .SYNOPSIS
        Verifies that every Aria Operations collector reports an UP state.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls Get-VcfUpgradePrecheckAriaOpsCollector against each,
        returning one result per target. Evaluates each collector's State property.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: Returns 'Pass' for a target if every collector reports State 'UP'.
        - Fail: Returns 'Fail' for a target if one or more collectors report State 'DOWN'.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails, or the API
          returns missing or incomplete collector inventory.

        Builds a detailed breakdown table ('Rows') of every collector's Name, HostName, State,
        and LastHeartbeat. HostName is resolved via Resolve-VcfUpgradePrecheckAriaOpsCollectorFqdn, which
        prefers the collector node's FQDN over the raw HostName/IP address the Collectors API
        returns, when one can be found.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
        .EXAMPLE
        Test-VcfAriaOpsCollectorStatus -Context $context
        .NOTES
        Collector inventory is freshly read; successful node identity enrichment is shared within the run.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_collector_status'
    $component = 'Aria Operations'

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Operations credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $response = Get-VcfUpgradePrecheckAriaOpsCollector -Connection $target.Connection
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read the collector inventory on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for collector status: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $collectors = @($response.Collector | Where-Object { $null -ne $_ })
        if ($response.Collector -isnot [Collections.IList] -or $collectors.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read the collector inventory on $($target.Fqdn), then rerun the check." `
                -Exception "No collector data returned from the $component API." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        Write-LogMessage -Type DEBUG -Message "Found $($collectors.Count) collector(s) on `"$($target.Fqdn)`": $(($collectors | ForEach-Object { $_.Name }) -join ', ')"

        $downCollectors = @($collectors | Where-Object { $_.State -ne 'UP' })

        if ($downCollectors.Count -eq 0) {
            $status = 'Pass'
            $detail = "All $($collectors.Count) $component collector(s) report State 'UP'."
        } else {
            $status = 'Fail'
            $downNames = ($downCollectors | ForEach-Object { $_.Name }) -join ', '
            $detail = "$($downCollectors.Count) of $($collectors.Count) $component collector(s) are not 'UP': $downNames."
        }

        $rows = @($collectors | ForEach-Object {
            [PSCustomObject]@{
                Name          = $_.Name
                HostName      = Resolve-VcfUpgradePrecheckAriaOpsCollectorFqdn -CredentialInfo $target.CredentialInfo -Collector $_ -Context $Context -Connection $target.Connection
                State         = $_.State
                LastHeartbeat = [DateTimeOffset]::FromUnixTimeMilliseconds($_.LastHeartbeat).UtcDateTime.ToString('yyyy-MM-dd')
                Status        = if ($_.State -eq 'UP') { 'Pass' } else { 'Fail' }
            }
        })

        if ($null -in $response.Collector) {
            $status = 'Fail'
            $detail = "Aria Operations returned incomplete collector inventory. $detail"
        }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $target.Fqdn -Detail $detail -Rows $rows `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
