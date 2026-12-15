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
function Test-VcfAriaOpsCollectorType {

    <#
        .SYNOPSIS
        Reports the Type of every Aria Operations collector (ARC vs. Cloud Proxy vs. other).

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls Get-VcfUpgradePrecheckAriaOpsCollector against each,
        returning one result per target. This is an inventory check with no pass/fail threshold -
        it exists purely to surface each collector's deployment type (INTERNAL/REMOTE/CLOUD_PROXY/
        AAP/OTHER) for reviewer visibility, since the collector-status check (State) doesn't
        distinguish which collectors are Cloud Proxies vs. legacy remote collectors.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: Returns 'Pass' when complete collector inventory is available.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails, or the API
          returns missing or incomplete collector inventory.

        Builds a detailed breakdown table ('Rows') of every collector's Name, HostName, and Type.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
        .EXAMPLE
        Test-VcfAriaOpsCollectorType -Context $context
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
    $checkId = 'aria_ops_collector_type'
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
                -TargetComponent $target.Fqdn -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $response = Get-VcfUpgradePrecheckAriaOpsCollector -Connection $target.Connection
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "Failed to query $component for collector type: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $collectors = @($response.Collector | Where-Object { $null -ne $_ })
        if ($response.Collector -isnot [Collections.IList] -or $collectors.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "No collector data returned from the $component API." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $typeCounts = $collectors | Group-Object -Property Type
        $summary = ($typeCounts | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
        $detail = "$($collectors.Count) $component collector(s) found: $summary."

        $rows = @($collectors | ForEach-Object {
            [PSCustomObject]@{
                Name     = $_.Name
                HostName = Resolve-VcfUpgradePrecheckAriaOpsCollectorFqdn -CredentialInfo $target.CredentialInfo -Collector $_ -Context $Context -Connection $target.Connection
                Type     = $_.Type
            }
        })

        $status = 'Pass'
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
