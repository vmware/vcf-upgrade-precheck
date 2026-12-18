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
function Test-VcfSddcInvalidBundleCheck {

    <#
        .SYNOPSIS
        Checks for bundles whose download status is not SUCCESS in SDDC Manager.

        .DESCRIPTION
        Queries the SDDC Manager LCM database through guest operations and reports bundles whose
        download status is not SUCCESS. These rows warrant review in Bundle Management to
        confirm whether required downloads are stalled, failed, or still in progress.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSCustomObject] a VcfUpgradePrecheck.Result. Bundle rows contain bundle_id, bundle_type, and
        bundle_download_status.

        .EXAMPLE
        Test-VcfSddcInvalidBundleCheck -Context $context

        .NOTES
        The appliance query is read-only and cannot verify whether Bundle Management can load its bundle list.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_invalid_bundle'

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        $rootCredential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
        $psqlPath = Get-VcfUpgradePrecheckPsqlExecutablePath -VcfVersion (Get-VcfUpgradePrecheckVcfVersion -Context $Context)
        $query = "SELECT bundle_id, bundle_type, bundle_download_status FROM bundle WHERE bundle_download_status != 'SUCCESS';"
        $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenterFqdn -Credential $rootCredential `
            -ScriptText "$psqlPath -h localhost -U postgres -d lcm -t -A -F '|' -c `"$query`""

        if (-not $commandResult.Success) {
            return New-VcfUpgradePrecheckApplianceCommandFailureResult -CommandResult $commandResult -CheckId $checkId `
                -TargetComponent $vmName -StartedAt $startedAt
        }

        $outputLines = @($commandResult.ScriptOutput -split "`r?`n" | Where-Object { $_.Trim() })
        if ($outputLines.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
                -TargetComponent $vmName -Detail 'The query returned no bundles with a download status other than SUCCESS.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $bundleRows = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($line in $outputLines) {
            if ($line -match '^(ERROR|FATAL|psql:)') {
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                    -TargetComponent $vmName -Detail "Unexpected psql output: $line" `
                    -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
            }

            $values = $line.Split([char]'|')
            if ($values.Count -ne 3 -or @($values | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                    -TargetComponent $vmName -Detail "Unexpected psql output; expected three non-empty bundle columns, received: $line" `
                    -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
            }

            $bundleRows.Add([PSCustomObject][Ordered]@{
                bundle_id = $values[0]
                bundle_type = $values[1]
                bundle_download_status = $values[2]
            })
        }

        $bundleCount = $bundleRows.Count
        $bundleNoun = if ($bundleCount -eq 1) { 'bundle has' } else { 'bundles have' }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning `
            -TargetComponent $vmName -Detail "$bundleCount $bundleNoun a download status other than SUCCESS. Verify the required downloads in Bundle Management." `
            -Rows @($bundleRows) -RowsCaption 'Bundles with a download status other than SUCCESS' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
}
