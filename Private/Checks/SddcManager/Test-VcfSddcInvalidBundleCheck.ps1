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
function Get-VcfSddcBundleCleanupRemediation {

    <#
        .SYNOPSIS
        Builds manual bundle cleanup instructions for collected bundle IDs.
        .DESCRIPTION
        Follows KB 441889 with one multi-ID cleanup command. Omits the command when any
        ID is not a canonical nonzero UUID. Never executes cleanup or restarts services.
        .PARAMETER BundleIds
        Bundle IDs collected from the LCM database.
        .EXAMPLE
        Get-VcfSddcBundleCleanupRemediation -BundleIds 'af14d0d2-0d25-4d88-a511-2bee7de55392'
        .NOTES
        Duplicate IDs are included only once in the sample command.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowEmptyString()] [ValidateNotNull()] [String[]]$BundleIds
    )

    $guidPattern = '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
    $guidEmpty = [Guid]::Empty.ToString()
    $steps = [System.Collections.Generic.List[String]]::new()
    $steps.Add('Follow [KB 441889](https://knowledge.broadcom.com/external/article/441889) to clean up the listed bundles before you upgrade. Clean them up immediately if an upgrade shows the "LcmException - LCM crashed during bundle download" banner.')
    if ($BundleIds.Count -eq 0 -or @($BundleIds | Where-Object { $_ -cnotmatch $guidPattern -or $_ -eq $guidEmpty }).Count -gt 0) {
        $steps.Add('No cleanup command was generated because not every bundle ID could be verified as a canonical nonzero UUID. Review the collected IDs and follow the KB manually.')
        return $steps -join "`n`n"
    }

    $quotedIds = ($BundleIds | Sort-Object -Unique | ForEach-Object { '"{0}"' -f $_ }) -join ' '
    $steps.Add('Before cleanup, take a fresh snapshot of the SDDC Manager VM. SSH to the reported SDDC Manager as vcf, then switch to root with su -.')
    $steps.Add("Sample cleanup command for all listed bundle IDs:`npython /opt/vmware/vcf/lcm/lcm-app/bin/bundle_cleanup.py $quotedIds")
    $steps.Add("After cleanup, restart LCM:`nsystemctl restart lcm")
    $steps.Add('Verify that the error banner has cleared in the SDDC Manager UI, then rerun this check.')
    return $steps -join "`n`n"
}
function Test-VcfSddcInvalidBundleCheck {

    <#
        .SYNOPSIS
        Checks for bundles whose download status is not SUCCESS in SDDC Manager.

        .DESCRIPTION
        Queries the SDDC Manager LCM database through guest operations and reports bundles whose
        download status is not SUCCESS. Bundles left in another status, such as FAILED or PENDING,
        can stop SDDC Manager from loading upgrade bundles. Clean them up using Broadcom KB 441889
        before an upgrade, or when the "LcmException - LCM crashed during bundle download" banner
        appears.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result. Bundle rows contain bundle_id, bundle_type, and
        bundle_download_status.

        .EXAMPLE
        Test-VcfSddcInvalidBundleCheck -Context $context

        .NOTES
        Reports manual cleanup instructions; only the read-only query runs on the appliance.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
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
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass -Blocking `
                -TargetComponent $vmName -Detail 'All bundles have a download status of SUCCESS.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $bundleRows = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($line in $outputLines) {
            if ($line -match '^(ERROR|FATAL|psql:)') {
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
                    -TargetComponent $vmName -Detail "Unexpected psql output: $line" `
                    -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
            }

            $values = $line.Split([char]'|')
            if ($values.Count -ne 3 -or @($values | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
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
        $remediation = Get-VcfSddcBundleCleanupRemediation -BundleIds @($bundleRows.bundle_id)
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $vmName -Detail "$bundleCount $bundleNoun a download status other than SUCCESS." `
            -Rows @($bundleRows) -RowsCaption 'Bundles with a download status other than SUCCESS' -Remediation $remediation `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Blocking `
            -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
}
