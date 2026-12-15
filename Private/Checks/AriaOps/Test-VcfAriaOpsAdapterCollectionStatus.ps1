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
function Test-VcfAriaOpsAdapterCollectionStatus {

    <#
        .SYNOPSIS
        Verifies that every Aria Operations adapter instance is actively collecting data.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls Get-VcfUpgradePrecheckAriaOpsAdapterInstance against each to
        enumerate every configured adapter instance, returning one result per target. For each
        adapter instance, calls Get-VcfUpgradePrecheckAriaOpsAdapterResource to retrieve its monitored
        resources and inspects their ResourceStatusStates entries for that adapter instance's Id.
        An adapter instance is considered healthy if at least one of its resources reports
        ResourceStatus 'DATA_RECEIVING' or 'OLD_DATA_RECEIVING'; it is flagged if every associated
        resource reports a down/no-data status (e.g. 'COLLECTOR_DOWN', 'NO_DATA_RECEIVING',
        'DOWN', 'ERROR'). Adapter instances with no associated resources are reported separately
        as Skipped and do not count as a failure on their own.

        Outcome behavior:
        - Skipped: No Aria Operations instance is known, or no adapter has associated resources.
        - Pass: Returns 'Pass' for a target if every adapter instance with at least one resource
          is collecting data.
        - Fail: Returns 'Fail' for a target if one or more adapter instances report no resource
          in a collecting state.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails, or the API
          returns missing or incomplete adapter inventory or no usable collection state.

        Builds a detailed breakdown table ('Rows') of every adapter instance's Name,
        AdapterKindKey, ResourceCount, receiving/nonreceiving/unknown counts, and Status.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER MaxConcurrentAdapters
        Maximum concurrent adapter resource readers, between one and eight. Default three.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
        .EXAMPLE
        Test-VcfAriaOpsAdapterCollectionStatus -Context $context
        .NOTES
        A collecting adapter can still have individual resources with collection problems.
        .NOTES
        Workers use private REST transport descriptors; each adapter retains sequential pagination.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1,8)] [Int]$MaxConcurrentAdapters = 3
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_adapter_collection_status'
    $component = 'Aria Operations'

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component not deployed in this environment." -SkipReasonTag "$component not deployed" `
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
            $response = Get-VcfUpgradePrecheckAriaOpsAdapterInstance -Connection $target.Connection
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read the adapter inventory on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for adapter instances: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $adapters = @($response.AdapterInstancesInfoDto | Where-Object { $null -ne $_ })
        if ($response.AdapterInstancesInfoDto -isnot [Collections.IList] -or $adapters.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read the adapter inventory on $($target.Fqdn), then rerun the check." `
                -Exception "No adapter instance data returned from the $component API." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        Write-LogMessage -Type DEBUG -Message "Found $($adapters.Count) adapter instance(s) on `"$($target.Fqdn)`": $(($adapters | ForEach-Object { $_.ResourceKey.Name }) -join ', ')"

        $rows = @(Get-VcfUpgradePrecheckOperationsAdapterRowSet -Adapter $adapters -Mode Aria -CredentialInfo $target.CredentialInfo -MaxConcurrentAdapters $MaxConcurrentAdapters)
        $states = @($rows | ForEach-Object { $_.Status })
        $activeRows = @($rows | Where-Object { $_.Status -ne 'Skipped' })
        $incomplete = $null -in $response.AdapterInstancesInfoDto
        $status = if ($incomplete -or 'Fail' -in $states -or 'Error' -in $states) { 'Fail' } elseif ($activeRows.Count -eq 0) { 'Skipped' } else { 'Pass' }
        if ($status -eq 'Pass') {
            $detail = "All $($activeRows.Count) $component adapter instance(s) with monitored resources have at least one resource receiving data."
        } elseif ($status -eq 'Skipped') {
            $detail = 'No adapter instances have associated monitored resources.'
        } else {
            $names = @($rows | Where-Object { $_.Status -in @('Fail', 'Error') } | ForEach-Object { $_.Name })
            $detail = 'Adapter collection requires review.'
            if ($names.Count -gt 0) { $detail = "Adapter collection requires review: $($names -join ', ')." }
            if ($incomplete) { $detail += ' Aria Operations returned incomplete adapter inventory.' }
        }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $target.Fqdn -Detail $detail -Rows @($rows | Sort-Object -Property Name) `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
