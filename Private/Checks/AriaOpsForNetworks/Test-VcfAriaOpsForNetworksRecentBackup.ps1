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
#region AriaOpsForNetworks
function Test-VcfAriaOpsForNetworksRecentBackup {

    <#
        .SYNOPSIS
        Verifies that Aria Operations for Networks has a successful configuration backup from the
        last 24 hours.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for
        Networks instance and reads the currently running or last backup job
        (GET /api/ni/config/backup/status) from each. The endpoint reports only the most recent
        job, so a successful backup that was followed by a failed or running one is reported
        according to that later job. The result rows also list the backup schedule, file server
        type, and file server settings (GET /api/ni/config/backup, secrets omitted); the
        configuration does not affect the outcome, and a configuration read failure is noted in
        the rows.

        Outcome behavior (per target):
        - Skipped: Returns 'Skipped' if no Aria Operations for Networks instance is known.
        - Pass: The last backup job succeeded no more than MaxBackupAgeHours ago.
        - Warning: A backup job is currently in progress, so the last completed backup cannot be
          confirmed.
        - Fail: No backup has ever run, the last job failed, or the last successful backup is
          older than MaxBackupAgeHours.
        - Fail: Connecting, querying, or parsing the job timestamp failed, or the timestamp
          is in the future. Backup age is evaluated before display rounding.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER MaxBackupAgeHours
        Maximum age of the last successful backup, in hours. Default 24.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.

        .EXAMPLE
        Test-VcfAriaOpsForNetworksRecentBackup -Context $context -MaxBackupAgeHours 24

        .NOTES
        This legacy check does not establish VCF 9 backup readiness or restore recoverability.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 8760)] [Int]$MaxBackupAgeHours = 24
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_networks_recent_backup'
    $component = 'Aria Operations for Networks'

    $targets = Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Networks credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $configRows = Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfigRowsSafe -Session $target.Session
        try {
            $backup = Get-VcfUpgradePrecheckAriaOpsForNetworksBackupStatus -Session $target.Session
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read backup history on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for backup status: $($_.Exception.Message)" -Rows $configRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $status = "$($backup.status)".Trim().ToUpperInvariant()
        if (-not $status) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Detail "$component reports no backup job; no backup has ever run." -Rows $configRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $updatedAt = ConvertFrom-VcfUpgradePrecheckAriaOpsForNetworksTimestamp -Value $backup.status_updated_timestamp
        $ageHours = $null
        if ($updatedAt) { $ageHours = ((Get-Date).ToUniversalTime() - $updatedAt.ToUniversalTime()).TotalHours }
        $row = [PSCustomObject]@{
            'Last Backup Date'  = if ($updatedAt) { $updatedAt.ToString('yyyy-MM-dd HH:mm zzz') } else { 'Unknown' }
            'Age (Hours)'       = if ($updatedAt) { [Math]::Round($ageHours, 1) } else { $null }
            'Backup File'       = $backup.backup_file_name
            'Failed Components' = (@($backup.failed_components) -join ', ')
            Status              = $status
        }
        $detailRows = @($row.PSObject.Properties | ForEach-Object { [PSCustomObject]@{ Setting = $_.Name; Value = "$($_.Value)" } }) + $configRows

        if ($status -eq 'IN_PROGRESS') {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning `
                -TargetComponent $target.Fqdn -Detail 'A backup job is running. The latest completed backup is unverified.' -Rows $detailRows `
                -Remediation 'Wait for the running backup to finish. Verify its completion in Aria Operations for Networks, then rerun this check.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($status -notin @('SUCCESS', 'COMPLETED')) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Detail "The last $component backup job reported status `"$status`"." -Rows $detailRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if (-not $updatedAt) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Exception "$component returned an unrecognized backup timestamp `"$($backup.status_updated_timestamp)`"." -Rows $detailRows `
                -Remediation "Verify the latest successful backup time on $($target.Fqdn) and check the appliance clock. Rerun the check." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($ageHours -lt 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Exception 'The reported backup timestamp is in the future. Verify appliance time and the backup status, then rerun.' -Rows $detailRows `
                -Remediation "Correct any clock skew on $($target.Fqdn) and verify the latest successful backup time, then rerun the check." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($ageHours -gt $MaxBackupAgeHours) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Detail "The last successful $component backup was $($row.'Age (Hours)') hours ago, older than the $MaxBackupAgeHours-hour limit. The age limit is evaluated before display rounding." -Rows $detailRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
            -TargetComponent $target.Fqdn -Detail "The last $component backup succeeded $($row.'Age (Hours)') hours ago." -Rows $detailRows `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
