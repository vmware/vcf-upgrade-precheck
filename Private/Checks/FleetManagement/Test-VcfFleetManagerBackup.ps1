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
#region Fleet Manager backup

function Test-VcfFleetManagerBackup {

    <#
        .SYNOPSIS
        Checks VCF Fleet Manager 9.0 component backup settings and recent results.
        .DESCRIPTION
        Reads the backup schedule for Fleet Manager, VCF Automation and VCF Identity Broker.
        VCF Automation and VCF Identity Broker are evaluated only when the Fleet product inventory
        lists them as deployed. If the inventory cannot be read, every component is evaluated.
        Each component passes when its schedule is enabled, a backup location is configured, and the
        latest backup succeeded within the age limit. Missing application-level settings warn.
        Image-based backups are outside this check's visibility. Fleet Manager uses its backup
        status endpoint. VCF Automation and VCF Identity Broker use the Fleet request history, which
        is bounded, so a missing request is reported as unverified rather than failed. Every evaluated
        component gets a row, and the Finding names what failed or could not be read, including the
        cause Fleet reports for a failed backup. The backup repository is probed by TCP from this host
        (an unreachable host warns), and VCF Automation and VCF Identity Broker also run Fleet's live
        SFTP status check (a failure fails the row). Fleet exposes no API that lists restore points.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .PARAMETER MaximumAgeHours
        Longest accepted time since the last successful backup.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for Fleet Manager backups.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfFleetManagerBackup -Connection $connection
        .NOTES
        The backup location password and passphrase are never read into a result row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 8760)] [Int]$MaximumAgeHours = 48
    )

    $startedAt = Get-Date
    $resultArgs = @{
        CheckId = 'fleet_backup'; TargetComponent = [String]$Connection.Fqdn; TargetType = 'VCF Fleet Manager'
        Component = 'VCF Fleet Manager'; EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    $components = [ordered]@{ VCFOPSLCM = 'Fleet Manager (Management Node)'; VCFA = 'VCF Automation'; VIDB = 'VCF Identity Broker' }
    $inventoryIds = @{ VCFA = 'vra'; VIDB = 'vidb' }
    $inventoryProducts = $null
    try {
        $inventoryProducts = @((Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection).Products | Where-Object { $null -ne $_ })
    } catch {
        $inventoryProducts = $null
    }
    $deployedIds = $null
    if ($null -ne $inventoryProducts) { $deployedIds = @($inventoryProducts | ForEach-Object { $_.Id.ToLowerInvariant() }) }
    $evidence = Get-VcfUpgradePrecheckFleetBackupEvidence -Connection $Connection
    $schedules = @($evidence.Schedules | Where-Object { $null -ne $_ })
    $location = Get-VcfUpgradePrecheckFleetBackupLocationState -Location $evidence.Location -Unread ('Location' -in $evidence.Unread)
    $hostProbe = Get-VcfUpgradePrecheckFleetRepositoryProbe -Location $evidence.Location -LocationProblem $location.Problem
    $nowUtc = (Get-Date).ToUniversalTime()
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($productName in $components.Keys) {
        if ($null -ne $deployedIds -and $inventoryIds.ContainsKey($productName) -and $inventoryIds[$productName] -notin $deployedIds) { continue }
        $matchingSchedules = @($schedules | Where-Object { $_.productName -ceq $productName })
        $schedule = if ($matchingSchedules.Count -eq 1) { $matchingSchedules[0] }
        $last = Get-VcfUpgradePrecheckFleetLastBackup -ProductName $productName -Evidence $evidence
        if ($null -eq $schedule -or $schedule.scheduledBackupEnabled -isnot [Bool]) {
            $schedule = $null
            $message = "Fleet Manager returned no backup schedule state for $($components[$productName])."
            if ('Schedules' -in $evidence.Unread) { $message = 'The backup schedule could not be read.' }
            if ($matchingSchedules.Count -gt 1) { $message = 'Fleet Manager returned multiple backup schedules for this component.' }
            $finding = [PSCustomObject]@{ Status = 'Fail'; Message = $message }
        } else {
            $finding = Get-VcfUpgradePrecheckFleetBackupFinding -Schedule $schedule -Location $location -Last $last -NowUtc $nowUtc -MaximumAgeHours $MaximumAgeHours
        }
        $products = @()
        if ($inventoryIds.ContainsKey($productName)) {
            $products = @($inventoryProducts | Where-Object { $_.Id -ieq $inventoryIds[$productName] })
        }
        $sftpStatus = $null
        if ($inventoryIds.ContainsKey($productName) -and $null -ne $schedule -and $schedule.scheduledBackupEnabled -and -not $location.Problem) {
            if ($products.Count -eq 1 -and -not [String]::IsNullOrWhiteSpace($products[0].EnvironmentId)) {
                $product = $products[0]
                $sftpStatus = Get-VcfUpgradePrecheckFleetSftpStatus -Connection $Connection -EnvironmentId $product.EnvironmentId -ProductId $product.Id
            } else {
                $sftpStatus = [PSCustomObject]@{ Status = 'Warning'; Message = 'The live backup repository check requires a uniquely identified Fleet product and environment.' }
            }
        }
        $finding = Get-VcfUpgradePrecheckFleetRepositoryFinding -Finding $finding -HostProbe $hostProbe -SftpStatus $sftpStatus
        $repository = Get-VcfUpgradePrecheckFleetRepositoryLabel -HostProbe $hostProbe -SftpStatus $sftpStatus
        $row = ConvertTo-VcfUpgradePrecheckFleetBackupRow -Component $components[$productName] -Schedule $schedule -Last $last -Destination $location.Destination -Finding $finding -Repository $repository
        $target = [String]$Connection.Fqdn
        if ($inventoryIds.ContainsKey($productName)) {
            $target = ''
            if ($products.Count -eq 1) {
                $target = [String]$products[0].Fqdn
                if (-not $target) { $target = [String]$products[0].Address }
            }
        }
        if ($target) { $row | Add-Member -NotePropertyName Target -NotePropertyValue $target }
        $rows.Add($row)
    }
    $failed = @($rows | Where-Object Result -eq 'Fail')
    $warned = @($rows | Where-Object Result -eq 'Warning')
    if ($failed.Count -gt 0) {
        $causes = @($failed | ForEach-Object { "$($_.Component): $($_.Finding.TrimEnd('.'))." }) -join ' '
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Detail "$($failed.Count) of $($rows.Count) Fleet Manager components failed the backup check. $causes"
    }
    if ($warned.Count -gt 0) {
        $causes = @($warned | ForEach-Object { "$($_.Component): $($_.Finding.TrimEnd('.'))." }) -join ' '
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Detail "$($warned.Count) of $($rows.Count) Fleet Manager components have a backup warning. $causes"
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail "All $($rows.Count) Fleet Manager components have a scheduled backup that succeeded within $MaximumAgeHours hours."
}

#endregion Fleet Manager backup
