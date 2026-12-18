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
function Test-VcfNsxtBackupHistory {

    <#
        .SYNOPSIS
        Checks NSX Manager's backup history per backup type.

        .DESCRIPTION
        Uses Invoke-GetBackupHistory (VMware.Sdk.Nsx.Policy) to retrieve backup status.
        Per-type backup records (cluster/node/inventory) come from ClusterBackupStatuses,
        NodeBackupStatuses, and InventoryBackupStatuses, each a list of BackupOperationStatus
        items exposing EndTime (epoch milliseconds) and Success (bool). Each type is judged
        independently: a type Fails if its most recent backup attempt failed or has no record,
        or if its last successful backup is older than 48 hours; Warns if the last successful
        backup is between 24 and 48 hours old; otherwise Passes. The overall result Fails if any
        finding Fails. Disabled automated backups fail. A destination on the current
        SDDC Manager warns. Destination identity uses normalized names and resolved IP addresses;
        incomplete identity or collection evidence reports Fail.
        Configuration is read once. Restore activity is owned by the separate Restore State check.
        The existing 24h/48h history policy and stale-only remediation are retained.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional result display name.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.

        .EXAMPLE
        Test-VcfNsxtBackupHistory -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        A recent manual backup can satisfy the age criteria while disabled scheduling still fails.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_backup_history' -DisplayName $DisplayName -Body {
        param($Context, $NsxFqdn)
        $config = $null
        $configError = ''
        try { $config = Get-VcfUpgradePrecheckNsxBackupConfig -Server $NsxFqdn }
        catch { $configError = $_.Exception.Message }
        $remote = $config.RemoteFileServer
        $destination = 'Not configured'
        if ($null -eq $config) { $destination = 'Not verified' }
        if (-not [String]::IsNullOrWhiteSpace($remote.Server)) {
            $destination = "$($remote.Server):$($remote.Port)$($remote.DirectoryPath)"
        }
        $configResults = @(Get-VcfUpgradePrecheckNsxBackupConfigurationStatus -Config $config -Context $Context -Destination $destination)
        if ($configError) { $configResults[0].Detail = "Backup configuration query failed: $configError" }
        $now = [DateTime]::UtcNow
        $typeResults = @()
        try {
            $history = Get-VcfUpgradePrecheckNsxBackupHistory -Server $NsxFqdn -Context $Context
            if ($null -eq $history) { throw [System.InvalidOperationException]::new('No backup history response was returned.') }
            $typedBackups = @(
                @{ Name = 'Cluster'; Items = $history.ClusterBackupStatuses }
                @{ Name = 'Node'; Items = $history.NodeBackupStatuses }
                @{ Name = 'Inventory'; Items = $history.InventoryBackupStatuses }
            )
            $typeResults = @($typedBackups | ForEach-Object {
                Get-VcfUpgradePrecheckNsxBackupTypeStatus -Name $_.Name -Items $_.Items -Now $now -Destination $destination
            })
        } catch {
            $typeResults = @([PSCustomObject]@{ Name = 'Backup history'; 'Last Backup Date' = $_.Exception.Message; 'Backup Target' = $destination; Status = 'Fail'; Reason = 'Collection' })
        }
        $findings = @($configResults) + @($typeResults)
        $states = @($findings | ForEach-Object Status)
        $status = if ('Fail' -in $states) { 'Fail' } elseif ('Warning' -in $states) { 'Warning' } else { 'Pass' }
        $detail = 'Pass'
        if ($status -ne 'Pass') {
            $detail = ($findings | Where-Object { $_.Status -notin @('Pass', 'Skipped') } | ForEach-Object {
                $evidence = if ($_.PSObject.Properties['Detail']) { $_.Detail } else { $_.'Last Backup Date' }
                "$($_.Name): $($_.Status) - $evidence"
            }) -join ' | '
        }
        $rows = @($findings | Select-Object Name, 'Last Backup Date', 'Backup Target', Status, Detail)
        $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry (Get-VcfUpgradePrecheckCatalog)['nsxt_backup_history'] -EnvironmentType $Context.Mode
        $outcome = [PSCustomObject]@{ Status = $status; Detail = $detail; Destination = $destination; Rows = $rows; Remediation = $remediation }
        $nonPassingReasons = @($findings | Where-Object { $_.Status -notin @('Pass', 'Skipped') } | ForEach-Object Reason)
        $confirmedReasons = @($nonPassingReasons | Where-Object { $_ -ne 'Collection' })
        if ($confirmedReasons.Count -gt 0 -and -not ($confirmedReasons | Where-Object { $_ -ne 'Stale' })) {
            $outcome.Remediation = 'The most recent successful backup is overdue. In System > Lifecycle Management > Backup & Restore, check the schedule and run a manual backup if needed. Verify that the next backup succeeds.'
        }
        if ('Collection' -in $nonPassingReasons) {
            $verify = 'In NSX Manager, open System > Lifecycle Management > Backup & Restore. Verify the saved configuration and job history. Restore API access to that evidence and rerun before changing backup settings.'
            if ($confirmedReasons.Count -eq 0) { $outcome.Remediation = $verify }
            else { $outcome.Remediation = "$verify For confirmed backup issues, follow this guidance. $($outcome.Remediation)" }
        }
        return $outcome
    }
}
function Get-VcfUpgradePrecheckNsxBackupHostAddress {
    <#
        .SYNOPSIS
        Resolves a backup endpoint identity to IPv4 and IPv6 addresses.
        .DESCRIPTION
        Uses a bounded DNS lookup. IPv4-mapped IPv6 addresses are normalized to IPv4.
        .PARAMETER HostName
        A normalized hostname or literal IP address.
        .OUTPUTS
        [String[]] Resolved IP identities. Resolution failures propagate to the readiness evaluator.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxBackupHostAddress -HostName 'backup.example.com'
        .NOTES
        Does not cache identities between SDDC Manager contexts.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName
    )

    $literal = $null
    $addresses = @()
    if ([Net.IPAddress]::TryParse($HostName, [Ref]$literal)) { $addresses = @($literal) }
    else {
        $addresses = @([Net.Dns]::GetHostAddressesAsync($HostName).WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult())
    }
    return @($addresses | ForEach-Object {
        if ($_.IsIPv4MappedToIPv6) { $_.MapToIPv4().ToString() } else { $_.ToString() }
    } | Select-Object -Unique)
}
function Get-VcfUpgradePrecheckNsxBackupDestinationStatus {
    <#
        .SYNOPSIS
        Determines whether the backup endpoint is outside the current SDDC Manager.
        .DESCRIPTION
        Exact normalized names and any shared IP identity warn. Unresolved identities report Fail.
        The SDDC Manager comparison is not applicable in a vSphere environment with no manager.
        .PARAMETER Context
        The current environment and SDDC Manager identity.
        .PARAMETER Server
        Backup server hostname or IP address.
        .OUTPUTS
        [PSCustomObject] Status and Detail evidence for destination isolation.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxBackupDestinationStatus -Context $context -Server 'backup.example.com'
        .NOTES
        Substring matches do not establish endpoint identity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$Server
    )

    if ([String]::IsNullOrWhiteSpace($Server)) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No backup destination server is configured.' }
    }
    $manager = [String]$Context.SddcManagerFqdn
    if ([String]::IsNullOrWhiteSpace($manager)) {
        if ($Context.Mode -eq 'vSphere') { return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No SDDC Manager exists in this vSphere environment.' } }
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'The current SDDC Manager identity is unavailable.' }
    }
    $backupName = $Server.Trim().TrimEnd('.').Trim([Char[]]'[]').ToLowerInvariant()
    $managerName = $manager.Trim().TrimEnd('.').Trim([Char[]]'[]').ToLowerInvariant()
    $recoveryRisk = 'If SDDC Manager goes offline, you may be unable to retrieve the backup from this destination for a restore.'
    if ($backupName -eq $managerName) {
        return [PSCustomObject]@{ Status = 'Warning'; Detail = "Backup destination $Server is the current SDDC Manager. $recoveryRisk" }
    }
    try {
        $backupAddresses = @(Get-VcfUpgradePrecheckNsxBackupHostAddress -HostName $backupName)
        $managerAddresses = @(Get-VcfUpgradePrecheckNsxBackupHostAddress -HostName $managerName)
        if ($backupAddresses.Count -eq 0 -or $managerAddresses.Count -eq 0) {
            throw [System.InvalidOperationException]::new('Endpoint resolution returned no addresses.')
        }
        if (@($backupAddresses | Where-Object { $_ -in $managerAddresses }).Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "Backup destination $Server resolves to the current SDDC Manager. $recoveryRisk" }
        }
    } catch {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = "Could not establish backup destination isolation: $($_.Exception.Message)" }
    }
    return [PSCustomObject]@{ Status = 'Pass'; Detail = 'The backup destination is outside the current SDDC Manager.' }
}
function Get-VcfUpgradePrecheckNsxBackupConfigurationStatus {
    <#
        .SYNOPSIS
        Evaluates automated backups and destination isolation from one configuration response.
        .DESCRIPTION
        Keeps enabled-state and destination findings distinct from backup history and restore state.
        .PARAMETER Config
        BackupConfiguration returned by the NSX Policy SDK, or null when unavailable.
        .PARAMETER Context
        Current environment and SDDC Manager identity.
        .PARAMETER Destination
        Display label for the configured backup endpoint.
        .OUTPUTS
        [Object[]] Configuration evidence rows with Status, Detail, and Reason.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxBackupConfigurationStatus -Config $config -Context $context -Destination 'backup.example.com:22/nsx'
        .NOTES
        Disabled scheduling and an unknown scheduling state both report Fail.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Config,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    if ($null -eq $Config) {
        return @([PSCustomObject]@{ Name = 'Backup configuration'; 'Backup Target' = $Destination; Status = 'Fail'; Detail = 'No backup configuration response was returned.'; Reason = 'Collection' })
    }
    $status = 'Fail'
    $detail = 'Automated backup enabled state was not reported as a boolean.'
    $reason = 'Collection'
    if ($Config.BackupEnabled -is [Bool]) {
        $reason = 'Configuration'
        $status = if ($Config.BackupEnabled) { 'Pass' } else { 'Fail' }
        $detail = if ($Config.BackupEnabled) { 'Automated backups are enabled.' } else { 'Automated backups are disabled.' }
    }
    [PSCustomObject]@{ Name = 'Automated backups'; 'Backup Target' = $Destination; Status = $status; Detail = $detail; Reason = $reason }
    $destinationResult = Get-VcfUpgradePrecheckNsxBackupDestinationStatus -Context $Context -Server $Config.RemoteFileServer.Server
    [PSCustomObject]@{ Name = 'Backup destination'; 'Backup Target' = $Destination; Status = $destinationResult.Status; Detail = $destinationResult.Detail; Reason = 'Destination' }
}
function Get-VcfUpgradePrecheckNsxBackupTypeStatus {

    <#
        .SYNOPSIS
        Judges a single NSX Manager backup type against the 24h/48h freshness thresholds.

        .DESCRIPTION
        Fails when the most recent backup attempt for the type failed or no attempts exist, or
        when the last successful backup is older than 48 hours. Warns when the last successful
        backup is between 24 and 48 hours old. Otherwise Passes.

        The returned Reason ('Missing', 'FailedAttempt', 'Stale', 'Collection', or 'Pass') lets the caller pick
        a remediation message without re-deriving it from the Status/"Last Backup Date" text - a
        non-passing type with no prior successful backup needs different guidance than one that
        has succeeded before but is overdue.

        .PARAMETER Name
        The backup type name (Cluster, Node, or Inventory) used for display purposes.

        .PARAMETER Items
        The list of BackupOperationStatus items for this backup type.

        .PARAMETER Now
        The current UTC time used to compute backup age.

        .PARAMETER Destination
        The backup target (server, port, and directory) to display on the row.

        .OUTPUTS
        [PSObject] with Name, "Last Backup Date", "Backup Target", Status, and Reason properties.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$Items,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    if ($Items.Count -eq 0) {
        return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = 'No backup on record.'; 'Backup Target' = $Destination; Status = 'Fail'; Reason = 'Missing' }
    }

    $nowMs = ([DateTimeOffset]$Now).ToUnixTimeMilliseconds()
    $latestMs = [Int64]0
    $latestSuccess = $false
    $conflicting = $false
    foreach ($item in $Items) {
        $time = [Int64]0
        if ($item.Success -isnot [Bool] -or -not [Int64]::TryParse([String]$item.EndTime, [Ref]$time) -or $time -le 0 -or $time -gt $nowMs) {
            return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = 'Backup history contains an invalid status, invalid end time, or future end time.'; 'Backup Target' = $Destination; Status = 'Fail'; Reason = 'Collection' }
        }
        if ($time -gt $latestMs) {
            $latestMs = $time
            $latestSuccess = $item.Success
            $conflicting = $false
        } elseif ($time -eq $latestMs -and $item.Success -ne $latestSuccess) {
            $conflicting = $true
        }
    }
    if ($conflicting) {
        return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = 'Backup attempts with the latest end time have conflicting statuses.'; 'Backup Target' = $Destination; Status = 'Fail'; Reason = 'Collection' }
    }
    if (-not $latestSuccess) {
        return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = 'Most recent backup attempt failed.'; 'Backup Target' = $Destination; Status = 'Fail'; Reason = 'FailedAttempt' }
    }

    $lastSuccessTime = [DateTimeOffset]::FromUnixTimeMilliseconds($latestMs).UtcDateTime
    $ageHours = ($Now - $lastSuccessTime).TotalHours

    if ($ageHours -gt 48) {
        return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = "$($lastSuccessTime.ToString('o')), more than 48 hours ago."; 'Backup Target' = $Destination; Status = 'Fail'; Reason = 'Stale' }
    }

    if ($ageHours -gt 24) {
        return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = "$($lastSuccessTime.ToString('o')), more than 24 hours ago."; 'Backup Target' = $Destination; Status = 'Warning'; Reason = 'Stale' }
    }

    return [PSCustomObject]@{ Name = $Name; 'Last Backup Date' = $lastSuccessTime.ToString('o'); 'Backup Target' = $Destination; Status = 'Pass'; Reason = 'Pass' }
}
