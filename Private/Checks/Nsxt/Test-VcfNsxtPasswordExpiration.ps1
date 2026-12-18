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
function Get-VcfUpgradePrecheckNsxCredentialInventory {
    <#
        .SYNOPSIS
        Reads complete NSX account inventory from one selected SDDC Manager.
        .DESCRIPTION
        Requests all system credentials for one resource type and validates identities and declared
        counts. An empty Edge inventory is valid; missing evidence never becomes an empty success.
        .PARAMETER ResourceType
        NSXT_MANAGER or NSXT_EDGE.
        .PARAMETER RequestParameters
        SDK server binding and error policy supplied by the owning scan context.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCredentialInventory -ResourceType NSXT_MANAGER -RequestParameters @{ Server = $connection; ErrorAction = 'Stop' }
        .NOTES
        Does not export credential secrets or rotate passwords.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$RequestParameters,
        [Parameter(Mandatory = $true)] [ValidateSet('NSXT_MANAGER', 'NSXT_EDGE')] [String]$ResourceType
    )

    $response = Invoke-VcfGetCredentials -ResourceType $ResourceType -AccountType SYSTEM -PageSize 0 @RequestParameters
    $elements = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response)
    foreach ($entry in $elements) {
        if ($entry.Resource.ResourceName -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Resource.ResourceName)) {
            throw [FormatException]::new('NSX credential inventory has missing resource identities.')
        }
    }
    return $elements
}
function Get-VcfUpgradePrecheckNsxCredentialExpiration {

    <#
        .SYNOPSIS
        Resolves password-expiration details for a set of NSX credential Ids of one resource type.

        .DESCRIPTION
        Wraps Initialize-VcfCredentialsExpirationSpec/Invoke-VcfGetPasswordExpiration, polling
        Invoke-VcfGetPasswordExpirationByTaskID until the task completes.
        CredentialsExpirationSpec requires a single -ResourceType per request, so NSX Manager and
        NSX Edge credentials (different resource types) must be resolved in separate calls - see
        Test-VcfNsxtPasswordExpiration, which calls this once per resource type.

        .PARAMETER ResourceType
        NSXT_MANAGER or NSXT_EDGE.

        .PARAMETER Ids
        Credential Ids to resolve. Returns an empty array immediately if none are supplied.

        .PARAMETER MaxPollAttempts
        Baseline number of status polls before giving up on a batch of CredentialsPerPollAttempt
        Ids. Scaled up automatically for larger batches - see CredentialsPerPollAttempt.

        .PARAMETER PollDelaySeconds
        Delay between polls.

        .PARAMETER CredentialsPerPollAttempt
        SDDC Manager's credential-expiration workflow reaches out to every NSX node in the batch
        before it completes, so a fixed poll budget that is sufficient for a handful of NSX
        Manager nodes runs out too early for a large NSX Edge fleet. The effective poll budget is
        MaxPollAttempts multiplied by ceil(Ids.Count / CredentialsPerPollAttempt), so a customer
        with more edges automatically gets a proportionally larger window instead of needing to
        re-run the check with a manually raised -MaxPollAttempts.

        .PARAMETER RequestParameters
        Explicit SDK server binding and error policy forwarded without using a different manager.

        .OUTPUTS
        [Object[]] CredentialExpirationCheck elements (Id, Username, Resource, Expiry). Returns
        whatever elements the task had resolved so far - rather than throwing - if the task is
        still IN_PROGRESS/PENDING after the scaled poll budget is exhausted; callers already treat
        Ids missing from the result as "expiry could not be determined" and report them as Fail
        rows without aborting the rest of the check.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ResourceType,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Ids,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$CredentialsPerPollAttempt = 25,
        [Parameter(Mandatory = $false)] [Hashtable]$RequestParameters = @{ ErrorAction = 'Stop' }
    )

    $idCount = @($Ids).Count
    if ($idCount -eq 0) {
        return @()
    }

    $batchMultiplier = [Math]::Ceiling($idCount / [Double]$CredentialsPerPollAttempt)
    $effectiveMaxPollAttempts = [Math]::Min(60, [Math]::Max($MaxPollAttempts, $MaxPollAttempts * $batchMultiplier))

    $spec = Initialize-VcfCredentialsExpirationSpec -ResourceType $ResourceType -CredentialIds @($Ids)
    $task = Invoke-VcfGetPasswordExpiration -CredentialsExpirationSpec $spec @RequestParameters

    $status = [String]$task.Status
    $attempt = 0
    while ($status -match 'IN_?PROGRESS|PENDING' -and $attempt -lt $effectiveMaxPollAttempts) {
        Start-Sleep -Seconds $PollDelaySeconds
        $task = Invoke-VcfGetPasswordExpirationByTaskID -Id $task.Id @RequestParameters
        $status = [String]$task.Status
        $attempt++
    }

    if ($status -match 'IN_?PROGRESS|PENDING') {
        Write-LogMessage -Type WARNING -Message "Credential-expiration task `"$($task.Id)`" for `"$ResourceType`" ($idCount credential(s)) did not complete after $effectiveMaxPollAttempts poll(s); reporting $(@($task.Elements).Count) resolved credential(s) and marking the rest as unknown."
    }

    return @($task.Elements | Where-Object { $null -ne $_ })
}
function Get-VcfUpgradePrecheckNsxExpirationIndex {
    <#
        .SYNOPSIS
        Indexes task results by credential ID and marks repeated IDs as ambiguous.
        .PARAMETER Expirations
        Password-expiry results from a single task.
        .OUTPUTS
        [System.Collections.Specialized.OrderedDictionary] Indexed expiry evidence.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param ([Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Expirations)

    $byId = [Ordered]@{}
    foreach ($expiration in $Expirations) {
        $id = [String]$expiration.Id
        if (-not $id) { continue }
        if ($byId.Contains($id)) { $byId[$id] = [PSCustomObject]@{ Id = $id; Ambiguous = $true } }
        else { $byId[$id] = $expiration }
    }
    return $byId
}
function Resolve-VcfUpgradePrecheckNsxMissingExpiration {

    <#
        .SYNOPSIS
        Retries password-expiration lookup for credentials a batched task returned without a
        usable Expiry element.

        .DESCRIPTION
        SDDC Manager's credential-expiration task occasionally completes without an Expiry
        element (or with a blank ExpiryDate) for one or more credentials in a large batch,
        even though a smaller request can resolve those credentials. Re-submit only the
        missing credential IDs and replace incomplete records when the retry supplies a date.
        Repeated result IDs remain unverified in both the original task and its retry.

        .PARAMETER Credentials
        The full set of Credential elements for one resource type.

        .PARAMETER Expirations
        The Expiry-bearing elements returned by the initial batched lookup.

        .PARAMETER ResourceType
        NSXT_MANAGER or NSXT_EDGE.

        .PARAMETER MaxPollAttempts
        Maximum number of status polls before giving up on the retry task.

        .PARAMETER PollDelaySeconds
        Delay between polls for the retry task.

        .PARAMETER CredentialsPerPollAttempt
        Forwarded to Get-VcfUpgradePrecheckNsxCredentialExpiration; see its help for the scaling rationale.

        .PARAMETER RequestParameters
        Explicit SDK server binding and error policy forwarded without using a different manager.

        .OUTPUTS
        [Object[]] Expiration records with retry evidence merged by credential ID.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$Credentials,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Expirations,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ResourceType,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts,
        [Parameter(Mandatory = $true)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$CredentialsPerPollAttempt = 25,
        [Parameter(Mandatory = $false)] [Hashtable]$RequestParameters = @{ ErrorAction = 'Stop' }
    )

    $byId = Get-VcfUpgradePrecheckNsxExpirationIndex -Expirations $Expirations
    $missingIds = [Ordered]@{}
    foreach ($credential in $Credentials) {
        $id = [String]$credential.Id
        if ($id -and -not $byId[$id].Ambiguous -and [String]::IsNullOrWhiteSpace($byId[$id].Expiry.ExpiryDate)) { $missingIds[$id] = $true }
    }

    if ($missingIds.Count -eq 0) {
        return @($byId.Values)
    }

    Write-LogMessage -Type WARNING -Message "Password-expiration task for `"$ResourceType`" returned no expiry date for $($missingIds.Count) credential(s); retrying those credentials in one task."

    try {
        $retryExpirations = @(Get-VcfUpgradePrecheckNsxCredentialExpiration -ResourceType $ResourceType -Ids @($missingIds.Keys) -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -CredentialsPerPollAttempt $CredentialsPerPollAttempt -RequestParameters $RequestParameters)
    } catch {
        Write-LogMessage -Type ERROR -Message "Retry of password-expiration lookup for `"$ResourceType`" failed: $($_.Exception.Message)"
        return @($byId.Values)
    }

    $retryById = Get-VcfUpgradePrecheckNsxExpirationIndex -Expirations $retryExpirations
    foreach ($expiration in $retryById.Values) {
        $id = [String]$expiration.Id
        if (-not $missingIds.Contains($id)) { continue }
        if ($expiration.Ambiguous -or -not [String]::IsNullOrWhiteSpace($expiration.Expiry.ExpiryDate)) {
            $byId[$id] = $expiration
        } elseif (-not $byId.Contains($id)) {
            $byId[$id] = $expiration
        }
    }
    return @($byId.Values)
}
function Group-VcfUpgradePrecheckNsxUnreadableExpiryRow {
    <#
        .SYNOPSIS
        Shortens repeated next-step guidance on rows whose password expiry SDDC Manager could not read.
        .DESCRIPTION
        For each hostname with several rows whose Detail starts with "SDDC Manager could not read
        the password expiry", the first row (in the order given) keeps the full guidance and the
        others keep only their SDDC Manager error code and point to that first row.
        .PARAMETER Rows
        Result rows, already sorted.
        .EXAMPLE
        Group-VcfUpgradePrecheckNsxUnreadableExpiryRow -Rows $reportRows
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Rows
    )

    $firstUserByHost = @{}
    foreach ($row in $Rows) {
        if ($row.Detail -notlike 'SDDC Manager could not read the password expiry*') { continue }
        if (-not $firstUserByHost.ContainsKey($row.Hostname)) {
            $firstUserByHost[$row.Hostname] = $row.Username
        } elseif ($row.Detail -match '\((?<error>[A-Z_]+)\)') {
            $row.Detail = "SDDC Manager could not read the password expiry ($($Matches['error'])). See the `"$($firstUserByHost[$row.Hostname])`" row for next steps."
        }
    }
    return $Rows
}
function ConvertTo-VcfUpgradePrecheckNsxCredentialRow {

    <#
        .SYNOPSIS
        Evaluates a single NSX Manager/Edge account's password expiry and auto-rotation policy.

        .DESCRIPTION
        Helper for Test-VcfNsxtPasswordExpiration. Combines a Credential element (Username,
        Resource, AutoRotatePolicy) from Invoke-VcfGetCredentials with its matching Expiry
        (ExpirationDetails) from Get-VcfUpgradePrecheckNsxCredentialExpiration. Fail if already expired;
        Warning if expiring within -WarningThresholdDays (regardless of rotation policy);
        Informational if SDDC Manager cannot find the account's credentials; Warning if SDDC
        Manager cannot query the NSX user API or retrieve the expiry; Fail for other unavailable
        or invalid evidence. When expiry is unavailable and SDDC Manager reports the
        account's connectivity as ERROR, the Detail says SDDC Manager can't connect to the account
        and appends SDDC Manager's error. Automatic rotation being disabled does not by itself
        raise a Warning, since a password more than -WarningThresholdDays from expiry is not at
        risk of blocking the upgrade.

        .PARAMETER Account
        A Credential element (Username, Resource.ResourceName, AutoRotatePolicy).

        .PARAMETER Expiry
        The matching ExpirationDetails object, or $null if none was found.

        .PARAMETER Errors
        Any Error elements SDDC Manager returned alongside the expiration-check result for this
        credential. Missing resource credentials are informational; NSX user API and expiry
        retrieval failures are Warning; other errors remain Fail.

        .PARAMETER Connectivity
        SDDC Manager's recorded connectivity status for the account, used when the expiration
        result carries none.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass.

        .OUTPUTS
        [PSCustomObject] with Hostname, Username, 'Expiry Date', 'Days Until', Status,
        'Rotation Schedule', 'Next Rotation', Detail.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Expiry,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Errors,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$Connectivity,
        [Parameter(Mandatory = $true)] [Int32]$WarningThresholdDays
    )

    $hostname = $Account.Resource.ResourceName
    $username = $Account.Username
    $rotationEnabled = [Bool]$Account.AutoRotatePolicy
    $rotationSchedule = if ($rotationEnabled) { "Every $($Account.AutoRotatePolicy.FrequencyInDays) day(s)" } else { 'Disabled' }
    $nextRotation = if ($rotationEnabled) { $Account.AutoRotatePolicy.NextSchedule } else { 'N/A' }

    if (-not $Expiry -or [String]::IsNullOrEmpty($Expiry.ExpiryDate)) {
        $status = 'Fail'
        $detail = "Password expiry unavailable for `"$username`" on `"$hostname`"."
        $firstError = @($Errors) | Select-Object -First 1
        $otherErrors = @($Errors | Where-Object { $_ -and $_.ErrorCode -ne 'PASSWORD_MANAGER_RESOURCE_CREDENTIALS_NOT_FOUND' })
        if ($otherErrors.Count -gt 0) { $firstError = $otherErrors[0] }
        if ($firstError -and $otherErrors.Count -eq 0) {
            $status = 'Informational'
            $detail = 'Password expiry unavailable for this account from SDDC Manager. Log in to NSX Manager to manage the account.'
        } elseif ($firstError -and $firstError.ErrorCode -in @('PASSWORD_MANAGER_NSX_USER_API_FAILED', 'PASSWORD_MANAGER_RETRIEVE_PASSWORD_EXPIRY_FAILED')) {
            $status = 'Warning'
            Write-LogMessage -Type DEBUG -Message "SDDC Manager could not read the password expiry for `"$username`" on `"$hostname`" ($($firstError.ErrorCode)): $($firstError.Message)"
            $detail = "SDDC Manager could not read the password expiry ($($firstError.ErrorCode)). Confirm NSX Manager is reachable and SDDC Manager's stored password still works. For a 403, see KB 314657."
        } elseif ($firstError) {
            $detail = "$detail SDDC Manager reports `"$($firstError.ErrorCode)`": $($firstError.Message)"
        }
        $connectivityProperty = if ($Expiry) { $Expiry.PSObject.Properties['ConnectivityStatus'] } else { $null }
        $recordedConnectivity = if ($connectivityProperty) { [String]$connectivityProperty.Value } else { $Connectivity }
        if ($recordedConnectivity -ceq 'ERROR' -and $status -ne 'Informational') {
            $status = 'Fail'
            $detail = "SDDC Manager can't connect to `"$username`" on `"$hostname`", so it can't read the password expiry."
            if ($firstError -and $otherErrors.Count -gt 0) {
                $detail = "$detail SDDC Manager error `"$($firstError.ErrorCode)`": $($firstError.Message)"
            }
        }
        return [PSCustomObject]@{
            Hostname            = $hostname
            Username            = $username
            'Expiry Date'       = 'Unknown'
            'Days Until'        = 'Unknown'
            Status              = $status
            'Rotation Schedule' = $rotationSchedule
            'Next Rotation'     = $nextRotation
            Detail              = $detail
        }
    }

    try {
        $expiryDate = [DateTime]::Parse($Expiry.ExpiryDate, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal)
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not parse expiry date `"$($Expiry.ExpiryDate)`" for `"$username`" on `"$hostname`": $($_.Exception.Message)"
        return [PSCustomObject]@{
            Hostname            = $hostname
            Username            = $username
            'Expiry Date'       = $Expiry.ExpiryDate
            'Days Until'        = 'Unknown'
            Status              = 'Fail'
            'Rotation Schedule' = $rotationSchedule
            'Next Rotation'     = $nextRotation
            Detail              = "Password expiry unavailable for `"$username`" on `"$hostname`": SDDC Manager returned an unparseable date."
        }
    }
    $daysUntilExpiry = [Math]::Floor(($expiryDate - [DateTime]::UtcNow).TotalDays)
    if ($Expiry.Status -eq 'EXPIRED' -or $daysUntilExpiry -lt 0) {
        return [PSCustomObject]@{
            Hostname = $hostname; Username = $username; 'Expiry Date' = $Expiry.ExpiryDate; 'Days Until' = $daysUntilExpiry
            Status = 'Fail'; 'Rotation Schedule' = $rotationSchedule; 'Next Rotation' = $nextRotation
            Detail = 'Password has expired; rotate it before upgrading.'
        }
    }
    if ($Expiry.Status -notin @('ACTIVE', 'EXPIRING') -or
        ($null -ne $Expiry.ConnectivityStatus -and $Expiry.ConnectivityStatus -cne 'ACTIVE')) {
        return [PSCustomObject]@{
            Hostname = $hostname; Username = $username; 'Expiry Date' = $Expiry.ExpiryDate; 'Days Until' = $daysUntilExpiry
            Status = 'Fail'; 'Rotation Schedule' = $rotationSchedule; 'Next Rotation' = $nextRotation
            Detail = 'Password expiration or connectivity status is unavailable or unrecognized. Verify the account through NSX Manager.'
        }
    }
    if ($daysUntilExpiry -lt $WarningThresholdDays) {
        return [PSCustomObject]@{
            Hostname = $hostname; Username = $username; 'Expiry Date' = $Expiry.ExpiryDate; 'Days Until' = $daysUntilExpiry
            Status = 'Warning'; 'Rotation Schedule' = $rotationSchedule; 'Next Rotation' = $nextRotation
            Detail = 'Password expires within the warning threshold; rotate it before upgrading.'
        }
    }
    return [PSCustomObject]@{
        Hostname = $hostname; Username = $username; 'Expiry Date' = $Expiry.ExpiryDate; 'Days Until' = $daysUntilExpiry
        Status = 'Pass'; 'Rotation Schedule' = $rotationSchedule; 'Next Rotation' = $nextRotation
        Detail = ''
    }
}
function ConvertTo-VcfUpgradePrecheckNsxVSphereModeCredentialRow {

    <#
        .SYNOPSIS
        Evaluates a single vSphere-Mode NSX Manager local user's password expiry.

        .DESCRIPTION
        vSphere-Mode counterpart to ConvertTo-VcfUpgradePrecheckNsxCredentialRow, built from
        Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration's raw NSX Manager node-API data instead of
        SDDC Manager's credential/expiration APIs. There is no rotation authority in vSphere
        Mode (no SDDC Manager), so the row carries no 'Rotation Schedule'/'Next Rotation'
        narrative - only raw expiration status, per the vSphere Mode design plan.
        Native PASSWORD_EXPIRED takes precedence over metadata. A missing account status permits
        evaluation of independently verified lifetime fields. A verified zero lifetime warns.
        A 9999-day Manager lifetime also warns because VCF 9.x interprets it as no expiry.
        Overdue counts are calculated from the node's lifetime and last password change age.

        .PARAMETER Hostname
        The NSX Manager FQDN the user account was retrieved from.

        .PARAMETER ManagerNode
        Applies the Manager-specific Fleet interpretation of a 9999-day policy.

        .PARAMETER User
        One element from Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration's output.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass.

        .OUTPUTS
        [PSCustomObject] with Hostname, Username, 'Expiry Date', 'Days Until', Status, Detail.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Hostname,
        [Parameter()] [Switch]$ManagerNode,
        [Parameter(Mandatory = $true)] [PSObject]$User,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int32]$WarningThresholdDays
    )

    $username = [String]$User.Username
    $nativeStatus = ([String]$User.Status).Trim().ToUpperInvariant()
    $daysUntilExpiry = 0L
    $daysValid = $User.DaysUntilExpiration -isnot [Bool] -and [String]$User.DaysUntilExpiration -match '^-?\d+$' -and
        [Int64]::TryParse([String]$User.DaysUntilExpiration, [Ref]$daysUntilExpiry)
    $metadataValid = $User.ExpirationMetadataValid -is [Bool] -and $User.ExpirationMetadataValid
    $unverified = 'Password lifetime policy could not be verified from the NSX node.'
    $row = [PSCustomObject]@{
        Hostname = $Hostname; Username = $username; 'Expiry Date' = 'Unknown'; 'Days Until' = 'Unknown'
        Status = 'Fail'; Detail = "$unverified The remaining password lifetime was missing or invalid."
    }
    if ($nativeStatus -eq 'PASSWORD_EXPIRED' -or ($metadataValid -and $daysValid -and $daysUntilExpiry -lt 0)) {
        $row.'Expiry Date' = 'Expired (reported by NSX)'
        if ($daysValid) { $row.'Days Until' = $daysUntilExpiry }
        $row.Detail = 'Password has expired according to the NSX node status. Change it before upgrading.'
        if ($metadataValid -and $daysValid -and $daysUntilExpiry -lt 0) {
            $row.'Expiry Date' = "$([Math]::Abs($daysUntilExpiry)) day(s) ago"
            $row.Detail = 'Password has expired based on the NSX node password lifetime. Change it before upgrading.'
            if ($null -ne $User.PasswordChangeFrequencyDays -and $null -ne $User.LastPasswordChangeDays) {
                $row.Detail = "Password has expired based on the NSX node password lifetime of $($User.PasswordChangeFrequencyDays) days and a last password change $($User.LastPasswordChangeDays) days ago. Change it before upgrading."
            }
        }
        return $row
    }
    if ([String]::IsNullOrWhiteSpace($username)) {
        $row.Detail = "$unverified NSX did not return a username."
        return $row
    }
    if ($nativeStatus -eq 'NOT_ACTIVATED') {
        $row.Detail = "$unverified NSX reports that the account has not been activated."
        return $row
    }
    if ($nativeStatus -and $nativeStatus -ne 'ACTIVE') {
        $row.Detail = "$unverified NSX returned an unrecognized account status."
        return $row
    }
    if (-not $metadataValid) {
        $row.Detail = if ($null -eq $User.PasswordChangeFrequencyDays) {
            "$unverified NSX returned no usable password change frequency."
        } elseif ($null -eq $User.LastPasswordChangeDays -and $User.PasswordChangeFrequencyDays -ne 0) {
            "$unverified NSX returned no usable age for the last password change."
        } else {
            "$unverified NSX returned inconsistent password expiration metadata."
        }
        if (-not $nativeStatus) { $row.Detail += ' NSX also omitted account status.' }
        return $row
    }
    if ($User.PasswordChangeFrequencyDays -isnot [Bool] -and $null -ne $User.PasswordChangeFrequencyDays -and $User.PasswordChangeFrequencyDays -eq 0) {
        if ($null -ne $User.DaysUntilExpiration) {
            $row.Detail = "$unverified NSX reported both a disabled lifetime and a remaining lifetime."
            return $row
        }
        $row.Status = 'Warning'; $row.'Expiry Date' = 'N/A'; $row.'Days Until' = 'N/A'
        $row.Detail = "Password lifetime policy requires review. The $username password on $Hostname never expires. Configure a finite lifetime through the NSX CLI for VCF 9.1."
        return $row
    }
    if (-not $daysValid) { return $row }
    $row.Status = 'Pass'; $row.Detail = ''
    $row.'Expiry Date' = "in $daysUntilExpiry day(s)"; $row.'Days Until' = $daysUntilExpiry
    if ($daysUntilExpiry -lt $WarningThresholdDays) {
        $row.Status = 'Warning'; $row.Detail = 'Password expires within the warning threshold; change it before upgrading.'
    }
    if ($ManagerNode -and $User.PasswordChangeFrequencyDays -eq 9999) {
        $row.Status = 'Warning'
        $row.Detail = 'Password lifetime policy requires review. VCF 9.x can interpret the 9999-day NSX Manager lifetime as no expiry. Configure a lower value through the NSX CLI.'
    }
    return $row
}
function Get-VcfUpgradePrecheckNsxPasswordFailureDetail {
    <#
        .SYNOPSIS
        Summarizes failed NSX password rows as expired versus unverifiable accounts.
        .DESCRIPTION
        Rows whose detail starts with "Password has expired" count as expired, rows that start
        with "SDDC Manager can't connect" count as disconnected, and every other failed row
        counts as unverified.
        .PARAMETER FailedRows
        Result rows with Fail status.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxPasswordFailureDetail -FailedRows $failures
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$FailedRows
    )

    $expiredCount = @($FailedRows | Where-Object { $_.Detail -like 'Password has expired*' }).Count
    $disconnectedCount = @($FailedRows | Where-Object { $_.Detail -like "SDDC Manager can't connect*" }).Count
    $unverifiedCount = $FailedRows.Count - $expiredCount - $disconnectedCount
    $parts = @()
    if ($expiredCount -gt 0) { $parts += "$expiredCount account password(s) have already expired" }
    if ($disconnectedCount -gt 0) { $parts += "SDDC Manager can't connect to $disconnectedCount account(s), so it can't read their password expiry" }
    if ($unverifiedCount -gt 0) { $parts += "password expiration could not be verified for $unverifiedCount account(s)" }
    $summary = $parts -join '; '
    return "$($summary.Substring(0, 1).ToUpper())$($summary.Substring(1)). See the results table below for details."
}
function Get-VcfUpgradePrecheckNsxPasswordWarningDetail {
    <#
        .SYNOPSIS
        Summarizes NSX password Warning rows as expiring soon versus unreadable.
        .DESCRIPTION
        Rows whose detail starts with "SDDC Manager could not read the password expiry" count as
        unreadable. Rows that start with "VCF Operations" flag a password inventory discrepancy.
        Policy warnings include unavailable native policy evidence.
        Other Warning rows count as expiring within the warning threshold.
        .PARAMETER WarningRows
        Result rows with Warning status.
        .PARAMETER WarningThresholdDays
        Number of days before expiry used for the Warning.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxPasswordWarningDetail -WarningRows $warnings -WarningThresholdDays 30
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$WarningRows,
        [Parameter(Mandatory = $true)] [Int32]$WarningThresholdDays
    )

    $unreadableCount = @($WarningRows | Where-Object { $_.Detail -like 'SDDC Manager could not read the password expiry*' }).Count
    $fleetCount = @($WarningRows | Where-Object { $_.Detail -like 'VCF Operations*' }).Count
    $policyCount = @($WarningRows | Where-Object -Property Detail -Like 'Password lifetime policy*').Count
    $expiringCount = $WarningRows.Count - $unreadableCount - $fleetCount - $policyCount
    $parts = @()
    if ($expiringCount -gt 0) { $parts += "$expiringCount account password(s) expire within $WarningThresholdDays day(s)" }
    if ($unreadableCount -gt 0) { $parts += "SDDC Manager could not read the password expiry for $unreadableCount account(s)" }
    if ($fleetCount -gt 0) { $parts += "VCF Operations password inventory needs review for $fleetCount account(s)" }
    if ($policyCount -gt 0) { $parts += "password lifetime policy needs review for $policyCount finding(s)" }
    $summary = $parts -join '; '
    return "$($summary.Substring(0, 1).ToUpper())$($summary.Substring(1)). See the results table below for details."
}
function Test-VcfNsxtPasswordExpirationVSphereMode {

    <#
        .SYNOPSIS
        vSphere-Mode implementation of Test-VcfNsxtPasswordExpiration: checks NSX Manager local
        user password expiration directly against NSX Manager's node API, with no rotation
        authority since SDDC Manager isn't present.

        .DESCRIPTION
        Enumerates every NSX Manager and NSX Edge node behind $Context.NsxManagerFqdn via
        Get-VcfUpgradePrecheckNsxNode (the cluster VIP itself is not checked) and reads each node's local
        users via Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration instead of SDDC Manager's
        credentials/expiration APIs. Only the root, admin, and audit accounts are evaluated. A
        node whose users cannot be read is reported as a Fail row without aborting the others.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. $Context.NsxManagerFqdn/NsxManagerCredential must already be
        populated.

        .PARAMETER DisplayName
        Resolved display name to attach to the result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass.

        .PARAMETER CheckId
        The catalog check Id to attach to the result.

        .PARAMETER ValidationCriteria
        Forwarded to New-VcfUpgradePrecheckResult.

        .PARAMETER Remediation
        Forwarded to New-VcfUpgradePrecheckResult.

        .PARAMETER StartedAt
        Forwarded to New-VcfUpgradePrecheckResult.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$DisplayName,
        [Parameter(Mandatory = $true)] [Int32]$WarningThresholdDays,
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $true)] [String]$ValidationCriteria,
        [Parameter(Mandatory = $true)] [String]$Remediation,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt
    )

    $targetUsernames = @('root', 'admin', 'audit')
    try {
        $nodes = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $Context.NsxManagerFqdn -ErrorAction Stop)
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Area NSX -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $ValidationCriteria -Remediation $Remediation -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $inventory = @()
    if ($Context.ManagementVCenterFqdn -and @($nodes | Where-Object {
        $_.NodeType -eq 'Manager' -and $_.Name -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    }).Count -gt 0) {
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Context.ManagementVCenterFqdn -ErrorAction Stop
            $inventory = @(Get-VcfUpgradePrecheckVMInventory -Context $Context -Server $Context.ManagementVCenterFqdn -ErrorAction Stop)
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read vCenter VM inventory for NSX node names: $($_.Exception.Message)"
        }
    }

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($node in $nodes) {
        $hostname = [String]$node.Name
        if ($inventory.Count -gt 0 -and $node.NodeType -eq 'Manager' -and
            $hostname -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') {
            try {
                $vmMatches = @(Get-VcfUpgradePrecheckAdoptionNodeVmMatch -Context $Context -Server $Context.NsxManagerFqdn -Node $node -Inventory $inventory)
                if ($vmMatches.Count -eq 1) { $hostname = [String]$vmMatches[0].Name }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not resolve NSX Manager VM name for $hostname`: $($_.Exception.Message)"
            }
        }
        try {
            $users = @(Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration -Context $Context -Server $Context.NsxManagerFqdn -NodeType $node.NodeType -NodeId $node.Id -ErrorAction Stop)
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not read local users on NSX $($node.NodeType) node `"$hostname`": $($_.Exception.Message)"
            $rows.Add([PSCustomObject]@{
                Hostname = $hostname; Username = 'N/A'; 'Expiry Date' = 'Unknown'; 'Days Until' = 'Unknown'
                Status = 'Fail'; Detail = "Could not read local user accounts on `"$hostname`"."
            })
            continue
        }
        foreach ($user in @($users | Where-Object { $targetUsernames -contains $_.Username })) {
            $rows.Add((ConvertTo-VcfUpgradePrecheckNsxVSphereModeCredentialRow -Hostname $hostname -ManagerNode:($node.NodeType -eq 'Manager') -User $user -WarningThresholdDays $WarningThresholdDays))
        }
    }

    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Area NSX -Status Skipped `
            -Detail "No NSX Manager or NSX Edge nodes with root, admin, or audit accounts were found behind `"$($Context.NsxManagerFqdn)`"." -SkipReasonTag 'no nsx nodes' `
            -ValidationCriteria $ValidationCriteria -Remediation $Remediation -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $reportRows = @($rows | Sort-Object -Property Hostname, Username)

    $failures = @($rows | Where-Object { $_.Status -eq 'Fail' })
    $warnings = @($rows | Where-Object { $_.Status -eq 'Warning' })

    if ($failures.Count -gt 0) {
        $status = 'Fail'
        $detail = Get-VcfUpgradePrecheckNsxPasswordFailureDetail -FailedRows $failures
    } elseif ($warnings.Count -gt 0) {
        $status = 'Warning'
        $detail = Get-VcfUpgradePrecheckNsxPasswordWarningDetail -WarningRows $warnings -WarningThresholdDays $WarningThresholdDays
    } else {
        $status = 'Pass'
        $detail = "Checked $($rows.Count) account(s) on $(@($rows.Hostname | Select-Object -Unique).Count) NSX node(s); none expire within $WarningThresholdDays day(s)."
    }

    return New-VcfUpgradePrecheckResult -CheckId $CheckId -Area NSX -Status $status `
        -Detail $detail -Rows $reportRows -RowsCaption "Passwords expiring within $WarningThresholdDays day(s) and non-expiring policies warn. Expired passwords fail." `
        -ValidationCriteria $ValidationCriteria -Remediation $Remediation `
        -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
function Get-VcfUpgradePrecheckNsxOperationsPasswordAccount {

    <#
        .SYNOPSIS
        Reads the NSX accounts visible in the VCF Operations 9.0 password grid.
        .DESCRIPTION
        Uses the grid's read-only POST with exact VCF instance scoping and complete pagination.
        .PARAMETER Context
        Owning SDDC Manager identity and scan TLS policy.
        .PARAMETER Operations
        Session-only VCF Operations identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxOperationsPasswordAccount -Context $context -Operations $operations
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Operations
    )

    $manager = [String]$Context.SddcManagerFqdn
    if ([String]::IsNullOrWhiteSpace($manager) -or $manager.Contains(',') -or $Operations.Password -isnot [SecureString]) {
        throw [ArgumentException]::new('The owning SDDC Manager and VCF Operations credentials are required.')
    }
    $body = @{ searchCriteria = @{ VCF_COMPONENT_TYPE = 'SDDC'; VCF_INSTANCE_ENDPOINT = $manager; APPLIANCE = 'NSXT_MANAGER,NSXT_EDGE' } } |
        ConvertTo-Json -Depth 3 -Compress
    $connection = $null
    try {
        $credential = [PSCredential]::new([String]$Operations.Username, $Operations.Password)
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Operations.Fqdn -Credential $credential -AllowInsecureTls:$Context.AllowInsecureTls
        $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $connection
        $headers['X-Ops-API-use-unsupported'] = 'true'
        $reader = {
            Param ($Page, $Size, $ServiceUri, $Headers, $Body, $AllowInsecureTls)
            $uri = [Uri]::new($ServiceUri, "/suite-api/internal/passwordmanagement/passwords/query?page=$Page&pageSize=$Size")
            $response = Invoke-RestMethod -Uri $uri -Method Post -Headers $Headers -Body $Body -ContentType 'application/json' `
                -TimeoutSec 30 -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
            if ($response.vcfPasswordAccounts -isnot [Array] -or $response.pageInfo.page -ne $Page -or
                $response.pageInfo.pageSize -ne $Size -or @($response.vcfPasswordAccounts | Where-Object { $null -eq $_ }).Count -gt 0) {
                throw [IO.InvalidDataException]::new('VCF Operations returned an invalid password inventory page.')
            }
            $response
        }
        return @(Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -PageArguments @([Uri]$connection.ServiceUri, $headers, $body, $Context.AllowInsecureTls) `
            -ItemsProperty 'vcfPasswordAccounts' -IdentityProperty 'passwordResourceKey' -PageSize 100 -MaxPages 100)
    } finally {
        if ($null -ne $connection) {
            try { Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection }
            catch { Write-LogMessage -Type WARNING -Message 'VCF Operations disconnect did not complete after reading NSX password inventory.' }
        }
    }
}
function Update-VcfUpgradePrecheckNsxOperationsPasswordEvidence {

    <#
        .SYNOPSIS
        Annotates NSX local account rows with Operations inventory discrepancies.
        .DESCRIPTION
        Matches the SDDC credential ID, username and appliance name. An account shared by multiple
        domains can have several grid records. Preserves existing SDDC password findings.
        .PARAMETER AccountRows
        SDDC credential IDs mapped to their existing result rows.
        .PARAMETER Context
        Owning SDDC Manager identity and scan TLS policy.
        .PARAMETER Operations
        Session-only VCF Operations identity.
        .EXAMPLE
        Update-VcfUpgradePrecheckNsxOperationsPasswordEvidence -AccountRows $accountRows -Context $context -Operations $operations
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$AccountRows,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Operations
    )

    $byId = @{}
    $unavailable = $false
    try {
        foreach ($account in @(Get-VcfUpgradePrecheckNsxOperationsPasswordAccount -Context $Context -Operations $Operations)) {
            if ($account.appliance -notin @('NSXT_MANAGER', 'NSXT_EDGE') -or [String]::IsNullOrWhiteSpace([String]$account.id) -or
                [String]::IsNullOrWhiteSpace([String]$account.userName) -or $account.applianceFqdn -isnot [String] -or
                [String]::IsNullOrWhiteSpace($account.applianceFqdn)) {
                throw [IO.InvalidDataException]::new('VCF Operations returned an invalid NSX password account identity.')
            }
            $id = [String]$account.id
            if (-not $byId.ContainsKey($id)) { $byId[$id] = [System.Collections.Generic.List[Object]]::new() }
            $byId[$id].Add($account)
        }
    } catch {
        $unavailable = $true
        Write-LogMessage -Type DEBUG -Message 'VCF Operations NSX password inventory could not be verified.'
    }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    foreach ($id in $AccountRows.Keys) {
        $row = $AccountRows[$id]
        $hostname = $row.Hostname.TrimEnd('.')
        $finding = ''
        if ($unavailable) {
            $finding = 'VCF Operations password inventory could not be verified. Check Operations access and password inventory collection.'
        } elseif (-not $byId.ContainsKey($id)) {
            $finding = 'VCF Operations does not list this NSX local account under Fleet Management > Passwords > VCF Instances.'
        } else {
            foreach ($account in $byId[$id]) {
                if ($account.userName -ine $row.Username -or $account.applianceFqdn.TrimEnd('.') -ine $hostname) {
                    $finding = 'VCF Operations returned a different identity for this NSX credential.'
                    break
                }
                $expiry = 0L
                if ($account.status -ieq 'EXPIRED' -or
                    ([Int64]::TryParse([String]$account.expiryDate, [Ref]$expiry) -and $expiry -gt 0 -and $expiry -le $now)) {
                    $finding = 'VCF Operations reports this NSX local password as expired.'
                } elseif ($finding -eq '' -and $account.status -ieq 'DISCONNECTED') {
                    $finding = 'VCF Operations reports this NSX local account as disconnected.'
                }
            }
        }
        if ($finding -eq '') { continue }
        if ($row.Status -in @('Pass', 'Informational')) {
            $row.Status = 'Warning'
            $row.Detail = "$finding $($row.Detail)".TrimEnd()
        } else {
            $row.Detail = "$($row.Detail) $finding"
        }
    }
}
function Get-VcfUpgradePrecheckManagedNsxPasswordPolicyFinding {
    <#
        .SYNOPSIS
        Collects native NSX password lifetime independently of managed expiry dates.
        .DESCRIPTION
        Uses one local-user list per node through each distinct cluster VIP. A failed
        read stops collection for that cluster and leaves a warning in the report.
        Reports domain discovery failures separately from a successful discovery with no endpoints.
        .PARAMETER Context
        Owning SDDC Manager and NSX connection context.
        .PARAMETER WarningThresholdDays
        Number of days before password expiry to raise a warning.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagedNsxPasswordPolicyFinding -Context $context -WarningThresholdDays 30
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    $discoveryDetail = 'SDDC Manager did not supply any NSX cluster endpoints.'
    try {
        $servers = @(Get-VcfUpgradePrecheckDomain -ErrorAction Stop | ForEach-Object -Process { $_.NsxtCluster.VipFqdn } |
            Where-Object -FilterScript { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read SDDC Manager domain inventory for the NSX password lifetime policy: $($_.Exception.Message)"
        $discoveryDetail = 'The SDDC Manager domain inventory could not be read. Check the SDDC Manager connection and API access, then rerun.'
        $servers = @()
    }
    if ($servers.Count -eq 0) {
        return [PSCustomObject]@{
            Hostname = $Context.SddcManagerFqdn; Username = 'N/A'; 'Expiry Date' = 'Unknown'; 'Days Until' = 'Unknown'
            Status = 'Warning'; Detail = "Password lifetime policy could not be verified. $discoveryDetail"
        }
    }

    $usernames = @('root', 'admin', 'audit')
    foreach ($server in $servers) {
        $hostname = $server
        try {
            $nodes = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $server -ErrorAction Stop)
            if ($nodes.Count -eq 0) { throw [InvalidOperationException]::new('No NSX nodes were returned.') }
            foreach ($node in $nodes) {
                $hostname = if ($node.Fqdn) { $node.Fqdn } elseif ($node.Name) { $node.Name } else { $node.Id }
                $users = @(Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration -Context $Context -Server $server -NodeId $node.Id -NodeType $node.NodeType -ErrorAction Stop |
                    Where-Object -Property Username -In $usernames)
                if ($users.Count -eq 0) { throw [InvalidOperationException]::new('No NSX local system accounts were returned.') }
                foreach ($user in $users) {
                    if ($user.Status -eq 'NOT_ACTIVATED') { continue }
                    $row = ConvertTo-VcfUpgradePrecheckNsxVSphereModeCredentialRow -Hostname $hostname -ManagerNode:($node.NodeType -eq 'Manager') -User $user -WarningThresholdDays $WarningThresholdDays
                    if ($row.Status -eq 'Fail' -and $row.'Expiry Date' -eq 'Unknown') {
                        $row.Status = 'Warning'
                    }
                    $row
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not verify NSX password policy through $server. $($_.Exception.Message)"
            [PSCustomObject]@{
                Hostname = $hostname; Username = 'N/A'; 'Expiry Date' = 'Unknown'; 'Days Until' = 'Unknown'
                Status = 'Warning'; Detail = 'Password lifetime policy could not be verified from the NSX node. Check access to the NSX API and rerun.'
            }
        }
    }
}
function Join-VcfUpgradePrecheckNsxPasswordPolicyFinding {
    <#
        .SYNOPSIS
        Applies native password evidence to matching managed account rows.
        .DESCRIPTION
        Prefers exact host and username matches. A short native hostname can match a unique
        managed FQDN. Unmatched native rows are reported when they carry a finding.
        .PARAMETER PolicyRows
        Native policy findings.
        .PARAMETER Rows
        Managed account rows. Rows without a unique native identity match retain their own evidence.
        .EXAMPLE
        $rows = @(Join-VcfUpgradePrecheckNsxPasswordPolicyFinding -Rows $rows -PolicyRows $findings)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSCustomObject[]]$PolicyRows,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSCustomObject[]]$Rows
    )

    $fqdnByShortName = @{}
    foreach ($accountRow in @($Rows) + @($PolicyRows)) {
        $hostName = ([String]$accountRow.Hostname).TrimEnd('.')
        if (-not $hostName.Contains('.') -or [Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns) { continue }
        $shortName = ($hostName -split '\.', 2)[0]
        if (-not $fqdnByShortName.ContainsKey($shortName)) { $fqdnByShortName[$shortName] = $hostName }
        elseif ($fqdnByShortName[$shortName] -ne $hostName) { $fqdnByShortName[$shortName] = $null }
    }

    $rowsByIdentity = @{}
    foreach ($row in $Rows) {
        $key = "$(([String]$row.Hostname).TrimEnd('.'))|$($row.Username)"
        if ($rowsByIdentity.ContainsKey($key)) { $rowsByIdentity[$key] = $null }
        else { $rowsByIdentity[$key] = $row }
    }
    $nativeByIdentity = @{}
    foreach ($finding in $PolicyRows) {
        $hostName = ([String]$finding.Hostname).TrimEnd('.')
        $key = "$hostName|$($finding.Username)"
        if (-not $rowsByIdentity.ContainsKey($key) -and $fqdnByShortName[$hostName]) {
            $key = "$($fqdnByShortName[$hostName])|$($finding.Username)"
        }
        if (-not $nativeByIdentity.ContainsKey($key)) { $nativeByIdentity[$key] = [System.Collections.Generic.List[PSCustomObject]]::new() }
        $nativeByIdentity[$key].Add($finding)
    }
    foreach ($key in $nativeByIdentity.Keys) {
        $findings = $nativeByIdentity[$key]
        $row = $rowsByIdentity[$key]
        if (-not $row -or $findings.Count -ne 1) {
            $findings | Where-Object -Property Status -NE 'Pass'
            continue
        }
        $finding = $findings[0]
        if ($finding.Status -eq 'Pass') {
            if ($row.Status -eq 'Informational') {
                $row.Status = 'Pass'
                $row.'Expiry Date' = $finding.'Expiry Date'
                $row.'Days Until' = $finding.'Days Until'
                $row.Detail = 'Expiry verified directly through NSX. SDDC Manager supplied no date.'
            }
            continue
        }
        if ($row.Status -eq 'Fail' -and $finding.Status -ne 'Fail') {
            $row.Detail = "$($row.Detail) $($finding.Detail)"
            continue
        }
        $row.Status = $finding.Status
        $row.Detail = "$($finding.Detail) $($row.Detail)".TrimEnd()
        if ($finding.'Expiry Date' -ne 'Unknown') {
            $row.'Expiry Date' = $finding.'Expiry Date'
            $row.'Days Until' = $finding.'Days Until'
        }
    }
    $Rows
}
function Test-VcfNsxtPasswordExpiration {

    <#
        .SYNOPSIS
        Checks local admin/audit/root account password expiration and auto-rotation policy on
        every NSX Manager and NSX Edge node registered with SDDC Manager.

        .DESCRIPTION
        Queries the SDDC Manager credentials API (Invoke-VcfGetCredentials -ResourceType
        NSXT_MANAGER/NSXT_EDGE -AccountType SYSTEM) to retrieve local system accounts across all
        domains. Password expiry details are obtained via Initialize-VcfCredentialsExpirationSpec and
        Invoke-VcfGetPasswordExpiration (wrapped in Get-VcfUpgradePrecheckNsxCredentialExpiration).
        Each account is evaluated by ConvertTo-VcfUpgradePrecheckNsxCredentialRow and reported as a row
        (Hostname, Username, 'Expiry Date', 'Days Until', Status, 'Rotation Schedule', 'Next Rotation')
        in the result's breakdown table.
        Reads the native password lifetime through NSX to verify finite expiration.
        VCF 9.0 scans with Operations access also compare local accounts against the Operations
        password grid for the owning VCF instance.

        Fail, Error and Warning findings take precedence. Missing resource credentials are
        informational rows and leave the overall check Skipped when no actionable finding exists.

        When $Context.NsxManagerFqdn is set, delegates entirely to
        Test-VcfNsxtPasswordExpirationVSphereMode instead - there is no SDDC Manager to broker
        credentials or rotation policy, so that implementation queries NSX Manager's own node
        API directly and reports raw expiration status with no rotation narrative.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass. Default 30.

        .PARAMETER MaxPollAttempts
        Baseline number of status polls before giving up on a batch of CredentialsPerPollAttempt
        credentials. Default 10. Scaled up automatically for large NSX Edge fleets - see
        Get-VcfUpgradePrecheckNsxCredentialExpiration.

        .PARAMETER Operations
        Optional VCF Operations identity for the VCF 9.0 password inventory comparison.

        .PARAMETER PollDelaySeconds
        Delay between polls. Default 5.

        .PARAMETER CredentialsPerPollAttempt
        Batch size the poll budget is scaled against. Default 25. Lower this if large
        environments still report unresolved credentials; raise it to poll less aggressively in
        small environments.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$CredentialsPerPollAttempt = 25
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_password_expiration'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode

    if ($Context.NsxManagerFqdn) {
        return Test-VcfNsxtPasswordExpirationVSphereMode -Context $Context -DisplayName $displayName -WarningThresholdDays $WarningThresholdDays `
            -CheckId $checkId -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt
    }

    try {
        $requestParameters = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        $managerCredentials = @(Get-VcfUpgradePrecheckNsxCredentialInventory -ResourceType NSXT_MANAGER -RequestParameters $requestParameters)
        $edgeCredentials = @(Get-VcfUpgradePrecheckNsxCredentialInventory -ResourceType NSXT_EDGE -RequestParameters $requestParameters)
        if ($managerCredentials.Count -eq 0) { throw [InvalidOperationException]::new('No NSX Manager accounts were returned.') }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area NSX -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    try {
        $managerExpirations = @(Get-VcfUpgradePrecheckNsxCredentialExpiration -ResourceType NSXT_MANAGER -Ids @($managerCredentials.Id) -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -CredentialsPerPollAttempt $CredentialsPerPollAttempt -RequestParameters $requestParameters)
    } catch {
        Write-LogMessage -Type ERROR -Message "Password-expiration lookup for `"NSXT_MANAGER`" failed: $($_.Exception.Message)"
        $managerExpirations = @()
    }
    try {
        $edgeExpirations = @(Get-VcfUpgradePrecheckNsxCredentialExpiration -ResourceType NSXT_EDGE -Ids @($edgeCredentials | ForEach-Object Id) -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -CredentialsPerPollAttempt $CredentialsPerPollAttempt -RequestParameters $requestParameters)
    } catch {
        Write-LogMessage -Type ERROR -Message "Password-expiration lookup for `"NSXT_EDGE`" failed: $($_.Exception.Message)"
        $edgeExpirations = @()
    }

    $managerExpirations = @(Resolve-VcfUpgradePrecheckNsxMissingExpiration -Credentials $managerCredentials -Expirations $managerExpirations -ResourceType NSXT_MANAGER -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -CredentialsPerPollAttempt $CredentialsPerPollAttempt -RequestParameters $requestParameters)
    $edgeExpirations = @(Resolve-VcfUpgradePrecheckNsxMissingExpiration -Credentials $edgeCredentials -Expirations $edgeExpirations -ResourceType NSXT_EDGE -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -CredentialsPerPollAttempt $CredentialsPerPollAttempt -RequestParameters $requestParameters)

    $connectivityByAccount = @{}
    try {
        foreach ($record in @(Get-VcfUpgradePrecheckCredentialConnectivityCache -Context $Context)) {
            $connectivityByAccount["$($record.ResourceName)|$($record.Username)"] = $record.Connectivity
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Credential connectivity lookup failed: $($_.Exception.Message)"
    }

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $operationsRows = @{}
    $compareOperations = $Context.Mode -eq 'VCF9' -and $null -ne $Operations
    foreach ($group in @(@{ Accounts = $managerCredentials; Expirations = $managerExpirations }, @{ Accounts = $edgeCredentials; Expirations = $edgeExpirations })) {
        $byId = Get-VcfUpgradePrecheckNsxExpirationIndex -Expirations $group.Expirations
        foreach ($credential in $group.Accounts) {
            $id = [String]$credential.Id
            $match = $byId[$id]
            $row = ConvertTo-VcfUpgradePrecheckNsxCredentialRow -Account $credential -Expiry $match.Expiry -Errors $match.Errors `
                -Connectivity $connectivityByAccount["$($credential.Resource.ResourceName)|$($credential.Username)"] -WarningThresholdDays $WarningThresholdDays
            if ($match.Ambiguous) { $row.Detail = 'SDDC Manager returned multiple password expiry records for this credential. The expiry date could not be verified.' }
            $rows.Add($row)
            if ($compareOperations -and $credential.Username -in @('root', 'admin', 'audit')) { $operationsRows[$id] = $row }
        }
    }
    $reportRows = @(Group-VcfUpgradePrecheckNsxUnreadableExpiryRow -Rows @($rows | Sort-Object -Property Hostname, Username))
    if ($operationsRows.Count -gt 0) {
        Update-VcfUpgradePrecheckNsxOperationsPasswordEvidence -AccountRows $operationsRows -Context $Context -Operations $Operations
    }
    $policyRows = @(Get-VcfUpgradePrecheckManagedNsxPasswordPolicyFinding -Context $Context -WarningThresholdDays $WarningThresholdDays)
    if ($policyRows.Count -gt 0) {
        $reportRows = @(Join-VcfUpgradePrecheckNsxPasswordPolicyFinding -Rows $reportRows -PolicyRows $policyRows | Sort-Object -Property Hostname, Username)
    }

    $failures = @($reportRows | Where-Object { $_.Status -eq 'Fail' })
    $warnings = @($reportRows | Where-Object { $_.Status -eq 'Warning' })
    $informational = @($reportRows | Where-Object { $_.Status -eq 'Informational' })

    $managerNodeCount = @($managerCredentials | Select-Object -ExpandProperty Resource | Select-Object -ExpandProperty ResourceName -Unique).Count
    $edgeNodeCount = @($edgeCredentials | Select-Object -ExpandProperty Resource | Select-Object -ExpandProperty ResourceName -Unique).Count

    if ($failures.Count -gt 0) {
        $status = 'Fail'
        $detail = Get-VcfUpgradePrecheckNsxPasswordFailureDetail -FailedRows $failures
    } elseif ($warnings.Count -gt 0) {
        $status = 'Warning'
        $detail = Get-VcfUpgradePrecheckNsxPasswordWarningDetail -WarningRows $warnings -WarningThresholdDays $WarningThresholdDays
    } elseif ($informational.Count -gt 0) {
        $status = 'Skipped'
        $detail = "Password expiry is unavailable from SDDC Manager for $($informational.Count) account(s). Verify these accounts directly in NSX Manager. See the results table below for details."
    } else {
        $status = 'Pass'
        $detail = "Checked $($rows.Count) account(s) across $managerNodeCount NSX Manager(s) and $edgeNodeCount NSX Edge node(s); none expire within $WarningThresholdDays day(s)."
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Area NSX -Status $status `
        -Detail $detail -Rows $reportRows -RowsCaption "Passwords expiring within $WarningThresholdDays day(s) and non-expiring policies warn. Expired passwords fail." `
        -ValidationCriteria $validationCriteria -Remediation $remediation `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
}
