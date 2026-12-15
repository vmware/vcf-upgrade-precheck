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
function Get-VcfUpgradePrecheckApplianceLocalAccount {

    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetUsernameLocalAccounts.

        .DESCRIPTION
        Reads GET /api/appliance/local-accounts/{username} from a connected vCenter.

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Username
        Appliance local account name.

        .OUTPUTS
        [PSObject] the local account info returned by the vCenter.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Username
    )
    return Invoke-GetUsernameLocalAccounts -Server $Server -Username $Username -ErrorAction Stop
}
function ConvertTo-VcfUpgradePrecheckRootAgingDetail {

    <#
        .SYNOPSIS
        Maps a vCenter local-accounts record to the root account-aging detail object.

        .DESCRIPTION
        Dates are rendered as yyyy-MM-dd (UTC). A null password_expires_at, inactive_at or
        max_days_between_password_change is reported as "never" (-1 for the day counts is treated the
        same way). A missing expiry date with an explicit -1 maximum is also reported as "never".
        Other missing or blank expiry fields stay Unknown. The appliance API has no
        account-expiry property, so AccountExpires is "N/A".

        .PARAMETER Account
        The record returned by Get-VcfUpgradePrecheckApplianceLocalAccount.

        .OUTPUTS
        [PSCustomObject] with the same properties as Get-VcfUpgradePrecheckRootAccountAgingDetail.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account
    )

    $formatDate = {
        param($Value, $WhenMissing)
        if ($null -eq $Value -or [String]::IsNullOrEmpty([String]$Value)) { return $WhenMissing }
        return ([DateTimeOffset]$Value).UtcDateTime.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    $formatDays = {
        param($Value, $WhenMissing)
        if ($null -eq $Value -or [Int64]$Value -lt 0) { return $WhenMissing }
        return [String]$Value
    }

    $passwordExpires = 'Unknown'
    $expiryProperty = $Account.PSObject.Properties['PasswordExpiresAt']
    if ($null -ne $expiryProperty -and ($null -eq $expiryProperty.Value -or
            -not [String]::IsNullOrWhiteSpace([String]$expiryProperty.Value))) {
        $passwordExpires = & $formatDate $expiryProperty.Value 'never'
    } elseif ($Account.MaxDaysBetweenPasswordChange -eq -1) {
        $passwordExpires = 'never'
    }
    return [PSCustomObject]@{
        LastPasswordChange    = & $formatDate $Account.LastPasswordChange 'Unknown'
        PasswordExpires       = $passwordExpires
        PasswordInactive      = & $formatDate $Account.InactiveAt 'never'
        AccountExpires        = 'N/A'
        MinDaysBetweenChanges = & $formatDays $Account.MinDaysBetweenPasswordChange 'N/A'
        MaxDaysBetweenChanges = & $formatDays $Account.MaxDaysBetweenPasswordChange 'never'
        WarningDays           = & $formatDays $Account.WarnDaysBeforePasswordExpiration 'N/A'
    }
}
function Get-VcfUpgradePrecheckRootAccountAgingDetail {

    <#
        .SYNOPSIS
        Retrieves best-effort account-aging details for a vCenter appliance root account.

        .DESCRIPTION
        Supplements the SDDC Manager credential status in Test-VcfVcenterRootCredentialsValidity.

        Reads GET /api/appliance/local-accounts/root from the vCenter itself, so no VMware Tools,
        root credential or management vCenter is needed. If the call fails, the failure is logged and
        every field defaults to 'Unknown' without failing the calling check.

        Fields: last password change date, password expiry, password inactive date, account expiry,
        minimum/maximum days between changes, and warning days prior to expiry.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter appliance whose root account is being inspected.

        .OUTPUTS
        [PSCustomObject] containing LastPasswordChange, PasswordExpires, PasswordInactive, AccountExpires,
        MinDaysBetweenChanges, MaxDaysBetweenChanges, and WarningDays properties.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    try {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $VCenterFqdn
        return ConvertTo-VcfUpgradePrecheckRootAgingDetail -Account (Get-VcfUpgradePrecheckApplianceLocalAccount -Server $VCenterFqdn -Username 'root')
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read the root account aging for `"$VCenterFqdn`" from the appliance local-accounts API: $($_.Exception.Message)"
        return [PSCustomObject]@{
            LastPasswordChange    = 'Unknown'
            PasswordExpires       = 'Unknown'
            PasswordInactive      = 'Unknown'
            AccountExpires        = 'Unknown'
            MinDaysBetweenChanges = 'Unknown'
            MaxDaysBetweenChanges = 'Unknown'
            WarningDays           = 'Unknown'
        }
    }
}
function Get-VcfUpgradePrecheckApplianceRootPasswordOutcome {

    <#
        .SYNOPSIS
        Evaluates a directly connected vCenter appliance's root password expiry from the appliance.

        .DESCRIPTION
        Direct appliance read used for vSphere and VCF9, alongside the legacy SDDC Manager
        credential-task path in Test-VcfVcenterRootCredentialsValidity. The outcome reports
        expiration only without inferring a rotation policy. Reads the "Password expires" field from Get-VcfUpgradePrecheckRootAccountAgingDetail:
        A verified "never" warns for VCF 9.1 readiness. A past date fails, a date inside
        WarningThresholdDays warns, and unavailable or unparseable expiry fails.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter appliance whose root account is evaluated.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass.

        .PARAMETER Blocking
        Blocking flag copied onto the outcome.

        .OUTPUTS
        [PSCustomObject] per-vCenter outcome with VCenterFqdn, Status, Detail, Rows and Blocking.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [Int]$WarningThresholdDays,
        [Parameter(Mandatory = $true)] [Bool]$Blocking
    )

    $aging = Get-VcfUpgradePrecheckRootAccountAgingDetail -Context $Context -VCenterFqdn $VCenterFqdn
    $expires = $aging.PasswordExpires
    $status = 'Fail'
    $rowStatus = 'UNKNOWN'
    $detail = "Could not read the root password expiry from `"$VCenterFqdn`" (the appliance local-accounts API call failed)."

    $expiryDate = [DateTime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $formats = [String[]]@('yyyy-MM-dd')
    if ($expires -eq 'never') {
        $status = 'Warning'
        $rowStatus = 'NEVER_EXPIRES'
        $detail = 'Root password never expires. Configure a finite lifetime for VCF 9.1 password management.'
    } elseif ($expires -ne 'Unknown' -and -not [DateTime]::TryParseExact($expires, $formats, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$expiryDate)) {
        $detail = "Could not parse the root password expiry `"$expires`" reported by `"$VCenterFqdn`"."
    } elseif ($expires -ne 'Unknown') {
        $daysUntilExpiry = [Math]::Floor(($expiryDate - [DateTime]::UtcNow).TotalDays)
        $status = 'Pass'
        $rowStatus = 'ACTIVE'
        $detail = "Root password expires in $daysUntilExpiry day(s) ($expires)."
        if ($daysUntilExpiry -lt 0) {
            $status = 'Fail'
            $rowStatus = 'EXPIRED'
            $detail = "Root password expired on $expires."
        } elseif ($daysUntilExpiry -lt $WarningThresholdDays) {
            $status = 'Warning'
            $rowStatus = 'EXPIRING'
        }
    }

    return [PSCustomObject]@{
        VCenterFqdn = $VCenterFqdn
        Status      = $status
        Detail      = $detail
        Blocking    = $Blocking
        Rows        = @([PSCustomObject]@{
            Account                    = 'root'
            Status                     = $rowStatus
            'Expiry Date'              = $expires
            'Last Password Change'     = $aging.LastPasswordChange
            'Account Expires'          = $aging.AccountExpires
            'Warning Threshold'        = $WarningThresholdDays
        })
    }
}
function Get-VcfUpgradePrecheckPasswordExpirationElementError {
    <#
        .SYNOPSIS
        Summarizes the errors on a credential-expiration task element.
        .DESCRIPTION
        Joins the error code and message of each error on the element, and appends a remediation hint when
        SDDC Manager reports that it has no credential record for the resource.
        .PARAMETER Element
        Element from an SDDC Manager credential-expiration task.
        .OUTPUTS
        [String] Error summary, or an empty string when the element carries no errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordExpirationElementError -Element $task.Elements[0]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Element
    )

    $errors = @($Element.Errors) | Where-Object { $_ }
    if (-not $errors) {
        return ''
    }

    $summary = (@($errors | ForEach-Object { "$($_.ErrorCode): $($_.Message)" }) -join '; ')
    if (@($errors | Where-Object { $_.ErrorCode -eq 'PASSWORD_MANAGER_RESOURCE_CREDENTIALS_NOT_FOUND' })) {
        $summary += ' The credential record in SDDC Manager appears stale; remediate or update the root password for this vCenter in SDDC Manager password management.'
    }
    return $summary
}
function Resolve-VcfUpgradePrecheckUnreadableExpiryOutcome {
    <#
        .SYNOPSIS
        Falls back to the vCenter appliance when SDDC Manager cannot report a root password expiry.
        .DESCRIPTION
        Reads the expiry directly from the appliance local-accounts API. When that yields a verdict, the
        verdict is returned with the SDDC Manager failure appended, and a passing verdict is raised to
        Warning because the SDDC Manager credential record still needs repair. When the appliance expiry
        is also unreadable, the outcome is Warning rather than Fail since no password state was observed.
        .PARAMETER Blocking
        Catalog blocking flag for the result.
        .PARAMETER Context
        Owning manager context.
        .PARAMETER Rows
        Result rows already built from the SDDC Manager credential record.
        .PARAMETER SddcFailureDetail
        SDDC Manager error summary explaining why the expiry could not be read.
        .PARAMETER VCenterFqdn
        Exact managed vCenter endpoint.
        .PARAMETER WarningThresholdDays
        Password expiration warning window.
        .OUTPUTS
        [PSCustomObject] Per-vCenter expiration outcome.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckUnreadableExpiryOutcome -Context $context -VCenterFqdn 'vc.example.com' -SddcFailureDetail $detail -Rows $rows -WarningThresholdDays 30 -Blocking $true
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Blocking,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject[]]$Rows,
        [Parameter(Mandatory = $true)] [String]$SddcFailureDetail,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [Int]$WarningThresholdDays
    )

    $applianceOutcome = Get-VcfUpgradePrecheckApplianceRootPasswordOutcome -Context $Context -VCenterFqdn $VCenterFqdn -WarningThresholdDays $WarningThresholdDays -Blocking $Blocking
    $applianceRow = @($applianceOutcome.Rows)[0]
    $verifyStoredCredential = "Verify the stored root credential for $VCenterFqdn in SDDC Manager. If it differs from the appliance credential, synchronize the stored credential through password management, then rerun the check."
    if ($applianceRow.Status -eq 'UNKNOWN') {
        return [PSCustomObject]@{
            VCenterFqdn = $VCenterFqdn; Status = 'Warning'; Blocking = $Blocking; Rows = $Rows
            Detail = "$SddcFailureDetail The expiry could not be read from the vCenter appliance either, so the root password state is unverified."
            Remediation = "Verify root password expiry in the vCenter appliance management interface. $verifyStoredCredential"
        }
    }

    $Rows[0].Status = $applianceRow.Status
    $Rows[0].'Expiry Date' = $applianceRow.'Expiry Date'
    $status = $applianceOutcome.Status
    $detail = "Expiry read directly from the vCenter appliance. $($applianceOutcome.Detail)"
    if ($status -eq 'Pass') {
        $detail = "$detail The password meets the $WarningThresholdDays-day expiration threshold. This Warning concerns SDDC Manager credential verification."
        return [PSCustomObject]@{
            VCenterFqdn = $VCenterFqdn; Status = 'Warning'; Detail = "$detail $SddcFailureDetail"
            Rows = $Rows; Blocking = $Blocking; Remediation = $verifyStoredCredential
        }
    }
    return [PSCustomObject]@{ VCenterFqdn = $VCenterFqdn; Status = $status; Detail = "$detail $SddcFailureDetail"; Rows = $Rows; Blocking = $Blocking }
}
function Get-VcfUpgradePrecheckManagedVcenterRootPasswordOutcome {
    <#
        .SYNOPSIS
        Reads legacy manager-owned root expiration tasks and rotation metadata for one vCenter.
        .DESCRIPTION
        Uses the VCF5 task result and appliance account-aging details to identify disabled expiration.
        .PARAMETER Blocking
        Catalog blocking flag for the result.
        .PARAMETER Context
        Owning manager context.
        .PARAMETER MaxPollAttempts
        Bounded task polling budget.
        .PARAMETER PollDelaySeconds
        Delay between task reads.
        .PARAMETER VCenterFqdn
        Exact managed vCenter endpoint.
        .PARAMETER WarningThresholdDays
        Password expiration warning window.
        .OUTPUTS
        [PSCustomObject] Per-vCenter expiration outcome.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagedVcenterRootPasswordOutcome -Context $context -VCenterFqdn 'vc.example.com' -Blocking $true
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Blocking,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 5,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    try {
        $response = Invoke-VcfGetCredentials -ResourceType VCENTER -AccountType USER -ResourceName $vcenterFqdn -ErrorAction Stop
        $rootCredentials = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response | Where-Object Username -eq 'root')
        if ($rootCredentials.Count -gt 1) {
            throw [IO.InvalidDataException]::new('SDDC Manager returned multiple root account credentials for this vCenter.')
        }
        $rootCredential = $rootCredentials | Select-Object -First 1
    } catch {
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = $_.Exception.Message; Rows = @(); Blocking = $blocking }
    }

    if (-not $rootCredential) {
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = "No root account credential found for `"$vcenterFqdn`"."; Rows = @(); Blocking = $blocking }
    }

    Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Found root credential '$($rootCredential.Id)'; auto-rotate policy present: $([Bool]$rootCredential.AutoRotatePolicy)."
    try {
        $spec = Initialize-VcfCredentialsExpirationSpec -ResourceType VCENTER -CredentialIds @($rootCredential.Id)
        $task = Invoke-VcfGetPasswordExpiration -CredentialsExpirationSpec $spec -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = $_.Exception.Message; Rows = @(); Blocking = $blocking }
    }

    Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Submitted credential-expiration task '$($task.Id)' with initial status '$($task.Status)'."
    $status = [String]$task.Status
    $attempt = 0
    while ($status -match 'IN_?PROGRESS|PENDING' -and $attempt -lt $MaxPollAttempts) {
        Start-Sleep -Seconds $PollDelaySeconds
        try {
            $task = Invoke-VcfGetPasswordExpirationByTaskID -Id $task.Id -ErrorAction Stop
        } catch {
            return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = $_.Exception.Message; Rows = @(); Blocking = $blocking }
        }
        $status = [String]$task.Status
        $attempt++
    }

    if ($status -match 'IN_?PROGRESS|PENDING') {
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = "Credential-expiration task `"$($task.Id)`" did not complete after $MaxPollAttempts poll(s)."; Rows = @(); Blocking = $blocking }
    }

    $expiryElements = @($task.Elements | Where-Object { $_.Id -eq $rootCredential.Id -or (-not $_.Id -and $_.Username -eq 'root') })
    $expiryElement = $null
    if ($status -in 'COMPLETED', 'COMPLETED_WITH_SUCCESS', 'SUCCESS', 'SUCCESSFUL' -and
        $expiryElements.Count -eq 1 -and $task.Elements -is [Collections.IList] -and $null -notin $task.Elements) {
        $expiryElement = $expiryElements[0]
    }
    $expiry = $expiryElement.Expiry
    $elementUsernames = @($task.Elements | ForEach-Object { $_.Username }) -join ', '
    Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Task '$($task.Id)' finished with status '$status' after $attempt poll(s); $(@($task.Elements).Count) element(s) returned (usernames: '$elementUsernames'); root element found: $($null -ne $expiryElement)."
    $rotationEnabled = [Bool]$rootCredential.AutoRotatePolicy
    $rotationDetail = 'automatic rotation is disabled in SDDC Manager; manual action will be required to rotate this password'
    if ($rotationEnabled) {
        $rotationDetail = "automatic rotation is enabled every $($rootCredential.AutoRotatePolicy.FrequencyInDays) day(s) via SDDC Manager"
    }

    $agingDetail = Get-VcfUpgradePrecheckRootAccountAgingDetail -Context $Context -VCenterFqdn $vcenterFqdn

    $rows = @([PSCustomObject]@{
        Account                  = 'root'
        Status                   = [String]$expiry.Status
        'Expiry Date'            = if ([String]::IsNullOrEmpty($expiry.ExpiryDate)) { 'Unknown' } else { $expiry.ExpiryDate }
        'Rotation Schedule'      = if ($rotationEnabled) { "Every $($rootCredential.AutoRotatePolicy.FrequencyInDays) day(s)" } else { 'Disabled' }
        'Next Rotation'          = if ($rotationEnabled) { $rootCredential.AutoRotatePolicy.NextSchedule } else { 'N/A' }
        'Last Password Change'   = $agingDetail.LastPasswordChange
        'Account Expires'        = $agingDetail.AccountExpires
        'Warning Threshold'      = $WarningThresholdDays
    })

    $expiryDate = [DateTime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $hasExpiryDate = [DateTime]::TryParse([String]$expiry.ExpiryDate, [Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$expiryDate)
    $now = [DateTime]::UtcNow
    $contradictoryExpiry = $hasExpiryDate -and $expiry.Status -eq 'EXPIRED' -and $expiryDate -gt $now
    if (-not $hasExpiryDate -or $contradictoryExpiry) {
        $rows[0].Status = 'UNKNOWN'
        $elementError = Get-VcfUpgradePrecheckPasswordExpirationElementError -Element $expiryElement
        $failDetail = 'Could not determine password expiry for the root account.'
        if ($elementError) {
            $failDetail = "SDDC Manager could not read the root password expiry: $elementError"
        } elseif ($contradictoryExpiry) {
            $failDetail = 'SDDC Manager reported an expired root password with a future expiry date.'
        }
        $taskDump = try { $task | ConvertTo-Json -Depth 6 -Compress } catch { "unserializable task: $($_.Exception.Message)" }
        Write-LogMessage -Type WARNING -Message "[$vcenterFqdn] Unverified root expiry in task '$($task.Id)' (status '$status', element status '$($expiry.Status)'). $failDetail"
        Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Raw credential-expiration task response: $taskDump"
        return Resolve-VcfUpgradePrecheckUnreadableExpiryOutcome -Context $Context -VCenterFqdn $vcenterFqdn -SddcFailureDetail $failDetail `
            -Rows $rows -WarningThresholdDays $WarningThresholdDays -Blocking $blocking
    }

    $daysUntilExpiry = [Math]::Floor(($expiryDate - $now).TotalDays)

    if ($expiry.Status -eq 'EXPIRED' -or $daysUntilExpiry -lt 0) {
        $rows[0].Status = 'EXPIRED'
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = "Root password expired on $($expiry.ExpiryDate); $rotationDetail."; Rows = $rows; Blocking = $blocking }
    }
    if ($agingDetail.PasswordExpires -eq 'never') {
        $rows[0].Status = 'NEVER_EXPIRES'
        $rows[0].'Expiry Date' = 'Never'
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Warning'; Detail = 'Root password never expires. Configure a finite lifetime for VCF 9.1 password management.'; Rows = $rows; Blocking = $blocking }
    }
    if ($daysUntilExpiry -lt $WarningThresholdDays) {
        $rows[0].Status = 'EXPIRING'
        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Warning'; Detail = "Root password expires in $daysUntilExpiry day(s); $rotationDetail."; Rows = $rows; Blocking = $blocking }
    }
    $rows[0].Status = 'ACTIVE'
    return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Pass'; Detail = "Root password expires in $daysUntilExpiry day(s); $rotationDetail."; Rows = $rows; Blocking = $blocking }
}
function Test-VcfVcenterRootCredentialsValidity {

    <#
        .SYNOPSIS
        Checks the vCenter appliance root account password expiry and auto-rotation policy.

        .DESCRIPTION
        Validates vCenter appliance root account password expiration and automatic rotation policies via
        the SDDC Manager credentials API.

        Retrieves root credential details via Invoke-VcfGetCredentials, executes a password expiration task
        via Invoke-VcfGetPasswordExpiration, and polls until completion using Invoke-VcfGetPasswordExpirationByTaskID.

        Evaluation logic:
        - Fail: Root account password is expired.
        - Warning: Root account password expires within WarningThresholdDays (default 30 days).
        - Pass: Root account password meets the expiration threshold and SDDC Manager reports its expiry when used.
        - Warning: Appliance expiry meets the threshold, but SDDC Manager cannot report it.
        - Fail: Root account credentials cannot be retrieved or expiration tasks fail/time out.

        In vSphere and VCF9 modes, expiry comes directly from the vCenter appliance
        local-accounts API via Get-VcfUpgradePrecheckApplianceRootPasswordOutcome and no rotation columns are reported.
        In VCF 9.x, verified disabled expiration also warns.

        Additionally enriches each result row with account-aging details from the appliance local-accounts API via
        Get-VcfUpgradePrecheckRootAccountAgingDetail.

        Populates a structured Rows table detailing Account, Status, Expiry Date, Rotation Schedule, Next Rotation,
        Last Password Change, Account Expires, and the effective warning threshold.
        Delegates per-vCenter outcome aggregation to New-VcfUpgradePrecheckPerDomainResult.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass. Default 30.

        .PARAMETER MaxPollAttempts
        Maximum number of status polls before giving up. Default 10.

        .PARAMETER PollDelaySeconds
        Delay between polls in seconds. Default 5.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 5
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_root_credentials_validity'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $blocking = Get-VcfUpgradePrecheckBlockingStatusFromCatalog -CheckId $checkId
    $validationCriteria = "For VCF 9.1 readiness, each vCenter root password must have a finite lifetime and remain valid for at least $WarningThresholdDays days. Confirmed disabled expiration triggers a warning."
    if ($Context.Mode -notin @('VCF9', 'vSphere')) {
        $validationCriteria = "$validationCriteria SDDC Manager must also report the password expiry. If it cannot, the result is at least Warning even when the appliance reports a healthy password. The row status describes the password state; the overall result also reflects SDDC Manager verification."
    }
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = & {
            if ($Context.Mode -in @('vSphere', 'VCF9')) {
                return Get-VcfUpgradePrecheckApplianceRootPasswordOutcome -Context $Context -VCenterFqdn $vcenterFqdn -WarningThresholdDays $WarningThresholdDays -Blocking $blocking
            }
            return Get-VcfUpgradePrecheckManagedVcenterRootPasswordOutcome -Context $Context -VCenterFqdn $vcenterFqdn `
                -Blocking $blocking -WarningThresholdDays $WarningThresholdDays -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId -Area vCenter `
        -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -DisplayName $displayName
}
