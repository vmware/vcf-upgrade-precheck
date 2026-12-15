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
function Test-VcfUpgradePrecheckSsoDomainName {

    <#
        .SYNOPSIS
        Tests whether a string is a safe SSO domain name for use in an LDAP distinguished name.

        .DESCRIPTION
        Accepts dot-separated DNS-style labels of letters, digits and inner hyphens. The allowlist keeps
        shell and LDAP DN metacharacters out of the ldapsearch command built from the name.

        .PARAMETER Name
        The candidate SSO domain name.

        .OUTPUTS
        [Boolean] $true when the name is acceptable.

        .EXAMPLE
        Test-VcfUpgradePrecheckSsoDomainName -Name 'vsphere.local'
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Name
    )

    return ($Name.Length -le 253) -and ($Name -match '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$')
}
function Get-VcfUpgradePrecheckVSphereSsoDomainList {

    <#
        .SYNOPSIS
        Resolves the SSO domain names to query for password expiry in vSphere Mode.

        .DESCRIPTION
        Uses Context.SsoDomains when set (the user override; several domains may be listed). Otherwise
        falls back to the domain part of the vCenter SSO username (user@domain or DOMAIN\user). Returns
        an empty array when neither yields a domain; the caller reports Skipped instead of guessing
        a default such as vsphere.local. Throws when any name fails Test-VcfUpgradePrecheckSsoDomainName.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .OUTPUTS
        [Object[]] distinct, validated SSO domain names (strings).

        .EXAMPLE
        $domains = @(Get-VcfUpgradePrecheckVSphereSsoDomainList -Context $Context)
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $candidates = @($Context.SsoDomains | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($candidates.Count -eq 0 -and $Context.VCenterCredential) {
        $username = $Context.VCenterCredential.UserName
        if ($username -match '^[^@\\]+@(?<domain>[^@\\]+)$' -or $username -match '^(?<domain>[^@\\]+)\\[^@\\]+$') {
            $candidates = @($Matches['domain'])
        }
    }

    foreach ($candidate in $candidates) {
        if (-not (Test-VcfUpgradePrecheckSsoDomainName -Name $candidate)) {
            throw [System.ArgumentException]::new("`"$candidate`" is not a valid SSO domain name.")
        }
    }
    return @($candidates | Sort-Object -Unique)
}
function Get-VcfUpgradePrecheckVmdirQueryScript {

    <#
        .SYNOPSIS
        Builds the bash script that reads an SSO user's pwdLastSet and vmwPasswordNeverExpires and the domain password lifetime from vmdir.

        .DESCRIPTION
        Writes the SSO password to a mode-600 temporary file that is removed on exit and passes it to
        ldapsearch with -y, so the password never appears in the appliance's process list (printf is a
        shell builtin). Emits "##USER" and "##POLICY" markers ahead of the two ldapsearch results.
        The domain and user must already have passed validation.

        .PARAMETER Domain
        Validated SSO domain name, for example vsphere.local.

        .PARAMETER UserName
        Validated SSO user name without the domain part.

        .PARAMETER Credential
        SSO credential whose password is quoted in the session-only guest script. The payload is sensitive
        and must not be logged or persisted by the caller.

        .PARAMETER TimeoutSeconds
        Maximum duration of each LDAP read; default 60 seconds.

        .OUTPUTS
        [String] the bash script text.

        .EXAMPLE
        $script = Get-VcfUpgradePrecheckVmdirQueryScript -Domain 'vsphere.local' -UserName 'administrator' -Credential $ssoCredential
        .NOTES
        LDAP reads default to a 60-second bound; nonzero exits stop the enclosing script.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Domain,
        [Parameter()] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 60,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$UserName
    )

    $baseDn = ($Domain -split '\.' | ForEach-Object { "dc=$_" }) -join ','
    $usersDn = "cn=Users,$baseDn"
    $quotedPassword = (ConvertFrom-SecureStringViaBstr -SecureString $Credential.Password).Replace("'", "'\''")
    $search = "timeout $TimeoutSeconds /opt/likewise/bin/ldapsearch -LLL -h localhost -p 389 -y `"`$pwfile`" -D 'cn=$UserName,$usersDn'"

    return @(
        'umask 077'
        'pwfile=$(mktemp) || exit 1'
        'trap ''rm -f "$pwfile"'' EXIT'
        "printf '%s' '$quotedPassword' > `"`$pwfile`""
        'echo ''##USER'''
        "$search -b '$usersDn' '(&(objectClass=user)(cn=$UserName))' pwdLastSet vmwPasswordNeverExpires || exit `$?"
        'echo ''##POLICY'''
        "$search -b '$baseDn' '(cn=password and lockout policy)' vmwPasswordLifetimeDays || exit `$?"
    ) -join "`n"
}
function ConvertFrom-VcfUpgradePrecheckVmdirPasswordOutput {

    <#
        .SYNOPSIS
        Parses the output of Get-VcfUpgradePrecheckVmdirQueryScript into the last-set time, lifetime and never-expires flag.

        .DESCRIPTION
        pwdLastSet is Unix epoch seconds (confirmed against vmdir on a live vCenter) and
        vmwPasswordLifetimeDays is a whole number of days. A value that is absent or does not parse is returned as $null.
        vmwPasswordNeverExpires is a per-user override that makes vmdir skip password expiry; absent means $false.

        .PARAMETER Output
        Raw script output.

        .OUTPUTS
        [PSCustomObject] with PasswordLastSet ([DateTime] UTC or $null), LifetimeDays ([Int] or $null) and NeverExpires ([Bool]).

        .EXAMPLE
        $parsed = ConvertFrom-VcfUpgradePrecheckVmdirPasswordOutput -Output $commandResult.ScriptOutput
        .NOTES
        Managed collection separately requires unique attributes, exact identities and completion proof.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$Output
    )

    $lastSet = $null
    $lifetimeDays = $null
    $epochSeconds = [Int64]0
    $days = 0
    if ($Output -match '(?m)^pwdLastSet:\s*(\d+)\s*$' -and [Int64]::TryParse($Matches[1], [Ref]$epochSeconds) -and $epochSeconds -gt 0 -and $epochSeconds -lt 253402300799) {
        $lastSet = [DateTimeOffset]::FromUnixTimeSeconds($epochSeconds).UtcDateTime
    }
    if ($Output -match '(?m)^vmwPasswordLifetimeDays:\s*(\d+)\s*$' -and [Int]::TryParse($Matches[1], [Ref]$days)) {
        $lifetimeDays = $days
    }
    $neverExpires = $Output -match '(?m)^vmwPasswordNeverExpires:\s*TRUE\s*$'
    return [PSCustomObject]@{ PasswordLastSet = $lastSet; LifetimeDays = $lifetimeDays; NeverExpires = $neverExpires }
}
function Get-VcfUpgradePrecheckVmdirSsoPasswordRow {

    <#
        .SYNOPSIS
        Reads and evaluates one SSO domain's user password expiry from vmdir on the vCenter appliance.

        .DESCRIPTION
        Runs the ldapsearch script through guest operations (Invoke-VcfApplianceCommand) and computes
        expiry as pwdLastSet plus the domain's vmwPasswordLifetimeDays. An account with vmwPasswordNeverExpires
        set to TRUE is reported as Pass with expiry date Never, matching vmdir, which skips expiry for it. A lifetime of 0 is reported as
        Fail because whether 0 means "never expires" has not been confirmed on a live vCenter.
        Any appearance of the SSO password in an error message is masked.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter appliance holding the vmdir.

        .PARAMETER ManagementVCenterFqdn
        FQDN of the connected vCenter that runs the guest command.

        .PARAMETER RootCredential
        Appliance root credential for guest operations.

        .PARAMETER SsoCredential
        SSO credential whose password is used to bind against vmdir.

        .PARAMETER Domain
        Validated SSO domain name.

        .PARAMETER UserName
        Validated SSO user name without the domain part.

        .PARAMETER WarningThresholdDays
        Days before expiry that raise a Warning instead of a Pass.

        .OUTPUTS
        [PSCustomObject] with Status, Detail and Row.

        .EXAMPLE
        $row = Get-VcfUpgradePrecheckVmdirSsoPasswordRow -VCenterFqdn $fqdn -ManagementVCenterFqdn $fqdn -RootCredential $root -SsoCredential $sso -Domain 'vsphere.local' -UserName 'administrator' -WarningThresholdDays 30
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [String]$ManagementVCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$RootCredential,
        [Parameter(Mandatory = $true)] [PSCredential]$SsoCredential,
        [Parameter(Mandatory = $true)] [String]$Domain,
        [Parameter(Mandatory = $true)] [String]$UserName,
        [Parameter(Mandatory = $true)] [Int]$WarningThresholdDays
    )

    $account = "$UserName@$Domain"
    $failed = {
        param($Detail)
        [PSCustomObject]@{
            Status = 'Fail'
            Detail = $Detail
            Row    = [PSCustomObject]@{ Username = $account; 'Days Until' = 'Unknown'; 'Expiry Date' = 'Unknown'; 'Last Password Change' = 'Unknown'; Status = 'Unknown'
                Action = 'Verify this SSO account and its password expiry in the vCenter directory before changing the password.' }
        }
    }

    $plainPassword = ConvertFrom-SecureStringViaBstr -SecureString $SsoCredential.Password
    $scriptText = Get-VcfUpgradePrecheckVmdirQueryScript -Domain $Domain -UserName $UserName -Credential $SsoCredential
    $commandResult = Invoke-VcfApplianceCommand -VmName ($VCenterFqdn -split '\.')[0] -Server $ManagementVCenterFqdn -Fqdn $VCenterFqdn -Credential $RootCredential -ScriptText $scriptText -SensitiveScript
    $errorMessage = [String]$commandResult.ErrorMessage
    if ($plainPassword.Length -gt 0) {
        $errorMessage = $errorMessage.Replace($plainPassword, '***')
    }
    Remove-Variable -Name plainPassword, scriptText -ErrorAction SilentlyContinue

    if (-not $commandResult.Success) {
        return & $failed "Could not query vmdir for SSO domain `"$Domain`" on `"$VCenterFqdn`": $errorMessage"
    }

    $parsed = ConvertFrom-VcfUpgradePrecheckVmdirPasswordOutput -Output $commandResult.ScriptOutput
    if ($parsed.NeverExpires) {
        $changed = if ($null -eq $parsed.PasswordLastSet) { 'Unknown' } else { $parsed.PasswordLastSet.ToString('yyyy-MM-dd') }
        $detail = "`"$account`" is exempt from password expiration."
        if ($null -ne $parsed.LifetimeDays) {
            $detail = "SSO domain `"$Domain`" password policy: $($parsed.LifetimeDays) days; `"$account`" is exempt from expiration."
        }
        return [PSCustomObject]@{
            Status = 'Pass'
            Detail = $detail
            Row    = [PSCustomObject]@{ Username = $account; 'Days Until' = 'N/A'; 'Expiry Date' = 'Never'; 'Last Password Change' = $changed; Status = 'Pass'; Action = '' }
        }
    }
    if ($null -eq $parsed.PasswordLastSet) {
        return & $failed "vmdir returned no pwdLastSet for `"$account`" on `"$VCenterFqdn`"."
    }
    if ($null -eq $parsed.LifetimeDays) {
        return & $failed "vmdir returned no password lifetime for SSO domain `"$Domain`" on `"$VCenterFqdn`"."
    }
    if ($parsed.LifetimeDays -eq 0) {
        return & $failed "The password lifetime for SSO domain `"$Domain`" is 0 days; whether 0 means the password never expires is unconfirmed, so expiry cannot be evaluated."
    }

    $expiryDate = $parsed.PasswordLastSet.AddDays($parsed.LifetimeDays)
    $daysUntilExpiry = [Math]::Floor(($expiryDate - [DateTime]::UtcNow).TotalDays)
    $status = 'Pass'
    $rowStatus = 'Pass'
    $detail = $null
    if ($daysUntilExpiry -lt 0) {
        $status = 'Fail'
        $rowStatus = 'Fail'
        $detail = "SSO password for `"$account`" expired on $($expiryDate.ToString('yyyy-MM-dd'))."
    } elseif ($daysUntilExpiry -lt $WarningThresholdDays) {
        $status = 'Warning'
        $rowStatus = 'Warning'
        $detail = "SSO password for `"$account`" expires in $daysUntilExpiry day(s) ($($expiryDate.ToString('yyyy-MM-dd')))."
    }

    return [PSCustomObject]@{
        Status = $status
        Detail = $detail
        Row    = [PSCustomObject]@{
            Username               = $account
            'Days Until'           = [Math]::Max(0, $daysUntilExpiry)
            'Expiry Date'          = $expiryDate.ToString('o')
            'Last Password Change' = $parsed.PasswordLastSet.ToString('yyyy-MM-dd')
            Status                 = $rowStatus
            Action                 = ''
        }
    }
}
function Get-VcfUpgradePrecheckVSphereSsoPasswordOutcome {

    <#
        .SYNOPSIS
        Evaluates a directly connected vCenter's SSO user password expiry across every configured SSO domain.

        .DESCRIPTION
        vSphere Mode counterpart of the managed directory collection in
        Test-VcfVcenterPasswordPolicyExpiry. Resolves the SSO domains with Get-VcfUpgradePrecheckVSphereSsoDomainList
        and evaluates each one with Get-VcfUpgradePrecheckVmdirSsoPasswordRow using the supplied SSO user name and
        password. The outcome status is the worst per-domain status (Fail, then Warning, then
        Pass). It is Skipped when no domain can be determined, so a default is never guessed.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter appliance.

        .PARAMETER WarningThresholdDays
        Days before expiry that raise a Warning instead of a Pass.

        .PARAMETER Blocking
        Blocking flag copied onto the outcome.

        .OUTPUTS
        [PSCustomObject] per-vCenter outcome with VCenterFqdn, Status, Detail, Rows and Blocking.

        .EXAMPLE
        $outcome = Get-VcfUpgradePrecheckVSphereSsoPasswordOutcome -Context $Context -VCenterFqdn 'vc01.example.com' -WarningThresholdDays 30 -Blocking $true
        .NOTES
        Uses existing direct directory and root-access behavior without manager expiration tasks.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Blocking,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    $newOutcome = {
        param($Status, $Detail, $Rows, $SkipReasonTag)
        [PSCustomObject]@{ VCenterFqdn = $VCenterFqdn; Status = $Status; Detail = $Detail; Rows = @($Rows); Blocking = $Blocking; SkipReasonTag = $SkipReasonTag }
    }

    try {
        $domains = @(Get-VcfUpgradePrecheckVSphereSsoDomainList -Context $Context)
        $ssoCredential = Get-VcfUpgradePrecheckVCenterSsoCredential -Context $Context -Fqdn $VCenterFqdn
        $userName = ($ssoCredential.UserName -split '@')[0]
        if ($userName -notmatch '^[A-Za-z0-9._-]+$') {
            return & $newOutcome 'Fail' "The SSO user name `"$userName`" contains characters that are not supported for the vmdir query." @() $null
        }
        if ($domains.Count -eq 0) {
            return & $newOutcome 'Skipped' 'No SSO domain was supplied and the SSO user name has no domain part (user@domain); set the SSO domain for this environment.' @() 'SSO domain undetermined'
        }
        $rootCredential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username 'root'
        $managementVCenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $managementVCenterFqdn
    } catch {
        return & $newOutcome 'Fail' $_.Exception.Message @() $null
    }

    $results = foreach ($domain in $domains) {
        Get-VcfUpgradePrecheckVmdirSsoPasswordRow -VCenterFqdn $VCenterFqdn -ManagementVCenterFqdn $managementVCenterFqdn -RootCredential $rootCredential `
            -SsoCredential $ssoCredential -Domain $domain -UserName $userName -WarningThresholdDays $WarningThresholdDays
    }
    $rank = @{ Pass = 0; Warning = 1; Fail = 2 }
    $worst = @($results | Sort-Object -Property { $rank[$_.Status] } -Descending)[0]
    $detail = @($results | Where-Object { $_.Detail } | ForEach-Object { $_.Detail }) -join ' '
    $rows = @($results | ForEach-Object { $_.Row })
    if (@($rows | Where-Object { $_.'Expiry Date' -ne 'Never' }).Count -eq 0) {
        $rows = @($rows | Select-Object -Property Username, 'Expiry Date', 'Last Password Change', Status)
    }
    return & $newOutcome $worst.Status $detail $rows $null
}
function Get-VcfUpgradePrecheckSsoCredentialInventory {
    <#
        .SYNOPSIS
        Reads the owning SSO domain's complete PSC account inventory.
        .DESCRIPTION
        Binds to the selected manager, requests all accounts and validates IDs and declared counts before returning account identities and session-only secure bind credentials.
        .PARAMETER Context
        Owning-manager context.
        .PARAMETER DomainName
        Owning SDDC domain selected by the existing SSO resolver.
        .PARAMETER RequestParameters
        Explicit SDK server and error policy.
        .EXAMPLE
        Get-VcfUpgradePrecheckSsoCredentialInventory -Context $context -DomainName 'management' -RequestParameters $request
        .NOTES
        Workload domains sharing management SSO use the management domain's registered PSC accounts.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DomainName,
        [Parameter(Mandatory = $true)] [Hashtable]$RequestParameters
    )

    $response = Invoke-VcfGetCredentials -ResourceType PSC -AccountType SYSTEM -DomainName $DomainName -PageSize 0 @RequestParameters
    if ($null -eq $response -or $response.Elements -isnot [Collections.IList] -or $response.Elements.Count -eq 0) { throw [InvalidOperationException]::new('No complete PSC/SYSTEM credential inventory was returned.') }
    $strict = $Context.Mode -eq 'VCF9'
    $entries = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response -RequireMetadata:$strict)
    $accounts = [Collections.Generic.List[Object]]::new()
    foreach ($entry in $entries) {
        if ($strict -and ($entry.AccountType -ne 'SYSTEM' -or $entry.Resource.ResourceType -ne 'PSC' -or $entry.Resource.DomainName -ne $DomainName -or [String]::IsNullOrWhiteSpace($entry.Resource.ResourceName))) { throw [FormatException]::new('PSC account ownership does not match the selected SSO domain.') }
        if ([String]::IsNullOrEmpty($entry.Password)) { throw [InvalidOperationException]::new('Registered SSO bind credential is unavailable.') }
        $credential=[PSCredential]::new($entry.Username,(ConvertTo-SecureStringForCredential -PlainText $entry.Password))
        $accounts.Add([PSCustomObject]@{Id=$entry.Id;Username=$entry.Username;DomainName=$DomainName;ResourceName=[String]$entry.Resource.ResourceName;Credential=$credential})
    }
    return $accounts.ToArray()
}
function ConvertTo-VcfUpgradePrecheckSsoExpirationRow {
    <#
        .SYNOPSIS
        Evaluates one attributable SSO account using native status and UTC expiry.
        .DESCRIPTION
        Missing dates and unknown states remain Fail. A valid expired date fails; a future date is compared against the configured warning window without rounding the decision.
        .PARAMETER Account
        Secret-free registered account identity.
        .PARAMETER Expiration
        Normalized derived expiration evidence, or null when unavailable.
        .PARAMETER Now
        Shared evaluation time.
        .PARAMETER WarningThresholdDays
        Password warning window, defaulted by the public check.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckSsoExpirationRow -Account $account -Expiration $element -Now ([DateTimeOffset]::UtcNow) -WarningThresholdDays 30
        .NOTES
        Input is normalized from verified directory attributes. Only an explicit directory exemption can establish a Pass row with expiry date Never.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account,
        [Parameter()] [AllowNull()] [PSObject]$Expiration,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$Now,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    $row = [PSCustomObject]@{Username=$Account.Username;SsoDomain=$Account.DomainName;'Days Until'='Unknown';'Expiry Date'='Unknown';NativeStatus='Unknown';Status='Fail';Detail='Password expiry could not be determined for this registered SSO credential.'
        Action='Verify this SSO account and its password expiry in the vCenter directory before changing the password.'}
    if ($null -eq $Expiration -or $Expiration.Id -cne $Account.Id -or $Expiration.Username -ine $Account.Username) { return $row }
    $expiry = $Expiration.Expiry
    if ($expiry.Status -in @('ACTIVE','EXPIRING','EXPIRED','UNKNOWN')) { $row.NativeStatus=[String]$expiry.Status }
    $hasErrors = @($Expiration.Errors | Where-Object { $null -ne $_ }).Count -gt 0
    if ($null -eq $expiry -or $hasErrors -or $expiry.Status -notin @('ACTIVE','EXPIRING','EXPIRED') -or (-not [String]::IsNullOrEmpty($expiry.ConnectivityStatus) -and $expiry.ConnectivityStatus -ne 'ACTIVE')) { $row.Detail='Native SSO expiration or connectivity evidence is unavailable or unsuccessful.'; return $row }
    $date = [DateTimeOffset]::MinValue
    if ($expiry.ExpiryDate -isnot [String] -or $expiry.ExpiryDate -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$' -or -not [DateTimeOffset]::TryParse($expiry.ExpiryDate,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[Ref]$date)) { $row.Detail='Native SSO expiration date is missing or is not a valid timestamp with an explicit time zone.'; return $row }
    $row.'Expiry Date' = $date.UtcDateTime.ToString('o')
    $row.'Days Until' = [Math]::Max(0,[Math]::Floor(($date-$Now).TotalDays))
    if ($date -le $Now) { $row.Status='Fail';$row.Detail='SSO credential has expired.';$row.Action='';return $row }
    if ($expiry.Status -eq 'EXPIRED') { $row.Detail='Native EXPIRED status contradicts the future expiration date.';return $row }
    $row.Status='Pass';$row.Detail='SSO credential remains valid beyond the configured warning window.';$row.Action=''
    if ($date -lt $Now.AddDays($WarningThresholdDays)) { $row.Status='Warning';$row.Detail="SSO credential expires within $WarningThresholdDays day(s)." }
    return $row
}
function Get-VcfUpgradePrecheckSsoDirectoryAssessment {
    <#
        .SYNOPSIS
        Evaluates complete, identity-verified local directory password-policy evidence.
        .DESCRIPTION
        Requires exactly one account and policy record, unambiguous attributes and a final collection boundary before deriving expiration. An explicit account exemption is independent of the domain lifetime.
        .PARAMETER Account
        Registered account identity; credential secrets are never projected.
        .PARAMETER Domain
        Validated SSO DNS domain.
        .PARAMETER Now
        Shared UTC evaluation time.
        .PARAMETER Output
        Bounded local LDAP output with native PNID proof.
        .PARAMETER UserName
        Validated account name without the SSO suffix.
        .PARAMETER WarningThresholdDays
        Effective password warning override.
        .EXAMPLE
        Get-VcfUpgradePrecheckSsoDirectoryAssessment -Account $account -Domain 'vsphere.local' -Now ([DateTimeOffset]::UtcNow) -Output $output -UserName 'administrator' -WarningThresholdDays 30
        .NOTES
        Missing evidence is Fail. No expiry-refresh endpoint, rotation, reset or policy update is performed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account,
        [Parameter(Mandatory = $true)] [String]$Domain,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$Now,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output,
        [Parameter(Mandatory = $true)] [String]$UserName,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    $row = ConvertTo-VcfUpgradePrecheckSsoExpirationRow -Account $Account -Now $Now -WarningThresholdDays $WarningThresholdDays
    $row.Detail='Complete identity-verified SSO account and password-policy evidence is unavailable.'
    $pattern='\A===VCF_LOOKUP_PNID_OK===\r?\n##USER\r?\n(?<user>.*?)##POLICY\r?\n(?<policy>.*?)===VCF_SSO_DIRECTORY_COMPLETE===\s*\z'
    $match=[Regex]::Match($Output,$pattern,[Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $match.Success) { return $row }
    $user=$match.Groups['user'].Value
    $policy=$match.Groups['policy'].Value
    if (@($user -split '\r?\n' | Where-Object { $_.Trim() -and $_ -notmatch '^(dn: |pwdLastSet: |vmwPasswordNeverExpires: )' }).Count -or @($policy -split '\r?\n' | Where-Object { $_.Trim() -and $_ -notmatch '^(dn: |vmwPasswordLifetimeDays: )' }).Count) { return $row }
    $baseDn=($Domain -split '\.' | ForEach-Object { "dc=$_" }) -join ','
    $userDns=@([Regex]::Matches($user,'(?m)^dn: (.+)\r?$'))
    $policyDns=@([Regex]::Matches($policy,'(?m)^dn: (.+)\r?$'))
    if ($userDns.Count -ne 1 -or $policyDns.Count -ne 1 -or $userDns[0].Groups[1].Value.Trim() -ine "cn=$UserName,cn=Users,$baseDn" -or $policyDns[0].Groups[1].Value.Trim() -ine "cn=Password and Lockout Policy,$baseDn") { return $row }
    $lastSet=@([Regex]::Matches($user,'(?m)^pwdLastSet: ([^\r\n]*)\r?$'))
    $lifetimes=@([Regex]::Matches($policy,'(?m)^vmwPasswordLifetimeDays: ([^\r\n]*)\r?$'))
    $exemptions=@([Regex]::Matches($user,'(?m)^vmwPasswordNeverExpires: ([^\r\n]*)\r?$'))
    if ($lastSet.Count -ne 1 -or $lifetimes.Count -ne 1 -or $exemptions.Count -gt 1 -or ($exemptions.Count -eq 1 -and $exemptions[0].Groups[1].Value.Trim() -notin @('TRUE','FALSE'))) { return $row }
    $parsed=ConvertFrom-VcfUpgradePrecheckVmdirPasswordOutput -Output ($user+"`n"+$policy)
    if ($null -eq $parsed.PasswordLastSet -or $parsed.PasswordLastSet -gt $Now.UtcDateTime -or $null -eq $parsed.LifetimeDays) { return $row }
    if ($parsed.NeverExpires) {
        $row.Status='Pass';$row.NativeStatus='Explicit directory exemption';$row.'Days Until'='N/A';$row.'Expiry Date'='Never';$row.Detail='Directory account explicitly exempts this password from expiration.';$row.Action=''
        return $row
    }
    if ($parsed.LifetimeDays -le 0) { $row.Detail='Domain lifetime is zero or invalid without a verified account exemption; expiration cannot be determined.'; return $row }
    try { $date=$parsed.PasswordLastSet.AddDays($parsed.LifetimeDays).ToString('o') }
    catch { return $row }
    $element=[PSCustomObject]@{Id=$Account.Id;Username=$Account.Username;Errors=@();Expiry=[PSCustomObject]@{Status='ACTIVE';ConnectivityStatus=$null;ExpiryDate=$date}}
    $row=ConvertTo-VcfUpgradePrecheckSsoExpirationRow -Account $Account -Expiration $element -Now $Now -WarningThresholdDays $WarningThresholdDays
    $row.NativeStatus='Directory password policy'
    return $row
}
function Get-VcfUpgradePrecheckManagedSsoPasswordOutcome {
    <#
        .SYNOPSIS
        Reads registered SSO password policy without invoking repair-capable expiration refresh.
        .DESCRIPTION
        Resolves every account through the owning manager, verifies target PNID and uses the existing local LDAP collector through guest operations. Retains independent account findings and Fail precedence.
        .PARAMETER Context
        Owning-manager context.
        .PARAMETER VCenterFqdn
        Exact selected vCenter identity.
        .PARAMETER WarningThresholdDays
        Effective shared password warning override.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagedSsoPasswordOutcome -Context $context -VCenterFqdn 'vc.example.com' -WarningThresholdDays 30
        .NOTES
        Uses session-only root and SSO credentials, the existing protected temporary LDAP password file and bounded reads. Does not submit an expiration task or change account policy.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    try {
        $request=Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        $domain=Get-VcfUpgradePrecheckVCenterSsoDomainName -Context $Context -Fqdn $VCenterFqdn
        $accounts=@(Get-VcfUpgradePrecheckSsoCredentialInventory -Context $Context -DomainName $domain -RequestParameters $request)
        $management=Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $management
        $guard=Get-VcfLookupServiceIdentityScript -Fqdn $VCenterFqdn
        $vmName=($VCenterFqdn -split '\.')[0]
        $root=Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username root
    } catch { return [PSCustomObject]@{Status='Fail';Detail='Complete PSC/SYSTEM account inventory or owning-manager appliance access is unavailable.';Rows=@()} }
    $now=[DateTimeOffset]::UtcNow
    $rows=@(foreach ($account in $accounts) {
        $row=ConvertTo-VcfUpgradePrecheckSsoExpirationRow -Account $account -Now $now -WarningThresholdDays $WarningThresholdDays
        try {
            if ($account.Username -notmatch '^(?<user>[A-Za-z0-9._-]+)@(?<domain>[^@]+)$') { throw [FormatException]::new('Unsupported SSO identity.') }
            $username=$Matches['user'];$ssoDomain=$Matches['domain']
            if (-not (Test-VcfUpgradePrecheckSsoDomainName -Name $ssoDomain)) { throw [FormatException]::new('Unsupported SSO domain.') }
            $read=Get-VcfUpgradePrecheckVmdirQueryScript -Domain $ssoDomain -UserName $username -Credential $account.Credential
            $scriptText="$guard`n$read`necho '===VCF_SSO_DIRECTORY_COMPLETE==='"
            $result=Invoke-VcfApplianceCommand -VmName $vmName -Fqdn $VCenterFqdn -Server $management -Credential $root -ScriptText $scriptText -SensitiveScript
            if ($result.Success -is [Bool] -and $result.Success -and $null -ne $result.ExitCode -and $result.ExitCode -eq 0) { $row=Get-VcfUpgradePrecheckSsoDirectoryAssessment -Account $account -Domain $ssoDomain -Now $now -Output ([String]$result.ScriptOutput) -UserName $username -WarningThresholdDays $WarningThresholdDays }
            else { $row.Detail='Could not read directory policy from the identity-verified appliance; verify root access, guest operations and SSO bind credentials.' }
        } catch { $row.Detail='Could not collect unambiguous directory password-policy evidence for this account.' }
        finally { Remove-Variable read,scriptText -ErrorAction SilentlyContinue }
        $row
    })
    $status='Pass';$detail="Read password-policy evidence for $($accounts.Count) registered SSO account(s) without submitting an expiration-refresh task."
    if (@($rows | Where-Object { $_.Status -eq 'Fail' -and $_.Detail -eq 'SSO credential has expired.' }).Count) { $status='Fail';$detail='Expired SSO administrator credential(s) are reported in the account rows.' }
    elseif (@($rows | Where-Object Status -EQ Fail).Count) { $status='Fail';$detail='SSO expiration evidence is incomplete; review the account rows.' }
    elseif (@($rows | Where-Object Status -EQ Warning).Count) { $status='Warning';$detail="SSO administrator credential(s) expiring within $WarningThresholdDays day(s)." }
    Remove-Variable accounts -ErrorAction SilentlyContinue
    return [PSCustomObject]@{Status=$status;Detail=$detail;Rows=$rows}
}
function Test-VcfVcenterPasswordPolicyExpiry {
    <#
        .SYNOPSIS
        Checks registered SSO account expiration independently from appliance root expiration.
        .DESCRIPTION
        Managed VCF modes use complete domain-filtered PSC/SYSTEM inventory and identity-verified local directory reads. vSphere retains its existing direct directory-policy collector. Unknown evidence errors and proven expiry fails.
        .PARAMETER Context
        Current environment and selected-domain scope.
        .PARAMETER DisplayName
        Optional check display name.
        .PARAMETER MaxPollAttempts
        Retained compatibility parameter; directory collection does not poll tasks.
        .PARAMETER PollDelaySeconds
        Retained compatibility parameter; directory collection does not poll tasks.
        .PARAMETER WarningThresholdDays
        Warning window, default 30 days. The shared password override can increase or reduce this window.
        .EXAMPLE
        Test-VcfVcenterPasswordPolicyExpiry -Context $context -WarningThresholdDays 45
        .NOTES
        The collector requires existing root/GuestOS access and changes no password or expiration policy.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 10,
        [Parameter()] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 5,
        [Parameter()] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_password_policy_expiry'
    $entry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $name = $DisplayName
    if ([String]::IsNullOrEmpty($name)) { $name=$entry.displayName }
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $entry -EnvironmentType $Context.Mode
    $verifyExpiry = 'Verify the affected SSO account and its password expiry in the vCenter directory. Restore directory and appliance access as needed, then rerun the check.'
    try { $targets = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context) }
    catch { return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -Status Error -Detail 'Could not resolve selected vCenter targets.' -ValidationCriteria $entry.validationCriteria -Remediation 'Verify the selected vCenter targets and rerun the check.' -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $name }
    $blocking = Get-VcfUpgradePrecheckBlockingStatusFromCatalog -CheckId $checkId
    $outcomes = @(foreach ($fqdn in $targets) {
        $start = Get-Date
        if ($Context.Mode -eq 'vSphere') { $outcome = Get-VcfUpgradePrecheckVSphereSsoPasswordOutcome -Context $Context -VCenterFqdn $fqdn -WarningThresholdDays $WarningThresholdDays -Blocking $blocking }
        else { $outcome = Get-VcfUpgradePrecheckManagedSsoPasswordOutcome -Context $Context -VCenterFqdn $fqdn -WarningThresholdDays $WarningThresholdDays }
        $hasUnverified = -not $outcome.Rows -or ($outcome.Rows | Where-Object Action | Select-Object -First 1)
        if ($outcome.Status -in @('Fail', 'Warning') -and $hasUnverified) {
            $action = $verifyExpiry
            if ($outcome.Rows | Where-Object { $_.Status -in @('Fail', 'Warning') -and -not $_.Action } | Select-Object -First 1) {
                $action = "$action For accounts with confirmed expiry, follow this guidance. $remediation"
            }
            $outcome | Add-Member -NotePropertyName Remediation -NotePropertyValue $action -Force
        }
        $outcome | Add-Member -NotePropertyName VCenterFqdn -NotePropertyValue $fqdn -Force
        $outcome | Add-Member -NotePropertyName Blocking -NotePropertyValue $blocking -Force
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $start -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    })
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId -Area vCenter -ValidationCriteria $entry.validationCriteria -Remediation $remediation -StartedAt $startedAt -DisplayName $name
}
