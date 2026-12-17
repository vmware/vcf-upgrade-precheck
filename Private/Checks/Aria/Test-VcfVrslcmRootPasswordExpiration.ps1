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
#region Aria

function ConvertFrom-VcfUpgradePrecheckChageOutput {

    <#
        .SYNOPSIS
        Parses `chage -l <user>` output into a name/value field list.

        .DESCRIPTION
        Helper for Test-VcfVrslcmRootPasswordExpiration. `chage -l` prints one "Label: Value" line
        per field (e.g. "Password expires: never") - splits each line on the first colon only, since
        some values (e.g. dates like "Aug 05, 2026") contain no colon but labels always do.

        .PARAMETER Lines
        Raw stdout lines captured from the guest command.

        .OUTPUTS
        [PSCustomObject[]] one entry per parsed line, each with Name and Value properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String[]]$Lines
    )

    $fields = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($line in @($Lines)) {
        $parts = $line -split ':', 2
        if ($parts.Count -eq 2) {
            $fields.Add([PSCustomObject]@{ Name = $parts[0].Trim(); Value = $parts[1].Trim() })
        }
    }
    return @($fields)
}
function Test-VcfUpgradePrecheckApplianceProductIdentity {

    <#
        .SYNOPSIS
        Confirms an Aria appliance's guest OS identifies as the expected product.

        .DESCRIPTION
        Helper for Test-VcfUpgradePrecheckAriaNodePasswordExpiration. Runs `egrep "<GrepPattern>" <FilePath>`
        via Invoke-VcfApplianceCommand to confirm the VM registered in SDDC Manager as -Product is
        actually running that product's appliance image, rather than trusting the registered FQDN
        alone - a stale or mismatched SDDC Manager inventory entry could otherwise point this
        check at the wrong VM.

        .PARAMETER VmName
        Short VM name to pass to Invoke-VcfApplianceCommand.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Fqdn
        Appliance FQDN as registered in SDDC Manager.

        .PARAMETER Credential
        Guest OS credential for the appliance.

        .PARAMETER FilePath
        Guest OS file to grep (e.g. "/etc/vmware-prelude/va-release.conf" or "/opt/vmware/etc/ovfEnv.xml").

        .PARAMETER GrepPattern
        Full egrep pattern expected to match in -FilePath (e.g. "va.name.*Automation" or "VMware.*Operations").

        .PARAMETER Description
        Friendly product identity fragment (e.g. "Automation") to include in the Detail message.

        .OUTPUTS
        [PSCustomObject] with Confirmed (bool) and Detail (string, populated only when not confirmed).
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$FilePath,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$GrepPattern,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Description
    )

    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Fqdn $Fqdn `
        -Credential $Credential -ScriptText "egrep `"$GrepPattern`" $FilePath"

    if (-not $commandResult.Success -or [String]::IsNullOrWhiteSpace($commandResult.ScriptOutput)) {
        return [PSCustomObject]@{
            Confirmed = $false
            Detail    = "`"$Fqdn`" does not identify as a `"$Description`" appliance in $FilePath; skipping root password check to avoid checking the wrong VM."
        }
    }

    return [PSCustomObject]@{ Confirmed = $true; Detail = '' }
}
function Get-VcfUpgradePrecheckChagePasswordVerdict {

    <#
        .SYNOPSIS
        Evaluates parsed `chage -l` fields into a password expiration verdict.

        .DESCRIPTION
        Helper for Resolve-VcfUpgradePrecheckChageResult. An expired password or a required immediate
        password change fails. A finite expiry within the warning window warns. A password that never
        expires, including the -1 and 99999 maximum-age settings, passes when chage reports no expiry.
        Duplicate fields fail verification. Missing or malformed expiry evidence warns.

        .PARAMETER Fields
        Parsed chage fields from ConvertFrom-VcfUpgradePrecheckChageOutput.

        .PARAMETER Product
        Friendly product name (e.g. "Aria Operations") to include in the Detail message.

        .PARAMETER Label
        Appliance FQDN or VM name to include in the Detail message.

        .PARAMETER Username
        Guest OS account the fields belong to. Default 'root'; any other account is named in the Detail message.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSCustomObject] with Status ('Pass'/'Warning'/'Fail'), Detail, ExpirationDate, and
        DaysRemaining properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Fields,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Label,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Username = 'root',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $passwordSubject = if ($Username -eq 'root') { 'Root password' } else { "Password of account `"$Username`"" }
    $maxDaysFields = @($Fields | Where-Object Name -eq 'Maximum number of days between password change')
    $expiresFields = @($Fields | Where-Object Name -eq 'Password expires')
    if ($maxDaysFields.Count -gt 1 -or $expiresFields.Count -gt 1) {
        return [PSCustomObject]@{
            Status = 'Fail'
            Detail = "$passwordSubject for $Product on `"$Label`" could not be verified because chage reported duplicate password expiration fields."
            ExpirationDate = 'Unknown'
            DaysRemaining = 'N/A'
        }
    }
    $maxDaysField = $maxDaysFields[0]
    $expiresField = $expiresFields[0]
    $maxDays = 0
    $expirationDate = 'Unknown'
    $daysRemainingDisplay = 'N/A'
    $hasValidMaxDays = $maxDaysField -and [Int32]::TryParse($maxDaysField.Value, [Ref]$maxDays) -and $maxDays -ge -1
    $neverByPolicy = $hasValidMaxDays -and $maxDays -in -1, 99999
    $expiresDate = if ($expiresField -and $expiresField.Value -ne 'never') { ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $expiresField.Value } else { $null }
    if ($expiresField -and $expiresField.Value -eq 'password must be changed') {
        $status = 'Fail'
        $expirationDate = 'Password change required'
        $daysRemainingDisplay = 0
        $detail = "$passwordSubject for $Product on `"$Label`" must be changed immediately."
    } elseif ($null -ne $expiresDate) {
        $expirationDate = $expiresField.Value
        $daysRemaining = [Math]::Ceiling(($expiresDate - (Get-Date)).TotalDays)
        $daysRemainingDisplay = [Math]::Max(0, $daysRemaining)
        if ($daysRemaining -lt 0) {
            $status = 'Fail'
            $detail = "$passwordSubject for $Product on `"$Label`" expired on $($expiresField.Value)."
        } elseif ($daysRemaining -lt $WarningThresholdDays) {
            $status = 'Warning'
            $detail = "$passwordSubject for $Product on `"$Label`" expires on $($expiresField.Value) ($daysRemaining day(s) remaining)."
        } else {
            $status = 'Pass'
            $detail = "$passwordSubject for $Product on `"$Label`" expires on $($expiresField.Value) ($daysRemaining day(s) remaining) - more than $WarningThresholdDays day(s) away."
        }
    } elseif ($hasValidMaxDays -and $maxDays -ge 0 -and $maxDays -lt 99999) {
        $expirationDate = "$maxDays day(s) after last change"
        $daysRemainingDisplay = $maxDays
        if ($maxDays -lt $WarningThresholdDays) {
            $status = 'Warning'
            $detail = "$passwordSubject for $Product on `"$Label`" is set to expire after $maxDays day(s)."
        } else {
            $status = 'Pass'
            $detail = "$passwordSubject for $Product on `"$Label`" is set to expire after $maxDays day(s) - more than $WarningThresholdDays day(s) away."
        }
    } elseif (-not [String]::IsNullOrWhiteSpace($expiresField.Value) -and $expiresField.Value -ne 'never') {
        $status = 'Warning'
        $expirationDate = $expiresField.Value
        $detail = "$passwordSubject for $Product on `"$Label`" expires on $($expiresField.Value)."
    } elseif (($expiresField.Value -eq 'never' -and -not $maxDaysField) -or
        ($neverByPolicy -and ($expiresField.Value -eq 'never' -or -not $expiresField))) {
        $status = 'Pass'
        $expirationDate = 'Never'
        $detail = "$passwordSubject for $Product on `"$Label`" does not expire."
    } else {
        $status = 'Warning'
        $detail = "$passwordSubject expiration for $Product on `"$Label`" could not be verified from the reported chage fields."
    }

    return [PSCustomObject]@{
        Status         = $status
        Detail         = $detail
        ExpirationDate = $expirationDate
        DaysRemaining  = $daysRemainingDisplay
    }
}
function Resolve-VcfUpgradePrecheckChageResult {

    <#
        .SYNOPSIS
        Converts an Invoke-VcfApplianceCommand `chage -l <user>` result into a password
        expiration outcome.

        .DESCRIPTION
        Helper shared by Test-VcfUpgradePrecheckAriaNodePasswordExpiration and
        Test-VcfUpgradePrecheckAriaGuestOsNodePasswordExpiration. Returns a Fail outcome when the
        guest-ops call failed or produced no parseable output, otherwise parses the output with
        ConvertFrom-VcfUpgradePrecheckChageOutput and evaluates it with Get-VcfUpgradePrecheckChagePasswordVerdict.

        .PARAMETER CommandResult
        The Invoke-VcfApplianceCommand result object.

        .PARAMETER Label
        Appliance FQDN or VM name used in Detail messages and the returned Fqdn property.

        .PARAMETER Product
        Friendly product name (e.g. "Aria Operations") to include in Detail messages.

        .PARAMETER Username
        Guest OS account that was queried.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSCustomObject] with Fqdn, Username, Status ('Pass'/'Warning'/'Fail'), Detail,
        ExpirationDate, DaysRemaining, and Fields (the parsed chage output, empty on failure)
        properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$CommandResult,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Label,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $fields = @()
    $errorDetail = $null
    if (-not $CommandResult.Success) {
        $errorDetail = "Unable to retrieve password expiration data from `"$Label`": $($CommandResult.ErrorMessage)"
    } else {
        $lines = @($CommandResult.ScriptOutput -split "`r?`n") | Where-Object { $_ -ne '' }
        if ($lines.Count -eq 0) {
            $errorDetail = "`"chage -l $Username`" on `"$Label`" returned no output."
        } else {
            $fields = ConvertFrom-VcfUpgradePrecheckChageOutput -Lines $lines
            $chageFieldNames = @('Password expires', 'Maximum number of days between password change')
            if (@($fields | Where-Object { $_.Name -in $chageFieldNames }).Count -eq 0) {
                $fields = @()
                $errorDetail = "`"chage -l $Username`" on `"$Label`" returned no parseable output."
            }
        }
    }

    if ($errorDetail) {
        return [PSCustomObject]@{
            Fqdn           = $Label
            Username       = $Username
            Status         = 'Fail'
            Detail         = $errorDetail
            ExpirationDate = 'Unknown'
            DaysRemaining  = 'Unknown'
            Fields         = @()
        }
    }

    $verdict = Get-VcfUpgradePrecheckChagePasswordVerdict -Fields $fields -Product $Product -Label $Label -Username $Username -WarningThresholdDays $WarningThresholdDays
    return [PSCustomObject]@{
        Fqdn           = $Label
        Username       = $Username
        Status         = $verdict.Status
        Detail         = $verdict.Detail
        ExpirationDate = $verdict.ExpirationDate
        DaysRemaining  = $verdict.DaysRemaining
        Fields         = $fields
    }
}
function Test-VcfUpgradePrecheckAriaNodePasswordExpiration {

    <#
        .SYNOPSIS
        Runs and evaluates `chage -l` for a single Aria appliance node's guest OS credential.

        .DESCRIPTION
        Helper for Test-VcfVrslcmRootPasswordExpiration. Resolves the appliance's short VM name
        from -Fqdn, runs `chage -l <Username>` via Invoke-VcfApplianceCommand (guest operations
        through vCenter, not a direct SSH session), and evaluates the result with
        Resolve-VcfUpgradePrecheckChageResult.

        If -IdentityCheck is supplied, first confirms the node's guest OS identity via
        Test-VcfUpgradePrecheckApplianceProductIdentity (matching -IdentityCheck.GrepPattern against
        -IdentityCheck.FilePath) and returns a Fail result without running `chage` if the
        identity does not match - a registered FQDN that no longer points at the expected
        appliance should not be trusted for a password-expiration verdict.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Fqdn
        Appliance FQDN as registered in SDDC Manager. Its hostname label is used as the vCenter VM name.

        .PARAMETER Product
        Friendly product name (e.g. "Aria Operations") to include in Detail messages.

        .PARAMETER Username
        Guest OS account to check (the SSH credential's username, typically "root").

        .PARAMETER Credential
        Guest OS credential for -Username.

        .PARAMETER IdentityCheck
        Optional [PSCustomObject] with FilePath, GrepPattern, and Description properties. When
        supplied, the node's identity is confirmed via Test-VcfUpgradePrecheckApplianceProductIdentity
        before the password check runs.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSCustomObject] with Fqdn, Username, Status ('Pass'/'Warning'/'Fail'), Detail,
        ExpirationDate, DaysRemaining, and Fields (the parsed chage output, empty on failure)
        properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [PSCustomObject]$IdentityCheck = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $vmName = ($Fqdn -split '\.')[0]

    if ($IdentityCheck) {
        $identity = Test-VcfUpgradePrecheckApplianceProductIdentity -VmName $vmName -VCenterFqdn $VCenterFqdn `
            -Fqdn $Fqdn -Credential $Credential -FilePath $IdentityCheck.FilePath `
            -GrepPattern $IdentityCheck.GrepPattern -Description $IdentityCheck.Description
        if (-not $identity.Confirmed) {
            return [PSCustomObject]@{
                Fqdn           = $Fqdn
                Username       = $Username
                Status         = 'Fail'
                Detail         = $identity.Detail
                ExpirationDate = 'Unknown'
                DaysRemaining  = 'Unknown'
                Fields         = @()
            }
        }
    }

    $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $VCenterFqdn -Fqdn $Fqdn `
        -Credential $Credential -ScriptText "chage -l $Username"

    return Resolve-VcfUpgradePrecheckChageResult -CommandResult $commandResult -Label $Fqdn -Product $Product -Username $Username -WarningThresholdDays $WarningThresholdDays
}
function Test-VcfUpgradePrecheckAriaGuestOsNodePasswordExpiration {

    <#
        .SYNOPSIS
        Runs and evaluates `chage -l` for a single Aria appliance node identified by VM name.

        .DESCRIPTION
        Helper for Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordTarget. Runs `chage -l <Username>` on
        the VM through Invoke-VcfApplianceCommand (guest operations through vCenter, not a direct
        SSH session) and evaluates it with Resolve-VcfUpgradePrecheckChageResult.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Product
        Friendly product name (e.g. "Aria Operations") to include in Detail messages.

        .PARAMETER Credential
        GuestOS root credential to authenticate the guest operation. Its user name is the account
        whose password expiration is checked.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Warning'/'Fail'), Detail,
        ExpirationDate, and DaysRemaining properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $username = $Credential.UserName
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn `
        -Credential $Credential -ScriptText "chage -l $username"
    $outcome = Resolve-VcfUpgradePrecheckChageResult -CommandResult $commandResult -Label $VmName -Product $Product -Username $username -WarningThresholdDays $WarningThresholdDays

    return [PSCustomObject]@{
        HostName       = $VmName
        Status         = $outcome.Status
        Detail         = $outcome.Detail
        ExpirationDate = $outcome.ExpirationDate
        DaysRemaining  = $outcome.DaysRemaining
    }
}
function Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordTarget {

    <#
        .SYNOPSIS
        Produces the root password expiration result for one Aria product instance using guestOS
        checks.

        .DESCRIPTION
        Helper for Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordCheck. Returns Fail if the target's API
        connection failed, Skipped if guestOS checks are not enabled on its endpoint (no
        VCenterFqdn) or no VM name is configured (guestOS checks never guess a VM name, since a
        wrong guess could silently check only one node of a multi-node deployment), and Fail if
        the vCenter connection or root credential cannot be established. Otherwise runs
        Test-VcfUpgradePrecheckAriaGuestOsNodePasswordExpiration against every configured VM name and
        reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Target
        A target object from the product's Get-VcfUpgradePrecheck*Targets function (Fqdn, ConnectError).

        .PARAMETER Endpoint
        The matching endpoint from the product's Context.*Endpoints list, or $null if none.

        .PARAMETER CheckId
        Catalog check ID the result is reported under.

        .PARAMETER Component
        Friendly product name (e.g. "Aria Operations").

        .PARAMETER DisplayName
        Result display name for this target.

        .PARAMETER StartedAt
        Check start time.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSObject] A single VcfUpgradePrecheck.Result object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Target,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    if ($Target.ConnectError) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
            -TargetComponent $Target.Fqdn -Exception $Target.ConnectError `
            -Remediation "Verify network access and the configured Aria Suite Lifecycle credentials for $($Target.Fqdn), then rerun the check." `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    if (-not $Endpoint -or [String]::IsNullOrWhiteSpace($Endpoint.VCenterFqdn)) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -TargetComponent $Target.Fqdn `
            -Detail "GuestOS checks are not enabled for `"$($Target.Fqdn)`" - a vCenter FQDN must be configured on this endpoint to run appliance root password checks." `
            -SkipReasonTag 'GuestOS checks not enabled' `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $nodeNames = @($Endpoint.VmNames)
    if ($nodeNames.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -TargetComponent $Target.Fqdn `
            -Detail "No VM name(s) are configured for `"$($Target.Fqdn)`" - guestOS checks never guess a VM name, since a wrong guess could silently check only one node of a multi-node deployment; add the VM name(s) in the environment editor to run this check." `
            -SkipReasonTag 'VM name(s) not configured' `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $rootCredential = [PSCredential]::Empty
    if (-not $Endpoint.ProxyVCenterGroups) {
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Endpoint.VCenterFqdn
            $rootCredential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $Endpoint.VCenterFqdn -VmName $nodeNames
        } catch {
            return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
                -TargetComponent $Target.Fqdn -Exception "Failed to prepare guestOS checks against `"$($Endpoint.VCenterFqdn)`": $($_.Exception.Message)" `
                -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
        }
    }

    $hostDetails = [System.Collections.Generic.List[PSCustomObject]]::new()
    $hostDetails.AddRange([PSCustomObject[]]@(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component "$Component appliance" `
        -Context $Context -Credential $rootCredential -Endpoint $Endpoint -NodeNames $nodeNames `
        -NodeCommand 'Test-VcfUpgradePrecheckAriaGuestOsNodePasswordExpiration' `
        -NodeParameters @{ Product = $Component; WarningThresholdDays = $WarningThresholdDays }))
    Remove-Variable -Name rootCredential -ErrorAction SilentlyContinue

    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }
    $targetStatus = ($hostDetails | Sort-Object -Property { $severityByStatus[$_.Status] } -Descending | Select-Object -First 1).Status
    $statusCounts = $hostDetails | Group-Object -Property Status
    $targetDetail = "Checked root password expiration on $($hostDetails.Count) $Component appliance node(s) on `"$($Target.Fqdn)`": $(($statusCounts | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', ')."

    return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status $targetStatus `
        -TargetComponent $Target.Fqdn -Detail $targetDetail -HostDetails $hostDetails.ToArray() -HostDetailsLabel 'Appliance Nodes' `
        -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
}
function Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordCheck {

    <#
        .SYNOPSIS
        Runs the guestOS root password expiration check across every known instance of an Aria
        product.

        .DESCRIPTION
        Shared body of Test-VcfAriaOpsRootPasswordExpiration,
        Test-VcfAriaAutomationRootPasswordExpiration, and
        Test-VcfAriaOpsForLogsRootPasswordExpiration. Returns a single Skipped result if no
        target is known, otherwise one result per target from
        Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordTarget, with the target name appended to the
        display name when more than one target exists.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Targets
        Targets returned by the product's Get-VcfUpgradePrecheck*Targets function.

        .PARAMETER Endpoints
        The product's Context.*Endpoints list, matched to targets by FQDN.

        .PARAMETER CheckId
        Catalog check ID the results are reported under.

        .PARAMETER Component
        Friendly product name (e.g. "Aria Operations").

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER StartedAt
        Check start time.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Targets,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Endpoints,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    if ($Targets.Count -eq 0) {
        return @(New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$Component is not deployed in this environment." -SkipReasonTag "$Component not deployed" `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component)
    }

    $results = foreach ($target in $Targets) {
        $resultDisplayName = if ($Targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $endpoint = $Endpoints | Where-Object { $_.Fqdn -eq $target.Fqdn }
        Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordTarget -Context $Context -Target $target -Endpoint $endpoint `
            -CheckId $CheckId -Component $Component -DisplayName $resultDisplayName -StartedAt $StartedAt `
            -WarningThresholdDays $WarningThresholdDays
    }

    return @($results)
}
function Test-VcfVrslcmRootPasswordExpiration {

    <#
        .SYNOPSIS
        Checks root password expiration on Aria Suite Lifecycle appliance nodes.

        .DESCRIPTION
        Queries VRSLCM SSH credentials in SDDC Manager and reads password expiration through
        vCenter guest operations. Other Aria products use their own password checks.
        Returns Skipped when Lifecycle is not deployed, Pass when passwords never expire or
        remain valid for at least WarningThresholdDays, Warning when expiration is near or
        cannot be fully interpreted, and Fail when a password has expired or cannot be checked.
        Reports each Lifecycle node's account, expiration date, days remaining, and status.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .EXAMPLE
        Test-VcfVrslcmRootPasswordExpiration -Context $context

        .NOTES
        The check ID remains vrslcm_root_password_expiration.

        .OUTPUTS
        [PSObject] A single VcfUpgradePrecheck.Result object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $startedAt = Get-Date
    $checkId = 'vrslcm_root_password_expiration'
    $product = 'Aria Suite Lifecycle'

    try {
        $connection = Get-VcfUpgradePrecheckVrslcmConnection -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -Exception $_.Exception.Message `
            -Remediation 'Verify that SDDC Manager can identify the Aria Suite Lifecycle appliance and that the scan account can read its connection details. Rerun the check.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if (-not $connection) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail 'Aria Suite Lifecycle is not deployed in this environment.' -SkipReasonTag 'vRSLCM not deployed' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $connection.Fqdn -Exception $_.Exception.Message `
            -Remediation "Verify the management vCenter connection for the Aria Suite Lifecycle appliance $($connection.Fqdn), then rerun the check." `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $response = Invoke-VcfGetCredentials -ResourceType 'VRSLCM' -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $response -AllowEmpty
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $connection.Fqdn `
            -Exception "Could not query Aria Suite Lifecycle SSH credentials in SDDC Manager: $($_.Exception.Message)" `
            -Remediation "Verify that the scan account can read the SSH credential records for $($connection.Fqdn) in SDDC Manager, then rerun the check." `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $entries = @($response.Elements | Where-Object { $_.CredentialType -eq 'SSH' -and $_.Username -eq 'root' })
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $failures = [System.Collections.Generic.List[String]]::new()
    $warnings = [System.Collections.Generic.List[String]]::new()

    $nodeIndex = 0
    foreach ($entry in $entries) {
        $nodeIndex++
        $nodeFqdn = $entry.Resource.ResourceName
        Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $nodeIndex -Total $entries.Count `
            -Label $nodeFqdn -Unit 'appliance nodes'
        $secure = ConvertTo-SecureStringForCredential -PlainText $entry.Password
        $nodeCredential = [PSCredential]::new($entry.Username, $secure)

        $outcome = Test-VcfUpgradePrecheckAriaNodePasswordExpiration -VCenterFqdn $vcenterFqdn `
            -Fqdn $nodeFqdn -Product $product -Username $entry.Username -Credential $nodeCredential `
            -WarningThresholdDays $WarningThresholdDays
        Remove-Variable -Name nodeCredential, secure -ErrorAction SilentlyContinue

        if ($outcome.Status -eq 'Fail') {
            $failures.Add($outcome.Detail)
        } elseif ($outcome.Status -ne 'Pass') {
            $warnings.Add($outcome.Detail)
        }
        $rows.Add([PSCustomObject]@{
            Product        = $product
            Fqdn           = $outcome.Fqdn
            Username       = $outcome.Username
            ExpirationDate = $outcome.ExpirationDate
            DaysRemaining  = $outcome.DaysRemaining
            Status         = $outcome.Status
        })
    }

    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $connection.Fqdn `
            -Detail 'No Aria Suite Lifecycle appliance nodes with root SSH credentials were found in SDDC Manager.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if ($failures.Count -gt 0) {
        $status = 'Fail'
        $detail = "One or more Aria Suite Lifecycle appliance nodes have an expired root password or could not be verified: $($failures -join '; ')"
        if ($warnings.Count -gt 0) {
            $detail += " Additional Lifecycle password warnings: $($warnings -join '; ')"
        }
    } elseif ($warnings.Count -gt 0) {
        $status = 'Warning'
        $detail = "Aria Suite Lifecycle root password warnings: $($warnings -join '; ')"
    } else {
        $status = 'Pass'
        $expiringCount = @($rows | Where-Object { $_.ExpirationDate -ne 'Never' }).Count
        if ($expiringCount -gt 0) {
            $detail = "Root passwords on all Aria Suite Lifecycle appliance nodes remain valid for at least $WarningThresholdDays days ($expiringCount with a configured expiration)."
        } else {
            $detail = 'Root passwords on all Aria Suite Lifecycle appliance nodes never expire.'
        }
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
        -TargetComponent $connection.Fqdn -Detail $detail -Rows @($rows) `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
#endregion
