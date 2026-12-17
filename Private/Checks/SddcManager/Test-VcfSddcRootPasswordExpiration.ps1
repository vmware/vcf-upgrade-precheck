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
#region SddcRootPasswordExpiration
function Get-VcfUpgradePrecheckSddcLocalPasswordRow {
    <#
        .SYNOPSIS
        Evaluates one SDDC Manager local password against the appliance calendar.
        .PARAMETER Fields
        Account expiry and maximum-age fields from the guest.
        .PARAMETER Fqdn
        Verified appliance name.
        .PARAMETER Today
        Calendar date reported by the appliance.
        .PARAMETER Username
        Local account name.
        .PARAMETER WarningThresholdDays
        Inclusive expiration warning window.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcLocalPasswordRow -Fields $fields -Fqdn 'sddc.example.com' -Today $today -Username root -WarningThresholdDays 30
        .NOTES
        An overdue date or forced change takes precedence over the maximum-age policy.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Fields,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [DateTime]$Today,
        [Parameter(Mandatory = $true)] [String]$Username,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays
    )

    $row = [PSCustomObject]@{
        Appliance = $Fqdn; Username = $Username; PasswordState = 'Unknown'; ExpirationDate = 'Unknown'
        DaysRemaining = 'Unknown'; WarningThresholdDays = $WarningThresholdDays; Status = 'Fail'
    }
    $expiry = @($Fields | Where-Object -Property Name -EQ "Password expires ($Username)")
    $maximum = @($Fields | Where-Object -Property Name -EQ "Maximum password age ($Username)")
    if ($expiry.Count -ne 1 -or $maximum.Count -gt 1) { return $row }

    $expiration = $expiry[0].Value
    if ($expiration -match '^(password )?must be changed$') {
        $row.PasswordState = 'Must be changed'; $row.ExpirationDate = 'Must be changed'; $row.DaysRemaining = -1
        return $row
    }
    if ($expiration -ine 'never') {
        if ($expiration -cnotmatch '^[A-Z][a-z]{2} [0-9]{1,2}, [0-9]{4}$') { return $row }
        $expires = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $expiration
        if ($null -eq $expires) { return $row }
        $days = ($expires.Date - $Today.Date).Days
        $row.PasswordState = 'Expires'; $row.ExpirationDate = $expires.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture); $row.DaysRemaining = $days
        if ($days -lt 0) { $row.PasswordState = 'Expired'; return $row }
        $row.Status = 'Pass'
        if ($days -le $WarningThresholdDays) { $row.Status = 'Warning' }
    }
    if ($expiration -ieq 'never' -or ($maximum.Count -eq 1 -and $maximum[0].Value -in @('-1', '99999'))) {
        $row.PasswordState = 'Never expires'; $row.ExpirationDate = 'Never'; $row.DaysRemaining = 'N/A'; $row.Status = 'Warning'
    }
    return $row
}
function ConvertTo-VcfUpgradePrecheckSddcRootPasswordAssessment {
    <#
        .SYNOPSIS
        Evaluates SDDC Manager local password expiration using its own calendar date.
        .DESCRIPTION
        Reuses chage field and expiration-date parsing with VCF's manager-specific policy.
        Negative days or forced change fail; zero through the inclusive warning window warns.
        Missing, duplicate, malformed, or cross-appliance evidence reports Fail.
        .PARAMETER Fqdn
        Expected manager identity.
        .PARAMETER ScriptOutput
        Fixed guest collector output with appliance and bracketing calendar-date markers.
        .PARAMETER WarningThresholdDays
        Inclusive planning window, default 30; the shared password override accepts 1 through 365.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckSddcRootPasswordAssessment -Fqdn 'sddc.example.com' -ScriptOutput $output
        .NOTES
        Maximum password age alone does not establish an expiration date. The scan computer's
        local date and time zone are not used. Account expiry and password complexity are separate.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$ScriptOutput,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $usernames = @('root', 'vcf', 'backup')
    $unknownRows = foreach ($username in $usernames) {
        Get-VcfUpgradePrecheckSddcLocalPasswordRow -Fields @() -Fqdn $Fqdn -Today ([DateTime]::MinValue) -Username $username -WarningThresholdDays $WarningThresholdDays
    }
    $assessment = [PSCustomObject]@{ Status = 'Fail'; Rows = @($unknownRows); Detail = 'Password expiration evidence is missing, ambiguous, or invalid. Verify manager identity, chage output, and guest collection.' }
    $fields = @(ConvertFrom-VcfUpgradePrecheckChageOutput -Lines @($ScriptOutput -split '\r?\n'))
    $required = @('VCF_APPLIANCE', 'VCF_DATE_START', 'VCF_DATE_END')
    $values = @{}
    foreach ($name in $required) {
        $entries = @($fields | Where-Object Name -eq $name)
        if ($entries.Count -ne 1 -or [String]::IsNullOrWhiteSpace($entries[0].Value)) { return $assessment }
        $values[$name] = [String]$entries[0].Value
    }
    $validNames = @($Fqdn.TrimEnd('.'), ($Fqdn -split '\.')[0])
    if ($values.VCF_APPLIANCE.TrimEnd('.') -notin $validNames -or $values.VCF_DATE_START -cne $values.VCF_DATE_END) { return $assessment }
    $today = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($values.VCF_DATE_START, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$today)) { return $assessment }
    $assessment.Rows = @(foreach ($username in $usernames) {
        Get-VcfUpgradePrecheckSddcLocalPasswordRow -Fields $fields -Fqdn $Fqdn -Today $today -Username $username -WarningThresholdDays $WarningThresholdDays
    })
    $assessment.Status = if ('Fail' -in $assessment.Rows.Status) { 'Fail' } elseif ('Warning' -in $assessment.Rows.Status) { 'Warning' } else { 'Pass' }
    $assessment.Detail = 'Checked password expiration for root, vcf, and backup. See the account rows for findings.'
    $nonExpiring = @($assessment.Rows | Where-Object -Property PasswordState -EQ 'Never expires')
    if ($nonExpiring.Count -gt 0) {
        $assessment.Detail += " Configure a finite password lifetime for $($nonExpiring.Username -join ', ') before upgrading to VCF 9.1."
    }
    return $assessment
}
function Test-VcfSddcRootPasswordExpiration {
    <#
        .SYNOPSIS
        Checks password expiration for the SDDC Manager root, vcf, and backup accounts.
        .DESCRIPTION
        Reads locale-stable chage metadata and appliance calendar dates through the existing
        management-vCenter GuestOS/root credential flow. Does not rotate passwords or change policy.
        .PARAMETER Context
        Current manager identity, management vCenter, and root credential gate.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER WarningThresholdDays
        Inclusive warning window; defaults to VCF's 30 days and accepts the shared password override.
        .EXAMPLE
        Test-VcfSddcRootPasswordExpiration -Context $context
        .NOTES
        VCF 5.2 and VCF 9.0. Unknown evidence reports Fail. Expiration today warns, matching the native
        assessment. A verified non-expiring password also warns. Collection failures use the guest
        operation's error category to provide guidance without including raw diagnostics.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $arguments = @{ CheckId = 'sddc_root_password_expiration'; TargetComponent = [String]$Context.SddcManagerFqdn; StartedAt = (Get-Date); DisplayName = $DisplayName; EnvironmentType = [String]$Context.Mode }
    try {
        $server = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $scriptText = @'
set -e
export LC_ALL=C
printf 'VCF_APPLIANCE: '; hostname
printf 'VCF_DATE_START: '; date +%F
for account in root vcf backup; do
    if output=$(chage -l "$account" 2>/dev/null); then
        while IFS=: read -r label value; do
            case "$label" in
                "Password expires"*) printf 'Password expires (%s):%s\n' "$account" "$value" ;;
                "Maximum number of days between password change"*) printf 'Maximum password age (%s):%s\n' "$account" "$value" ;;
            esac
        done <<< "$output"
    fi
done
printf 'VCF_DATE_END: '; date +%F
'@
        $command = Invoke-VcfApplianceCommand -VmName ($Context.SddcManagerFqdn -split '\.')[0] -Server $server -Credential $credential -ScriptText $scriptText
        if (-not $command.Success) {
            $reason = switch ($command.ErrorCategory) {
                'VmNotFound' { 'VCF Upgrade PreCheck could not find the SDDC Manager VM. Verify the VM name in the management vCenter.' }
                'VmAmbiguous' { 'Multiple VMs match the SDDC Manager appliance name. Verify its unique inventory name in the management vCenter.' }
                'VmLookupFailed' { 'The management vCenter inventory lookup failed. Verify the vCenter connection and inventory permissions.' }
                'ToolsNotRunning' { 'VCF Upgrade PreCheck could not reach VMware Tools on the SDDC Manager VM. Confirm VMware Tools is running, then rerun the check.' }
                'GuestAuthenticationFailed' { 'SDDC Manager rejected the root login for the guest operation. Verify the root password for this appliance, then rerun the check.' }
                'TlsConnectionFailed' { 'The secure connection to the ESX host running SDDC Manager failed. Check the engine log for the host and connection error.' }
                'NonZeroExitCode' { "The guest command exited with code $($command.ExitCode). Check the engine log for the command output." }
                default { 'Check the engine log for the guest operation error, then rerun the check.' }
            }
            $detail = "VCF Upgrade PreCheck could not read password expiration data for root, vcf, and backup. $reason"
            return New-VcfUpgradePrecheckResult @arguments -Status Fail -Detail $detail -CompletedAt (Get-Date)
        }
        $assessment = ConvertTo-VcfUpgradePrecheckSddcRootPasswordAssessment -Fqdn $Context.SddcManagerFqdn -ScriptOutput $command.ScriptOutput `
            -WarningThresholdDays $WarningThresholdDays
        return New-VcfUpgradePrecheckResult @arguments -Status $assessment.Status -Rows $assessment.Rows -Detail $assessment.Detail -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception 'Manager root password expiration could not be evaluated. Verify manager identity and GuestOS access.' -CompletedAt (Get-Date)
    }
}
#endregion
