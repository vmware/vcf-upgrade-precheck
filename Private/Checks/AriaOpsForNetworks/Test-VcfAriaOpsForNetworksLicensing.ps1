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
function Test-VcfAriaOpsForNetworksLicensing {

    <#
        .SYNOPSIS
        Reports Aria Operations for Networks' license state (type, expiry, grace period) and
        fails on an expired license and warns on grace-period or approaching expiry.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for
        Networks instance and calls 'GET /api/ni/settings/licensing/v2' against each, returning
        one result per target.

        Outcome behavior (per target):
        - Skipped: Returns 'Skipped' if no Aria Operations for Networks instance is known.
        - Pass: The license is not expired, not in its grace period, and its expiration date, when
          present, is more than WarningThresholdDays away. A 'VCF_ENABLED' license is entitled
          through the VCF subscription, so only its expired and grace-period flags are evaluated.
        - Warning: The license is in its grace period or expires within WarningThresholdDays.
        - Fail: The license is expired or the response carries no license information.
        - Fail: Connecting or querying the target fails.

        Builds a breakdown table ('Rows') with the product name, license type, expiration date
        (yyyy-MM-dd, or 'None' when the license reports none), days remaining, and the expired
        and grace-period flags. The license key is not part of the API response.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass. Default 90.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays = 90
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_networks_license'
    $component = 'Aria Operations for Networks'

    $targets = Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context

    $now = Get-Date

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'license information' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaOpsForNetworksLicense -Session $Target.Session
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $license = $QueryResult

            $licenseResult = Get-VcfUpgradePrecheckAriaOpsForNetworksLicenseResult -License $license -Now $now -WarningThresholdDays $WarningThresholdDays
            New-VcfUpgradePrecheckResult @ResultParameters -Status $licenseResult.Status `
                -Detail $licenseResult.Detail -Rows $licenseResult.Rows `
                -CompletedAt (Get-Date)
        }
}
function ConvertFrom-VcfUpgradePrecheckAriaOpsForNetworksLicenseExpiration {

    <#
        .SYNOPSIS
        Converts an Aria Operations for Networks license 'expirationDate' to a UTC [DateTime].

        .DESCRIPTION
        The API documents the value only as "unix epoch time" (its example, 1661143082, is in
        seconds), so a value below 100000000000 is read as seconds and anything larger as
        milliseconds. Returns $null for an empty, non-numeric, or non-positive value.

        .PARAMETER Value
        The raw 'expirationDate' value from the API response.

        .OUTPUTS
        [DateTime] the UTC expiration time, or $null.
    #>

    [CmdletBinding()]
    [OutputType([DateTime])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    $epoch = [Int64]0
    if (-not [Int64]::TryParse("$Value".Trim(), [Ref]$epoch) -or $epoch -le 0) {
        return $null
    }
    if ($epoch -lt 100000000000) {
        return [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
    }
    return [DateTimeOffset]::FromUnixTimeMilliseconds($epoch).UtcDateTime
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksLicenseResult {

    <#
        .SYNOPSIS
        Derives a Status/Detail/Rows result from an Aria Operations for Networks license response.

        .DESCRIPTION
        Flags expired licenses as Fail and upcoming expiration or grace periods as Warning:
        - 'expired' is true, or the expiration date is in the past.
        - 'inGracePeriod' is true.
        - The expiration date is within WarningThresholdDays.
        - The response has no licenseType and no expiration date (Fail).
        A 'VCF_ENABLED' license is entitled through the VCF subscription, so its expiration date
        is shown but only the 'expired' and 'inGracePeriod' flags are evaluated.

        .PARAMETER License
        The parsed response from 'GET /api/ni/settings/licensing/v2'.

        .PARAMETER Now
        The current time, used to compute days remaining.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass.

        .OUTPUTS
        [PSCustomObject] with Status/Detail/Rows properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$License,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays
    )

    $licenseType = "$($License.licenseType)".Trim()
    $expiration = ConvertFrom-VcfUpgradePrecheckAriaOpsForNetworksLicenseExpiration -Value $License.expirationDate
    $isExpired = [Bool]$License.expired
    $inGracePeriod = [Bool]$License.inGracePeriod
    $daysRemaining = $null
    $expirationLabel = 'None'
    if ($expiration) {
        $expirationLabel = $expiration.ToString('yyyy-MM-dd')
        $daysRemaining = [Math]::Floor(($expiration - $Now.ToUniversalTime()).TotalDays)
    }

    $row = [PSCustomObject]@{
        Product        = $License.productName
        LicenseType    = $licenseType
        ExpirationDate = $expirationLabel
        DaysRemaining  = $daysRemaining
        Expired        = $isExpired
        InGracePeriod  = $inGracePeriod
    }

    if (-not $licenseType -and -not $expiration) {
        return [PSCustomObject]@{
            Status = 'Fail'
            Detail = "$component returned no license information."
            Rows   = @($row)
        }
    }

    $flagged = [System.Collections.Generic.List[String]]::new()
    if ($isExpired) {
        $flagged.Add('The license is marked as expired')
    }
    if ($inGracePeriod) {
        $flagged.Add('The license is in its grace period')
    }
    if ($licenseType -ne 'VCF_ENABLED' -and $expiration -and -not $isExpired) {
        if ($daysRemaining -lt 0) {
            $flagged.Add("The license expired on $expirationLabel")
        } elseif ($daysRemaining -lt $WarningThresholdDays) {
            $flagged.Add("The license expires on $expirationLabel ($daysRemaining day(s) remaining)")
        }
    }

    if ($flagged.Count -gt 0) {
        return [PSCustomObject]@{
            Status = if ($isExpired -or ($expiration -and $daysRemaining -lt 0)) { 'Fail' } else { 'Warning' }
            Detail = ($flagged.ToArray()) -join '; '
            Rows   = @($row)
        }
    }

    $typeText = if ($licenseType) { "`"$licenseType`" " } else { '' }
    $detail = "The $component ${typeText}license is valid."
    if ($licenseType -ne 'VCF_ENABLED' -and $expiration) {
        $detail = "The $component ${typeText}license is valid until $expirationLabel ($daysRemaining day(s) remaining)."
    }

    return [PSCustomObject]@{
        Status = 'Pass'
        Detail = $detail
        Rows   = @($row)
    }
}
#endregion
