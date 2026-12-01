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
#region VCF Operations licensing

function ConvertTo-VcfOpsLicenseExpiration {

    <#
        .SYNOPSIS
        Converts a VCF Operations expiration timestamp to a date.
        .DESCRIPTION
        Treats a missing value or 0 as not reported and returns null. Throws when the value is not
        a valid Unix timestamp. Values below 100000000000 are read as seconds; larger values as
        milliseconds.
        .PARAMETER Value
        Expiration timestamp in seconds or milliseconds since the Unix epoch.
        .OUTPUTS
        [Nullable[DateTimeOffset]] Expiration, or null when not reported.
        .EXAMPLE
        ConvertTo-VcfOpsLicenseExpiration -Value 4102444800000
    #>

    [CmdletBinding()]
    [OutputType([DateTimeOffset])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    if ($null -eq $Value -or [String]$Value -eq '0' -or [String]::IsNullOrWhiteSpace([String]$Value)) { return $null }
    $number = [Int64]$Value
    if ([Math]::Abs($number) -lt 100000000000) { return [DateTimeOffset]::FromUnixTimeSeconds($number) }
    return [DateTimeOffset]::FromUnixTimeMilliseconds($number)
}
function Get-VcfOpsLicenseEntry {

    <#
        .SYNOPSIS
        Builds the license entries evaluated by the VCF Operations license status check.
        .DESCRIPTION
        Returns one entry per license allocation reported by the Operations entitlement search. When
        that search is unavailable or empty, returns a single entry from the product license response.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit appliance certificate exception.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER LicenseInfo
        Product license response with optional LicenseName and ExpirationDate.
        .OUTPUTS
        [Object[]] Entries with Name and Expiration properties.
        .EXAMPLE
        $entries = @(Get-VcfOpsLicenseEntry -Connection $connection -LicenseInfo $licenseInfo)
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [PSObject]$LicenseInfo
    )

    $allocations = @()
    try {
        $allocations = @(Get-VcfOpsCurrentLicenseAllocation -Connection $Connection -AllowInsecureTls:$AllowInsecureTls.IsPresent)
    } catch {
        Write-LogMessage -Type WARNING -Message "VCF Operations license allocation search failed; reporting the product license only: $($_.Exception.Message)"
        $allocations = @()
    }
    $entries = [System.Collections.Generic.List[Object]]::new()
    foreach ($allocation in $allocations) {
        $expiration = $null
        try { $expiration = ConvertTo-VcfOpsLicenseExpiration -Value $allocation.ExpirationTimestamp } catch { $expiration = $null }
        Write-LogMessage -Type DEBUG -Message "VCF Operations license allocation '$($allocation.Name)' raw expirationTimestamp: $($allocation.ExpirationTimestamp)"
        $name = [String]$allocation.Name
        if ([String]::IsNullOrWhiteSpace($name)) { $name = [String]$allocation.ProductDisplayName }
        $entries.Add([PSCustomObject]@{ Name = $name; Expiration = $expiration })
    }
    if ($entries.Count -eq 0) {
        $entries.Add([PSCustomObject]@{
            Name = [String]$LicenseInfo.LicenseName
            Expiration = ConvertTo-VcfOpsLicenseExpiration -Value $LicenseInfo.ExpirationDate
        })
    }
    return $entries.ToArray()
}
function Test-VcfOpsLicenseManager {

    <#
        .SYNOPSIS
        Checks VCF Operations 9.0 license status.
        .DESCRIPTION
        Reads the supported product licensing endpoint and every license allocation. An unlicensed
        or expired response fails; a reported expiration within the warning window warns. Missing
        licensing state or unavailable data reports Fail.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit appliance certificate exception.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        VCF Operations endpoint used as the report target.
        .PARAMETER WarningThresholdDays
        License expiration warning window; default and minimum 90 days, maximum 365.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for VCF Operations licensing.
        .EXAMPLE
        $credential = [PSCredential]::new('admin', (Read-Host -Prompt 'Password' -AsSecureString))
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn 'ops.example.com' -Credential $credential
        Test-VcfOpsLicenseManager -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        LicenseName and ExpirationDate are optional in the documented 9.0 response. LicenseKey is
        deliberately excluded from report rows. Allocation names come from the internal Operations
        entitlement search; when it is unavailable the report shows the product license only.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays = 90
    )

    $resultArgs = @{
        CheckId = 'ops_license_manager'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $licenseInfo = Get-VcfUpgradePrecheckVcfOperationsLicenseInfo -Connection $Connection
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read VCF Operations license information. Check its connection and credentials.'
    }
    if ($null -eq $licenseInfo -or $licenseInfo.Licensed -isnot [Bool]) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'VCF Operations did not report whether it is licensed.'
    }
    try {
        $entries = @(Get-VcfOpsLicenseEntry -Connection $Connection -LicenseInfo $licenseInfo -AllowInsecureTls:$AllowInsecureTls.IsPresent)
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'VCF Operations returned an invalid license expiration date.'
    }
    $rows = @($entries | ForEach-Object {
        $name = if ([String]::IsNullOrWhiteSpace($_.Name)) { 'Not reported' } else { $_.Name }
        $label = if ($null -eq $_.Expiration) { 'Not reported' } else { $_.Expiration.UtcDateTime.ToString('yyyy-MM-dd') }
        [PSCustomObject]@{ Licensed = [Bool]$licenseInfo.Licensed; LicenseName = $name; ExpirationDate = $label }
    })
    $now = [DateTimeOffset]::UtcNow
    $dated = @($entries | Where-Object { $null -ne $_.Expiration })
    if (-not $licenseInfo.Licensed) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $rows -CompletedAt (Get-Date) `
            -Detail 'VCF Operations reports that it is not licensed.'
    }
    if (@($dated | Where-Object { $_.Expiration -le $now }).Count -gt 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $rows -CompletedAt (Get-Date) `
            -Detail 'VCF Operations reports an expired license.'
    }
    if (@($dated | Where-Object { $_.Expiration -lt $now.AddDays($WarningThresholdDays) }).Count -gt 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Rows $rows -CompletedAt (Get-Date) `
            -Detail "VCF Operations license expires within $WarningThresholdDays day(s)."
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Rows $rows -CompletedAt (Get-Date) `
        -Detail 'VCF Operations reports an active license.'
}

#endregion VCF Operations licensing
