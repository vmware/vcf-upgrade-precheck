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
#region AriaOpsForLogs
function Test-VcfAriaOpsForLogsLicensing {

    <#
        .SYNOPSIS
        Reports Aria Operations for Logs' license state (per-license status, capacity, expiry)
        and warns on an inactive, error-flagged, or soon-to-expire non-infinite license.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForLogsTarget to connect to every Aria Operations for Logs instance
        declared on the environment (see Private/AriaOpsForLogsHelpers.ps1) and calls
        'GET /api/v2/licenses' against each, returning one result per target.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations for Logs instance is known at all.
        - Pass: Returns 'Pass' for a target if every license is Active, reports no error, and (for
          non-infinite licenses) does not expire within WarningThresholdDays.
        - Warning: Returns 'Warning' if a license has a non-Active status other than Expired,
          reports an error, or expires within WarningThresholdDays.
        - Fail: Returns 'Fail' if a license is Expired, a non-infinite license lacks an expiry date,
          or required entitlement is absent.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        When the response's 'licenses' array is empty (no license key is installed), falls back to
        the response's top-level 'entitlementType'/'entitlement' fields - see
        Get-VcfUpgradePrecheckAriaOpsForLogsEntitlementResult - so a time-limited evaluation or an
        unlicensed instance is reported rather than silently passing with no data.

        Builds a detailed breakdown table ('Rows') of every license's expiration date (normalized
        to yyyy-MM-dd, or 'Infinite' when the license never expires), configuration, status, type,
        and error text. The license key itself is never included in the table.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass, for a non-infinite
        license. Default 90.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays = 90
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_license'
    $component = 'Aria Operations for Logs'

    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context

    $now = Get-Date

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'license information' `
        -Query {
            param($Target)
            Invoke-VcfUpgradePrecheckAriaOpsForLogsApi -Session $Target.Session -Path '/api/v2/licenses'
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $response = $QueryResult

            $licenses = @($response.licenses)
            if ($licenses.Count -eq 0) {
                $entitlementResult = Get-VcfUpgradePrecheckAriaOpsForLogsEntitlementResult -Response $response -Now $now -WarningThresholdDays $WarningThresholdDays
                New-VcfUpgradePrecheckResult @ResultParameters -Status $entitlementResult.Status `
                    -Detail $entitlementResult.Detail -Rows $entitlementResult.Rows `
                    -CompletedAt (Get-Date)
                return
            }

            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
            $flagged = [System.Collections.Generic.List[String]]::new()
            $hasExpiredLicense = $false

            foreach ($license in $licenses) {
                $isInfinite = [Bool]$license.infinite
                $expirationLabel = 'Infinite'
                if (-not $isInfinite -and -not $license.expirationDate) {
                    $hasExpiredLicense = $true
                    $expirationLabel = 'Unknown'
                    $flagged.Add("License `"$($license.configuration)`" has no expiration date")
                }
                if (-not $isInfinite -and $license.expirationDate) {
                    $expirationDate = [DateTimeOffset]::FromUnixTimeMilliseconds($license.expirationDate).UtcDateTime
                    $expirationLabel = $expirationDate.ToString('yyyy-MM-dd')
                    $daysRemaining = [Math]::Floor(($expirationDate - $now).TotalDays)
                    if ($expirationDate -lt $now) {
                        $hasExpiredLicense = $true
                        $flagged.Add("License `"$($license.configuration)`" expired on $expirationLabel")
                    } elseif ($expirationDate -lt $now.AddDays($WarningThresholdDays)) {
                        $flagged.Add("License `"$($license.configuration)`" expires on $expirationLabel ($daysRemaining day(s) remaining)")
                    }
                }

                if ($license.status -and $license.status -ne 'Active') {
                    $flagged.Add("License `"$($license.configuration)`" has status `"$($license.status)`"")
                    if ($license.status -ieq 'Expired') { $hasExpiredLicense = $true }
                }
                if ($license.error) {
                    $flagged.Add("License `"$($license.configuration)`" reported an error: $($license.error)")
                }

                $rows.Add([PSCustomObject]@{
                    ExpirationDate = $expirationLabel
                    Configuration  = $license.configuration
                    Status         = $license.status
                    LicenseType    = $license.typeEnum
                    Error          = $license.error
                })
            }

            if ($flagged.Count -eq 0) {
                $status = 'Pass'
                $detail = "All $($licenses.Count) $component license(s) are active and, if not infinite, expire more than $WarningThresholdDays day(s) from now."
            } else {
                $status = if ($hasExpiredLicense) { 'Fail' } else { 'Warning' }
                $detail = ($flagged.ToArray()) -join '; '
            }

            New-VcfUpgradePrecheckResult @ResultParameters -Status $status `
                -Detail $detail -Rows $rows.ToArray() `
                -CompletedAt (Get-Date)
        }
}
function Get-VcfUpgradePrecheckAriaOpsForLogsEntitlementResult {

    <#
        .SYNOPSIS
        Derives a Status/Detail/Rows result from Aria Operations for Logs' top-level
        entitlementType/entitlement fields when its 'licenses' array is empty.

        .DESCRIPTION
        'GET /api/v2/licenses' returns an empty 'licenses' array whenever no license key is
        installed - this is the normal shape for a VCF/VVF-entitled or evaluation-mode instance,
        not an error. Reports:
        - 'EVALUATION': Pass if entitlement.validUntil is more than WarningThresholdDays away;
          Fail if it is expired or has no validity date; Warning if it expires within
          WarningThresholdDays.
        - 'NO_LICENSE': Fail - no license is configured at all.
        - 'VCF_ENABLED' / 'VVF_ENABLED': Pass - entitled through the VCF/VVF subscription, no
          separate license key required.
        - Anything else (including a missing entitlementType): Fail, because the entitlement is
          unverified; report that no license information was returned.

        .PARAMETER Response
        The parsed JSON response from 'GET /api/v2/licenses'.

        .PARAMETER Now
        The current time, used to compute days remaining on an evaluation license.

        .PARAMETER WarningThresholdDays
        Number of days before an evaluation license's expiry to raise a Warning instead of a Pass.

        .OUTPUTS
        [PSCustomObject] with Status/Detail/Rows properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Response,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays
    )

    $entitlementType = $Response.entitlementType
    $entitlement = $Response.entitlement
    $row = [PSCustomObject]@{
        ExpirationDate = 'Infinite'
        Configuration  = $entitlementType
        Status         = $entitlementType
        LicenseType    = $entitlementType
        Error          = $null
    }

    switch ($entitlementType) {
        'EVALUATION' {
            $status = 'Pass'
            $detail = "$component is running on a time-limited evaluation license."
            if (-not $entitlement -or -not $entitlement.validUntil) {
                $status = 'Fail'
                $detail = "No expiration date was returned for the $component evaluation license."
                $row.ExpirationDate = 'Unknown'
            } else {
                $validUntil = [DateTimeOffset]::FromUnixTimeMilliseconds($entitlement.validUntil).UtcDateTime
                $row.ExpirationDate = $validUntil.ToString('yyyy-MM-dd')
                $daysRemaining = [Math]::Floor(($validUntil - $Now).TotalDays)
                if ($validUntil -lt $Now) {
                    $status = 'Fail'
                    $detail = "The $component evaluation license expired on $($row.ExpirationDate)."
                } elseif ($validUntil -lt $Now.AddDays($WarningThresholdDays)) {
                    $status = 'Warning'
                    $detail = "$component is running on a time-limited evaluation license, expiring on $($row.ExpirationDate) ($daysRemaining day(s) remaining)."
                } else {
                    $detail = "$component is running on a time-limited evaluation license, expiring on $($row.ExpirationDate) ($daysRemaining day(s) remaining)."
                }
            }
        }
        'NO_LICENSE' {
            $status = 'Fail'
            $detail = "No license is configured for $component."
        }
        'VCF_ENABLED' {
            $status = 'Pass'
            $detail = "$component is entitled via $entitlementType and does not require a separate license key."
        }
        'VVF_ENABLED' {
            $status = 'Pass'
            $detail = "$component is entitled via $entitlementType and does not require a separate license key."
        }
        default {
            $status = 'Fail'
            $detail = "No license information was returned by $component."
        }
    }

    return [PSCustomObject]@{
        Status = $status
        Detail = $detail
        Rows   = @($row)
    }
}
#endregion
