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
function Test-VcfAriaOpsForLogsCertificateExpiration {

    <#
        .SYNOPSIS
        Verifies that Aria Operations for Logs' appliance certificate is not expired or close to
        expiring.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForLogsTarget to connect to every Aria Operations for Logs instance
        declared on the environment (see Private/AriaOpsForLogsHelpers.ps1) and calls
        Get-VcfUpgradePrecheckAriaOpsForLogsCertificate (GET /api/v2/certificate) against each, returning one
        result per target. Parses the certificate's validityPeriod.until date and compares it
        against WarningThresholdDays.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations for Logs instance is known at all.
        - Pass: Returns 'Pass' for a target if the certificate expires more than
          WarningThresholdDays away.
        - Warning: Returns 'Warning' when the certificate expires within WarningThresholdDays.
        - Fail: Returns 'Fail' when the certificate expires within 30 whole days or has expired.
        - Fail: Returns 'Fail' when its expiration date cannot be parsed.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        Unlike Aria Operations' certificate inventory, this product's API exposes no SAN or
        signature-algorithm field - only owner/issuer distinguished names and a validity period -
        so this check evaluates expiration only.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass. Default 45. Overrides accept 31–365 days; the 31-day floor keeps warnings ahead of the fixed critical expiry period of 30 whole days or fewer.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_certificate_expiration'
    $component = 'Aria Operations for Logs'

    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context

    $now = Get-Date

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'certificate details' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaOpsForLogsCertificate -Session $Target.Session
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $certificate = $QueryResult
            $verifyExpiry = "On $($Target.Fqdn), open Configuration > SSL and verify the installed certificate and its expiry. Restore access to the certificate details and rerun the check before replacing it."

            if (-not $certificate) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Fail `
                    -Detail "No certificate information was returned by $component." `
                    -Remediation $verifyExpiry -CompletedAt (Get-Date)
                return
            }

            $commonName = $certificate.owner.commonName
            $expiresRaw = $certificate.validityPeriod.until

            $expiryDate = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $expiresRaw
            $remediationParams = @{}

            if ($null -eq $expiryDate) {
                $row = [PSCustomObject]@{ CommonName = $commonName; ExpiryDate = $expiresRaw; DaysRemaining = 'Unknown'; Status = 'Fail' }
                $status = 'Fail'
                $remediationParams.Remediation = $verifyExpiry
                $detail = "$commonName`: unparseable expiration date `"$expiresRaw`""
            } else {
                $daysRemaining = [Math]::Floor(($expiryDate - $now).TotalDays)
                if ($daysRemaining -le 30) {
                    $status = 'Fail'
                    $detail = "$commonName has a critical expiry (30 whole days or fewer): $expiryDate"
                } elseif ($expiryDate -le $now.AddDays($WarningThresholdDays)) {
                    $status = 'Warning'
                    $detail = "$commonName expires on $expiryDate ($daysRemaining day(s) remaining)"
                } else {
                    $status = 'Pass'
                    $detail = "The certificate for `"$commonName`" expires more than $WarningThresholdDays day(s) from now."
                }
                $row = [PSCustomObject]@{ CommonName = $commonName; ExpiryDate = $expiryDate; DaysRemaining = [Math]::Max(0, $daysRemaining); Status = $status }
            }

            New-VcfUpgradePrecheckResult @ResultParameters @remediationParams -Status $status `
                -Detail $detail -Rows @($row) `
                -CompletedAt (Get-Date)
        }
}
#endregion
