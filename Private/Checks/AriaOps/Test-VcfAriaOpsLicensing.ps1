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
#region AriaOps
function Test-VcfAriaOpsLicensing {

    <#
        .SYNOPSIS
        Reports Aria Operations' license entitlement (edition, capacity/usage, license type,
        expiration) and fails on an applied expired license or warns when its expiry is approaching.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls a new Get-VcfUpgradePrecheckAriaOpsLicenseEntitlement (a REST
        fallback wrapper around '/suite-api/api/product/licensing/entitlement' - no
        VMware.Sdk.Vcf.Ops cmdlet covers this endpoint) against each, returning one result per
        target.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: Returns 'Pass' for a target if no applied license is expired or expiring within
          WarningThresholdDays. Permanent licenses, licenses with no expiration date, and licenses
          that are not applied never raise a finding (a permanent license still fails if its status
          is Expired).
        - Warning: Returns 'Warning' if an applied license expires within WarningThresholdDays.
        - Fail: Returns 'Fail' if an applied license is expired or no entitlement is returned.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        A license is applied when it belongs to a license group with members (read from
        '/suite-api/api/deployment/licenses/groups') or reports non-zero usage. When the license
        groups cannot be read, licenses without usage are reported as Unknown and evaluated as applied.

        Builds a breakdown table ('Rows') of every license with Edition, LicenseType, Capacity,
        Applied, ExpirationDate (yyyy-MM-dd, or 'Never'), DaysRemaining ('N/A' when there
        is no expiry), and a per-license Status of Pass, Warning or Fail. The license key itself
        is never included in the table.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass, for an applied license
        with an expiration date. Default 90.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays = 90
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_license'
    $component = 'Aria Operations'

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context

    $now = Get-Date

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'license entitlement' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaOpsLicenseEntitlement -CredentialInfo $Target.CredentialInfo
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $response = $QueryResult

            $licenses = @($response.solutionLicenses)
            if ($licenses.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Fail `
                    -Detail "No license entitlement information was returned by $component." `
                    -CompletedAt (Get-Date)
                return
            }

            $assignedLicenseIds = Get-VcfUpgradePrecheckAriaOpsAssignedLicenseId -CredentialInfo $Target.CredentialInfo

            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
            $flagged = [System.Collections.Generic.List[String]]::new()
            $hasExpiredLicense = $false

            foreach ($license in $licenses) {
                $applied = Get-VcfUpgradePrecheckAriaOpsLicenseAppliedState -License $license -AssignedLicenseId $assignedLicenseIds
                $evaluation = Get-VcfUpgradePrecheckAriaOpsLicenseEvaluation -License $license -Applied $applied -Now $now -WarningThresholdDays $WarningThresholdDays
                $rows.Add($evaluation.Row)
                if ($evaluation.Row.Status -eq 'Fail') {
                    $hasExpiredLicense = $true
                }
                foreach ($finding in $evaluation.Finding) {
                    $flagged.Add($finding)
                }
            }

            if ($flagged.Count -eq 0) {
                $status = 'Pass'
                $detail = "All $($licenses.Count) $component license(s) are permanent, not applied, or expire more than $WarningThresholdDays day(s) from now."
            } else {
                $status = if ($hasExpiredLicense) { 'Fail' } else { 'Warning' }
                $detail = ($flagged.ToArray()) -join '; '
            }

            New-VcfUpgradePrecheckResult @ResultParameters -Status $status `
                -Detail $detail -Rows $rows.ToArray() `
                -CompletedAt (Get-Date)
        }
}
#endregion
