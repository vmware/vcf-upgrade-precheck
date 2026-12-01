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
function Test-VcfAriaOpsCertificateExpiration {

    <#
        .SYNOPSIS
        Verifies that every certificate registered with Aria Operations is not expired or
        close to expiring.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and calls Get-VcfUpgradePrecheckAriaOpsCertificate (a thin wrapper
        around Invoke-VcfOpsGetAllCertificates) against each, returning one result per target.
        Parses each certificate's Expires date and compares it against WarningThresholdDays.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: Returns 'Pass' for a target if every certificate expires more than
          WarningThresholdDays away.
        - Warning: Returns 'Warning' when a certificate expires within WarningThresholdDays.
        - Fail: Returns 'Fail' when a certificate expires within 30 whole days or has expired.
        - Fail: Returns 'Fail' when a certificate's Expires date cannot be parsed.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.
        - Fail: Returns 'Fail' when the certificate presented by the virtual IP FQDN or any cluster node omits a node FQDN from its CN and SAN.

        Builds a breakdown table ('Rows') with one row for the virtual IP and each cluster node, showing EntityType, EntityName, ExpiryDate, DaysRemaining, IssuedTo,
        ExpiryStatus, ContainsNamesStatus, and OverallStatus. Registered certificates drive the status and detail but are not listed as rows.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass. Default 45. Overrides accept 31-365 days; the 31-day floor keeps warnings ahead of the fixed critical expiry period of 30 whole days or fewer.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_certificate_expiration'
    $component = 'Aria Operations'

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context

    $now = Get-Date

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'certificate details' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaOpsCertificate -Connection $Target.Connection
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $response = $QueryResult

            $certificates = @($response._Certificates)
            if ($certificates.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Fail `
                    -Detail "No certificates were found registered with $component." `
                    -CompletedAt (Get-Date)
                return
            }

            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
            $flagged = [System.Collections.Generic.List[String]]::new()

            foreach ($certificate in $certificates) {
                $expiryDate = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $certificate.Expires
                if ($null -eq $expiryDate) {
                    $rows.Add([PSCustomObject]@{ ExpiryDate = $certificate.Expires; DaysRemaining = 'Unknown'; IssuedTo = $certificate.IssuedTo; ExpiryStatus = 'Fail' })
                    $flagged.Add("$($certificate.IssuedTo): unparseable expiration date `"$($certificate.Expires)`"")
                    continue
                }

                $daysRemaining = [Math]::Floor(($expiryDate - $now).TotalDays)
                $certStatus = 'Pass'
                if ($daysRemaining -le 30) {
                    $certStatus = 'Fail'
                    $flagged.Add("$($certificate.IssuedTo): critical expiry (30 whole days or fewer), expires on $expiryDate")
                } elseif ($expiryDate -le $now.AddDays($WarningThresholdDays)) {
                    $certStatus = 'Warning'
                    $flagged.Add("$($certificate.IssuedTo): expires on $expiryDate ($daysRemaining day(s) remaining)")
                }

                $rows.Add([PSCustomObject]@{ ExpiryDate = $expiryDate; DaysRemaining = [Math]::Max(0, $daysRemaining); IssuedTo = $certificate.IssuedTo; ExpiryStatus = $certStatus })
            }

            if ($flagged.Count -eq 0) {
                $status = 'Pass'
                $detail = "All $($certificates.Count) certificate(s) registered with $component expire more than $WarningThresholdDays day(s) from now."
            } else {
                $status = 'Warning'
                if (@($rows | Where-Object { $_.ExpiryStatus -eq 'Fail' }).Count -gt 0) { $status = 'Fail' }
                $detail = ($flagged.ToArray()) -join '; '
            }

            $endpoint = @($Context.AriaOpsEndpoints | Where-Object { $_ -and $_.Fqdn -eq $Target.Fqdn }) | Select-Object -First 1
            $nodeSet = Get-VcfUpgradePrecheckAriaCertificateNodeSet -Fqdn $Target.Fqdn -Endpoint $endpoint
            $outcome = Get-VcfUpgradePrecheckAriaEndpointCertificateOutcome -Component $component -Endpoint $endpoint -ProbeHost $nodeSet.ProbeHost -RequiredName $nodeSet.RequiredName -Status $status -Detail $detail -WarningThresholdDays $WarningThresholdDays
            $remediationParams = @{}
            if ($outcome.Remediation) { $remediationParams.Remediation = $outcome.Remediation }
            New-VcfUpgradePrecheckResult @ResultParameters -Status $outcome.Status `
                -Detail $outcome.Detail -Rows @(ConvertTo-VcfUpgradePrecheckAriaNodeCertificateReportRow -ExpiryRow @() -NameRow @($outcome.Rows) -VipHost $Target.Fqdn -EntityTypeFirst) `
                -CompletedAt (Get-Date) @remediationParams
        }
}
#endregion
