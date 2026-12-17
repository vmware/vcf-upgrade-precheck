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
#region Vidm
function Get-VcfUpgradePrecheckVidmHttpsCertificateEvaluation {

    <#
        .SYNOPSIS
        Evaluates the vIDM HTTPS certificate expiry from the appliance diagnostics.

        .DESCRIPTION
        Reads the httpsportcheck metric and applies the shared certificate rule to its "End Date" data
        point: 30 days or fewer is a Fail, expiry inside the warning window is a Warning. A missing or
        unparseable End Date is a Fail.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Endpoint
        The endpoint object from Get-VcfUpgradePrecheckEnvironmentVidmEndpoint. Not used by this evaluator.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 45.

        .OUTPUTS
        [PSCustomObject] with Status, Detail, Rows, and Remediation properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmHttpsCertificateEvaluation -Session $session -Endpoint $endpoint
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $remediation = 'Replace the vIDM HTTPS certificate in the appliance configurator before it expires.'
    $result = Invoke-VcfUpgradePrecheckVidmDiagnosticApi -Session $Session -Metric 'httpsportcheck'
    $points = @(Get-VcfUpgradePrecheckVidmDiagnosticDataPoint -Result $result)
    $fields = @{}
    foreach ($label in 'End Date', 'Subject', 'Issuer') {
        $values = @($points | Where-Object label -eq $label | ForEach-Object { ([String]$_.value).Trim() } | Sort-Object -Unique -CaseSensitive)
        if ($values.Count -gt 1) {
            return [PSCustomObject]@{
                Status = 'Fail'
                Detail = "The appliance returned conflicting HTTPS certificate $label values."
                Rows = @()
                Remediation = 'Verify the HTTPS certificate presented by the appliance and check the configurator diagnostic output.'
            }
        }
        $fields[$label] = [String]$values[0]
    }
    $endText = $fields['End Date']
    $endDate = ConvertFrom-VcfUpgradePrecheckVidmDiagnosticDate -Value $endText

    if ($null -eq $endDate) {
        return [PSCustomObject]@{
            Status      = 'Fail'
            Detail      = "The appliance returned no readable HTTPS certificate End Date (`"$endText`")."
            Rows        = @()
            Remediation = $remediation
        }
    }

    $verdict = Get-VcfUpgradePrecheckVidmExpiryVerdict -ExpiryDate $endDate -Kind Certificate -Subject 'The vIDM HTTPS certificate' -WarningThresholdDays $WarningThresholdDays
    $row = [PSCustomObject]@{
        Subject        = $fields['Subject']
        Issuer         = $fields['Issuer']
        ExpirationDate = $verdict.ExpirationDate
        DaysRemaining  = $verdict.DaysRemaining
        Status         = $verdict.Status
    }
    return [PSCustomObject]@{ Status = $verdict.Status; Detail = $verdict.Detail; Rows = @($row); Remediation = $remediation }
}
function Test-VcfVidmHttpsCertificateExpiration {

    <#
        .SYNOPSIS
        Checks the vIDM HTTPS certificate expiry.

        .DESCRIPTION
        Connects to each declared VMware Identity Manager (vIDM) endpoint and reads the configurator's
        httpsportcheck metric on port 8443.

        Outcome behavior:
        - Skipped: No vIDM endpoint is declared.
        - Fail: The connection failed, the End Date is unreadable, or the certificate expires in 30 days or fewer.
        - Warning: The certificate expires in fewer than WarningThresholdDays days.
        - Pass: The certificate expires at least WarningThresholdDays days from now.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 45.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmHttpsCertificateExpiration -Context $context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    return Invoke-VcfUpgradePrecheckVidmRestCheck -Context $Context -CheckId 'vidm_https_certificate_expiration' `
        -DisplayName $DisplayName -Evaluator 'Get-VcfUpgradePrecheckVidmHttpsCertificateEvaluation' `
        -EvaluatorParameters @{ WarningThresholdDays = $WarningThresholdDays }
}
#endregion
