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
function Get-VcfUpgradePrecheckVidmShellPasswordEvaluation {

    <#
        .SYNOPSIS
        Evaluates the root and sshuser shell-account password expiry from the appliance diagnostics.

        .DESCRIPTION
        Reads the userpasswordexpirationcheck metric. Each data point labeled "Password Expiration ( user )"
        becomes one row. A value of Never passes. An expired date fails, a date inside the warning window
        warns, and a value that is not a date (such as unknown) fails because the expiry could not be
        determined. The appliance's own severity is ignored.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Endpoint
        The endpoint object from Get-VcfUpgradePrecheckEnvironmentVidmEndpoint. Not used by this evaluator.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 30.

        .OUTPUTS
        [PSCustomObject] with Status, Detail, Rows, and Remediation properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmShellPasswordEvaluation -Session $session -Endpoint $endpoint
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $verifyExpiry = 'Verify password expiry for the reported shell account on the affected appliance before changing the password.'
    $rotatePassword = 'Rotate the reported shell account password on the affected appliance, verify access, and rerun the check.'
    $result = Invoke-VcfUpgradePrecheckVidmDiagnosticApi -Session $Session -Metric 'userpasswordexpirationcheck'
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $details = [System.Collections.Generic.List[String]]::new()

    foreach ($point in @(Get-VcfUpgradePrecheckVidmDiagnosticDataPoint -Result $result)) {
        if ("$($point.label)" -notmatch '^Password Expiration \(\s*(?<account>[^\s)]+)\s*\)') { continue }
        $account = $Matches['account']
        $subject = "Password of shell account `"$account`""
        $expiryDate = ConvertFrom-VcfUpgradePrecheckVidmDiagnosticDate -Value "$($point.value)"
        $expirationDate = "$($point.value)"
        $daysRemaining = 'N/A'
        $action = ''
        if ($null -ne $expiryDate) {
            $verdict = Get-VcfUpgradePrecheckVidmExpiryVerdict -ExpiryDate $expiryDate -Kind Password -Subject $subject -WarningThresholdDays $WarningThresholdDays
            $status = $verdict.Status
            $detail = $verdict.Detail
            $daysRemaining = $verdict.DaysRemaining
            if ($status -in @('Fail', 'Warning')) { $action = $rotatePassword }
        } elseif ("$($point.value)" -eq 'Never') {
            $status = 'Pass'
            $detail = "$subject does not expire."
        } else {
            $status = 'Fail'
            $detail = "$subject has an expiry the appliance could not determine (`"$($point.value)`")."
            $action = $verifyExpiry
        }
        $rows.Add([PSCustomObject]@{ Account = $account; ExpirationDate = $expirationDate; DaysRemaining = $daysRemaining; Status = $status; Action = $action })
        $details.Add($detail)
    }

    if ($rows.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'The appliance returned no shell account password expiry data.'; Rows = @(); Remediation = 'Verify password expiry for root and sshuser on the affected appliance. Restore diagnostic access and rerun the check.' }
    }
    $overall = Get-VcfUpgradePrecheckVidmWorstStatus -Status @($rows | ForEach-Object { $_.Status })
    $remediation = ($rows.Action | Where-Object { $_ } | Select-Object -Unique) -join ' '
    return [PSCustomObject]@{ Status = $overall; Detail = ($details.ToArray() -join ' '); Rows = $rows.ToArray(); Remediation = $remediation }
}
function Test-VcfVidmRootPasswordExpiration {

    <#
        .SYNOPSIS
        Checks the root and sshuser shell-account password expiry reported by vIDM.

        .DESCRIPTION
        Connects to each declared VMware Identity Manager (vIDM) endpoint and reads the configurator's
        userpasswordexpirationcheck metric on port 8443. The metric covers root and sshuser.

        Outcome behavior:
        - Skipped: No vIDM endpoint is declared.
        - Fail: The connection failed, a password expired, or an expiry could not be determined.
        - Warning: A password expires in fewer than WarningThresholdDays days.
        - Pass: Every password never expires or expires at least WarningThresholdDays days from now.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 30.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmRootPasswordExpiration -Context $context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    return Invoke-VcfUpgradePrecheckVidmRestCheck -Context $Context -CheckId 'vidm_root_password_expiration' `
        -DisplayName $DisplayName -Evaluator 'Get-VcfUpgradePrecheckVidmShellPasswordEvaluation' `
        -EvaluatorParameters @{ WarningThresholdDays = $WarningThresholdDays }
}
#endregion
