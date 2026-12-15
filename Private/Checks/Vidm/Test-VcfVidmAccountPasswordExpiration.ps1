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
function Get-VcfUpgradePrecheckVidmAccountPasswordEvaluation {

    <#
        .SYNOPSIS
        Evaluates the configured vIDM account's password state through the SCIM API.

        .DESCRIPTION
        Reads the PasswordState of the endpoint's configured username. A locked or inactive account, or an
        expired password, is a Fail. A password inside the warning window is a Warning. An account with no
        expiry set passes.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Endpoint
        The endpoint object from Get-VcfUpgradePrecheckEnvironmentVidmEndpoint. Its Username is checked.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 30.

        .OUTPUTS
        [PSCustomObject] with Status, Detail, Rows, and Remediation properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmAccountPasswordEvaluation -Session $session -Endpoint $endpoint
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $remediation = ''
    $userName = [String]$Endpoint.Username
    $state = Get-VcfUpgradePrecheckVidmPasswordState -Session $Session -UserName $userName
    $subject = "Password of account `"$userName`""
    $expirationDate = 'Never'
    $daysRemaining = 'N/A'

    if (-not $state.Found) {
        $status = 'Fail'
        $detail = "Account `"$userName`" was not found in vIDM."
        $remediation = 'Verify the configured account name and directory in the vIDM administration console, then retest stored access.'
    } elseif ($state.Locked) {
        $status = 'Fail'
        $detail = "Account `"$userName`" is locked."
        $remediation = 'Unlock the account in the vIDM administration console and retest stored access.'
    } elseif (-not $state.Active) {
        $status = 'Fail'
        $detail = "Account `"$userName`" is inactive."
        $remediation = 'Reactivate the account in the vIDM administration console and retest stored access.'
    } elseif ($null -eq $state.ExpiresAt) {
        $status = 'Pass'
        $detail = "$subject has no expiry set."
    } else {
        $verdict = Get-VcfUpgradePrecheckVidmExpiryVerdict -ExpiryDate $state.ExpiresAt -Kind Password -Subject $subject -WarningThresholdDays $WarningThresholdDays
        $status = $verdict.Status
        $detail = $verdict.Detail
        $expirationDate = $verdict.ExpirationDate
        $daysRemaining = $verdict.DaysRemaining
        if ($status -eq 'Warning') {
            $remediation = 'Compare password expiry with the migration and rollback dates. If the password expires during that window, rotate it in the vIDM administration console, then update and verify stored access.'
        } elseif ($status -eq 'Fail') {
            $remediation = 'Reset the expired password in the vIDM administration console, then update and verify stored access.'
        }
    }

    $row = [PSCustomObject]@{
        Account        = $userName
        Locked         = $state.Locked
        Active         = $state.Active
        ExpirationDate = $expirationDate
        DaysRemaining  = $daysRemaining
        Status         = $status
    }
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = @($row); Remediation = $remediation }
}
function Test-VcfVidmAccountPasswordExpiration {

    <#
        .SYNOPSIS
        Checks the configured vIDM account for a locked, inactive, or expiring password.

        .DESCRIPTION
        Connects to each declared VMware Identity Manager (vIDM) endpoint through its FQDN (which may be a load
        balancer) and reads the SCIM PasswordState of the configured username.

        Outcome behavior:
        - Skipped: No vIDM endpoint is declared.
        - Fail: The connection failed, the account is missing, locked, inactive, or expired.
        - Warning: The password expires in fewer than WarningThresholdDays days.
        - Pass: The password has no expiry or expires at least WarningThresholdDays days from now.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised. Default 30.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmAccountPasswordExpiration -Context $context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    return Invoke-VcfUpgradePrecheckVidmRestCheck -Context $Context -CheckId 'vidm_account_password_expiration' `
        -DisplayName $DisplayName -Evaluator 'Get-VcfUpgradePrecheckVidmAccountPasswordEvaluation' `
        -EvaluatorParameters @{ WarningThresholdDays = $WarningThresholdDays }
}
#endregion
