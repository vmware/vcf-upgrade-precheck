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
function Test-VcfNsxtCheckNappIntelligence {

    <#
        .SYNOPSIS
        Checks NSX Application Platform registration status and deployment mode.

        .DESCRIPTION
        Requires a named registration, explicit deployment mode, and a recognized successful
        status. IsDisconnected describes deployment mode, not a runtime outage. Missing or
        malformed evidence fails. An explicitly empty registration list is skipped.
        This does not establish target-version compatibility or runtime reachability.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .EXAMPLE
        Test-VcfNsxtCheckNappIntelligence -Context $context

        .NOTES
        Applies to legacy NAPP environments; it is not VCF9 SSP health coverage.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_check_napp_intelligence' -DisplayName $DisplayName -Body {
        param($Context, $NsxFqdn)
        $registrations = @(Get-VcfUpgradePrecheckNsxNappRegistration -Server $NsxFqdn)

        if ($registrations.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'NSX Application Platform is not registered.'; SkipReasonTag = 'NAPP not registered' }
        }

        $rows = @(foreach ($registration in $registrations) {
            $name = 'Unknown'
            $observed = 'Unknown'
            $mode = 'Unknown'
            $status = 'Fail'
            if ($registration.ClusterName -is [String] -and -not [String]::IsNullOrWhiteSpace($registration.ClusterName)) { $name = $registration.ClusterName }
            if ($registration.Status -is [String] -and -not [String]::IsNullOrWhiteSpace($registration.Status)) { $observed = $registration.Status.Trim().ToUpperInvariant() }
            if ($registration.IsDisconnected -is [Bool]) {
                $mode = 'Connected'
                if ($registration.IsDisconnected) { $mode = 'Disconnected' }
            }
            if ($name -ne 'Unknown' -and $mode -ne 'Unknown' -and $observed -in @('HEALTHY', 'DEPLOYMENT_SUCCESSFUL')) { $status = 'Pass' }
            [PSCustomObject]@{ Cluster = $name; RegistrationStatus = $observed; DeploymentMode = $mode; Status = $status }
        })
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        $detail = "Checked $($rows.Count) NAPP registration(s). Target-version compatibility and runtime reachability remain unverified."
        if ($status -eq 'Fail') { $detail = "NAPP registration status, identity or deployment mode is unhealthy or unverified; review Fail rows. $detail" }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
    }
}
