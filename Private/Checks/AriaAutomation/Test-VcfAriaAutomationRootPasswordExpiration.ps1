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
#region AriaAutomation
function Test-VcfAriaAutomationRootPasswordExpiration {

    <#
        .SYNOPSIS
        Checks root password expiration on every Aria Automation appliance node.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation instance, then for each target
        with guestOS checks enabled (a VCenterFqdn configured on its endpoint) runs
        `chage -l root` through vCenter guest operations on every VM name configured on the
        endpoint (Private/Environments.ps1's VmNames field). Delegates the per-target work to
        Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordCheck.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, if a target
          has no VCenterFqdn configured (guestOS checks not enabled for that endpoint), or if no
          VM name is configured.
        - Fail: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned no parseable
          output.
        - Fail: A node's root password has already expired.
        - Warning: A node's root password is set to expire, or expires in fewer than WarningThresholdDays (default 30) days.
        - Pass: Every node's root password is at least WarningThresholdDays (default 30) days from expiration or never expires.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .EXAMPLE
        Test-VcfAriaAutomationRootPasswordExpiration -Context $context
        .NOTES
        VCF 5/vSphere only; VCF 9 calls stop before legacy discovery and guest operations.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $startedAt = Get-Date
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_root_password_expiration' -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Legacy root-account scope does not establish VCF 9.0 runtime account identity or credential validity.' -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context

    return Invoke-VcfUpgradePrecheckAriaGuestOsRootPasswordCheck -Context $Context -Targets @($targets) `
        -Endpoints @($Context.AriaAutomationEndpoints) -CheckId 'aria_automation_root_password_expiration' `
        -Component 'Aria Automation' -DisplayName $DisplayName -StartedAt $startedAt -WarningThresholdDays $WarningThresholdDays
}
#endregion
