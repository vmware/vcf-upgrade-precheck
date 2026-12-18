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
function Test-VcfAriaAutomationSshServerStatus {

    <#
        .SYNOPSIS
        Evaluates SSH service state on every configured Automation node for the selected
        upgrade target, requiring active SSH during VCF 9.1 migration preparation.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs
        Test-VcfUpgradePrecheckAriaNodeSshServerStatus against every VM name configured on the
        endpoint (Private/Environments.ps1's VmNames field). Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress as each node is checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned an
          unrecognized sshd state.
        - For 9.1 preparation, inactive SSH fails and active SSH passes the service-state check.
        - Skipped: The target is outside the VCF 9.1 migration path.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VcfDestinationRelease
        Selected target; 9.1 requires SSH for the native migration workflow.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationSshServerStatus -Context $context
        .NOTES
        VCF 5/vSphere only; VCF 9 calls stop before legacy discovery and guest operations.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance with guestOS
        checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $startedAt = Get-Date
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_ssh_server_status' -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Legacy SSH-off policy does not establish VCF 9.1 services-runtime lifecycle requirements.' -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $destination = Resolve-VcfUpgradePrecheckAutomationDestination -Destination $VcfDestinationRelease
    if ([String]::IsNullOrWhiteSpace($destination)) {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_ssh_server_status' -Status Warning -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Could not identify the Automation target release. Select the target release and rerun the check.' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    if ($destination -notmatch '^9\.1\.\d+(?:\.\d+)?$') {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_ssh_server_status' -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'This SSH prerequisite applies to the Aria Automation migration to VCF 9.1.' -SkipReasonTag 'Outside VCF 9.1 migration' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    return Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId 'aria_automation_ssh_server_status' `
        -Component 'Aria Automation' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.AriaAutomationEndpoints) -Profile AutomationUpgrade -Targets @($targets)
}
function Test-VcfAriaAutomationSshHardening {

    <#
        .SYNOPSIS
        Reports SSH service state for optional Aria Automation hardening.
        .DESCRIPTION
        An inactive SSH server passes and an active one warns outside the VCF 9.1 migration path.
        .PARAMETER Context
        Current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional result name.
        .PARAMETER VcfDestinationRelease
        Selected upgrade target or latest.
        .OUTPUTS
        [Object[]] Results for configured Aria Automation appliances.
        .EXAMPLE
        Test-VcfAriaAutomationSshHardening -Context $context -VcfDestinationRelease '9.0.1'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $checkId = 'aria_automation_ssh_hardening'
    $destination = Resolve-VcfUpgradePrecheckAutomationDestination -Destination $VcfDestinationRelease
    if ($Context.Mode -eq 'VCF9' -or $destination -match '^9\.1\.\d+(?:\.\d+)?$') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Follow the SSH policy for the selected upgrade workflow.' -SkipReasonTag 'SSH policy differs by workflow'
    }
    if ([String]::IsNullOrWhiteSpace($destination)) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Select the Automation target release before applying the SSH hardening policy.'
    }

    $targets = @(Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context)
    return Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId $checkId -Component 'Aria Automation' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.AriaAutomationEndpoints) -Profile Standard -Targets $targets
}
#endregion
