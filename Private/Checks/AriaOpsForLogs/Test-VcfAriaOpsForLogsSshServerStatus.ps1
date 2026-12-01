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
function Test-VcfAriaOpsForLogsSshServerStatus {

    <#
        .SYNOPSIS
        Runs `systemctl is-active sshd` on every Aria Operations for Logs appliance node and
        warns on any node where the SSH server is active.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForLogsTarget to connect to every known Aria Operations for
        Logs instance, then for each target with guestOS checks enabled (a VCenterFqdn
        configured on its endpoint) connects to that vCenter and runs
        Test-VcfUpgradePrecheckAriaNodeSshServerStatus against every VM name configured on the
        endpoint (Private/Environments.ps1's VmNames field). Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress as each node is checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Operations for Logs instance is known at all, or
          if a target has no VCenterFqdn configured (guestOS checks not enabled for that
          endpoint).
        - Fail: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned an
          unrecognized sshd state.
        - Warning: A node's SSH server is active.
        - Pass: Every node's SSH server is inactive.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Logs instance with
        guestOS checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context
    return Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId 'aria_ops_for_logs_ssh_server_status' `
        -Component 'Aria Operations for Logs' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.AriaOpsForLogsEndpoints) -Profile Standard -Targets @($targets)
}
#endregion
