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
#region AriaOpsForNetworks
function Test-VcfAriaOpsForNetworksSshServerStatus {

    <#
        .SYNOPSIS
        Reads SSH unit states on Aria Operations for Networks nodes and warns when any is active.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for
        Networks instance, then for each target with guestOS checks enabled (a VCenterFqdn
        configured on its endpoint) connects to that vCenter and runs
        Test-VcfUpgradePrecheckAriaNodeSshServerStatus against every VM name configured on
        the endpoint (Private/Environments.ps1's VmNames field) as the appliance's support
        account, since the appliance does not allow root logins. Reports per-node sub-progress
        via Write-VcfUpgradePrecheckSubProgress as each node is checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Operations for Networks instance is known at all,
          if a target has no VCenterFqdn configured (guestOS checks not enabled for that
          endpoint), or if no VM name is configured.
        - Fail: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned an
          unrecognized SSH state.
        - Warning: A node has an active SSH service unit.
        - Pass: Every node's SSH service units are inactive after complete recognized state collection.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
        .EXAMPLE
        Test-VcfAriaOpsForNetworksSshServerStatus -Context $context
        .NOTES
        Reads service state without enabling or disabling SSH.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $targets = Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context
    return Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId 'aria_ops_for_networks_ssh_server_status' `
        -Component 'Aria Operations for Networks' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.AriaOpsForNetworksEndpoints) -Profile Networks -Targets @($targets)
}
#endregion
