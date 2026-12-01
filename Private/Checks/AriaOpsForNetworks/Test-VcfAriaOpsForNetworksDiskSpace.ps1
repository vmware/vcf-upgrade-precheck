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
function Test-VcfAriaOpsForNetworksDiskSpace {

    <#
        .SYNOPSIS
        Verifies that the root filesystem (/) are within their utilization thresholds on every Aria Operations for Networks appliance node.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for Networks instance, then for each target
        with guestOS checks enabled (a VCenterFqdn configured on its endpoint) runs `df -h` through
        vCenter guest operations as the support account on every configured VM name, via
        Invoke-VcfUpgradePrecheckAriaDiskSpace.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: No Aria Operations for Networks instance is known, a target has no VCenterFqdn configured, or
          VMware Tools is not running on a node.
        - Fail: A target's connection or guestOS preparation failed, or a monitored mount is at
          100% utilization.
        - Warning: A monitored mount exceeds its warn threshold, or its utilization could not be
          retrieved or parsed.
        - Pass: Every monitored mount on every node is within its warn threshold.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaOpsForNetworksDiskSpace -Context $context

        .NOTES
        VCF 5/vSphere only; VCF 9 calls are skipped before any guest operation.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckAriaDiskSpace -CheckId 'aria_ops_for_networks_disk_space' `
        -Component 'Aria Operations for Networks' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.AriaOpsForNetworksEndpoints) -Profile Networks -TargetCommand 'Get-VcfUpgradePrecheckAriaOpsForNetworksTarget'
}
#endregion
