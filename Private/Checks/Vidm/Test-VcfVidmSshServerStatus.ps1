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
function Test-VcfVidmSshServerStatus {

    <#
        .SYNOPSIS
        Reads SSH unit states on VMware Identity Manager (vIDM) nodes and warns when any is active.

        .DESCRIPTION
        For each endpoint with guestOS checks enabled (a VCenterFqdn configured), connects to that vCenter
        and reads the SSH service state on every configured VM name as root, via
        Invoke-VcfUpgradePrecheckAriaSshServerStatus.

        Outcome behavior (per endpoint, with one HostDetails entry per node):
        - Skipped: No vIDM endpoint is declared, an endpoint has no VCenterFqdn, or no VM name is configured.
        - Fail: The guestOS connection failed, or a node returned an unrecognized SSH state.
        - Warning: A node has an active SSH service unit.
        - Pass: Every node's SSH service units are inactive.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmSshServerStatus -Context $context

        .NOTES
        Reads service state without enabling or disabling SSH.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $targets = Get-VcfUpgradePrecheckVidmGuestOsTarget -Context $Context
    return Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId 'vidm_ssh_server_status' `
        -Component 'VMware Identity Manager (vIDM)' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.VidmEndpoints) -Profile Standard -Targets @($targets)
}
#endregion
