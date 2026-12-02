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
function Test-VcfVidmDiskSpace {

    <#
        .SYNOPSIS
        Verifies that every reported file system on each VMware Identity Manager (vIDM) node is within its utilization thresholds.

        .DESCRIPTION
        For each endpoint with guestOS checks enabled (a VCenterFqdn configured), runs `df -h` through
        vCenter guest operations as root on every configured VM name, via Invoke-VcfUpgradePrecheckAriaDiskSpace.

        Outcome behavior (per endpoint, with one HostDetails entry per node):
        - Skipped: No vIDM endpoint is declared, an endpoint has no VCenterFqdn, or VMware Tools is not running on a node.
        - Fail: The guestOS preparation failed, or a file system is at 100% utilization.
        - Warning: A file system exceeds 90% utilization, or its utilization could not be retrieved or parsed.
        - Pass: Every file system on every node is at or below 90%.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmDiskSpace -Context $context

        .NOTES
        VCF 5/vSphere only; VCF 9 calls are skipped before any guest operation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckAriaDiskSpace -CheckId 'vidm_disk_space' `
        -Component 'VMware Identity Manager (vIDM)' -Context $Context -DisplayName $DisplayName `
        -Endpoints @($Context.VidmEndpoints) -Profile Vidm -TargetCommand 'Get-VcfUpgradePrecheckVidmGuestOsTarget'
}
#endregion
