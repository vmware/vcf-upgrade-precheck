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
#region Automation 9.1 stored vIDM connectivity
function Test-VcfAriaAutomationStoredVidmConnectivity {
    <#
        .SYNOPSIS
        Checks stored vIDM connectivity before migrating vRA 8.x to Automation 9.1.
        .DESCRIPTION
        Uses the source appliance configuration and native migration predicates through VMware Tools.
        .PARAMETER Context
        Current scan context.
        .PARAMETER DisplayName
        Optional report title.
        .PARAMETER VcfDestinationRelease
        Selected destination release or latest.
        .EXAMPLE
        Test-VcfAriaAutomationStoredVidmConnectivity -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease '9.1.0'
        .NOTES
        Read-only. Other source and destination families are outside this check.
        .OUTPUTS
        [Object[]] Migration findings for configured source endpoints.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    return Invoke-VcfUpgradePrecheckAutomationMigrationCheck -CheckId 'aria_automation_stored_vidm_connectivity' -Context $Context -DisplayName $DisplayName -Kind VidmConnectivity -VcfDestinationRelease $VcfDestinationRelease
}
#endregion
