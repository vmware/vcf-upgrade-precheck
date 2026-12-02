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
#region AriaOps
function Test-VcfAriaOpsLifecycleStatus {

    <#
        .SYNOPSIS
        Validates Aria Operations' own reported version against Broadcom's public Interop Matrix
        upgrade-path status, queried directly from Aria Operations rather than vRSLCM.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1) and, for each, calls Get-VcfUpgradePrecheckAriaOpsVersion
        wrapper (Invoke-VcfOpsGetCurrentVersionOfServer) to obtain Aria Operations' installed
        version directly from its own API, so the check works identically whether Aria Operations is
        vRSLCM-managed or a standalone deployment and never involves SDDC Manager or vRSLCM in the
        version lookup itself.

        Requires the shipped Broadcom Interop Matrix to confirm the exact direct upgrade path.
        The minimum compatible version is included for reference when the matrix provides it.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all.
        - Pass: The Interop Matrix confirms the exact installed and destination release pair.
        - Fail: The direct upgrade is incompatible or could not be confirmed.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VcfDestinationRelease
        Same top-level destination-release selection Test-VcfSddcManifestTargetRelease accepts - a full
        concrete release, a release family (major.minor.patch), or 'latest'. A family or 'latest'
        is resolved to Aria Operations' own newest matching release via
        Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily. Defaults to
        $Script:VcfUpgradePrecheckDefaultDestinationRelease ('latest').

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
        .EXAMPLE
        Test-VcfAriaOpsLifecycleStatus -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease 'latest'

        .NOTES
        Uses Invoke-VcfUpgradePrecheckAriaLifecycleStatus for shared readiness evaluation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    $versionQuery = { Param ($Target) Get-VcfUpgradePrecheckAriaOpsVersion -Connection $Target.Connection }
    return Invoke-VcfUpgradePrecheckAriaLifecycleStatus -CheckId 'aria_ops_lifecycle_status' `
        -Component 'Aria Operations' -DisplayName $DisplayName -InteropComponent 'VROPS' `
        -Targets @($targets) -VcfDestinationRelease $VcfDestinationRelease -VersionQuery $versionQuery
}
#endregion
