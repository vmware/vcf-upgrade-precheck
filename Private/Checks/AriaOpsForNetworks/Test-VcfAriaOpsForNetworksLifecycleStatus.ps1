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
function Test-VcfAriaOpsForNetworksLifecycleStatus {

    <#
        .SYNOPSIS
        Validates Aria Operations for Networks's own reported version against Broadcom's public
        Interop Matrix upgrade-path status, queried directly from Aria Operations for Networks.

        .DESCRIPTION
        Reads the installed product release reported by the platform and collectors for VCF 9.1.
        Uses the management inventory when the public inventory omits the platform and the
        appliance information API for earlier targets.

        For VCF 9.1, the selected release pair must have an explicit compatible verdict.
        Compatible results direct operators to Fleet Lifecycle. An incompatible pair fails. An
        unverified pair warns and keeps any verified intermediate path. Earlier targets use the
        matrix verdict and minimum source version fallback.

        Returns Skipped when no endpoint is configured. Connection and version collection
        failures return Fail.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VcfDestinationRelease
        Same top-level destination-release selection Test-VcfSddcManifestTargetRelease accepts - a full
        concrete release, a release family (major.minor.patch), or 'latest'. A family or 'latest'
        is resolved to Aria Operations for Networks' own newest matching release via
        Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily. Defaults to
        $Script:VcfUpgradePrecheckDefaultDestinationRelease ('latest').

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
        .EXAMPLE
        Test-VcfAriaOpsForNetworksLifecycleStatus -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease 'latest'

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

    $targets = Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context
    $versionQuery = { Param ($Target) Get-VcfUpgradePrecheckAriaOpsForNetworksVersion -Session $Target.Session }
    if ($VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^9\.1(?:\.|$)') {
        $versionQuery = {
            Param ($Target)
            $credential = $Context.AriaOpsForNetworksEndpointCredentials[$Target.Fqdn]
            Get-VcfUpgradePrecheckAriaOpsForNetworksClusterRelease -Session $Target.Session -Credential $credential
        }
    }
    return Invoke-VcfUpgradePrecheckAriaLifecycleStatus -CheckId 'aria_ops_for_networks_lifecycle_status' `
        -Component 'Aria Operations for Networks' -DisplayName $DisplayName -InteropComponent 'VRNI' `
        -Targets @($targets) -VcfDestinationRelease $VcfDestinationRelease -VersionQuery $versionQuery
}
#endregion
