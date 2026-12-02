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
function Test-VcfAriaAutomationLifecycleStatus {

    <#
        .SYNOPSIS
        Validates Aria Automation's own reported version against Broadcom's public Interop
        Matrix upgrade-path status, queried directly from Aria Automation.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every Aria Automation instance
        declared on the environment (see Private/AriaAutomationHelpers.ps1) and, for each, calls
        Get-VcfUpgradePrecheckAriaAutomationVersion (GET /vco/api/about, build number stripped) to obtain
        Aria Automation's installed version directly from its own API.

        Judges compliance in the same priority order as Test-VcfAriaOpsLifecycleStatus (see
        New-VcfUpgradePrecheckBomComplianceRow):
        1. PRIMARY - Broadcom's public Interop Matrix's own per-version-pair upgrade-path status
           (Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict), component 'VRA'.
        2. FALLBACK - a floor (>=) comparison against a minimum compatible version derived from
           the same shipped snapshot (Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion), used
           when the Interop Matrix has no resolvable per-pair verdict for this exact installed
           version.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all.
        - Pass: Returns 'Pass' for a target if the Interop Matrix reports it Compatible with
          DestinationVersion, or its installed version meets or exceeds the derived floor.
        - Error: Returns 'Fail' for a target if the Interop Matrix reports Incompatible, or (when
          no Interop Matrix verdict resolves) the installed version falls below the derived floor.
        - Fail: Automation 9.1 migration rejects sources below 8.18.1 and missing matrix evidence.
        - Pass (unconfirmed, other targets): Returns 'Pass' with an unconfirmed detail if neither the Interop
          Matrix verdict nor a derived floor could be resolved for DestinationVersion at all - an
          unconfirmed "cannot tell" is never reported as a blocking Fail.
        - Error: Returns 'Error' for a target if connecting or querying it fails.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VcfDestinationRelease
        Same top-level destination-release selection Test-VcfSddcManifestTargetRelease accepts - a full
        concrete release, a release family (major.minor.patch), or 'latest'. A family or 'latest'
        is resolved to Aria Automation's own newest matching release via
        Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily. Defaults to
        $Script:VcfUpgradePrecheckDefaultDestinationRelease ('latest').

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance.
        .EXAMPLE
        Test-VcfAriaAutomationLifecycleStatus -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease 'latest'

        .NOTES
        Uses Invoke-VcfUpgradePrecheckAriaLifecycleStatus for legacy readiness evaluation. VCF 9 calls
        stop before discovery, version queries or minimum-version fallback; native source/target
        runtime migration applicability requires separate evidence.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $startedAt = Get-Date
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_lifecycle_status' -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'Legacy version-floor evidence does not establish VCF 9.0 source and target runtime migration readiness.' -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    $versionQuery = { Param ($Target) Get-VcfUpgradePrecheckAriaAutomationVersion -CredentialInfo $Target.CredentialInfo }
    return Invoke-VcfUpgradePrecheckAriaLifecycleStatus -CheckId 'aria_automation_lifecycle_status' `
        -Component 'Aria Automation' -DisplayName $DisplayName -InteropComponent 'VRA' `
        -Targets @($targets) -VcfDestinationRelease $VcfDestinationRelease -VersionQuery $versionQuery
}
#endregion
