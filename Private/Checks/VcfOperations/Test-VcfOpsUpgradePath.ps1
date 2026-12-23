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
#region Operations upgrade path
function Test-VcfOpsUpgradePath {
    <#
        .SYNOPSIS
        Validates the Operations source-to-target path against the shipped Broadcom matrix.
        .DESCRIPTION
        Reads the public installed release and reuses shared same-product matrix resolution.
        Requires an explicit compatible pair; unknown paths report Error. Target families resolve
        to their newest shipped component release. Does not validate package or management packs.
        .PARAMETER Connection
        Existing authenticated Operations connection.
        .PARAMETER Fqdn
        Configured Operations endpoint used as the result target.
        .PARAMETER VcfDestinationRelease
        Exact target release, family, or latest, resolved using the shipped matrix.
        .OUTPUTS
        [PSCustomObject] One environment-level upgrade-path finding.
        .EXAMPLE
        Test-VcfOpsUpgradePath -Connection $connection -Fqdn 'ops.example.com' -VcfDestinationRelease '9.1.1.0'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [ValidatePattern('^(?:latest|\d+\.\d+\.\d+(?:\.\d+)?)$')] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'ops_upgrade_path'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $releaseLabel = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $Connection
        $releaseMatch = [Regex]::Match($releaseLabel, '^(?:VCF Operations\s+)?(?<release>9\.0\.\d+(?:\.\d+)?(?:-\d+)?)$', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (-not $releaseMatch.Success) {
            throw [IO.InvalidDataException]::new('A verified Operations 9.0 source release is required.')
        }
        $installed = $releaseMatch.Groups['release'].Value
        $destination = $VcfDestinationRelease
        if ($destination -eq 'latest' -or $destination -match '^\d+\.\d+\.\d+$') {
            $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family $VcfDestinationRelease
        }
        if ([String]::IsNullOrWhiteSpace($destination)) {
            throw [IO.InvalidDataException]::new('No target release could be resolved.')
        }
        $verdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component VROPS -InstalledVersion $installed -DestinationVersion $destination
        $status = 'Error'
        $note = 'This source and target pair could not be confirmed. Review the current Broadcom Product Interoperability Matrix before proceeding.'
        if ($verdict -eq 'Compatible') { $status = 'Pass'; $note = 'The shipped matrix confirms this direct upgrade path.' }
        elseif ($verdict -eq 'Incompatible') {
            $status = 'Fail'
            $note = Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component VROPS -InstalledVersion $installed -DestinationVersion $destination
            if ([String]::IsNullOrWhiteSpace($note)) { $note = 'The shipped matrix marks this direct upgrade path incompatible.' }
        }
        $row = [PSCustomObject]@{
            InstalledVersion = $installed; DestinationVersion = $destination; Status = $status
            Source = 'Shipped Broadcom Product Interoperability Matrix'; Notes = $note
        }
        $blockedSteps = @(if ($status -eq 'Fail') { 'VCF Operations upgrade' })
        return New-VcfUpgradePrecheckResult @resultArgs -Status $status -BlockedUpgradeSteps $blockedSteps -Rows @($row) -CompletedAt (Get-Date) `
            -Detail "$note This validates the Operations release path; target-package capacity, management packs and cross-product interoperability require separate validation."
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $resultArgs.TargetComponent -Evidence 'Operations source release and upgrade path'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -CompletedAt (Get-Date) `
            -Exception 'Could not verify the Operations source release and target upgrade path. Check API access and the selected destination release, then rerun.'
    }
}
#endregion
