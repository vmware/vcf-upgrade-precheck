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
function ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion {

    <#
        .SYNOPSIS
        Reduces a reported Supervisor software version to the build string used by the interop matrix.

        .DESCRIPTION
        Keeps the Kubernetes version, VMware build and Supervisor service build (for example
        'v1.30.5+vmware.4-fips-vsc9.0.0.0') and drops any trailing build metadata.

        .PARAMETER Version
        Supervisor software version as reported by vCenter.

        .OUTPUTS
        [String] the matrix build string, or an empty string when the value does not carry a Supervisor service build.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion -Version 'v1.30.5+vmware.4-fips-vsc9.0.0.0-24567890'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Version
    )

    $match = [Regex]::Match($Version.Trim(), '^v\d+\.\d+\.\d+\+vmware\.\d+(?:-fips(?:\.\d+)?)?-vsc\d+\.\d+\.\d+(?:\.\d+)?')
    if (-not $match.Success) { return '' }
    return $match.Value
}
function Get-VcfUpgradePrecheckSupervisorServiceVersion {

    <#
        .SYNOPSIS
        Extracts the Supervisor service release from a Supervisor build string.

        .PARAMETER Build
        Matrix build string such as 'v1.32.9+vmware.2-fips-vsc9.1.0.0100'.

        .OUTPUTS
        [Version] the service release (for example 9.1.0.0100 as 9.1.0.100), or $null when the build string carries none.

        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorServiceVersion -Build 'v1.32.9+vmware.2-fips-vsc9.1.0.0100'
    #>

    [CmdletBinding()]
    [OutputType([Version])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Build
    )

    $match = [Regex]::Match($Build, '-vsc(\d+\.\d+\.\d+(?:\.\d+)?)$')
    if (-not $match.Success) { return $null }
    return [Version]$match.Groups[1].Value
}
function Test-VcfUpgradePrecheckSupervisorReleaseReachable {

    <#
        .SYNOPSIS
        Tests whether a matrix release row has a compatible direct upgrade to a Supervisor service release.

        .DESCRIPTION
        Counts only target releases the matrix marks compatible (status 1 or 3) whose Supervisor service
        release is at or above the minimum.

        .PARAMETER MinimumServiceVersion
        Lowest Supervisor service release that counts as a target.

        .PARAMETER SourceProduct
        One matrix upgradeProducts entry.

        .OUTPUTS
        [Bool] $true when at least one compatible target meets the minimum.

        .EXAMPLE
        Test-VcfUpgradePrecheckSupervisorReleaseReachable -MinimumServiceVersion ([Version]'9.1') -SourceProduct $source
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [Version]$MinimumServiceVersion,
        [Parameter(Mandatory = $true)] [PSObject]$SourceProduct
    )

    foreach ($release in @($SourceProduct.releases)) {
        if ([String]$release.status -notmatch '^[13]$') { continue }
        $serviceVersion = Get-VcfUpgradePrecheckSupervisorServiceVersion -Build ([String]$release.version)
        if ($null -ne $serviceVersion -and $serviceVersion -ge $MinimumServiceVersion) { return $true }
    }
    return $false
}
function Get-VcfUpgradePrecheckSupervisorUpgradePathRow {

    <#
        .SYNOPSIS
        Evaluates one Supervisor release against the shipped upgrade data for a target service release.

        .DESCRIPTION
        Passes when the Supervisor already runs the target service release or later, or when the matrix lists a
        compatible direct upgrade to it. A Supervisor with no direct path reports the releases it can upgrade to
        that do have one. An unreadable version or a release missing from the matrix fails, because absent
        evidence does not establish compatibility.

        .PARAMETER Matrix
        Shipped Supervisor interop snapshot.

        .PARAMETER MinimumServiceVersion
        Lowest Supervisor service release accepted as the target.

        .PARAMETER Vcenter912GaTarget
        Whether the vCenter target is build 25946533, which requires Kubernetes 1.33 or later.

        .PARAMETER Version
        Supervisor software version as reported by vCenter.

        .OUTPUTS
        [PSCustomObject] with Status, InstalledVersion, Notes, and the target prerequisite verdict.

        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorUpgradePathRow -Matrix $matrix -MinimumServiceVersion ([Version]'9.1') -Version 'v1.29.14+vmware.1-fips-vsc9.0.1.0'

        .NOTES
        The Kubernetes prerequisite is independent of the Supervisor service release.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Matrix,
        [Parameter(Mandatory = $true)] [Version]$MinimumServiceVersion,
        [Parameter()] [Switch]$Vcenter912GaTarget,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Version
    )

    $build = ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion -Version $Version
    $status = 'Fail'
    $blocksVcenter = $false
    $note = 'The Supervisor release could not be read from vCenter.'
    if ($build) {
        $installedService = Get-VcfUpgradePrecheckSupervisorServiceVersion -Build $build
        $sources = @($Matrix.upgradeProducts | Where-Object { [String]$_.version -ceq $build })
        if ($Vcenter912GaTarget -and [Version]($build.Split('+')[0].Substring(1)) -lt [Version]'1.33.0') {
            $blocksVcenter = $true
            $note = 'Upgrade this Supervisor to Kubernetes 1.33 or later before upgrading vCenter to 9.1.2.0 (build 25946533).'
        } elseif (!$Matrix -or @($Matrix.upgradeProducts).Count -eq 0) {
            $note = 'The shipped Broadcom Product Interoperability Matrix is unavailable for Supervisor, so the upgrade path could not be confirmed.'
        } elseif ($installedService -ge $MinimumServiceVersion) {
            $status = 'Pass'; $note = "The Supervisor already runs Supervisor service release $installedService."
        } elseif ($sources.Count -ne 1) {
            $note = 'This Supervisor release is not in the shipped Broadcom Product Interoperability Matrix. Review the current matrix before proceeding.'
        } elseif (Test-VcfUpgradePrecheckSupervisorReleaseReachable -MinimumServiceVersion $MinimumServiceVersion -SourceProduct $sources[0]) {
            $status = 'Pass'; $note = "The shipped matrix confirms a direct upgrade to Supervisor service release $MinimumServiceVersion or later."
        } else {
            $ready = @($Matrix.upgradeProducts | Where-Object { Test-VcfUpgradePrecheckSupervisorReleaseReachable -MinimumServiceVersion $MinimumServiceVersion -SourceProduct $_ } | ForEach-Object { [String]$_.version })
            $steps = @($sources[0].releases | Where-Object { [String]$_.status -match '^[13]$' -and [String]$_.version -cin $ready } | ForEach-Object { [String]$_.version })
            if ($steps.Count -gt 0) {
                $note = "No direct upgrade to Supervisor service release $MinimumServiceVersion or later. Upgrade the Supervisor to one of $($steps -join ', ') first."
            } else {
                $note = "No direct upgrade to Supervisor service release $MinimumServiceVersion or later, and no compatible intermediate release has one. Review the current Broadcom Product Interoperability Matrix."
            }
        }
    }
    return [PSCustomObject]@{ Status = $status; InstalledVersion = $Version; Notes = $note; BlocksVcenter = $blocksVcenter }
}
function Test-VcfVcenterSupervisorUpgradePath {

    <#
        .SYNOPSIS
        Verifies every Supervisor has a direct upgrade path to a VCF 9.1 Supervisor release.

        .DESCRIPTION
        Reads each Supervisor's current software version across every vCenter in scope and checks it against the
        shipped Broadcom interoperability matrix for the vSphere Supervisor product.

        - Skipped: No Supervisor is enabled on the vCenter.
        - Pass: Every Supervisor meets the 9.1 upgrade-path requirements and any assessed target-specific prerequisite.
        - Warning: A selected vCenter destination could not be resolved.
        - Fail: A Supervisor has no direct path to 9.1, its release is not in the matrix, its version could not be read,
          or the matrix is unavailable.

        Delegates execution across vCenter domains to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER VcfDestinationRelease
        Selected VCF destination release used to identify the vCenter target.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .EXAMPLE
        Test-VcfVcenterSupervisorUpgradePath -Context $context -VcfDestinationRelease '9.1.2'

        .NOTES
        Uses the selected destination in VCF scans and preserves the general upgrade-path assessment when no destination is selected.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $targetApplicability = Get-VcfUpgradePrecheckVcenter912GaTargetApplicability -VcfDestinationRelease $VcfDestinationRelease
    $isVcenter912GaTarget = $targetApplicability -eq 'Affected'
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_supervisor_upgrade_path' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        $clusters = @(Get-VcfUpgradePrecheckSupervisorTopologySoftware -Server $VCenterFqdn)
        if ($clusters.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No Supervisor/Workload Management cluster is enabled.'; SkipReasonTag = 'Supervisor Service not installed'; Rows = @() }
        }

        $matrix = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $Script:VcfUpgradePrecheckInteropMatrixProductIds['SUPERVISOR']
        $targetServiceVersion = [Version]'9.1'
        $blocksVcenter = $false
        $rows = @($clusters | ForEach-Object {
            $evaluation = Get-VcfUpgradePrecheckSupervisorUpgradePathRow -Matrix $matrix -MinimumServiceVersion $targetServiceVersion -Version ([String]$_.CurrentVersion) -Vcenter912GaTarget:$isVcenter912GaTarget
            $blocksVcenter = $blocksVcenter -or $evaluation.BlocksVcenter
            [PSCustomObject]@{
                SupervisorName = [String]$_.SupervisorName; Zone = [String]$_.Zone
                ClusterName = [String]$_.ClusterName
                InstalledVersion = $evaluation.InstalledVersion; Status = $evaluation.Status; Notes = $evaluation.Notes
            }
        })

        $failedRows = @($rows | Where-Object { $_.Status -eq 'Fail' })
        if ($failedRows.Count -gt 0) {
            $lines = $failedRows | ForEach-Object { "$($_.SupervisorName) / $($_.Zone) ($($_.InstalledVersion)): $($_.Notes)" }
            $outcome = [PSCustomObject]@{ Status = 'Fail'; Detail = ($lines -join "`n"); Rows = $rows; Blocking = $blocksVcenter; BlockedUpgradeSteps = @() }
            if ($blocksVcenter) { $outcome.BlockedUpgradeSteps = @('vCenter upgrade') }
            return $outcome
        }
        if ($targetApplicability -eq 'Unknown') {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Every Supervisor has a path to a 9.1 Supervisor release. The selected vCenter target could not be resolved, so its prerequisites are unverified.'; Rows = $rows }
        }
        if ($isVcenter912GaTarget) {
            return [PSCustomObject]@{ Status = 'Pass'; Detail = 'Every Supervisor meets the Kubernetes 1.33 prerequisite for vCenter 9.1.2.0 build 25946533 and has a path to a 9.1 Supervisor release.'; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'Every Supervisor has a direct upgrade path to a VCF 9.1 Supervisor release.'; Rows = $rows }
    }
}
