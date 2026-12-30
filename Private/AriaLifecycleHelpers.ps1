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
#region AriaLifecycleHelpers
function Get-VcfUpgradePrecheckAriaLifecycleVerdict {
    <#
        .SYNOPSIS
        Evaluates one Aria version against the destination release.
        .DESCRIPTION
        Uses the Interop Matrix verdict first. Networks 9.1 requires an explicit verdict for
        the release pair and reports the minimum compatible source for reference. For other
        destinations and products, fallback behavior depends on the product.
        .PARAMETER Component
        Product display name.
        .PARAMETER DestinationVersion
        Concrete or unresolved destination release.
        .PARAMETER InstalledVersion
        Version reported by the product API.
        .PARAMETER InteropComponent
        Product identifier in the Interop Matrix.
        .PARAMETER TargetFqdn
        Endpoint FQDN for the result row.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Row. UpgradeSteps carries verified
        upgrade instructions for remediation when available.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaLifecycleVerdict -Component 'Aria Operations' -DestinationVersion '9.1.0.0' -InstalledVersion '8.18.0' -InteropComponent 'VROPS' -TargetFqdn 'ops.example.com'
        .NOTES
        Keeps the lifecycle result row schema consistent across Aria products.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InstalledVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InteropComponent,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$TargetFqdn
    )

    $upgradeSteps = $null
    $isAutomationMigration = $InteropComponent -eq 'VRA' -and $DestinationVersion -match '^9\.1\.'
    if ($isAutomationMigration) {
        $source = $null
        $validSource = [Version]::TryParse($InstalledVersion, [Ref]$source)
        if (-not $validSource -or ($source.Major -ne 8 -or $source -lt [Version]'8.18.1')) {
            $reason = "Aria Automation $InstalledVersion cannot upgrade directly to VCF Automation $DestinationVersion."
            if (-not $validSource) {
                $reason = 'VCF Upgrade PreCheck could not verify the installed Aria Automation version. Verify the installed release and rerun the check.'
            } elseif ($source.Major -eq 8 -and (Test-VcfUpgradePrecheckInteropMatrixTwoStepPath -Component VRA -InstalledVersion $InstalledVersion -IntermediateVersion '8.18.1' -DestinationVersion $DestinationVersion)) {
                $upgradeSteps = "Upgrade to Aria Automation 8.18.1 first. Then upgrade to VCF Automation $DestinationVersion."
            } else {
                $reason += ' This upgrade requires Aria Automation 8.18.1 or a later 8.x release. Check the Broadcom Product Interoperability Matrix for a supported path.'
            }
            return [PSCustomObject]@{
                Status = 'Fail'; Detail = $reason; UpgradeSteps = $upgradeSteps
                Row = [PSCustomObject]@{ Component = $Component; Target = $TargetFqdn; InstalledVersion = $InstalledVersion; MinimumDirectUpgradeVersion = '8.18.1'; ReadyforUpgrade = $false; FailureReason = $reason }
            }
        }
    }
    $isNetworksVcf91Upgrade = $InteropComponent -eq 'VRNI' -and ($DestinationVersion -match '^9\.1(?:\.|$)' -or $DestinationVersion -eq 'latest')
    $interopVerdict = $null
    try {
        $interopVerdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $InteropComponent -InstalledVersion $InstalledVersion -DestinationVersion $DestinationVersion -IncludeUnsupported:$isNetworksVcf91Upgrade -ErrorAction Stop
    } catch {
        Write-LogMessage -Type WARNING -Message "Interop Matrix compatibility lookup failed for $Component ($InstalledVersion -> $DestinationVersion): $($_.Exception.Message)"
    }
    $resolvedFloor = Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component $InteropComponent -DestinationVersion $DestinationVersion
    $unverifiedPath = "VCF Upgrade PreCheck could not verify a direct upgrade from $Component $InstalledVersion to $DestinationVersion."
    if ($isAutomationMigration -or ($InteropComponent -eq 'VRA' -and $DestinationVersion -eq 'latest')) {
        $unverifiedPath = "VCF Upgrade PreCheck could not verify a direct upgrade from Aria Automation $InstalledVersion to VCF Automation $DestinationVersion."
    }
    $verifyPath = 'Check the installed and target releases in the Broadcom Product Interoperability Matrix.'
    if ($isNetworksVcf91Upgrade) {
        $isReady = $interopVerdict -eq 'Compatible'
        $status = 'Warning'
        $reason = "$unverifiedPath $verifyPath"
        if ($interopVerdict -eq 'Incompatible') {
            $status = 'Fail'
            $reason = Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component VRNI -InstalledVersion $InstalledVersion -DestinationVersion $DestinationVersion
            if (-not $reason) { $reason = "The direct upgrade from $Component $InstalledVersion to $DestinationVersion is unsupported. $verifyPath" }
        } elseif ($interopVerdict -eq 'NotSupported') {
            $status = 'Fail'
            $reason = "The Broadcom Product Interoperability Matrix shows no direct upgrade path from version $InstalledVersion to $DestinationVersion."
        }
        if ($isReady) {
            $status = 'Pass'
            $reason = "You can upgrade directly from $Component $InstalledVersion to $DestinationVersion. Use Fleet Lifecycle in VCF Operations."
        } elseif ($resolvedFloor -and $resolvedFloor -ne $InstalledVersion) {
            try {
                if (Test-VcfUpgradePrecheckInteropMatrixTwoStepPath -Component VRNI -InstalledVersion $InstalledVersion -IntermediateVersion $resolvedFloor -DestinationVersion $DestinationVersion -ErrorAction Stop) {
                    if (-not $interopVerdict) { $reason = $unverifiedPath }
                    $upgradeSteps = "Upgrade to Aria Operations for Networks $resolvedFloor first. Then use Fleet Lifecycle in VCF Operations to upgrade to $DestinationVersion."
                }
            } catch {
                Write-LogMessage -Type WARNING -Message "Interop Matrix compatibility lookup failed for $Component ($InstalledVersion -> $resolvedFloor -> $DestinationVersion): $($_.Exception.Message)"
            }
        }
        return [PSCustomObject]@{
            Status = $status; Detail = $reason; UpgradeSteps = $upgradeSteps
            Row = [PSCustomObject]@{
                Component = $Component; Target = $TargetFqdn; InstalledVersion = $InstalledVersion
                DestinationVersion = $DestinationVersion
                MinimumDirectUpgradeVersion = if ($resolvedFloor) { $resolvedFloor } else { 'Unknown' }
                ReadyforUpgrade = $isReady; FailureReason = $(if (-not $isReady) { $reason })
            }
        }
    }
    if ($InteropComponent -eq 'VROPS' -and -not $interopVerdict) {
        $reason = "$unverifiedPath $verifyPath"
        $displayFloor = if ($resolvedFloor) { $resolvedFloor } else { 'Unknown' }
        return [PSCustomObject]@{
            Status = 'Fail'; Detail = $reason; UpgradeSteps = $null
            Row = [PSCustomObject]@{ Component = $Component; Target = $TargetFqdn; InstalledVersion = $InstalledVersion; MinimumDirectUpgradeVersion = $displayFloor; ReadyforUpgrade = $false; FailureReason = $reason }
        }
    }

    if (-not $interopVerdict -and -not $resolvedFloor) {
        if ($InteropComponent -eq 'VRA' -and ($DestinationVersion -match '^9\.1\.' -or $DestinationVersion -eq 'latest')) {
            $reason = "$unverifiedPath $verifyPath"
            return [PSCustomObject]@{
                Status = 'Fail'; Detail = $reason; UpgradeSteps = $null
                Row = [PSCustomObject]@{ Component = $Component; Target = $TargetFqdn; InstalledVersion = $InstalledVersion; MinimumDirectUpgradeVersion = 'Unknown'; ReadyforUpgrade = $false; FailureReason = $reason }
            }
        }

        $row = [PSCustomObject]@{
            Component = $Component; Target = $TargetFqdn
            InstalledVersion = $InstalledVersion; MinimumDirectUpgradeVersion = 'N/A'
            ReadyforUpgrade = $true; FailureReason = 'N/A'
        }
        return [PSCustomObject]@{
            Status = 'Pass'
            Detail = "$unverifiedPath $verifyPath"
            Row = $row
            UpgradeSteps = $null
        }
    }

    $minVersionStr = if ($resolvedFloor) { $resolvedFloor } else { $InstalledVersion }
    $rowParameters = @{}
    if ($InteropComponent -eq 'VROPS') { $rowParameters.UpgradeSteps = [Ref]$upgradeSteps }
    $complianceRow = New-VcfUpgradePrecheckBomComplianceRow -Component $Component -Target $TargetFqdn `
        -InstalledVersion $InstalledVersion -MinimumVersion $minVersionStr `
        -InteropComponent $InteropComponent -DestinationVersion $DestinationVersion @rowParameters
    $failureReason = $complianceRow.FailureReason
    if (-not $complianceRow.ReadyforUpgrade -and $complianceRow.VerdictSource -ne 'Interop Matrix') {
        $failureReason = "$unverifiedPath $verifyPath"
        if ($resolvedFloor) {
            $failureReason = "$unverifiedPath The minimum version for the target is $resolvedFloor. $verifyPath"
        }
    }
    $row = [PSCustomObject]@{
        Component                   = $complianceRow.Component
        Target                      = $complianceRow.Target
        InstalledVersion            = $complianceRow.InstalledVersion
        MinimumDirectUpgradeVersion = if ($resolvedFloor) { $resolvedFloor } else { 'N/A' }
        ReadyforUpgrade             = $complianceRow.ReadyforUpgrade
        FailureReason               = $failureReason
    }
    $status = if ($row.ReadyforUpgrade) { 'Pass' } else { 'Fail' }
    $detail = if (-not $row.ReadyforUpgrade) {
        $row.FailureReason
    } elseif ($isAutomationMigration -and $complianceRow.VerdictSource -eq 'Interop Matrix') {
        "Aria Automation $InstalledVersion meets the source version requirement for an upgrade to VCF Automation $DestinationVersion."
    } elseif ($complianceRow.VerdictSource -eq 'Interop Matrix') {
        "You can upgrade directly from $Component $InstalledVersion to $DestinationVersion."
    } else {
        "$Component $InstalledVersion meets the minimum version requirement for $DestinationVersion. $unverifiedPath"
    }
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Row = $row; UpgradeSteps = $upgradeSteps }
}
function Get-VcfUpgradePrecheckAriaUpgradeRemediation {
    <#
        .SYNOPSIS
        Combines Aria upgrade or migration guidance with the check's references.
        .PARAMETER DestinationVersion
        The selected destination release.
        .PARAMETER References
        The result's catalog remediation text and links.
        .PARAMETER UpgradeSteps
        Verified upgrade steps or documented migration instructions, when available.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaUpgradeRemediation -DestinationVersion '9.1.2.0' -References ''
        .OUTPUTS
        [String] The remediation text for the result.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$References,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$UpgradeSteps
    )

    if (-not $UpgradeSteps) {
        $destination = if ($DestinationVersion -eq 'latest') { 'the selected target release' } else { "version $DestinationVersion" }
        $UpgradeSteps = "Check the upgrade matrix for a supported interim upgrade before moving to $destination."
    }
    return "$UpgradeSteps $References".Trim()
}
function Format-VcfUpgradePrecheckAriaUpgradeCriteria {

    <#
        .SYNOPSIS
        Formats the exact source and destination releases used in an Aria upgrade check.
        .PARAMETER Component
        Aria product display name.
        .PARAMETER InteropComponent
        Component identifier in the Broadcom Product Interoperability Matrix.
        .PARAMETER InstalledVersion
        Installed product release used for the matrix lookup.
        .PARAMETER DestinationVersion
        Target product release used for the matrix lookup, or null if unresolved.
        .EXAMPLE
        Format-VcfUpgradePrecheckAriaUpgradeCriteria -Component 'Aria Operations' -InteropComponent VROPS -InstalledVersion '8.18.1' -DestinationVersion '9.1.2.0'
        .OUTPUTS
        [String] Validation criteria for a known release pair, or null if a release is unavailable.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateSet('VRA', 'VROPS', 'VRLI', 'VRNI')] [String]$InteropComponent,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$InstalledVersion,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$DestinationVersion
    )

    $installedRelease = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $InstalledVersion
    $destinationRelease = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $DestinationVersion
    if (-not $installedRelease -or -not $destinationRelease) { return $null }

    $vcfComponent = switch ($InteropComponent) {
        'VRA' { 'VCF Automation' }
        'VROPS' { 'VCF Operations' }
        'VRLI' { 'VCF Operations for Logs' }
        'VRNI' { 'VCF Operations for Networks' }
    }
    $sourceProduct = if ($installedRelease.Major -ge 9) { $vcfComponent } else { $Component }
    $destinationProduct = if ($destinationRelease.Major -ge 9) { $vcfComponent } else { $Component }
    return "Checks whether the Broadcom Product Interoperability Matrix lists a direct upgrade from $sourceProduct $InstalledVersion to $destinationProduct $DestinationVersion."
}
function Invoke-VcfUpgradePrecheckAriaLifecycleStatus {
    <#
        .SYNOPSIS
        Reports lifecycle readiness for each Aria product target.
        .DESCRIPTION
        Queries each target's installed version, evaluates its Interop Matrix upgrade path, and
        emits one VcfUpgradePrecheck.Result per target. Product version lookup is supplied by the caller.
        .PARAMETER CheckId
        Catalog check ID.
        .PARAMETER Component
        Product display name.
        .PARAMETER DisplayName
        Optional friendly result name.
        .PARAMETER InteropComponent
        Product identifier in the Interop Matrix.
        .PARAMETER Targets
        Connected product targets.
        .PARAMETER VcfDestinationRelease
        Requested destination release or family.
        .PARAMETER VersionQuery
        Product-specific script block that accepts a target and returns its installed version.
        .OUTPUTS
        [Object[]] of VcfUpgradePrecheck.Result objects.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaLifecycleStatus -CheckId 'aria_ops_lifecycle_status' -Component 'Aria Operations' -DisplayName '' -InteropComponent 'VROPS' -Targets @() -VcfDestinationRelease 'latest' -VersionQuery { param($Target) Get-VcfUpgradePrecheckAriaOpsVersion -Connection $Target.Connection }
        .NOTES
        Connection failures on one target do not prevent checks of other targets.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InteropComponent,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Targets,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease,
        [Parameter(Mandatory = $true)] [ScriptBlock]$VersionQuery
    )

    $startedAt = Get-Date
    if ($Targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$Component is not deployed in this environment." -SkipReasonTag "$Component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $isDestinationReleaseFamily = ($VcfDestinationRelease -eq 'latest') -or ($VcfDestinationRelease -match '^\d+\.\d+\.\d+$')
    $destinationVersion = $VcfDestinationRelease
    $resolvedRelease = $destinationVersion
    if ($isDestinationReleaseFamily) {
        $resolvedRelease = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component $InteropComponent -Family $VcfDestinationRelease
        if ($resolvedRelease) { $destinationVersion = $resolvedRelease }
    }

    $isAriaOps910Target = $InteropComponent -eq 'VROPS' -and $VcfDestinationRelease -match '^9\.1\.0(?:\.\d+)?$'
    $results = foreach ($target in $Targets) {
        $resultDisplayName = if ($Targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
                -TargetComponent $target.Fqdn -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $Component
            continue
        }

        try {
            $installedVersion = & $VersionQuery $target
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "Failed to query $Component for its version: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $Component
            continue
        }

        $verdict = Get-VcfUpgradePrecheckAriaLifecycleVerdict -Component $Component -DestinationVersion $destinationVersion `
            -InstalledVersion $installedVersion -InteropComponent $InteropComponent -TargetFqdn $target.Fqdn
        $criteriaParameters = @{}
        $validationCriteria = Format-VcfUpgradePrecheckAriaUpgradeCriteria -Component $Component -InteropComponent $InteropComponent `
            -InstalledVersion $installedVersion -DestinationVersion $resolvedRelease
        if ($validationCriteria) { $criteriaParameters.ValidationCriteria = $validationCriteria }
        $result = New-VcfUpgradePrecheckResult @criteriaParameters -CheckId $CheckId -Status $verdict.Status `
            -TargetComponent $target.Fqdn -Detail $verdict.Detail -Rows @($verdict.Row) `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $Component
        if ($verdict.Status -in @('Fail', 'Warning')) {
            $references = $result.Remediation
            if ($isAriaOps910Target -and $installedVersion -eq '8.18.7') {
                $references = "$references `u{00B7} [8.18.7 upgrade path](https://knowledge.broadcom.com/external/article/455088)"
            }
            $result.Remediation = Get-VcfUpgradePrecheckAriaUpgradeRemediation -DestinationVersion $destinationVersion `
                -UpgradeSteps $verdict.UpgradeSteps -References $references
        }
        $result
    }
    return @($results)
}
#endregion
