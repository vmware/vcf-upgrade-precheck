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
#region Workload Kubernetes release compatibility
function Get-VcfUpgradePrecheckVkrSupervisorTarget {

    <#
        .SYNOPSIS
        Returns direct Supervisor targets in the selected VCF 9.1 release.
        .DESCRIPTION
        Retains each applicable exact build when the selected release has multiple Supervisor builds.
        .PARAMETER CurrentVersion
        Current Supervisor version reported by vCenter.
        .PARAMETER Destination
        Selected VCF 9.1 release or latest.
        .PARAMETER Matrix
        Supervisor upgrade-path snapshot.
        .EXAMPLE
        Get-VcfUpgradePrecheckVkrSupervisorTarget -CurrentVersion $current -Destination '9.1.0' -Matrix $matrix
        .NOTES
        An already installed target build can be assessed without an upgrade edge.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$CurrentVersion,
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [PSObject]$Matrix
    )

    $current = ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion -Version $CurrentVersion
    if (!$current) { return }
    $target = $Destination
    if ($target -eq 'latest') {
        $target = $Matrix.upgradeProducts.version | ForEach-Object {
            if ($_ -match '-vsc(9\.1\.\d+)(?:\.\d+)?$') { [Version]$Matches[1] }
        } | Sort-Object -Descending | Select-Object -First 1
        if (!$target) { return }
    }
    $pattern = '-vsc' + [Regex]::Escape([String]$target) + '(?:\.|$)'
    $source = $Matrix.upgradeProducts | Where-Object version -CEQ $current
    $candidates = @(
        if ($current -match $pattern) { $current }
        $source.releases | Where-Object { $_.version -match $pattern -and [String]$_.status -match '^[13]$' } |
            Select-Object -ExpandProperty version
    )
    return [String[]]@($candidates | Select-Object -Unique)
}
function Get-VcfUpgradePrecheckGuestClusterCompatibilityRow {

    <#
        .SYNOPSIS
        Interprets vCenter's saved guest-cluster compatibility condition.
        .DESCRIPTION
        Requires a unique saved precheck for the exact target Supervisor build and uses the guest-cluster condition independently of the other prechecks.
        .PARAMETER Prechecks
        Saved Supervisor upgrade precheck results from vCenter.
        .PARAMETER ReachableBuildCount
        Number of alternatives when the intended build is ambiguous.
        .PARAMETER ReadFailure
        Sanitized message if the PowerCLI read failed.
        .PARAMETER Supervisor
        Supervisor display name or identifier.
        .PARAMETER Target
        Target Supervisor build.
        .PARAMETER TargetSelection
        Whether this build is selected, an alternative, or unresolved.
        .EXAMPLE
        Get-VcfUpgradePrecheckGuestClusterCompatibilityRow -Prechecks $result.PrecheckResults -Supervisor $id -Target $build
        .NOTES
        Missing, ambiguous, or incomplete evidence warns. PowerCLI read failures report Error.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$Prechecks,
        [Parameter(Mandatory = $false)] [ValidateRange(0, [Int]::MaxValue)] [Int]$ReachableBuildCount = 0,
        [Parameter(Mandatory = $false)] [String]$ReadFailure = '',
        [Parameter(Mandatory = $true)] [String]$Supervisor,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Target,
        [Parameter(Mandatory = $false)] [ValidateSet('Selected', 'Alternative', 'Unresolved')] [String]$TargetSelection = 'Selected'
    )

    $row = [PSCustomObject]@{
        Supervisor = $Supervisor
        TargetSupervisor = $Target
        TargetSelection = $TargetSelection
        SavedVerdict = 'Unverified'
        Status = 'Warning'
        Notes = 'Unverified. vCenter has no saved precheck for this exact Supervisor target.'
    }
    if ($ReadFailure) { $row.Status = 'Error' }
    if ($ReachableBuildCount -gt 1) {
        $row.Notes = "Unverified. $ReachableBuildCount Supervisor builds are reachable and the intended build is unresolved."
        if ($ReadFailure) { $row.Notes += " PowerCLI could not read saved Supervisor prechecks. $ReadFailure" }
        return $row
    }
    if ($ReadFailure) {
        $row.Notes = "Unverified. PowerCLI could not read saved Supervisor prechecks. $ReadFailure"
        return $row
    }
    if ($TargetSelection -eq 'Unresolved' -or !$Target) {
        $row.Notes = 'Unverified. No supported Supervisor build could be resolved for the requested destination or build.'
        return $row
    }

    $matching = @($Prechecks | Where-Object {
        (ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion -Version ([String]$_.TargetVersion)) -ceq $Target
    })
    if (!$matching.Count) {
        if ($TargetSelection -eq 'Selected') {
            $row.Notes += ' Once this build appears on the Supervisor Updates tab in vSphere Client, run its upgrade precheck. After it completes, rerun Workload Kubernetes Release Compatibility.'
        }
        return $row
    }
    if ($matching.Count -gt 1) {
        $row.Notes = 'Unverified. vCenter returned multiple saved prechecks for this exact Supervisor target.'
        return $row
    }

    $conditions = @($matching[0].Conditions | Where-Object Type -CEQ 'GuestClustersCompatibilityChecked')
    if ($matching[0].Status -in 'RUNNING', 'UNKNOWN' -or $conditions.Count -ne 1) {
        $row.Notes = 'Unverified. The saved precheck has no unique completed guest-cluster compatibility condition.'
        return $row
    }

    $condition = $conditions[0]
    $row.Notes = 'Saved vCenter guest-cluster verdict. Present workload inventory and any changes since the precheck are unverified.'
    if ($condition.Status -eq 'TRUE') {
        $row.SavedVerdict = 'Pass'
    } elseif ($condition.Status -eq 'FALSE' -and $condition.Severity -in 'ERROR', 'WARNING') {
        $row.SavedVerdict = 'Fail'
        if ($condition.Severity -eq 'WARNING') { $row.SavedVerdict = 'Warning' }
        $row.Status = $row.SavedVerdict
    } else {
        $row.Notes = 'Unverified. The saved guest-cluster condition has no conclusive verdict.'
        return $row
    }
    if ($condition.LastTransitionTime) { $row.Notes += " Last condition transition: $($condition.LastTransitionTime)." }
    $message = ($condition.Messages.DefaultMessage | Where-Object { $_ }) -join ' '
    if ($message) { $row.Notes += ' ' + (Protect-VcfUpgradePrecheckLogMessage -Message $message) }
    return $row
}
function Get-VcfUpgradePrecheckSupervisorVkrCompatibilityOutcome {

    <#
        .SYNOPSIS
        Evaluates workload Kubernetes compatibility on one vCenter.
        .DESCRIPTION
        Checks for VKS and reads the recorded workload compatibility condition for each direct target build.
        .PARAMETER Server
        Connected vCenter FQDN.
        .PARAMETER Destination
        Selected VCF destination release.
        .PARAMETER SupervisorTargetBuild
        Optional exact Supervisor upgrade build to evaluate.
        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorVkrCompatibilityOutcome -Server 'vc.example.com' -Destination '9.1.0'
        .NOTES
        Workload verdicts use saved vCenter guest-cluster compatibility conditions for the exact target.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [String]$SupervisorTargetBuild = ''
    )

    if ($Destination -ne 'latest' -and $Destination -notmatch '^9\.1(?:\.\d+){0,2}$') {
        return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'This compatibility check applies to VCF 9.1 destinations.'; Rows = @() }
    }
    $topology = @(Get-VcfUpgradePrecheckSupervisorTopologySoftware -Server $Server | Group-Object -Property Supervisor)
    if (!$topology.Count) { return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No Supervisor is enabled.'; Rows = @() } }

    $upgradeMatrix = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $Script:VcfUpgradePrecheckInteropMatrixProductIds['SUPERVISOR']
    $vksId = 'tkg.vsphere.vmware.com'
    $missingPrecheckPattern = '"id"\s*:\s*"vcenter\.wcp\.supervisor\.upgrade\.prechecks\.notFound"'
    $hasAmbiguousTarget = $false
    $rows = @(foreach ($supervisor in $topology) {
        $id = $supervisor.Name
        $label = [String]$supervisor.Group[0].SupervisorName
        if (!$label) { $label = $id }
        try {
            $inventory = Invoke-VcenterNamespaceManagementSupervisorsSupervisorServicesList -Server $Server -Supervisor $id -ErrorAction Stop
            if ($null -eq $inventory -or $null -eq $inventory.SupervisorServices) {
                throw [IO.InvalidDataException]::new('vCenter did not return the installed service list.')
            }
        } catch {
            $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
            [PSCustomObject]@{ Supervisor = $label; TargetSupervisor = ''; TargetSelection = 'Unresolved'; SavedVerdict = 'Unverified'; Status = 'Error'; Notes = "Unverified. PowerCLI could not read VKS inventory. $message" }
            continue
        }
        $vks = @($inventory.SupervisorServices | Where-Object {
            $_.SupervisorService -ceq $vksId -and ($_.CurrentVersion -or $_.ConfigStatus -eq 'CONFIGURED')
        })
        if (!$vks.Count) { continue }

        $current = @($supervisor.Group.CurrentVersion | ForEach-Object { ConvertTo-VcfUpgradePrecheckSupervisorBuildVersion -Version ([String]$_) } | Select-Object -Unique)
        $targets = @()
        if ($upgradeMatrix -and $current.Count -eq 1) {
            $targets = @(Get-VcfUpgradePrecheckVkrSupervisorTarget -CurrentVersion $current[0] -Destination $Destination -Matrix $upgradeMatrix)
        }
        $selectedTarget = ''
        if ($SupervisorTargetBuild -and $SupervisorTargetBuild -cin $targets) { $selectedTarget = $SupervisorTargetBuild }
        if (!$SupervisorTargetBuild -and $targets.Count -eq 1) { $selectedTarget = $targets[0] }
        $savedPrechecks = @()
        $readFailure = ''
        if ($targets.Count) {
            try {
                $precheckResult = Invoke-GetSupervisorSoftwarePrechecks -Server $Server -Supervisor $id -ErrorAction Stop
                $savedPrechecks = @($precheckResult.PrecheckResults | Where-Object TargetVersion)
            } catch {
                if ($_.Exception.Message -cnotmatch $missingPrecheckPattern) {
                    $readFailure = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
                }
            }
        }
        if (!$selectedTarget) {
            $rowParameters = @{ Prechecks = @(); Supervisor = $label; Target = $SupervisorTargetBuild; TargetSelection = 'Unresolved'; ReadFailure = $readFailure }
            if (!$SupervisorTargetBuild -and $targets.Count -gt 1) {
                $hasAmbiguousTarget = $true
                $rowParameters.ReachableBuildCount = $targets.Count
            }
            Get-VcfUpgradePrecheckGuestClusterCompatibilityRow @rowParameters
        }
        foreach ($target in $targets) {
            $selection = 'Alternative'
            if ($target -ceq $selectedTarget) { $selection = 'Selected' }
            $parameters = @{ Prechecks = $savedPrechecks; Supervisor = $label; Target = $target; ReadFailure = $readFailure; TargetSelection = $selection }
            Get-VcfUpgradePrecheckGuestClusterCompatibilityRow @parameters
        }
    })

    if (!$rows.Count) { return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No enabled Supervisor has VKS installed.'; Rows = @() } }
    $authoritative = @($rows | Where-Object TargetSelection -NE 'Alternative')
    $status = 'Warning'
    if ($authoritative.Status -contains 'Error') { $status = 'Error' }
    if ($authoritative.Status -contains 'Fail') { $status = 'Fail' }
    $detail = "Checked for saved workload Kubernetes compatibility results for VCF destination '$Destination'."
    if ($hasAmbiguousTarget) {
        $detail = 'Workload Kubernetes compatibility is unverified where multiple Supervisor builds are reachable. Confirm the intended build in vCenter and run its Supervisor upgrade precheck.'
    }
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
}
function Test-VcfVcenterVkrCompatibility {

    <#
        .SYNOPSIS
        Checks installed workload Kubernetes releases against VCF 9.1 Supervisor builds.
        .DESCRIPTION
        Reads saved guest-cluster compatibility verdicts through PowerCLI for each vCenter.
        .PARAMETER Context
        VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER VcfDestinationRelease
        Selected target VCF release.
        .PARAMETER SupervisorTargetBuild
        Optional exact Supervisor build label as published in the Broadcom Product Interoperability Matrix. Other reachable builds are reported as alternatives.
        .EXAMPLE
        Test-VcfVcenterVkrCompatibility -Context $context -VcfDestinationRelease '9.1.0' -SupervisorTargetBuild 'v1.32.9+vmware.2-fips-vsc9.1.0.0100'
        .NOTES
        Reads saved vCenter evidence without starting an upgrade precheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidatePattern('^(?:v\d+\.\d+\.\d+\+vmware\.\d+(?:-fips(?:\.\d+)?)?-vsc9\.1\.\d+(?:\.\d+)?|)$')] [String]$SupervisorTargetBuild = '',
        [Parameter(Mandatory = $false)] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_vkr_compatibility' -Area 'vCenter' -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckSupervisorVkrCompatibilityOutcome -Server $VCenterFqdn -Destination $VcfDestinationRelease -SupervisorTargetBuild $SupervisorTargetBuild
    }
}
#endregion
