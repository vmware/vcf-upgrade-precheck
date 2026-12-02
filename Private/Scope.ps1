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
#region Scope
#
# Decides which whole areas (NSX, SDDC Manager, Aria Suite, ...) were out of scope for a run, so
# the report can say so instead of showing a component with zero checks. An area is out of scope
# only when every check in it was ruled out; a partly covered area keeps its per-check results.

function Get-VcfUpgradePrecheckScopeOutcome {

    <#
        .SYNOPSIS
        Classifies what happened to one check relative to the run's scope.

        .DESCRIPTION
        Returns 'mode' or 'endpoint' when the catalog ruled the check out, 'domain' when every
        result it produced was dropped by the selected-domain filter, 'absent' when an Aria Suite
        check skipped only because the product is not deployed, and 'ran' otherwise.

        .PARAMETER Check
        A check object from Resolve-VcfUpgradePrecheckCheckList.

        .PARAMETER Applicability
        The result of Get-VcfUpgradePrecheckNotApplicability for the check, or $null when it applies.

        .PARAMETER AllResult
        Every result the check produced before the selected-domain filter.

        .PARAMETER KeptResult
        The results that survived the selected-domain filter.

        .OUTPUTS
        [String] one of 'mode', 'endpoint', 'domain', 'absent', 'ran'.

        .EXAMPLE
        Get-VcfUpgradePrecheckScopeOutcome -Check $check -Applicability $null -AllResult $all -KeptResult $kept
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Check,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Applicability,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$AllResult = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$KeptResult = @()
    )

    if ($Applicability) {
        return $Applicability.Kind
    }

    if (@($AllResult).Count -gt 0 -and @($KeptResult).Count -eq 0) {
        return 'domain'
    }

    if ($Check.Area -eq 'Aria Suite' -and @($KeptResult).Count -gt 0) {
        $notDeployedCount = @($KeptResult | Where-Object { $_.Status -eq 'Skipped' -and $_.SkipReasonTag -match 'not deployed$' }).Count
        if ($notDeployedCount -eq @($KeptResult).Count) {
            return 'absent'
        }
    }

    return 'ran'
}
function Get-VcfUpgradePrecheckScopeExclusionText {

    <#
        .SYNOPSIS
        Builds the reason code, message and fix hint shown for an out-of-scope area.

        .PARAMETER Area
        The catalog area name (e.g. 'NSX').

        .PARAMETER Outcome
        'mode', 'endpoint', 'domain' or 'absent' (see Get-VcfUpgradePrecheckScopeOutcome).

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere').

        .OUTPUTS
        [PSCustomObject] with ReasonCode, Reason and Hint (Hint is empty when the user has no action to take).

        .EXAMPLE
        Get-VcfUpgradePrecheckScopeExclusionText -Area 'NSX' -Outcome 'domain' -EnvironmentType 'VCF5'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Area,
        [Parameter(Mandatory = $true)] [ValidateSet('mode', 'endpoint', 'domain', 'absent')] [String]$Outcome,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType
    )

    $isVSphere = $EnvironmentType -eq 'vSphere'
    $managementOnlyAreas = @('NSX', 'SDDC Manager', 'Aria Suite')
    $ariaMissingText = @{
        ReasonCode = 'not_configured'
        Reason     = 'No Aria endpoints configured'
        Hint       = 'Add an Aria Operations, Aria Operations for Logs or Aria Automation integration to run Aria Suite checks. Aria Suite Lifecycle checks need SDDC Manager.'
    }
    $text = switch ($Outcome) {
        'mode' {
            if ($isVSphere -and $Area -eq 'Aria Suite') {
                $ariaMissingText
            } elseif ($isVSphere -and $Area -eq 'SDDC Manager') {
                @{ ReasonCode = 'not_applicable_mode'; Reason = 'No SDDC Manager in vSphere mode'; Hint = '' }
            } else {
                @{ ReasonCode = 'not_applicable_mode'; Reason = "Not used in $EnvironmentType mode"; Hint = '' }
            }
        }
        'domain' {
            $coverage = if ($Area -in $managementOnlyAreas) { 'the management domain' } else { 'the domain(s) these checks cover' }
            @{
                ReasonCode = 'not_applicable_scope'
                Reason     = 'None of these checks apply to the selected domain(s)'
                Hint       = "Include $coverage to run $Area checks."
            }
        }
        'endpoint' {
            if ($Area -eq 'NSX') {
                @{ ReasonCode = 'not_configured'; Reason = 'No NSX Manager configured'; Hint = 'Add an NSX Manager to the environment to run NSX checks.' }
            } else {
                @{ ReasonCode = 'not_configured'; Reason = "No $Area endpoint configured"; Hint = "Add the missing endpoint to the environment to run $Area checks." }
            }
        }
        'absent' {
            if ($isVSphere) {
                $ariaMissingText
            } else {
                @{ ReasonCode = 'component_absent'; Reason = 'No Aria Suite Lifecycle or Aria endpoints found'; Hint = '' }
            }
        }
    }

    return [PSCustomObject]$text
}
function Get-VcfUpgradePrecheckScopeExclusion {

    <#
        .SYNOPSIS
        Lists the areas that were wholly out of scope for a run.

        .DESCRIPTION
        Groups the per-check scope observations by area and reports an area only when none of its
        checks ran. When an area's checks were ruled out for different reasons, the most
        fundamental one wins (mode, then endpoint, then domain, then absent).

        .PARAMETER Observation
        Objects with Area and Outcome properties, one per check (Get-VcfUpgradePrecheckScopeOutcome).

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere').

        .OUTPUTS
        [PSCustomObject[]] with area, reasonCode, reason, hint and checkCount.

        .EXAMPLE
        Get-VcfUpgradePrecheckScopeExclusion -Observation $observations -EnvironmentType 'vSphere'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Observation,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType
    )

    $priority = @('mode', 'endpoint', 'domain', 'absent')
    $exclusions = [System.Collections.Generic.List[Object]]::new()
    foreach ($group in @($Observation) | Group-Object -Property Area) {
        $outcomes = @($group.Group | ForEach-Object { $_.Outcome })
        if ('ran' -in $outcomes) {
            continue
        }

        $outcome = $priority | Where-Object { $_ -in $outcomes } | Select-Object -First 1
        $text = Get-VcfUpgradePrecheckScopeExclusionText -Area $group.Name -Outcome $outcome -EnvironmentType $EnvironmentType
        $exclusions.Add([PSCustomObject][Ordered]@{
            area       = $group.Name
            reasonCode = $text.ReasonCode
            reason     = $text.Reason
            hint       = $text.Hint
            checkCount = $group.Count
        })
    }

    return $exclusions.ToArray()
}
function Get-VcfUpgradePrecheckPreRunScopeObservation {

    <#
        .SYNOPSIS
        Classifies, before any check runs, the checks the run already knows it will not execute.

        .DESCRIPTION
        A check is ruled out up front when the catalog's applicability fields exclude it ('mode' or
        'endpoint'), or when the run is vSphere mode with no Aria endpoint configured ('absent'),
        since vSphere mode has no Aria Suite Lifecycle to discover one from. All other
        checks are left for the run to decide.

        .PARAMETER Check
        Check objects from Resolve-VcfUpgradePrecheckCheckList.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere').

        .PARAMETER AvailableEndpointRole
        Endpoint roles the environment carries (Get-VcfUpgradePrecheckAvailableEndpointRole).

        .PARAMETER HasAriaEndpoint
        Whether any Aria Operations, Aria Operations for Logs or Aria Automation endpoint is configured.

        .OUTPUTS
        [PSCustomObject[]] with CheckId, Area and Outcome, one per check that will not run.

        .EXAMPLE
        Get-VcfUpgradePrecheckPreRunScopeObservation -Check $checks -EnvironmentType 'vSphere' -HasAriaEndpoint:$false
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Check,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$AvailableEndpointRole = @(),
        [Parameter(Mandatory = $false)] [Switch]$HasAriaEndpoint
    )

    $observations = [System.Collections.Generic.List[Object]]::new()
    foreach ($item in $Check) {
        $applicability = Get-VcfUpgradePrecheckNotApplicability -Check $item -EnvironmentType $EnvironmentType -AvailableEndpointRole $AvailableEndpointRole
        $outcome = if ($applicability) {
            $applicability.Kind
        } elseif ($EnvironmentType -eq 'vSphere' -and $item.Area -eq 'Aria Suite' -and -not $HasAriaEndpoint.IsPresent) {
            'absent'
        } else {
            $null
        }
        if ($outcome) {
            $observations.Add([PSCustomObject]@{ CheckId = $item.Id; Area = $item.Area; Outcome = $outcome })
        }
    }

    return $observations.ToArray()
}
function Get-VcfUpgradePrecheckUnselectedModeExclusion {

    <#
        .SYNOPSIS
        Lists areas the environment type rules out entirely that have no selected check to report them.

        .DESCRIPTION
        A run that selects explicit check IDs never sees an area whose catalog checks are all
        unsupported for the environment type (VCF Management Services in VCF5 or vSphere mode),
        so the report would show that component with a bare zero. This evaluates the whole
        catalog and returns an exclusion for each such area with no selected check. checkCount is
        0 because none of the area's checks were selected to run.

        .PARAMETER CatalogCheck
        Every check in the catalog (Resolve-VcfUpgradePrecheckCheckList with no CheckId).

        .PARAMETER SelectedCheck
        The checks selected for this run.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere').

        .PARAMETER AvailableEndpointRole
        Endpoint roles the environment carries (Get-VcfUpgradePrecheckAvailableEndpointRole).

        .OUTPUTS
        [PSCustomObject[]] with area, reasonCode, reason, hint and checkCount.

        .EXAMPLE
        Get-VcfUpgradePrecheckUnselectedModeExclusion -CatalogCheck $catalog -SelectedCheck $checks -EnvironmentType 'VCF5'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$CatalogCheck,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$SelectedCheck,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$AvailableEndpointRole = @()
    )

    $selectedAreas = @($SelectedCheck | ForEach-Object { $_.Area })
    $observations = [System.Collections.Generic.List[Object]]::new()
    foreach ($item in $CatalogCheck | Where-Object { $_.Area -notin $selectedAreas }) {
        $applicability = Get-VcfUpgradePrecheckNotApplicability -Check $item -EnvironmentType $EnvironmentType -AvailableEndpointRole $AvailableEndpointRole
        $outcome = if ($applicability -and $applicability.Kind -eq 'mode') { 'mode' } else { 'ran' }
        $observations.Add([PSCustomObject]@{ Area = $item.Area; Outcome = $outcome })
    }

    $exclusions = @(Get-VcfUpgradePrecheckScopeExclusion -Observation $observations.ToArray() -EnvironmentType $EnvironmentType)
    foreach ($exclusion in $exclusions) {
        $exclusion.checkCount = 0
    }

    return [PSObject[]]$exclusions
}
#endregion Scope
