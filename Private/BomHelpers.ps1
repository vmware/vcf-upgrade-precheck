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
#region BomHelpers
$Script:VcfUpgradePrecheckDefaultDestinationRelease = 'latest'

function ConvertTo-VcfUpgradePrecheckReleaseBom {
    <#
        .SYNOPSIS
        Indexes component versions from one unambiguous release record.
        .PARAMETER Release
        Release records returned for the requested version or domain.
        .OUTPUTS
        [Hashtable] Component versions, or null if no release was returned.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ([Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Release)

    $releases = @($Release | Where-Object { $null -ne $_ })
    if ($releases.Count -eq 0) { return $null }
    if ($releases.Count -ne 1) { throw [IO.InvalidDataException]::new('The BOM release is ambiguous.') }
    $bom = @{}
    foreach ($entry in $releases[0].Bom) {
        $name = [String]$entry.Name
        if ([String]::IsNullOrWhiteSpace($name)) { continue }
        if ($bom.ContainsKey($name) -and $bom[$name] -cne $entry.Version) {
            throw [IO.InvalidDataException]::new("The BOM lists conflicting versions for '$name'.")
        }
        $bom[$name] = $entry.Version
    }
    return $bom
}
function Get-VcfUpgradePrecheckReleaseBom {

    <#
        .SYNOPSIS
        Looks up the officially published BOM (component name -> expected version) for a VCF
        release.

        .DESCRIPTION
        Wraps Invoke-VcfGetReleases -VersionEq <Version> to retrieve the published release BOM.
        The returned Release object's .Bom property contains a list of ProductVersion objects.
        (Name/Version pairs) covering the LCM-managed BOM stack (SDDC Manager, vCenter, ESXi, NSX-T)
        vRealize/Aria components (vRSLCM, vRA, vRLI, vROPS) are excluded from this comparison.

        .PARAMETER Version
        The semantic version to look up, e.g. '5.2.2.0' (without the build-number suffix).

        .OUTPUTS
        [Hashtable] component name -> expected version string, or $null if SDDC Manager's release
        catalog has no entry for that version (e.g. a very new or unpublished build).
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Version
    )

    $releases = @((Invoke-VcfGetReleases -VersionEq $Version -ErrorAction Stop).Elements)
    return ConvertTo-VcfUpgradePrecheckReleaseBom -Release $releases
}
function Test-VcfUpgradePrecheckBomVersionMatch {

    <#
        .SYNOPSIS
        Compares an actual component version against a BOM-declared expected version

        .DESCRIPTION
        Tries an exact (trimmed, case-insensitive) match first; falls back to comparing just the
        build-number suffix—the trailing run of digits at the end of the string, regardless of
        what character (if any) precedes it. This distinguishes a validated BOM combination from
        out-of-band/async patches while remaining tolerant of minor "marketing version" formatting
        differences between live component reports and BOM entries.

        Extracts the build suffix via regex rather than splitting on specific separator characters,
        ensuring compatibility across varying component version string formats (e.g., period-separated
        build numbers in NSX Manager versus hyphenated versions).

        .OUTPUTS
        [Boolean]
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Actual,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Expected
    )

    if ([String]::IsNullOrWhiteSpace($Actual) -or [String]::IsNullOrWhiteSpace($Expected)) {
        return $false
    }

    $actualTrim = $Actual.Trim()
    $expectedTrim = $Expected.Trim()
    if ($actualTrim.Equals($expectedTrim, [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }

    $actualBuild = [Regex]::Match($actualTrim, '(\d+)$').Value
    $expectedBuild = [Regex]::Match($expectedTrim, '(\d+)$').Value
    if (-not [String]::IsNullOrEmpty($actualBuild) -and -not [String]::IsNullOrEmpty($expectedBuild)) {
        return $actualBuild -eq $expectedBuild
    }

    return $false
}
function New-VcfUpgradePrecheckBomComplianceRow {

    <#
        .SYNOPSIS
        Parses one component's installed version against its minimum threshold and builds its
        component Rows entry.

        .DESCRIPTION
        Shared by every component type the BOM-based lifecycle checks evaluate (SDDC Manager, vCenter, ESX
        Host, NSX Manager, NSX Edge Cluster) so the parse-compare-build sequence lives in exactly
        one place instead of being repeated per component.

        .PARAMETER Domain
        Domain name to stamp on the row (returns 'N/A' if not specified).

        .PARAMETER Component
        Human-readable component label, e.g. 'SDDC Manager', 'ESX Host'.

        .PARAMETER Target
        The specific target this row describes (an FQDN, or a summary string for a cluster-wide
        row such as "Cluster [m01-cl01]: All 4 hosts have the same version" - the cluster
        name is folded into Target by the caller rather than carried as its own row property, to
        save a column in an already-wide report).

        .PARAMETER InstalledVersion
        Raw version string as reported by the component. May be $null/empty if the component
        never reported one - ConvertTo-VcfUpgradePrecheckSimpleVersion treats that as non-compliant.

        .PARAMETER MinimumVersion
        Minimum required version string from the caller's threshold map - either a
        fallback floor (e.g. '8.0.3') or a live BOM entry that may carry a build suffix (e.g.
        '9.0.0.0-24755230'); parsed the same way as InstalledVersion before comparing. Only used
        as a fallback when InteropComponent/DestinationVersion don't produce a real verdict.

        .PARAMETER InteropComponent
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', or
        'VIDM' - when supplied along with DestinationVersion,
        the row's Compliant status is primarily decided by Broadcom's public Interop Matrix's own
        real per-version-pair upgrade-path status (Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict)
        rather than a floor comparison, since a floor only approximates compatibility and misses
        real exceptions (e.g. a release-date-based one - see this function's own .NOTES). Falls
        back to the MinimumVersion floor comparison when the shipped Interop Matrix snapshot has
        no resolvable verdict for this exact pair (unresolvable row, or pair not listed) - that
        fallback is a best-effort estimate, not a confirmed verdict, since the shipped snapshot
        (Data/Interoperability/*.json) is refreshed manually and can lag behind a newly-published
        release; the caller uses VerdictSource to avoid blocking an upgrade on an unconfirmed
        floor miss the way it would on a real Interop Matrix Incompatible result.

        .PARAMETER DestinationVersion
        The destination VCF release version (e.g. '9.1.0.0'), required alongside
        InteropComponent for the shipped Interop Matrix snapshot lookup.

        .PARAMETER UpgradeSteps
        Optional reference that receives verified Aria Operations upgrade instructions separately.

        .OUTPUTS
        [PSObject] one Rows entry: Domain, Component, Target, InstalledVersion, MinimumVersion,
        ReadyforUpgrade, VerdictSource ('Interop Matrix' when a real per-pair verdict was found,
        'Minimum Version Floor' when both releases could be compared, or 'Unresolved upgrade path'
        when there was no verdict and either release could not be compared). FailureReason describes
        the failed comparison or unavailable evidence and is 'N/A' when ReadyforUpgrade is true.
        When VerdictSource is 'Interop Matrix', MinimumVersion is recomputed on the fly via
        Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion (the lowest source version the shipped
        snapshot marks Compatible for DestinationVersion) rather than echoing back the
        passed-in floor, which played no part in the verdict. Falls back to
        'N/A (Interop Matrix per-pair verdict)' only if that lookup itself returns nothing.


        .NOTES
        CONFIRMED live, 2026-08-18: ESX build 25595708 ("8.0U3k") reports Incompatible against VCF
        ESX release 9.1.0.0100 via the Interop Matrix (a release-date-based exception - 8.0U3k's
        own release date is later than 9.1.0.0100's), while a floor comparison alone would have
        called it compliant (8.0.3 >= 8.0.3 floor, or even against a 9.x floor if this were a
        newer ESX build). This is why InteropComponent/DestinationVersion take priority over
        MinimumVersion whenever a real verdict is available.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds and returns a PSCustomObject Rows entry - no system state is changed despite the New- verb.')]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$Domain = 'N/A',
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Target,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$InstalledVersion,
        [Parameter(Mandatory = $true)] [String]$MinimumVersion,
        [Parameter(Mandatory = $false)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM')] [String]$InteropComponent,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DestinationVersion,
        [Parameter(Mandatory = $false)] [Ref]$UpgradeSteps
    )

    if ([String]::IsNullOrWhiteSpace($Domain)) {
        $Domain = 'N/A'
    }

    $checkedAgainst = 'Minimum Version Floor'
    $isCompliant = $null

    $askedInteropMatrix = $InteropComponent -and -not [String]::IsNullOrWhiteSpace($DestinationVersion) -and -not [String]::IsNullOrWhiteSpace($InstalledVersion)
    if ($askedInteropMatrix) {
        $verdict = $null
        try {
            $verdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $InteropComponent -InstalledVersion $InstalledVersion -DestinationVersion $DestinationVersion -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Interop Matrix compatibility lookup failed for $Component ($InstalledVersion -> $DestinationVersion): $($_.Exception.Message)"
        }
        if ($verdict) {
            $checkedAgainst = 'Interop Matrix'
            $isCompliant = ($verdict -eq 'Compatible')
        }
    }

    if ($null -eq $isCompliant) {
        $parsedActual = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $InstalledVersion
        $parsedRequired = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $MinimumVersion
        if ($null -ne $parsedActual -and $null -ne $parsedRequired) { $isCompliant = $parsedActual -ge $parsedRequired }
    }

    $failureReason = 'N/A'
    if ($null -eq $isCompliant) {
        $checkedAgainst = 'Unresolved upgrade path'
        $failureReason = 'Could not verify the upgrade path. A comparable installed release or minimum release is unavailable.'
        $isCompliant = $false
    } elseif (-not $isCompliant) {
        if ($checkedAgainst -eq 'Interop Matrix') {
            $reasonParameters = @{}
            if ($null -ne $UpgradeSteps) { $reasonParameters.UpgradeSteps = $UpgradeSteps }
            $failureReason = Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component $InteropComponent -InstalledVersion $InstalledVersion -DestinationVersion $DestinationVersion @reasonParameters
            if (-not $failureReason) { $failureReason = "Incompatible - flagged by Broadcom's Interop Matrix, wait for a newer VCF 9.x release before upgrading" }
        } else {
            $failureReason = "Below Minimum Version Floor, unconfirmed - no Interop Matrix data for this pair (Installed: $InstalledVersion, Required: $MinimumVersion)"
        }
    }

    $displayedMinimumVersion = $MinimumVersion
    if ($checkedAgainst -eq 'Interop Matrix') {
        $interopFloor = $null
        try {
            $interopFloor = Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component $InteropComponent -DestinationVersion $DestinationVersion -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Interop Matrix floor lookup failed for $Component (-> $DestinationVersion): $($_.Exception.Message)"
        }
        $displayedMinimumVersion = if ($interopFloor) { $interopFloor } else { 'N/A (Interop Matrix per-pair verdict)' }
    }

    return [PSCustomObject]@{
        Domain           = $Domain
        Component        = $Component
        Target           = $Target
        InstalledVersion = $InstalledVersion
        MinimumVersion   = $displayedMinimumVersion
        ReadyforUpgrade  = $isCompliant
        VerdictSource    = $checkedAgainst
        FailureReason    = $failureReason
    }
}
function ConvertTo-VcfUpgradePrecheckSimpleVersion {

    <#
        .SYNOPSIS
        Parses a VCF component version string into a comparable [Version].

        .DESCRIPTION
        VCF component version strings mix a marketing version with a numeric build suffix (e.g.
        "8.0.3.00600-24853646", "4.2.0.0.0.24105817"). [Version] only supports up to four numeric
        parts (Major.Minor.Build.Revision) and throws on anything else, so this strips a trailing
        "-<build>" suffix, then collects numeric groups left-to-right until either four groups are
        collected or a 7+ digit group is seen - that length reliably identifies a trailing
        build/changeset number rather than a version segment, confirmed against real VCF
        component version strings. Pads with zeros up to all four [Version] parts so that
        differently-truncated strings for the same release (e.g. Interop Matrix "5.2.2" versus
        an installed build's "5.2.2.0") normalize to the same [Version] value and compare equal.

        .PARAMETER VersionString
        Raw version string as reported by a VCF component (SDDC Manager, vCenter, ESX host, NSX
        Manager/Edge).

        .OUTPUTS
        [Version], or $null if no usable numeric version information was available.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString '8.0.3.00600-24853646'
        # 8.0.3.600
    #>

    [CmdletBinding()]
    [OutputType([Version])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$VersionString
    )

    if ([String]::IsNullOrWhiteSpace($VersionString)) { return $null }

    $clean = ($VersionString -replace '-.*$', '').Trim()
    $regexMatches = [Regex]::Matches($clean, '\d+')
    if ($regexMatches.Count -eq 0) { return $null }

    $validParts = [System.Collections.Generic.List[Int]]::new()
    foreach ($match in $regexMatches) {
        if ($match.Value.Length -ge 7) { break }
        $part = 0
        if (-not [Int]::TryParse($match.Value, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [Ref]$part)) {
            return $null
        }
        $validParts.Add($part)
        if ($validParts.Count -eq 4) { break }
    }

    if ($validParts.Count -eq 0) { return $null }
    while ($validParts.Count -lt 4) {
        $validParts.Add(0)
    }

    return [Version]::new($validParts[0], $validParts[1], $validParts[2], $validParts[3])
}
function Get-VcfUpgradePrecheckVcenter912GaTargetApplicability {

    <#
        .SYNOPSIS
        Classifies a selected vCenter destination for rules specific to build 25946533.
        .DESCRIPTION
        Resolves release-family selections through the shipped component snapshot. A concrete
        selection retains its explicit build, including when it names a different 9.1.2 build.
        .PARAMETER VcfDestinationRelease
        Selected destination, or an empty string when no destination was supplied.
        .OUTPUTS
        [String] Affected, Other, or Unknown.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenter912GaTargetApplicability -VcfDestinationRelease '9.1.2.0.25946533'
        .NOTES
        The published vCenter release 9.1.2.0 corresponds to build 25946533.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$VcfDestinationRelease
    )

    $destination = $VcfDestinationRelease.Trim()
    if (!$destination) { return 'Other' }
    if ($destination -eq 'latest' -or $destination -match '^9\.1\.2$') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $destination
        if (!$destination) { return 'Unknown' }
    }
    if ($destination -match '^9\.1\.2(?:\.0+|(?:\.0+)?[.-]25946533)$') { return 'Affected' }
    return 'Other'
}
function Get-VcfUpgradePrecheckHostsGroupedByCluster {

    <#
        .SYNOPSIS
        Resolves and groups a domain's ESX hosts by cluster name, for the version-alias check.

        .DESCRIPTION
        Invoke-VcfGetHosts's own Host elements don't reliably carry a resolved cluster name
        across every VCF version, so this cross-references Invoke-VcfGetClusters's Id->Name map
        and per-cluster Hosts membership list as a fallback, trying (in order): the cluster
        membership list keyed by the host's Fqdn/Id, then the host's own Cluster.Name/
        ClusterName, then the cluster Id map keyed by the host's ClusterId/Cluster.Id. A host
        whose cluster cannot be resolved by any of these is grouped under 'Unassigned' rather
        than dropped, so a version-drift issue on an otherwise-unmapped host still surfaces in
        the report.

        .PARAMETER DomainId
        The VCF domain Id to query hosts and clusters for.

        .PARAMETER RequireCompleteInventory
        Verifies VCF9 host pagination and unique identities before grouping.

        .OUTPUTS
        [System.Collections.Specialized.OrderedDictionary] cluster name -> List[PSObject] of that
        cluster's ESX host objects (Invoke-VcfGetHosts's own Host elements).
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [String]$DomainId,
        [Parameter()] [Switch]$RequireCompleteInventory
    )

    $clusterIdMap = @{}
    $hostClusterMap = @{}
    try {
        $clusterPage = Invoke-VcfGetClusters -DomainId $DomainId -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $clusterPage -AllowEmpty
        foreach ($cluster in $clusterPage.Elements) {
            if ($cluster.Id -and $cluster.Name) {
                $clusterIdMap[$cluster.Id] = $cluster.Name
            }
            foreach ($clusterHost in @($cluster.Hosts)) {
                if ($clusterHost.Fqdn) { $hostClusterMap[$clusterHost.Fqdn] = $cluster.Name }
                if ($clusterHost.Id) { $hostClusterMap[$clusterHost.Id] = $cluster.Name }
                if ($clusterHost.HostName) { $hostClusterMap[$clusterHost.HostName] = $cluster.Name }
            }
        }
    } catch {
        # A domain whose cluster query fails still reports its hosts below, grouped as 'Unassigned'.
        Write-LogMessage -Type WARNING -Message "Could not resolve cluster membership for domain $DomainId`: $($_.Exception.Message)"
    }

    if ($RequireCompleteInventory) {
        $hostInventory = @(Get-VcfUpgradePrecheckSddcHostInventory -DomainId $DomainId)
        if ($hostInventory.Count -eq 0) { throw [IO.InvalidDataException]::new('The owning domain has no verifiable host inventory.') }
    } else {
        $hostPage = Invoke-VcfGetHosts -DomainId $DomainId -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $hostPage -AllowEmpty
        $hostInventory = @($hostPage.Elements)
    }
    $hostsByCluster = [Ordered]@{}
    foreach ($hostObj in $hostInventory) {
        $clusterName = switch ($true) {
            { $hostObj.Fqdn -and $hostClusterMap.ContainsKey($hostObj.Fqdn) } { $hostClusterMap[$hostObj.Fqdn]; break }
            { $hostObj.Id -and $hostClusterMap.ContainsKey($hostObj.Id) } { $hostClusterMap[$hostObj.Id]; break }
            { $hostObj.Cluster.Name } { $hostObj.Cluster.Name; break }
            { $hostObj.ClusterName } { $hostObj.ClusterName; break }
            { $hostObj.ClusterId -and $clusterIdMap.ContainsKey($hostObj.ClusterId) } { $clusterIdMap[$hostObj.ClusterId]; break }
            { $hostObj.Cluster.Id -and $clusterIdMap.ContainsKey($hostObj.Cluster.Id) } { $clusterIdMap[$hostObj.Cluster.Id]; break }
            default { 'Unassigned' }
        }
        if ([String]::IsNullOrWhiteSpace($clusterName)) {
            $clusterName = 'Unassigned'
        }

        if (-not $hostsByCluster.Contains($clusterName)) {
            $hostsByCluster[$clusterName] = [System.Collections.Generic.List[PSCustomObject]]::new()
        }
        $hostsByCluster[$clusterName].Add($hostObj)
    }

    return $hostsByCluster
}

#endregion
