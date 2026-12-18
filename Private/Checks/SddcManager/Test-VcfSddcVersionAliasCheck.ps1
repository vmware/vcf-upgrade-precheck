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
function Test-VcfSddcVersionAliasCheck {

    <#
        .SYNOPSIS
        Validates that every vCenter, ESX host, and NSX Manager across all VCF domains either
        matches the current release's declared BOM version directly, or is covered by a
        registered LCM version alias.

        .DESCRIPTION
        VCF9 and verified VCF5.2.0–5.2.5 share complete manager inventory with independent observed
        vCenter, ESX and NSX version consistency. Verified5.2.0–5.2.5 additionally collect conditional
        VxRail Manager versions through validated domain/vCenter ownership. VxRail does not add BOM/alias requirements.
        Unknown upgrade exemptions report Fail.
        Verified installed 5.2.0–5.2.5, 9.0.2 and 9.1.0 profiles can reuse cached manager root
        credentials for automatic native policy/decision evidence without a root prompt.
        Native decisions use recorded domain targets and do not certify the selected upgrade target.
        Other or unverified VCF5 releases retain legacy alias coverage without observations.

        Queries SDDC Manager domains and verifies that vCenter, ESX host, and NSX Manager
        components match their domain's current release Bill of Materials (BOM) version or are
        covered by a registered LCM version alias.

        When async patches or hotfixes are applied to components, their exact version string may
        differ from the base BOM version. Registering version aliases in SDDC Manager maps these
        patch versions to expected base releases, preventing validation failures during lifecycle
        operations.

        Other or unverified VCF5 alias-only assessment evaluates every host in every domain:
        - ESX hosts within a cluster sharing the same version and alias coverage are rolled up into
          a single cluster row.
        - Clusters experiencing version drift expand to individual per-host rows.

        Resolves domain current release BOM via Invoke-VcfGetReleases and alias mappings via
        Invoke-VcfGetVersionAliasConfiguration. Evaluates coverage and populates a structured Rows
        table detailing Domain, Cluster, Component, Target, InstalledVersion, ExpectedBomVersion,
        AliasApplied, Covered, and Note.

        .PARAMETER CheckLcmVersionSyncRequired
        Optional verified effective native upgrade-exemption setting for VCF9 or verified VCF5.2.0–5.2.5. Unknown remains null.

        .PARAMETER MaxConcurrentHosts
        Existing ESX worker concurrency setting for unassigned-host version reads.

        .PARAMETER VersionSyncEvidence
        Optional manager/component/resource-keyed, actual-version-bound sync decisions for VCF9 or verified VCF5.2.0–5.2.5.
        Supplied decisions take precedence over automatic discovery.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] A single VcfUpgradePrecheck.Result object.
        .EXAMPLE
        Test-VcfSddcVersionAliasCheck -Context $context
        .NOTES
        VCF9 and verified VCF5.2.0–5.2.5 independently assess owned actual versions; unavailable upgrade exemptions remain Fail. The launcher supplies Context.VcfVersion; direct callers must verify it before activating a 5.2.x profile.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [Nullable[Bool]]$CheckLcmVersionSyncRequired = $null,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts=10,
        [Parameter()] [Hashtable]$VersionSyncEvidence = @{}
    )

    if ($Context.Mode -eq 'VCF9' -or ($Context.Mode -eq 'VCF5' -and $Context.VcfVersion -is [String] -and $Context.VcfVersion -match '\A5\.2\.[0-5](?:\.[0-9]+)?(?:-[0-9]+)?\z')) {
        return Invoke-VcfUpgradePrecheckInventoryVersionConsistency -Context $Context -DisplayName $DisplayName -MaxConcurrentHosts $MaxConcurrentHosts -CheckLcmVersionSyncRequired $CheckLcmVersionSyncRequired -VersionSyncEvidence $VersionSyncEvidence
    }
    $startedAt = Get-Date
    $checkId = 'sddc_version_alias_check'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $uncoveredCount = 0
    $domainsMissingBom = [System.Collections.Generic.List[String]]::new()

    try {
        $domainPage = Invoke-VcfGetDomains -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage -AllowEmpty
        $domains = @($domainPage.Elements)
        if ($domains.Count -eq 0) {
            throw [System.InvalidOperationException]::new('SDDC Manager returned no domains for version-alias validation.')
        }
        $aliasMap = Get-VcfUpgradePrecheckVersionAliasMap

        foreach ($domain in $domains) {
            $data = Get-VcfUpgradePrecheckLegacyVersionAliasDomainData -Domain $domain -AliasMap $aliasMap
            if ($data.MissingBom) { $domainsMissingBom.Add($domain.Name) }
            foreach ($row in $data.Rows) { $rows.Add($row); if (-not $row.Covered) { $uncoveredCount++ } }
        }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($domainsMissingBom.Count -gt 0 -or $rows.Count -eq 0) {
        $detail = if ($domainsMissingBom.Count -gt 0) {
            "No current-release BOM could be resolved for domain(s): $($domainsMissingBom -join ', ')."
        } else {
            'SDDC Manager returned no components for version-alias validation.'
        }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $Context.SddcManagerFqdn `
            -Detail $detail -Rows $rows.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($uncoveredCount -gt 0) {
        $status = 'Fail'
        $detail = "$uncoveredCount of $($rows.Count) components have builds outside the release BOM and registered aliases. Review affected builds in the results."
    } else {
        $status = 'Pass'
        $detail = "All $($rows.Count) evaluated component(s) across all domains are covered."
    }

    $resultParams = @{
        CheckId         = $checkId
        Status          = $status
        TargetComponent = $Context.SddcManagerFqdn
        Detail          = $detail
        Rows            = $rows.ToArray()
        StartedAt       = $startedAt
        CompletedAt     = (Get-Date)
    }

    if ($status -eq 'Fail') {
        $resultParams['Blocking'] = $true
    }

    return New-VcfUpgradePrecheckResult @resultParams -DisplayName $displayName
}
function Get-VcfUpgradePrecheckLegacyVersionAliasDomainData {
    <#
        .SYNOPSIS
        Preserves legacy per-domain BOM and alias coverage.
        .DESCRIPTION
        Returns the existing cluster rollups and independent vCenter/NSX alias findings.
        .PARAMETER AliasMap
        Registered aliases shared across domains.
        .PARAMETER Domain
        Owning manager domain.
        .EXAMPLE
        Get-VcfUpgradePrecheckLegacyVersionAliasDomainData -Domain $domain -AliasMap $aliases
        .NOTES
        VCF5 retains its existing inventory and release lookup behavior.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$AliasMap,
        [Parameter(Mandatory = $true)] [PSObject]$Domain
    )

    $rows = [Collections.Generic.List[PSCustomObject]]::new()
    $domainName = $domain.Name
    $domainId = $domain.Id

    $currentBom = Get-VcfUpgradePrecheckDomainCurrentBom -DomainId $domainId
    if (-not $currentBom -or $currentBom.Count -eq 0) {
        return [PSCustomObject]@{ MissingBom = $true; Rows = @() }
    }

    $bomComponentNames = @($currentBom.Keys)

    $bomVersion = Find-VcfUpgradePrecheckBomVersionForComponent -Bom $currentBom -ComponentType 'VCENTER'
    $vcenterPage = Invoke-VcfGetVcenters -DomainId $domainId -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $vcenterPage
    foreach ($vc in $vcenterPage.Elements) {
        $row = New-VcfUpgradePrecheckVersionAliasRow -Domain $domainName -Cluster 'N/A' -Component 'vCenter' -ComponentType 'VCENTER' `
            -Target $vc.Fqdn -InstalledVersion $vc.Version -BomVersion $bomVersion -BomComponentNames $bomComponentNames -AliasMap $aliasMap
        $rows.Add($row)

    }

    $bomVersion = Find-VcfUpgradePrecheckBomVersionForComponent -Bom $currentBom -ComponentType 'ESX_HOST'
    $hostsByCluster = Get-VcfUpgradePrecheckHostsGroupedByCluster -DomainId $domainId
    if ($hostsByCluster.Count -eq 0) { throw [IO.InvalidDataException]::new('The owning domain has no verifiable host inventory.') }
    foreach ($clusterName in ($hostsByCluster.Keys | Sort-Object)) {
        $clusterRows = @(New-VcfUpgradePrecheckVersionAliasClusterRowSet -Domain $domainName -Cluster $clusterName `
                -ClusterHosts $hostsByCluster[$clusterName] -BomVersion $bomVersion -BomComponentNames $bomComponentNames -AliasMap $aliasMap)
        foreach ($clusterRow in $clusterRows) {
            $rows.Add($clusterRow)

        }
    }

    $nsxResources = $null
    try {
        $nsxResources = Invoke-VcfGetNsxUpgradeResources -DomainId $domainId -ErrorAction Stop
    } catch {
        throw [System.InvalidOperationException]::new("Could not query NSX upgrade resources for domain '$domainName'.")
    }

    if ($nsxResources -and $nsxResources.NsxtManagerCluster) {
        $targetName = if ($nsxResources.NsxtManagerCluster.Name) { $nsxResources.NsxtManagerCluster.Name } else { "NSX-Manager-$domainName" }
        $bomVersion = Find-VcfUpgradePrecheckBomVersionForComponent -Bom $currentBom -ComponentType 'NSX_T_MANAGER'
        $row = New-VcfUpgradePrecheckVersionAliasRow -Domain $domainName -Cluster 'N/A' -Component 'NSX Manager' -ComponentType 'NSX_T_MANAGER' `
            -Target $targetName -InstalledVersion $nsxResources.NsxtManagerCluster.Version -BomVersion $bomVersion -BomComponentNames $bomComponentNames -AliasMap $aliasMap
        $rows.Add($row)

    }
    return [PSCustomObject]@{ MissingBom = $false; Rows = $rows.ToArray() }
}
function New-VcfUpgradePrecheckVersionAliasClusterRowSet {

    <#
        .SYNOPSIS
        Builds the ESX Host Rows entries for one cluster, rolled up to a single row when every
        host in the cluster is covered and shares the same version.

        .DESCRIPTION
        Reports one aggregated row for the cluster when all hosts share the same EsxiVersion and
        coverage outcome. Expands to individual host rows when version drift is detected within
        the cluster.

        .PARAMETER Domain
        Domain name to stamp on each row.

        .PARAMETER Cluster
        Cluster name to stamp on each row.

        .PARAMETER ClusterHosts
        The cluster's host objects (Invoke-VcfGetHosts elements, from
        Get-VcfUpgradePrecheckHostsGroupedByCluster).

        .PARAMETER BomVersion
        The current release's declared ESX version for this domain, or $null if unresolved.

        .PARAMETER BomComponentNames
        The current release BOM's actual component name keys, passed straight through to
        New-VcfUpgradePrecheckVersionAliasRow for its diagnostic Note when BomVersion is $null.

        .PARAMETER AliasMap
        Hashtable from Get-VcfUpgradePrecheckVersionAliasMap.

        .OUTPUTS
        [PSObject[]] one aggregated row, or one row per host.
        .EXAMPLE
        New-VcfUpgradePrecheckVersionAliasClusterRowSet -Domain 'management' -Cluster 'cluster-01' -ClusterHosts $hosts -BomVersion '9.0.0.0.25000000' -BomComponentNames @('HOST') -AliasMap $aliases
        .NOTES
        Retains existing BOM and alias comparison semantics.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Domain,
        [Parameter(Mandatory = $true)] [String]$Cluster,
        [Parameter(Mandatory = $true)] [System.Collections.Generic.List[PSCustomObject]]$ClusterHosts,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$BomVersion,
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$BomComponentNames = @(),
        [Parameter(Mandatory = $true)] [Hashtable]$AliasMap
    )

    $uniqueVersions = @($ClusterHosts | Select-Object -ExpandProperty EsxiVersion -Unique)

    if ($uniqueVersions.Count -eq 1) {
        $targetText = "All $($ClusterHosts.Count) hosts have the same version"
        return @(New-VcfUpgradePrecheckVersionAliasRow -Domain $Domain -Cluster $Cluster -Component 'ESX Host' -ComponentType 'ESX_HOST' `
                -Target $targetText -InstalledVersion $uniqueVersions[0] -BomVersion $BomVersion -BomComponentNames $BomComponentNames -AliasMap $AliasMap)
    }

    return @($ClusterHosts | ForEach-Object {
            New-VcfUpgradePrecheckVersionAliasRow -Domain $Domain -Cluster $Cluster -Component 'ESX Host' -ComponentType 'ESX_HOST' `
                -Target $_.Fqdn -InstalledVersion $_.EsxiVersion -BomVersion $BomVersion -BomComponentNames $BomComponentNames -AliasMap $AliasMap
        })
}
function New-VcfUpgradePrecheckVersionAliasRow {

    <#
        .SYNOPSIS
        Parses one component's installed version against its current-release BOM version (falling
        back to a registered version alias) and builds its Test-VcfSddcVersionAliasCheck Rows entry.

        .DESCRIPTION
        Compares an installed component version against the expected BOM version. If the installed
        version does not match directly, checks for a registered version alias in AliasMap mapping
        the installed version to an expected base version.

        Populates row fields including Domain, Cluster, Component, Target, InstalledVersion,
        ExpectedBomVersion, AliasApplied, Covered, and diagnostic Note details.

        .PARAMETER Domain
        Domain name to stamp on the row.

        .PARAMETER Cluster
        Cluster name to stamp on the row, or 'N/A' for a component with no cluster association.

        .PARAMETER Component
        Human-readable component label, e.g. 'vCenter', 'ESX Host', 'NSX Manager'.

        .PARAMETER ComponentType
        The version-alias BundleComponentType code for this component (e.g. 'VCENTER'), used to
        look up any registered alias in AliasMap.

        .PARAMETER Target
        The specific target this row describes, e.g. an FQDN.

        .PARAMETER InstalledVersion
        Raw version string as reported by the component. May be $null/empty.

        .PARAMETER BomVersion
        The current release's declared version for this component, or $null if it could not be
        resolved from the domain's BOM.

        .PARAMETER BomComponentNames
        The current release BOM's actual component name keys (e.g. from
        Get-VcfUpgradePrecheckDomainCurrentBom's .Keys), used only to build a diagnostic Note when
        BomVersion is $null.

        .PARAMETER AliasMap
        Hashtable from Get-VcfUpgradePrecheckVersionAliasMap: ComponentType -> Hashtable of
        aliasVersion -> baseVersion.

        .OUTPUTS
        [PSObject] one Rows entry: Domain, Cluster, Component, Target, InstalledVersion,
        ExpectedBomVersion, AliasApplied, Covered, Note.
        .EXAMPLE
        New-VcfUpgradePrecheckVersionAliasRow -Domain 'management' -Cluster 'N/A' -Component 'vCenter' -ComponentType 'VCENTER' -Target 'vc.example.com' -InstalledVersion '9.0.0.0.25000000' -BomVersion '9.0.0.0.25000000' -AliasMap @{}
        .NOTES
        Retains existing BOM and alias comparison semantics.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Domain,
        [Parameter(Mandatory = $true)] [String]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [String]$ComponentType,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Target,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$InstalledVersion,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$BomVersion,
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$BomComponentNames = @(),
        [Parameter(Mandatory = $true)] [Hashtable]$AliasMap
    )

    $aliasApplied = $false
    $note = ''

    if ([String]::IsNullOrWhiteSpace($BomVersion)) {
        $covered = $false
        $note = 'Current release BOM has no declared version for this component.'
        if ($BomComponentNames -and $BomComponentNames.Count -gt 0) {
            $note += " Actual BOM component name(s) seen for this domain: $($BomComponentNames -join ', ')."
        }
    } elseif (Test-VcfUpgradePrecheckBomVersionMatch -Actual $InstalledVersion -Expected $BomVersion) {
        $covered = $true
    } else {
        $aliasedBase = $null
        if ($AliasMap.ContainsKey($ComponentType) -and -not [String]::IsNullOrWhiteSpace($InstalledVersion)) {
            $componentAliases = $AliasMap[$ComponentType]
            if ($componentAliases.ContainsKey($InstalledVersion.Trim())) {
                $aliasedBase = $componentAliases[$InstalledVersion.Trim()]
            }
        }

        if (-not [String]::IsNullOrWhiteSpace($aliasedBase) -and (Test-VcfUpgradePrecheckBomVersionMatch -Actual $aliasedBase -Expected $BomVersion)) {
            $covered = $true
            $aliasApplied = $true
            $note = "Covered by a version alias mapping to base version $aliasedBase."
        } else {
            $covered = $false
            $note = 'No registered version alias covers this build.'
        }
    }

    return [PSCustomObject]@{
        Domain             = $Domain
        Cluster            = $Cluster
        Component          = $Component
        Target             = $Target
        InstalledVersion   = $InstalledVersion
        ExpectedBomVersion = $BomVersion
        AliasApplied       = $aliasApplied
        Covered            = $covered
        Note               = $note
    }
}
function Get-VcfUpgradePrecheckDomainCurrentBom {

    <#
        .SYNOPSIS
        Looks up the current, already-running release's BOM (component name -> version) for a
        domain.

        .DESCRIPTION
        Queries domain release details via Invoke-VcfGetReleases -DomainId to retrieve the
        active release and constructs a Hashtable mapping BOM component names to expected
        version strings.

        .PARAMETER Connection
        Optional explicit owning-manager SDK connection.

        .PARAMETER DomainId
        The VCF domain Id to resolve the current release BOM for.

        .OUTPUTS
        [Hashtable] component name -> version string, or $null if the domain has no resolvable
        current release.
        .EXAMPLE
        Get-VcfUpgradePrecheckDomainCurrentBom -DomainId $domain.Id -Connection $context.SddcManagerConnection
        .NOTES
        An explicit connection enables complete-source validation for VCF9 consumers.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Connection = $null,
        [Parameter(Mandatory = $true)] [String]$DomainId
    )

    $request = @{}
    if ($null -ne $Connection) { $request.Server = $Connection }
    $page = Invoke-VcfGetReleases @request -DomainId $DomainId -ErrorAction Stop
    if ($null -ne $Connection) {
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
        if (@($page.Elements).Count -ne 1) { throw [IO.InvalidDataException]::new('The domain current BOM release is ambiguous.') }
    }
    $releases = @($page.Elements)
    return ConvertTo-VcfUpgradePrecheckReleaseBom -Release $releases
}
function Get-VcfUpgradePrecheckVersionAliasMap {

    <#
        .SYNOPSIS
        Builds a lookup of every registered LCM version alias, by bundle component type.

        .DESCRIPTION
        Queries registered LCM version aliases via Invoke-VcfGetVersionAliasConfiguration and
        flattens the result into a lookup Hashtable: BundleComponentType -> (aliasVersion -> baseVersion).

        .PARAMETER Connection
        Optional explicit owning-manager SDK connection.

        .OUTPUTS
        [Hashtable] BundleComponentType -> Hashtable of aliasVersion -> baseVersion. Empty if no
        aliases are registered.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionAliasMap -Connection $context.SddcManagerConnection
        .NOTES
        An explicit connection enables complete-source validation for VCF9 consumers.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ([Parameter()] [AllowNull()] [PSObject]$Connection = $null)

    $map = @{}
    $request = @{}
    if ($null -ne $Connection) { $request.Server = $Connection }
    $page = Invoke-VcfGetVersionAliasConfiguration @request -ErrorAction Stop
    if ($null -ne $Connection) { Assert-VcfUpgradePrecheckVersionAliasConfiguration -Page $page }
    foreach ($entry in @($page.Elements)) {
        if (-not $entry -or [String]::IsNullOrWhiteSpace($entry.BundleComponentType)) {
            continue
        }

        if ($map.ContainsKey($entry.BundleComponentType)) {
            throw [IO.InvalidDataException]::new("Multiple version alias records identify '$($entry.BundleComponentType)'.")
        }
        $componentMap = @{}
        foreach ($baseAlias in @($entry.VersionAliases)) {
            if (-not $baseAlias) { continue }
            foreach ($aliasVersion in @($baseAlias.Aliases)) {
                if (-not [String]::IsNullOrWhiteSpace($aliasVersion)) {
                    $alias = $aliasVersion.Trim()
                    if ($componentMap.ContainsKey($alias) -and $componentMap[$alias] -cne $baseAlias.Version) {
                        throw [IO.InvalidDataException]::new("Version alias '$alias' maps to conflicting base versions.")
                    }
                    $componentMap[$alias] = $baseAlias.Version
                }
            }
        }
        $map[$entry.BundleComponentType] = $componentMap
    }
    return $map
}
function Find-VcfUpgradePrecheckBomVersionForComponent {

    <#
        .SYNOPSIS
        Resolves the current-release BOM's declared version for a version-alias component type.

        .DESCRIPTION
        Matches version-alias BundleComponentType codes (such as 'VCENTER', 'ESX_HOST', 'NSX_T_MANAGER',
        'SDDC_MANAGER') against BOM component keys using candidate keywords.

        Prefers exact supported component names and uses keyword matches for longer labels.
        Multiple matching labels must agree on the declared version.

        .PARAMETER Bom
        Hashtable from Get-VcfUpgradePrecheckDomainCurrentBom: component name -> version string.

        .PARAMETER ComponentType
        The version-alias BundleComponentType code to resolve a BOM version for, e.g. 'VCENTER'.

        .OUTPUTS
        [String] the matched BOM version, or $null if no BOM entry name matched any of the
        component type's candidate keywords.
        .EXAMPLE
        Find-VcfUpgradePrecheckBomVersionForComponent -Bom @{ VCENTER = '9.0.0.0.25000000' } -ComponentType 'VCENTER'
        .NOTES
        Retains existing BOM and alias comparison semantics.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Hashtable]$Bom,
        [Parameter(Mandatory = $true)] [String]$ComponentType
    )

    if (-not $Bom -or $Bom.Count -eq 0) {
        return $null
    }

    $keywordsByComponentType = @{
        'SDDC_MANAGER'  = @('SDDC_MANAGER', 'SDDC Manager')
        'VCENTER'       = @('VCENTER', 'vCenter')
        'ESX_HOST'      = @('HOST', 'ESX')
        'NSX_T_MANAGER' = @('NSX_T_MANAGER', 'NSX')
    }

    $keywords = $keywordsByComponentType[$ComponentType]
    if (-not $keywords -or $keywords.Count -eq 0) {
        return $null
    }

    $matchKeys = @($Bom.Keys | Where-Object { $_ -in $keywords })
    if ($matchKeys.Count -eq 0) {
        $pattern = ($keywords | ForEach-Object { [Regex]::Escape($_) }) -join '|'
        $matchKeys = @($Bom.Keys | Where-Object { $_ -match $pattern })
    }
    $versions = @($matchKeys | ForEach-Object { $Bom[$_] } | Sort-Object -Unique)
    if ($versions.Count -gt 1) {
        throw [IO.InvalidDataException]::new("The domain BOM reports conflicting versions for $ComponentType.")
    }
    if ($versions.Count -eq 1) { return $versions[0] }
    return $null
}
