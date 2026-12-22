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
#region SddcComponentUpgradePath
$Script:VcfUpgradePrecheckUpgradePathLabels = @{ SDDC_MANAGER = 'SDDC Manager'; VCENTER = 'vCenter'; ESX = 'ESX'; NSX = 'NSX' }
function Format-VcfUpgradePrecheckUpgradePathTargetList {
    <#
        .SYNOPSIS
        Joins target names into one sorted display list capped at a fixed length.
        .DESCRIPTION
        Blank names are dropped and duplicates collapse. Lists longer than the limit end with the count of omitted names.
        .PARAMETER Limit
        Maximum number of names to show.
        .PARAMETER Target
        Host, appliance or cluster names.
        .EXAMPLE
        Format-VcfUpgradePrecheckUpgradePathTargetList -Target @('esx02.example.com', 'esx01.example.com')
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$Limit = 10,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowEmptyString()] [String[]]$Target
    )

    $names = @($Target | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    if ($names.Count -le $Limit) { return ($names -join ', ') }
    return "$(@($names | Select-Object -First $Limit) -join ', ') and $($names.Count - $Limit) more"
}
function Get-VcfUpgradePrecheckUpgradePathGuidance {
    <#
        .SYNOPSIS
        Names the action that resolves a failed component upgrade path.
        .DESCRIPTION
        Returns an empty string when the matrix has no minimum compatible release. A release below the minimum needs an upgrade first. A release that already meets the minimum but is flagged incompatible needs a different target release.
        .PARAMETER Incompatible
        True when the matrix marks the exact pair incompatible.
        .PARAMETER Installed
        Observed installed release.
        .PARAMETER Minimum
        Lowest source release the matrix marks compatible with the target.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradePathGuidance -Installed '8.0.3.00100' -Minimum '8.0.3.00500' -Incompatible $true
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Incompatible,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Installed,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Minimum
    )

    $minimumParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $Minimum
    if ($null -eq $minimumParsed) { return '' }
    $installedParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $Installed
    if ($null -ne $installedParsed -and $installedParsed -lt $minimumParsed) { return " Upgrade to $Minimum or later first." }
    if ($Incompatible) { return ' This release already meets the minimum, so upgrading the component alone will not fix this. Choose a newer target release.' }
    return ''
}
function Get-VcfUpgradePrecheckComponentUpgradePathRow {
    <#
        .SYNOPSIS
        Evaluates one installed component release against its resolved target release.
        .DESCRIPTION
        Passes only on an explicit Compatible matrix verdict, or when a unified VCF 9 release is already at or above the target. Incompatible pairs fail with the matrix reason. Missing evidence reports Error. A failed row names the targets and the minimum compatible release.
        .PARAMETER Component
        Interop matrix component: SDDC_MANAGER, VCENTER, ESX or NSX.
        .PARAMETER Count
        Number of resources at this installed release.
        .PARAMETER Destination
        Resolved target release for this component; empty when unresolved.
        .PARAMETER Domains
        Domain names that own the resources.
        .PARAMETER Installed
        Observed installed release; empty when it could not be read.
        .PARAMETER Target
        Names of the resources at this installed release, shown on failed and unverified rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckComponentUpgradePathRow -Component NSX -Count 1 -Destination '9.1.1.0100' -Domains @('wld01') -Installed '9.0.2.0' -Target @('nsx01.example.com')
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX')] [String]$Component,
        [Parameter(Mandatory = $true)] [Int]$Count,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Destination,
        [Parameter(Mandatory = $true)] [String[]]$Domains,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Installed,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String[]]$Target = @()
    )

    $status = 'Error'
    $verdict = $null
    $minimum = ''
    $note = 'This source and target pair could not be confirmed. Review the current Broadcom Product Interoperability Matrix before proceeding.'
    if (-not [String]::IsNullOrWhiteSpace($Destination)) {
        try { $minimum = [String](Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component $Component -DestinationVersion $Destination -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message "The minimum compatible $($Script:VcfUpgradePrecheckUpgradePathLabels[$Component]) release is unavailable for target '$Destination'." }
    }
    if ([String]::IsNullOrWhiteSpace($Installed)) {
        $note = 'The installed release could not be read from the component.'
    } elseif ([String]::IsNullOrWhiteSpace($Destination)) {
        $note = 'No target release could be resolved for this component.'
    } else {
        $installedParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $Installed
        $destinationParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $Destination
        $verdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $Component -InstalledVersion $Installed -DestinationVersion $Destination
        if ($verdict -eq 'Compatible') {
            $status = 'Pass'; $note = 'The shipped matrix confirms this direct upgrade path.'
        } elseif ($verdict -eq 'Incompatible') {
            $status = 'Fail'
            $note = Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component $Component -InstalledVersion $Installed -DestinationVersion $Destination
            if ([String]::IsNullOrWhiteSpace($note)) { $note = 'The shipped matrix marks this direct upgrade path incompatible.' }
        } elseif ($null -ne $installedParsed -and $null -ne $destinationParsed -and $installedParsed.Major -ge 9 -and $installedParsed -ge $destinationParsed) {
            $status = 'Pass'; $note = 'The installed release is already at or above the target release.'
        }
    }
    $targets = ''
    if ($status -in 'Fail', 'Error') {
        $targets = Format-VcfUpgradePrecheckUpgradePathTargetList -Target $Target
    }
    if ($status -eq 'Fail') {
        $note += Get-VcfUpgradePrecheckUpgradePathGuidance -Incompatible $true -Installed $Installed -Minimum $minimum
    }
    return [PSCustomObject]@{
        Component = $Script:VcfUpgradePrecheckUpgradePathLabels[$Component]; Domains = ($Domains -join ', '); Count = $Count; Targets = $targets
        InstalledVersion = $Installed; MinimumCompatibleVersion = $minimum; DestinationVersion = $Destination; Status = $status
        Source = 'Shipped Broadcom Product Interoperability Matrix'; Notes = $note.Trim()
    }
}
function Get-VcfUpgradePrecheckUpgradePathEntry {
    <#
        .SYNOPSIS
        Evaluates each owned component record and assigns it to a component-type group.
        .DESCRIPTION
        Records with unverified ownership report Error with their ownership reason. Verified records are evaluated once per component and installed release. ESX hosts group under ESX and then their cluster. NSX Manager, NSX Edge, vCenter and SDDC Manager records group under their role. Each entry carries its installed release so the report can badge each group's releases.
        .PARAMETER Actual
        Observed releases keyed by component/resource identifier.
        .PARAMETER Destination
        Resolved target release keyed by component.
        .PARAMETER Record
        Owned manager component records.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradePathEntry -Actual $actual -Destination @{ NSX = '9.1.1.0100' } -Record $records
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Actual,
        [Parameter(Mandatory = $true)] [Hashtable]$Destination,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Record
    )

    $entries = [Collections.Generic.List[PSCustomObject]]::new()
    $evaluated = @{}
    foreach ($item in @($Record | Where-Object { $_.Component -in $Script:VcfUpgradePrecheckUpgradePathLabels.Keys })) {
        $role = $Script:VcfUpgradePrecheckUpgradePathLabels[[String]$item.Component]
        if ($item.PSObject.Properties['Role'] -and $item.Role) { $role = [String]$item.Role }
        $target = [String]$Destination[$item.Component]
        if (-not $item.Valid) {
            $entries.Add([PSCustomObject]@{
                HostName = [String]$item.Target; GroupName = $role; ClusterName = ''; Component = $role; InstalledVersion = ''
                MinimumCompatibleVersion = ''; DestinationVersion = $target; Status = 'Error'
                Notes = "Ownership of $($item.Target) could not be verified. $($item.InvalidReason)".Trim()
            })
            continue
        }
        $installed = [String]$Actual["$($item.Component)/$($item.Id)"]
        if ($item.UnavailableHostDetail) {
            $entries.Add([PSCustomObject]@{
                HostName = [String]$item.Target; GroupName = $role; ClusterName = [String]$item.Cluster; Component = $role; InstalledVersion = ''
                MinimumCompatibleVersion = ''; DestinationVersion = $target; Status = 'Skipped'; Notes = [String]$item.UnavailableHostDetail
            })
            continue
        }
        $key = "$($item.Component)|$installed"
        if (-not $evaluated.ContainsKey($key)) {
            $evaluated[$key] = Get-VcfUpgradePrecheckComponentUpgradePathRow -Component $item.Component -Count 1 -Destination $target -Domains @([String]$item.Domain) -Installed $installed
        }
        $row = $evaluated[$key]
        $clusterName = ''
        if ($item.Component -ceq 'ESX') {
            $clusterName = [String]$item.Cluster
            if ($item.PSObject.Properties['Assignment'] -and $item.Assignment -ceq 'Unassigned') { $clusterName = 'Unassigned hosts (SDDC Manager inventory)' }
            elseif ([String]::IsNullOrWhiteSpace($clusterName)) { $clusterName = 'Cluster unavailable' }
        }
        $entries.Add([PSCustomObject]@{
            HostName = [String]$item.Target; GroupName = $role; ClusterName = $clusterName; Component = $role; InstalledVersion = $installed
            MinimumCompatibleVersion = $row.MinimumCompatibleVersion; DestinationVersion = $row.DestinationVersion; Status = $row.Status; Notes = $row.Notes
        })
    }
    return $entries.ToArray()
}
function Get-VcfUpgradePrecheckSddcManagerUpgradePathRecord {
    <#
        .SYNOPSIS
        Builds the owning SDDC Manager's component record.
        .DESCRIPTION
        Reads the installed release from the cached manager version. An unreadable release leaves Version empty so the row fails with that reason.
        .PARAMETER Context
        Current manager identity and SDK connection.
        .PARAMETER Snapshot
        Owning-manager inventory snapshot that supplies the management domain name.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcManagerUpgradePathRecord -Context $context -Snapshot $snapshot
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $domainName = [String]$Context.SddcManagerFqdn
    $management = @($Snapshot.AllDomains | Where-Object { $_.Type -ieq 'MANAGEMENT' })
    if ($management.Count -eq 1 -and -not [String]::IsNullOrWhiteSpace([String]$management[0].Name)) { $domainName = [String]$management[0].Name }
    $reason = ''
    if ($management.Count -gt 1) { $reason = 'SDDC Manager inventory identifies multiple management domains.' }
    $version = ''
    try { $version = [String](Get-VcfUpgradePrecheckVcfVersion -Context $Context) }
    catch { Write-LogMessage -Type DEBUG -Message 'The SDDC Manager release could not be read.' }
    return [PSCustomObject]@{
        Component = 'SDDC_MANAGER'; Id = 'sddc-manager'; Domain = $domainName; Cluster = ''; Target = [String]$Context.SddcManagerFqdn
        Version = $version; Valid = -not $reason; InvalidReason = $reason
    }
}
function Get-VcfUpgradePrecheckNsxUpgradePathRecord {
    <#
        .SYNOPSIS
        Builds NSX Manager and NSX Edge cluster records for each selected domain from SDDC Manager's NSX upgrade resources.
        .DESCRIPTION
        Each query is scoped to one domain identifier, so ownership comes from SDDC Manager and needs no inventory matching. A domain whose resources cannot be read, or that has no NSX Manager cluster, yields one invalid record that reports Error.
        .PARAMETER Snapshot
        Owning-manager inventory snapshot with the selected domains and the manager connection.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxUpgradePathRecord -Snapshot $snapshot
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Snapshot)

    $records = [Collections.Generic.List[PSCustomObject]]::new()
    foreach ($domain in @($Snapshot.Domains | Where-Object { $_.NsxtCluster.Id })) {
        $resources = $null
        try { $resources = Invoke-VcfGetNsxUpgradeResources -DomainId $domain.Id -Server $Snapshot.Connection -ErrorAction Stop }
        catch { Write-LogMessage -Type DEBUG -Message "NSX upgrade resources are unavailable for domain '$($domain.Name)'." }
        $manager = $resources.NsxtManagerCluster
        $managerName = [String]$domain.NsxtCluster.VipFqdn
        if ($manager -and -not [String]::IsNullOrWhiteSpace([String]$manager.Name)) { $managerName = [String]$manager.Name }
        $reason = ''
        if ($null -eq $resources) { $reason = 'SDDC Manager could not return the NSX upgrade resources for this domain.' }
        elseif ($null -eq $manager) { $reason = 'SDDC Manager returned no NSX Manager cluster for this domain.' }
        $records.Add([PSCustomObject]@{
            Component = 'NSX'; Role = 'NSX Manager'; Id = "$($domain.Id)/manager"; Domain = [String]$domain.Name; Cluster = ''; Target = $managerName
            Version = [String]$manager.Version; Valid = ($reason -eq ''); InvalidReason = $reason
        })
        foreach ($edge in @($resources.NsxtEdgeClusters | Where-Object { $_ })) {
            $edgeKey = [String]$edge.Id
            if ([String]::IsNullOrEmpty($edgeKey)) { $edgeKey = [String]$edge.Name }
            $records.Add([PSCustomObject]@{
                Component = 'NSX'; Role = 'NSX Edge'; Id = "$($domain.Id)/edge/$edgeKey"; Domain = [String]$domain.Name; Cluster = ''; Target = [String]$edge.Name
                Version = [String]$edge.Version; Valid = $true; InvalidReason = ''
            })
        }
    }
    return $records.ToArray()
}
function Resolve-VcfUpgradePrecheckUpgradePathDestination {
    <#
        .SYNOPSIS
        Resolves the selected VCF target release to one release per component.
        .DESCRIPTION
        A release family or 'latest' resolves to each component's newest shipped release. A full release string is used as given.
        .PARAMETER VcfDestinationRelease
        Release family (for example '9.1.1'), full release, or 'latest'.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckUpgradePathDestination -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ([Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease)

    $isFamily = $VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^\d+\.\d+\.\d+$'
    $destination = @{}
    foreach ($component in @('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX')) {
        $destination[$component] = $VcfDestinationRelease
        if ($isFamily) { $destination[$component] = [String](Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component $component -Family $VcfDestinationRelease) }
    }
    return $destination
}
function Get-VcfUpgradePrecheckUpgradePathDetail {
    <#
        .SYNOPSIS
        Builds the result detail, naming each component that fails its upgrade path.
        .DESCRIPTION
        The detail names unreachable ESX hosts, counts other unverified entries, and lists failed components by installed release and target.
        .PARAMETER Entry
        Evaluated upgrade-path entries for one domain.
        .PARAMETER Scope
        Closing sentence that states what the check covers.
        .PARAMETER VcfDestinationRelease
        Selected target release.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradePathDetail -Entry $entries -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Entry,
        [Parameter(Mandatory = $false)] [String]$Scope = 'Assessed SDDC Manager, vCenter, ESX and NSX releases were compared with their resolved targets in the shipped matrix. Package capacity, hardware compatibility and cross-product interoperability need separate validation.',
        [Parameter(Mandatory = $true)] [String]$VcfDestinationRelease
    )

    $unverifiedCount = @($Entry | Where-Object Status -EQ 'Error').Count
    if ($unverifiedCount -gt 0) {
        $entryLabel = if ($unverifiedCount -eq 1) { 'entry' } else { 'entries' }
        $Scope = "Upgrade path is unverified for $unverifiedCount component or inventory $entryLabel. $Scope"
    }
    $skipped = @($Entry | Where-Object Status -EQ 'Skipped')
    if ($skipped.Count -gt 0) {
        $hosts = Format-VcfUpgradePrecheckUpgradePathTargetList -Target $skipped.HostName
        $Scope = "ESX upgrade path could not be verified for $hosts. See ESX Host Connectivity, restore connectivity, and rerun this check. $Scope"
    }
    $failed = @($Entry | Where-Object Status -EQ 'Fail')
    if ($failed.Count -eq 0) { return $Scope }
    $items = @(foreach ($group in @($failed | Group-Object -Property Component, InstalledVersion)) {
        $first = $group.Group[0]
        $text = [String]$first.Component
        if ($first.InstalledVersion) { $text += " $($first.InstalledVersion)" }
        "$text on $(Format-VcfUpgradePrecheckUpgradePathTargetList -Target @($group.Group.HostName))"
    })
    return "Not ready for target release $VcfDestinationRelease. Resolve: $($items -join '; '). $Scope"
}
function Get-VcfUpgradePrecheckUpgradePathErrorEntry {
    <#
        .SYNOPSIS
        Builds Error entries for inventory collection errors that belong to one domain.
        .DESCRIPTION
        Scoped errors ("Vcenter scope" and "NSX scope") belong to the named domain. All other errors belong to the management domain. The manager-level NSX inventory error is skipped because NSX releases come from the NSX upgrade resources.
        .PARAMETER DomainName
        Domain whose errors to return.
        .PARAMETER IsManagement
        True when the domain is the management domain.
        .PARAMETER Snapshot
        Owning-manager inventory snapshot with the collection errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradePathErrorEntry -DomainName 'sfo-m01' -IsManagement $true -Snapshot $snapshot
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$DomainName,
        [Parameter(Mandatory = $true)] [Bool]$IsManagement,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $entries = [Collections.Generic.List[PSCustomObject]]::new()
    foreach ($source in @($Snapshot.Errors.Keys | Where-Object { $_ -cne 'Nsx' })) {
        $scope = [Regex]::Match([String]$source, '\A(?:Vcenter|NSX) scope (?<domain>.+)\z')
        $belongs = $IsManagement
        if ($scope.Success) { $belongs = $scope.Groups['domain'].Value -ceq $DomainName }
        if (-not $belongs) { continue }
        $entries.Add([PSCustomObject]@{
            HostName = [String]$source; GroupName = 'Inventory collection'; ClusterName = ''; Component = [String]$source; InstalledVersion = ''
            MinimumCompatibleVersion = ''; DestinationVersion = ''; Status = 'Error'; Notes = [String]$Snapshot.Errors[$source]
        })
    }
    return $entries.ToArray()
}
function Get-VcfUpgradePrecheckUpgradePathDomainResult {
    <#
        .SYNOPSIS
        Returns one upgrade-path result per SDDC Manager domain.
        .DESCRIPTION
        Groups the component records by owning domain. Unassigned hosts and the SDDC Manager appliance report under the management domain. Confirmed incompatibilities fail the domain. Inventory and assessment errors report Error. If only unreachable hosts remain unverified, the domain reports Warning.
        .PARAMETER Actual
        Observed releases keyed by component/resource identifier.
        .PARAMETER Context
        Current manager identity and SDK connection.
        .PARAMETER Destination
        Resolved target release keyed by component.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER ManagementName
        Management domain name.
        .PARAMETER Record
        Owned manager component records.
        .PARAMETER Snapshot
        Owning-manager inventory snapshot.
        .PARAMETER StartedAt
        Time the check began.
        .PARAMETER VcfDestinationRelease
        Selected target release.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradePathDomainResult -Actual $actual -Context $context -Destination $destination -ManagementName 'sfo-m01' -Record $records -Snapshot $snapshot -StartedAt (Get-Date) -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Actual,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$Destination,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [String]$ManagementName,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Record,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [String]$VcfDestinationRelease
    )

    $byDomain = [Ordered]@{ $ManagementName = [Collections.Generic.List[Object]]::new() }
    foreach ($domain in @($Snapshot.Domains)) { if (-not $byDomain.Contains([String]$domain.Name)) { $byDomain[[String]$domain.Name] = [Collections.Generic.List[Object]]::new() } }
    foreach ($item in $Record) {
        $name = [String]$item.Domain
        if ($item.PSObject.Properties['Assignment'] -and $item.Assignment -ceq 'Unassigned') { $name = $ManagementName }
        if (-not $byDomain.Contains($name)) { $byDomain[$name] = [Collections.Generic.List[Object]]::new() }
        $byDomain[$name].Add($item)
    }
    $results = [Collections.Generic.List[PSObject]]::new()
    foreach ($name in @($byDomain.Keys)) {
        $isManagement = $name -ceq $ManagementName
        $entries = @(Get-VcfUpgradePrecheckUpgradePathEntry -Actual $Actual -Destination $Destination -Record $byDomain[$name].ToArray()) + @(Get-VcfUpgradePrecheckUpgradePathErrorEntry -DomainName $name -IsManagement $isManagement -Snapshot $Snapshot)
        if ($entries.Count -eq 0) {
            $entries = @([PSCustomObject]@{
                HostName = $name; GroupName = 'Inventory collection'; ClusterName = ''; Component = 'Domain'; InstalledVersion = ''
                MinimumCompatibleVersion = ''; DestinationVersion = ''; Status = 'Error'; Notes = 'SDDC Manager returned no components for this domain.'
            })
        }
        $status = 'Pass'
        if ('Fail' -in $entries.Status) { $status = 'Fail' }
        elseif ('Error' -in $entries.Status) { $status = 'Error' }
        elseif ('Skipped' -in $entries.Status) { $status = 'Warning' }
        $vcenters = @($byDomain[$name] | Where-Object { $_.Component -ceq 'VCENTER' })
        $targetComponent = [String]$Context.SddcManagerFqdn
        $targetType = 'SDDC Manager'
        if ($vcenters.Count -eq 1 -and $vcenters[0].Target) {
            $targetComponent = [String]$vcenters[0].Target
            $targetType = 'vCenter'
        }
        $domainMatches = @($Snapshot.AllDomains | Where-Object { $_.Name -ceq $name })
        $domainType = ''
        if ($domainMatches.Count -eq 1) { $domainType = [String]$domainMatches[0].Type }
        $blockedSteps = @($entries | Where-Object Status -eq 'Fail' | Select-Object -ExpandProperty Component -Unique | ForEach-Object { "$_ upgrade" })
        $results.Add((New-VcfUpgradePrecheckResult -CheckId 'sddc_component_upgrade_path' -DisplayName $DisplayName -TargetComponent $targetComponent -TargetType $targetType -Domain $name -DomainType $domainType -EnvironmentType ([String]$Context.Mode) -Status $status -BlockedUpgradeSteps $blockedSteps -HostDetails $entries -HostDetailsLabel 'Components' -Detail (Get-VcfUpgradePrecheckUpgradePathDetail -Entry $entries -VcfDestinationRelease $VcfDestinationRelease) -Destination $VcfDestinationRelease -StartedAt $StartedAt -CompletedAt (Get-Date)))
    }
    return $results.ToArray()
}
function Test-VcfSddcComponentUpgradePath {
    <#
        .SYNOPSIS
        Validates the SDDC Manager, vCenter, ESX and NSX source-to-target paths against the shipped Broadcom matrix.
        .DESCRIPTION
        Reads each owned component's installed release, resolves each target family to that component's newest shipped release, and requires an explicit compatible pair. NSX Manager and Edge cluster releases come from SDDC Manager's per-domain NSX upgrade resources. Reports one result per domain. Components group by type, and ESX hosts list under their cluster. Unknown paths report Error. Failed entries name the minimum compatible release. Read-only; does not validate packages, hardware or cross-product interoperability.
        .PARAMETER Context
        Current manager identity and SDK connection.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER MaxConcurrentHosts
        ESX worker concurrency for unassigned-host version reads.
        .PARAMETER VcfDestinationRelease
        Release family (for example '9.1.1') or 'latest'.
        .OUTPUTS
        [PSObject[]] One upgrade-path finding per domain.
        .EXAMPLE
        Test-VcfSddcComponentUpgradePath -Context $context -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $startedAt = Get-Date
    try {
        $snapshot = Get-VcfUpgradePrecheckVersionDriftInventory -Context $Context
        $legacy = $Context.Mode -eq 'VCF5'
        $hostNameIdentity = $Context.Mode -eq 'VCF9' -and $Context.VcfVersion -is [String] -and $Context.VcfVersion -match '\A9\.0\.(?:0|2)(?:\.[0-9]+){0,2}(?:-[0-9]+)?\z'
        $inventory = @(Get-VcfUpgradePrecheckVersionDriftRecord -Snapshot $snapshot -HostNameIdentity:$hostNameIdentity -LegacyHostIdentity:$legacy | Where-Object { $_.Component -cne 'NSX' })
        $actual = Get-VcfUpgradePrecheckVersionDriftObservation -Context $Context -Records $inventory -LegacyVersionFormat:$legacy -AllowBuildBasedRelease
        $direct = Get-VcfUpgradePrecheckUnassignedHostVersionObservation -Context $Context -Records $inventory -LegacyVersionFormat:$legacy -MaxConcurrentHosts $MaxConcurrentHosts
        foreach ($key in $direct.Keys) { $actual[$key] = $direct[$key] }
        $sddcManager = Get-VcfUpgradePrecheckSddcManagerUpgradePathRecord -Context $Context -Snapshot $snapshot
        $managed = @($sddcManager) + @(Get-VcfUpgradePrecheckNsxUpgradePathRecord -Snapshot $snapshot)
        foreach ($item in $managed) { $actual["$($item.Component)/$($item.Id)"] = $item.Version }
        $destination = Resolve-VcfUpgradePrecheckUpgradePathDestination -VcfDestinationRelease $VcfDestinationRelease
        [PSObject[]]$results = Get-VcfUpgradePrecheckUpgradePathDomainResult -Actual $actual -Context $Context -Destination $destination -DisplayName $DisplayName -ManagementName ([String]$sddcManager.Domain) -Record (@($inventory) + $managed) -Snapshot $snapshot -StartedAt $startedAt -VcfDestinationRelease $VcfDestinationRelease
        return $results
    } catch {
        [PSObject[]]$failure = New-VcfUpgradePrecheckResult -CheckId 'sddc_component_upgrade_path' -DisplayName $DisplayName -TargetComponent ([String]$Context.SddcManagerFqdn) -StartedAt $startedAt -Status Error -Exception 'Could not verify the SDDC Manager, vCenter, ESX and NSX source releases and target upgrade paths. Check API access and the selected destination release, then rerun.' -CompletedAt (Get-Date)
        return $failure
    }
}
#endregion
