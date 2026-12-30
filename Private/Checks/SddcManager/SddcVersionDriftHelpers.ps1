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
#region Observational inventory version consistency
function ConvertTo-VcfUpgradePrecheckInventoryVersionKey {
    <#
        .SYNOPSIS
        Compares complete numeric product identities without dropping build or patch fields.
        .DESCRIPTION
        Modern numeric release segments use zero padding; VCF5.2.0–5.2.5 retains trailing zero segments because its native comparator treats missing segments as minus one. Missing builds, labels and unsupported formats remain unknown.
        .PARAMETER Component
        Product identity format.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 version-build contract, including for an observed newer product.
        .PARAMETER Version
        Complete manager or actual version with build.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component ESX -Version '9.0.0.0.25000000'
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VCENTER','ESX','NSX','VXRAIL')] [String]$Component,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Version
    )

    if ($Component -ceq 'VXRAIL') { return ConvertTo-VcfUpgradePrecheckVxRailVersionKey -Version $Version }
    if ($Version -notmatch '\A[0-9]+(?:\.[0-9]+){2,5}(?:-[0-9]+)?\z') { return '' }
    $segments = @($Version -split '[.-]')
    if ($segments[-1].Length -lt 4) { return '' }
    $values = [Collections.Generic.List[Int]]::new()
    foreach ($segment in $segments) {
        $number = 0
        if (-not [Int]::TryParse($segment, [Ref]$number) -or $number -lt 0) { return '' }
        $values.Add($number)
    }
    $releaseCount = $values.Count - 1
    if ($Component -eq 'VCENTER' -and $releaseCount -ne 4) { return '' }
    if ($Component -eq 'ESX') {
        $expectedCount=3
        if (-not $LegacyVersionFormat -and $values[0] -ge 9) { $expectedCount=4 }
        if ($releaseCount -ne $expectedCount) { return '' }
    }
    if ($Component -eq 'NSX' -and ($releaseCount -lt 3 -or $releaseCount -gt 5)) { return '' }
    $build = $values[-1]; $values.RemoveAt($values.Count - 1)
    while (-not $LegacyVersionFormat -and $values.Count -gt 3 -and $values[-1] -eq 0) { $values.RemoveAt($values.Count - 1) }
    return "$($values -join '.')-$build"
}
function Get-VcfUpgradePrecheckObservedProductVersion {
    <#
        .SYNOPSIS
        Constructs the native full vCenter or ESX version from SDK product fields.
        .DESCRIPTION
        Read-only evidence; no inventory synchronization or product changes.
        .PARAMETER Component
        Appliance or host product.
        .PARAMETER LegacyVersionFormat
        Constructs version-build using the pinned VCF5.2.0–5.2.5 product contract.
        .PARAMETER Product
        SDK version/build and ESX patch-level observation.
        .EXAMPLE
        Get-VcfUpgradePrecheckObservedProductVersion -Component ESX -Product ([PSCustomObject]@{ Version = '9.0.0'; Build = '25000000'; PatchLevel = '0.0' })
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VCENTER','ESX')] [String]$Component,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter()] [AllowNull()] [PSObject]$Product
    )

    if ($Product -is [Array]) { return '' }
    if ($Product.Version -isnot [String] -or $Product.Build -isnot [String] -or $Product.Build -notmatch '\A[0-9]{4,}\z') { return '' }
    $count = 4; if ($Component -eq 'ESX') { $count = 3 }
    if ($Product.Version -notmatch "\A[0-9]+(?:\.[0-9]+){$($count - 1)}\z") { return '' }
    $major = 0; if (-not [Int]::TryParse($Product.Version.Split('.')[0], [Ref]$major)) { return '' }
    $separator = '-'; $release = $Product.Version
    if ($major -ge 9 -and -not $LegacyVersionFormat) {
        $separator = '.'
        if ($Component -eq 'ESX') {
            if ($Product.PatchLevel -isnot [String] -or $Product.PatchLevel -notmatch '\A[0-9]+(?:\.[0-9]+)?\z') { return '' }
            $patch = @($Product.PatchLevel.Split('.'))[-1]
            $release = "$release.$patch"
        }
    }
    $full = "$release$separator$($Product.Build)"
    if (-not (ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $Component -Version $full -LegacyVersionFormat:$LegacyVersionFormat)) { return '' }
    return $full
}
function New-VcfUpgradePrecheckInventoryDriftRow {
    <#
        .SYNOPSIS
        Evaluates a product observation independently of alias and upgrade-path coverage.
        .DESCRIPTION
        Read-only evidence; no inventory synchronization or product changes.
        .PARAMETER ActualVersion
        Observed complete version; empty means unavailable.
        .PARAMETER CheckLcmVersionSyncRequired
        Verified effective native exemption-check setting; null is unknown.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 version-build identity contract.
        .PARAMETER Manager
        Owning manager hostname.
        .PARAMETER Record
        Owned manager inventory identity and version.
        .PARAMETER VersionSyncEvidence
        Manager/component/resource keyed, actual-version-bound Boolean sync-required observations.
        .EXAMPLE
        New-VcfUpgradePrecheckInventoryDriftRow -Manager 'manager.example.com' -Record $record -ActualVersion '9.0.0.0.25000000'
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$ActualVersion = '',
        [Parameter()] [Nullable[Bool]]$CheckLcmVersionSyncRequired = $null,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [String]$Manager,
        [Parameter(Mandatory = $true)] [PSObject]$Record,
        [Parameter()] [Hashtable]$VersionSyncEvidence = @{}
    )

    $row = [PSCustomObject]@{
        Domain = $Record.Domain; Cluster = $Record.Cluster; Component = $Record.Component; Target = $Record.Target
        ResourceId = $Record.Id; Assessment = 'Actual versus manager inventory'; InstalledVersion = $Record.Version
        ActualVersion = $ActualVersion; Drift = 'Unknown'; Exemption = 'Not needed'; Status = 'Fail'
        Note = 'Actual or manager product identity/version could not be verified; no consistency verdict is inferred.'
    }
    if (-not $Record.Valid) {
        if ($Record.Component -ne 'NSX') { $row.Status = 'Error' }
        $row.Note = 'Manager ownership or resource identity is missing, duplicated or conflicting.'
        if ($Record.InvalidReason) { $row.Note = [String]$Record.InvalidReason }
        return $row
    }
    if ($Record.UnavailableHostDetail) { $row.Status = 'Skipped'; $row.Note = [String]$Record.UnavailableHostDetail; return $row }
    $expected = ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $Record.Component -Version ([String]$Record.Version) -LegacyVersionFormat:$LegacyVersionFormat
    $actual = ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $Record.Component -Version $ActualVersion -LegacyVersionFormat:$LegacyVersionFormat
    if (-not $expected -or -not $actual) { if ($Record.ObservationError) { $row.Note=[String]$Record.ObservationError };return $row }
    if ($Record.ObservationError) { $row.Drift=[String]($expected -cne $actual);$row.Note='Direct host collection or private API session cleanup could not be verified.';return $row }
    if ($expected -ceq $actual) { $row.Status = 'Pass'; $row.Drift = 'False'; $row.Note = 'Complete observed product version matches the manager inventory, including build and applicable patch fields.'; return $row }
    $row.Drift = 'True'; $row.Exemption = 'Unknown'
    $required = $null
    if ($Record.Assignment -ceq 'Unassigned') { $required=$true;$row.Exemption='Native unassigned-host comparison has no upgrade exemption' }
    elseif ($CheckLcmVersionSyncRequired -eq $false) { $required = $true; $row.Exemption = 'Verified native exemption check disabled' }
    else {
        $key = "$Manager/$($Record.Component)/$($Record.Id)"
        $evidence = $VersionSyncEvidence[$key]
        if ($evidence.ActualVersion -is [String] -and $evidence.ActualVersion -ceq $ActualVersion -and $evidence.SyncRequired -is [Bool]) {
            $required = $evidence.SyncRequired; $row.Exemption = 'Verified resource/version-bound sync decision'
        }
    }
    $row.Note = 'Product version differs from manager inventory, but the applicable upgrade exemption is unknown. Verify the effective check.lcm.isVersionSyncRequired setting and resource/version-bound sync decision; no synchronization is performed.'
    if ($required -eq $true) { $row.Status = 'Warning'; $row.Note = 'Confirmed unexempt inventory version drift. Review out-of-band upgrade history and supported inventory reconciliation before upgrading; no synchronization is performed.' }
    elseif ($required -eq $false) { $row.Status = 'Skipped'; $row.Note = 'Observed version drift is exempt under the independently verified resource/version-bound upgrade decision; consistency is not claimed.' }
    return $row
}
function Get-VcfUpgradePrecheckVersionDriftDomain {
    <#
        .SYNOPSIS
        Resolves selected domains plus native management and shared-NSX dependencies.
        .DESCRIPTION
        Read-only evidence; no inventory synchronization or product changes.
        .PARAMETER Domains
        Complete owning-manager domain inventory.
        .PARAMETER SelectedDomains
        Selected domain names; empty selects all.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionDriftDomain -Domains $domains -SelectedDomains $context.SelectedDomains
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Domains,
        [Parameter()] [String[]]$SelectedDomains = @()
    )

    $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $names = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($domain in $Domains) {
        if ($domain.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Id) -or $domain.Name -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Name) -or -not $ids.Add($domain.Id) -or -not $names.Add($domain.Name) -or $domain.Type -notin @('MANAGEMENT','VI','WORKLOAD')) { throw [IO.InvalidDataException]::new('Domain identities or types are incomplete or conflicting.') }
    }
    if ($Domains.Count -eq 0) { throw [IO.InvalidDataException]::new('No domains available for consistency assessment.') }
    if ($SelectedDomains.Count -eq 0) { return $Domains }
    foreach ($name in $SelectedDomains) { if (-not $names.Contains($name)) { throw [IO.InvalidDataException]::new('A selected domain is not in the complete owning-manager inventory.') } }
    $selected = @($Domains | Where-Object { $_.Name -in $SelectedDomains })
    if (@($selected | Where-Object Type -EQ MANAGEMENT).Count) { return $Domains }
    $nsxIds = @($selected | ForEach-Object { $_.NsxtCluster.Id } | Where-Object { $_ })
    return @($Domains | Where-Object { $_.Name -in $SelectedDomains -or ($_.NsxtCluster.Id -and $_.NsxtCluster.Id -in $nsxIds) })
}
function Get-VcfUpgradePrecheckVersionDriftInventory {
    <#
        .SYNOPSIS
        Reads complete explicitly owned manager inventory once for both version assessments.
        .DESCRIPTION
        Read-only evidence; no inventory synchronization or product changes.
        .PARAMETER Context
        Owning manager connection, hostname and selected domains.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionDriftInventory -Context $context
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $connection = $Context.SddcManagerConnection
    $uri = $null
    if (@($connection).Count -ne 1 -or $null -eq $connection -or -not [Uri]::TryCreate([String]$connection.ServiceUri, [UriKind]::Absolute, [Ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host.TrimEnd('.') -ine ([String]$Context.SddcManagerFqdn).TrimEnd('.')) { throw [IO.InvalidDataException]::new('A unique HTTPS owning-manager connection is required.') }
    $page = Invoke-VcfGetDomains -Server $connection -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
    $domains = @(Get-VcfUpgradePrecheckVersionDriftDomain -Domains @($page.Elements) -SelectedDomains @($Context.SelectedDomains | Where-Object { $_ }))
    $snapshot = [PSCustomObject]@{ Domains = $domains; AllDomains = @($page.Elements); Connection = $connection; Vcenters = @(); Clusters = @(); Nsx = @(); Hosts = @(); Errors = @{} }
    $operations = @(
        @{ Name = 'Vcenters'; Command = 'Invoke-VcfGetVcenters' },
        @{ Name = 'Clusters'; Command = 'Invoke-VcfGetClusters' },
        @{ Name = 'Nsx'; Command = 'Invoke-VcfGetNsxClusters' }
    )
    foreach ($operation in $operations) {
        try {
            $page = & $operation.Command -Server $connection -ErrorAction Stop
            Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
            $snapshot.($operation.Name) = @($page.Elements)
        } catch { $snapshot.Errors[$operation.Name] = 'Complete owning-manager component inventory is unavailable.' }
    }
    try {
        if ($Context.Mode -eq 'VCF5') {
            $page=Invoke-VcfGetHosts -Server $connection -ErrorAction Stop
            Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
            $snapshot.Hosts=@($page.Elements)
        } else { $snapshot.Hosts = @(Get-VcfUpgradePrecheckSddcHostInventory -Connection $connection) }
    } catch { $snapshot.Errors['Hosts'] = 'Complete owning-manager host inventory is unavailable.' }
    return $snapshot
}
function Get-VcfUpgradePrecheckHostInvalidReason {
    <#
        .SYNOPSIS
        Names the first ownership or identity condition a manager host record fails.
        .DESCRIPTION
        Read-only diagnostic for records already judged invalid; returns an empty string when every condition holds.
        .PARAMETER Cluster
        Single matched cluster, or null when the host cluster reference did not resolve to exactly one cluster.
        .PARAMETER Counts
        Hashtable of identity occurrence counts keyed Ids, Mors and Names for the host inventory.
        .PARAMETER DomainId
        Owning domain identifier.
        .PARAMETER HostRecord
        Manager host inventory record.
        .PARAMETER ManagerIdentityOnly
        Validates manager ownership and resource identity without native vCenter object references.
        .PARAMETER MissingMorAllowed
        Whether this identity mode accepts a host without a managed object reference.
        .PARAMETER MissingClusterMorAllowed
        Whether a legacy cluster has a unique manager name for native vCenter resolution.
        .PARAMETER OwnerValid
        Whether the owning vCenter passed its own identity checks; null when no single owner resolved.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostInvalidReason -Cluster $cluster -Counts $counts -DomainId $domain.Id -HostRecord $hostRecord -MissingMorAllowed $false -OwnerValid $true
        .NOTES
        Parameters in the example are supplied by the owning record collector.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [Hashtable]$Counts,
        [Parameter(Mandatory = $true)] [String]$DomainId,
        [Parameter(Mandatory = $true)] [PSObject]$HostRecord,
        [Parameter()] [Switch]$ManagerIdentityOnly,
        [Parameter()] [Switch]$MissingClusterMorAllowed,
        [Parameter(Mandatory = $true)] [Bool]$MissingMorAllowed,
        [Parameter()] [AllowNull()] [Nullable[Bool]]$OwnerValid
    )

    $fqdn = ([String]$HostRecord.Fqdn).TrimEnd('.')
    if ($null -eq $Cluster) { return 'The host cluster reference does not match exactly one cluster in the manager cluster inventory.' }
    if ($null -eq $OwnerValid) { return 'The host cluster has no single owning vCenter in the manager vCenter inventory.' }
    if ($OwnerValid -ne $true) { return 'The owning vCenter identity is invalid or duplicated.' }
    if (-not $ManagerIdentityOnly -and -not $MissingClusterMorAllowed -and [String]::IsNullOrEmpty([String]$Cluster.ManagedObjectReferenceId)) { return "The SDDC Manager cluster response has no managed object reference for cluster $($Cluster.Name); actual host versions cannot be verified. Verify the raw cluster API response and SDK mapping before considering inventory repair. No version mismatch has been established." }
    if (-not $ManagerIdentityOnly -and -not $MissingClusterMorAllowed -and $Cluster.ManagedObjectReferenceId -notmatch '^domain-c[0-9]+$') { return "SDDC Manager reports managed object reference '$($Cluster.ManagedObjectReferenceId)' for cluster $($Cluster.Name), which is not a vCenter cluster reference (domain-c<number>)." }
    if (-not $ManagerIdentityOnly -and -not $MissingMorAllowed -and $HostRecord.ManagedObjectReferenceId -notmatch '^host-[0-9]+$') { return 'The host managed object reference is missing or malformed.' }
    if (-not $HostRecord.Id) { return 'The host identifier is missing.' }
    if ([Uri]::CheckHostName($HostRecord.Fqdn -as [String]) -ne [UriHostNameType]::Dns -or $HostRecord.Fqdn -notmatch '\.') { return 'The host name is not a fully qualified DNS name.' }
    if ($Counts.Ids[[String]$HostRecord.Id] -ne 1) { return 'The host identifier is duplicated in the manager host inventory.' }
    if (-not $ManagerIdentityOnly -and -not $MissingMorAllowed -and $Counts.Mors["$DomainId/$($HostRecord.ManagedObjectReferenceId)"] -ne 1) { return 'The host managed object reference is duplicated in the domain.' }
    if ($Counts.Names["$DomainId/$fqdn"] -ne 1) { return 'The host name is duplicated in the domain.' }
    return ''
}
function Get-VcfUpgradePrecheckVersionDriftRecord {
    <#
        .SYNOPSIS
        Joins manager components using exact domain, endpoint and native resource identities.
        .DESCRIPTION
        No hostname aliases or short-name joins establish ownership. Incomplete identity prevents outbound product requests.
        .PARAMETER HostNameIdentity
        Verified VCF9.0 public host profile permits a missing host MOR; exact FQDN and cluster ownership remain required.
        .PARAMETER LegacyHostIdentity
        VCF5.2.0–5.2.5 permits missing host and cluster MORs; requires exact FQDN and unique cluster ownership instead.
        .PARAMETER Snapshot
        Complete or explicitly incomplete owning-manager snapshot.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionDriftRecord -Snapshot $snapshot
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$HostNameIdentity,
        [Parameter()] [Switch]$LegacyHostIdentity,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $records = [Collections.Generic.List[Object]]::new()
    $vcIds = @{}; $vcNames = @{}; $hostIds = @{}; $hostMors = @{}; $hostNames = @{}; $clusterIds = @{}; $clusterNames = @{}
    foreach ($item in $Snapshot.Vcenters) { $vcIds[[String]$item.Id]++; $vcNames[([String]$item.Fqdn).TrimEnd('.')]++ }
    foreach ($item in $Snapshot.Hosts) {
        $hostIds[[String]$item.Id]++
        $hostMors["$($item.Domain.Id)/$($item.ManagedObjectReferenceId)"]++
        $hostNames["$($item.Domain.Id)/$(([String]$item.Fqdn).TrimEnd('.'))"]++
    }
    foreach ($item in $Snapshot.Clusters) { $key = "$($item.Domain.Id)/$($item.Id)"; if (-not $clusterIds.ContainsKey($key)) { $clusterIds[$key] = @() }; $clusterIds[$key] += @($item); $clusterNames["$($item.Domain.Id)/$($item.Name)"]++ }
    foreach ($unassigned in @(Get-VcfUpgradePrecheckUnassignedHostVersionRecord -Snapshot $Snapshot)) { $records.Add($unassigned) }
    $validOwners = @{}
    foreach ($domain in $Snapshot.Domains) {
        if ($null -ne $domain.NsxtCluster -and -not $domain.NsxtCluster.Id) { $Snapshot.Errors["NSX scope $($domain.Name)"] = 'NSX ownership references are incomplete.' }
        $vcenters = @($Snapshot.Vcenters | Where-Object { $_.Domain.Id -ceq $domain.Id })
        foreach ($vc in $vcenters) {
            $refs = @($domain.Vcenters | Where-Object { $_.Id -ceq $vc.Id -and ([String]$_.Fqdn).TrimEnd('.') -ieq ([String]$vc.Fqdn).TrimEnd('.') })
            $valid = $refs.Count -eq 1 -and $vc.Id -and [Uri]::CheckHostName([String]$vc.Fqdn) -eq [UriHostNameType]::Dns
            $valid = $valid -and $vcIds[[String]$vc.Id] -eq 1 -and $vcNames[([String]$vc.Fqdn).TrimEnd('.')] -eq 1
            $validOwners[[String]$vc.Id] = [Bool]$valid
            $records.Add([PSCustomObject]@{
                Domain = $domain.Name; DomainId = $domain.Id; Cluster = '';
                Component = 'VCENTER'; Id = $vc.Id; Target = $vc.Fqdn; Version = $vc.Version;
                Owner = $vc.Fqdn; Mor = ''; Valid = [Bool]$valid; InvalidReason = ''
            })
        }
        if (-not $vcenters.Count -or $vcenters.Count -ne @($domain.Vcenters).Count) { $Snapshot.Errors["Vcenter scope $($domain.Name)"] = 'The domain vCenter references and full vCenter inventory do not agree.' }
        foreach ($hostRecord in @($Snapshot.Hosts | Where-Object { $_.Domain.Id -ceq $domain.Id })) {
            $clusters = @($clusterIds["$($domain.Id)/$($hostRecord.Cluster.Id)"] | Where-Object { $null -ne $_ })
            $cluster = $null; $vc = $null
            if ($clusters.Count -eq 1) {
                $cluster = $clusters[0]
                $owners = @($vcenters | Where-Object { $_.Id -ceq $cluster.Vcenter.Id })
                if ([String]::IsNullOrEmpty([String]$cluster.Vcenter.Id) -and $vcenters.Count -eq 1) { $owners = $vcenters }
                if ($owners.Count -eq 1) { $vc = $owners[0] }
            }
            $missingMorAllowed = ($HostNameIdentity -or $LegacyHostIdentity) -and [String]::IsNullOrEmpty([String]$hostRecord.ManagedObjectReferenceId)
            $clusterNameIdentity = $LegacyHostIdentity -and $null -ne $cluster -and [String]::IsNullOrEmpty([String]$cluster.ManagedObjectReferenceId) -and -not [String]::IsNullOrWhiteSpace([String]$cluster.Name)
            if ($clusterNameIdentity) { $clusterNameIdentity = $clusterNames["$($domain.Id)/$($cluster.Name)"] -eq 1 }
            $valid = $null -ne $vc -and $validOwners[[String]$vc.Id] -eq $true -and ($clusterNameIdentity -or $cluster.ManagedObjectReferenceId -match '^domain-c[0-9]+$') -and ($missingMorAllowed -or $hostRecord.ManagedObjectReferenceId -match '^host-[0-9]+$') -and $hostRecord.Id -and [Uri]::CheckHostName([String]$hostRecord.Fqdn) -eq [UriHostNameType]::Dns -and $hostRecord.Fqdn -match '\.'
            $valid = $valid -and $hostIds[[String]$hostRecord.Id] -eq 1 -and ($missingMorAllowed -or $hostMors["$($domain.Id)/$($hostRecord.ManagedObjectReferenceId)"] -eq 1) -and $hostNames["$($domain.Id)/$(([String]$hostRecord.Fqdn).TrimEnd('.'))"] -eq 1
            $ownerValid = $null; if ($null -ne $vc) { $ownerValid = $validOwners[[String]$vc.Id] -eq $true }
            $identityParameters = @{ Cluster = $cluster; Counts = @{ Ids = $hostIds; Mors = $hostMors; Names = $hostNames }; DomainId = $domain.Id; HostRecord = $hostRecord; MissingMorAllowed = [Bool]$missingMorAllowed; MissingClusterMorAllowed = [Bool]$clusterNameIdentity; OwnerValid = $ownerValid }
            $managerReason = Get-VcfUpgradePrecheckHostInvalidReason @identityParameters -ManagerIdentityOnly
            $reason = ''
            if (-not $valid) { $reason = Get-VcfUpgradePrecheckHostInvalidReason @identityParameters }
            $records.Add([PSCustomObject]@{
                Domain = $domain.Name; DomainId = $domain.Id; Cluster = [String]$cluster.Name;
                Component = 'ESX'; Id = $hostRecord.Id; Target = $hostRecord.Fqdn; Version = $hostRecord.EsxiVersion;
                Owner = [String]$vc.Fqdn; Mor = $hostRecord.ManagedObjectReferenceId; Parent = [String]$cluster.ManagedObjectReferenceId; Valid = [Bool]$valid
                HostNameIdentity = [Bool]$missingMorAllowed; ClusterNameIdentity = [Bool]$clusterNameIdentity; InvalidReason = $reason
                ManagerIdentityValid = [String]::IsNullOrEmpty($managerReason); ManagerIdentityInvalidReason = $managerReason
            })
        }
        if ($domain.NsxtCluster.Id) {
            $nsxMatches = @($Snapshot.Nsx | Where-Object { $_.Id -ceq $domain.NsxtCluster.Id })
            $nsx = $null; if ($nsxMatches.Count -eq 1) { $nsx = $nsxMatches[0] }
            $valid = $null -ne $nsx -and $nsx.Id -and $nsx.VipFqdn -ieq $domain.NsxtCluster.VipFqdn -and @($nsx.Domains | Where-Object Id -CEQ $domain.Id).Count -eq 1 -and [Uri]::CheckHostName([String]$nsx.VipFqdn) -eq [UriHostNameType]::Dns
            $reason = ''
            if (-not $valid) {
                if ($Snapshot.Errors.ContainsKey('Nsx')) { $reason = 'The manager NSX cluster inventory could not be read, so the domain NSX cluster could not be matched.' }
                elseif (@($Snapshot.Nsx).Count -eq 0) { $reason = 'The manager NSX cluster inventory returned no clusters, so the domain NSX cluster could not be matched. Verify the NSX registration and the SDDC Manager integration account.' }
                elseif ($nsxMatches.Count -ne 1) { $reason = "The domain NSX cluster identifier matched $($nsxMatches.Count) clusters in the manager NSX inventory, not exactly one." }
                elseif ($nsx.VipFqdn -ine $domain.NsxtCluster.VipFqdn) { $reason = 'The NSX cluster VIP name differs between the domain and the manager NSX inventory.' }
                elseif (@($nsx.Domains | Where-Object Id -CEQ $domain.Id).Count -ne 1) { $reason = 'The manager NSX inventory does not list this domain exactly once for the NSX cluster.' }
                else { $reason = 'The NSX cluster VIP name is not a valid DNS name.' }
            }
            $records.Add([PSCustomObject]@{
                Domain = $domain.Name; DomainId = $domain.Id; Cluster = '';
                Component = 'NSX'; Id = $domain.NsxtCluster.Id; Target = [String]$domain.NsxtCluster.VipFqdn; Version = [String]$nsx.Version;
                Owner = ''; Mor = ''; Valid = [Bool]$valid; InvalidReason = $reason
            })
        }
    }
    return $records.ToArray()
}
function Get-VcfUpgradePrecheckMissingManagedObject {
    <#
        .SYNOPSIS
        Returns the managed object identity named by a VMware object-not-found fault.
        .DESCRIPTION
        Searches wrapped exceptions for a typed fault and returns no identity when the fault omits its object.
        .PARAMETER Failure
        The error record from the vCenter view request.
        .EXAMPLE
        Get-VcfUpgradePrecheckMissingManagedObject -Failure $_
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$Failure)

    for ($exception = $Failure.Exception; $null -ne $exception; $exception = $exception.InnerException) {
        $fault = $exception.PSObject.Properties['MethodFault'].Value
        if ($fault -is [VMware.Vim.ManagedObjectNotFound] -and $fault.Obj.Type -and $fault.Obj.Value) {
            return "$($fault.Obj.Type)-$($fault.Obj.Value)"
        }
    }
}
function Get-VcfUpgradePrecheckVersionDriftHostSnapshot {
    <#
        .SYNOPSIS
        Reads owned host product metadata in bounded native view batches.
        .DESCRIPTION
        Retries a batch after removing the exact missing host reference identified by vCenter. Other failures stop collection and retain completed observations.
        .PARAMETER Records
        Unique valid manager host records for one vCenter.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionDriftHostSnapshot -Records $hosts -Server 'vc.example.com'
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result = @{}; $ids = @($Records.Mor | Sort-Object -Unique)
    $properties = @('Name','Parent','Summary.Config.Product','Runtime.ConnectionState')
    for ($offset = 0; $offset -lt $ids.Count; $offset += 32) {
        $last = [Math]::Min($offset + 31, $ids.Count - 1)
        $pending = @($ids[$offset..$last] | ForEach-Object { "HostSystem-$_" })
        $views = @()
        while ($pending.Count -gt 0) {
            try {
                $views = @(Get-View -Id $pending -Property $properties -Server $Server -ErrorAction Stop)
                break
            } catch {
                $missing = Get-VcfUpgradePrecheckMissingManagedObject -Failure $_
                if ($missing -cnotin $pending) { return $result }
                $pending = @($pending | Where-Object { $_ -cne $missing })
            }
        }
        foreach ($hostIdentity in $pending) {
            $id = $hostIdentity.Substring('HostSystem-'.Length)
            $viewMatches = @($views | Where-Object { $_.MoRef.Type -ceq 'HostSystem' -and $_.MoRef.Value -ceq $id })
            if ($viewMatches.Count -eq 1) { $result[$id] = $viewMatches[0] }
        }
    }
    return $result
}
function Get-VcfUpgradePrecheckLegacyHostProductSnapshot {
    <#
        .SYNOPSIS
        Reads one native host product snapshot for an owning VCF5.2.0–5.2.5 vCenter.
        .DESCRIPTION
        Public VCF5.2.0–5.2.5 and verified VCF9.0 hosts omit MORs. Indexes exact qualified native names without DNS or short-name fallback. Ambiguous names or MORs never establish an observation.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckLegacyHostProductSnapshot -Server 'vc.example.com'
        .NOTES
        Failed or over-budget responses remain unavailable; no retry or direct host login.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result=@{}
    try { $views=@(Get-View -ViewType HostSystem -Property @('Name','Parent','Summary.Config.Product','Runtime.ConnectionState') -Server $Server -ErrorAction Stop) }
    catch { return $result }
    if ($views.Count -gt 1000) { return $result }
    $names=@{};$mors=@{}
    foreach ($view in $views) {
        if ($view.Name -is [String]) { $names[$view.Name.TrimEnd('.')]++ }
        if ($view.MoRef.Value -is [String]) { $mors[$view.MoRef.Value]++ }
    }
    foreach ($view in $views) {
        if ($view.Name -isnot [String] -or $view.Name -cne $view.Name.Trim() -or $view.Name -notmatch '\.' -or [Uri]::CheckHostName($view.Name.TrimEnd('.')) -ne [UriHostNameType]::Dns -or $view.MoRef.Type -cne 'HostSystem' -or $view.MoRef.Value -notmatch '^host-[0-9]+$') { continue }
        $name=$view.Name.TrimEnd('.')
        if ($names[$name] -eq 1 -and $mors[$view.MoRef.Value] -eq 1) { $result[$name]=$view }
    }
    return $result
}
function Get-VcfUpgradePrecheckLegacyClusterReferenceSnapshot {
    <#
        .SYNOPSIS
        Resolves unique native cluster names within one owning vCenter.
        .DESCRIPTION
        Rejects duplicate names, duplicate references, and malformed native identities.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckLegacyClusterReferenceSnapshot -Server 'vc.example.com'
        .NOTES
        One bulk read; failures leave cluster ownership unavailable.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $result = @{}
    try { $views = @(Get-View -ViewType ClusterComputeResource -Property Name -Server $Server -ErrorAction Stop) }
    catch { return $result }
    $names = @{}; $references = @{}
    foreach ($view in $views) { $names[[String]$view.Name]++; $references[[String]$view.MoRef.Value]++ }
    foreach ($view in $views) {
        if ($view.Name -isnot [String] -or [String]::IsNullOrWhiteSpace($view.Name) -or $view.MoRef.Type -cne 'ClusterComputeResource' -or $view.MoRef.Value -notmatch '^domain-c[0-9]+$') { continue }
        if ($names[$view.Name] -eq 1 -and $references[$view.MoRef.Value] -eq 1) { $result[$view.Name] = $view.MoRef.Value }
    }
    return $result
}
function Get-VcfUpgradePrecheckObservedVCenterVersion {
    <#
        .SYNOPSIS
        Reads a connected vCenter's installed version.
        .DESCRIPTION
        Uses the appliance's full release and build. For an upgrade-path check, the connected vCenter 8 session's version and build also support a build-based matrix lookup.
        .PARAMETER AllowBuildBasedRelease
        Accepts the vCenter 8 session build for a matrix lookup when the appliance version is unavailable.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 version-build format for the full appliance release.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckObservedVCenterVersion -Server 'vc.example.com'
        .NOTES
        Reuses the existing connection without opening another session.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [Switch]$AllowBuildBasedRelease,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $version = ''
    try {
        $product = Invoke-GetSystemVersion -Server $Server -ErrorAction Stop
        $version = Get-VcfUpgradePrecheckObservedProductVersion -Component VCENTER -Product $product -LegacyVersionFormat:$LegacyVersionFormat.IsPresent
        if (-not $version) { Write-LogMessage -Type DEBUG -Message "The appliance version API did not return a complete vCenter release and build for '$Server'." }
    } catch {
        Write-LogMessage -Type DEBUG -Message "The appliance version query failed for '$Server' ($($_.Exception.GetType().Name))."
    }
    if ($version -or -not $AllowBuildBasedRelease) { return $version }

    $sessionRelease = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $Server
    if ($sessionRelease -match '\A(8\.[0-9]+\.[0-9]+(?:\.[0-9]+)?) build ([0-9]{4,})\z') {
        return "$($Matches[1])-$($Matches[2])"
    }
    return ''
}
function Get-VcfUpgradePrecheckVersionDriftObservation {
    <#
        .SYNOPSIS
        Collects native versions once per owned endpoint or bounded host batch.
        .DESCRIPTION
        Collection errors leave absent observations, which the evaluator reports as Fail. Identity-verified
        disconnected hosts are marked for skipped dependent checks. Independent endpoints continue without retries.
        .PARAMETER AllowBuildBasedRelease
        Enables the vCenter 8 session-build fallback for an upgrade-path lookup.
        .PARAMETER Context
        Owning manager and vCenter/NSX credential context.
        .PARAMETER LegacyVersionFormat
        Selects VCF5.2.0–5.2.5 full-list host observations and version-build formatting.
        .PARAMETER Records
        Validated owned manager records.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionDriftObservation -Context $context -Records $records
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [Switch]$AllowBuildBasedRelease,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records
    )

    $actual = @{}
    $vcenters = @($Records | Where-Object { $_.Valid -and $_.Component -eq 'VCENTER' } | Group-Object Target)
    foreach ($group in $vcenters) {
        $server = $group.Name
        try { Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server }
        catch { Write-LogMessage -Type DEBUG -Message "Could not connect to owning vCenter '$server' for version observations."; continue }
        $version = Get-VcfUpgradePrecheckObservedVCenterVersion -Server $server -AllowBuildBasedRelease:$AllowBuildBasedRelease.IsPresent -LegacyVersionFormat:$LegacyVersionFormat.IsPresent
        if ($version) { $actual["VCENTER/$($group.Group[0].Id)"] = $version }
        $hosts = @($Records | Where-Object { $_.Valid -and $_.Component -eq 'ESX' -and $_.Owner -ieq $server })
        $clusterReferences = @{}
        if (@($hosts | Where-Object ClusterNameIdentity -EQ $true).Count) { $clusterReferences = Get-VcfUpgradePrecheckLegacyClusterReferenceSnapshot -Server $server }
        $hosts = @($hosts | Where-Object { $_.ClusterNameIdentity -ne $true -or $clusterReferences.ContainsKey($_.Cluster) })
        $nameHosts = @($hosts | Where-Object { $LegacyVersionFormat -or $_.HostNameIdentity -eq $true })
        $morHosts = @($hosts | Where-Object { -not ($LegacyVersionFormat -or $_.HostNameIdentity -eq $true) })
        $nameViews = @{}; $views = @{}
        if ($nameHosts.Count) { $nameViews = Get-VcfUpgradePrecheckLegacyHostProductSnapshot -Server $server }
        if ($morHosts.Count) { $views = Get-VcfUpgradePrecheckVersionDriftHostSnapshot -Records $morHosts -Server $server }
        foreach ($hostRecord in $hosts) {
            $view = $null
            if ($LegacyVersionFormat -or $hostRecord.HostNameIdentity -eq $true) { $view = $nameViews[$hostRecord.Target.TrimEnd('.')] }
            elseif ($hostRecord.Mor) { $view = $views[$hostRecord.Mor] }
            $parent = $hostRecord.Parent
            if ($hostRecord.ClusterNameIdentity -eq $true) { $parent = $clusterReferences[$hostRecord.Cluster] }
            if ($parent -and $null -ne $view -and ([String]$view.Name).TrimEnd('.') -ieq $hostRecord.Target.TrimEnd('.') -and $view.Parent.Type -ceq 'ClusterComputeResource' -and $view.Parent.Value -ceq $parent) {
                $connectionState = [String]$view.Runtime.ConnectionState
                $detail = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost ([PSCustomObject]@{ Name = $hostRecord.Target; ConnectionState = $connectionState })
                if ($detail) {
                    $hostRecord | Add-Member -NotePropertyName UnavailableHostDetail -NotePropertyValue $detail -Force
                    continue
                }
                if ($connectionState -ine 'connected') { continue }
                $actual["ESX/$($hostRecord.Id)"] = Get-VcfUpgradePrecheckObservedProductVersion -Component ESX -Product $view.Summary.Config.Product -LegacyVersionFormat:$LegacyVersionFormat
            }
        }
    }
    $nsxGroups = @($Records | Where-Object { $_.Valid -and $_.Component -eq 'NSX' } | Group-Object Id)
    foreach ($group in $nsxGroups) {
        $endpoints = @($group.Group.Target | Sort-Object -Unique)
        if ($endpoints.Count -ne 1) { continue }
        try {
            $version = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $endpoints[0] -Path '/api/v1/node/version' -ErrorAction Stop
            if ($version -isnot [Array] -and $version.product_version -is [String]) { $actual["NSX/$($group.Name)"] = $version.product_version }
        } catch { Write-LogMessage -Type DEBUG -Message "Actual NSX version is unavailable for the owned endpoint." }
    }
    return $actual
}
function Assert-VcfUpgradePrecheckVersionAliasConfiguration {
    <#
        .SYNOPSIS
        Requires complete explicit alias configuration before judging an uncovered build.
        .DESCRIPTION
        Rejects unavailable, conflicting or malformed alias records instead of treating them as absence.
        .PARAMETER Page
        Owning manager alias response.
        .EXAMPLE
        Assert-VcfUpgradePrecheckVersionAliasConfiguration -Page $response
        .NOTES
        Legacy callers retain their original lookup behavior without this strict validator.
    #>

    [CmdletBinding()]
    Param ([Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Page)

    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $Page -AllowEmpty
    $types = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($entry in $Page.Elements) {
        if ($entry.BundleComponentType -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.BundleComponentType) -or -not $types.Add($entry.BundleComponentType) -or $entry.VersionAliases -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Alias component configuration is incomplete or conflicting.') }
        $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($base in $entry.VersionAliases) {
            if ($base.Version -isnot [String] -or $base.Version -notmatch '\A[0-9]+(?:\.[0-9]+){2,5}(?:-[0-9]+)?\z' -or $base.Aliases -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Alias mappings are incomplete.') }
            foreach ($alias in $base.Aliases) {
                if ($alias -isnot [String] -or $alias -notmatch '\A[0-9]+(?:\.[0-9]+){2,5}(?:-[0-9]+)?\z' -or -not $seen.Add($alias.Trim())) { throw [IO.InvalidDataException]::new('Alias identity is missing or ambiguous.') }
            }
        }
    }
}
function Get-VcfUpgradePrecheckVersionAliasSnapshotRow {
    <#
        .SYNOPSIS
        Evaluates existing BOM and alias rules against the shared manager snapshot.
        .DESCRIPTION
        Retains registered alias semantics; aliases do not suppress independent actual-versus-inventory drift. Shared product inventory is not read again.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 version-build contract to validate manager identities.
        .PARAMETER Records
        Shared manager product inventory.
        .PARAMETER Snapshot
        Owning manager domains and connection.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionAliasSnapshotRow -Records $records -Snapshot $snapshot
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $aliasMap = Get-VcfUpgradePrecheckVersionAliasMap -Connection $Snapshot.Connection
    $types = @{ VCENTER = 'VCENTER'; ESX = 'ESX_HOST'; NSX = 'NSX_T_MANAGER' }
    foreach ($domain in $Snapshot.Domains) {
        $bom = @{}
        try { $value = Get-VcfUpgradePrecheckDomainCurrentBom -Connection $Snapshot.Connection -DomainId $domain.Id; if ($value) { $bom = $value } } catch { $bom = @{} }
        $versions = @{}; $componentNames = @($bom.Keys)
        foreach ($component in $types.Keys) { $versions[$component] = Find-VcfUpgradePrecheckBomVersionForComponent -Bom $bom -ComponentType $types[$component] }
        foreach ($record in @($Records | Where-Object { $_.DomainId -ceq $domain.Id -and $types.ContainsKey([String]$_.Component) })) {
            $version = $versions[$record.Component]
            $clusterName = $record.Cluster; if (-not $clusterName) { $clusterName = 'N/A' }
            $row = New-VcfUpgradePrecheckVersionAliasRow -Domain $record.Domain -Cluster $clusterName -Component $record.Component -ComponentType $types[$record.Component] -Target ([String]$record.Target) -InstalledVersion $record.Version -BomVersion $version -BomComponentNames $componentNames -AliasMap $aliasMap
            $row | Add-Member -NotePropertyName Status -NotePropertyValue 'Fail'
            $row | Add-Member -NotePropertyName ResourceId -NotePropertyValue $record.Id
            $managerValid = $record.Valid; $managerReason = $record.InvalidReason
            if ($record.Component -eq 'ESX' -and $null -ne $record.ManagerIdentityValid) { $managerValid = $record.ManagerIdentityValid; $managerReason = $record.ManagerIdentityInvalidReason }
            if ($managerValid -and $record.UnavailableHostDetail) {
                $row.Status = 'Skipped'; $row.Covered = $null; $row.Note = [String]$record.UnavailableHostDetail
                $row
                continue
            }
            if ($managerValid -and $version -and (ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $record.Component -Version ([String]$record.Version) -LegacyVersionFormat:$LegacyVersionFormat)) {
                $row.Status = 'Fail'; if ($row.Covered) { $row.Status = 'Pass' }
            } else {
                $row.Note = 'BOM reference or complete owned manager version evidence is unavailable; alias coverage cannot be assessed.'
                if (-not $managerValid -and $managerReason) { $row.Note = "$managerReason Alias coverage cannot be assessed." }
                if ($managerValid -or $record.Component -ne 'NSX') { $row.Status = 'Error' }
                $row.Covered = $null
            }
            $row
        }
    }
}
function ConvertTo-VcfUpgradePrecheckInventoryConsistencyReportRow {
    <#
        .SYNOPSIS
        Preserves consistent scalar report columns for independent version findings.
        .DESCRIPTION
        The first row defines table columns, so alias, drift and collection rows use one schema.
        .PARAMETER Assessment
        Independent assessment label.
        .PARAMETER Row
        Alias, native comparison or collection finding.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckInventoryConsistencyReportRow -Row $finding -Assessment 'Actual versus manager inventory'
        .NOTES
        Null alias verdicts remain null on observations that do not evaluate aliases.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Assessment,
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    return [PSCustomObject]@{
        Domain = [String]$Row.Domain; Cluster = [String]$Row.Cluster
        Component = [String]$Row.Component; Target = [String]$Row.Target
        ResourceId = [String]$Row.ResourceId; Assessment = $Assessment
        ManagerVersion = [String]$Row.InstalledVersion; ActualVersion = [String]$Row.ActualVersion
        ExpectedBomVersion = [String]$Row.ExpectedBomVersion
        AliasApplied = $Row.AliasApplied; Covered = $Row.Covered
        Drift = [String]$Row.Drift; Exemption = [String]$Row.Exemption
        Status = [String]$Row.Status; Note = [String]$Row.Note
    }
}
function Invoke-VcfUpgradePrecheckInventoryVersionConsistency {
    <#
        .SYNOPSIS
        Combines existing alias policy with independent read-only product consistency evidence.
        .DESCRIPTION
        Read-only evidence; no inventory synchronization or product changes.
        .PARAMETER CheckLcmVersionSyncRequired
        Verified native exemption-check setting.
        .PARAMETER Context
        Owning manager and selected-domain context.
        .PARAMETER DisplayName
        Optional check label.
        .PARAMETER MaxConcurrentHosts
        Existing ESX concurrency setting for private unassigned-host API reads.
        .PARAMETER VersionSyncEvidence
        Exact resource/version-bound independently verified exemption results.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckInventoryVersionConsistency -Context $context
        .NOTES
        Parameters in the example are supplied by the owning check collector.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Nullable[Bool]]$CheckLcmVersionSyncRequired = $null,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts=10,
        [Parameter()] [Hashtable]$VersionSyncEvidence = @{}
    )

    $started = Get-Date; $rows = [Collections.Generic.List[Object]]::new()
    $arguments = @{ CheckId = 'sddc_version_alias_check'; TargetComponent = $Context.SddcManagerFqdn; StartedAt = $started; DisplayName = $DisplayName }
    $legacy=$Context.Mode -eq 'VCF5'
    $hostNameIdentity = $Context.Mode -eq 'VCF9' -and $Context.VcfVersion -is [String] -and $Context.VcfVersion -match '\A9\.0\.(?:0|2)(?:\.[0-9]+){0,2}(?:-[0-9]+)?\z'
    try { $snapshot = Get-VcfUpgradePrecheckVersionDriftInventory -Context $Context; $records = @(Get-VcfUpgradePrecheckVersionDriftRecord -Snapshot $snapshot -HostNameIdentity:$hostNameIdentity -LegacyHostIdentity:$legacy) }
    catch { return New-VcfUpgradePrecheckResult @arguments -Status Fail -Blocking:$false -Detail 'Complete owning-manager topology could not be established for inventory consistency. Restore API access and resolve ownership before rerunning.' -CompletedAt (Get-Date) }
    $records += @(Get-VcfUpgradePrecheckVxRailVersionRecord -Context $Context -Snapshot $snapshot)
    $actual = Get-VcfUpgradePrecheckVersionDriftObservation -Context $Context -Records $records -LegacyVersionFormat:$legacy
    $vxrail = Get-VcfUpgradePrecheckVxRailVersionObservation -Context $Context -Records $records -Snapshot $snapshot
    foreach ($key in $vxrail.Keys) { $actual[$key] = $vxrail[$key] }
    $direct=Get-VcfUpgradePrecheckUnassignedHostVersionObservation -Context $Context -Records $records -LegacyVersionFormat:$legacy -MaxConcurrentHosts $MaxConcurrentHosts
    foreach ($key in $direct.Keys) { $actual[$key]=$direct[$key] }
    $automatic = Get-VcfUpgradePrecheckAutomaticVersionSyncEvidence -Actual $actual -CheckLcmVersionSyncRequired $CheckLcmVersionSyncRequired -Context $Context -Records $records -VersionSyncEvidence $VersionSyncEvidence
    $resolvedEvidence = @{}
    foreach ($key in $VersionSyncEvidence.Keys) { $resolvedEvidence[$key] = $VersionSyncEvidence[$key] }
    foreach ($key in $automatic.Keys) { if (-not $resolvedEvidence.ContainsKey($key)) { $resolvedEvidence[$key] = $automatic[$key] } }
    try {
        foreach ($row in @(Get-VcfUpgradePrecheckVersionAliasSnapshotRow -Records $records -Snapshot $snapshot -LegacyVersionFormat:$legacy)) {
            $rows.Add((ConvertTo-VcfUpgradePrecheckInventoryConsistencyReportRow -Row $row -Assessment 'BOM/version alias coverage'))
        }
    } catch { $snapshot.Errors['Version aliases'] = 'Complete alias configuration is unavailable; actual inventory observations remain independent.' }
    foreach ($record in $records) {
        $observed = [String]$actual["$($record.Component)/$($record.Id)"]
        $row = New-VcfUpgradePrecheckInventoryDriftRow -ActualVersion $observed -LegacyVersionFormat:$legacy -CheckLcmVersionSyncRequired $CheckLcmVersionSyncRequired -Manager $Context.SddcManagerFqdn -Record $record -VersionSyncEvidence $resolvedEvidence
        $rows.Add((ConvertTo-VcfUpgradePrecheckInventoryConsistencyReportRow -Row $row -Assessment $row.Assessment))
    }
    foreach ($source in $snapshot.Errors.Keys) {
        $errorRow = [PSCustomObject]@{ Domain = 'Inventory'; Component = $source; Target = $Context.SddcManagerFqdn; Status = 'Fail'; Note = $snapshot.Errors[$source] }
        $rows.Add((ConvertTo-VcfUpgradePrecheckInventoryConsistencyReportRow -Row $errorRow -Assessment 'Collection coverage'))
    }
    if ($rows.Count -eq 0) { return New-VcfUpgradePrecheckResult @arguments -Status Fail -Blocking:$false -Detail 'No owned component records could be assessed.' -CompletedAt (Get-Date) }
    $status = 'Skipped'
    foreach ($candidate in @('Fail','Error','Warning','Pass')) { if ($candidate -in $rows.Status) { $status = $candidate; break } }
    $blocking = @($rows | Where-Object { $_.Assessment -eq 'BOM/version alias coverage' -and $_.Status -eq 'Fail' -and $_.Covered -eq $false }).Count -gt 0
    return New-VcfUpgradePrecheckResult @arguments -Status $status -Blocking:$blocking -Rows $rows.ToArray() -Detail 'BOM/alias coverage and actual-versus-manager inventory are independent. Assigned drift warnings require a verified unexempt decision; unavailable upgrade exemptions report Fail. Native unassigned-host comparisons have no upgrade exemption. No inventory synchronization or updates run.' -CompletedAt (Get-Date)
}
#endregion
