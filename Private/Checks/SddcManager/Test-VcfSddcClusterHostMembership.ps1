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
#region SDDC Manager and vCenter host membership
function Get-VcfUpgradePrecheckSddcMembershipInventory {
    <#
        .SYNOPSIS
        Reads complete manager topology once for a membership assessment.
        .DESCRIPTION
        Reuses unpaginated-list validation and binds both SDK reads to one owning connection.
        Host collection is deferred until the selected domain is known.
        .PARAMETER Context
        Authenticated owning manager context.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcMembershipInventory -Context $context
        .NOTES
        The private snapshot contains the existing connection and must not be serialized.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Context)

    $owners = @($Context.SddcManagerConnection)
    if ($owners.Count -ne 1 -or $null -eq $owners[0]) { throw [ArgumentException]::new('Membership inventory requires one owning manager connection.') }
    $domains = Invoke-VcfGetDomains -Server $owners -ErrorAction Stop
    $clusters = Invoke-VcfGetClusters -Server $owners -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domains -AllowEmpty
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $clusters -AllowEmpty
    return [PSCustomObject]@{ Connection = $owners[0]; Domains = @($domains.Elements); Clusters = @($clusters.Elements) }
}
function Get-VcfUpgradePrecheckSddcMembershipScope {
    <#
        .SYNOPSIS
        Joins one selected vCenter to its unique owning domain and managed cluster IDs.
        .DESCRIPTION
        Uses exact domain and vCenter references rather than cluster display names or local IDs alone.
        A cluster without a vCenter reference is owned by the selected vCenter only when its domain lists exactly one vCenter.
        .PARAMETER Inventory
        Private complete manager topology snapshot.
        .PARAMETER Server
        Exact selected vCenter hostname.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcMembershipScope -Inventory $snapshot -Server 'vc.example.com'
        .NOTES
        Unselected vCenters are not queried. Missing or conflicting ownership is unavailable evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $ownerMatches = @(foreach ($domain in $Inventory.Domains) {
        foreach ($vcenter in @($domain.VCenters)) {
            if ($null -ne $vcenter -and $vcenter.Fqdn -is [String] -and $vcenter.Fqdn.TrimEnd('.') -ieq $Server.TrimEnd('.')) {
                [PSCustomObject]@{ Domain = $domain; Vcenter = $vcenter }
            }
        }
    })
    if ($ownerMatches.Count -ne 1) { throw [IO.InvalidDataException]::new('The selected vCenter has no unique owning manager domain.') }
    $domain = $ownerMatches[0].Domain; $vcenter = $ownerMatches[0].Vcenter
    if ($domain.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Id) -or
        $domain.Name -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Name) -or
        $vcenter.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($vcenter.Id)) { throw [IO.InvalidDataException]::new('Domain or vCenter identity is unavailable.') }
    $clusters = @($Inventory.Clusters | Where-Object { $_.Domain.Id -ceq $domain.Id })
    $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $references = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $singleVcenterDomain = @($domain.VCenters).Count -eq 1
    foreach ($cluster in $clusters) {
        $clusterVcenterId = $cluster.Vcenter.Id
        $vcenterOwned = $singleVcenterDomain
        if ($null -ne $clusterVcenterId) { $vcenterOwned = $clusterVcenterId -ceq $vcenter.Id }
        if ($cluster.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($cluster.Id) -or -not $ids.Add($cluster.Id) -or
            $cluster.ManagedObjectReferenceId -isnot [String] -or [String]::IsNullOrWhiteSpace($cluster.ManagedObjectReferenceId) -or
            -not $references.Add($cluster.ManagedObjectReferenceId) -or -not $vcenterOwned -or
            $cluster.Name -isnot [String] -or [String]::IsNullOrWhiteSpace($cluster.Name)) { throw [IO.InvalidDataException]::new('Managed cluster identity or ownership is incomplete or conflicting.') }
    }
    if ($clusters.Count -eq 0) { throw [IO.InvalidDataException]::new('The owning domain reports no managed clusters to compare.') }
    return [PSCustomObject]@{ Domain = $domain; Clusters = $clusters; Connection = $Inventory.Connection }
}
function Get-VcfUpgradePrecheckClusterMembershipEvidence {
    <#
        .SYNOPSIS
        Validates direct membership identities without counting duplicate or wrong-type children.
        .DESCRIPTION
        Missing required property surfaces and invalid references remain unverified. Native optional
        null membership arrays represent empty containers. All child connection states count equally.
        .PARAMETER Container
        One native compute cluster or datastore cluster view.
        .PARAMETER Kind
        The native container/member pairing to validate.
        .EXAMPLE
        Get-VcfUpgradePrecheckClusterMembershipEvidence -Container $view -Kind Compute
        .NOTES
        Returns distinct child IDs for cross-container ownership validation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Container,
        [Parameter(Mandatory = $true)] [ValidateSet('Compute','Storage')] [String]$Kind
    )

    $containerType = 'ClusterComputeResource'
    $childType = 'HostSystem'
    $memberProperty = 'Host'
    if ($Kind -eq 'Storage') { $containerType = 'StoragePod'; $childType = 'Datastore'; $memberProperty = 'ChildEntity' }
    $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $isValid = $null -ne $Container -and $Container.MoRef.Type -ceq $containerType -and
        $Container.MoRef.Value -is [String] -and -not [String]::IsNullOrWhiteSpace($Container.MoRef.Value) -and
        $Container.Name -is [String] -and -not [String]::IsNullOrWhiteSpace($Container.Name) -and
        $Container.PSObject.Properties.Match($memberProperty).Count -eq 1
    $members = @()
    if ($isValid -and $null -ne $Container.$memberProperty) { $members = @($Container.$memberProperty) }
    foreach ($member in $members) {
        if ($null -eq $member -or $member.Type -cne $childType -or $member.Value -isnot [String] -or
            [String]::IsNullOrWhiteSpace($member.Value) -or -not $ids.Add($member.Value)) { $isValid = $false }
    }
    return [PSCustomObject]@{ Name = [String]$Container.Name; Id = [String]$Container.MoRef.Value; IsValid = $isValid; ChildIds = @($ids) }
}
function Get-VcfUpgradePrecheckSddcClusterMembershipRow {
    <#
        .SYNOPSIS
        Compares one managed cluster's complete host membership using the native ACTIVE exemption.
        .DESCRIPTION
        Requires complete native cluster references and matching host views. An ACTIVE manager-only
        host or vCenter-only host fails. Known nonactive manager-only hosts are excluded; unknown
        configuration state is Fail. Does not assess power, connection, version or upgrade paths.
        .PARAMETER Cluster
        Manager cluster with exact owning domain and native managed object reference.
        .PARAMETER ManagerHosts
        Complete domain-filtered public manager host inventory.
        .PARAMETER NativeCluster
        One owning-vCenter ClusterComputeResource view.
        .PARAMETER NativeHosts
        Complete owning-vCenter HostSystem views including Name and Parent.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcClusterMembershipRow -Cluster $cluster -ManagerHosts $hosts -NativeCluster $view -NativeHosts $views
        .NOTES
        Normalizes hostname case and trailing dots without DNS alias guesses. Buffers before return.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$ManagerHosts,
        [Parameter(Mandatory = $true)] [PSObject]$NativeCluster,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$NativeHosts
    )

    $evidence = Get-VcfUpgradePrecheckClusterMembershipEvidence -Container $NativeCluster -Kind Compute
    if (-not $evidence.IsValid -or $evidence.Id -cne $Cluster.ManagedObjectReferenceId) { throw [IO.InvalidDataException]::new('Owning vCenter cluster membership references are incomplete.') }
    $actual = @($NativeHosts | Where-Object { $_.Parent.Type -ceq 'ClusterComputeResource' -and $_.Parent.Value -ceq $evidence.Id })
    if ($actual.Count -ne $evidence.ChildIds.Count) { throw [IO.InvalidDataException]::new('Native host views do not cover every cluster member.') }
    $nativeIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $native = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::OrdinalIgnoreCase)
    $managed = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($hostView in $actual) {
        if ($hostView.MoRef.Type -cne 'HostSystem' -or $hostView.MoRef.Value -cnotin $evidence.ChildIds -or
            -not $nativeIds.Add($hostView.MoRef.Value) -or $hostView.Name -isnot [String] -or
            [String]::IsNullOrWhiteSpace($hostView.Name) -or $hostView.Name -cne $hostView.Name.Trim()) { throw [IO.InvalidDataException]::new('Native host identity is incomplete or duplicated.') }
        $name = $hostView.Name.TrimEnd('.')
        if ([String]::IsNullOrWhiteSpace($name)) { throw [IO.InvalidDataException]::new('Native host name is empty after normalization.') }
        if (-not $native.TryAdd($name, $hostView)) { throw [IO.InvalidDataException]::new('Native host names are ambiguous.') }
        [Void]$names.Add($name)
    }
    foreach ($hostRecord in @($ManagerHosts | Where-Object { $_.Cluster.Id -ceq $Cluster.Id })) {
        if ($hostRecord.Fqdn -isnot [String] -or [String]::IsNullOrWhiteSpace($hostRecord.Fqdn) -or
            $hostRecord.Fqdn -cne $hostRecord.Fqdn.Trim() -or $hostRecord.Domain.Id -cne $Cluster.Domain.Id) { throw [IO.InvalidDataException]::new('Manager host identity or domain ownership is incomplete.') }
        $name = $hostRecord.Fqdn.TrimEnd('.')
        if ([String]::IsNullOrWhiteSpace($name)) { throw [IO.InvalidDataException]::new('Manager host name is empty after normalization.') }
        if (-not $managed.TryAdd($name, $hostRecord)) { throw [IO.InvalidDataException]::new('Manager host names are ambiguous.') }
        [Void]$names.Add($name)
    }
    $knownStates = @('ACTIVE', 'ACTIVATING', 'UPGRADING', 'DISABLED', 'ERROR', 'SKIPPED', 'DEACTIVATING', 'EXPANDING', 'SHRINKING', 'CREATING')
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($name in @($names | Sort-Object)) {
        $inManager = $managed.ContainsKey($name); $inVcenter = $native.ContainsKey($name)
        $state = 'Not applicable'; $status = 'Pass'; $detail = 'Host is present in both cluster inventories.'
        if ($inManager) {
            $state = [String]$managed[$name].ConfigurationStatus
            if ($state -notin $knownStates) { $status = 'Fail'; $detail = 'Manager host configuration state is missing or unknown.' }
            elseif (-not $inVcenter -and $state -ieq 'ACTIVE') { $status = 'Fail'; $detail = 'ACTIVE manager host is absent from the owning vCenter cluster.' }
            elseif (-not $inVcenter) { $status = 'Skipped'; $detail = 'Nonactive manager host is excluded from the missing-in-vCenter predicate.' }
        } else { $status = 'Fail'; $detail = 'vCenter cluster host is absent from the owning manager cluster inventory.' }
        $rows.Add([PSCustomObject]@{ Cluster = $Cluster.Name; ClusterId = $Cluster.Id; Host = $name; InSDDCManager = $inManager; InVCenter = $inVcenter; ConfigurationStatus = $state; Status = $status; Detail = $detail })
    }
    if ($rows.Count -eq 0) { $rows.Add([PSCustomObject]@{ Cluster = $Cluster.Name; ClusterId = $Cluster.Id; Host = ''; InSDDCManager = $false; InVCenter = $false; ConfigurationStatus = 'Not applicable'; Status = 'Pass'; Detail = 'Both complete cluster inventories contain zero hosts; host readiness is not assessed.' }) }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckSddcMembershipOutcome {
    <#
        .SYNOPSIS
        Collects one selected domain and preserves independent cluster comparisons.
        .DESCRIPTION
        Reads domain-filtered manager hosts and two bulk owning-vCenter view sets. No per-host
        commands, authentication changes, inventory synchronization or precheck tasks are invoked.
        .PARAMETER Inventory
        Complete private manager topology snapshot.
        .PARAMETER Server
        Explicit selected vCenter hostname.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcMembershipOutcome -Inventory $snapshot -Server 'vc.example.com'
        .NOTES
        Complete manager/vCenter identities are required before absence can establish a mismatch.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    try {
        $scope = Get-VcfUpgradePrecheckSddcMembershipScope -Inventory $Inventory -Server $Server
        $managerHosts = @(Get-VcfUpgradePrecheckSddcHostInventory -Connection $scope.Connection -DomainId $scope.Domain.Id -MaximumPages 20)
        foreach ($hostRecord in $managerHosts) {
            if ($hostRecord.Domain.Id -cne $scope.Domain.Id -or $hostRecord.Cluster.Id -cnotin $scope.Clusters.Id) { throw [IO.InvalidDataException]::new('Host inventory does not belong to the selected domain and cluster scope.') }
        }
        $clusters = @(Get-View -ViewType ClusterComputeResource -Property Name,Host -Server $Server -ErrorAction Stop)
        $hosts = @(Get-View -ViewType HostSystem -Property Name,Parent -Server $Server -ErrorAction Stop)
        if ($null -in $clusters -or $null -in $hosts) { throw [IO.InvalidDataException]::new('Native membership inventory contains null records.') }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Membership collection failed for '$Server': $($_.Exception.Message)"
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify complete owned manager/vCenter membership. Restore API access and resolve missing or conflicting topology identities.'; Rows = @() }
    }
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($cluster in $scope.Clusters) {
        try {
            $matching = @($clusters | Where-Object { $_.MoRef.Type -ceq 'ClusterComputeResource' -and $_.MoRef.Value -ceq $cluster.ManagedObjectReferenceId })
            if ($matching.Count -ne 1) { throw [IO.InvalidDataException]::new('No unique owning native cluster was found.') }
            foreach ($row in @(Get-VcfUpgradePrecheckSddcClusterMembershipRow -Cluster $cluster -ManagerHosts $managerHosts -NativeCluster $matching[0] -NativeHosts $hosts)) { $rows.Add($row) }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Cluster '$($cluster.Name)' membership could not be established: $($_.Exception.Message)"
            $rows.Add([PSCustomObject]@{ Cluster = $cluster.Name; ClusterId = $cluster.Id; Status = 'Fail'; Detail = 'Complete matching cluster membership could not be established; absence is not inferred from incomplete evidence.' })
        }
    }
    $status = 'Pass'
    if (@($rows | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
    elseif (@($rows | Where-Object Status -ne 'Skipped').Count -eq 0) { $status = 'Skipped' }
    $skipReason = ''
    if ($status -eq 'Skipped') { $skipReason = 'only nonactive manager hosts' }
    $projected = @($rows | Select-Object @{ Name = 'Domain'; Expression = { $scope.Domain.Name } },Cluster,Host,InSDDCManager,InVCenter,ConfigurationStatus,Status,Detail)
    return [PSCustomObject]@{ Status = $status; Detail = 'Compared managed cluster host membership with the owning vCenter; native nonactive-host exclusions and independent errors are retained.'; Rows = $projected; SkipReasonTag = $skipReason }
}
function Test-VcfSddcClusterHostMembership {
    <#
        .SYNOPSIS
        Checks manager and vCenter host membership for every selected VCF9 domain.
        .DESCRIPTION
        Reuses complete manager inventory and native cluster reference validation. Matches exact
        owning domains/clusters before comparing host names; a single owning manager is valid.
        .PARAMETER Context
        Authenticated VCF9 manager context with selected-domain execution scope.
        .PARAMETER DisplayName
        Optional display-name override.
        .EXAMPLE
        Test-VcfSddcClusterHostMembership -Context $context
        .NOTES
        Does not validate product-version drift or mutate either inventory. Live validation pending.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    if ($Context.Mode -ne 'VCF9') { return New-VcfUpgradePrecheckResult -CheckId 'sddc_cluster_host_membership' -Status Skipped -Detail 'This native host-membership adaptation applies to VCF 9.' -SkipReasonTag 'VCF9 membership scope' -Component 'SDDC Manager' }
    $inventory = $null
    try { $inventory = Get-VcfUpgradePrecheckSddcMembershipInventory -Context $Context } catch { $inventory = $null }
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'sddc_cluster_host_membership' -Area 'SDDC Manager' -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        if ($null -eq $inventory) { return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Complete owning-manager topology inventory could not be read. Restore the manager connection and API access, then rerun.'; Rows = @() } }
        Get-VcfUpgradePrecheckSddcMembershipOutcome -Inventory $inventory -Server $VCenterFqdn
    }
}
#endregion
