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
#region Host Profile deprecation
function Get-VcfUpgradePrecheckHostProfileCompliance {
    <#
        .SYNOPSIS
        Reads cached per-entity compliance status and entity names for attached Host Profiles.
        .DESCRIPTION
        Calls the read-only ProfileComplianceManager QueryComplianceStatus method, which returns
        the last stored result and never starts a compliance check. Any failure returns empty
        evidence because compliance is informational only.
        .PARAMETER Server
        Explicit owning vCenter connection target.
        .PARAMETER ComplianceManager
        ProfileComplianceManager reference from the service content.
        .PARAMETER ProfileReference
        Host Profile references to query.
        .PARAMETER EntityReference
        Attached cluster and host references to query.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostProfileCompliance -Server 'vc.example.com' -ComplianceManager $manager -ProfileReference $profiles -EntityReference $entities
        .NOTES
        No compliance task, remediation or profile change is requested.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$ComplianceManager,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$ProfileReference,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$EntityReference
    )

    $names = @{}
    $results = @()
    if ($EntityReference.Count -eq 0) { return [PSCustomObject]@{ EntityNames = $names; ComplianceResults = $results } }
    try {
        foreach ($view in @(Get-View -Id $EntityReference -Server $Server -Property Name -ErrorAction Stop)) { $names[[String]$view.MoRef.Value] = [String]$view.Name }
        $manager = Get-View -Id $ComplianceManager -Server $Server -ErrorAction Stop
        $results = @($manager.QueryComplianceStatus($ProfileReference, $EntityReference))
    } catch {
        $results = @()
    }
    return [PSCustomObject]@{ EntityNames = $names; ComplianceResults = $results }
}
function Get-VcfUpgradePrecheckHostProfileInventory {
    <#
        .SYNOPSIS
        Reads the owning vCenter Host Profile inventory, attachments and cached compliance.
        .DESCRIPTION
        Enumerates the authoritative HostProfileManager profile references, including unattached
        profiles, then fetches their names and attached entities in one batch. Cached compliance
        for the attached entities is collected best-effort.
        .PARAMETER Server
        Explicit owning vCenter connection target.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostProfileInventory -Server 'vc.example.com'
        .NOTES
        No profile execution, compliance task, export, update or removal is requested.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $service = @(Get-View -Id ServiceInstance -Server $Server -Property Content.HostProfileManager,Content.ComplianceManager -ErrorAction Stop)
    if ($service.Count -ne 1 -or $null -eq $service[0].Content.HostProfileManager -or $service[0].Content.HostProfileManager.Type -cne 'HostProfileManager') { throw [IO.InvalidDataException]::new('The owning Host Profile manager reference is unavailable.') }
    $manager = @(Get-View -Id $service[0].Content.HostProfileManager -Server $Server -Property Profile -ErrorAction Stop)
    if ($manager.Count -ne 1 -or $manager[0].PSObject.Properties.Match('Profile').Count -ne 1) { throw [IO.InvalidDataException]::new('The Host Profile inventory list is unavailable.') }
    $references = @($manager[0].Profile)
    if ($null -eq $manager[0].Profile) { $references = @() }
    $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($reference in $references) {
        if ($null -eq $reference -or $reference.Type -cne 'HostProfile' -or $reference.Value -isnot [String] -or [String]::IsNullOrWhiteSpace($reference.Value) -or -not $ids.Add($reference.Value)) { throw [IO.InvalidDataException]::new('The Host Profile inventory contains invalid or duplicate identities.') }
    }
    $profiles = @()
    if ($references.Count -gt 0) { $profiles = @(Get-View -Id $references -Server $Server -Property Name,Entity -ErrorAction Stop) }
    $attachedProfiles = [Collections.Generic.List[Object]]::new()
    $entities = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::Ordinal)
    foreach ($hostProfile in $profiles) {
        $attached = @($hostProfile.Entity | Where-Object { $null -ne $_ -and $_.Type -cin @('ClusterComputeResource', 'HostSystem') })
        if ($attached.Count -gt 0) { $attachedProfiles.Add($hostProfile.MoRef) }
        foreach ($entity in $attached) { if (-not $entities.ContainsKey($entity.Value)) { $entities[$entity.Value] = $entity } }
    }
    $compliance = Get-VcfUpgradePrecheckHostProfileCompliance -Server $Server -ComplianceManager $service[0].Content.ComplianceManager -ProfileReference @($attachedProfiles) -EntityReference @($entities.Values)
    $clusters = @()
    $clusterInventoryIncomplete = $false
    try {
        $clusters = @(Get-View -ViewType ClusterComputeResource -Server $Server -Property Name,Host,ConfigManagerEnabled -ErrorAction Stop)
    } catch {
        $clusterInventoryIncomplete = $true
    }
    return [PSCustomObject]@{
        ExpectedIds = @($ids); Profiles = $profiles; EntityNames = $compliance.EntityNames; ComplianceResults = $compliance.ComplianceResults
        Clusters = $clusters; ClusterInventoryIncomplete = $clusterInventoryIncomplete
    }
}
function Get-VcfUpgradePrecheckHostProfileAdditionalClusterRow {
    <#
        .SYNOPSIS
        Reports configuration management for clusters without a directly attached Host Profile.
        .DESCRIPTION
        A Host Profile on a member host warns. Incomplete Host Profile inventory leaves
        attachment status unverified for otherwise passing clusters.
        .PARAMETER Cluster
        Cluster views with configuration management and host membership.
        .PARAMETER Attachment
        Verified Host Profile attachment rows.
        .PARAMETER AttachmentIncomplete
        Indicates whether any Host Profile attachment data is missing.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostProfileAdditionalClusterRow -Cluster $clusters -Attachment $rows
        .NOTES
        Uses the cluster's configuration management flag without reading profile contents.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Object[]]$Cluster,
        [Parameter()] [Object[]]$Attachment,
        [Parameter()] [Switch]$AttachmentIncomplete
    )

    $attachedClusters = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $attachedHosts = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($row in $Attachment) {
        if ($row.EntityType -eq 'Cluster') { $null = $attachedClusters.Add($row.EntityId) }
        else { $null = $attachedHosts.Add($row.EntityId) }
    }
    foreach ($view in $Cluster) {
        $id = [String]$view.MoRef.Value
        if (-not $id -or $attachedClusters.Contains($id)) { continue }

        $status = 'Pass'
        $configuration = if ($view.ConfigManagerEnabled) { 'vSphere Configuration Profiles' } else { 'None' }
        $profiledHost = $view.Host | Where-Object { $attachedHosts.Contains([String]$_.Value) } | Select-Object -First 1
        if ($profiledHost) {
            $status = 'Warning'
            $configuration = if ($view.ConfigManagerEnabled) {
                'vSphere Configuration Profiles and Host Profile on a member host'
            } else {
                'Host Profile on a member host'
            }
        } elseif ($AttachmentIncomplete) {
            $status = 'Fail'
            $configuration = 'Unverified'
        }
        [PSCustomObject]@{
            Entity = $view.Name; EntityType = 'Cluster'; EntityId = $id; Configuration = $configuration
            Profile = ''; ProfileId = ''; ComplianceStatus = ''; LastComplianceCheck = ''; Status = $status; Detail = ''
        }
    }
}
function Get-VcfUpgradePrecheckHostProfileOutcome {
    <#
        .SYNOPSIS
        Warns for each cluster or host using a Host Profile, or passes when none is in use.
        .DESCRIPTION
        A profile is in use when its Entity list holds at least one cluster or host; each
        profile and entity pair is one Warning row. Unattached profiles are counted in the
        summary. The report also shows how clusters without an attached profile are managed.
        Incomplete inventory fails the check and preserves verified attachment rows.
        The cached compliance status and last check time of each pair
        are reported as information and never change the result.
        .PARAMETER Inventory
        Authoritative references, collected Host Profile views, entity names and cached
        compliance results from one owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostProfileOutcome -Inventory $inventory
        .NOTES
        No compliance check is run; cached status is read as is. Versions and reference-host
        validity are not assessed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory
    )

    $deprecationDetail = 'Host Profiles remain supported in VCF 9.0 and VCF 9.1. They are deprecated and will be removed in future versions. Migrate this configuration to vSphere Configuration Profiles (VCP).'
    $views = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::Ordinal)
    foreach ($hostProfile in $Inventory.Profiles) {
        $id = [String]$hostProfile.MoRef.Value
        if ($hostProfile.MoRef.Type -ceq 'HostProfile' -and -not $views.ContainsKey($id)) { $views[$id] = $hostProfile }
    }
    $cached = @{}
    foreach ($result in @($Inventory.ComplianceResults)) {
        if ($null -ne $result -and $null -ne $result.Profile -and $null -ne $result.Entity) { $cached["$($result.Profile.Value)|$($result.Entity.Value)"] = $result }
    }
    $clusterNames = @{}
    foreach ($cluster in $Inventory.Clusters) {
        $clusterNames[[String]$cluster.MoRef.Value] = $cluster.Name
    }
    $entityTypes = @{ ClusterComputeResource = 'Cluster'; HostSystem = 'Host' }
    $rows = [Collections.Generic.List[Object]]::new()
    $attachedProfileCount = 0
    $missingProfileCount = 0
    foreach ($id in $Inventory.ExpectedIds) {
        if (-not $views.ContainsKey($id) -or $null -eq $views[$id].PSObject.Properties['Entity']) {
            $missingProfileCount++
            continue
        }
        $attached = @($views[$id].Entity | Where-Object { $null -ne $_ -and $entityTypes.ContainsKey([String]$_.Type) })
        if ($attached.Count -eq 0) { continue }
        $attachedProfileCount++
        $name = ''
        if ($views[$id].Name -is [String]) { $name = $views[$id].Name }
        foreach ($entity in $attached) {
            $entityId = [String]$entity.Value
            $entityName = $Inventory.EntityNames[$entityId] ?? $clusterNames[$entityId] ?? ''
            $compliance = 'unknown'
            $checked = ''
            $entry = $cached["$id|$($entity.Value)"]
            if ($null -ne $entry -and $entry.ComplianceStatus -is [String] -and -not [String]::IsNullOrWhiteSpace($entry.ComplianceStatus)) { $compliance = $entry.ComplianceStatus }
            if ($null -ne $entry -and $null -ne $entry.CheckTime) { $checked = ([DateTime]$entry.CheckTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
            $rows.Add([PSCustomObject]@{
                Entity = $entityName; EntityType = $entityTypes[[String]$entity.Type]; EntityId = $entityId; Configuration = 'Host Profile'
                Profile = $name; ProfileId = $id; ComplianceStatus = $compliance; LastComplianceCheck = $checked; Status = 'Warning'; Detail = $deprecationDetail
            })
        }
    }
    $attachmentCount = $rows.Count
    $rows.AddRange(@(Get-VcfUpgradePrecheckHostProfileAdditionalClusterRow -Cluster $Inventory.Clusters -Attachment $rows.ToArray() -AttachmentIncomplete:($missingProfileCount -gt 0)))
    $orderedRows = @($rows | Sort-Object EntityType, Entity, EntityId, ProfileId)
    if ($missingProfileCount -gt 0) {
        return [PSCustomObject]@{
            Status = 'Fail'
            Detail = "Could not verify attachment for $missingProfileCount Host Profile(s) listed by the owning vCenter. Verify inventory-read permissions and rerun."
            Rows = $orderedRows
        }
    }
    if ($Inventory.ClusterInventoryIncomplete) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not read cluster configuration management from vCenter. Verified Host Profile attachments are shown.'; Rows = $orderedRows }
    }
    $unattached = @($Inventory.ExpectedIds).Count - $attachedProfileCount
    if ($attachmentCount -eq 0) {
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "No Host Profile is attached to a cluster or host on this vCenter ($unattached unattached profiles)."; Rows = $orderedRows }
    }
    return [PSCustomObject]@{ Status = 'Warning'; Detail = "$deprecationDetail $attachedProfileCount Host Profile(s) are attached to $attachmentCount cluster(s) or host(s)."; Rows = $orderedRows }
}
function Test-VcfVcenterHostProfileVersion {
    <#
        .SYNOPSIS
        Warns when a cluster or host on the owning vCenter uses a deprecated Host Profile.
        .DESCRIPTION
        Uses public read-only inventory without root/GuestOS access. Applies to VCF 5, VCF 9 and
        standalone vSphere environments alike.
        .PARAMETER Context
        Current owning manager or standalone vSphere context.
        .PARAMETER DisplayName
        Optional report display name.
        .EXAMPLE
        Test-VcfVcenterHostProfileVersion -Context $context
        .NOTES
        Unattached profiles are counted but do not warn. No profile or host changes occur.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_host_profile_version' -Area vCenter -DisplayName $DisplayName -Body {
        $VCenterFqdn = $args[1]
        try {
            $inventory = Get-VcfUpgradePrecheckHostProfileInventory -Server $VCenterFqdn
            return Get-VcfUpgradePrecheckHostProfileOutcome -Inventory $inventory
        } catch {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not read complete Host Profile inventory from the owning vCenter. Verify inventory-read permissions and connectivity, then rerun.'; Rows = @() }
        }
    }
}
#endregion
