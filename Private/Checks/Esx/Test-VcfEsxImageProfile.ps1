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
function Get-VcfUpgradePrecheckEsxImageView {
    <#
        .SYNOPSIS
        Reads image inventory properties in bounded batches.
        .DESCRIPTION
        Deduplicates managed object IDs and stops immediately when a request fails.
        .PARAMETER BatchSize
        Maximum managed objects per request, from 1 through 32; defaults to 32.
        .PARAMETER Id
        PowerCLI managed object IDs. Empty input performs no requests.
        .PARAMETER Property
        Explicit view properties to retrieve.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageView -Id @('HostSystem-host-1') -Property Parent -Server 'vc.example.com'
        .NOTES
        Inventory requests are sequential; a timed-out request is retried once. Live response size, memory, latency, and timeout
        limits are unmeasured; request-count tests establish grouping only.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Id,
        [Parameter(Mandatory = $true)] [String[]]$Property,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $uniqueIds = @($Id | Select-Object -Unique)
    for ($offset = 0; $offset -lt $uniqueIds.Count; $offset += $batchSize) {
        $lastIndex = [Math]::Min($offset + $batchSize, $uniqueIds.Count) - 1
        $batchIds = $uniqueIds[$offset..$lastIndex]
        Invoke-VcfUpgradePrecheckVCenterRequestWithRetry -Server $Server -Request {
            Get-View -Id $batchIds -Property $Property -Server $Server -ErrorAction Stop
        }
    }
}
function Get-VcfUpgradePrecheckEsxImageInventoryRecord {
    <#
        .SYNOPSIS
        Projects host builds and parent names without lazy per-host SDK reads.
        .DESCRIPTION
        Uses cached host membership and two bounded view passes, retaining host objects for ESXCLI.
        .PARAMETER BatchSize
        Maximum objects per sequential view request, from 1 through 32.
        .PARAMETER VMHost
        Host inventory objects containing PowerCLI IDs.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageInventoryRecord -VMHost $hosts -Server 'vc.example.com'
        .NOTES
        Parent views are deduplicated. Missing host or parent views fail collection explicitly.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    if ($VMHost.Count -eq 0) { return @() }
    $hostViews = @{}
    $hostIds = @($VMHost.Id)
    if (@($hostIds | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
        throw [IO.InvalidDataException]::new('Image inventory contains a host without a managed object ID.')
    }
    foreach ($view in @(Get-VcfUpgradePrecheckEsxImageView -BatchSize $BatchSize -Id @($VMHost.Id) -Property 'Parent', 'Summary.Config.Product.FullName' -Server $Server)) {
        $identity = "$($view.MoRef.Type)-$($view.MoRef.Value)"
        if ($identity -notin $hostIds -or $hostViews.ContainsKey($identity)) {
            throw [IO.InvalidDataException]::new("Image inventory returned an unexpected or duplicate host '$identity'.")
        }
        if ($null -eq $view.Parent) { throw [IO.InvalidDataException]::new("Image inventory is missing the parent of host '$identity'.") }
        $hostViews[$identity] = $view
    }
    $parentIds = @($hostViews.Values | ForEach-Object { "$($_.Parent.Type)-$($_.Parent.Value)" } | Select-Object -Unique)
    $parents = @{}
    foreach ($view in @(Get-VcfUpgradePrecheckEsxImageView -BatchSize $BatchSize -Id $parentIds -Property Name -Server $Server)) {
        $identity = "$($view.MoRef.Type)-$($view.MoRef.Value)"
        if ($identity -notin $parentIds -or $parents.ContainsKey($identity)) {
            throw [IO.InvalidDataException]::new("Image inventory returned an unexpected or duplicate parent '$identity'.")
        }
        $parents[$identity] = $view
    }
    foreach ($hostObject in $VMHost) {
        $view = $hostViews[$hostObject.Id]
        if ($null -eq $view) { throw [IO.InvalidDataException]::new("Image inventory is missing host '$($hostObject.Id)'.") }
        $parent = $parents["$($view.Parent.Type)-$($view.Parent.Value)"]
        if ($null -eq $parent) { throw [IO.InvalidDataException]::new("Image inventory is missing the parent of host '$($hostObject.Id)'.") }
        $clusterId = ''
        if ($view.Parent.Type -eq 'ClusterComputeResource') { $clusterId = $view.Parent.Value }
        [PSCustomObject]@{
            Cluster = $parent.Name; ClusterId = $clusterId; Hostname = $hostObject.Name
            Image = $view.Summary.Config.Product.FullName; VMHost = $hostObject
        }
    }
}
function Get-VcfUpgradePrecheckEsxImageClusterRead {
    <#
        .SYNOPSIS
        Collects profile and lifecycle details for one cluster in a cluster worker.
        .DESCRIPTION
        Keeps representative-host profile semantics and best-effort metadata failures while
        allowing other workers to collect independent clusters concurrently.
        .PARAMETER Context
        Run context sharing successful lifecycle-mode reads.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER WorkItem
        Cluster records and a VMHost.Name progress label.
        .PARAMETER TargetRelease
        Resolved ESX release for the selected upgrade destination, if available.
        .PARAMETER DestinationRequested
        Indicates that an upgrade destination was selected.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageClusterRead -Context $context -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Profiles are never reused across clusters. Lifecycle failures retain explicit unknown values.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem,
        [Parameter()] [String]$TargetRelease = '',
        [Parameter()] [Switch]$DestinationRequested
    )

    $records = @($WorkItem.Records)
    $clusterName = $records[0].Cluster
    $clusterId = [String]$records[0].ClusterId
    $uniformImage = @($records | Select-Object -Property Image -Unique).Count -eq 1
    $read = $null
    foreach ($record in $records) {
        if (-not $uniformImage -or $null -eq $read) {
            $read = Get-VcfUpgradePrecheckEsxHostRead -Operation ImageProfile -Server $Server -WorkItem ([PSCustomObject]@{ Index = 0; VMHost = $record.VMHost })
        }
        $imageProfile = $null
        if (@($read.Value).Count -eq 1) { $imageProfile = $read.Value[0] }
        if ($null -eq $imageProfile) {
            Write-LogMessage -Type WARNING -Message "Could not locate the applied ESX image profile for host '$($record.Hostname)' in cluster '$clusterName': $($read.Error)"
        }
        $record | Add-Member -NotePropertyName ImageProfileName -NotePropertyValue $imageProfile.Name -Force
        $record | Add-Member -NotePropertyName Vendor -NotePropertyValue $imageProfile.Vendor -Force
        $record | Add-Member -NotePropertyName AcceptanceLevel -NotePropertyValue $imageProfile.AcceptanceLevel -Force
    }
    $modes = try { Get-VcfUpgradePrecheckClusterImageBasedByMoRef -Context $Context -ClusterId @($clusterId) -Server $Server } catch { @{} }
    $lifecycle = Get-VcfUpgradePrecheckEsxImageLifecycleSummary -ClusterId $clusterId -ClusterName $clusterName -IsImageBasedByMoRef $modes -Server $Server `
        -TargetRelease $TargetRelease -DestinationRequested:$DestinationRequested
    return @(ConvertTo-VcfUpgradePrecheckEsxImageClusterRow -ClusterName $clusterName -HostsInCluster $records -Lifecycle $lifecycle)
}
function Get-VcfUpgradePrecheckEsxImageRemediationReport {
    <#
        .SYNOPSIS
        Reads the latest completed native remediation precheck for an image-managed cluster.
        .DESCRIPTION
        Returns the saved status, completion time, image commit, and supported issue guidance. The report alone cannot establish
        that the saved check used the selected target image and remediation policy.
        .PARAMETER ClusterId
        Cluster reference on the owning vCenter.
        .PARAMETER Server
        Connected owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageRemediationReport -ClusterId 'domain-c1' -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $summary = [PSCustomObject]@{ Status = 'Unavailable'; CompletedAt = $null; Commit = $null; Findings = @() }
    try {
        $reports = @(Invoke-GetClusterSoftwareReportsLastCheckResult -Cluster $ClusterId -Server $Server -ErrorAction Stop)
        if ($reports.Count -eq 1) {
            $report = $reports[0]
            $endTime = [DateTimeOffset]::MinValue
            $validTime = [DateTimeOffset]::TryParse([String]$report.EndTime, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeUniversal, [Ref]$endTime)
            if ($validTime -and $endTime -gt [DateTimeOffset]::UnixEpoch -and $report.Commit -and
                [String]$report.Status -in @('OK', 'WARNING', 'ERROR', 'TIMEOUT')) {
                $reportedChecks = @($report.EntityResults.CheckStatuses | Where-Object { $_.Status -in 'WARNING', 'ERROR', 'TIMEOUT' })
                $summary.Findings = @($reportedChecks |
                    ForEach-Object { [String]$_.Check.Name.DefaultMessage } | Where-Object { $_ } | Select-Object -Unique -First 20 |
                    ForEach-Object { Protect-VcfUpgradePrecheckLogMessage -Message $_ })
                $draftConflict = $false
                $missingSolutions = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
                foreach ($check in $reportedChecks) {
                    if ($check.Status -ne 'ERROR') { continue }
                    foreach ($message in @($check.CheckIssues.Description) + @($check.Issues)) {
                        if ($message.Id -ceq 'com.vmware.vcIntegrity.lifecycle.drafts.ValidateConfigurationError' -and
                            $message.Args -ccontains '/profile/nsx/fabric/transport_node_profile') { $draftConflict = $true }
                        if ($message.Id -cne 'com.vmware.vcIntegrity.lifecycle.EsxImage.SolutionNotFound') { continue }
                        $arguments = @($message.Args)
                        if ($arguments.Count -ge 2 -and $arguments[0] -ceq 'com.vmware.vsphere-wcp' -and
                            $arguments[1] -is [String] -and $arguments[1] -cmatch '\A[0-9]+(?:\.[0-9]+){2,6}(?:-[0-9]+)?\z' -and
                            $arguments[1].Length -le 64) { $null = $missingSolutions.Add($arguments[1]) }
                    }
                }
                if ($draftConflict) {
                    $summary.Findings = @('The saved result rejected the NSX transport-node profile for the draft image. Verify the cluster and target image for this saved result. Follow KB 455572 to complete the required NSX upgrade and verify the Inventory Sync result, then rerun the ESX precheck. [Resolve the NSX draft-image conflict (KB 455572)](https://knowledge.broadcom.com/external/article/455572)') + $summary.Findings
                }
                $solutionFindings = @(foreach ($version in ($missingSolutions | Sort-Object | Select-Object -First 15)) {
                    "The saved image check could not find Supervisor solution $version. Confirm that the saved image is the one you plan to apply. Restore that solution version in the owning vCenter depot, then revalidate the image. [Restore the Supervisor solution in the depot (KB 448674)](https://knowledge.broadcom.com/external/article/448674)"
                })
                $summary.Findings = $solutionFindings + $summary.Findings
                $summary.Status = [String]$report.Status
                $summary.Commit = [String]$report.Commit
                $summary.CompletedAt = $endTime.UtcDateTime.ToString('o')
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "[$Server] No completed remediation precheck was available for cluster '$ClusterId'."
    }
    return $summary
}
function ConvertTo-VcfUpgradePrecheckEsxBaseImageRelease {
    <#
        .SYNOPSIS
        Parses an ESX 8.x or 9.x release from a vLCM base image ID.
        .DESCRIPTION
        Uses the legacy patch identifier as the revision for ESX 8.x. The internal
        quarter identifier and the build number are excluded from the release comparison.
        .PARAMETER ImageId
        The version string returned by vLCM.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxBaseImageRelease -ImageId '8.0.3-0.70.24674464'
    #>

    [CmdletBinding()]
    [OutputType([Version])]
    Param (
        [Parameter()] [String]$ImageId = ''
    )

    if ($ImageId -match '^(?:ESXi:)?(?<Release>8\.\d+\.\d+)-\d+\.(?<Patch>\d+)\.\d{7,}$' -or
        $ImageId -match '^(?:ESXi:)?(?<Release>9\.\d+\.\d+)[-.](?<Patch>\d+|0\.0)[.-]\d{7,}$') {
        $patch = $Matches.Patch
        if ($patch -eq '0.0') { $patch = '0' }
        $release = $null
        if ([Version]::TryParse("$($Matches.Release).$patch", [Ref]$release)) { return $release }
    }
}
function Get-VcfUpgradePrecheckEsxImageTargetScope {
    <#
        .SYNOPSIS
        Describes what the saved remediation precheck establishes about the destination.
        .PARAMETER Report
        The latest completed remediation precheck summary.
        .PARAMETER DesiredBaseImage
        The current desired base image ID from vLCM.
        .PARAMETER TargetRelease
        The resolved ESX destination release, if available.
        .PARAMETER DestinationRequested
        Indicates that an upgrade destination was selected.
        .OUTPUTS
        [PSCustomObject] Status and scope for the selected image.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageTargetScope -Report $report -DesiredBaseImage '9.1.0-0.0.25370933' -TargetRelease '9.1.0.0' -DestinationRequested
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Report,
        [Parameter()] [String]$DesiredBaseImage = '',
        [Parameter()] [String]$TargetRelease = '',
        [Parameter()] [Switch]$DestinationRequested
    )

    if ($Report.Status -eq 'Not applicable') {
        return [PSCustomObject]@{ Status = 'Skipped'; Scope = 'Clusters that use vSphere Lifecycle Manager baselines have no desired cluster image to compare.' }
    }
    if (-not $DestinationRequested) { return [PSCustomObject]@{ Status = 'Informational'; Scope = 'Historical result' } }
    $targetVersion = $null
    if (-not [Version]::TryParse($TargetRelease, [Ref]$targetVersion) -or $targetVersion.Major -lt 8) {
        return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Unverified: target ESX release unavailable' }
    }
    if ($targetVersion.Major -ne 9) {
        return [PSCustomObject]@{ Status = 'Skipped'; Scope = "The selected ESX release is $TargetRelease. Target image assessment applies only to ESX 9.x." }
    }
    if ($targetVersion.Revision -lt 0) {
        return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Unverified: exact target ESX release unavailable' }
    }
    $desiredRelease = ConvertTo-VcfUpgradePrecheckEsxBaseImageRelease -ImageId $DesiredBaseImage
    if ($null -eq $desiredRelease) {
        return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Unverified: desired ESX base image unavailable' }
    }
    if ($desiredRelease -ne $targetVersion) {
        return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Desired base image differs from the target release' }
    }
    if ($Report.Status -eq 'Unavailable') {
        return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Unverified: no completed saved precheck' }
    }
    return [PSCustomObject]@{ Status = 'Warning'; Scope = 'Unverified: desired base release matches, but saved image and remediation policy could not be confirmed' }
}
function Get-VcfUpgradePrecheckEsxImageLifecycleSummary {
    <#
        .SYNOPSIS
        Reads one cluster's lifecycle metadata without duplicating host queries.
        .DESCRIPTION
        Keeps image/baseline and best-effort lifecycle semantics separate from parallel profile reads.
        .PARAMETER ClusterId
        Cluster managed object ID, or blank when inventory lacks one.
        .PARAMETER ClusterName
        Cluster name used for diagnostics.
        .PARAMETER IsImageBasedByMoRef
        Batched image-management mode inventory.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER TargetRelease
        Resolved ESX release for the selected upgrade destination, if available.
        .PARAMETER DestinationRequested
        Indicates that an upgrade destination was selected.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxImageLifecycleSummary -ClusterId 'domain-c1' -ClusterName 'cluster' -IsImageBasedByMoRef $modes -Server 'vc.example.com'
        .NOTES
        Performs at most one compliance and one software read per image-managed cluster.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$ClusterName,
        [Parameter(Mandatory = $true)] [Hashtable]$IsImageBasedByMoRef,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [String]$TargetRelease = '',
        [Parameter()] [Switch]$DestinationRequested
    )

    $clusterSoftware = $null
    $isImageBasedKnown = $clusterId -and $isImageBasedByMoRef.ContainsKey($clusterId)
    $isImageBased = $false
    if ($isImageBasedKnown) {
        $isImageBased = $isImageBasedByMoRef[$clusterId]
    }

    if (-not $isImageBasedKnown) {
        $compliance = [PSCustomObject]@{
            Status            = 'UNKNOWN'
            Impact            = 'UNKNOWN'
            NonCompliantHosts = @()
            IncompatibleHosts = @()
            UnavailableHosts  = @()
        }
    } elseif ($isImageBased) {
        $compliance = [PSCustomObject]@{
            Status            = 'UNAVAILABLE'
            Impact            = 'UNKNOWN'
            NonCompliantHosts = @()
            IncompatibleHosts = @()
            UnavailableHosts  = @()
        }
    } else {
        $compliance = [PSCustomObject]@{
            Status            = 'N/A'
            Impact            = 'N/A'
            NonCompliantHosts = @()
            IncompatibleHosts = @()
            UnavailableHosts  = @()
        }
    }
    if ($isImageBased) {
        $compliance = try {
            $timer = [Diagnostics.Stopwatch]::StartNew()
            try { Get-VcfUpgradePrecheckClusterLcmCompliance -ClusterId $clusterId -Server $Server } finally {
                Write-LogMessage -Type DEBUG -Message "[$Server] Cluster '$clusterId' lifecycle compliance read completed in $($timer.ElapsedMilliseconds) ms."
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "[$Server] vLCM compliance is unavailable for cluster `"$clusterName`" ($clusterId): $($_.Exception.Message)"
            Write-LogMessage -Type DEBUG -Message "vLCM compliance lookup for cluster `"$clusterName`" failed: $($_.Exception.ToString())"
            $compliance
        }
    }

    if ($isImageBased) {
        $clusterSoftware = try {
            $timer = [Diagnostics.Stopwatch]::StartNew()
            try { Get-VcfUpgradePrecheckClusterLcmSoftware -ClusterId $clusterId -Server $Server } finally {
                Write-LogMessage -Type DEBUG -Message "[$Server] Cluster '$clusterId' lifecycle software read completed in $($timer.ElapsedMilliseconds) ms."
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "[$Server] vLCM software details are unavailable for cluster `"$clusterName`" ($clusterId): $($_.Exception.Message)"
            Write-LogMessage -Type DEBUG -Message "vLCM software lookup for cluster `"$clusterName`" failed: $($_.Exception.ToString())"
            $null
        }
        $lcmSummary = ConvertTo-VcfUpgradePrecheckLcmSoftwareSummary -Software $clusterSoftware
    } elseif (-not $isImageBasedKnown) {
        $lcmSummary = [PSCustomObject]@{ AddOn = 'Unknown'; Components = @('Unknown'); FirmwareAndDriversAddOn = @('Unknown') }
    } else {
        $lcmSummary = [PSCustomObject]@{ AddOn = 'N/A'; Components = @('N/A'); FirmwareAndDriversAddOn = @('N/A') }
    }
    $remediationReport = [PSCustomObject]@{ Status = 'Unavailable'; CompletedAt = $null; Commit = $null; Findings = @() }
    if ($isImageBasedKnown -and -not $isImageBased) { $remediationReport.Status = 'Not applicable' }
    if ($isImageBased) {
        $remediationReport = Get-VcfUpgradePrecheckEsxImageRemediationReport -ClusterId $clusterId -Server $Server
    }
    $desiredBaseImage = [String]$clusterSoftware.BaseImage.Version
    $targetScope = Get-VcfUpgradePrecheckEsxImageTargetScope -Report $remediationReport -DesiredBaseImage $desiredBaseImage `
        -TargetRelease $TargetRelease -DestinationRequested:$DestinationRequested
    return [PSCustomObject]@{
        Compliance = $compliance; LcmSummary = $lcmSummary; RemediationReport = $remediationReport
        DesiredBaseImage = $desiredBaseImage; TargetRelease = $TargetRelease; PrecheckScope = $targetScope.Scope; TargetImageStatus = $targetScope.Status
    }
}
function ConvertTo-VcfUpgradePrecheckEsxImageClusterRow {
    <#
        .SYNOPSIS
        Builds the existing image summary or per-host rows for one cluster.
        .DESCRIPTION
        Preserves lifecycle collections and uniform-profile rollups after parallel collection.
        .PARAMETER ClusterName
        Report cluster name.
        .PARAMETER HostsInCluster
        Host records with applied image-profile details.
        .PARAMETER Lifecycle
        Cluster-wide lifecycle and compliance metadata.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxImageClusterRow -ClusterName 'cluster' -HostsInCluster $records -Lifecycle $lifecycle
        .NOTES
        Projects only explicit report properties; no SDK objects are retained.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$HostsInCluster,
        [Parameter(Mandatory = $true)] [PSObject]$Lifecycle
    )

    $rows = @()
    $lcmSummary = $Lifecycle.LcmSummary
    $compliance = $Lifecycle.Compliance
    $uniqueProfiles = @($HostsInCluster | Select-Object -Property Image, ImageProfileName, Vendor, AcceptanceLevel -Unique)
    if ($uniqueProfiles.Count -eq 1) {
        $commonProfile = $uniqueProfiles[0]
        $hostCount = $hostsInCluster.Count
        $rows += [PSCustomObject]@{
            Cluster                 = $clusterName
            Hostname                = "All $hostCount host$(if ($hostCount -ne 1) { 's' }) in the cluster have the identical image"
            Image                   = $commonProfile.Image
            ImageProfileName        = $commonProfile.ImageProfileName
            Vendor                  = $commonProfile.Vendor
            AcceptanceLevel         = $commonProfile.AcceptanceLevel
            AddOn                   = $lcmSummary.AddOn
            Components              = $lcmSummary.Components
            FirmwareAndDriversAddOn = $lcmSummary.FirmwareAndDriversAddOn
            ComplianceStatus        = $compliance.Status
            ComplianceImpact        = $compliance.Impact
            DesiredBaseImage        = $Lifecycle.DesiredBaseImage
            TargetEsxRelease        = $Lifecycle.TargetRelease
            TargetImageStatus       = $Lifecycle.TargetImageStatus
            PrecheckScope           = $Lifecycle.PrecheckScope
            PrecheckCommit          = $Lifecycle.RemediationReport.Commit
            RemediationPrecheck     = $Lifecycle.RemediationReport.Status
            PrecheckCompletedUtc    = $Lifecycle.RemediationReport.CompletedAt
            PrecheckFindings        = @($Lifecycle.RemediationReport.Findings)
            NonCompliantHosts       = @($compliance.NonCompliantHosts)
            IncompatibleHosts       = @($compliance.IncompatibleHosts)
            UnavailableHosts        = @($compliance.UnavailableHosts)
        }
    } else {
        $rows += @($hostsInCluster | Sort-Object -Property Hostname | ForEach-Object {
            [PSCustomObject]@{
                Cluster                 = $_.Cluster
                Hostname                = $_.Hostname
                Image                   = $_.Image
                ImageProfileName        = $_.ImageProfileName
                Vendor                  = $_.Vendor
                AcceptanceLevel         = $_.AcceptanceLevel
                AddOn                   = $lcmSummary.AddOn
                Components              = $lcmSummary.Components
                FirmwareAndDriversAddOn = $lcmSummary.FirmwareAndDriversAddOn
                ComplianceStatus        = $compliance.Status
                ComplianceImpact        = $compliance.Impact
                DesiredBaseImage        = $Lifecycle.DesiredBaseImage
                TargetEsxRelease        = $Lifecycle.TargetRelease
                TargetImageStatus       = $Lifecycle.TargetImageStatus
                PrecheckScope           = $Lifecycle.PrecheckScope
                PrecheckCommit          = $Lifecycle.RemediationReport.Commit
                RemediationPrecheck     = $Lifecycle.RemediationReport.Status
                PrecheckCompletedUtc    = $Lifecycle.RemediationReport.CompletedAt
                PrecheckFindings        = @($Lifecycle.RemediationReport.Findings)
                NonCompliantHosts       = @($compliance.NonCompliantHosts)
                IncompatibleHosts       = @($compliance.IncompatibleHosts)
                UnavailableHosts        = @($compliance.UnavailableHosts)
            }
        })
    }
    return @($rows)
}
function Test-VcfEsxImageProfile {

    <#
        .SYNOPSIS
        Reports ESX image/build and lifecycle details for every host across every vCenter in scope.

        .DESCRIPTION
        Retrieves cached host membership and projects build and parent properties with bounded
        Get-View requests. Collects each cluster's profile and lifecycle metadata in a shared queue
        with at most three workers, honoring a lower Host scan parallelism setting. Each worker
        processes a whole cluster, allowing profile and lifecycle reads in different clusters to overlap.
        When cluster builds match, one representative host supplies profile metadata; divergent
        builds retain individual profile reads. Profile failures leave profile fields blank.

        Also queries each cluster's vLCM desired software specification via
        Get-VcfUpgradePrecheckClusterLcmSoftware (once per cluster, not per host) and adds the vendor Add-on,
        Components, and Firmware & Drivers Add-on (hardware support package) - the same breakdown shown
        on the vSphere Client's Cluster > Updates > Image page. Build string/image profile alone cannot
        distinguish two clusters running the identical base image with a different vendor Add-on or
        Firmware & Drivers Add-on applied. AddOn/Components/FirmwareAndDriversAddOn do not apply to a
        vLCM baseline-managed cluster, per Get-VcfUpgradePrecheckClusterImageBasedByMoRef (queried from each vCenter, no SDDC Manager needed), and report
        'N/A' for those. This lookup is also best-effort: a failure on an image-managed cluster leaves
        AddOn/Components/FirmwareAndDriversAddOn as 'Unavailable' rather than failing the domain, and a
        field left unconfigured on the cluster (e.g. no vendor Add-on) reports 'None'. If the cluster's
        image/baseline mode cannot be determined, lifecycle fields report 'Unknown' and dependent vLCM
        lookups are skipped.

        Reports a warning when a cluster's desired base image differs from the selected ESX 9.x
        release. Unavailable target evidence or a saved precheck whose image and policy cannot be
        confirmed also warns. Baseline clusters are outside selected-image assessment. Without
        a selected destination, a Pass records successful inventory collection.

        Iterates through every vCenter in scope and delegates output generation to
        New-VcfUpgradePrecheckPerDomainResult to return results grouped per vCenter domain.

        Long-running on a domain with many clusters (the esxcli and vLCM software lookups per
        cluster dominate runtime): reports progress as each cluster finishes.

        .PARAMETER InventoryBatchSize
        Maximum inventory objects per sequential view request, from 1 through 32.
        Use 1 for individual view requests. Defaults to 32; live load limits are unmeasured.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly name for the check, used when returning top-level error results.

        .PARAMETER VcfDestinationRelease
        The selected VCF destination release family, or latest.

        .PARAMETER MaxConcurrentHosts
        Shared Host scan parallelism setting, from 1 through 50; defaults to 10.
        This check uses at most three cluster workers to limit session startup and vCenter load.
        .OUTPUTS
        [PSObject[]] Array of per-domain result objects generated by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1, 32)] [Int]$InventoryBatchSize = 32,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_image_profile'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $targetRelease = ''
    $destinationRequested = -not [String]::IsNullOrWhiteSpace($VcfDestinationRelease)
    if ($VcfDestinationRelease -match '^9\.\d+\.\d+\.\d+$') {
        $targetRelease = $VcfDestinationRelease
    } elseif ($destinationRequested) {
        $targetRelease = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $VcfDestinationRelease
    }
    $reviewDetail = 'Review the target image and saved precheck scope for each cluster. Open Pre-remediation Check for the exact target image with the intended remediation settings.'
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $vcenterFqdn)

            if ($hosts.Count -eq 0) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = 'No ESX hosts found.'; Rows = @() }
            } else {
                $inventoryTimer = [Diagnostics.Stopwatch]::StartNew()
                $records = @(Get-VcfUpgradePrecheckEsxImageInventoryRecord -BatchSize $InventoryBatchSize -VMHost $hosts -Server $vcenterFqdn)
                Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Image inventory projection completed in $($inventoryTimer.ElapsedMilliseconds) ms for $($records.Count) hosts."
                $workItems = @($records | Group-Object -Property ClusterId, Cluster | ForEach-Object {
                    [PSCustomObject]@{ VMHost = [PSCustomObject]@{ Name = $_.Group[0].Cluster }; Records = @($_.Group) }
                })
                $workerLimit = [Math]::Min(3, $MaxConcurrentHosts)
                $clusterParameters = @{
                    Context = $Context; Server = $vcenterFqdn; TargetRelease = [String]$targetRelease; DestinationRequested = $destinationRequested
                }
                $rows = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $vcenterFqdn -WorkItem $workItems `
                    -ProgressUnit 'clusters' -CommandName 'Get-VcfUpgradePrecheckEsxImageClusterRead' -CommandParameters $clusterParameters -MaxConcurrentHosts $workerLimit |
                    Sort-Object -Property Cluster, Hostname)

                $status = 'Pass'
                if ($destinationRequested) {
                    $imageStatuses = @($rows.TargetImageStatus)
                    $status = 'Skipped'
                    if ('Error' -in $imageStatuses -or $rows.Count -eq 0) { $status = 'Error' }
                    elseif ('Warning' -in $imageStatuses) { $status = 'Warning' }
                }
                $detail = $reviewDetail
                $skipReasonTag = ''
                if ($status -eq 'Skipped') {
                    $skipReasons = @($rows.PrecheckScope | Select-Object -Unique)
                    $skipReasonTag = if ($skipReasons.Count -gt 1) {
                        'Target image out of scope'
                    } elseif ('Not applicable' -in $rows.RemediationPrecheck) {
                        'Baseline-managed clusters'
                    } else {
                        'Target outside ESX 9.x'
                    }
                    $detail = "$($skipReasons -join ' ') Results show the installed images."
                }
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $status; Rows = $rows; Detail = $detail; SkipReasonTag = $skipReasonTag }
            }
        } catch {
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Error'; Detail = (ConvertTo-VcfUpgradePrecheckFriendlyVCenterError -Server $vcenterFqdn -ErrorMessage $_.Exception.Message); Rows = @() }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -StartedAt $startedAt
}
function ConvertTo-VcfUpgradePrecheckLcmSoftwareSummary {

    <#
        .SYNOPSIS
        Formats a cluster's vLCM software specification into report-ready AddOn/Components/
        FirmwareAndDriversAddOn strings.

        .DESCRIPTION
        AddOn, Components, and HardwareSupport.Packages can each be null or empty when not
        configured on the cluster, and a HardwareSupport package entry can have blank
        Pkg/Version fields - all handled here so callers get a stable 'None' rather than a blank cell.

        Components and FirmwareAndDriversAddOn are returned as string arrays rather than a single
        joined string so Format-VcfUpgradePrecheckHtmlRowsTable can render multiple entries as a list instead
        of one run-on semicolon-separated cell. AddOn is returned as a single joined string - a cluster
        normally has at most one vendor Add-on, but Software.AddOn.Details can come back with duplicate
        entries for that same Add-on, so entries are de-duplicated before joining.

        .PARAMETER Software
        The EsxSettingsSoftwareInfo object from Get-VcfUpgradePrecheckClusterLcmSoftware, or $null if the
        lookup failed.

        .OUTPUTS
        [PSObject] with AddOn (String), Components (String[]), FirmwareAndDriversAddOn (String[]) -
        each 'Unavailable'/@('Unavailable') if -Software is $null, or 'None'/@('None') if the cluster
        has nothing configured for that field.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [PSObject]$Software
    )

    if ($null -eq $Software) {
        return [PSCustomObject]@{ AddOn = 'Unavailable'; Components = @('Unavailable'); FirmwareAndDriversAddOn = @('Unavailable') }
    }

    $addOnEntries = @($Software.AddOn.Details | ForEach-Object {
        $entry = "$($_.DisplayName) $($_.DisplayVersion)".Trim()
        if (-not [String]::IsNullOrWhiteSpace($entry)) { $entry }
    } | Select-Object -Unique)
    $addOn = if ($addOnEntries.Count -gt 0) { $addOnEntries -join '; ' } else { 'None' }

    $componentEntries = @($Software.Components.Values | ForEach-Object {
        $entry = "$($_.Details.DisplayName) $($_.Details.DisplayVersion)".Trim()
        if (-not [String]::IsNullOrWhiteSpace($entry)) { $entry }
    })
    $components = @(if ($componentEntries.Count -gt 0) { $componentEntries } else { 'None' })

    $hardwareSupportEntries = @($Software.HardwareSupport.Packages.Values | ForEach-Object {
        $entry = "$($_.Pkg) $($_.Version)".Trim()
        if (-not [String]::IsNullOrWhiteSpace($entry)) { $entry }
    })
    $firmwareAndDriversAddOn = @(if ($hardwareSupportEntries.Count -gt 0) { $hardwareSupportEntries } else { 'None' })

    return [PSCustomObject]@{
        AddOn                   = $addOn
        Components              = $components
        FirmwareAndDriversAddOn = $firmwareAndDriversAddOn
    }
}
