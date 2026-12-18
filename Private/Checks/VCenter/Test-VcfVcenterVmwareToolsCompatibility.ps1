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
#region VmwareToolsCompatibility
function Get-VcfUpgradePrecheckVmwareToolsTarget {
    <#
        .SYNOPSIS
        Indexes VMware Tools verdicts for the selected destination.
        .DESCRIPTION
        Resolves ESX and vCenter releases independently and reads the verified or shipped compatibility snapshot.
        .PARAMETER Context
        Owning environment and manager connection.
        .PARAMETER Destination
        Selected VCF release, release family, or latest.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmwareToolsTarget -Context $context -Destination '9.1.1'
        .NOTES
        A missing or ambiguous destination row leaves that component unverified.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    $matrix = $null
    try {
        $snapshot = Get-VcfUpgradePrecheckInteropDataSnapshot -Dataset Interoperability -FileName 'VmwareTools.json'
        $matrix = $snapshot.Content | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read the VMware Tools interoperability snapshot: $($_.Exception.Message)"
    }

    $isLegacyDestination = $Destination -match '^5\.' -and $Context.Mode -ne 'vSphere'
    $managerRelease = $null
    if ($isLegacyDestination) {
        try { $managerRelease = Get-VcfUpgradePrecheckManagerDestinationRelease -Context $Context -Destination $Destination }
        catch { Write-LogMessage -Type DEBUG -Message "Could not resolve the VCF destination for VMware Tools assessment: $($_.Exception.Message)" }
    }

    $targets = [Ordered]@{}
    $products = [Ordered]@{ ESX = 'Esx'; vCenter = 'Vcenter' }
    foreach ($component in $products.Keys) {
        $version = $null
        try {
            if ($isLegacyDestination) {
                if ($managerRelease) { $version = Resolve-VcfUpgradePrecheckManagerComponentRelease -Component $component.ToUpperInvariant() -Release $managerRelease }
                if ($version -match '[.-]\d{7,}$') {
                    $alias = Resolve-VcfUpgradePrecheckMarketingVersionAliasKeyFromBuild -Component $component.ToUpperInvariant() -RawVersion $version
                    if ($alias) { $version = $alias }
                }
            } elseif ($Destination -eq 'latest' -or $Destination -match '^\d+\.\d+\.\d+$') {
                $version = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component $component.ToUpperInvariant() -Family $Destination
            } else {
                $version = $Destination
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not resolve the $component destination for VMware Tools assessment: $($_.Exception.Message)"
        }

        $releases = $null
        if ($matrix -and $matrix.toolsProductId -eq 139 -and $matrix.targets -is [System.Collections.IDictionary]) {
            $releases = $matrix.targets[$products[$component]]
        }
        $release = @($releases | Where-Object { $_.version -ceq $version })
        if ($version -match '^\d+(?:\.\d+){1,3}$' -and $release.Count -eq 0) {
            $normalized = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $version
            $release = @($releases | Where-Object {
                $_.version -match '^\d+(?:\.\d+){1,3}$' -and (ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $_.version) -eq $normalized
            })
        }

        $tools = @{}
        if ($release.Count -eq 1) {
            foreach ($cell in $release[0].tools) {
                if ($cell.version -notmatch '^(?<ToolsVersion>\d+\.\d+\.\d+)(?:\.0)?$') { continue }
                $toolsVersion = $Matches.ToolsVersion
                if ($tools.ContainsKey($toolsVersion)) { $tools[$toolsVersion] = $null }
                else { $tools[$toolsVersion] = $cell }
            }
        }
        $targetLabel = if ($version) { "$component $version" } else { "$component for $Destination" }
        $targets[$targetLabel] = $tools
    }
    return $targets
}
function Resolve-VcfUpgradePrecheckVmwareToolsMinimumVersion {
    <#
        .SYNOPSIS
        Resolves a saved minimum version for each VMware Tools family.
        .DESCRIPTION
        Requires a compatible matrix entry for both destination products before applying a minimum.
        .PARAMETER Configured
        Shared scan settings keyed by major release family.
        .PARAMETER Targets
        Destination labels and indexed compatibility verdicts.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVmwareToolsMinimumVersion -Configured $context.VmwareToolsMinimumVersions -Targets $targets
        .NOTES
        A destination or matrix change can make a saved selection unavailable.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Configured,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Targets
    )

    $versions = @{}
    $applied = [System.Collections.Generic.List[String]]::new()
    $unavailable = [System.Collections.Generic.List[String]]::new()
    foreach ($family in '11', '12', '13') {
        $configuredVersion = [String]$Configured.$family
        if (-not $configuredVersion) { continue }
        $supportedTargets = @($Targets.Keys | Where-Object { $Targets[$_][$configuredVersion].status -in 1, 3 })
        if ($configuredVersion -match "^$family\.\d{1,2}\.\d{1,2}$" -and $supportedTargets.Count -eq 2) {
            $versions[$family] = [Version]$configuredVersion
            $applied.Add($configuredVersion)
        } else {
            $unavailable.Add("${family}.x")
        }
    }
    $detail = if ($applied.Count) { "Minimum VMware Tools versions in effect: $($applied -join ', ')." }
    if ($unavailable.Count) {
        $detail = "$detail Review the saved minimum for $($unavailable -join ', ') in Advanced Settings. The selected destinations have no compatible entry for that minimum.".Trim()
    }
    return [PSCustomObject]@{ Versions = $versions; Detail = $detail }
}
function Get-VcfUpgradePrecheckVmwareToolsVersionVerdict {
    <#
        .SYNOPSIS
        Compares a vSphere Tools version number with the selected destination releases.
        .DESCRIPTION
        Decodes the API value and keeps each product's verdict and footnotes. A confirmed
        incompatible or unsupported pair takes precedence over unverified evidence.
        .PARAMETER Targets
        Destination labels and their indexed compatibility verdicts.
        .PARAMETER VersionCode
        Packed integer reported by GuestInfo.toolsVersion.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmwareToolsVersionVerdict -Targets $targets -VersionCode '12448'
        .NOTES
        The vSphere Automation API defines the version as major times 1024 plus minor times 32 plus revision.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Targets,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$VersionCode
    )

    $code = 0
    if ($VersionCode -notmatch '^\d+$' -or -not [Int]::TryParse($VersionCode, [Ref]$code) -or $code -le 0 -or $code -eq [Int]::MaxValue) {
        return [PSCustomObject]@{ Status = 'Warning'; Version = ''; Detail = 'Verify the VMware Tools version in the guest, then rerun the check.' }
    }
    $version = "$($code -shr 10).$(($code -shr 5) -band 31).$($code -band 31)"
    $labels = @{ 1 = 'Compatible'; 2 = 'Incompatible'; 3 = 'Compatible (not tested)'; 4 = 'Not supported' }
    $status = 'Pass'
    $evidence = foreach ($target in $Targets.Keys) {
        $cell = $Targets[$target][$version]
        $label = if ($labels.ContainsKey([Int]$cell.status)) { $labels[[Int]$cell.status] } else { 'Compatibility unverified' }
        if ($cell.status -in @(2, 4)) { $status = 'Fail' }
        elseif ($label -eq 'Compatibility unverified' -and $status -eq 'Pass') { $status = 'Warning' }
        "${target}: $label."
        if ($cell.footnotes) { [String]$cell.footnotes }
    }
    $action = switch ($status) {
        'Fail' { 'Install a Tools version that supports the destination releases before upgrading.' }
        'Warning' { 'Verify this Tools version and the destination releases in the Product Interoperability Matrix.' }
    }
    return [PSCustomObject]@{ Status = $status; Version = $version; Evidence = ($evidence -join ' '); Detail = (@($evidence) + $action -join ' ').Trim() }
}
function Get-VcfUpgradePrecheckVmwareToolsVmDetail {
    <#
        .SYNOPSIS
        Reports one VM's VMware Tools state and destination compatibility.
        .DESCRIPTION
        Uses the vCenter running and version status, with a cached destination comparison for
        each assessed VMware-managed release. For powered-off VMs, only an incompatible or
        unsupported last reported release or a release below the configured minimum warrants a warning.
        .PARAMETER ClusterByHost
        Cluster labels indexed by host managed-object ID.
        .PARAMETER Record
        The VM's projected VMware Tools evidence.
        .PARAMETER MinimumVersions
        Effective VMware Tools minimum versions keyed by major release family.
        .PARAMETER Targets
        Destination labels and their indexed compatibility verdicts.
        .PARAMETER VersionCache
        Per-domain cache of verdicts for assessed VMware-managed versions.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmwareToolsVmDetail -Record $vm -ClusterByHost $clusters -Targets $targets -VersionCache @{}
        .NOTES
        The guest-managed status takes precedence over running state and version checks.
        vCenter can retain the last guest state when a VM is powered off.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$ClusterByHost,
        [Parameter()] [Hashtable]$MinimumVersions = @{},
        [Parameter(Mandatory = $true)] [PSObject]$Record,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Targets,
        [Parameter(Mandatory = $true)] [Hashtable]$VersionCache
    )

    $running = switch ($Record.ToolsRunningStatus) {
        'guestToolsRunning' { 'Running' }
        'guestToolsNotRunning' { 'Not running' }
        'guestToolsExecutingScripts' { 'Starting' }
        default { 'Running status unknown' }
    }
    $versionCode = [String]$Record.ToolsVersion
    $isPoweredOff = $Record.PowerState -eq 'poweredOff'
    $isVmInactive = $isPoweredOff -or $Record.PowerState -eq 'suspended'
    $versionLabel = 'version'
    if ($isVmInactive) {
        $running = 'Not running'
        $versionLabel = 'last reported version'
    }
    $toolsState = $running
    if ($versionCode -and $versionCode -ne '0') { $toolsState = "$running, ${versionLabel}: $versionCode" }

    $version = ''
    $compatibility = 'Not assessed'
    $update = ''
    if ($Record.ToolsVersionStatus -eq 'guestToolsUnmanaged') {
        $status = 'Pass'
        $toolsState = "$toolsState (Guest Managed)"
        $detail = 'Manage VMware Tools updates through the guest operating system.'
    } elseif ($Record.ToolsVersionStatus -eq 'guestToolsNotInstalled') {
        $status = 'Informational'
        $toolsState = 'Not installed'
        $detail = 'If this VM needs VMware Tools, install a release that supports the destination.'
    } else {
        $verdict = $null
        if ($running -eq 'Running' -or ($versionCode -and ($isPoweredOff -or $Record.PowerState -eq 'poweredOn'))) {
            if (-not $VersionCache.ContainsKey($versionCode)) {
                $VersionCache[$versionCode] = Get-VcfUpgradePrecheckVmwareToolsVersionVerdict -Targets $Targets -VersionCode $versionCode
            }
            $verdict = $VersionCache[$versionCode]
        }
        if ($verdict) {
            $version = [String]$verdict.Version
            $compatibility = switch ($verdict.Status) {
                'Pass' { 'Compatible' }
                'Fail' { 'Incompatible or unsupported' }
                default { 'Unverified' }
            }
        }
        if (-not $isVmInactive -and $Record.ToolsVersionStatus -eq 'guestToolsSupportedOld') {
            $update = 'Update available'
        }

        if ($running -eq 'Running') {
            $status = $verdict.Status
            $detail = $verdict.Detail
        } elseif ($isPoweredOff) {
            $status = 'Pass'
            $detail = 'VM is powered off. VMware Tools compatibility is unverified.'
            if ($verdict.Evidence) { $detail = "VM is powered off. $($verdict.Evidence)" }
            if ($verdict.Status -eq 'Fail') {
                $status = 'Warning'
                $detail = "Last reported VMware Tools release ${version}. $($verdict.Evidence) Verify the installed release in the guest. If it matches, install a release that supports both destinations."
            }
        } else {
            $status = 'Warning'
            $detail = 'Verify that the VM and VMware Tools are running, then rerun the check.'
            if ($verdict.Evidence) { $detail = "$($verdict.Evidence) $detail" }
            if ($verdict.Status -eq 'Fail') {
                $detail = "Reported VMware Tools release ${version}. $($verdict.Evidence) Verify the installed release in the guest. If it matches, install a release that supports the destinations. Then start VMware Tools and rerun the check."
            }
        }
    }

    $minimum = $null
    $minimumStatus = 'Meets configured minimum'
    if ($version -and $MinimumVersions.Count) {
        $installed = [Version]$version
        $minimum = $MinimumVersions[[String]$installed.Major]
        if ($minimum -and $installed -lt $minimum) {
            $minimumStatus = 'Below configured minimum'
            if ($status -eq 'Pass') { $status = 'Warning' }
            $detail += " The reported VMware Tools release $version is below the configured minimum of $minimum."
            if ($isVmInactive) { $detail += ' Verify the installed release in the guest.' }
            $detail += ' Install a compatible release that meets the minimum.'
        }
    }

    $clusterName = $ClusterByHost[[String]$Record.HostId]
    if (-not $clusterName) { $clusterName = 'VMs outside known clusters' }
    $result = [PSCustomObject]@{
        HostName              = $Record.Name
        ClusterName           = $clusterName
        Status                = $status
        'VM ID'               = $Record.Id
        'Power State'         = $Record.PowerState
        'VMware Tools'        = $toolsState
        'Tools Release'       = $version
        'Tools Compatibility' = $compatibility
        'Tools Update'        = $update
        Detail                = $detail
    }
    if ($minimum) {
        $result | Add-Member -NotePropertyMembers ([Ordered]@{
            'Tools Minimum Version' = [String]$minimum
            'Tools Minimum Status' = $minimumStatus
        })
    }
    return $result
}
function Get-VcfUpgradePrecheckVmwareToolsDomainOutcome {
    <#
        .SYNOPSIS
        Collects clustered VM compatibility evidence for one workload domain.
        .DESCRIPTION
        Uses host membership for placement and falls back to the resource pool owner for VMs
        without a known cluster. Retains verdicts when resource pool placement is unavailable.
        .PARAMETER Context
        Optional scan context for sharing a successful VM inventory with the companion check.
        .PARAMETER Server
        Connected PowerCLI VIServer that owns the domain.
        .PARAMETER MinimumVersions
        Effective VMware Tools minimum versions keyed by major release family.
        .PARAMETER Targets
        Destination labels and their indexed compatibility verdicts.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmwareToolsDomainOutcome -Server $viServer -Targets $targets
        .NOTES
        Cluster membership is collected in bulk and the VM PropertyCollector is read in bounded pages.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter()] [Hashtable]$MinimumVersions = @{},
        [Parameter(Mandatory = $true)] [PSObject]$Server,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Targets
    )

    $clusterPlacement = Get-VcfUpgradePrecheckVmClusterPlacement -Server $Server
    $clusterByHost = $clusterPlacement.ByHost
    $clusterById = $clusterPlacement.ById
    $cache = @{}
    $vmDetails = [System.Collections.Generic.List[PSObject]]::new()
    $unplacedVms = [System.Collections.Generic.List[PSObject]]::new()
    $ambiguousPlacement = [System.Collections.Generic.List[PSObject]]::new()
    $coverage = @{}
    Get-VcfUpgradePrecheckVmCompatibilityInventory -Context $Context -Coverage $coverage -Mode Tools -Server $Server | ForEach-Object {
        $vm = Get-VcfUpgradePrecheckVmwareToolsVmDetail -Record $_ -ClusterByHost $clusterByHost -Targets $Targets -VersionCache $cache -MinimumVersions $MinimumVersions
        if ($_.MissingPaths) {
            $toolsEvidence = @($_.MissingPaths | Where-Object { $_ -in 'config.template', 'runtime.powerState', 'guest.toolsVersion', 'guest.toolsVersionStatus2', 'guest.toolsRunningStatus' })
            if ($toolsEvidence.Count) {
                $vm.Status = 'Warning'
                $vm.'VMware Tools' = 'Unverified'
                $vm.'Tools Compatibility' = 'Unverified'
                $vm.'Tools Update' = ''
                if ('guest.toolsVersion' -in $toolsEvidence -or 'config.template' -in $toolsEvidence) {
                    $vm.'Tools Release' = ''
                    $vm.PSObject.Properties.Remove('Tools Minimum Version')
                    $vm.PSObject.Properties.Remove('Tools Minimum Status')
                }
                $vm.Detail = 'Could not verify VMware Tools compatibility for this VM.'
            } elseif ($vm.Status -in 'Pass', 'Informational') {
                $vm.Status = 'Warning'
            }
            $vm.Detail = "$($vm.Detail) Could not read VM properties: $($_.MissingPaths -join ', ')."
        }
        $hostId = [String]$_.HostId
        $vm | Add-Member -NotePropertyName ClusterId -NotePropertyValue $clusterPlacement.IdByHost[$hostId]
        $vmDetails.Add($vm)
        if ($clusterByHost.ContainsKey($hostId) -and -not $clusterByHost[$hostId]) {
            $ambiguousPlacement.Add($vm)
        } elseif ($_.PoolId -and -not $clusterByHost.ContainsKey($hostId)) {
            $unplacedVms.Add([PSCustomObject]@{ PoolId = $_.PoolId; Detail = $vm })
        }
    }

    if ($unplacedVms.Count -gt 0 -and $clusterById.Count -gt 0) {
        $clusterByPool = @{}
        try {
            Get-View -ViewType ([VMware.Vim.ResourcePool]) -Server $Server -Property Owner -ErrorAction Stop | ForEach-Object {
                $poolId = [String]$_.MoRef.Value
                if (-not $poolId) { return }
                $owner = if ($_.Owner.Type -eq 'ClusterComputeResource') { [String]$_.Owner.Value } else { '' }
                if (-not $clusterByPool.ContainsKey($poolId)) { $clusterByPool[$poolId] = $owner }
                elseif ($clusterByPool[$poolId] -cne $owner) { $clusterByPool[$poolId] = $null }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read VM resource pool placement from $($Server.Name): $($_.Exception.Message)"
        }
        foreach ($vm in $unplacedVms) {
            $clusterId = $clusterByPool[$vm.PoolId]
            if ($clusterByPool.ContainsKey($vm.PoolId) -and $null -eq $clusterId) {
                $ambiguousPlacement.Add($vm.Detail)
            } elseif ($clusterId -and $clusterById.ContainsKey($clusterId) -and -not $clusterById[$clusterId]) {
                $ambiguousPlacement.Add($vm.Detail)
            } elseif ($clusterId -and $clusterById[$clusterId]) {
                $vm.Detail.ClusterId = $clusterId
                $vm.Detail.ClusterName = $clusterById[$clusterId]
            }
        }
    }
    foreach ($vm in $ambiguousPlacement) {
        $vm.ClusterId = $null
        $vm.ClusterName = 'Unverified cluster placement'
        if ($vm.Status -in 'Pass', 'Informational') { $vm.Status = 'Warning' }
        $vm.Detail = "$($vm.Detail) vCenter returned conflicting cluster placement evidence for this VM.".Trim()
    }
    $status = if ('Fail' -in $vmDetails.Status) { 'Fail' } elseif ('Warning' -in $vmDetails.Status) { 'Warning' } else { 'Pass' }
    $detail = "Assessed $($vmDetails.Count) VMs for $($Targets.Keys -join ' and ')."
    if ($coverage.PageError) {
        $status = 'Error'
        $detail = "$detail VM inventory was incomplete after a page request failed. $($coverage.PageError)"
    } elseif ($vmDetails.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'vCenter returned no visible VMs other than templates.'; SkipReasonTag = 'No visible VMs'; HostDetails = @(); HostDetailsLabel = 'VMs' }
    }
    return [PSCustomObject]@{ Status = $status; Detail = $detail; HostDetails = $vmDetails.ToArray(); HostDetailsLabel = 'VMs' }
}
function Test-VcfVcenterVmwareToolsCompatibility {
    <#
        .SYNOPSIS
        Checks VMware Tools compatibility once per selected workload domain.
        .DESCRIPTION
        Uses the selected VCF target release and returns an independent VM inventory
        assessment for each owning vCenter in scope.
        .PARAMETER Context
        Run context with the selected workload-domain scope.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER VcfDestinationRelease
        Selected VCF release, release family, or latest.
        .EXAMPLE
        Test-VcfVcenterVmwareToolsCompatibility -Context $context -VcfDestinationRelease '9.1.1'
        .NOTES
        Only read-only vCenter and release-evidence requests are used.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $targets = Get-VcfUpgradePrecheckVmwareToolsTarget -Context $Context -Destination $VcfDestinationRelease
    $minimum = Resolve-VcfUpgradePrecheckVmwareToolsMinimumVersion -Configured $Context.VmwareToolsMinimumVersions -Targets $targets
    $results = Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_vmware_tools_compatibility' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        $sessions = @($Global:DefaultVIServers | Where-Object { $_.Name -ieq $VCenterFqdn -and $_.IsConnected })
        if ($sessions.Count -ne 1) {
            throw [InvalidOperationException]::new("VMware Tools assessment requires one connected vCenter session for $VCenterFqdn.")
        }
        Get-VcfUpgradePrecheckVmwareToolsDomainOutcome -Context $Context -Server $sessions[0] -Targets $targets -MinimumVersions $minimum.Versions
    }
    foreach ($result in $results) {
        if ($minimum.Detail) {
            $result.ValidationCriteria = "$($result.ValidationCriteria) $($minimum.Detail)".Trim()
        }
        $result
    }
}
#endregion
