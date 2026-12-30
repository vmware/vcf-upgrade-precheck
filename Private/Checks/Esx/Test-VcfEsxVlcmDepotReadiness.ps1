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
#region vSphere Lifecycle Manager depot readiness
function Get-VcfUpgradePrecheckVlcmDepotSyncFinding {
    <#
        .SYNOPSIS
        Reports the latest visible Lifecycle Manager Sync Updates task.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVlcmDepotSyncFinding -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $row = [PSCustomObject]@{ Object = 'Sync Updates'; Status = 'Warning'; Detail = 'No recent Sync Updates result is visible. Check the task in Lifecycle Manager.' }
    $service = 'com.vmware.esx.settings.depots'
    $operations = @('sync', 'sync$task')
    try {
        $filter = Initialize-TasksFilterSpec -Services $service -Operations $operations -ErrorAction Stop
        $request = Initialize-TasksListRequestBody -FilterSpec $filter -ErrorAction Stop
        $tasks = Invoke-ListTasks -Server $Server -CisTasksListRequest $request -ErrorAction Stop
        $syncTasks = @($tasks.Values |
            Where-Object { $_.Service -eq $service -and $_.Operation -in $operations } |
            Sort-Object -Property { $_.Status -in 'PENDING', 'RUNNING' }, StartTime, EndTime -Descending)
        $latest = $syncTasks[0]
        if ($null -ne $latest) {
            $isActive = $latest.Status -in 'PENDING', 'RUNNING'
            $tiedStatuses = @($syncTasks | Where-Object {
                ($_.Status -in 'PENDING', 'RUNNING') -eq $isActive -and
                $_.StartTime -eq $latest.StartTime -and $_.EndTime -eq $latest.EndTime
            } | ForEach-Object { [String]$_.Status } | Sort-Object -Unique)
            if (-not $isActive -and $tiedStatuses.Count -gt 1) {
                $row.Detail = 'The latest visible Sync Updates tasks have identical timestamps and conflicting outcomes. Verify the task history in Lifecycle Manager.'
                return $row
            }
            $completedAt = ''
            if ($null -ne $latest.EndTime) { $completedAt = ' at ' + $latest.EndTime.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
            switch ($latest.Status) {
                'SUCCEEDED' { $row.Status = 'Pass'; $row.Detail = "The latest visible Sync Updates task succeeded${completedAt}." }
                'FAILED' { $row.Status = 'Fail'; $row.Detail = "The latest visible Sync Updates task failed${completedAt}. Open the task in Lifecycle Manager and resolve the reported depot error." }
                { $_ -in 'PENDING', 'RUNNING' } { $row.Detail = 'Sync Updates is in progress. Review its result in Lifecycle Manager after it finishes.' }
                default { $row.Detail = 'The latest visible Sync Updates task has no successful result. Review the task in Lifecycle Manager.' }
            }
        }
    } catch {
        $row.Detail = 'Could not read Sync Updates task history. Check the task and your permissions in Lifecycle Manager.'
    }
    return $row
}
function Get-VcfUpgradePrecheckVlcmDepotImageFinding {
    <#
        .SYNOPSIS
        Checks visible depot base-image IDs for duplicate builds and the selected release.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER Target
        Resolved ESX release from the selected upgrade destination, when available.
        .EXAMPLE
        Get-VcfUpgradePrecheckVlcmDepotImageFinding -Server 'vc.example.com' -Target '9.1.0.0100'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyString()] [String]$Target = ''
    )

    try {
        $images = @(Invoke-ListDepotContentBaseImages -Server $Server -ErrorAction Stop)
    } catch {
        return [PSCustomObject]@{ Object = 'Base images'; Status = 'Warning'; Detail = 'Could not read the Lifecycle Manager depot image catalog. Review the image library and Sync Updates result.' }
    }
    $versions = @($images | ForEach-Object { [String]$_.Version } | Where-Object { $_ })
    $duplicates = @($versions | Group-Object -NoElement | Where-Object Count -gt 1)
    $builds = @($versions | ForEach-Object { [Regex]::Match($_, '[.-]([0-9]{7,})$').Groups[1].Value } | Where-Object { $_ })
    $repeatedBuilds = @($builds | Group-Object -NoElement | Where-Object Count -gt 1)
    if ($duplicates.Count -gt 0) {
        [PSCustomObject]@{ Object = 'Base images'; Status = 'Fail'; Detail = "The depot reports $($duplicates.Count) repeated base-image release IDs. Investigate duplicate imports and depot sources before retrying Sync Updates." }
    } elseif ($repeatedBuilds.Count -gt 0) {
        [PSCustomObject]@{ Object = 'Base images'; Status = 'Warning'; Detail = "The depot reports $($repeatedBuilds.Count) ESX builds under multiple image IDs. Review those builds for conflicting imports." }
    } elseif ($versions.Count -eq 0 -or $versions.Count -ne $images.Count) {
        [PSCustomObject]@{ Object = 'Base images'; Status = 'Warning'; Detail = 'The depot returned an empty or incomplete base-image catalog. Review the image library and Sync Updates result.' }
    } else {
        [PSCustomObject]@{ Object = 'Base images'; Status = 'Pass'; Detail = "Checked $($versions.Count) visible base-image release IDs for duplicates." }
    }

    $targetVersion = $null
    $targetRow = [PSCustomObject]@{ Object = 'Target ESX image'; Status = 'Warning'; Detail = 'Confirm the exact ESX base image for the upgrade bundle in Lifecycle Manager.' }
    if ($Target -match '^9\.\d+\.\d+\.\d+$' -and [Version]::TryParse($Target, [Ref]$targetVersion)) {
        $matchingIds = @(foreach ($version in $versions) {
            $imageVersion = ConvertTo-VcfUpgradePrecheckEsxBaseImageRelease -ImageId $version
            if ($imageVersion -eq $targetVersion) { $version }
        })
        if ($matchingIds.Count -eq 1) {
            $targetRow.Status = 'Pass'
            $targetRow.Detail = "The depot lists ESX release $Target. Confirm its build matches the upgrade bundle and select that image for Pre-remediation Check."
        } else {
            $targetRow.Detail = "The depot returned $($matchingIds.Count) matching entries for ESX release $Target. Verify the bundle's exact base image after the depot has synchronized."
        }
    }
    return $targetRow
}
function Get-VcfUpgradePrecheckVlcmLegacyDepotFinding {
    <#
        .SYNOPSIS
        Reviews online download sources and the owning SDDC Manager source when applicable.
        .PARAMETER IncludeLegacy
        Checks for enabled direct Broadcom download sources.
        .PARAMETER ManagerFqdn
        Owning SDDC Manager hostname for the SDDC Manager depot workflow.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVlcmLegacyDepotFinding -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Bool]$IncludeLegacy = $true,
        [Parameter()] [String]$ManagerFqdn = '',
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $row = [PSCustomObject]@{ Object = 'Internet Download Sources'; Status = 'Warning'; Detail = 'Could not read Internet Download Sources. Verify that the intended VCF 9.1 Fleet Depot source is ready.' }
    $managerRow = [PSCustomObject]@{
        Object = 'SDDC Manager Download Source'; Status = 'Warning'
        Detail = 'Could not verify the SDDC Manager download source. Review Lifecycle Manager > Settings > Download Sources.'
    }
    $managerName = $ManagerFqdn.TrimEnd('.')
    $inspectManager = [Uri]::CheckHostName($managerName) -eq [UriHostNameType]::Dns
    try {
        $depots = Invoke-ListDepotsOnline -Server $Server -ErrorAction Stop
        if ($depots -isnot [Collections.IDictionary]) { throw [IO.InvalidDataException]::new('Download source inventory is unavailable.') }
        $legacyCount = 0
        $unreadableSource = $false
        $managerEnabled = $false
        $managerDisabled = $false
        foreach ($depot in $depots.Values) {
            $uri = $null
            if ($depot.Enabled -isnot [Bool] -or $depot.Location -isnot [String] -or
                -not [Uri]::TryCreate($depot.Location, [UriKind]::Absolute, [Ref]$uri) -or -not $uri.Host) {
                $unreadableSource = $true
                continue
            }
            $hostName = $uri.Host.TrimEnd('.')
            if ($depot.Enabled -and $hostName -ieq 'dl.broadcom.com') { $legacyCount++ }
            if ($inspectManager -and $hostName -ieq $managerName -and $uri.Scheme -eq 'https' -and $uri.IsDefaultPort -and
                -not $uri.UserInfo -and -not $uri.Query -and -not $uri.Fragment -and
                $uri.AbsolutePath -ceq '/vmware/vcf/umds/patch-store/hostupdate/__hostupdate20-consolidated-index__.xml') {
                if ($depot.Enabled) { $managerEnabled = $true } else { $managerDisabled = $true }
            }
        }
        if ($legacyCount -gt 0) {
            $row.Detail = "Lifecycle Manager has $legacyCount enabled direct dl.broadcom.com sources. Follow the VCF 9.1 Fleet Depot migration guidance before removing legacy sources."
        } elseif (-not $unreadableSource) {
            $row.Status = 'Pass'
            $row.Detail = 'No enabled direct dl.broadcom.com sources appear in Lifecycle Manager.'
        }
        if ($managerEnabled) {
            $managerRow.Status = 'Pass'
            $managerRow.Detail = 'Lifecycle Manager lists an enabled download source for the owning SDDC Manager.'
        } elseif (-not $unreadableSource) {
            $managerRow.Detail = 'Lifecycle Manager does not list the owning SDDC Manager download source.'
            if ($managerDisabled) { $managerRow.Detail = 'The owning SDDC Manager download source is disabled in Lifecycle Manager.' }
            $managerRow.Detail += ' If your upgrade uses the SDDC Manager depot, add or enable its source in Lifecycle Manager > Settings > Download Sources. Rerun the SDDC Manager precheck. [Restore the SDDC Manager depot source (KB 402522)](https://knowledge.broadcom.com/external/article/402522/precheck-in-sddc-manager-fails-with-erro.html)'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read vCenter download sources ($($_.Exception.GetType().Name))."
    }
    if ($IncludeLegacy) { $row }
    if ($inspectManager) { $managerRow }
}
function Test-VcfEsxVlcmDepotReadiness {
    <#
        .SYNOPSIS
        Checks vSphere Lifecycle Manager depot readiness for image-managed clusters.
        .PARAMETER Context
        Current environment and vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .PARAMETER VcfDestinationRelease
        Selected upgrade destination from the scan settings.
        .EXAMPLE
        Test-VcfEsxVlcmDepotReadiness -Context $context -VcfDestinationRelease '9.1.0'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $target = ''
    if ($VcfDestinationRelease) {
        $target = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $VcfDestinationRelease
    }
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'esx_vlcm_depot_readiness' -Area 'ESX' -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        $clusters = @(Get-View -ViewType ([VMware.Vim.ClusterComputeResource]) -Property Name, Host -Server $VCenterFqdn -ErrorAction Stop |
            Where-Object { $_.Host.Count -gt 0 })
        $clusterIds = @($clusters | ForEach-Object { $_.MoRef.Value })
        $modes = Get-VcfUpgradePrecheckClusterImageBasedByMoRef -Context $Context -ClusterId $clusterIds -Server $VCenterFqdn
        $imageClusters = @($clusters | Where-Object { $modes[$_.MoRef.Value] })
        $unknown = @($clusters | Where-Object { -not $modes.ContainsKey($_.MoRef.Value) })
        if ($imageClusters.Count -eq 0 -and $unknown.Count -eq 0) {
            return [PSCustomObject]@{
                Status = 'Skipped'
                Detail = 'The depot check applies to image-managed clusters with hosts. This vCenter reported none.'
                SkipReasonTag = 'No image-managed clusters with hosts'
                Rows = @()
            }
        }

        $rows = @(
            foreach ($cluster in $unknown) {
                [PSCustomObject]@{ Object = $cluster.Name; Status = 'Warning'; Detail = 'Could not verify whether the cluster uses a Lifecycle Manager image.' }
            }
            if ($imageClusters.Count -gt 0) {
                Get-VcfUpgradePrecheckVlcmDepotSyncFinding -Server $VCenterFqdn
                Get-VcfUpgradePrecheckVlcmDepotImageFinding -Server $VCenterFqdn -Target $target
                $checkLegacy = $Context.Mode -in 'VCF5', 'VCF9' -and $target -match '^9\.1\.'
                $manager = ''
                if ($Context.Mode -eq 'VCF9' -and $Context.VcfVersion -match '^9\.0(?:\.|$)' -and
                    @($Context.SddcManagerConnection).Count -eq 1 -and $Context.SddcManagerConnection) {
                    $manager = [String]$Context.SddcManagerFqdn
                }
                if ($checkLegacy -or $manager) {
                    Get-VcfUpgradePrecheckVlcmLegacyDepotFinding -IncludeLegacy $checkLegacy -ManagerFqdn $manager -Server $VCenterFqdn
                }
                [PSCustomObject]@{
                    Object = 'ESX-to-vCenter depot connectivity'
                    Status = 'Warning'
                    Detail = 'Verify the configured depot URL from each affected ESX host. Check HTTPS and certificate trust on TCP 9087 for vCenter 8.0 Update 3 and later. Check TCP 9084 where the configured depot URL uses it. For all-9.x deployments configured for HTTPS only, validate compliance and staging on TCP 9087.'
                }
            }
        )
        $status = 'Warning'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        return [PSCustomObject]@{ Status = $status; Detail = "Found $($imageClusters.Count) image-managed clusters. Review depot findings and verify the host download path before upgrading."; Rows = $rows }
    }
}
#endregion
