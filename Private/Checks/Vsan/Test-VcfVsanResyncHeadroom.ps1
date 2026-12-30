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
function Get-VcfUpgradePrecheckVsanResyncBacklog {

    <#
        .SYNOPSIS
        Projects a native resync summary into scalar backlog measurements.
        .DESCRIPTION
        A missing summary reports Known = $false. Absent optional byte fields count as zero only
        when the summary itself was returned.
        .PARAMETER Summary
        Native QuerySyncingVsanObjectsSummary result, or $null when unavailable.
        .OUTPUTS
        [PSCustomObject] Known, TotalBytes, SuspendedBytes, and EtaSeconds.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanResyncBacklog -Summary $summary
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Summary
    )

    $backlog = [PSCustomObject]@{ Known = $false; TotalBytes = [Int64]0; SuspendedBytes = [Int64]0; EtaSeconds = $null }
    if ($null -eq $Summary) { return $backlog }
    $backlog.Known = $true
    $backlog.TotalBytes = [Int64]$Summary.TotalBytesToSync
    $backlog.SuspendedBytes = [Int64]$Summary.SyncingObjectRecoveryDetails.BytesToSyncForSuspendedObjects
    if ($null -ne $Summary.TotalRecoveryETA) { $backlog.EtaSeconds = [Int64]$Summary.TotalRecoveryETA }
    return $backlog
}
function Get-VcfUpgradePrecheckVsanRebuildThroughput {

    <#
        .SYNOPSIS
        Selects the sustained rebuild throughput used for forecasting.
        .DESCRIPTION
        Precedence: an explicit planning value, then the rate implied by the live backlog ETA, then
        a built-in per-architecture planning default. Stretched clusters halve the default because
        rebuild traffic can cross the inter-site link. A configured vSAN resync throttle caps any
        selected rate.
        .PARAMETER Backlog
        Backlog from Get-VcfUpgradePrecheckVsanResyncBacklog.
        .PARAMETER Esa
        Whether the cluster uses vSAN ESA.
        .PARAMETER PlanningMiBPerSecond
        Explicit override; zero selects the measured or built-in rate.
        .PARAMETER Stretched
        Whether the cluster is stretched.
        .PARAMETER ThrottleMbps
        Configured resync throttle in Mbps; zero or absent means unthrottled.
        .OUTPUTS
        [PSCustomObject] MiBPerSecond and Source.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRebuildThroughput -Backlog $backlog -Esa:$true
        .NOTES
        Built-in defaults are planning assumptions, not measurements.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Backlog,
        [Parameter()] [Switch]$Esa,
        [Parameter()] [ValidateRange(0, 1000000)] [Double]$PlanningMiBPerSecond = 0,
        [Parameter()] [Switch]$Stretched,
        [Parameter()] [AllowNull()] [Object]$ThrottleMbps
    )

    $rate = if ($Esa) { 300.0 } else { 150.0 }
    if ($Stretched) { $rate = $rate / 2 }
    $source = 'built-in planning default'
    if ($PlanningMiBPerSecond -gt 0) {
        $rate = $PlanningMiBPerSecond
        $source = 'supplied planning value'
    } elseif ($Backlog.Known -and $Backlog.TotalBytes -gt 0 -and $null -ne $Backlog.EtaSeconds -and $Backlog.EtaSeconds -gt 0) {
        $rate = $Backlog.TotalBytes / $Backlog.EtaSeconds / 1MB
        $source = 'measured from live resync ETA'
    }
    $throttle = 0.0
    if ($null -ne $ThrottleMbps -and [Double]::TryParse([String]$ThrottleMbps, [Ref]$throttle) -and $throttle -gt 0) {
        $cap = $throttle / 8 / 1.048576
        if ($cap -lt $rate) {
            $rate = $cap
            $source = "$source, capped by vSAN resync throttle"
        }
    }
    return [PSCustomObject]@{ MiBPerSecond = [Math]::Max($rate, 0.001); Source = $source }
}
function Get-VcfUpgradePrecheckVsanTopologyMap {

    <#
        .SYNOPSIS
        Describes a cluster's topology and maps each host to its fault domain.
        .DESCRIPTION
        Stretched when native configuration says so, FaultDomains when any domain lists member
        hosts, otherwise Flat. Hosts outside every domain map to an empty domain name.
        .PARAMETER Config
        Native vSAN cluster configuration, or $null when unavailable.
        .PARAMETER FaultDomain
        Native fault domains for the cluster.
        .OUTPUTS
        [PSCustomObject] Topology, membership coverage, and a HostDomain hashtable keyed by host ID.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanTopologyMap -Config $config -FaultDomain $domains
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Config,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$FaultDomain = @()
    )

    $map = @{}
    $complete = $true
    foreach ($domain in $FaultDomain) {
        foreach ($member in @($domain.VMHost)) {
            if ($null -eq $member) { continue }
            $hostId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $member).HostId
            if (-not $hostId) { $hostId = [String]$member.MoRef.Value }
            $hostId = $hostId -creplace '^HostSystem-', ''
            if (-not $hostId) { $complete = $false; continue }
            if (-not $domain.Name -or ($map.ContainsKey($hostId) -and $map[$hostId] -cne $domain.Name)) {
                $complete = $false
                $map[$hostId] = ''
                continue
            }
            $map[$hostId] = [String]$domain.Name
        }
    }
    $topology = 'Flat'
    if ($Config.StretchedClusterEnabled -is [Bool] -and $Config.StretchedClusterEnabled) { $topology = 'Stretched' }
    elseif ($map.Count -gt 0) { $topology = 'FaultDomains' }
    elseif (-not $complete) { $topology = 'Unknown' }
    return [PSCustomObject]@{ Topology = $topology; HostDomain = $map; Complete = $complete }
}
function Get-VcfUpgradePrecheckVsanHostHeadroomRow {

    <#
        .SYNOPSIS
        Evaluates one host's rebuild headroom and forecast from its full-migration plan.
        .DESCRIPTION
        Fails on a native shortfall, an unsuccessful or malformed plan, or planning headroom below
        the minimum. Warns when the host is already in maintenance mode, the forecast exceeds
        the allowed hours, or resync is suspended.
        Headroom deducts the live backlog from projected free capacity. A native resource
        simulation already includes the host's data movement in its capacity projection.
        .PARAMETER BacklogGB
        Remaining live backlog in GB.
        .PARAMETER Domain
        Fault domain or site of the host, or empty.
        .PARAMETER MaximumHostRebuildHours
        Forecast hours above which the host warns.
        .PARAMETER MinimumHeadroomPercent
        Planning headroom below which the host fails.
        .PARAMETER Plan
        Scalar evacuation plan or maintenance-state record projected by the inventory wrapper.
        .PARAMETER SuspendedGB
        Suspended backlog in GB.
        .PARAMETER Throughput
        Result of Get-VcfUpgradePrecheckVsanRebuildThroughput.
        .OUTPUTS
        [PSCustomObject] Scalar evidence row.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHostHeadroomRow -Plan $plan -Throughput $rate -BacklogGB 0 -SuspendedGB 0 -MinimumHeadroomPercent 20 -MaximumHostRebuildHours 12
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$BacklogGB,
        [Parameter()] [String]$Domain = '',
        [Parameter(Mandatory = $true)] [Double]$MaximumHostRebuildHours,
        [Parameter(Mandatory = $true)] [Double]$MinimumHeadroomPercent,
        [Parameter(Mandatory = $true)] [PSObject]$Plan,
        [Parameter(Mandatory = $true)] [Double]$SuspendedGB,
        [Parameter(Mandatory = $true)] [PSObject]$Throughput
    )

    $row = [PSCustomObject]@{ HostName = [String]$Plan.HostName; HostId = [String]$Plan.HostId; FaultDomain = $Domain; DataToSyncGB = 'Unknown'; HeadroomPercent = 'Unknown'; ForecastHours = 'Unknown'; Status = 'Fail'; Detail = '' }
    if ([String]$Plan.ConnectionState -eq 'Maintenance') {
        $row.Status = 'Warning'
        $row.DataToSyncGB = 'Not assessed'
        $row.HeadroomPercent = 'Not assessed'
        $row.ForecastHours = 'Not assessed'
        $row.Detail = 'Host is already in maintenance mode; full-migration evacuation was not simulated. Rebuild headroom and forecast are not assessed. Rerun after the host returns to service.'
        return $row
    }
    $nativeProjection = $null -ne $Plan.PSObject.Properties['PostEvacuationFreeGB']
    $freeCapacity = if ($nativeProjection) { $Plan.PostEvacuationFreeGB } else { $Plan.FreeCapacityGB }
    $values = @($null, $null, $null)
    $sources = @($Plan.DataToSyncGB, $freeCapacity, $Plan.TotalCapacityGB)
    for ($i = 0; $i -lt 3; $i++) {
        $number = 0.0
        if ($null -ne $sources[$i] -and [Double]::TryParse([String]$sources[$i], [Ref]$number) -and $number -ge 0 -and [Double]::IsFinite($number)) { $values[$i] = $number }
    }
    $extra = 0.0
    $validExtra = $null -eq $Plan.ExtraSpaceNeededGB -or
        ([Double]::TryParse([String]$Plan.ExtraSpaceNeededGB, [Ref]$extra) -and [Double]::IsFinite($extra) -and $extra -ge 0)
    if (-not $validExtra -or @($values | Where-Object { $null -eq $_ }).Count -gt 0 -or $Plan.EvacuationSuccess -isnot [Bool] -or $values[2] -le 0) {
        $row.Detail = 'The vSAN evacuation plan is incomplete or contains invalid data. VCF Upgrade PreCheck could not verify whether the cluster can fully evacuate this host.'
        return $row
    }
    $moveGB = $values[0]
    $remainingGB = $values[1] - $BacklogGB
    if (-not $nativeProjection) { $remainingGB -= $moveGB }
    $headroom = [Math]::Round($remainingGB / $values[2] * 100, 1)
    $hours = [Math]::Round(($moveGB + $BacklogGB) * 1024 / $Throughput.MiBPerSecond / 3600, 1)
    $row.DataToSyncGB = [Math]::Round($moveGB, 1)
    $row.HeadroomPercent = $headroom
    $row.ForecastHours = $hours
    $notes = @()
    $numberCulture = [Globalization.CultureInfo]::InvariantCulture
    $gbFormat = '#,0.################'
    if (-not $Plan.EvacuationSuccess -or $extra -gt 0) {
        $notes += "vSAN reports the evacuation cannot complete (extra space needed: $($extra.ToString($gbFormat, $numberCulture)) GB)"
    }
    if ($headroom -lt 0) {
        $notes += "post-evacuation headroom is $headroom% (a projected shortfall of $([Math]::Abs($headroom))% of cluster capacity)"
    } elseif ($headroom -lt $MinimumHeadroomPercent) {
        $notes += "post-evacuation headroom $headroom% is below the $MinimumHeadroomPercent% minimum"
    }
    if ($notes.Count -gt 0) { $row.Detail = ($notes -join '; ') + '.'; return $row }
    if ($hours -gt $MaximumHostRebuildHours) { $notes += "forecast $hours h exceeds the $MaximumHostRebuildHours h limit" }
    if ($SuspendedGB -gt 0) { $notes += "$([Math]::Round($SuspendedGB, 1).ToString($gbFormat, $numberCulture)) GB of suspended resync will not complete on its own" }
    if ($BacklogGB -gt 0) { $notes += "$([Math]::Round($BacklogGB, 1).ToString($gbFormat, $numberCulture)) GB of live resync is still in progress" }
    $row.Status = if ($notes.Count -gt 0) { 'Warning' } else { 'Pass' }
    $row.Detail = if ($notes.Count -gt 0) { ($notes -join '; ') + '.' } else { "Forecast $hours h at $([Math]::Round($Throughput.MiBPerSecond, 0)) MiB/s ($($Throughput.Source))." }
    return $row
}
function Get-VcfUpgradePrecheckVsanClusterHeadroomRow {

    <#
        .SYNOPSIS
        Builds headroom rows for one cluster record.
        .DESCRIPTION
        Emits a single Fail row when required cluster evidence could not be read, because absent
        evidence cannot establish headroom. Otherwise emits one row per host with the cluster
        topology and rebuild rate repeated for context.
        .PARAMETER MaximumHostRebuildHours
        Forecast hours above which a host warns.
        .PARAMETER MinimumHeadroomPercent
        Planning headroom below which a host fails.
        .PARAMETER PlanningMiBPerSecond
        Optional explicit throughput; zero selects the measured or built-in rate.
        .PARAMETER Record
        Cluster record from Get-VcfUpgradePrecheckVsanHeadroomInventory.
        .OUTPUTS
        [PSCustomObject[]] Scalar rows tagged with Cluster and Topology.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanClusterHeadroomRow -Record $record -MinimumHeadroomPercent 20 -MaximumHostRebuildHours 12
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$MaximumHostRebuildHours,
        [Parameter(Mandatory = $true)] [Double]$MinimumHeadroomPercent,
        [Parameter()] [Double]$PlanningMiBPerSecond = 0,
        [Parameter(Mandatory = $true)] [PSObject]$Record
    )

    $backlog = Get-VcfUpgradePrecheckVsanResyncBacklog -Summary $Record.Summary
    $topology = Get-VcfUpgradePrecheckVsanTopologyMap -Config $Record.Config -FaultDomain @($Record.FaultDomains)
    $plans = @($Record.Plans)
    $unavailable = $Record.UnavailableHosts
    $reasons = @($Record.Errors | Where-Object { $_ })
    $faultDomainReadFailed = @($reasons | Where-Object { $_ -like 'fault domains:*' }).Count -gt 0
    if ($topology.Topology -eq 'Flat' -and $faultDomainReadFailed) { $topology.Topology = 'Unknown' }
    $canAssess = $backlog.Known -and $plans.Count -gt 0 -and $null -ne $Record.Config
    if (-not $backlog.Known) { $reasons += 'resync backlog unavailable' }
    if ($plans.Count -eq 0 -and $unavailable.Count -eq 0) { $reasons += 'no evacuation plans returned' }
    if ($null -eq $Record.Config -and -not ($reasons -like 'configuration:*')) { $reasons += 'configuration unavailable' }
    if (-not $topology.Complete -or ($topology.HostDomain.Count -gt 0 -and @($plans | Where-Object { -not $_.HostId }).Count -gt 0)) {
        $reasons += 'fault-domain membership could not be verified for every host'
    }
    if ($reasons.Count -gt 0) {
        $coverage = if ($canAssess) { 'Rebuild headroom assessment is incomplete' } else { 'Rebuild headroom cannot be established' }
        [PSCustomObject]@{ Cluster = $Record.ClusterName; Topology = $topology.Topology; HostName = '(cluster)'; FaultDomain = ''; DataToSyncGB = 'Unknown'; HeadroomPercent = 'Unknown'; ForecastHours = 'Unknown'; Status = 'Fail'; Detail = "${coverage}: $($reasons -join '; ')." }
    }
    foreach ($hostEntry in $unavailable) {
        [PSCustomObject]@{
            Cluster = $Record.ClusterName; Topology = $topology.Topology; HostName = $hostEntry.HostName; HostId = $hostEntry.HostId
            FaultDomain = ''; DataToSyncGB = 'Not assessed'; HeadroomPercent = 'Not assessed'; ForecastHours = 'Not assessed'
            Status = 'Skipped'; Detail = $hostEntry.Detail
        }
    }
    if (-not $canAssess) { return }
    $stretched = $topology.Topology -eq 'Stretched'
    $throughput = Get-VcfUpgradePrecheckVsanRebuildThroughput -Backlog $backlog -Esa:($Record.Config.VsanEsaEnabled -is [Bool] -and $Record.Config.VsanEsaEnabled) -PlanningMiBPerSecond $PlanningMiBPerSecond -Stretched:$stretched -ThrottleMbps $Record.Config.ResyncThrottlingMbps
    $backlogGB = $backlog.TotalBytes / 1GB
    $suspendedGB = $backlog.SuspendedBytes / 1GB
    $plans | ForEach-Object {
        $hostId = [String]$_.HostId -creplace '^HostSystem-', ''
        $domain = [String]$topology.HostDomain[$hostId]
        if (-not $domain -and ($faultDomainReadFailed -or -not $topology.Complete -or ($topology.HostDomain.Count -gt 0 -and -not $hostId))) { $domain = 'Unknown' }
        $row = Get-VcfUpgradePrecheckVsanHostHeadroomRow -Plan $_ -Domain $domain -Throughput $throughput -BacklogGB $backlogGB -SuspendedGB $suspendedGB -MinimumHeadroomPercent $MinimumHeadroomPercent -MaximumHostRebuildHours $MaximumHostRebuildHours
        $row | Add-Member -NotePropertyName Cluster -NotePropertyValue $Record.ClusterName -PassThru | Add-Member -NotePropertyName Topology -NotePropertyValue $topology.Topology -PassThru
    }
}
function Test-VcfVsanResyncHeadroom {

    <#
        .SYNOPSIS
        Acceptance gate for vSAN data-rebuild headroom and resync-time forecast.

        .DESCRIPTION
        For each vSAN-enabled cluster, reads the live resync backlog, the native full-migration
        evacuation plan for each reachable host outside maintenance mode, and the cluster topology
        (stretched, fault domains, or flat).
        - Pass: Assessed hosts meet the native evacuation, planning headroom, and forecast requirements.
        - Warning: A host is already in maintenance mode, its forecast exceeds the allowed hours, or live or suspended resync exists.
        - Fail: vSAN reports an evacuation shortfall, headroom is below the minimum, or evidence cannot be read.
        - Skipped: No vSAN-enabled cluster exists or every host is unavailable.

        The forecast uses an explicit planning throughput, else the rate implied by the live backlog ETA,
        else a built-in per-architecture default (halved for stretched clusters, capped by any configured
        vSAN resync throttle). Defaults are planning assumptions, not measurements.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER MaximumHostRebuildHours
        Forecast hours per host above which the host warns. Defaults to 12.

        .PARAMETER MinimumHeadroomPercent
        Planning free-capacity percent required after evacuation. Defaults to 20.

        .PARAMETER PlanningResyncMiBPerSecond
        Optional sustained rebuild throughput in MiB/s; zero selects the measured or built-in rate.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 720)] [Double]$MaximumHostRebuildHours = 12,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Double]$MinimumHeadroomPercent = 20,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 1000000)] [Double]$PlanningResyncMiBPerSecond = 0
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_resync_headroom' -Area vSAN -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $records = @()
        [System.Threading.Monitor]::Enter($Context.VCenterApiSessions)
        try { $records = @(Get-VcfUpgradePrecheckVsanHeadroomInventory -Context $Context -Server $VCenterFqdn -FullMigrationPlanCache $Context.VsanFullMigrationPlanCache) } finally { [System.Threading.Monitor]::Exit($Context.VCenterApiSessions) }
        if ($records.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No vSAN-enabled clusters found.'; SkipReasonTag = 'no vSAN clusters'; Rows = @() }
        }
        $rows = @($records | ForEach-Object { Get-VcfUpgradePrecheckVsanClusterHeadroomRow -Record $_ -MinimumHeadroomPercent $MinimumHeadroomPercent -MaximumHostRebuildHours $MaximumHostRebuildHours -PlanningMiBPerSecond $PlanningResyncMiBPerSecond })
        $unavailable = @($rows | Where-Object -Property Status -EQ -Value 'Skipped')
        $coverage = ''
        if ($unavailable.Count -gt 0) {
            $hostNames = ($unavailable.HostName | Sort-Object) -join ', '
            $coverage = " Rebuild headroom could not be assessed on $hostNames due to host connectivity. See ESX Host Connectivity."
        }
        $failed = @($rows | Where-Object -Property Status -EQ -Value 'Fail')
        if ($failed.Count -gt 0) {
            $unverifiedClusters = @($failed | Where-Object -Property HostName -EQ -Value '(cluster)').Count
            $unverifiedHosts = @($failed | Where-Object { $_.HostName -ne '(cluster)' -and $_.HeadroomPercent -eq 'Unknown' }).Count
            $belowRequirements = $failed.Count - $unverifiedClusters - $unverifiedHosts
            $findings = @(
                if ($unverifiedHosts -eq 1) { 'VCF Upgrade PreCheck could not verify vSAN evacuation capacity for 1 host.' }
                elseif ($unverifiedHosts -gt 1) { "VCF Upgrade PreCheck could not verify vSAN evacuation capacity for $unverifiedHosts hosts." }
                if ($belowRequirements -eq 1) { '1 host did not meet vSAN evacuation or rebuild headroom requirements.' }
                elseif ($belowRequirements -gt 1) { "$belowRequirements hosts did not meet vSAN evacuation or rebuild headroom requirements." }
                if ($unverifiedClusters -eq 1) { 'VCF Upgrade PreCheck could not read the data needed to assess 1 vSAN cluster.' }
                elseif ($unverifiedClusters -gt 1) { "VCF Upgrade PreCheck could not read the data needed to assess $unverifiedClusters vSAN clusters." }
            )
            return [PSCustomObject]@{ Status = 'Fail'; Detail = ($findings -join ' ') + $coverage; Rows = $rows }
        }
        $warned = @($rows | Where-Object -Property Status -EQ -Value 'Warning').Count
        if ($warned -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "$warned host(s) are already in maintenance mode, have a long rebuild forecast, or have outstanding resync. See results table below. Forecasts are estimates.$coverage"; Rows = $rows }
        }
        $assessed = $rows.Count - $unavailable.Count
        if ($unavailable.Count -gt 0) {
            if ($assessed -eq 0) { return [PSCustomObject]@{ Status = 'Skipped'; Detail = $coverage.TrimStart(); Rows = $rows } }
            return [PSCustomObject]@{ Status = 'Pass'; Detail = "Rebuild headroom and forecast are within limits for $assessed of $($rows.Count) hosts.$coverage Forecasts are estimates."; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "Rebuild headroom and forecast are within limits for $assessed host(s) across $($records.Count) cluster(s). Forecasts are estimates."; Rows = $rows }
    }
}
