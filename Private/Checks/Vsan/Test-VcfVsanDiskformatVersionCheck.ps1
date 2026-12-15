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
function Get-VcfUpgradePrecheckVsanFormatPlan {
    <#
        .SYNOPSIS
        Describes format upgrade sequencing without changing compatibility status.
        .DESCRIPTION
        Separates mandatory legacy remediation from recommended feature enablement.
        .PARAMETER Row
        Scalar compatibility evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatPlan -Row $row
        .NOTES
        KB327034 and KB326927 govern format support and host/witness sequencing.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $plan = [PSCustomObject]@{
        UpgradeTiming = 'Unknown'; UpgradeRequirement = 'Unknown'
        Recommendation = 'Restore missing or inconsistent format evidence and rerun this check.'
        Impact = 'Unknown; disk-format and object-format conversion must be assessed separately.'
    }
    if ($Row.BelowMinimumVersion -eq 'Warn') {
        $plan.UpgradeTiming = 'Before ESX upgrade'
        $plan.UpgradeRequirement = 'Required'
        $plan.Recommendation = 'Resolve OSA format below v3 through a supported intermediate upgrade path before upgrading ESX. Do not attempt a direct conversion on unsupported hosts.'
        $plan.Impact = 'Legacy conversion can require rolling evacuation and reformatting; validate placement capacity and redundancy with the native precheck.'
    } elseif ($Row.InstalledCompatibility -eq 'Unsupported' -or $Row.TargetCompatibility -eq 'Unsupported') {
        $plan.UpgradeTiming = 'Resolve before ESX upgrade'
        $plan.UpgradeRequirement = 'Compatibility blocker'
        $plan.Recommendation = 'Investigate the incompatible format and supported recovery path before upgrading ESX; do not assume format downgrade is possible.'
    } elseif ($Row.Status -eq 'Pass' -and $Row.Architecture -in @('OSA','ESA')) {
        $plan.UpgradeTiming = 'None'
        $plan.UpgradeRequirement = 'None'
        $plan.Recommendation = 'No disk-format transition is needed for the selected target. Check object-format health separately.'
        $plan.Impact = 'No disk-format transition proposed; existing resync work and object-format remediation are separate.'
        if ([Int]$Row.DiskFormatVersion -lt [Int]$Row.TargetMaximumFormat) {
            $plan.UpgradeTiming = 'After ESX upgrade'
            $plan.UpgradeRequirement = 'Recommended for target features'
            $plan.Recommendation = 'After all data hosts and the witness complete their supported upgrade sequence, verify cluster health and rerun the conversion precheck. With a shared witness, wait for every cluster using it. Upgrade the format to enable target features.'
            $plan.Impact = 'Online metadata conversion is expected for a format-only transition on supported modern formats; confirm data movement with the native precheck after host upgrades. Object-format changes can add resync traffic and temporary capacity demand; upgraded objects can prevent rollback.'
        }
    }
    return $plan
}
function Get-VcfUpgradePrecheckVsanFormatNativeEvidence {
    <#
        .SYNOPSIS
        Reads cluster conversion readiness and existing resynchronization separately.
        .DESCRIPTION
        Runs a conversion precheck with unchanged feature settings and queries the
        current resync summary. Neither operation converts disks or upgrades objects.
        .PARAMETER Cluster
        Unique owning cluster.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatNativeEvidence -Cluster $cluster -Server 'vc.example.com'
        .NOTES
        Native targetVersion describes installed hosts, not a hypothetical ESX target.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $evidence = [PSCustomObject]@{ Precheck = $null; Resync = $null; ObservedAt = [DateTime]::UtcNow.ToString('o') }
    $reference = [VMware.Vim.ManagedObjectReference]::new()
    $reference.Type = 'ClusterComputeResource'
    $reference.Value = $Cluster.Id -replace '^ClusterComputeResource-', ''
    try {
        $views = @(Get-VsanView -Id 'VsanUpgradeSystemEx-vsan-upgrade-systemex' -Server $Server -ErrorAction Stop)
        if ($views.Count -ne 1) { throw [InvalidOperationException]::new('Conversion view is missing or ambiguous.') }
        $evidence.Precheck = $views[0].PerformVsanUpgradePreflightCheckEx($reference, $false, $null)
    } catch { Write-LogMessage -Type DEBUG -Message "[$Server] vSAN conversion readiness could not be collected: $($_.Exception.Message)" }
    try {
        $views = @(Get-VsanView -Id 'VsanObjectSystem-vsan-cluster-object-system' -Server $Server -ErrorAction Stop)
        if ($views.Count -ne 1) { throw [InvalidOperationException]::new('Object view is missing or ambiguous.') }
        $evidence.Resync = $views[0].QuerySyncingVsanObjectsSummary($reference, $null)
    } catch { Write-LogMessage -Type DEBUG -Message "[$Server] Current vSAN resync evidence could not be collected: $($_.Exception.Message)" }
    return $evidence
}
function ConvertTo-VcfUpgradePrecheckVsanFormatNumber {
    <#
        .SYNOPSIS
        Preserves absent and invalid nonnegative integer measurements as Unknown.
        .DESCRIPTION
        Rejects negative sentinels and fractional or overflowing measurements.
        .PARAMETER Value
        Optional native byte count, version or ETA in seconds.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $result.DataToMove
        .NOTES
        An absent optional field never means zero.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter()] [AllowNull()] [Object]$Value
    )

    $number = 0L
    if ($null -ne $Value -and [Int64]::TryParse([String]$Value, [Ref]$number) -and $number -ge 0) { return $number }
    return 'Unknown'
}
function Get-VcfUpgradePrecheckVsanFormatMovementEstimate {
    <#
        .SYNOPSIS
        Models movement time using an explicit sustained throughput range.
        .DESCRIPTION
        Returns movement seconds only; metadata overhead and synchronization waits
        remain outside this scenario. No network link speed is used as throughput.
        .PARAMETER Bytes
        Predicted movement bytes or Unknown.
        .PARAMETER MaximumMiBPerSecond
        Supplied optimistic sustained throughput; zero means unspecified.
        .PARAMETER MinimumMiBPerSecond
        Supplied conservative sustained throughput; zero means unspecified.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatMovementEstimate -Bytes 2199023255552 -MinimumMiBPerSecond 100 -MaximumMiBPerSecond 250
        .NOTES
        Independent evacuation scenarios cannot establish total conversion duration.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Object]$Bytes,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MaximumMiBPerSecond = 0,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MinimumMiBPerSecond = 0
    )

    $estimate = [PSCustomObject]@{ MovementSecondsMinimum = 'Unknown'; MovementSecondsMaximum = 'Unknown' }
    $count = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $Bytes
    if ($count -eq 'Unknown' -or $MinimumMiBPerSecond -le 0 -or $MaximumMiBPerSecond -lt $MinimumMiBPerSecond) { return $estimate }
    $estimate.MovementSecondsMinimum = [Math]::Ceiling($count / ($MaximumMiBPerSecond * 1MB))
    $estimate.MovementSecondsMaximum = [Math]::Ceiling($count / ($MinimumMiBPerSecond * 1MB))
    return $estimate
}
function Invoke-VcfUpgradePrecheckVsanFormatResourceCheck {
    <#
        .SYNOPSIS
        Simulates one evacuation with bounded polling and no storage mutation.
        .DESCRIPTION
        Checks for an existing resource check before starting a full evacuation
        simulation. A failure or timeout throws so the caller stops further requests.
        .PARAMETER ClusterReference
        Cluster managed object reference.
        .PARAMETER Device
        Native vSAN entity UUID.
        .PARAMETER Operation
        Disk or disk-group evacuation by default. Use EnterMaintenanceMode for a host.
        .PARAMETER View
        Owning resource-check view, reused serially across the cluster.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVsanFormatResourceCheck -View $view -ClusterReference $reference -Device $uuid
        .NOTES
        vSAN permits only one resource simulation per cluster at a time. This
        simulation models evacuation, not the entire conversion or object upgrade.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$ClusterReference,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Device,
        [Parameter()] [ValidateSet('DiskDataEvacuation', 'EnterMaintenanceMode')] [String]$Operation = 'DiskDataEvacuation',
        [Parameter(Mandatory = $true)] [PSObject]$View
    )

    $existing = $View.VsanGetResourceCheckStatus($null, $ClusterReference)
    if ($existing.Status -notin @('resourceCheckUninitialized','resourceCheckCompleted','resourceCheckNoRecentValue','resourceCheckFailed','resourceCheckCancelled','resourceCheckRunning')) { throw [InvalidOperationException]::new('Existing resource-check state is unknown or unsupported.') }
    if ($existing.Status -eq 'resourceCheckRunning') { throw [InvalidOperationException]::new('Another resource simulation is running; retry later.') }
    $spec = [VMware.Vsan.Views.VsanResourceCheckSpec]::new()
    $spec.Operation = $Operation
    $spec.Entities = @($Device)
    $spec.MaintenanceSpec = [VMware.Vim.HostMaintenanceSpec]::new()
    $spec.MaintenanceSpec.VsanMode = [VMware.Vim.VsanHostDecommissionMode]::new()
    $spec.MaintenanceSpec.VsanMode.ObjectAction = 'evacuateAllData'
    $startedAt = [DateTime]::UtcNow.AddSeconds(-1)
    $task = $View.VsanPerformResourceCheck($spec, $ClusterReference)
    if ($null -eq $task) { throw [InvalidOperationException]::new('Resource simulation returned no task.') }
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        $state = $View.VsanGetResourceCheckStatus($spec, $ClusterReference)
        if ($state.Status -eq 'resourceCheckCompleted' -and $null -ne $state.Result) {
            if ($state.Result.Timestamp -isnot [DateTime] -or $state.Result.Timestamp.ToUniversalTime() -lt $startedAt -or $state.Result.Timestamp.ToUniversalTime() -gt [DateTime]::UtcNow.AddMinutes(1)) { throw [InvalidOperationException]::new('Resource simulation timestamp is missing, stale or in the future.') }
            return $state.Result
        }
        if ($state.Status -ne 'resourceCheckRunning') { throw [InvalidOperationException]::new('Resource simulation did not complete successfully.') }
        if ($attempt -lt 9) { Start-Sleep -Seconds 1 }
    }
    throw [TimeoutException]::new('Resource simulation is still running; no further simulations will be started.')
}
function Get-VcfUpgradePrecheckVsanFormatCapacityRow {
    <#
        .SYNOPSIS
        Projects one evacuation simulation into scalar capacity and timing evidence.
        .DESCRIPTION
        Keeps native placement status, data movement, and additional capacity separate.
        Existing resync bytes are not counted as new conversion traffic.
        .PARAMETER DeviceRow
        Owning disk-format row with validated UUID.
        .PARAMETER MaximumMiBPerSecond
        Explicit optimistic sustained throughput.
        .PARAMETER MinimumMiBPerSecond
        Explicit conservative sustained throughput.
        .PARAMETER Result
        Native resource-check result.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatCapacityRow -DeviceRow $row -Result $result
        .NOTES
        Independent point-in-time simulations do not certify a rolling sequence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$DeviceRow,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MaximumMiBPerSecond = 0,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MinimumMiBPerSecond = 0,
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $row = $DeviceRow.PSObject.Copy()
    $row.Architecture = 'Capacity'
    $row.Detail = 'Independent full-evacuation scenario on current placement; not a simulation of the complete format transition.'
    $row.Impact = 'Full evacuation can add resync traffic and temporary capacity demand. This scenario preserves redundancy and excludes object-format work.'
    $row.CapacityStatus = 'Unknown'
    $row.Status = 'Warning'
    if ($Result.Status -in @('green','yellow','red')) { $row.CapacityStatus = [String]$Result.Status }
    if ($Result.Status -eq 'green') { $row.Status = 'Pass' }
    $row.PredictedMovementBytes = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $Result.DataToMove
    $row.AdditionalRequiredCapacityBytes = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $Result.AdditionalRequiredCapacity
    $row.PostOperationCapacityBytes = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $Result.PostOperationCapacity
    $row.PostOperationUsedBytes = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $Result.PostOperationUsedCapacity
    $row.CapacityObservedAt = 'Unknown'
    if ($Result.Timestamp -is [DateTime]) { $row.CapacityObservedAt = $Result.Timestamp.ToUniversalTime().ToString('o') }
    if ($row.PostOperationCapacityBytes -ne 'Unknown' -and $row.PostOperationUsedBytes -ne 'Unknown') {
        $row.PostOperationFreeBytes = $row.PostOperationCapacityBytes - $row.PostOperationUsedBytes
        if ($row.PostOperationCapacityBytes -gt 0) { $row.PostOperationUsedPercent = [Math]::Round(100.0 * $row.PostOperationUsedBytes / $row.PostOperationCapacityBytes, 2) }
    }
    $row.EvidenceScope = 'Independent full-evacuation scenario on installed cluster'
    $row.InaccessibleObjects = @($Result.InaccessibleObjects | Where-Object { $_ }).Count
    $row.NoncompliantObjects = @($Result.NonCompliantObjects | Where-Object { $_ }).Count
    $row.CapacityMessages = @($Result.Messages | ForEach-Object { $_.Message } | Where-Object { $_ }) -join '; '
    $estimate = Get-VcfUpgradePrecheckVsanFormatMovementEstimate -Bytes $row.PredictedMovementBytes -MinimumMiBPerSecond $MinimumMiBPerSecond -MaximumMiBPerSecond $MaximumMiBPerSecond
    $row.MovementSecondsMinimum = $estimate.MovementSecondsMinimum
    $row.MovementSecondsMaximum = $estimate.MovementSecondsMaximum
    if ($MinimumMiBPerSecond -gt 0 -and $MaximumMiBPerSecond -ge $MinimumMiBPerSecond) {
        $row.ThroughputMinimumMiBPerSecond = $MinimumMiBPerSecond
        $row.ThroughputMaximumMiBPerSecond = $MaximumMiBPerSecond
    }
    if ($row.InaccessibleObjects -gt 0 -or $row.NoncompliantObjects -gt 0 -or ($row.AdditionalRequiredCapacityBytes -ne 'Unknown' -and $row.AdditionalRequiredCapacityBytes -gt 0)) { $row.Status = 'Warning' }
    $row.Recommendation = 'Review native placement constraints, per-fault-domain capacity and object health. Preserve redundancy; rerun before each conversion step. Movement estimates exclude conversion overhead, waits and object-format work.'
    if ($row.Status -ne 'Pass') { $row.Recommendation = 'Resolve the native evacuation capacity/placement warnings before conversion. Do not use reduced redundancy to bypass them.' }
    return $row
}
function Get-VcfUpgradePrecheckVsanFormatPlanningRow {
    <#
        .SYNOPSIS
        Collects bounded conversion planning evidence once per unique valid cluster.
        .DESCRIPTION
        Native readiness refers to installed hosts. At most sixteen serial evacuation
        scenarios are assessed per cluster within a thirty-second scheduling budget.
        Any failed request stops further simulations without discarding prior evidence.
        .PARAMETER Cluster
        Unique owning cluster.
        .PARAMETER MaximumMiBPerSecond
        Optional optimistic sustained movement throughput.
        .PARAMETER MinimumMiBPerSecond
        Optional conservative sustained movement throughput.
        .PARAMETER Rows
        Complete compatibility and topology evidence for this cluster.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER Target
        Selected target metadata.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatPlanningRow -Cluster $cluster -Rows $rows -Server 'vc.example.com' -Target $target
        .NOTES
        No conversion, object upgrade, host remediation or reduced redundancy is requested.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MaximumMiBPerSecond = 0,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$MinimumMiBPerSecond = 0,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$Target
    )

    $devices = @($Rows | Where-Object Architecture -In @('OSA','ESA'))
    if ($devices.Count -eq 0 -or @($Rows | Where-Object Status -EQ 'Fail').Count) { return @() }
    $native = Get-VcfUpgradePrecheckVsanFormatNativeEvidence -Cluster $Cluster -Server $Server
    $precheck = $native.Precheck
    $row = New-VcfUpgradePrecheckVsanFormatRow -Cluster $Cluster -Scope Planning -Target $Target -Verdict @{Status='Warning';Detail='Conversion planning is separate from format compatibility.'}
    $row.EvidenceScope = 'Installed cluster only; revalidate after ESX upgrade'
    $row.UpgradeTiming = 'After ESX upgrade'
    $row.UpgradeRequirement = 'Assess native conversion readiness'
    $row.ObservedAt = $native.ObservedAt
    $row.Recommendation = 'Confirm all data hosts and witnesses have completed the supported upgrade sequence, then rerun the conversion precheck. Shared witnesses require every dependent cluster to finish. Check object-format health separately; upgraded objects can prevent rollback.'
    $row.ConversionTargetFormat = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $precheck.TargetVersion
    $row.ConversionReadiness = 'Unknown'
    if ($precheck.IsSupported -is [Bool]) { $row.ConversionReadiness = 'Ready'; $row.Status = 'Pass'; if (-not $precheck.IsSupported) { $row.ConversionReadiness = 'Blocked'; $row.Status = 'Warning' } }
    $row.ConversionIssues = @($precheck.Issues | ForEach-Object { if ($_.Message) { $_.Message } else { [String]$_ } }) -join '; '
    if ($row.ConversionTargetFormat -eq 0) { $row.ConversionTargetFormat = 'Unknown' }
    if ($row.ConversionIssues) { $row.ConversionReadiness = 'Blocked'; $row.Status = 'Warning' }
    if ($row.ConversionReadiness -eq 'Blocked') { $row.Recommendation = 'Resolve the native conversion issues before attempting a format upgrade. Revalidate after the supported host/witness upgrade sequence; do not assume object-format rollback is possible.' }
    if ($precheck.IsDataMovementRequired -is [Bool]) { $row.DataMovementRequired = [String]$precheck.IsDataMovementRequired }
    $row.ExistingResyncBytes = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $native.Resync.TotalBytesToSync
    $row.ExistingResyncETASeconds = ConvertTo-VcfUpgradePrecheckVsanFormatNumber -Value $native.Resync.TotalRecoveryETA
    if ($row.ExistingResyncBytes -ne 'Unknown' -and $row.ExistingResyncBytes -gt 0) { $row.Recommendation = 'Wait for existing resynchronization to finish before conversion. Existing resync ETA does not forecast the proposed format transition.'; $row.Status = 'Warning' }
    if ($row.DataMovementRequired -eq 'Unknown' -or $row.ConversionTargetFormat -eq 'Unknown') { $row.Status = 'Warning' }
    $row.Impact = 'Unknown; total conversion duration and object-format capacity are not established by this precheck.'
    if ($row.DataMovementRequired -eq 'False') { $row.Impact = 'Native precheck predicts no data movement for conversion on installed hosts. No evacuation capacity is predicted; duration remains unknown. Keep normal operational reserves and assess object-format work separately.' }
    if ($row.DataMovementRequired -eq 'True') { $row.Impact = 'Native precheck predicts data movement on installed hosts. Evacuation scenarios assess placement capacity; total conversion and repair duration remain unknown.' }
    $outputRows = [Collections.Generic.List[Object]]::new()
    $outputRows.Add($row)
    if ($row.ConversionReadiness -ne 'Ready' -or $row.DataMovementRequired -ne 'True' -or $row.ConversionTargetFormat -eq 'Unknown') { return $outputRows.ToArray() }
    $row.CapacityStatus = 'Unknown'
    $row.Detail = 'Current-cluster conversion requires movement; independent evacuation scenarios follow where supported. The selected future format remains provisional.'
    try {
        $views = @(Get-VsanView -Id 'VsanResourceCheckSystem-vsan-cluster-resource-check-system' -Server $Server -ErrorAction Stop)
        if ($views.Count -ne 1) { throw [InvalidOperationException]::new('Resource-check view is missing or ambiguous.') }
        $reference = [VMware.Vim.ManagedObjectReference]::new()
        $reference.Type = 'ClusterComputeResource'; $reference.Value = $Cluster.Id -replace '^ClusterComputeResource-', ''
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $candidates = @($devices | Where-Object { [Int]$_.DiskFormatVersion -lt $row.ConversionTargetFormat } | Sort-Object HostId,Device -Unique)
        $seenUuids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($candidate in $candidates) {
            if ($candidate.ResourceUuid -and -not $seenUuids.Add($candidate.ResourceUuid)) { throw [InvalidOperationException]::new('Duplicate native vSAN UUIDs make evacuation targets ambiguous.') }
        }
        for ($index = 0; $index -lt $candidates.Count; $index++) {
            if ($index -ge 16 -or $timer.Elapsed.TotalSeconds -ge 30) { throw [TimeoutException]::new('Capacity simulation budget reached; remaining scenarios are unknown.') }
            $deviceRow = $candidates[$index]
            if (-not $deviceRow.ResourceUuid) { throw [InvalidOperationException]::new('Native vSAN device UUID is missing; evacuation cannot be simulated from a canonical disk name.') }
            $result = Invoke-VcfUpgradePrecheckVsanFormatResourceCheck -View $views[0] -ClusterReference $reference -Device $deviceRow.ResourceUuid
            $capacityRow = Get-VcfUpgradePrecheckVsanFormatCapacityRow -DeviceRow $deviceRow -Result $result -MinimumMiBPerSecond $MinimumMiBPerSecond -MaximumMiBPerSecond $MaximumMiBPerSecond
            $outputRows.Add($capacityRow)
            if ($capacityRow.Status -ne 'Pass') { throw [InvalidOperationException]::new('Evacuation simulation reported a warning, failure or unknown status; remaining scenarios were stopped.') }
        }
        if ($candidates.Count -eq 0) { throw [InvalidOperationException]::new('Data movement is required but no format-only evacuation targets could be identified; assess feature or object changes separately.') }
        $row.CapacityStatus = 'Independent scenarios only'
    } catch { $row.Status = 'Warning'; $row.CapacityStatus = 'Incomplete'; $row.Detail = $_.Exception.Message; $row.Recommendation = 'Resolve missing capacity evidence or native simulation failures and rerun. Do not interpret completed independent scenarios as approval for the entire rolling transition.' }
    return $outputRows.ToArray()
}
function Resolve-VcfUpgradePrecheckVsanFormatTarget {
    <#
        .SYNOPSIS
        Resolves an ESX target and its documented format compatibility ceiling.
        .DESCRIPTION
        VCF 5 destinations use the owning manager BOM. Modern destination families use the shared shipped ESX release resolver. Every 9.1.x build shares one format ceiling and is reported as 9.1.x. Unknown releases retain Fail metadata without discarding current failures.
        .PARAMETER Context
        Current environment and manager connection.
        .PARAMETER Destination
        Shared destination release or latest.
        .OUTPUTS
        [PSCustomObject] Resolved release, maximum format and evidence source.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVsanFormatTarget -Context $context -Destination '9.1.1'
        .NOTES
        KB327034 defines cumulative compatibility; the ceiling is not a pre-upgrade minimum. KB381160 confirms OSA/ESA release format correspondence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Destination
    )

    $target = [PSCustomObject]@{Requested=$Destination;Release='';Label='';Maximum=0;Status='Fail';Detail='Target ESX release has no verified disk-format mapping.'}
    try {
        $release = $Destination
        if ($Destination -match '^5\.') {
            $release = Resolve-VcfUpgradePrecheckManagerComponentRelease -Component ESX -Context $Context -Destination $Destination
        } elseif ($Destination -eq 'latest' -or $Destination -match '^\d+\.\d+\.\d+$') {
            $release = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component ESX -Family $Destination
        }
        if ([String]::IsNullOrWhiteSpace($release)) { return $target }
        $target.Release = $release
        $target.Label = $release
        $normalized = $release -replace '(?:-\d{6,10}|\.\d{6,10})$', ''
        $known = @{
            '9.0.0.0'=21; '9.0.0.0100'=22; '9.0.1.0'=22; '9.0.2.0'=22; '9.0.2.0100'=22
        }
        if ($normalized -match '^9\.1\.') { $target.Maximum = 23; $target.Label = '9.1.x' }
        elseif ($known.ContainsKey($normalized)) { $target.Maximum = $known[$normalized] }
        elseif ($normalized -match '^8\.0(?:U(?<update>[123])[a-z]?|\.(?<update>[0-3])(?:\.\d{1,5})?)$') { $target.Maximum = 17 + [Int]$Matches.update }
        if ($target.Maximum -gt 0) {
            $target.Status = 'Pass'
            $target.Detail = 'Documented cumulative format compatibility ceiling; this does not certify the complete host upgrade path or require immediate format conversion.'
        }
    } catch { $target.Detail = 'Target release metadata could not be resolved from its owning BOM or shipped ESX release catalog.' }
    return $target
}
function New-VcfUpgradePrecheckVsanFormatRow {
    <#
        .SYNOPSIS
        Projects disk-format evidence into scalar report columns.
        .DESCRIPTION
        Every row has the same columns so errors and target evidence remain visible in reports.
        .PARAMETER Cluster
        Owning cluster identity.
        .PARAMETER Device
        Disk group UUID or ESA canonical disk name.
        .PARAMETER Format
        Reported disk format.
        .PARAMETER Scope
        Evidence scope.
        .PARAMETER Target
        Resolved target metadata.
        .PARAMETER Verdict
        Independent evidence verdict.
        .PARAMETER VMHost
        Optional owning host.
        .OUTPUTS
        [PSCustomObject] Scalar report row.
        .EXAMPLE
        New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope OSA -Target $target -Verdict $verdict
        .NOTES
        No raw SDK objects are serialized in Rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter()] [String]$Device = '',
        [Parameter()] [AllowNull()] [Object]$Format,
        [Parameter(Mandatory = $true)] [String]$Scope,
        [Parameter(Mandatory = $true)] [PSObject]$Target,
        [Parameter(Mandatory = $true)] [PSObject]$Verdict,
        [Parameter()] [AllowNull()] [PSObject]$VMHost
    )

    $row = [PSCustomObject]@{
        ClusterName=[String]$Cluster.Name;ClusterId=[String]$Cluster.Id;HostName=[String]$VMHost.Name;HostId=[String]$VMHost.Id
        Architecture=$Scope;Device=$Device;DiskGroupUuid='';DiskFormatVersion=[String]$Format
        InstalledMaximumFormat=[String]$Verdict.CurrentMaximum;UpdateSupported=$Verdict.UpdateSupported
        RequestedDestination=[String]$Target.Requested;TargetEsxRelease=[String]$Target.Label;TargetMaximumFormat=$Target.Maximum
        InstalledCompatibility=[String]$Verdict.InstalledCompatibility;TargetCompatibility=[String]$Verdict.TargetCompatibility;BelowMinimumVersion=[String]$Verdict.BelowMinimumVersion
        Status=[String]$Verdict.Status;Detail=[String]$Verdict.Detail
        ResourceUuid='';UpgradeTiming='Unknown';UpgradeRequirement='Unknown';Recommendation='';Impact='Unknown'
        EvidenceScope='Unknown';ObservedAt='Unknown';ConversionTargetFormat='Unknown';ConversionReadiness='Unknown'
        ConversionIssues='';DataMovementRequired='Unknown';ExistingResyncBytes='Unknown';ExistingResyncETASeconds='Unknown'
        CapacityStatus='Unknown';CapacityObservedAt='Unknown';PredictedMovementBytes='Unknown';AdditionalRequiredCapacityBytes='Unknown'
        PostOperationCapacityBytes='Unknown';PostOperationUsedBytes='Unknown';PostOperationFreeBytes='Unknown';PostOperationUsedPercent='Unknown'
        InaccessibleObjects='Unknown';NoncompliantObjects='Unknown';CapacityMessages=''
        MovementSecondsMinimum='Unknown';MovementSecondsMaximum='Unknown';TotalConversionSeconds='Unknown'
        ThroughputMinimumMiBPerSecond='Unknown';ThroughputMaximumMiBPerSecond='Unknown'
    }
    if ($Scope -in @('OSA','ESA')) {
        $plan = Get-VcfUpgradePrecheckVsanFormatPlan -Row $row
        foreach ($property in $plan.PSObject.Properties) { $row.($property.Name) = $property.Value }
    }
    return $row
}
function Get-VcfUpgradePrecheckVsanFormatVerdict {
    <#
        .SYNOPSIS
        Compares a reported format with architecture, installed and selected-target evidence.
        .DESCRIPTION
        Keeps the established OSA floor independent of the target ceiling. Unknown numeric formats below the ceiling are not assumed supported.
        .PARAMETER Architecture
        Explicit OSA or ESA topology.
        .PARAMETER CurrentMaximum
        Installed cluster's native supported format.
        .PARAMETER Format
        Reported format value.
        .PARAMETER Target
        Verified selected-target metadata.
        .OUTPUTS
        [PSCustomObject] Format verdict.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatVerdict -Architecture ESA -CurrentMaximum 21 -Format 21 -Target $target
        .NOTES
        ESA formats are checked as storage-pool formats; the OSA floor does not apply.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('OSA','ESA')] [String]$Architecture,
        [Parameter()] [AllowNull()] [Object]$CurrentMaximum,
        [Parameter()] [AllowNull()] [Object]$Format,
        [Parameter(Mandatory = $true)] [PSObject]$Target
    )

    $row = [PSCustomObject]@{Status='Fail';Detail='Disk format or current/target compatibility evidence is unknown.';CurrentMaximum=$CurrentMaximum;InstalledCompatibility='Unknown';TargetCompatibility='Unknown';BelowMinimumVersion='Unknown'}
    $version = 0
    $current = 0
    if (-not [Int]::TryParse([String]$Format,[Ref]$version) -or $version -le 0) { return $row }
    if ($Architecture -eq 'OSA' -and $version -lt 3) {
        $row.Status='Fail';$row.BelowMinimumVersion='Warn';$row.Detail='On-disk format is below the minimum supported version (v3) in the existing OSA policy.'
        return $row
    }
    $knownFormats = @(3,5,6,7,10,11,13,14,15,17,18,19,20,21,22,23)
    if ($Architecture -eq 'ESA' -and $version -lt 17) { $row.Detail='ESA storage-pool format predates the documented ESA release formats; evidence cannot be interpreted as OSA.';return $row }
    $currentKnown = [Int]::TryParse([String]$CurrentMaximum,[Ref]$current) -and $current -in $knownFormats
    if ($Target.Status -eq 'Pass') {
        if ($version -gt $Target.Maximum) { $row.TargetCompatibility='Unsupported' }
        elseif ($version -in $knownFormats) { $row.TargetCompatibility='Supported' }
    }
    if ($currentKnown) {
        if ($version -gt $current) { $row.InstalledCompatibility='Unsupported' }
        elseif ($version -in $knownFormats) { $row.InstalledCompatibility='Supported' }
    }
    if ($row.TargetCompatibility -eq 'Unsupported' -or $row.InstalledCompatibility -eq 'Unsupported') {
        $row.Status='Fail';$row.Detail='Reported disk format exceeds the installed-cluster or selected-target compatibility ceiling.'
        return $row
    }
    if ($version -notin $knownFormats -or -not $currentKnown -or $Target.Status -ne 'Pass') { return $row }
    $row.Status='Pass';$row.BelowMinimumVersion='Pass';$row.TargetCompatibility='Supported'
    $row.Detail='Reported format is supported by the installed cluster and the selected-target format matrix. A higher target format is a post-host-upgrade consideration, not a pre-upgrade minimum.'
    return $row
}
function Get-VcfUpgradePrecheckVsanFormatHostRow {
    <#
        .SYNOPSIS
        Collects one host's OSA or ESA disk-format evidence in the shared worker pool.
        .DESCRIPTION
        OSA uses the bulk inventory snapshot; ESA uses explicitly scoped read-only Get-VsanStoragePoolDisk. Empty host inventory is retained and checked at cluster scope.
        .PARAMETER CollectionState
        Shared failure flag preventing new disk reads after an incomplete collection.
        .PARAMETER Context
        Optional run context retaining earlier host reachability failures.
        .PARAMETER Server
        Owning vCenter.
        .PARAMETER Target
        Resolved target evidence.
        .PARAMETER WorkItem
        Indexed host, architecture, native maximum and OSA groups.
        .OUTPUTS
        [PSCustomObject] Indexed scalar rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatHostRow -Server 'vc.example.com' -Target $target -WorkItem $item
        .NOTES
        Exported for shared isolated host worker dispatch; no conversion method is invoked.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Hashtable]$CollectionState,
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$Target,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $hostObject = $WorkItem.VMHost
    $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost $hostObject
    if ($unavailableReason) {
        $row = New-VcfUpgradePrecheckVsanFormatRow -Cluster $WorkItem.Cluster -VMHost $hostObject -Scope Inventory -Target $Target -Verdict @{Status='Skipped';Detail=$unavailableReason}
        return [PSCustomObject]@{Index=$WorkItem.Index;Rows=@($row)}
    }
    try {
        if ($CollectionState -and $CollectionState.Failed) { throw [IO.InvalidDataException]::new('Earlier host disk collection failed; this host remains unassessed.') }
        if ([String]$hostObject.ConnectionState -ine 'Connected') { throw [InvalidOperationException]::new('Host is not connected.') }
        $devices = @($WorkItem.DiskGroups)
        if ($WorkItem.Architecture -eq 'ESA') { $devices = @(Get-VsanStoragePoolDisk -VMHost $hostObject -Server $Server -ErrorAction Stop) }
        $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($device in $devices) {
            $id = [String]$device.Uuid
            $owner = [String]$device.VMHost.Id
            if ($WorkItem.Architecture -eq 'ESA') { $id=[String]$device.DiskCanonicalName;$owner=[String]$device.Host.Id }
            $verdict = [PSCustomObject]@{Status='Fail';Detail='Disk identity or owning host is missing, duplicated or inconsistent.'}
            if ($id -and $seen.Add($id) -and $owner -ceq $hostObject.Id) {
                $verdict = Get-VcfUpgradePrecheckVsanFormatVerdict -Architecture $WorkItem.Architecture -Format $device.DiskFormatVersion -CurrentMaximum $WorkItem.CurrentMaximum -Target $Target
            }
            if ($CollectionState -and (-not $id -or $owner -cne $hostObject.Id)) { $CollectionState.Failed=$true }
            $row = New-VcfUpgradePrecheckVsanFormatRow -Cluster $WorkItem.Cluster -VMHost $hostObject -Scope $WorkItem.Architecture -Device $id -Format $device.DiskFormatVersion -Target $Target -Verdict $verdict
            if ($WorkItem.Architecture -eq 'OSA') { $row.DiskGroupUuid = $id; $row.ResourceUuid = $id }
            else { $row.ResourceUuid = [String]$device.ScsiLun.ExtensionData.VsanDiskInfo.VsanUuid }
            $rows.Add($row)
        }
        if ($devices.Count -eq 0) {
            $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $WorkItem.Cluster -VMHost $hostObject -Scope Inventory -Target $Target -Verdict @{Status='Skipped';Detail='No claimed disk groups or storage-pool disks returned for this host; cluster coverage is evaluated separately.'}))
        }
    } catch {
        $detail = 'Host disk-format inventory could not be read or verified.'
        if ($CollectionState) { $CollectionState.Failed = $true }
        Write-LogMessage -Type DEBUG -Message "[$Server] Host '$($hostObject.Name)' disk-format collection failed: $($_.Exception.Message)"
        $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $WorkItem.Cluster -VMHost $hostObject -Scope Inventory -Target $Target -Verdict @{Status='Fail';Detail=$detail}))
    }
    return [PSCustomObject]@{Index=$WorkItem.Index;Rows=$rows.ToArray()}
}
function Get-VcfUpgradePrecheckVsanFormatNativeRow {
    <#
        .SYNOPSIS
        Reports the cluster disk-format update status and issues returned by vCenter.
        .PARAMETER Cluster
        Cluster that owns the disk-format update status.
        .PARAMETER Compatibility
        Disk-format compatibility evidence returned by vCenter, when available.
        .PARAMETER Target
        Resolved ESX target for the report row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Cluster,
        [Parameter(Mandatory)] [AllowNull()] [PSObject]$Compatibility,
        [Parameter(Mandatory)] [PSObject]$Target
    )

    $issues = @($Compatibility.IssuesInUpdate | Where-Object { $null -ne $_ -and -not [String]::IsNullOrWhiteSpace([String]$_) })
    $updateSupported = $Compatibility.IsUpdateSupported
    $nativeStatus = 'Fail'
    if ($updateSupported -isnot [Bool]) {
        $nativeDetail = 'vCenter did not return a valid disk-format update support status for this cluster.'
    } elseif (-not $updateSupported) {
        $nativeDetail = 'vCenter reports that this cluster does not support a disk-format update.'
        if ($issues.Count -eq 0) { $nativeDetail += ' vCenter provided no reason.' }
    } elseif ($issues.Count -gt 0) {
        $nativeDetail = 'vCenter reports issues with the cluster disk-format update.'
    } else {
        $nativeStatus = 'Pass'
        $nativeDetail = 'vCenter reports that this cluster supports a disk-format update.'
    }
    if ($issues.Count -gt 0) { $nativeDetail += " Reported issues ($($issues -join ', '))." }
    $nativeRow = New-VcfUpgradePrecheckVsanFormatRow -Cluster $Cluster -Scope Native -Target $Target -Verdict @{
        Status = $nativeStatus; Detail = $nativeDetail; CurrentMaximum = $Compatibility.SupportedVsanDiskFormatVersion; UpdateSupported = $updateSupported
    }
    if ($nativeStatus -eq 'Fail') {
        $nativeRow.Recommendation = 'Review vSAN health and disk-format update status for this cluster in vCenter, then rerun this check.'
    }
    return $nativeRow
}
function Get-VcfUpgradePrecheckVsanFormatOutcome {
    <#
        .SYNOPSIS
        Assesses complete cluster topology and bounded per-host disk-format evidence.
        .DESCRIPTION
        Uses exact endpoint-scoped IDs for all joins, explicit architecture states and independent native/target findings. Known failures retain precedence with all rows preserved.
        .PARAMETER Context
        Current environment context.
        .PARAMETER Destination
        Shared destination release.
        .PARAMETER PlanningResyncMaximumMiBPerSecond
        Optional optimistic sustained movement throughput in MiB/s; supply both bounds.
        .PARAMETER PlanningResyncMinimumMiBPerSecond
        Optional conservative sustained movement throughput in MiB/s; zero leaves time unknown.
        .PARAMETER MaxConcurrentHosts
        Maximum simultaneous host disk reads through the shared worker dispatcher.
        .PARAMETER Server
        Selected owning vCenter.
        .OUTPUTS
        [PSCustomObject] Per-vCenter verdict and scalar evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFormatOutcome -Context $context -Destination '9.1.1' -MaxConcurrentHosts 10 -Server 'vc.example.com'
        .NOTES
        Disk format support alone does not certify host upgrade feasibility, HCL, policy placement or package compatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$PlanningResyncMaximumMiBPerSecond = 0,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$PlanningResyncMinimumMiBPerSecond = 0,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $target = Resolve-VcfUpgradePrecheckVsanFormatTarget -Context $Context -Destination $Destination
    $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $Server)
    $configs = @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server)
    $rows = [System.Collections.Generic.List[Object]]::new()
    $items = [System.Collections.Generic.List[Object]]::new()
    $hosts = @()
    $groups = @()
    if (@($configs | Where-Object { $_.VsanEnabled -is [Bool] -and $_.VsanEnabled }).Count) {
        try { $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -IncludeWitness -Server $Server) }
        catch { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster ([PSCustomObject]@{Name=$Server;Id=''}) -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Host inventory could not be collected.'})) }
        if (@($configs | Where-Object { $_.VsanEnabled -is [Bool] -and $_.VsanEnabled -and $_.VsanEsaEnabled -is [Bool] -and -not $_.VsanEsaEnabled }).Count) {
            try { $groups = @(Get-VcfUpgradePrecheckVsanDiskGroupInventory -Server $Server) }
            catch {
                if ($_.Exception.Data.Contains('VsanDiskGroups')) { $groups = @($_.Exception.Data['VsanDiskGroups']) }
                $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster ([PSCustomObject]@{Name=$Server;Id=''}) -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='OSA disk-group inventory could not be collected; other cluster findings are retained.'}))
            }
        }
    }
    foreach ($cluster in $clusters) {
        $matchedConfigs = @($configs | Where-Object { $_.Cluster.Id -ceq $cluster.Id })
        $errorDetail = 'Cluster/configuration identity is missing, duplicated or ambiguous.'
        if ([String]$cluster.Id -match '^ClusterComputeResource-.+$' -and @($clusters | Where-Object Id -CEQ $cluster.Id).Count -eq 1 -and $matchedConfigs.Count -eq 1) {
            $config = $matchedConfigs[0]
            if ($config.VsanEnabled -is [Bool] -and -not $config.VsanEnabled -and $config.VsanEsaEnabled -is [Bool] -and $config.VsanEsaEnabled) {
                $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope Topology -Target $target -Verdict @{Status='Fail';Detail='Disabled vSAN state conflicts with ESA enablement.'}))
                continue
            }
            if ($config.VsanEnabled -is [Bool] -and -not $config.VsanEnabled) {
                $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope Topology -Target $target -Verdict @{Status='Skipped';Detail='Cluster explicitly reports vSAN disabled.'}))
                continue
            }
            $errorDetail = 'vSAN enablement or OSA/ESA architecture is not an explicit Boolean.'
            if ($config.VsanEnabled -is [Bool] -and $config.VsanEsaEnabled -is [Bool]) {
                $architecture = 'OSA'
                if ($config.VsanEsaEnabled) { $architecture = 'ESA' }
                $compatibility = $config.DiskFormatCompatibility
                $rows.Add((Get-VcfUpgradePrecheckVsanFormatNativeRow -Cluster $cluster -Compatibility $compatibility -Target $target))
                if ($target.Status -ne 'Pass') { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope Target -Target $target -Verdict $target)) }
                $members = @($hosts | Where-Object { $_.Parent.Id -ceq $cluster.Id })
                foreach ($member in $members) {
                    if ([String]$member.Id -notmatch '^HostSystem-.+$' -or @($hosts | Where-Object Id -CEQ $member.Id).Count -ne 1) {
                        $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -VMHost $member -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Host identity is invalid or duplicated.'}))
                        continue
                    }
                    $items.Add([PSCustomObject]@{Index=$items.Count;Cluster=$cluster;VMHost=$member;Architecture=$architecture;CurrentMaximum=$compatibility.SupportedVsanDiskFormatVersion;DiskGroups=@($groups | Where-Object { $_.VMHost.Id -ceq $member.Id -and $_.VMHost.Parent.Id -ceq $cluster.Id })})
                }
                if ($members.Count -eq 0 -or @($members | Where-Object { -not $_.Id }).Count) { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Data-host membership evidence is empty or incomplete.'})) }
                continue
            }
        }
        $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $cluster -Scope Topology -Target $target -Verdict @{Status='Fail';Detail=$errorDetail}))
    }
    foreach ($config in $configs) {
        if (-not $config.Cluster.Id -or @($clusters | Where-Object Id -CEQ $config.Cluster.Id).Count -ne 1) { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster ([PSCustomObject]@{Name=[String]$config.Cluster.Name;Id=[String]$config.Cluster.Id}) -Scope Topology -Target $target -Verdict @{Status='Fail';Detail='Configuration has no unique owning cluster.'})) }
    }
    $unboundGroups = @($groups | Where-Object {
        $groupOwner = $_.VMHost
        $owners = @($hosts | Where-Object Id -CEQ $groupOwner.Id)
        -not $groupOwner.Id -or -not $groupOwner.Parent.Id -or $owners.Count -ne 1 -or $owners[0].Parent.Id -cne $groupOwner.Parent.Id
    })
    $duplicateGroups = @($groups | Group-Object Uuid | Where-Object Count -GT 1)
    if (@($hosts | Where-Object { -not $_.Id -or -not $_.Parent.Id }).Count -or $unboundGroups.Count -or $duplicateGroups.Count) { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster ([PSCustomObject]@{Name=$Server;Id=''}) -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Unattributed or duplicate host/disk-group evidence leaves inventory coverage incomplete.'})) }
    $results = @(foreach ($item in $items) {
        if ($item.Architecture -ne 'ESA' -or $item.VMHost.ConnectionState -ne 'Connected') {
            Get-VcfUpgradePrecheckVsanFormatHostRow -Context $Context -Server $Server -Target $target -WorkItem $item
        }
    })
    $remoteItems = @($items | Where-Object { $_.Architecture -eq 'ESA' -and $_.VMHost.ConnectionState -eq 'Connected' })
    if ($remoteItems.Count -gt 0) {
        $collectionState = [Hashtable]::Synchronized(@{Failed=$false})
        try {
            $results += @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $Server -WorkItem $remoteItems `
                -CommandName Get-VcfUpgradePrecheckVsanFormatHostRow -CommandParameters @{CollectionState=$collectionState;Context=$Context;Server=$Server;Target=$target} -MaxConcurrentHosts $MaxConcurrentHosts)
        } catch {
            $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster ([PSCustomObject]@{Name=$Server;Id=''}) -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Host worker collection did not complete.'}))
        }
    }
    foreach ($item in $items) {
        $itemResults = @($results | Where-Object Index -EQ $item.Index)
        if ($itemResults.Count -eq 1 -and @($itemResults[0].Rows).Count -gt 0) { foreach ($row in $itemResults[0].Rows) { $rows.Add($row) } }
        else { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $item.Cluster -VMHost $item.VMHost -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Host worker evidence is missing, duplicated or empty.'})) }
    }
    foreach ($config in @($configs | Where-Object { $_.VsanEnabled -is [Bool] -and $_.VsanEnabled })) {
        $clusterRows = @($rows | Where-Object ClusterId -CEQ $config.Cluster.Id)
        if (@($clusterRows | Where-Object Architecture -In @('OSA','ESA')).Count -eq 0 -and 'Fail' -notin $clusterRows.Status) { $rows.Add((New-VcfUpgradePrecheckVsanFormatRow -Cluster $config.Cluster -Scope Inventory -Target $target -Verdict @{Status='Fail';Detail='Enabled vSAN cluster has no readable disk-format inventory.'})) }
    }
    foreach ($cluster in $clusters) {
        if (@($clusters | Where-Object Id -CEQ $cluster.Id).Count -ne 1) { continue }
        $clusterRows = @($rows | Where-Object ClusterId -CEQ $cluster.Id)
        $planning = @(Get-VcfUpgradePrecheckVsanFormatPlanningRow -Cluster $cluster -Rows $clusterRows -Target $target -Server $Server -MinimumMiBPerSecond $PlanningResyncMinimumMiBPerSecond -MaximumMiBPerSecond $PlanningResyncMaximumMiBPerSecond)
        foreach ($planRow in $planning) { $rows.Add($planRow) }
    }
    $status = 'Skipped'
    $states = @($rows | ForEach-Object Status)
    if ('Fail' -in $states) { $status='Fail' } elseif ('Warning' -in $states) { $status='Warning' } elseif ('Pass' -in $states) { $status='Pass' }
    $outcome = [PSCustomObject]@{Status=$status;Rows=@($rows | Sort-Object ClusterName,ClusterId,HostName,Architecture,Device);Detail="OSA/ESA current format evidence and selected ESX target $($target.Label) assessed; see upgrade timing, recommendations and independent conversion planning evidence. Capacity scenarios describe current placement; movement time requires supplied sustained throughput. Total conversion time is unknown. This is not full upgrade certification."}
    if ($status -eq 'Skipped') { $outcome | Add-Member -NotePropertyName SkipReasonTag -NotePropertyValue 'no vSAN cluster' }
    return $outcome
}
function Test-VcfVsanDiskformatVersionCheck {
    <#
        .SYNOPSIS
        Checks OSA and ESA disk formats against installed and selected-target support.
        .DESCRIPTION
        Uses exact inventory IDs, explicit topology and bounded bulk disk reads. Preserves native current-update findings independently of the selected release's compatibility ceiling, with unknown evidence reported as Fail.
        .PARAMETER Context
        Current run context and selected domains.
        .PARAMETER DisplayName
        Optional display name override.
        .PARAMETER PlanningResyncMaximumMiBPerSecond
        Optional optimistic sustained movement throughput in MiB/s; supply both bounds.
        .PARAMETER PlanningResyncMinimumMiBPerSecond
        Optional conservative sustained movement throughput in MiB/s; zero leaves time unknown.
        .PARAMETER MaxConcurrentHosts
        Maximum simultaneous host disk reads, default 10 and range 1–50.
        .PARAMETER VcfDestinationRelease
        Shared destination selection; defaults to latest shipped ESX release. VCF5 destinations resolve the manager's ESX BOM.
        .OUTPUTS
        [PSObject[]] Per-vCenter results with scalar evidence.
        .EXAMPLE
        Test-VcfVsanDiskformatVersionCheck -Context $context -VcfDestinationRelease '9.1.1'
        .NOTES
        Runs native conversion prechecks and bounded evacuation simulations. No disk conversion, host upgrade, object upgrade or storage mutation is performed.
        Capacity scenarios are independent; they do not certify the complete rolling sequence.
        API references: https://developer.broadcom.com/xapis/vsan-management-api/latest/vim.VsanUpgradeSystemEx.html
        https://developer.broadcom.com/xapis/vsan-management-api/latest/vim.vsan.VsanResourceCheckSystem.html
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$PlanningResyncMaximumMiBPerSecond = 0,
        [Parameter()] [ValidateRange(0,1000000)] [Double]$PlanningResyncMinimumMiBPerSecond = 0,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    if (($PlanningResyncMinimumMiBPerSecond -eq 0) -ne ($PlanningResyncMaximumMiBPerSecond -eq 0) -or $PlanningResyncMaximumMiBPerSecond -lt $PlanningResyncMinimumMiBPerSecond) { throw [ArgumentException]::new('Supply both planning throughput bounds, with maximum greater than or equal to minimum.') }

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_diskformat_version_check' -Area vSAN -DisplayName $DisplayName -Body {
        Param ($Context,$VCenterFqdn)
        Get-VcfUpgradePrecheckVsanFormatOutcome -Context $Context -Destination $VcfDestinationRelease -MaxConcurrentHosts $MaxConcurrentHosts -PlanningResyncMinimumMiBPerSecond $PlanningResyncMinimumMiBPerSecond -PlanningResyncMaximumMiBPerSecond $PlanningResyncMaximumMiBPerSecond -Server $VCenterFqdn
    }
}
