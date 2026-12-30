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
function Test-VcfSddcManagerDiskSpace {

    <#
        .SYNOPSIS
        Reports disk space usage on the SDDC Manager appliance.

        .DESCRIPTION
        Queries filesystem utilization (`df -h`) on the SDDC Manager appliance via
        Invoke-VcfApplianceCommand using vCenter guest operations and the SDDC Manager root credential.

        Parses the output using ConvertFrom-VcfUpgradePrecheckDfOutput and populates a structured Rows table
        detailing filesystem usage (Filesystem, Size, Used, Available, UsedPercent, MountedOn).

        Status reflects SDDC Manager upgrade precheck free-space thresholds. Command failures report Error.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_check_the_space'

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        $rootCredential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]

        $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenterFqdn -Fqdn $Context.SddcManagerFqdn -Context $Context -Credential $rootCredential `
            -ScriptText 'df -h'

        if (-not $commandResult.Success) {
            return New-VcfUpgradePrecheckApplianceCommandFailureResult -CommandResult $commandResult -CheckId $checkId `
                -TargetComponent $vmName -StartedAt $startedAt
        }

        $rows = @(ConvertFrom-VcfUpgradePrecheckDfOutput -ScriptOutput $commandResult.ScriptOutput)
        if (@($rows | Where-Object { $_.MountedOn -eq '/' }).Count -ne 1) {
            throw [System.InvalidOperationException]::new('SDDC Manager root filesystem was not reported.')
        }
        foreach ($row in $rows) {
            $freeGb = ConvertTo-VcfSddcManagerFreeGb -Available $row.Available
            $row | Add-Member -NotePropertyName 'Free (GB)' -NotePropertyValue ([Math]::Round($freeGb, 2))
            $row | Add-Member -NotePropertyName State -NotePropertyValue (Get-VcfSddcManagerDiskSpaceStatus `
                -MountPath $row.MountedOn -FreeGb $freeGb)
        }
        $states = @($rows | ForEach-Object { $_.State })
        $status = if ('Fail' -in $states) { 'Fail' } elseif ('Warning' -in $states) { 'Warning' } else { 'Pass' }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $vmName -Detail 'Compared reported filesystem free space with SDDC Manager upgrade precheck thresholds.' `
            -Rows $rows `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
}
function ConvertTo-VcfSddcManagerFreeGb {
    <#
        .SYNOPSIS
        Converts a df -h available-space value to GB.
        .DESCRIPTION
        Interprets K, M, G, T, P, and E as binary multiples from df -h.
        .PARAMETER Available
        Available-space text from df -h.
        .OUTPUTS
        [Double] Available space in GB.
        .EXAMPLE
        ConvertTo-VcfSddcManagerFreeGb -Available '512M'
    #>

    [CmdletBinding()]
    [OutputType([Double])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Available
    )

    if ($Available -notmatch '^(?<number>\d+(?:\.\d+)?)(?<unit>[KMGTPE]?)$') {
        throw [System.FormatException]::new('SDDC Manager reported an invalid available-space value.')
    }
    $amount = [Double]::Parse($Matches.number, [Globalization.CultureInfo]::InvariantCulture)
    $exponent = switch ($Matches.unit) {
        'K' { -2 }
        'M' { -1 }
        'G' { 0 }
        'T' { 1 }
        'P' { 2 }
        'E' { 3 }
        default { -3 }
    }
    return $amount * [Math]::Pow(1024, $exponent)
}
function Get-VcfSddcManagerDiskSpaceStatus {
    <#
        .SYNOPSIS
        Classifies one SDDC Manager filesystem's free space.
        .DESCRIPTION
        Applies SDDC Manager assessment free-space thresholds to monitored filesystems.
        Free space at or below the lower limit fails; above it and below green warns;
        at or above green passes.
        .PARAMETER FreeGb
        Free space in GiB.
        .PARAMETER MountPath
        Guest filesystem mount path.
        .OUTPUTS
        [String] Pass, Warning, or Fail.
        .EXAMPLE
        Get-VcfSddcManagerDiskSpaceStatus -MountPath '/' -FreeGb 5
        .NOTES
        Matches the VCF 5.2.5 and 9.0.2 assessment expressions, including NFS.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Double]::MaxValue)] [Double]$FreeGb,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$MountPath
    )

    $limits = @{
        '/' = @(3, 6)
        '/data' = @(1, 2)
        '/var/log/vmware' = @(10, 20)
        '/opt/vmware/vcf' = @(10, 20)
        '/nfs/vmware/vcf/nfs-mount' = @(50, 110)
    }
    if (-not $limits.ContainsKey($MountPath)) { return 'Pass' }
    if ($FreeGb -le $limits[$MountPath][0]) { return 'Fail' }
    if ($FreeGb -lt $limits[$MountPath][1]) { return 'Warning' }
    return 'Pass'
}
function Get-VcfSddcManagerOpsVmResource {
    <#
        .SYNOPSIS
        Finds Operations resources by VM name.
        .DESCRIPTION
        Wraps the generated SDK command for a mockable API boundary.
        .PARAMETER Connection
        Connected VCF Operations SDK server.
        .PARAMETER Name
        VM name to query.
        .OUTPUTS
        [PSObject] Operations resource collection.
        .EXAMPLE
        Get-VcfSddcManagerOpsVmResource -Connection $connection -Name 'sddc01'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    return Invoke-VcfOpsGetResources -Server $Connection -Name $Name -Page 0 -PageSize 100 -ErrorAction Stop
}
function Get-VcfSddcManagerOpsVmStat {
    <#
        .SYNOPSIS
        Reads current Operations stats for one VM.
        .DESCRIPTION
        Wraps the generated SDK command for a mockable API boundary.
        .PARAMETER Connection
        Connected VCF Operations SDK server.
        .PARAMETER ResourceId
        VM resource identifier.
        .OUTPUTS
        [PSObject] Operations latest stats collection.
        .EXAMPLE
        Get-VcfSddcManagerOpsVmStat -Connection $connection -ResourceId ([Guid]'d6b5451a-c0d1-40d6-af86-c9fedfd62970')
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [Guid]$ResourceId
    )

    return Invoke-VcfOpsGetLatestStatsOfResources -Server $Connection -ResourceId @($ResourceId) -CurrentOnly $true -ErrorAction Stop
}
function Get-VcfSddcManagerAltRootAssessment {
    <#
        .SYNOPSIS
        Compares used space on / with the total capacity of /storage/alt_root.
        .DESCRIPTION
        Reuses one Operations latest-stats response. Requires one unrounded sample per metric,
        identical timestamps, and evidence no older than 15 minutes or over 60 seconds in the future.
        Equality passes, matching the pinned VCF 9.0.2 provider. No files are copied.
        .PARAMETER Now
        Observation time in UTC, used to validate sample freshness.
        .PARAMETER Stats
        Latest Operations stats for one uniquely resolved SDDC Manager VM.
        .OUTPUTS
        [PSCustomObject] State, Detail, UsedGb, and CapacityGb for the alt-root fit finding.
        .EXAMPLE
        Get-VcfSddcManagerAltRootAssessment -Now ([DateTime]::UtcNow) -Stats $stats
        .NOTES
        Both capacity and usage metrics use the same Operations GB unit; comparison precedes display rounding.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Stats
    )

    try {
        $requiredKeys = @('guestfilesystem:/|capacity', 'guestfilesystem:/|usage', 'guestfilesystem:/storage/alt_root|capacity')
        $allStats = @($Stats.Values | ForEach-Object { $_.StatList.Stat })
        $measurements = @{}
        $timestamps = [System.Collections.Generic.List[Int64]]::new()
        foreach ($key in $requiredKeys) {
            $keyStats = @($allStats | Where-Object { $_.StatKey.Key -eq $key })
            if ($keyStats.Count -ne 1 -or @($keyStats[0].Data).Count -ne 1 -or
                $null -eq $keyStats[0].Data[0] -or @($keyStats[0].Timestamps).Count -ne 1 -or $null -eq $keyStats[0].Timestamps[0]) {
                throw [System.InvalidOperationException]::new("Missing, duplicate, or ambiguous sample for $key.")
            }
            $number = 0D
            if (-not [Decimal]::TryParse([String]$keyStats[0].Data[0], [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [Ref]$number) -or $number -lt 0) {
                throw [System.InvalidOperationException]::new("Invalid value for $key.")
            }
            $timestamp = 0L
            if (-not [Int64]::TryParse([String]$keyStats[0].Timestamps[0], [Ref]$timestamp) -or $timestamp -le 0) {
                throw [System.InvalidOperationException]::new('Invalid sample timestamp.')
            }
            $measurements[$key] = $number
            $timestamps.Add($timestamp)
        }
        if (@($timestamps | Select-Object -Unique).Count -ne 1) {
            throw [System.InvalidOperationException]::new('the / and /storage/alt_root samples do not share an observation timestamp.')
        }
        $sampleTime = [DateTimeOffset]::FromUnixTimeMilliseconds($timestamps[0]).UtcDateTime
        $age = ($Now.ToUniversalTime() - $sampleTime).TotalSeconds
        if ($age -gt 900 -or $age -lt -60) {
            throw [System.InvalidOperationException]::new('the evidence is stale or has an invalid future timestamp.')
        }
        $rootCapacity = $measurements[$requiredKeys[0]]
        $rootUsed = $measurements[$requiredKeys[1]]
        $altCapacity = $measurements[$requiredKeys[2]]
        if ($rootCapacity -le 0 -or $altCapacity -le 0 -or $rootUsed -gt $rootCapacity) {
            throw [System.InvalidOperationException]::new('the / or /storage/alt_root capacity or usage is inconsistent.')
        }
        $state = if ($rootUsed -le $altCapacity) { 'Pass' } else { 'Fail' }
        $usedDisplay = [Math]::Round($rootUsed, 2, [MidpointRounding]::AwayFromZero)
        $capacityDisplay = [Math]::Round($altCapacity, 2, [MidpointRounding]::AwayFromZero)
        $detail = ''
        if ($state -eq 'Fail') {
            $detail = "/ uses $usedDisplay GB but /storage/alt_root holds $capacityDisplay GB. Reduce data on / below $capacityDisplay GB before upgrading."
        }
        return [PSCustomObject]@{ State = $state; Detail = $detail; UsedGb = $usedDisplay; CapacityGb = $capacityDisplay }
    } catch {
        return [PSCustomObject]@{ State = 'Fail'; Detail = "Couldn't compare / with /storage/alt_root: $($_.Exception.Message)"; UsedGb = ''; CapacityGb = '' }
    }
}
function Get-VcfSddcManagerFilesystemRowsVcf9 {
    <#
        .SYNOPSIS
        Reads guest filesystem usage for one SDDC Manager VM from VCF Operations.
        .DESCRIPTION
        Resolves an exact VM name and reads current guest filesystem capacity, usage, and percentage metrics.
        Returns the filesystem rows and the / to /storage/alt_root fit assessment from one response, without a second query.
        .PARAMETER Connection
        Connected VCF Operations SDK server.
        .PARAMETER Fqdn
        Configured SDDC Manager FQDN.
        .OUTPUTS
        [PSCustomObject] Rows (filesystem rows) and AltRootFit (assessment).
        .EXAMPLE
        Get-VcfSddcManagerFilesystemRowsVcf9 -Connection $connection -Fqdn 'sddc.example.com'
        .NOTES
        Ambiguous VM names and absent metrics are errors because reporting the wrong appliance is unsafe.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $vmName = ($Fqdn -split '\.')[0]
    $response = Get-VcfSddcManagerOpsVmResource -Connection $Connection -Name $vmName
    $vmResources = @($response.ResourceList | Where-Object {
        $_.ResourceKey.Name -eq $vmName -and $_.ResourceKey.AdapterKindKey -eq 'VMWARE' -and
        $_.ResourceKey.ResourceKindKey -eq 'VirtualMachine'
    })
    if ($vmResources.Count -ne 1) {
        throw [System.InvalidOperationException]::new("Expected one VCF Operations VM resource for $Fqdn; found $($vmResources.Count).")
    }
    $stats = Get-VcfSddcManagerOpsVmStat -Connection $Connection -ResourceId ([Guid]$vmResources[0].Identifier)
    $filesystems = @{}
    foreach ($stat in @($stats.Values | ForEach-Object { $_.StatList.Stat })) {
        $key = [String]$stat.StatKey.Key
        if ($key -notmatch '^guestfilesystem:(/.*)\|(capacity|usage|percentage)$') { continue }
        $path = $Matches[1]
        $metric = $Matches[2]
        if ($null -eq $stat.Data -or @($stat.Data).Count -eq 0) {
            throw [System.InvalidOperationException]::new("Missing guest filesystem $metric for $Fqdn.")
        }
        $value = [Double]$stat.Data[0]
        if ([Double]::IsNaN($value) -or [Double]::IsInfinity($value) -or $value -lt 0) {
            throw [System.InvalidOperationException]::new("Invalid guest filesystem $metric for $Fqdn.")
        }
        if (-not $filesystems.ContainsKey($path)) { $filesystems[$path] = @{} }
        $filesystems[$path][$metric] = $value
    }
    if ($filesystems.Count -eq 0) {
        throw [System.InvalidOperationException]::new("VCF Operations did not report current guest filesystem usage for $Fqdn.")
    }
    if (-not $filesystems.ContainsKey('/')) {
        throw [System.InvalidOperationException]::new("VCF Operations did not report the root filesystem for $Fqdn.")
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($path in $filesystems.Keys) {
        $metrics = $filesystems[$path]
        if (-not $metrics.ContainsKey('capacity') -or -not $metrics.ContainsKey('usage') -or
            -not $metrics.ContainsKey('percentage') -or $metrics.capacity -le 0 -or
            $metrics.usage -gt $metrics.capacity -or $metrics.percentage -gt 100) {
            throw [System.InvalidOperationException]::new("Incomplete or inconsistent guest filesystem metrics for $Fqdn.")
        }
        $freeGb = $metrics.capacity - $metrics.usage
        $rows.Add([PSCustomObject]@{
            'Filesystem' = $path
            'Capacity (GB)' = [Math]::Round($metrics.capacity, 2, [MidpointRounding]::AwayFromZero)
            'Used (GB)' = [Math]::Round($metrics.usage, 2, [MidpointRounding]::AwayFromZero)
            'Free (GB)' = [Math]::Round($freeGb, 2, [MidpointRounding]::AwayFromZero)
            'Used (%)' = [Math]::Round($metrics.percentage, 1, [MidpointRounding]::AwayFromZero)
            'State' = Get-VcfSddcManagerDiskSpaceStatus -MountPath $path -FreeGb $freeGb
        })
    }
    $altRootFit = Get-VcfSddcManagerAltRootAssessment -Now ([DateTime]::UtcNow) -Stats $stats
    return [PSCustomObject]@{ Rows = @($rows.ToArray() | Sort-Object -Property Filesystem); AltRootFit = $altRootFit }
}
function Test-VcfSddcManagerDiskSpaceVcf9 {
    <#
        .SYNOPSIS
        Reports SDDC Manager filesystem usage through VCF Operations 9.0.
        .DESCRIPTION
        Queries each configured SDDC Manager VM once in VCF Operations and reports filesystem free space
        plus whether / fits in /storage/alt_root. Remediation names mounts below their free-space thresholds.
        Missing or stale evidence reports Fail; known failures retain precedence.
        .PARAMETER Connection
        Connected VCF Operations SDK server.
        .PARAMETER Fqdn
        VCF Operations endpoint that supplies the filesystem metrics.
        .PARAMETER SddcManager
        One or more configured SDDC Manager identities.
        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck result per configured SDDC Manager.
        .EXAMPLE
        Test-VcfSddcManagerDiskSpaceVcf9 -Connection $connection -Fqdn 'ops.example.com' -SddcManager $managers
        .NOTES
        Uses SDDC Manager upgrade precheck free-space thresholds for monitored mounts.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$SddcManager
    )

    $results = [System.Collections.Generic.List[Object]]::new()
    foreach ($manager in $SddcManager) {
        $resultArgs = @{
            CheckId = 'sddc_manager_filesystem_usage_v9'; TargetComponent = [String]$manager.Fqdn
            TargetType = 'SDDC Manager'; Component = 'SDDC Manager'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
        }
        try {
            $assessment = Get-VcfSddcManagerFilesystemRowsVcf9 -Connection $Connection -Fqdn $manager.Fqdn
            $rows = @($assessment.Rows)
            $fit = $assessment.AltRootFit
            $states = @($rows | ForEach-Object { $_.State }) + $fit.State
            $status = if ('Fail' -in $states) { 'Fail' } elseif ('Warning' -in $states) { 'Warning' } else { 'Pass' }
            $lowSpaceMounts = @($rows | Where-Object { $_.State -in 'Warning', 'Fail' } | ForEach-Object Filesystem)
            $remediation = @(
                if ($lowSpaceMounts.Count -gt 0) { "Free up space on $($lowSpaceMounts -join ', ')." }
                if ($fit.State -eq 'Fail') {
                    if ([String]::IsNullOrEmpty([String]$fit.CapacityGb)) {
                        'Verify that VCF Operations reports current metrics for / and /storage/alt_root, then rerun the check.'
                    } else {
                        'Remove unneeded data from / until its used space fits within the total capacity of /storage/alt_root.'
                    }
                }
            ) -join ' '
            $fitTable = [PSCustomObject]@{
                columns = @(
                    [PSCustomObject]@{ key = 'used'; label = '/ used (GB)' }
                    [PSCustomObject]@{ key = 'capacity'; label = '/storage/alt_root capacity (GB)' }
                    [PSCustomObject]@{ key = 'state'; label = 'Fits in /storage/alt_root' }
                )
                rows = @([PSCustomObject]@{ used = $fit.UsedGb; capacity = $fit.CapacityGb; state = $fit.State })
            }
            $detail = "VCF Operations ($Fqdn) reported $($rows.Count) current guest filesystems; compared free space with upgrade thresholds. $($fit.Detail)".Trim()
            $results.Add((New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -Table $fitTable `
                -CompletedAt (Get-Date) -Detail $detail -Remediation $remediation))
        } catch {
            $results.Add((New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
                -Remediation 'Verify that VCF Operations monitors this SDDC Manager VM and reports current guest filesystem metrics, then rerun the check.' `
                -Exception 'Could not read current filesystem usage.'))
        }
    }
    return $results.ToArray()
}
function Get-VcfUpgradePrecheckSddcToolsDiskFinding {

    <#
        .SYNOPSIS
        Verifies that VMware Tools reports the disks needed by the native precheck.
        .DESCRIPTION
        Validates each required mount by exact path, capacity, and free space.
        .PARAMETER ExpectedGuestFqdn
        Registered SDDC Manager name. Supply it only when the VM identity is verified by IP.
        .PARAMETER VM
        The SDDC Manager VM resolved in its hosting vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcToolsDiskFinding -VM $appliance.VM
        .NOTES
        The native disk checks look up exact paths in the VMware Tools guest disk list.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [String]$ExpectedGuestFqdn,
        [Parameter(Mandatory)] [PSObject]$VM
    )

    $power = [String]$VM.PowerState
    $guest = $VM.ExtensionData.Guest
    $tools = [String]$guest.ToolsRunningStatus
    $outcome = [PSCustomObject]@{
        Status = 'Error'; PowerState = $power; ToolsStatus = $tools; Rows = @(); Remediation = ''
        ExpectedGuestFqdn = $ExpectedGuestFqdn; GuestDnsName = ''
        Detail = 'Could not verify the appliance power state or VMware Tools status. Check the VM in vCenter.'
    }
    if ($power -in 'PoweredOff', 'Suspended') {
        $outcome.Status = 'Fail'
        $outcome.Detail = 'Power on the SDDC Manager VM before checking guest disk reporting.'
        return $outcome
    }
    if ($power -ne 'PoweredOn') { return $outcome }
    if ($tools -eq 'guestToolsNotRunning') {
        $outcome.Status = 'Fail'
        $outcome.Detail = 'Start VMware Tools on the SDDC Manager VM, then rerun the check.'
        return $outcome
    }
    if ($tools -eq 'guestToolsExecutingScripts') {
        $outcome.Status = 'Warning'
        $outcome.Detail = 'VMware Tools is starting. Wait for it to report running, then rerun the check.'
        return $outcome
    }
    if ($tools -ne 'guestToolsRunning') { return $outcome }

    if ($ExpectedGuestFqdn) {
        $outcome.GuestDnsName = ([String]$guest.HostName).Trim().TrimEnd('.')
        if ($outcome.GuestDnsName -and $outcome.GuestDnsName -ine $ExpectedGuestFqdn) {
            $outcome.Status = 'Warning'
            $outcome.Detail = 'The VMware Tools guest DNS name differs from the registered SDDC Manager name.'
            $outcome.Remediation = 'Use the registered name to correct the appliance hostname. Refresh VMware Tools guest information, then rerun the native patch precheck. [Correct the SDDC Manager guest hostname (KB 445062)](https://knowledge.broadcom.com/external/article/445062)'
        }
    }

    $required = '/', '/data', '/opt/vmware/vcf', '/var/log/vmware'
    $disks = @($guest.Disk)
    $outcome.Rows = @(foreach ($path in $required) {
        $mounts = @($disks | Where-Object DiskPath -CEQ $path)
        $state = 'Missing'
        if ($mounts.Count -gt 1) { $state = 'Repeated' }
        if ($mounts.Count -eq 1) {
            $capacity = 0L
            $free = 0L
            $state = 'Invalid'
            if ([Long]::TryParse([String]$mounts[0].Capacity, [Ref]$capacity) -and $capacity -gt 0 -and
                [Long]::TryParse([String]$mounts[0].FreeSpace, [Ref]$free) -and $free -ge 0 -and $free -le $capacity) {
                $state = 'Reported'
            }
        }
        [PSCustomObject]@{ Mount = $path; GuestDiskEvidence = $state }
    })
    $unavailable = @($outcome.Rows | Where-Object GuestDiskEvidence -NE 'Reported')
    if ($unavailable.Count -gt 0) {
        $outcome.Status = 'Fail'
        $diskDetail = "vCenter could not verify disk entries for $($unavailable.Mount -join ', ')."
        if ($outcome.Remediation) { $outcome.Detail = "$($outcome.Detail) $diskDetail" }
        else { $outcome.Detail = "$diskDetail Restore disk reporting before retrying the patch precheck." }
        return $outcome
    }
    if ($outcome.Remediation) { return $outcome }
    if ($ExpectedGuestFqdn -and -not $outcome.GuestDnsName) {
        $outcome.Status = 'Warning'
        $outcome.Detail = 'vCenter reports the required disk entries. Check the VMware Tools guest DNS name in vCenter and rerun the check.'
        return $outcome
    }
    $outcome.Status = 'Pass'
    $outcome.Detail = 'vCenter reports a valid disk entry for each required path.'
    return $outcome
}
function Test-VcfSddcManagerToolsDiskReporting {

    <#
        .SYNOPSIS
        Checks VMware Tools disk reporting before patching SDDC Manager to 9.1.1.0200.
        .DESCRIPTION
        Reads the appliance's vSphere inventory properties without running a guest command.
        .PARAMETER Context
        Connected SDDC Manager scan context and selected domains.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination or latest. A release family resolves to its SDDC Manager version.
        .EXAMPLE
        Test-VcfSddcManagerToolsDiskReporting -Context $context -VcfDestinationRelease '9.1.1.0200'
        .NOTES
        The management vCenter must have a unique inventory match for the SDDC Manager appliance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $managerFqdn = ([String]$Context.SddcManagerFqdn).TrimEnd('.')
    $result = @{
        CheckId = 'sddc_manager_tools_disk_reporting'; TargetComponent = $managerFqdn; TargetType = 'SDDC Manager'
        EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    $target = $VcfDestinationRelease.Replace('-', '.')
    if ($target -eq 'latest' -or $target -eq '9.1.1') {
        $target = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family $target
    }
    if (-not $target) {
        return New-VcfUpgradePrecheckResult @result -Status Error -Detail 'Could not resolve the selected SDDC Manager target. Select a concrete release and rerun.' -CompletedAt (Get-Date)
    }
    if ($target -notin '9.1.1.0200', '9.1.1.0200.25801071') {
        return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside affected destination' -Detail 'This check applies to the SDDC Manager 9.1.1.0200 patch.' -CompletedAt (Get-Date)
    }
    try {
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        if (-not $managerFqdn -or -not $request.ContainsKey('Server')) { throw [InvalidOperationException]::new('A scoped SDDC Manager connection is required.') }
        $domainPage = Invoke-VcfGetDomains @request -Type MANAGEMENT
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage
        $domain = $domainPage.Elements[0]
        if (@($domainPage.Elements).Count -ne 1 -or $domain.Type -ne 'MANAGEMENT' -or -not $domain.Id -or -not $domain.Name) {
            throw [IO.InvalidDataException]::new('The management domain identity is incomplete or ambiguous.')
        }
        if ($Context.SelectedDomains -and $domain.Name -notin $Context.SelectedDomains) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Management domain not selected' -CompletedAt (Get-Date)
        }
        $result.Domain = $domain.Name
        $result.DomainType = 'MANAGEMENT'
        $page = Invoke-VcfGetSddcManagers @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
        $managers = @($page.Elements | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -ieq $managerFqdn -and $_.Domain.Id -eq $domain.Id })
        $source = [String]$managers[0].Version
        if ($managers.Count -ne 1 -or $source -notmatch '\A\d+\.\d+\.\d+(?:\.\d+)?(?:[.-]\d{7,10})?\z') {
            throw [IO.InvalidDataException]::new('The SDDC Manager source release is unavailable.')
        }
        if ($source.Replace('-', '.') -notin '9.1.1', '9.1.1.0', '9.1.1.0.25713928') {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside affected source' -Detail "SDDC Manager $source is outside the source releases for this check." -CompletedAt (Get-Date)
        }
        $servers = @($domain.VCenters)
        if ($servers.Count -ne 1 -or -not $servers[0].Fqdn) { throw [IO.InvalidDataException]::new('The management vCenter identity is incomplete or ambiguous.') }
        $server = [String]$servers[0].Fqdn
        $registeredIp = $null
        $identity = @{ VCenterFqdn = $managerFqdn }
        $expectedGuestFqdn = ''
        if ([IPAddress]::TryParse([String]$managers[0].IpAddress, [Ref]$registeredIp)) {
            $identity = @{ VCenterFqdn = $registeredIp.ToString(); RequireGuestIpAddress = $true }
            $expectedGuestFqdn = $managerFqdn
        }
        $appliance = Get-VcfUpgradePrecheckVcenterPlacementAppliance -Context $Context -InventoryCache @{} -Servers @($server) @identity
        $finding = Get-VcfUpgradePrecheckSddcToolsDiskFinding -VM $appliance.VM -ExpectedGuestFqdn $expectedGuestFqdn
        $rows = @($finding.Rows | ForEach-Object {
            [PSCustomObject]@{
                Mount = $_.Mount; GuestDiskEvidence = $_.GuestDiskEvidence; VMwareTools = $finding.ToolsStatus; PowerState = $finding.PowerState
            }
        })
        if ($rows.Count -eq 0) {
            $rows = @([PSCustomObject]@{ VMwareTools = $finding.ToolsStatus; PowerState = $finding.PowerState })
        }
        if ($finding.ExpectedGuestFqdn) {
            foreach ($row in $rows) {
                $row | Add-Member -NotePropertyMembers @{
                    RegisteredFqdn = $finding.ExpectedGuestFqdn; GuestDnsName = $finding.GuestDnsName
                }
            }
        }
        if ($finding.Remediation) { $result.Remediation = $finding.Remediation }
        if ($finding.Status -eq 'Fail') { $result.BlockedUpgradeSteps = @('SDDC Manager') }
        return New-VcfUpgradePrecheckResult @result -Status $finding.Status -Detail $finding.Detail -Rows $rows -Destination $target -CompletedAt (Get-Date)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify SDDC Manager guest disk reporting ($($_.Exception.GetType().Name))."
        return New-VcfUpgradePrecheckResult @result -Status Error -Detail 'Could not verify the SDDC Manager release or appliance VM. Check access to its hosting vCenter and verify the VM identity.' -CompletedAt (Get-Date)
    }
}
