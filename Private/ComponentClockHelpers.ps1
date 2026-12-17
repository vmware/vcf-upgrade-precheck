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
#region Cross-component clock measurements
function ConvertTo-VcfUpgradePrecheckComponentClockSample {
    <#
        .SYNOPSIS
        Normalizes a live clock reading to a shared monotonic stopwatch.
        .DESCRIPTION
        Retains half the request duration plus timestamp precision as uncertainty. Epoch
        milliseconds must be in 2000 through 2099 to reject mistaken units and invalid dates.
        .PARAMETER AfterMs
        Stopwatch reading after collection.
        .PARAMETER BeforeMs
        Stopwatch reading before collection.
        .PARAMETER EpochMs
        Remote UTC epoch milliseconds.
        .PARAMETER Identity
        Expected endpoint identity.
        .PARAMETER PrecisionMs
        Additional timestamp uncertainty, one millisecond by default.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckComponentClockSample -AfterMs 20 -BeforeMs 0 -EpochMs 1792411200000 -Identity 'vc.example.com'
        .NOTES
        The scan computer's wall clock is never used as a synchronization reference.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$AfterMs,
        [Parameter(Mandatory = $true)] [Double]$BeforeMs,
        [Parameter(Mandatory = $true)] [Double]$EpochMs,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Identity,
        [Parameter(Mandatory = $false)] [Double]$PrecisionMs = 1
    )

    foreach ($value in @($AfterMs, $BeforeMs, $EpochMs, $PrecisionMs)) {
        if ([Double]::IsNaN($value) -or [Double]::IsInfinity($value)) { throw [System.FormatException]::new('Clock evidence must be finite.') }
    }
    if ($BeforeMs -lt 0 -or $AfterMs -lt $BeforeMs -or $PrecisionMs -lt 0 -or
        $EpochMs -lt 946684800000 -or $EpochMs -ge 4102444800000) {
        throw [System.FormatException]::new('Clock units, date, or request interval is invalid.')
    }
    return [PSCustomObject]@{
        Identity = $Identity; Utc = [DateTimeOffset]::FromUnixTimeMilliseconds([Int64][Math]::Floor($EpochMs)).ToString('o')
        NormalizedMs = $EpochMs - (($BeforeMs + $AfterMs) / 2)
        UncertaintyMs = (($AfterMs - $BeforeMs) / 2) + $PrecisionMs
        RoundTripMs = $AfterMs - $BeforeMs; SampleEndMs = $AfterMs
    }
}
function Get-VcfUpgradePrecheckSddcComponentClockSample {
    <#
        .SYNOPSIS
        Reads the current manager clock through existing guest operations.
        .DESCRIPTION
        Uses fixed Python standard-library code with bytecode writes disabled and validates
        the returned appliance identity. No guest clock or time-service configuration changes.
        Normalizes guest-script line endings so Windows checkouts preserve Bash heredoc boundaries.
        .PARAMETER Context
        Current SDDC Manager identity.
        .PARAMETER Credential
        Existing session-only manager root credential.
        .PARAMETER Server
        Management vCenter used for the manager VM's guest operations.
        .PARAMETER Stopwatch
        Running monotonic reference shared with target samples.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcComponentClockSample -Context $context -Credential $credential -Server 'vc.example.com' -Stopwatch $watch
        .NOTES
        Requires Python 3 on the appliance; the remote timestamp uses explicit epoch seconds.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Diagnostics.Stopwatch]$Stopwatch
    )

    if (-not $Stopwatch.IsRunning) { throw [System.ArgumentException]::new('Clock collection requires a running stopwatch.') }
    $scriptText = @'
python3 -B - <<'VCF_COMPONENT_CLOCK'
import json, socket, time
print(json.dumps({"appliance": socket.gethostname(), "epochSeconds": time.time()}))
VCF_COMPONENT_CLOCK
'@
    $scriptText = $scriptText.Replace("`r`n", "`n")
    $manager = [String]$Context.SddcManagerFqdn
    $before = $Stopwatch.Elapsed.TotalMilliseconds
    $command = Invoke-VcfApplianceCommand -VmName ($manager -split '\.')[0] -Server $Server -Fqdn $manager -Context $Context -Credential $Credential -ScriptText $scriptText
    $after = $Stopwatch.Elapsed.TotalMilliseconds
    if (-not $command.Success) {
        $failure = [System.InvalidOperationException]::new('Manager clock collection failed.')
        $knownCategories = @('VmNotFound', 'VmAmbiguous', 'VmLookupFailed', 'ToolsNotRunning', 'NonZeroExitCode', 'GuestAuthenticationFailed', 'PermissionDenied', 'TlsConnectionFailed', 'Unknown')
        if ($command.ErrorCategory -in $knownCategories) { $failure.Data['ClockErrorCode'] = $command.ErrorCategory }
        if ($command.ErrorCategory -eq 'NonZeroExitCode' -and $command.ExitCode -is [Int]) { $failure.Data['ClockExitCode'] = $command.ExitCode }
        throw $failure
    }
    $evidence = $command.ScriptOutput | ConvertFrom-Json -ErrorAction Stop
    $validNames = @($manager.TrimEnd('.'), ($manager -split '\.')[0])
    if (@($evidence).Count -ne 1 -or ([String]$evidence.appliance).TrimEnd('.') -notin $validNames -or
        $null -eq $evidence.epochSeconds -or $evidence.epochSeconds -is [String] -or $evidence.epochSeconds -is [Bool]) {
        throw [System.FormatException]::new('Manager clock identity or timestamp is invalid.')
    }
    return ConvertTo-VcfUpgradePrecheckComponentClockSample -AfterMs $after -BeforeMs $before -EpochMs ($evidence.epochSeconds * 1000) -Identity $manager
}
function Get-VcfUpgradePrecheckVsphereHostClockView {

    <#
        .SYNOPSIS
        Resolves host clock views in bounded vCenter inventory batches.
        .DESCRIPTION
        Preserves inventory order. A failed batch leaves its hosts and subsequent batches unverified.
        Hosts with conflicting inventory identities remain unverified.
        Live clock sampling stays with the caller so each request has its own timing interval.
        .PARAMETER Context
        Run context for host reachability.
        .PARAMETER Server
        Owning vCenter.
        .PARAMETER VMHost
        Hosts to resolve.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereHostClockView -Context $context -Server 'vc.example.com' -VMHost $hosts
        .NOTES
        Hosts without a PowerCLI ID retain the caller's individual lookup path.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $batchSize = 32
    $failed = $false
    $ambiguousNames = @{}
    $ambiguousIds = @{}
    foreach ($group in @($VMHost | Group-Object -Property Name)) {
        if ($group.Count -gt 1) { $ambiguousNames[[String]$group.Name] = $true }
    }
    foreach ($group in @($VMHost | Where-Object Id | Group-Object -Property Id)) {
        if ($group.Count -gt 1) { $ambiguousIds[[String]$group.Name] = $true }
    }
    for ($offset = 0; $offset -lt $VMHost.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $VMHost.Count) - 1
        $batch = @($VMHost[$offset..$last])
        $hostIds = @(
            foreach ($hostObject in $batch) {
                if ($hostObject.Id -and $hostObject.Name -and -not $ambiguousNames[[String]$hostObject.Name] -and
                    -not $ambiguousIds[[String]$hostObject.Id] -and
                    (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -VMHost $hostObject)) { [String]$hostObject.Id }
            }
        )
        $clockIdByHost = @{}
        $clockViews = @{}
        if (-not $failed -and $hostIds.Count) {
            try {
                $seenHostIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
                $references = @(
                    foreach ($hostView in @(Get-View -Id $hostIds -Server $Server -Property ConfigManager.DateTimeSystem -ErrorAction Stop)) {
                        $hostId = "HostSystem-$($hostView.MoRef.Value)"
                        if ($hostId -notin $hostIds -or -not $seenHostIds.Add($hostId)) {
                            throw [IO.InvalidDataException]::new('vCenter returned an unexpected or duplicate host clock reference.')
                        }
                        $reference = $hostView.ConfigManager.DateTimeSystem
                        if ($reference.Value) {
                            $clockIdByHost[$hostId] = [String]$reference.Value
                            $reference
                        }
                    }
                )
                if ($references.Count) {
                    $uniqueReferences = @($references | Sort-Object -Property Value -Unique)
                    if ($uniqueReferences.Count -ne $references.Count) {
                        throw [IO.InvalidDataException]::new('vCenter reported the same clock reference for multiple hosts in the batch.')
                    }
                    $referenceIds = @($uniqueReferences.Value)
                    foreach ($view in @(Get-View -Id $uniqueReferences -Server $Server -Property DateTimeInfo -ErrorAction Stop)) {
                        $clockId = [String]$view.MoRef.Value
                        if ($clockId -notin $referenceIds -or $clockViews.ContainsKey($clockId)) {
                            throw [IO.InvalidDataException]::new('vCenter returned an unexpected or duplicate host clock view.')
                        }
                        $clockViews[$clockId] = $view
                    }
                }
            } catch {
                $failed = $true
                $clockViews.Clear()
            }
        }
        foreach ($hostObject in $batch) {
            $clockId = [String]$clockIdByHost[[String]$hostObject.Id]
            [PSCustomObject]@{
                VMHost = $hostObject; View = $clockViews[$clockId]
                Ambiguous = $ambiguousNames.ContainsKey([String]$hostObject.Name) -or $ambiguousIds.ContainsKey([String]$hostObject.Id)
            }
        }
    }
}
function Get-VcfUpgradePrecheckVsphereComponentClockSample {
    <#
        .SYNOPSIS
        Reads a vCenter or ESX clock through its owning vCenter session.
        .DESCRIPTION
        Calls ServiceInstance.CurrentTime or HostDateTimeSystem.QueryDateTime under the
        existing bounded-execution helper. View lookup is included in timing uncertainty.
        .PARAMETER HostClockView
        A date-time system view already resolved in the owning vCenter.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER Stopwatch
        Running monotonic reference shared with the manager sample.
        .PARAMETER VMHost
        Optional connected host inventory object; omission reads the vCenter clock.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereComponentClockSample -Server 'vc.example.com' -Stopwatch $watch
        .NOTES
        The vSphere API dateTime return is UTC, including SDK values with an unspecified Kind.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$HostClockView,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Diagnostics.Stopwatch]$Stopwatch,
        [Parameter(Mandatory = $false)] [PSObject]$VMHost
    )

    if (-not $Stopwatch.IsRunning) { throw [System.ArgumentException]::new('Clock collection requires a running stopwatch.') }
    $identity = $Server
    $viewId = 'ServiceInstance'
    $isHost = $null -ne $VMHost
    if ($isHost) {
        $identity = [String]$VMHost.Name
        if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -VMHost $VMHost)) { throw [System.InvalidOperationException]::new('Host clock is unavailable.') }
        if ($PSBoundParameters.ContainsKey('HostClockView')) {
            if ($null -eq $HostClockView) { throw [System.InvalidOperationException]::new('Host date-time system is missing from the batch inventory.') }
        } else {
            $viewId = $VMHost.ExtensionData.ConfigManager.DateTimeSystem
            if ($null -eq $viewId) { throw [System.InvalidOperationException]::new('Host date-time system is missing.') }
        }
    }
    $before = $Stopwatch.Elapsed.TotalMilliseconds
    $clockView = $HostClockView
    if ($null -eq $clockView) { $clockView = Get-View -Id $viewId -Server $Server -ErrorAction Stop }
    $responses = @(Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds 30 -ArgumentList @($clockView, $isHost) -ScriptBlock {
        Param ($View, $IsHost)
        if ($IsHost) { return [PSCustomObject]@{ Time = $View.QueryDateTime() } }
        return [PSCustomObject]@{ Time = $View.CurrentTime() }
    })
    $after = $Stopwatch.Elapsed.TotalMilliseconds
    if ($responses.Count -ne 1 -or $responses[0].Time -isnot [DateTime]) { throw [System.FormatException]::new('The API returned no unique UTC clock reading.') }
    $utc = $responses[0].Time
    if ($utc.Kind -eq [DateTimeKind]::Unspecified) { $utc = [DateTime]::SpecifyKind($utc, [DateTimeKind]::Utc) }
    $epochMs = ([DateTimeOffset]$utc).ToUnixTimeMilliseconds()
    return ConvertTo-VcfUpgradePrecheckComponentClockSample -AfterMs $after -BeforeMs $before -EpochMs $epochMs -Identity $identity
}
function Get-VcfUpgradePrecheckNsxComponentClockSample {
    <#
        .SYNOPSIS
        Reads one NSX Manager node clock through its cluster endpoint.
        .DESCRIPTION
        Reads node properties using GET, validates the requested node UUID and numeric epoch
        milliseconds, and includes request duration in the shared clock uncertainty calculation.
        .PARAMETER Context
        Current manager-scoped credentials and TLS settings.
        .PARAMETER Server
        Domain NSX cluster endpoint.
        .PARAMETER NodeId
        Node UUID from the cluster inventory.
        .PARAMETER Stopwatch
        Running monotonic reference shared with the manager sample.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxComponentClockSample -Context $context -Server 'nsx.example.com' -NodeId $nodeId -Stopwatch $watch
        .NOTES
        Reads every node explicitly rather than sampling an arbitrary node behind a VIP.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$NodeId,
        [Parameter(Mandatory = $true)] [Diagnostics.Stopwatch]$Stopwatch
    )

    $uuid = [Guid]::Empty
    if (-not $Stopwatch.IsRunning -or -not [Guid]::TryParseExact($NodeId, 'D', [Ref]$uuid) -or $uuid -eq [Guid]::Empty) {
        throw [System.ArgumentException]::new('NSX clock collection requires a node UUID and running stopwatch.')
    }
    $before = $Stopwatch.Elapsed.TotalMilliseconds
    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path "/api/v1/cluster/$NodeId/node"
    $after = $Stopwatch.Elapsed.TotalMilliseconds
    $epoch = $response.system_time
    if (@($response).Count -ne 1 -or $response.node_uuid -isnot [String] -or $response.node_uuid -ine $NodeId -or
        ($epoch -isnot [Int64] -and $epoch -isnot [Int32]) -or $response.node_type -cne 'NSX Manager') {
        throw [System.FormatException]::new('NSX clock node identity, node type, or epoch milliseconds are invalid.')
    }
    return ConvertTo-VcfUpgradePrecheckComponentClockSample -AfterMs $after -BeforeMs $before -EpochMs $epoch -Identity "$Server/$NodeId"
}
function New-VcfUpgradePrecheckComponentClockCollectionFailure {
    <#
        .SYNOPSIS
        Preserves safe clock collection failure codes.
        .DESCRIPTION
        Excludes exception messages and guest output from report evidence.
        .PARAMETER ErrorRecord
        Failed clock collection operation.
        .EXAMPLE
        New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $Error[0]
        .NOTES
        Only exception type names, recognized guest failure codes and integer exit codes are exposed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $exception = $ErrorRecord.Exception.GetBaseException()
    $code = $exception.GetType().Name
    if ($exception.Data['ClockErrorCode'] -in @('VmNotFound', 'VmAmbiguous', 'VmLookupFailed', 'ToolsNotRunning', 'NonZeroExitCode', 'GuestAuthenticationFailed', 'PermissionDenied', 'TlsConnectionFailed', 'Unknown')) {
        $code = $exception.Data['ClockErrorCode']
    }
    if ($code -eq 'NonZeroExitCode' -and $exception.Data['ClockExitCode'] -is [Int]) {
        $code = "$code; exit code: $($exception.Data['ClockExitCode'])"
    }
    return [PSCustomObject]@{ CollectionError = "Collection error: $code." }
}
function New-VcfUpgradePrecheckComponentClockComparisonRow {
    <#
        .SYNOPSIS
        Evaluates a manager-to-component clock interval against its native upgrade-precheck boundary.
        .DESCRIPTION
        Uses unrounded measurements and summed uncertainties. Proven violations fail; an
        interval crossing the limit, absent samples, or readings older than five minutes error.
        .PARAMETER Cluster
        Optional ESX cluster name for report context.
        .PARAMETER EqualityFails
        Uses the host assessment's strict less-than rule instead of the legacy vCenter rule.
        .PARAMETER Manager
        Expected manager identity.
        .PARAMETER NowMs
        Current shared stopwatch reading for freshness validation.
        .PARAMETER Reference
        Manager sample from this collection.
        .PARAMETER Sample
        Target sample from this collection.
        .PARAMETER Target
        Expected component identity.
        .PARAMETER TargetType
        Component type for the result row.
        .EXAMPLE
        New-VcfUpgradePrecheckComponentClockComparisonRow -Manager 'sddc.example.com' -NowMs 100 -Reference $reference -Sample $sample -Target 'vc.example.com' -TargetType vCenter
        .NOTES
        Defaults to 45 seconds; custom native assessment variables are not read.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [String]$Cluster = '',
        [Parameter(Mandatory = $false)] [Switch]$EqualityFails,
        [Parameter(Mandatory = $true)] [String]$Manager,
        [Parameter(Mandatory = $true)] [Double]$NowMs,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Reference,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Sample,
        [Parameter(Mandatory = $true)] [String]$Target,
        [Parameter(Mandatory = $true)] [String]$TargetType
    )

    $boundary = 'At most 45 seconds'
    if ($EqualityFails) { $boundary = 'Below 45 seconds' }
    $row = [PSCustomObject]@{
        Manager = $Manager; Component = $Target; Type = $TargetType; Cluster = $Cluster
        ReferenceUtc = ''; ComponentUtc = ''; SignedOffsetSeconds = $null; MinimumSkewSeconds = $null
        MaximumSkewSeconds = $null; RoundTripSeconds = $null; ReferenceRoundTripSeconds = $null
        Boundary = $boundary; Status = 'Fail'; Detail = 'Clock evidence is invalid; rerun the comparison.'
    }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($null -eq $Reference -or $Reference.CollectionError) {
        $problems.Add("SDDC Manager clock unavailable ($Manager). Verify manager VM lookup, VMware Tools, root GuestOS access, and Python 3. $($Reference.CollectionError)".Trim())
    }
    if ($null -eq $Sample -or $Sample.CollectionError) {
        $problems.Add("$TargetType clock unavailable ($Target). Verify endpoint access and read permissions. $($Sample.CollectionError)".Trim())
    }
    if ($problems.Count -gt 0) { $row.Detail = $problems -join ' '; return $row }
    if ($Reference.Identity -ine $Manager -or $Sample.Identity -ine $Target) {
        $row.Detail = 'Clock evidence belongs to a different endpoint; rerun with the selected manager and domain.'
        return $row
    }
    if ([Double]::IsNaN($NowMs) -or [Double]::IsInfinity($NowMs) -or $NowMs -lt 0) { return $row }
    foreach ($clock in @($Reference, $Sample)) {
        foreach ($field in @('NormalizedMs', 'UncertaintyMs', 'RoundTripMs', 'SampleEndMs')) {
            if ($null -eq $clock.$field -or $clock.$field -is [String] -or $clock.$field -is [Bool]) { return $row }
            $value = [Double]$clock.$field
            if ([Double]::IsNaN($value) -or [Double]::IsInfinity($value)) { return $row }
        }
        if ($clock.UncertaintyMs -lt 0 -or $clock.RoundTripMs -lt 0 -or $clock.SampleEndMs -lt 0 -or
            $clock.SampleEndMs -gt $NowMs -or $NowMs - $clock.SampleEndMs -gt 300000) {
            $row.Detail = "Clock evidence for $($clock.Identity) is stale or has an invalid request interval; rerun the comparison."
            return $row
        }
    }
    $offset = $Sample.NormalizedMs - $Reference.NormalizedMs
    $uncertainty = $Sample.UncertaintyMs + $Reference.UncertaintyMs
    $lower = [Math]::Max([Double]0, [Math]::Abs($offset) - $uncertainty)
    $upper = [Math]::Abs($offset) + $uncertainty
    $status = 'Fail'
    $exceeds = $lower -gt 45000
    if ($EqualityFails) {
        $exceeds = $lower -ge 45000
        if ($upper -lt 45000) { $status = 'Pass' }
    } elseif ($upper -le 45000) { $status = 'Pass' }
    $lowerSeconds = [Math]::Round($lower / 1000, 3)
    $upperSeconds = [Math]::Round($upper / 1000, 3)
    $row.ReferenceUtc = $Reference.Utc; $row.ComponentUtc = $Sample.Utc
    $row.SignedOffsetSeconds = [Math]::Round($offset / 1000, 3)
    $row.MinimumSkewSeconds = [Math]::Round($lower / 1000, 3); $row.MaximumSkewSeconds = [Math]::Round($upper / 1000, 3)
    $row.RoundTripSeconds = [Math]::Round($Sample.RoundTripMs / 1000, 3)
    $row.ReferenceRoundTripSeconds = [Math]::Round($Reference.RoundTripMs / 1000, 3)
    $row.Status = $status
    $row.Detail = "Clock is within $upperSeconds seconds of SDDC Manager; the limit is 45 seconds."
    if ($exceeds) {
        $row.Detail = "Clock differs from SDDC Manager by at least $lowerSeconds seconds; the limit is 45 seconds."
    } elseif ($status -eq 'Fail') {
        $row.Detail = "Clock skew is between $lowerSeconds and $upperSeconds seconds, which spans the 45-second limit. Rerun for a conclusive result."
    }
    return $row
}
function ConvertTo-VcfUpgradePrecheckComponentClockHostDetail {
    <#
        .SYNOPSIS
        Groups clock comparison rows by component type and cluster for the cascading host view.
        .DESCRIPTION
        Each row becomes one host entry whose ClusterName reads "ESX cluster: name",
        "NSX cluster: name" or "vCenter: name", so groups sort by type, then name. Blank evidence
        properties are omitted from the entry.
        .PARAMETER Row
        Clock comparison rows from New-VcfUpgradePrecheckComponentClockComparisonRow.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckComponentClockHostDetail -Row $rows
        .NOTES
        Offset and timing evidence stay available when the host entry is expanded.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Row
    )

    foreach ($item in $Row) {
        $group = "$($item.Type): $($item.Component)"
        $clusterName = if ([String]::IsNullOrWhiteSpace($item.Cluster)) { 'Unknown' } else { $item.Cluster }
        if ($item.Type -like 'ESX*') { $group = "ESX cluster: $clusterName" }
        elseif ($item.Type -like 'NSX*') { $group = "NSX cluster: $clusterName" }
        $detail = [Ordered]@{
            HostName = [String]$item.Component; ClusterName = $group; Status = $item.Status
            Type = $item.Type; OffsetSeconds = $item.SignedOffsetSeconds; Finding = $item.Detail
        }
        foreach ($name in @('NodeId', 'Manager', 'ReferenceUtc', 'ComponentUtc', 'MinimumSkewSeconds', 'MaximumSkewSeconds', 'RoundTripSeconds', 'ReferenceRoundTripSeconds', 'Boundary')) {
            $property = $item.PSObject.Properties[$name]
            if ($property -and -not [String]::IsNullOrWhiteSpace([String]$property.Value)) { $detail[$name] = $property.Value }
        }
        [PSCustomObject]$detail
    }
}
#endregion
