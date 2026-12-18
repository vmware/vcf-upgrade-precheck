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
#region Hardware collector processes
function Start-VcfUpgradePrecheckHardwareProcess {
    <#
        .SYNOPSIS
        Starts an owned hardware collector with credentials sent only through stdin.
        .DESCRIPTION
        Uses the current PowerShell installation and a minimal environment. Retains no SDK
        objects in the request. Pipes are read in bounded chunks by the process supervisor.
        .PARAMETER HostEntry
        Plain requested host identities and parent cache keys.
        .PARAMETER Request
        Connection and logging configuration, including an in-memory PSCredential.
        .PARAMETER RequestWriteTimeoutSeconds
        Maximum time allowed for the collector to read its request from stdin.
        .PARAMETER Retry
        Marks a single-host fallback attempt.
        .PARAMETER TimeoutSeconds
        Maximum lifetime of this collector process.
        .OUTPUTS
        [Hashtable] Owned process and bounded transport state.
        .EXAMPLE
        $worker = Start-VcfUpgradePrecheckHardwareProcess -HostEntry $hosts -Request $request
        .NOTES
        The request is not written to disk, command parameters, or logs.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostEntry,
        [Parameter(Mandatory = $true)] [PSObject]$Request,
        [Parameter()] [ValidateRange(1, 300)] [Int]$RequestWriteTimeoutSeconds = 30,
        [Parameter()] [Switch]$Retry,
        [Parameter()] [ValidateRange(1, 3600)] [Int]$TimeoutSeconds = 600
    )

    $executable = Join-Path -Path $PSHOME -ChildPath 'pwsh'
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { $executable = Join-Path -Path $PSHOME -ChildPath 'pwsh.exe' }
    $scriptPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'Tools/Invoke-VcfUpgradePrecheckHardwareWorker.ps1'
    $parent = [Diagnostics.Process]::GetCurrentProcess()
    $parentIdentity = 'utc:' + $parent.StartTime.ToUniversalTime().Ticks
    if ($IsLinux) {
        $statPath = Join-Path -Path ([IO.Path]::DirectorySeparatorChar.ToString()) -ChildPath "proc/$PID/stat"
        $stat = [IO.File]::ReadAllText($statPath)
        $fields = $stat.Substring($stat.LastIndexOf(')') + 1).Split(' ', [StringSplitOptions]::RemoveEmptyEntries)
        $parentIdentity = 'linux:' + $fields[19]
    }
    $start = [Diagnostics.ProcessStartInfo]::new($executable)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $start.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $start.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    foreach ($value in @('-NoProfile', '-NonInteractive', '-File', $scriptPath, '-ParentProcessId', [String]$PID, '-ParentIdentity', $parentIdentity)) { $start.ArgumentList.Add($value) }
    $parent.Dispose()
    $start.Environment.Clear()
    $allowed = @('PATH', 'PATHEXT', 'PSModulePath', 'HOME', 'USERPROFILE', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'LOCALAPPDATA', 'APPDATA', 'PROGRAMDATA', 'ProgramFiles', 'ProgramW6432', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'DOTNET_ROOT', 'DOTNET_ROOT_ARM64', 'DOTNET_ROOT_X64', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH', 'SSL_CERT_FILE', 'SSL_CERT_DIR')
    foreach ($name in $allowed) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($null -ne $value) { $start.Environment[$name] = $value }
    }
    $payload = @{}
    foreach ($property in $Request.PSObject.Properties) { $payload[$property.Name] = $property.Value }
    $payload.Hosts = @($HostEntry)
    $serialized = [Management.Automation.PSSerializer]::Serialize([PSCustomObject]$payload, 8)
    if ($serialized.Length -gt 1MB) { throw [IO.InvalidDataException]::new('Hardware collector request exceeds the transport limit.') }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $started = $false
    try {
        $null = $process.Start()
        $started = $true
        $writing = $process.StandardInput.WriteAsync($serialized)
        if (-not $writing.Wait([TimeSpan]::FromSeconds($RequestWriteTimeoutSeconds))) { throw [TimeoutException]::new('Hardware collector did not read its request.') }
        $process.StandardInput.Close()
        $state = @{
            Process = $process; Hosts = @($HostEntry); Retry = $Retry.IsPresent; Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
            Seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal); StartedHost = $false; Fatal = ''; Failure = ''; Diagnostics = ''
            Line = [Text.StringBuilder]::new(); OutBuffer = [Char[]]::new(4096); ErrBuffer = [Char[]]::new(4096)
            OutDone = $false; ErrDone = $false; PeakMiB = 0.0; PrivateBytes = 0L
            NextMemorySample = [DateTime]::MinValue; Section = 'Devices'
        }
        if ($Request.Section) { $state.Section = [String]$Request.Section }
        Write-LogMessage -Type INFO -Message "Hardware collector started: pid=$($process.Id), section=$($state.Section), hosts=$($HostEntry.Count), retry=$($Retry.IsPresent)."
        $state.OutRead = $process.StandardOutput.ReadAsync($state.OutBuffer, 0, $state.OutBuffer.Length)
        $state.ErrRead = $process.StandardError.ReadAsync($state.ErrBuffer, 0, $state.ErrBuffer.Length)
        return $state
    } catch {
        if ($started -and -not $process.HasExited) { $process.Kill($true) }
        $process.Dispose()
        throw
    } finally {
        $serialized = $null
        $payload = $null
    }
}
function Add-VcfUpgradePrecheckHardwareProcessRecord {
    <#
        .SYNOPSIS
        Validates one framed collector response and commits plain hardware evidence.
        .DESCRIPTION
        Rejects unexpected or duplicate host identities and malformed arrays. A returned error
        is cached explicitly so later checks cannot mistake unavailable inventory for zero devices.
        Supervised scans publish each host immediately and retain only a completion marker in memory.
        .PARAMETER Context
        Parent scan context owning the shared hardware cache.
        .PARAMETER Line
        One bounded stdout line.
        .PARAMETER State
        Owned process transport state and expected host identities.
        .EXAMPLE
        Add-VcfUpgradePrecheckHardwareProcessRecord -Context $context -Line $line -State $worker
        .NOTES
        Nonprotocol console output is discarded; diagnostics are captured separately on stderr.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Line,
        [Parameter(Mandatory = $true)] [Hashtable]$State
    )

    if (-not $Line.StartsWith('VCF_HW ', [StringComparison]::Ordinal)) { return }
    $record = $Line.Substring(7) | ConvertFrom-Json -Depth 20 -ErrorAction Stop
    if ($record.Version -ne 1) { throw [IO.InvalidDataException]::new('Unsupported hardware collector protocol.') }
    if ($record.Kind -eq 'BatchError') { $State.Fatal = [String]$record.Error; return }
    $hostEntry = $State.Hosts | Where-Object { $_.Id -ceq $record.HostId } | Select-Object -First 1
    if ($null -eq $hostEntry) { throw [IO.InvalidDataException]::new('Hardware collector returned an unexpected host identity.') }
    if ($record.Kind -eq 'HostStart') { $State.StartedHost = $true; return }
    if ($record.Kind -ne 'HostResult' -or -not $State.Seen.Add([String]$record.HostId)) { throw [IO.InvalidDataException]::new('Hardware collector returned a duplicate or invalid result.') }
    $detail = $record.Detail
    $section = 'Devices'
    if ($State.Section) { $section = [String]$State.Section }
    if ($record.Error) {
        $detail = New-VcfUpgradePrecheckHardwareCollectionError -Message ([String]$record.Error)
        if ($section -notin @('Devices','IoDevices')) {
            if ($section -eq 'VsanUsage' -and $record.VsanUsageUnavailable -is [Bool] -and $record.VsanUsageUnavailable) {
                $detail | Add-Member -NotePropertyName RemoteEvidenceUnavailable -NotePropertyValue $true
            }
            $Context.EsxHostHardwareDetailCache[$hostEntry.CacheKey] = $detail
            return
        }
        if ($section -eq 'IoDevices') { $detail | Add-Member DeviceScope 'Io' }
    } elseif ($section -in @('Devices','IoDevices') -and ($null -eq $detail -or $detail.NetworkAdapters -isnot [Array] -or $detail.StorageAdapters -isnot [Array] -or $detail.Drives -isnot [Array])) {
        throw [IO.InvalidDataException]::new('Hardware collector returned incomplete device evidence.')
    }
    if ($section -ne 'Devices') { $detail = ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section $section -Evidence $detail -ValidateRecord }
    $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $Context -VCenterFqdn (Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $hostEntry)
    if ($null -ne $scope) {
        $null = Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $hostEntry -Section $section -Collect {
            Param ($ScanContext, $HostIdentity)
            $detail
        }
        $Context.EsxHostHardwareDetailCache[$hostEntry.CacheKey] = [PSCustomObject]@{ HardwareInventoryCommitted=$true }
    } else { $Context.EsxHostHardwareDetailCache[$hostEntry.CacheKey] = $detail }
    if ($record.VsanUsageError) {
        $key = Get-VcfUpgradePrecheckHardwareCacheKey -Section VsanUsage -Server ([String]$hostEntry.VCenterFqdn) -VMHost $hostEntry
        if ($key) {
            $usageFailure = New-VcfUpgradePrecheckHardwareCollectionError -Message ([String]$record.VsanUsageError)
            $usageFailure | Add-Member -NotePropertyName RemoteEvidenceUnavailable -NotePropertyValue ($record.VsanUsageUnavailable -is [Bool] -and $record.VsanUsageUnavailable)
            $Context.EsxHostHardwareDetailCache[$key] = $usageFailure
        }
    } elseif ($null -ne $record.VsanUsage) {
        $usageEvidence = ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section VsanUsage -Evidence $record.VsanUsage -ValidateRecord
        $null = Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $hostEntry -Section VsanUsage -Collect {
            Param ($ScanContext, $HostIdentity)
            $usageEvidence
        }
    }
}
function Read-VcfUpgradePrecheckHardwareProcess {
    <#
        .SYNOPSIS
        Drains bounded chunks from both child pipes and samples process memory.
        .DESCRIPTION
        Limits stdout records to 8388608 characters and retains the last 8192 stderr characters.
        Neither a blocked pipe nor a native crash traceback can grow the parent buffer indefinitely.
        .PARAMETER Context
        Parent scan context receiving completed hardware evidence.
        .PARAMETER State
        Owned collector process and stream state.
        .EXAMPLE
        Read-VcfUpgradePrecheckHardwareProcess -Context $context -State $worker
        .NOTES
        Pending asynchronous reads are never waited on synchronously.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$State
    )

    foreach ($stream in @('Out', 'Err')) {
        $taskKey = "${stream}Read"
        $doneKey = "${stream}Done"
        $buffer = $State["${stream}Buffer"]
        $reader = $State.Process.StandardOutput
        if ($stream -eq 'Err') { $reader = $State.Process.StandardError }
        $chunks = 0
        while (-not $State[$doneKey] -and $State[$taskKey].IsCompleted -and $chunks -lt 32) {
            $chunks++
            $count = $State[$taskKey].GetAwaiter().GetResult()
            if ($count -eq 0) { $State[$doneKey] = $true; break }
            $chunk = [String]::new($buffer, 0, $count)
            if ($stream -eq 'Err') {
                $tail = "$($State.Diagnostics)$chunk"
                $State.Diagnostics = $tail.Substring([Math]::Max(0, $tail.Length - 8192))
            } else {
                $segments = $chunk -split "`n"
                for ($index = 0; $index -lt $segments.Count; $index++) {
                    if (($State.Line.Length + $segments[$index].Length) -gt 8MB) { throw [IO.InvalidDataException]::new('Hardware collector record exceeded 8388608 characters.') }
                    $null = $State.Line.Append($segments[$index])
                    if ($index -lt ($segments.Count - 1)) {
                        Add-VcfUpgradePrecheckHardwareProcessRecord -Context $Context -Line $State.Line.ToString().TrimEnd("`r") -State $State
                        $null = $State.Line.Clear()
                    }
                }
            }
            $State[$taskKey] = $reader.ReadAsync($buffer, 0, $buffer.Length)
        }
    }
    if ([DateTime]::UtcNow -ge $State.NextMemorySample) {
        $State.NextMemorySample = [DateTime]::UtcNow.AddSeconds(1)
        try {
            $State.Process.Refresh()
            $residentBytes = [Math]::Max($State.Process.PeakWorkingSet64, $State.Process.WorkingSet64)
            $State.PeakMiB = [Math]::Max($State.PeakMiB, $residentBytes / 1MB)
            $State.PrivateBytes = $State.Process.PrivateMemorySize64
            if ($State.PrivateBytes -le 0) { $State.PrivateBytes = $State.Process.WorkingSet64 }
            $State.PeakPrivateBytes = [Math]::Max([Int64]$State.PeakPrivateBytes, $State.PrivateBytes)

        } catch { return }
    }
}
function Stop-VcfUpgradePrecheckHardwareProcess {
    <#
        .SYNOPSIS
        Terminates and releases only the child process owned by this collector.
        .DESCRIPTION
        The process handle originates from Process.Start, never from a PID supplied by a response.
        Unconfirmed termination throws so the pool cannot launch replacement collectors.
        .PARAMETER State
        Owned collector process state.
        .EXAMPLE
        Stop-VcfUpgradePrecheckHardwareProcess -State $worker
        .NOTES
        Child processes also monitor their parent's identity to prevent orphans after a hard launcher exit.
    #>

    [CmdletBinding()]
    Param ([Parameter(Mandatory = $true)] [Hashtable]$State)

    try {
        if (-not $State.Process.HasExited) {
            $State.Process.Kill($true)
            if (-not $State.Process.WaitForExit(5000)) {
                throw [TimeoutException]::new('Hardware collector termination could not be confirmed; replacement collection is blocked.')
            }
        }
    } finally {
        $State.Process.Dispose()
    }
}
function Complete-VcfUpgradePrecheckHardwareCollector {
    <#
        .SYNOPSIS
        Finalizes one owned collector, retaining results and scheduling bounded missing-host retries.
        .DESCRIPTION
        Confirmed shutdown is required before replacement; an unconfirmed shutdown blocks the owning context.
        .PARAMETER Context
        Shared hardware inventory and cleanup state.
        .PARAMETER Worker
        Completed, failed or expired collector owned by the pool.
        .PARAMETER Fatal
        Existing systemic failure, if any.
        .PARAMETER Queue
        Pending batches and remaining single-host retry attempts.
        .PARAMETER Running
        Owned collectors awaiting finalization.
        .PARAMETER Expired
        Whether this collector exceeded its lifetime.
        .OUTPUTS
        [PSCustomObject] Updated fatal reason after confirmed collector cleanup.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [Hashtable]$Worker,
        [Parameter()] [AllowEmptyString()] [String]$Fatal = '',
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Collections.Generic.Queue[Object]]$Queue,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Collections.Generic.List[Object]]$Running,
        [Parameter()] [Switch]$Expired
    )

    if ($Expired) { $Worker.Failure = 'Hardware collector exceeded its process lifetime limit.' }
    if (-not $Worker.Failure -and $Worker.Process.HasExited -and $Worker.Process.ExitCode -ne 0) { $Worker.Failure = "Hardware collector exited with code $($Worker.Process.ExitCode)." }
    $workerTimedOut = $Worker.Process.HasExited -and $Worker.Process.ExitCode -eq 4 -and -not $Expired
    if ($workerTimedOut) { $Worker.Failure = 'Hardware collector stopped after a timeout.' }
    if ($Worker.Process.HasExited -and $Worker.Process.ExitCode -in @(5, -1073741801, -2147024882)) {
        $Fatal = 'Hardware collector encountered an out-of-memory failure; remaining collection requires a fresh scan process.'
        $null = Request-VcfUpgradePrecheckMemoryRecovery -State (Get-VcfUpgradePrecheckMemoryPressureState)
    }
    $missing = @($Worker.Hosts | Where-Object { -not $Context.EsxHostHardwareDetailCache.ContainsKey($_.CacheKey) })
    if (-not $Fatal -and $missing.Count -gt 0 -and -not $Worker.StartedHost) { $Fatal = 'Hardware collector failed before starting host collection.' }
    if (-not $Fatal -and -not $Worker.Retry -and $missing.Count -gt 0) {
        Write-LogMessage -Type WARNING -Message "Automatically retrying $($missing.Count) unfinished hardware host(s) once in fresh collector processes; completed inventory is retained."
    }
    foreach ($hostEntryItem in $missing) {
        if (-not $Fatal -and -not $Worker.Retry) { $Queue.Enqueue([PSCustomObject]@{ Hosts = @($hostEntryItem); Retry = $true }) }
        else {
            $message = $Worker.Failure
            if ($Fatal) { $message = $Fatal }
            if (-not $message) { $message = 'Hardware collector returned no result for this host.' }
            if ($Worker.Retry) { $message = "$message No further collector retries remain for this host." }
            $failure = New-VcfUpgradePrecheckHardwareCollectionError -Message $message
            if ($workerTimedOut -and -not $Fatal -and $Worker.Section -eq 'VsanUsage') {
                $failure | Add-Member -NotePropertyName RemoteEvidenceUnavailable -NotePropertyValue $true
            }
            $Context.EsxHostHardwareDetailCache[$hostEntryItem.CacheKey] = $failure
        }
    }
    Write-LogMessage -Type DEBUG -Message "VCF_HARDWARE_BATCH $(@{ Pid = $Worker.Process.Id; Section = $Worker.Section; Hosts = $Worker.Hosts.Count; Returned = $Worker.Seen.Count; Retry = $Worker.Retry; PeakMiB = [Math]::Round($Worker.PeakMiB, 2); Failure = $Worker.Failure } | ConvertTo-Json -Compress)"
    $null = $Running.Remove($Worker)
    try { Stop-VcfUpgradePrecheckHardwareProcess -State $Worker }
    catch {
        $Context | Add-Member -NotePropertyName HardwareCollectorCleanupFailure -NotePropertyValue $_.Exception.Message -Force
        throw
    }
    return [PSCustomObject]@{Fatal=$Fatal}
}
function Invoke-VcfUpgradePrecheckHardwareProcessPool {
    <#
        .SYNOPSIS
        Processes every requested host through bounded disposable collectors.
        .DESCRIPTION
        Retries missing results from a crashed batch once per host in fresh processes. Systemic
        startup errors stop new requests. Completed results survive sibling process failures.
        .PARAMETER BatchSize
        Maximum hosts handled before a collector retires.
        .PARAMETER Context
        Scan context owning the shared hardware cache.
        .PARAMETER HostEntry
        Unique plain host identities and cache keys.
        .PARAMETER MaxProcesses
        Independent upper bound on simultaneous collector processes.
        .PARAMETER Request
        Shared immutable connection and logging configuration.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHardwareProcessPool -Context $context -HostEntry $hosts -Request $request
        .NOTES
        Process lifetime, batch size, and concurrency are bounded separately.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [ValidateRange(1, 64)] [Int]$BatchSize = 16,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$HostEntry,
        [Parameter()] [ValidateRange(1, 8)] [Int]$MaxProcesses = 4,
        [Parameter(Mandatory = $true)] [PSObject]$Request
    )

    if ($Context.HardwareCollectorCleanupFailure) { throw [InvalidOperationException]::new([String]$Context.HardwareCollectorCleanupFailure) }
    $queue = [Collections.Generic.Queue[Object]]::new()
    for ($offset = 0; $offset -lt $HostEntry.Count; $offset += $BatchSize) {
        $last = [Math]::Min($offset + $BatchSize, $HostEntry.Count) - 1
        $queue.Enqueue([PSCustomObject]@{ Hosts = @($HostEntry[$offset..$last]); Retry = $false })
    }
    $running = [Collections.Generic.List[Object]]::new()
    $fatal = ''
    $scanStartedAt = [DateTime]::UtcNow
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $initialCacheCount = $Context.EsxHostHardwareDetailCache.Count
    $lastCompleted = -1
    $nextProgress = 0L
    try {
        while ($queue.Count -gt 0 -or $running.Count -gt 0) {
            while (-not $fatal -and $queue.Count -gt 0 -and $running.Count -lt $MaxProcesses) {
                $batch = $queue.Dequeue()
                $timeout = 600
                try {
                    $collector = Start-VcfUpgradePrecheckHardwareProcess -HostEntry $batch.Hosts -Request $Request -Retry:$batch.Retry -TimeoutSeconds $timeout
                    $running.Add($collector)
                }
                catch {
                    $fatal = "Could not start hardware collector: $($_.Exception.Message)"
                    foreach ($hostEntryItem in $batch.Hosts) {
                        $Context.EsxHostHardwareDetailCache[$hostEntryItem.CacheKey] = New-VcfUpgradePrecheckHardwareCollectionError -Message $fatal
                    }
                }
            }
            foreach ($worker in @($running.ToArray())) {
                try { Read-VcfUpgradePrecheckHardwareProcess -Context $Context -State $worker }
                catch { $worker.Failure = "Invalid hardware collector response: $($_.Exception.Message)" }
                if ($worker.Fatal) { $fatal = $worker.Fatal }
                $expired = [DateTime]::UtcNow -ge $worker.Deadline
                if (-not $fatal -and -not $expired -and -not $worker.Failure -and -not ($worker.Process.HasExited -and $worker.OutDone -and $worker.ErrDone)) { continue }
                $completion = Complete-VcfUpgradePrecheckHardwareCollector -Context $Context -Worker $worker -Fatal $fatal -Queue $queue -Running $running -Expired:$expired
                $fatal = $completion.Fatal
            }
            if ($fatal) {
                while ($queue.Count -gt 0) {
                    foreach ($hostEntryItem in $queue.Dequeue().Hosts) { $Context.EsxHostHardwareDetailCache[$hostEntryItem.CacheKey] = New-VcfUpgradePrecheckHardwareCollectionError -Message $fatal }
                }
            }
            $completed = [Math]::Min($HostEntry.Count, $Context.EsxHostHardwareDetailCache.Count - $initialCacheCount)
            if ($completed -ne $lastCompleted -or $clock.ElapsedMilliseconds -ge $nextProgress) {
                Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $completed -Total $HostEntry.Count -Label 'Hardware inventory' -Unit hosts -ScanStartedAt $scanStartedAt -BatchSize $MaxProcesses
                $lastCompleted = $completed
                $nextProgress = $clock.ElapsedMilliseconds + 5000
            }
            if ($running.Count -gt 0) { Start-Sleep -Milliseconds 50 }
        }
    } finally {
        $cleanupFailure = $null
        foreach ($worker in $running) {
            try { Stop-VcfUpgradePrecheckHardwareProcess -State $worker }
            catch {
                if ($null -eq $cleanupFailure) { $cleanupFailure = $_ }
                $Context | Add-Member -NotePropertyName HardwareCollectorCleanupFailure -NotePropertyValue $_.Exception.Message -Force
            }
        }
        if ($null -ne $cleanupFailure) { throw $cleanupFailure }
    }
    Assert-VcfUpgradePrecheckNoMemoryPressure
    Write-LogMessage -Type DEBUG -Message "Hardware process collection finished: hosts=$($HostEntry.Count), elapsedMs=$($clock.ElapsedMilliseconds)."
}
#endregion
