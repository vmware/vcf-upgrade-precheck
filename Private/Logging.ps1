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
#region Logging

function Protect-VcfUpgradePrecheckLogMessage {

    <#
        .SYNOPSIS
        Redacts known secret-bearing patterns from a message before it is logged or reported.

        .DESCRIPTION
        A denylist of known secret-bearing patterns (HTTP Authorization headers, Basic/Bearer
        auth schemes, JSON password/token fields). This is a defense-in-depth backstop, not the
        primary control—the primary control is that this module never builds a command string
        or log message containing a plaintext secret in the first place (guest-ops credentials
        are passed via -GuestCredential parameter binding, never embedded in ScriptText).
        Applied to every message Write-LogMessage writes, and to Exception text before it is
        placed in a VcfUpgradePrecheck.Result.

        .PARAMETER Message
        The raw message text.

        .OUTPUTS
        [String] the redacted message.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Message
    )

    $secretField = '[a-z0-9_-]*(?:password|passwd|pwd|token|secret|api[_-]?key)'
    $redacted = [Regex]::Replace($Message, '(?<prefix>(?<key>"(?:\\.|[^"\\])*")\s*:\s*)"(?:\\.|[^"\\])*"', {
        Param($field)
        $key = $field.Groups['key'].Value
        if ($key.Contains('\')) { $key = ConvertFrom-Json -InputObject $key } else { $key = $key.Trim('"') }
        $key = $key.ToLowerInvariant() -replace '[^a-z0-9]', ''
        if ($key -match '(?:password|passwd|pwd|token|secret|apikey)$' -or $key -in @('authorization', 'cookie', 'setcookie')) { return "$($field.Groups['prefix'].Value)`"[REDACTED]`"" }
        return $field.Value
    })
    $redacted = $redacted -replace '(?i)\b((?:Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token|Access-Token)\s*:\s*)[^\r\n]+', '$1[REDACTED]'
    $redacted = $redacted -replace '(?i)\b(Basic|Bearer)\s+\S+', '$1 [REDACTED]'
    $redacted = $redacted -replace "(?i)(`"${secretField}`"\s*:\s*)`"(?:\\.|[^`"\\])*`"", '$1"[REDACTED]"'
    $redacted = $redacted -replace "(?i)('${secretField}'\s*:\s*)'(?:\\.|[^'\\])*'", "`$1'[REDACTED]'"
    $redacted = $redacted -replace "(?i)(\\`"${secretField}\\`"\s*:\s*)\\`".*?\\`"", '$1\"[REDACTED]\"'
    $redacted = $redacted -replace "(?i)((?:&quot;|&#0*34;|&#x0*22;)${secretField}(?:&quot;|&#0*34;|&#x0*22;)\s*:\s*)(?:&quot;|&#0*34;|&#x0*22;).*?(?:&quot;|&#0*34;|&#x0*22;)", '$1&quot;[REDACTED]&quot;'
    $redacted = $redacted -replace "(?i)((?<![\w-])(?:--password|-GuestPassword|-w|-p)(?:\s+|=)|(?<![\w`"'])\b${secretField}\s*[:=]\s*)(?:`"(?:\\.|[^`"\\])*`"|'(?:\\.|[^'\\])*'|\S+)", '$1[REDACTED]'
    $redacted = $redacted -replace '(?i)(https?://[^/\s:@]+:)[^@\s/]+(@)', '$1[REDACTED]$2'
    return $redacted
}
function Write-VcfUpgradePrecheckResourceSnapshot {

    <#
        .SYNOPSIS
        Records bounded process and workload counters in the engine log.
        .DESCRIPTION
        Emits one VCF_PERF JSON record without collecting garbage or enumerating host/device data.
        ManagedMiB estimates currently allocated managed memory; GcCommittedMiB records committed
        GC memory. WorkingSetMiB and PrivateMiB describe this process, not the whole application.
        Sampling is best effort and never changes check results. No sample is taken without file logging.
        .PARAMETER CheckId
        Check identifier; defaults to the active check when omitted.
        .PARAMETER Context
        Optional run context supplying cache entry counts.
        .PARAMETER Counters
        Numeric workload counters. Only the documented internal counter names are accepted.
        .PARAMETER Scope
        Optional owning vCenter FQDN.
        .PARAMETER Stage
        Lifecycle boundary or periodic worker sample.
        .EXAMPLE
        Write-VcfUpgradePrecheckResourceSnapshot -Stage check-start -CheckId esx_host_connectivity
        .NOTES
        Credentials, arbitrary strings and report contents are excluded from Counters.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$CheckId = '',
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Hashtable]$Counters = @{},
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$Scope = '',
        [Parameter(Mandatory = $true)] [ValidateSet('check-start', 'check-result', 'workers-start', 'workers-progress', 'workers-end', 'report-serialize', 'report-write', 'cleanup-start', 'cleanup-end')] [String]$Stage
    )

    if ([String]::IsNullOrEmpty($Script:VcfUpgradePrecheckLogFilePath)) { return }
    $process = $null
    try {
        if (-not $CheckId) { $CheckId = [String]$Script:VcfUpgradePrecheckCurrentCheckId }
        $process = [Diagnostics.Process]::GetCurrentProcess()
        $gc = [GC]::GetGCMemoryInfo()
        $sample = [Ordered]@{
            Stage = $Stage; CheckId = $CheckId; Pid = $PID
            ManagedMiB = [Math]::Round([GC]::GetTotalMemory($false) / 1MB, 2)
            WorkingSetMiB = [Math]::Round($process.WorkingSet64 / 1MB, 2)
            PrivateMiB = [Math]::Round($process.PrivateMemorySize64 / 1MB, 2)
            CpuSeconds = [Math]::Round($process.TotalProcessorTime.TotalSeconds, 3)
            GcCommittedMiB = [Math]::Round($gc.TotalCommittedBytes / 1MB, 2)
            LastGcHeapMiB = [Math]::Round($gc.HeapSizeBytes / 1MB, 2)
            LastGcFragmentedMiB = [Math]::Round($gc.FragmentedBytes / 1MB, 2)
            GcAvailableMemoryMiB = [Math]::Round($gc.TotalAvailableMemoryBytes / 1MB, 2)
            Gen0Collections = [GC]::CollectionCount(0); Gen1Collections = [GC]::CollectionCount(1); Gen2Collections = [GC]::CollectionCount(2)
        }
        if ($Scope) { $sample.Scope = $Scope }
        if ($null -ne $Context) {
            $sample.CachedHardwareHosts = [Int]$Context.EsxHostHardwareDetailCache.Count
            $sample.InventoryCacheEntries = [Int]$Context.InventorySnapshotCache.Count
            $sample.VsanDiskGroupCacheEntries = [Int]$Context.VsanDiskGroupInventoryCache.Count
        }
        $allowed = @('ElapsedMs', 'HostCount', 'CompletedHosts', 'QueuedHosts', 'WorkerLimit', 'ConnectionsOpened', 'TotalHostMs', 'MaxHostMs', 'ResultCount', 'Rows', 'HostDetails', 'CacheHits', 'SerializedResults', 'JsonCharacters', 'CheckpointWritten', 'CleanupDeferred')
        foreach ($name in $allowed) {
            $value = $Counters[$name]
            if ($value -is [Bool] -or $value -is [Int] -or $value -is [Int64] -or $value -is [Double] -or $value -is [Decimal]) { $sample[$name] = $value }
        }
        Write-LogMessage -Type DEBUG -FileOnly -Message "VCF_PERF $($sample | ConvertTo-Json -Compress)"
    } catch {
        try { Write-LogMessage -Type DEBUG -FileOnly -Message "VCF_PERF unavailable stage=$Stage type=$($_.Exception.GetType().Name)" } catch { return }
    } finally {
        if ($null -ne $process) { $process.Dispose() }
    }
}
function Write-VcfUpgradePrecheckOperationEvent {

    <#
        .SYNOPSIS
        Records a bounded operation boundary before entering external SDK code.
        .DESCRIPTION
        Unpaired start events identify calls active at a fatal process exit. Records only caller
        locations and numeric resource counters; never serializes parameters or SDK objects.
        .PARAMETER ElapsedMilliseconds
        Duration at completion, or zero at entry.
        .PARAMETER Id
        Correlation identity shared by operation events.
        .PARAMETER Operation
        Internal operation label without secrets.
        .PARAMETER Phase
        Operation lifecycle boundary.
        .EXAMPLE
        Write-VcfUpgradePrecheckOperationEvent -Id $id -Operation 'esxcli network nic get' -Phase start
        .NOTES
        Diagnostic collection is best effort and does not force garbage collection.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [Double]$ElapsedMilliseconds = 0,
        [Parameter(Mandatory = $true)] [String]$Id,
        [Parameter(Mandatory = $true)] [String]$Operation,
        [Parameter(Mandatory = $true)] [ValidateSet('start', 'complete', 'failed', 'timeout')] [String]$Phase
    )

    if ([String]::IsNullOrEmpty($Script:VcfUpgradePrecheckLogFilePath)) { return }
    try {
        $frames = @(Get-PSCallStack | Select-Object -Skip 1 -First 4 | ForEach-Object {
            [PSCustomObject]@{ Function = $_.FunctionName; File = $_.ScriptName; Line = $_.ScriptLineNumber }
        })
        $sample = [Ordered]@{
            Id = $Id; Phase = $Phase; Operation = $Operation; Pid = $PID
            CheckId = [String]$Script:VcfUpgradePrecheckCurrentCheckId
            Runspace = [Runspace]::DefaultRunspace.InstanceId.ToString()
            Thread = [Environment]::CurrentManagedThreadId
            ElapsedMs = [Math]::Round($ElapsedMilliseconds, 2)
            ManagedMiB = [Math]::Round([GC]::GetTotalMemory($false) / 1MB, 2)
            Callers = $frames
        }
        Write-LogMessage -Type DEBUG -FileOnly -Message "VCF_OPERATION $($sample | ConvertTo-Json -Depth 5 -Compress)"
    } catch {
        return
    }
}
function Write-LogMessage {

    <#
        .SYNOPSIS
        Writes a timestamped, type-prefixed log message to console and/or log file.

        .DESCRIPTION
        Screen output is filtered by the configured log level threshold (set via
        Initialize-VcfUpgradePrecheckLogging). Only messages at or above the configured level are
        displayed on the console. All messages are always written to the log file regardless
        of level, so DEBUG context needed to diagnose a run is never silently discarded. When
        the orchestrator is executing a check, it sets $Script:VcfUpgradePrecheckCurrentCheckId to
        that check's ID, and every message logged during execution is tagged with
        "[<CheckId>]" so a given log line can be traced back to the check that produced it.

        .PARAMETER Type
        Message type: DEBUG, INFO, ADVISORY, WARNING, ERROR. INFO and ADVISORY share a filtering level.

        .PARAMETER Message
        The message text. Never pass a plaintext secret.

        .PARAMETER NoNewline
        Holds the line open: the console line is not terminated and the log file entry is
        deferred until the next call, which either completes it (-Continuation) or flushes it
        as-is before writing its own line. When stdout is redirected (the report server reads
        it through a pipe), the console text is held until the line completes and written as
        one line, so output from parallel workers cannot split it.

        .PARAMETER Continuation
        Appends the message to the line left open by a preceding -NoNewline call, so both
        appear as one console line and one log file entry. Writes a normal line when none is open.

        .PARAMETER FileOnly
        Writes the line to the log file without printing it to the console. Used for run progress
        that the console already shows through its own formatted output.

        .EXAMPLE
        Write-LogMessage -Type INFO -Message "Connected to SDDC Manager vcf01-sddcmgr01."

        .EXAMPLE
        Write-LogMessage -Type INFO -NoNewline -Message "Checking credentials for VCF Operations at ops01..."
        Write-LogMessage -Type INFO -Continuation -Message "authenticated."

        .EXAMPLE
        Write-LogMessage -Type ERROR -Message "Check sddc_lock_table failed: $($_.Exception.Message)"
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('DEBUG', 'INFO', 'ADVISORY', 'WARNING', 'ERROR')] [String]$Type,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Message,
        [Parameter(Mandatory = $false)] [Switch]$NoNewline,
        [Parameter(Mandatory = $false)] [Switch]$Continuation,
        [Parameter(Mandatory = $false)] [Switch]$FileOnly
    )

    $levelOrder = @{ 'DEBUG' = 0; 'INFO' = 1; 'ADVISORY' = 1; 'WARNING' = 2; 'ERROR' = 3 }
    $configuredLevel = if ($Script:VcfUpgradePrecheckLogLevel) { $Script:VcfUpgradePrecheckLogLevel } else { 'INFO' }
    $aboveScreenThreshold = $levelOrder[$Type] -ge $levelOrder[$configuredLevel]

    $sanitizedMessage = Protect-VcfUpgradePrecheckLogMessage -Message $Message
    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
    $checkTag = if ($Script:VcfUpgradePrecheckCurrentCheckId) { " [$($Script:VcfUpgradePrecheckCurrentCheckId)]" } else { '' }
    $formattedMessage = "[$timestamp] [$Type]$checkTag $sanitizedMessage"

    $openLine = $Script:VcfUpgradePrecheckOpenLogLine
    $openLineOnScreen = $Script:VcfUpgradePrecheckOpenLogLineOnScreen
    $Script:VcfUpgradePrecheckOpenLogLine = $null
    $Script:VcfUpgradePrecheckOpenLogLineOnScreen = $false

    $liveScreen = -not (Test-VcfUpgradePrecheckOutputRedirected)
    $screenText = $formattedMessage
    if ($openLine -and $Continuation) {
        $formattedMessage = "$openLine $sanitizedMessage"
        $screenText = if ($liveScreen) { " $sanitizedMessage" } else { $formattedMessage }
    } elseif ($openLine) {
        if ($openLineOnScreen) {
            if ($liveScreen) { Write-Host '' } else { Write-Host $openLine }
        }
        Write-VcfUpgradePrecheckLogFileLine -Line $openLine
    }

    $screenColor = @{ 'DEBUG' = 'Gray'; 'INFO' = 'White'; 'ADVISORY' = 'White'; 'WARNING' = 'Yellow'; 'ERROR' = 'Red' }[$Type]
    $writeToScreen = -not $FileOnly -and ($aboveScreenThreshold -or ($openLine -and $Continuation -and $openLineOnScreen))
    if ($writeToScreen -and -not ($NoNewline -and -not $liveScreen)) {
        Write-Host $screenText -ForegroundColor $screenColor -NoNewline:$NoNewline
    }

    if ($NoNewline) {
        $Script:VcfUpgradePrecheckOpenLogLine = $formattedMessage
        $Script:VcfUpgradePrecheckOpenLogLineOnScreen = [Bool]$writeToScreen
        return
    }
    Write-VcfUpgradePrecheckLogFileLine -Line $formattedMessage
}
function Test-VcfUpgradePrecheckOutputRedirected {

    <#
        .SYNOPSIS
        Returns whether standard output is redirected to a pipe or file.

        .OUTPUTS
        [Bool] True when stdout is redirected.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param ()

    return [Console]::IsOutputRedirected
}
function Write-VcfUpgradePrecheckLogFileLine {

    <#
        .SYNOPSIS
        Appends one formatted line to the VcfUpgradePrecheck log file, if logging is initialized.

        .DESCRIPTION
        Creates the file with owner-only permissions on non-Windows platforms. Each line is
        written with a single append call under a named mutex, because .NET append-mode streams on
        Linux and macOS seek to the end when opened and parallel worker runspaces would otherwise
        overwrite one another's lines. Failures to write are reported on the console and never thrown.

        .PARAMETER Line
        The fully formatted log line.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Line
    )

    if (-not $Script:VcfUpgradePrecheckLogFilePath) { return }
    $mutex = $null
    $hasMutex = $false
    try {
        $pathHash = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Script:VcfUpgradePrecheckLogFilePath))).Replace('-', '')
        $mutex = [System.Threading.Mutex]::new($false, "VcfUpgradePrecheckLog_$pathHash")
        try { $hasMutex = $mutex.WaitOne() } catch [System.Threading.AbandonedMutexException] { $hasMutex = $true }

        $fileExists = Test-Path -LiteralPath $Script:VcfUpgradePrecheckLogFilePath
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Line + [Environment]::NewLine)
        $stream = [System.IO.FileStream]::new($Script:VcfUpgradePrecheckLogFilePath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }

        if (-not $fileExists -and $PSVersionTable.Platform -ne 'Win32NT') {
            & chmod 600 $Script:VcfUpgradePrecheckLogFilePath 2>$null
        }
    } catch {
        # The logger cannot report its own write failure through itself
        Write-Host "Warning: Could not write to log file: $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
        if ($hasMutex) { $mutex.ReleaseMutex() }
        if ($mutex) { $mutex.Dispose() }
    }
}
function Get-VcfUpgradePrecheckLogDirectory {

    <#
        .SYNOPSIS
        Returns the directory where VcfUpgradePrecheck logs are written.

        .DESCRIPTION
        Returns the configured log directory if logging has been initialized, otherwise
        the default Logs/ directory relative to the module installation directory. Useful
        for the bundled Python report server, which tails the same log directory.

        .OUTPUTS
        [String] Fully qualified path to the log directory.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    if ($Script:VcfUpgradePrecheckLogDirectory) {
        return $Script:VcfUpgradePrecheckLogDirectory
    }

    return Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'Logs'
}
function Initialize-VcfUpgradePrecheckLogging {

    <#
        .SYNOPSIS
        Initializes logging for a VcfUpgradePrecheck run.

        .DESCRIPTION
        Resolves the log directory (explicit param > $env:VcfUpgradePrecheckBaseDirectory\Logs),
        creates it with owner-only permissions if missing, and opens a new dated log file.
        All severities are always written to the file; only messages at or above LogLevel
        are echoed to the console.

        .PARAMETER LogDirectory
        Absolute or relative path to the log directory. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory. Throws if neither is available.

        .PARAMETER LogLevel
        Minimum log level to display on console: DEBUG, INFO, ADVISORY, WARNING, ERROR.
        INFO and ADVISORY share a filtering level. Default INFO.

        .OUTPUTS
        [String] Absolute path to the active log file.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$LogDirectory = '',
        [Parameter(Mandatory = $false)] [ValidateSet('DEBUG', 'INFO', 'ADVISORY', 'WARNING', 'ERROR')] [String]$LogLevel = 'INFO'
    )

    $Script:VcfUpgradePrecheckLogLevel = $LogLevel

    if ([String]::IsNullOrWhiteSpace($LogDirectory)) {
        if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            throw [System.InvalidOperationException]::new(
                "`$env:$($Script:VCF_UPGRADE_PRECHECK_ENV_VAR) is not set. Run Initialize-VcfUpgradePrecheck before starting a precheck run, or pass -LogDirectory explicitly."
            )
        }
        $Script:VcfUpgradePrecheckLogDirectory = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath $Script:CHECK_LOGS_DIR_NAME
    } elseif ([System.IO.Path]::IsPathRooted($LogDirectory)) {
        $Script:VcfUpgradePrecheckLogDirectory = $LogDirectory
    } else {
        $Script:VcfUpgradePrecheckLogDirectory = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath $LogDirectory
    }

    if (-not (Test-Path -LiteralPath $Script:VcfUpgradePrecheckLogDirectory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $Script:VcfUpgradePrecheckLogDirectory -Force
        if ($PSVersionTable.Platform -ne 'Win32NT') {
            & chmod 700 $Script:VcfUpgradePrecheckLogDirectory 2>$null
        }
    }

    # Naming uses a PascalCase prefix, ISO-like hyphenated date, one file per calendar day,
    # and no per-run ID in the name.
    $fileTimeStamp = (Get-Date).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    $Script:VcfUpgradePrecheckLogFilePath = Join-Path -Path $Script:VcfUpgradePrecheckLogDirectory -ChildPath "VcfUpgradePrecheckEngine-$fileTimeStamp.log"

    if (-not (Test-Path -LiteralPath $Script:VcfUpgradePrecheckLogFilePath)) {
        New-Item -ItemType File -Path $Script:VcfUpgradePrecheckLogFilePath -Force | Out-Null
    }

    return $Script:VcfUpgradePrecheckLogFilePath
}
function Start-VcfUpgradePrecheckRunLogging {

    <#
        .SYNOPSIS
        Starts best-effort engine file logging for a run.

        .DESCRIPTION
        Initializes the daily engine log and writes the runtime banner when VcfUpgradePrecheckBaseDirectory
        is set. Failures are logged and never abort the run.

        .EXAMPLE
        Start-VcfUpgradePrecheckRunLogging
    #>

    [CmdletBinding()]
    Param ()

    if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) { return }
    try {
        Initialize-VcfUpgradePrecheckLogging | Out-Null
        Write-VcfUpgradePrecheckRuntimeInfo
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not initialize file logging: $($_.Exception.Message)"
    }
}
function Write-VcfUpgradePrecheckRuntimeInfo {

    <#
        .SYNOPSIS
        Logs PowerShell, PowerCLI, VcfUpgradePrecheck module, and environment information to the log.

        .DESCRIPTION
        Writes a single INFO log line with PowerShell version, VMware PowerCLI version,
        VcfUpgradePrecheck module version, Python version, and OS. Called once per precheck run
        immediately after Initialize-VcfUpgradePrecheckLogging. Detects Python version from the
        environment variable if set, otherwise attempts to query the python3, python, or py
        executable on PATH, logging a DEBUG line with the reason when detection fails.
        Non-fatal — continues even if detection fails.

        .EXAMPLE
        Initialize-VcfUpgradePrecheckLogging -LogDirectory $LogDirectory | Out-Null
        Write-VcfUpgradePrecheckRuntimeInfo
    #>

    [CmdletBinding()]
    Param ()

    try {
        $pcliMod = Get-Module -Name 'VCF.PowerCLI' -ListAvailable -ErrorAction SilentlyContinue |
            Sort-Object { [Version]$_.Version } -Descending | Select-Object -First 1
        $checkMod = Get-Module -Name 'VcfUpgradePrecheck' -ErrorAction SilentlyContinue
        $pcliVer = if ($pcliMod) { $pcliMod.Version.ToString() } else { 'not loaded' }
        $checkVer = if ($checkMod) { $checkMod.Version.ToString() } else { 'unknown' }

        # Detect Python version from environment variable or by querying executable
        $pyVer = 'unknown'
        if ($env:VCF_UPGRADE_PRECHECK_PYTHON_VERSION) {
            $pyVer = $env:VCF_UPGRADE_PRECHECK_PYTHON_VERSION
        } else {
            try {
                $pythonExe = @('python3', 'python', 'py') |
                    Where-Object { $null -ne (Get-Command $_ -ErrorAction SilentlyContinue) } |
                    Select-Object -First 1
                if ($pythonExe) {
                    $pyVersionOutput = & $pythonExe --version 2>&1
                    if ($pyVersionOutput -match '(\d+\.\d+(?:\.\d+)?)') {
                        $pyVer = $matches[1]
                    } else {
                        Write-LogMessage -Type DEBUG -Message "Python detection: '$pythonExe --version' produced unparsable output '$pyVersionOutput'"
                    }
                } else {
                    Write-LogMessage -Type DEBUG -Message 'Python detection: no python3, python, or py executable found on PATH'
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Python detection failed: $($_.Exception.Message)"
            }
        }

        # $PSVersionTable.OS reports the kernel build (e.g. "10.0.20348"), which is ambiguous
        # between Windows Server 2022 and Windows 10/11 21H2+. ProductName from the registry
        # disambiguates on Windows; other platforms keep the $PSVersionTable.OS string.
        $osInfo = $PSVersionTable.OS
        if ($PSVersionTable.Platform -eq 'Win32NT') {
            try {
                $winVer = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
                if ($winVer.ProductName) {
                    $osInfo = "$($winVer.ProductName) $($winVer.CurrentBuildNumber)"
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Windows ProductName detection failed: $($_.Exception.Message)"
            }
        }

        Write-LogMessage -Type INFO -Message "Runtime: PowerShell=$($PSVersionTable.PSVersion) | VCF.PowerCLI=$pcliVer | VcfUpgradePrecheck=v$checkVer | Python=$pyVer | OS=$osInfo | .NET=$([Runtime.InteropServices.RuntimeInformation]::FrameworkDescription) | Architecture=$([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture)"
    } catch {
        # Non-fatal: still log even if something fails above
        Write-LogMessage -Type INFO -Message "Runtime: PowerShell=$($PSVersionTable.PSVersion) | VCF.PowerCLI=unknown | VcfUpgradePrecheck=unknown | Python=unknown | OS=$($PSVersionTable.OS)"
    }

    Write-VcfUpgradePrecheckProcessIdentityInfo
}
function Write-VcfUpgradePrecheckProcessIdentityInfo {

    <#
        .SYNOPSIS
        Logs the current process identity, elevation, and PowerCLI configuration scopes.

        .DESCRIPTION
        Writes a single DEBUG log line with the current OS account, whether it is elevated,
        and the Session/User/AllUsers-scope InvalidCertificateAction/DefaultVIServerMode
        values as seen by this process. Read-only - never changes any configuration.
        Called once per run from Write-VcfUpgradePrecheckRuntimeInfo.

        PowerCLI's documented precedence is Session (highest) > User > AllUsers (lowest) - a
        set Session value should already win regardless of User/AllUsers. But Session is
        per-process and in-memory only, never persisted to disk, so a launcher subprocess (a
        fresh "pwsh -NoProfile -NonInteractive" per check run) never inherits the operator's own
        interactive-shell Session setting - it starts with Session unset and should then fall
        through to User, then AllUsers. Confirmed against a customer environment where that
        fallthrough did not happen for Invoke-VMScript guest-ops specifically: Session was unset
        in the subprocess, User had no override, and AllUsers reported "Ignore", yet guest-ops
        calls still failed TLS validation until the User scope was set explicitly
        (Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction Ignore). So this logs a
        WARNING whenever Session has no override of its own, User has no override either, and
        AllUsers is "Ignore" - the one combination where the documented fallthrough to AllUsers
        is known not to reliably apply to guest-ops calls.

        .EXAMPLE
        Write-VcfUpgradePrecheckProcessIdentityInfo
    #>

    [CmdletBinding()]
    Param ()

    try {
        $identityName = 'unknown'
        $isElevated = 'unknown'
        if ($PSVersionTable.Platform -eq 'Win32NT') {
            # $env:USERDOMAIN/$env:USERNAME avoid the SID-to-account-name LSA lookup that
            # WindowsIdentity.GetCurrent().Name performs, which can hang when AD/DNS is unreachable.
            $identityName = "$env:USERDOMAIN\$env:USERNAME"
            $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } else {
            $identityName = & whoami 2>$null
            $isElevated = ($env:SUDO_USER -or ($null -ne (& id -u 2>$null) -and (& id -u 2>$null) -eq '0'))
        }

        $sessionConfig = Get-PowerCLIConfiguration -Scope Session -ErrorAction SilentlyContinue
        $userConfig = Get-PowerCLIConfiguration -Scope User -ErrorAction SilentlyContinue
        $allUsersConfig = Get-PowerCLIConfiguration -Scope AllUsers -ErrorAction SilentlyContinue

        Write-LogMessage -Type DEBUG -Message "Process identity=$identityName | Elevated=$isElevated | PowerCLI Session(InvalidCertificateAction=$($sessionConfig.InvalidCertificateAction), DefaultVIServerMode=$($sessionConfig.DefaultVIServerMode)) | User(InvalidCertificateAction=$($userConfig.InvalidCertificateAction), DefaultVIServerMode=$($userConfig.DefaultVIServerMode)) | AllUsers(InvalidCertificateAction=$($allUsersConfig.InvalidCertificateAction), DefaultVIServerMode=$($allUsersConfig.DefaultVIServerMode))"

        $sessionHasNoOverride = [String]::IsNullOrWhiteSpace($sessionConfig.InvalidCertificateAction) -or $sessionConfig.InvalidCertificateAction -eq 'Unset'
        $userHasNoOverride = [String]::IsNullOrWhiteSpace($userConfig.InvalidCertificateAction) -or $userConfig.InvalidCertificateAction -eq 'Unset'
        if ($sessionHasNoOverride -and $userHasNoOverride -and $allUsersConfig.InvalidCertificateAction -eq 'Ignore') {
            Write-LogMessage -Type WARNING -Message 'PowerCLI InvalidCertificateAction is "Ignore" at AllUsers scope only - Session and User have no override in this process. Guest-ops calls (Invoke-VMScript) have been observed to not reliably fall through to AllUsers the way PowerCLI''s documented Session > User > AllUsers precedence implies, and can still fail TLS certificate validation. If a guest-ops call fails with a certificate error, run: Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction Ignore'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Process identity/PowerCLI configuration detection failed: $($_.Exception.Message)"
    }
}

#endregion Logging
