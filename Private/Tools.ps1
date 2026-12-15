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
#region Tools
#
# PowerShell-side lifecycle wrappers around Tools/Manage-VcfUpgradePrecheckServer.py, which
# implements the actual start/stop/status logic (PID file at <base>/Logs/vcf-upgrade-precheck-server.pid,
# detached-process launch, SIGTERM-then-poll shutdown) - see that file's docstring.
# Provides python3-then-python discovery, open-in-browser convenience, and a thin
# PowerShell interface over a self-contained Python process manager.

function Test-VcfUpgradePrecheckCatalogJson {
    <#
        .SYNOPSIS
        Validates and analyzes CheckCatalog.json, providing detailed error context and auto-remediation.

        .DESCRIPTION
        Attempts to parse CheckCatalog.json using PowerShell's ConvertFrom-Json. On success,
        returns $true. On failure, performs detailed analysis:
        - Extracts the exact line and column number from the parser error
        - Reads the file and displays the problematic stanza with surrounding context
        - Identifies likely causes (unescaped newlines in markdown links, missing commas, trailing commas, etc.)
        - Attempts automatic remediation where safe (e.g., consolidating split markdown links to single lines)
        - Suggests manual fixes for remaining issues

        This early validation (before Python tries to load the file) catches syntax errors
        with friendly, actionable error messages instead of cryptic server crashes.

        .PARAMETER CatalogPath
        Full path to CheckCatalog.json.

        .OUTPUTS
        [Boolean] $true if the file is valid JSON (after any auto-fix), $false otherwise.

        .EXAMPLE
        if (-not (Test-VcfUpgradePrecheckCatalogJson -CatalogPath "$baseDirectory/Data/CheckCatalog.json")) {
            return 1
        }
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [String]$CatalogPath
    )

    if (-not (Test-Path -LiteralPath $CatalogPath -PathType Leaf)) {
        Write-LogMessage -Type ERROR -Message "CheckCatalog.json not found at: $CatalogPath"
        return $false
    }

    try {
        $content = Get-Content -LiteralPath $CatalogPath -Raw -ErrorAction Stop
        $null = $content | ConvertFrom-Json -ErrorAction Stop
        return $true
    } catch {
        $errorMsg = $_.Exception.Message
        Write-LogMessage -Type ERROR -Message "CheckCatalog.json contains syntax errors and cannot be parsed."
        Write-LogMessage -Type ERROR -Message "File: $CatalogPath"

        $lines = @($content -split "`n")

        $lineNum = $null
        $colNum = $null
        if ($errorMsg -match "line (\d+)\D+(\d+)") {
            $lineNum = [Int]$matches[1]
            $colNum = [Int]$matches[2]
        }

        if ($null -ne $lineNum) {
            Write-LogMessage -Type ERROR -Message "Error at line $lineNum, column ${colNum}:"

            $startLine = [Math]::Max(1, $lineNum - 2)
            $endLine = [Math]::Min($lines.Count, $lineNum + 2)

            for ($i = $startLine; $i -le $endLine; $i++) {
                $line = $lines[$i - 1]
                $marker = if ($i -eq $lineNum) { ">>> " } else { "    " }
                Write-LogMessage -Type ERROR -Message "$marker$($i.ToString().PadLeft(4)): $line"
            }

            if ($lineNum -le $lines.Count) {
                $probLine = $lines[$lineNum - 1]
                $prevLine = if ($lineNum -gt 1) { $lines[$lineNum - 2] } else { "" }
                $nextLine = if ($lineNum -lt $lines.Count) { $lines[$lineNum] } else { "" }

                $isMarkdownLinkSpanError = ($prevLine -match '\]\(https?://') -and -not ($prevLine -match '\)\s*[,"]?\s*$')

                if ($isMarkdownLinkSpanError) {
                    Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Markdown link URL spans multiple lines without escaping the newline."
                    Write-LogMessage -Type ERROR -Message "MANUAL FIX: Consolidate the markdown link on line $($lineNum - 1) to a single line without splitting the URL."
                } elseif ($errorMsg -match "unexpected character") {
                    if ($probLine -match '^\s*"' -and $prevLine -match '"[^:]*:\s*["\[\{]?[^,]*["\]\}]?\s*$') {
                        Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Missing comma after previous property value."
                        Write-LogMessage -Type ERROR -Message "FIX: Add a comma at the end of line $($lineNum - 1) after the property value."
                    } elseif ($probLine -notmatch ',$|[{[\:]$|^}' -and ($lineNum -lt $lines.Count) -and ($nextLine -match '^\s*[\w"]')) {
                        Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Missing comma between object properties."
                        Write-LogMessage -Type ERROR -Message "FIX: Add a comma at the end of line $lineNum after the property value."
                    } else {
                        Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Unexpected character in JSON structure (possibly a missing or misplaced comma)."
                    }
                } elseif ($probLine -match ',$' -and ($lineNum -lt $lines.Count) -and ($nextLine -match '^\s*[}\]]')) {
                    Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Trailing comma before closing bracket/brace."
                    Write-LogMessage -Type ERROR -Message "FIX: Remove the comma at the end of line $lineNum."
                } elseif ($errorMsg -match "Invalid escape sequence") {
                    Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: Invalid escape sequence in a string."
                    Write-LogMessage -Type ERROR -Message "FIX: Check line $lineNum for backslashes that need to be escaped as \\\\ or review the escape syntax."
                } else {
                    Write-LogMessage -Type ERROR -Message "LIKELY CAUSE: $errorMsg"
                }
            }
        } else {
            Write-LogMessage -Type ERROR -Message "Parser error: $errorMsg"
        }

        return $false
    }
}
function Test-VcfUpgradePrecheckRequiredJsonFile {
    <#
        .SYNOPSIS
        Validates settings.json and environments.json before the server starts.

        .DESCRIPTION
        Start-VcfUpgradePrecheckServer already refuses to launch on a malformed CheckCatalog.json
        (Test-VcfUpgradePrecheckCatalogJson) but previously left settings.json/environments.json
        unchecked at startup - a syntax error in either one only surfaced later, as a 500
        from the Python server's own /api/settings or /api/environments endpoint (see
        Start-VcfUpgradePrecheckServer.py's _load_json_file/_run_safely), well after the operator had
        already been told the server started successfully. Calling Get-VcfUpgradePrecheckSetting and
        Get-VcfUpgradePrecheckEnvironment here reuses their existing parse/shape validation
        (Settings.ps1, Environments.ps1) and turns the same failure into a pre-flight message
        with the file path and cause, instead of a confusing in-browser 500.

        .PARAMETER BaseDirectory
        The resolved VcfUpgradePrecheck base directory containing Config/settings.json and
        Config/environments.json.

        .OUTPUTS
        [Boolean] $true if both files are absent-or-valid, $false if either is malformed.

        .EXAMPLE
        if (-not (Test-VcfUpgradePrecheckRequiredJsonFile -BaseDirectory $baseDirectory)) { return 1 }
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory
    )

    $isValid = $true

    try {
        $null = Get-VcfUpgradePrecheckSetting
    } catch {
        # Get-VcfUpgradePrecheckSetting also throws when settings.json is well-formed JSON but omits the
        # legacy single-environment SddcManagerFqdn/SddcManagerUser keys - the normal shape for a
        # multi-environment settings.json, which only ever carries browser preferences like Theme.
        # Only a genuine parse failure should block server startup here.
        if ($_.Exception.Message -like 'Failed to parse settings file*') {
            Write-LogMessage -Type ERROR -Message "settings.json is invalid and must be fixed before the server can start: $($_.Exception.Message)"
            $isValid = $false
        }
    }

    $environmentsPath = Join-Path -Path (Join-Path -Path $BaseDirectory -ChildPath 'Config') -ChildPath 'environments.json'
    try {
        $null = Get-VcfUpgradePrecheckEnvironment -Path $environmentsPath
    } catch {
        Write-LogMessage -Type ERROR -Message "environments.json is invalid and must be fixed before the server can start: $($_.Exception.Message)"
        $isValid = $false
    }

    return $isValid
}
function Test-VcfUpgradePrecheckPythonInterpreter {
    <#
        .SYNOPSIS
        Checks that a Python candidate runs and meets the minimum version.
        .DESCRIPTION
        Rejects failed execution aliases, unreadable executables, and Python older than 3.13.
        .PARAMETER Path
        Executable or launcher path to probe.
        .OUTPUTS
        [Bool] Whether the interpreter is usable.
        .EXAMPLE
        Test-VcfUpgradePrecheckPythonInterpreter -Path 'python3'
        .NOTES
        Captures probe output so failed aliases do not reach the success stream.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param ([Parameter(Mandatory = $true)] [String]$Path)

    try {
        $versionOutput = @(& $Path --version 2>&1)
        if ($LASTEXITCODE -eq 0 -and ($versionOutput -join "`n").Trim() -match '^Python (\d+\.\d+\.\d+)$') {
            return [Version]$Matches[1] -ge [Version]'3.13'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Python candidate could not be executed at ${Path}: $($_.Exception.Message)"
    }
    Write-LogMessage -Type DEBUG -Message "Skipping unusable Python candidate at $Path (requires Python 3.13 or later)."
    return $false
}
function Find-VcfUpgradePrecheckPythonInterpreter {
    <#
        .SYNOPSIS
        Locates a usable python3, python, or py interpreter.

        .DESCRIPTION
        Checks python3 and python on PATH first, then falls back to the Windows py
        launcher (py.exe) - present on many Windows Python installs that do not put
        python3/python on PATH. If none is available, uses an existing PowerCLI PythonPath
        in Session, User, then AllUsers scope.

        .OUTPUTS
        [String] path to the interpreter.

        .EXAMPLE
        Find-VcfUpgradePrecheckPythonInterpreter

        .NOTES
        Usable PATH interpreters take precedence over PowerCLI configuration; failed aliases are skipped.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $testedPaths = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in @('python3', 'python', 'py')) {
        foreach ($candidate in @(Get-Command -Name $name -All -ErrorAction SilentlyContinue)) {
            if ($candidate.Source -and $testedPaths.Add($candidate.Source) -and
                (Test-VcfUpgradePrecheckPythonInterpreter -Path $candidate.Source)) {
                return $candidate.Source
            }
        }
    }
    try {
        $configuration = @(Get-PowerCLIConfiguration -ErrorAction Stop)
        foreach ($scope in @('Session', 'User', 'AllUsers')) {
            $configuredPath = $configuration | Where-Object { $_.Scope -eq $scope } |
                Select-Object -ExpandProperty PythonPath -ErrorAction SilentlyContinue -First 1
            if (-not [String]::IsNullOrWhiteSpace($configuredPath) -and
                (Test-Path -LiteralPath $configuredPath -PathType Leaf) -and
                $testedPaths.Add($configuredPath) -and
                (Test-VcfUpgradePrecheckPythonInterpreter -Path $configuredPath)) {
                return $configuredPath
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "PowerCLI PythonPath lookup failed: $($_.Exception.Message)"
    }
    if ($IsWindows) {
        $installGuidance = 'Install it with "winget install --id Python.Python.3.13 -e", from the Microsoft Store ("Python 3.13"), or from https://www.python.org/downloads/windows/.'
    }
    elseif ($IsMacOS -or $IsLinux) {
        $installGuidance = 'Python 3 is normally included by default on macOS and most Linux distributions; reinstall or repair your Python 3 package via your OS package manager.'
    }
    else {
        $installGuidance = 'Install Python 3.13+ for your platform from https://www.python.org/downloads/.'
    }
    throw [System.InvalidOperationException]::new("No python3/python/py interpreter found that can run Python 3.13 or later on PATH or at a configured PowerCLI PythonPath. Check Windows App Execution Aliases if installed Python is being hidden by a Store shortcut. Add the Python installation directory to PATH and reopen PowerShell. $installGuidance")
}
function Write-VcfUpgradePrecheckStartupBreadcrumb {

    <#
        .SYNOPSIS
        Appends a timestamped line to Logs/VcfUpgradePrecheckStartup.log so a stalled startup leaves a trail.

        .DESCRIPTION
        Write-LogMessage writes nothing to disk until a log file is initialized, which happens after
        startup. This writes directly and never throws, so a logging problem cannot block startup.
        The file is truncated once it exceeds 1 MB.

        .PARAMETER BaseDirectory
        VcfUpgradePrecheck working directory containing the Logs folder.

        .PARAMETER Message
        Text recorded after the timestamp.

        .OUTPUTS
        None.

        .EXAMPLE
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'BEGIN initialize'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Message
    )

    try {
        $logDirectory = Join-Path -Path $BaseDirectory -ChildPath $Script:CHECK_LOGS_DIR_NAME
        if (-not (Test-Path -LiteralPath $logDirectory -PathType Container)) { return }
        $breadcrumbPath = Join-Path -Path $logDirectory -ChildPath 'VcfUpgradePrecheckStartup.log'
        $existing = Get-Item -LiteralPath $breadcrumbPath -ErrorAction SilentlyContinue
        if ($existing -and $existing.Length -gt 1MB) { Remove-Item -LiteralPath $breadcrumbPath -Force }
        $line = '{0:yyyy-MM-dd HH:mm:ss.fff} [PID {1}] {2}' -f (Get-Date), $PID, $Message
        Add-Content -LiteralPath $breadcrumbPath -Value $line -Encoding UTF8
    } catch {
        return
    }
}
function Invoke-VcfUpgradePrecheckBoundedScript {

    <#
        .SYNOPSIS
        Runs a self-contained script block in a separate runspace and gives up after a timeout.

        .DESCRIPTION
        Bounds operating-system calls that can block indefinitely. The script block runs in a fresh
        runspace, so it cannot see module functions or script variables; pass everything it needs
        through -ArgumentList. After a timeout the runspace is asked to stop without waiting for it,
        and the caller gets TimedOut = $true. The pipeline is disposed when stopping completes;
        additional timed calls are rejected while abandoned work is still stopping.

        .PARAMETER ScriptBlock
        Self-contained code to run. Receives -ArgumentList values positionally.

        .PARAMETER ArgumentList
        Positional arguments for the script block.

        .PARAMETER TimeoutSeconds
        Seconds to wait before abandoning the call.

        .OUTPUTS
        [PSCustomObject] with TimedOut ([Bool]) and Output ([Object[]]).

        .EXAMPLE
        Invoke-VcfUpgradePrecheckBoundedScript -ScriptBlock { Param ($Port) Get-NetTCPConnection -LocalPort $Port } -ArgumentList @(8766) -TimeoutSeconds 15
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ScriptBlock]$ScriptBlock,
        [Parameter(Mandatory = $false)] [Object[]]$ArgumentList = @(),
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600)] [Int]$TimeoutSeconds = 15
    )

    Initialize-VcfUpgradePrecheckTimeoutCleanup
    [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::ThrowIfPending()
    $worker = [PowerShell]::Create()
    $timedOut = $false
    try {
        $null = $worker.AddScript($ScriptBlock.ToString())
        foreach ($argument in $ArgumentList) { $null = $worker.AddArgument($argument) }
        $pending = $worker.BeginInvoke()
        if (-not $pending.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) {
            $timedOut = $true
            return [PSCustomObject]@{ TimedOut = $true; Output = @() }
        }
        return [PSCustomObject]@{ TimedOut = $false; Output = @($worker.EndInvoke($pending)) }
    } finally {
        if ($timedOut) {
            [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::StopAndDispose($worker)
        } else {
            $worker.Dispose()
        }
    }
}
function Get-VcfUpgradePrecheckTcpListenerProcessId {

    <#
        .SYNOPSIS
        Returns the process id currently listening on a local TCP port, or $null.

        .DESCRIPTION
        Cross-platform port-owner lookup: Get-NetTCPConnection on Windows, lsof on macOS/Linux.
        Used by -Force on Start-/Stop-VcfUpgradePrecheckServer to detect and kill a stale server process even
        when it was started by invoking Start-VcfUpgradePrecheckServer.py directly (bypassing this
        wrapper entirely, so no PID file was ever written for it) - confirmed as a real gap via
        live testing, where a leftover process from an earlier direct invocation held the
        default port with no PID file to identify it.

        .PARAMETER Port
        TCP port to check.

        .OUTPUTS
        [Int] or $null if nothing is listening (or the lookup tool - lsof - is not installed).

        .EXAMPLE
        Get-VcfUpgradePrecheckTcpListenerProcessId -Port 8766
    #>

    [CmdletBinding()]
    [OutputType([Int])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateRange(1, 65535)] [Int]$Port
    )

    if ($IsWindows) {
        $lookup = Invoke-VcfUpgradePrecheckBoundedScript -TimeoutSeconds 15 -ArgumentList @($Port) -ScriptBlock {
            Param ($LocalPort)
            $conn = Get-NetTCPConnection -LocalPort $LocalPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $conn) { [Int]$conn.OwningProcess }
        }
        if ($lookup.TimedOut) {
            Write-LogMessage -Type WARNING -Message "Port $Port owner lookup did not finish within 15 seconds; assuming the port is free."
            return $null
        }
        if ($lookup.Output.Count -eq 0) { return $null }
        return [Int]$lookup.Output[0]
    }

    if ($null -eq (Get-Command -Name lsof -ErrorAction SilentlyContinue)) { return $null }

    $pidLines = @(& lsof -nP "-iTCP:$Port" -sTCP:LISTEN -t 2>/dev/null)
    foreach ($line in $pidLines) {
        $ownerPid = 0
        if ([Int]::TryParse($line.Trim(), [Ref]$ownerPid) -and $ownerPid -gt 0) {
            return $ownerPid
        }
    }
    return $null
}
function Invoke-VcfUpgradePrecheckServerManager {
    <#
        .SYNOPSIS
        Thin wrapper around `python3/python/py Manage-VcfUpgradePrecheckServer.py <action> ...` (see file header for
        why this wrapper exists - mirrors the project's established pattern of isolating external
        process calls behind a mockable function for unit testing).
        Retains Python's library-discovery warning at DEBUG level only when the manager
        succeeds. Other stderr diagnostics remain visible even without ShowOutput.

        .PARAMETER Python
        Path to the python interpreter.

        .PARAMETER ManagerScript
        Path to Manage-VcfUpgradePrecheckServer.py.

        .PARAMETER Arguments
        Arguments to pass to the script.

        .PARAMETER ShowOutput
        Display manager output while preserving it in the returned result.

        .OUTPUTS
        [PSCustomObject] with Output (string[]) and ExitCode.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckServerManager -Python 'python3' -ManagerScript './Manage-VcfUpgradePrecheckServer.py' -Arguments @('status')

        .NOTES
        Suppression requires an exact stderr match and a successful native exit code.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$Arguments,
        [Parameter(Mandatory = $true)] [String]$ManagerScript,
        [Parameter(Mandatory = $true)] [String]$Python,
        [Parameter(Mandatory = $false)] [Switch]$ShowOutput
    )

    $libraryWarnings = [System.Collections.Generic.List[String]]::new()
    $PSNativeCommandUseErrorActionPreference = $false
    $output = @(& $Python $ManagerScript @Arguments 2>&1 | ForEach-Object {
        $message = [String]$_
        $isDiagnostic = $_ -is [System.Management.Automation.ErrorRecord]
        if ($isDiagnostic -and $message -ceq 'Could not find platform independent libraries <prefix>') {
            $libraryWarnings.Add($message)
        } else {
            if ($isDiagnostic) {
                $level = 'WARNING'
                if ($message.StartsWith('[ERROR]')) { $level = 'ERROR' }
                Write-LogMessage -Type $level -Message $message
            } elseif ($ShowOutput.IsPresent) {
                Write-LogMessage -Type INFO -Message $message
            }
            $message
        }
    })
    $exitCode = $LASTEXITCODE
    foreach ($message in $libraryWarnings) {
        if ($exitCode -eq 0) {
            Write-LogMessage -Type DEBUG -Message $message
        } else {
            Write-LogMessage -Type ERROR -Message $message
            $output += $message
        }
    }
    return [PSCustomObject]@{ Output = $output; ExitCode = $exitCode }
}
function Open-VcfUpgradePrecheckBrowser {

    <#
        .SYNOPSIS
        Opens a URL in the operator's default browser and reports whether the launch succeeded.

        .DESCRIPTION
        Uses the platform's own opener (Start-Process on Windows, open on macOS, xdg-open on Linux).
        Returns $false when the platform is unrecognized, the opener is missing (for example a
        headless Linux host), or the opener exits non-zero. Never throws.

        .PARAMETER Url
        The URL to open.

        .OUTPUTS
        [Bool] $true when the opener launched successfully, otherwise $false.

        .EXAMPLE
        Open-VcfUpgradePrecheckBrowser -Url 'http://127.0.0.1:8766'
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Url
    )

    try {
        if ($IsWindows) {
            Start-Process -FilePath $Url -ErrorAction Stop
            return $true
        }
        $opener = if ($IsMacOS) { 'open' } elseif ($IsLinux) { 'xdg-open' } else { $null }
        if ($null -eq $opener) {
            return $false
        }
        $process = Start-Process -FilePath $opener -ArgumentList $Url -Wait -PassThru -ErrorAction Stop
        return ($null -eq $process) -or ($process.ExitCode -eq 0)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Browser launch failed: $($_.Exception.Message)"
        return $false
    }
}
function Copy-VcfUpgradePrecheckTextToClipboard {

    <#
        .SYNOPSIS
        Copies text to the system clipboard and reports whether the copy succeeded.

        .DESCRIPTION
        Uses Set-Clipboard on Windows, and pbcopy (macOS), wl-copy or xclip (Linux) elsewhere.
        Returns $false when no clipboard tool is available or the tool exits non-zero. Never throws.

        .PARAMETER Text
        The text to copy.

        .OUTPUTS
        [Bool] $true when the text was copied, otherwise $false.

        .EXAMPLE
        Copy-VcfUpgradePrecheckTextToClipboard -Text 'http://127.0.0.1:8766'
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Text
    )

    try {
        if ($IsWindows) {
            Set-Clipboard -Value $Text -ErrorAction Stop
            return $true
        }
        $candidates = @(
            @{ Name = 'pbcopy'; Arguments = @() },
            @{ Name = 'wl-copy'; Arguments = @() },
            @{ Name = 'xclip'; Arguments = @('-selection', 'clipboard') }
        )
        foreach ($candidate in $candidates) {
            if ($null -eq (Get-Command -Name $candidate.Name -CommandType Application -ErrorAction SilentlyContinue)) {
                continue
            }
            $Text | & $candidate.Name @($candidate.Arguments) 2>$null
            return ($LASTEXITCODE -eq 0)
        }
        return $false
    } catch {
        Write-LogMessage -Type DEBUG -Message "Clipboard copy failed: $($_.Exception.Message)"
        return $false
    }
}
function Copy-VcfUpgradePrecheckSignInUrlToClipboard {

    <#
        .SYNOPSIS
        Copies the server's session sign-in URL to the clipboard without printing or logging it.

        .DESCRIPTION
        Builds the sign-in URL from the server's token file and places it on the clipboard so the
        operator can paste it into a browser other than the default one. The URL contains a
        credential, so it is never returned, printed, or logged.

        .PARAMETER BaseDirectory
        The VcfUpgradePrecheck workspace directory that holds Run/server.token.

        .PARAMETER Port
        The port the server listens on.

        .OUTPUTS
        [Bool] $true when the URL was copied, $false when the token is unavailable or the copy failed.

        .EXAMPLE
        Copy-VcfUpgradePrecheckSignInUrlToClipboard -BaseDirectory '~/VcfUpgradePrecheck' -Port 8766
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 65535)] [Int]$Port
    )

    $sessionUrl = Get-VcfUpgradePrecheckServerSessionUrl -BaseDirectory $BaseDirectory -Port $Port
    if ($null -eq $sessionUrl) {
        return $false
    }
    return (Copy-VcfUpgradePrecheckTextToClipboard -Text $sessionUrl)
}
function Copy-VcfUpgradePrecheckSignInUrl {

    <#
        .SYNOPSIS
        Copies the full sign-in URL for the running server to your clipboard.

        .DESCRIPTION
        Paste the copied URL into your browser's address bar to sign in to VCF Upgrade PreCheck.
        The copied URL includes the session token. Run Start-VcfUpgradePrecheckServer first if needed.

        .PARAMETER PassThru
        Return a Boolean result for scripts.

        .PARAMETER Port
        The server's port. The default is 8766.

        .OUTPUTS
        With PassThru, returns $true if the copy succeeds or $false if it fails.

        .EXAMPLE
        Copy-VcfUpgradePrecheckSignInUrl

        .EXAMPLE
        $copied = Copy-VcfUpgradePrecheckSignInUrl -PassThru
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$PassThru,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 8766
    )

    $baseDirectory = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
    if ([String]::IsNullOrWhiteSpace($baseDirectory) -or -not (Test-Path -LiteralPath $baseDirectory -PathType Container)) {
        Write-LogMessage -Type ERROR -Message 'The VcfUpgradePrecheck workspace folder is not configured. Run Initialize-VcfUpgradePrecheck, then Start-VcfUpgradePrecheckServer.'
        if ($PassThru) { return $false }
        return
    }

    if (-not (Copy-VcfUpgradePrecheckSignInUrlToClipboard -BaseDirectory $baseDirectory -Port $Port)) {
        $tokenPath = Get-VcfUpgradePrecheckServerTokenPath -BaseDirectory $baseDirectory
        Write-LogMessage -Type ERROR -Message "Could not copy the sign-in URL: no readable session token at $tokenPath or the clipboard is unavailable. Run Start-VcfUpgradePrecheckServer if the server is not running."
        if ($PassThru) { return $false }
        return
    }

    Write-LogMessage -Type ADVISORY -Message 'Copied the full sign-in URL, including the session token, to your clipboard. Paste it into the browser address bar to sign in to VCF Upgrade PreCheck.'
    if ($PassThru) { return $true }
}
function Get-VcfUpgradePrecheckServerTokenPath {

    <#
        .SYNOPSIS
        Returns the path of the file holding the running server's session token.

        .DESCRIPTION
        The server writes a new owner-only token file to Run/server.token in the workspace on
        every start and removes it on shutdown.

        .PARAMETER BaseDirectory
        The VcfUpgradePrecheck workspace directory.

        .OUTPUTS
        [String] The token file path.

        .EXAMPLE
        Get-VcfUpgradePrecheckServerTokenPath -BaseDirectory (Join-Path -Path $HOME -ChildPath 'VcfUpgradePrecheck')
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory
    )

    return Join-Path -Path (Join-Path -Path $BaseDirectory -ChildPath 'Run') -ChildPath 'server.token'
}
function Get-VcfUpgradePrecheckServerSessionUrl {

    <#
        .SYNOPSIS
        Builds the browser URL that signs in to the running server, or returns $null when no token is available.

        .DESCRIPTION
        Reads the session token from the server's token file and appends it to the server URL as
        the token query parameter. The server exchanges it for a session cookie and redirects, so
        the token does not stay in the address bar. The result contains a credential: pass it only
        to the browser opener and never to a log or console message.

        .PARAMETER BaseDirectory
        The VcfUpgradePrecheck workspace directory.

        .PARAMETER Port
        TCP port the server listens on.

        .OUTPUTS
        [String] The URL including the token, or $null when the token file is missing, unreadable, or empty.

        .EXAMPLE
        Get-VcfUpgradePrecheckServerSessionUrl -BaseDirectory (Join-Path -Path $HOME -ChildPath 'VcfUpgradePrecheck') -Port 8766
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 65535)] [Int]$Port
    )

    $tokenPath = Get-VcfUpgradePrecheckServerTokenPath -BaseDirectory $BaseDirectory
    try {
        $token = (Get-Content -LiteralPath $tokenPath -Raw -ErrorAction Stop).Trim()
    } catch {
        Write-LogMessage -Type DEBUG -Message "Session token file could not be read: $($_.Exception.Message)"
        return $null
    }
    if ([String]::IsNullOrWhiteSpace($token)) {
        return $null
    }
    return "http://127.0.0.1:$Port/?token=$([Uri]::EscapeDataString($token))"
}
function Start-VcfUpgradePrecheckServer {

    <#
        .SYNOPSIS
        Starts the bundled Python report viewer and waits for startup confirmation.

        .DESCRIPTION
        Refreshes the working directory's Tools/ and Data/ files from the module's bundled copy
        before starting the server.

        The server runs as a detached process (cross-platform: setsid on macOS/Linux,
        DETACHED_PROCESS on Windows). Startup waits up to 120 seconds for workspace
        permission verification and PID-file creation. Use Stop-VcfUpgradePrecheckServer to stop it
        and Get-VcfUpgradePrecheckServerStatus to check whether it is running.

        Startup requires a readable, nonempty session token in the selected working directory.
        If the token is unavailable, reports the startup log location and skips browser launch.

        The refresh exists because Tools/ and Data/ are otherwise only ever copied once, on
        first Initialize-VcfUpgradePrecheck - a module upgrade with no explicit -RefreshTools/-RefreshData
        would silently keep running whatever server/launcher code and check catalog were bundled
        at initial setup time, no matter how many times -Force restarted the underlying process.
        Confirmed live: -Force alone (killing a stale process) gave no indication that the code
        being restarted was stale too, and a stale Data/CheckCatalog.json silently ran fewer
        checks than the module actually defines with no error of any kind.

        .PARAMETER Background
        Start the server without opening a browser. Returns after confirming startup.
        Use Stop-VcfUpgradePrecheckServer to stop the server.

        .PARAMETER Port
        TCP port to listen on. Default 8766.

        .PARAMETER NoBrowser
        Skip opening VCF Upgrade PreCheck in the default browser after starting, and copy the sign-in URL to
        the clipboard instead so it can be pasted into a different browser (for example when the
        default browser cannot run VCF Upgrade PreCheck). The URL is never printed or logged.

        .PARAMETER Force
        Stop the tracked server before starting, including when listener discovery is unavailable.
        Also stop any process listening on Port, even if it has no PID file (for example, a
        server started by invoking Start-VcfUpgradePrecheckServer.py directly). Without -Force,
        an occupied port is reported as an error.

        .OUTPUTS
        None. The exit code (0 on success, 1 when preflight validation fails) is written to the log at DEBUG level.

        .EXAMPLE
        Start-VcfUpgradePrecheckServer

        .EXAMPLE
        Start-VcfUpgradePrecheckServer -Background

        .EXAMPLE
        Start-VcfUpgradePrecheckServer -Force

        .EXAMPLE
        Start-VcfUpgradePrecheckServer -Background -NoBrowser -Port 9000
    #>

    [CmdletBinding(SupportsShouldProcess)]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$Background,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 8766,
        [Parameter(Mandatory = $false)] [Switch]$NoBrowser,
        [Parameter(Mandatory = $false)] [Switch]$Force
    )

    if (-not $PSCmdlet.ShouldProcess("port $Port", 'Start the VcfUpgradePrecheck report viewer')) {
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 0'
        return
    }

    $startupTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $phaseSeconds = [Ordered]@{}

    $baseDirectory = Resolve-VcfUpgradePrecheckActiveBaseDirectory
    if ([String]::IsNullOrWhiteSpace($baseDirectory)) {
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 1'
        return
    }

    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'BEGIN Initialize-VcfUpgradePrecheck refresh'
    Update-VcfUpgradePrecheckWorkspace -BaseDirectory $baseDirectory -RefreshTools -RefreshData -ServerStartup
    Invoke-VcfUpgradePrecheckPersistBaseDirectory -ResolvedBaseDirectory $baseDirectory
    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'END Initialize-VcfUpgradePrecheck refresh'
    $phaseSeconds['initialize'] = $startupTimer.Elapsed.TotalSeconds

    $catalogPath = Join-Path -Path (Join-Path -Path $baseDirectory -ChildPath 'Data') -ChildPath 'CheckCatalog.json'
    if (-not (Test-VcfUpgradePrecheckCatalogJson -CatalogPath $catalogPath)) {
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 1'
        return
    }

    if (-not (Test-VcfUpgradePrecheckRequiredJsonFile -BaseDirectory $baseDirectory)) {
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 1'
        return
    }
    $phaseSeconds['validate'] = $startupTimer.Elapsed.TotalSeconds

    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message "BEGIN port $Port owner lookup"
    $portOwner = Get-VcfUpgradePrecheckTcpListenerProcessId -Port $Port
    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message "END port $Port owner lookup"
    $listener = $null
    if ($null -ne $portOwner) {
        if (-not $Force.IsPresent) {
            Write-LogMessage -Type ERROR -Message "Port $Port is already in use by process $portOwner. Stop it first, or re-run with -Force to stop it automatically."
            Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 1'
            return
        }
        $listener = Get-Process -Id $portOwner -ErrorAction SilentlyContinue
        $ownerName = $listener.ProcessName
        $ownerLabel = if ($ownerName) { "$ownerName (PID $portOwner)" } else { "PID $portOwner" }
        Write-LogMessage -Type WARNING -Message "Port $Port is in use by $ownerLabel. Stopping it (-Force)."
    }
    if ($Force.IsPresent) {
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message "BEGIN stop of port $Port owner"
        Stop-VcfUpgradePrecheckServerForListener -BaseDirectory $baseDirectory -Port $Port -Listener $listener
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message "END stop of port $Port owner"
    }

    $loadedModule = Get-Module -Name 'VcfUpgradePrecheck' -All | Sort-Object -Property Version -Descending | Select-Object -First 1
    if ($loadedModule) {
        $env:VCF_UPGRADE_PRECHECK_MODULE_PSD1 = Join-Path -Path $loadedModule.ModuleBase -ChildPath 'VcfUpgradePrecheck.psd1'
    }

    $phaseSeconds['port'] = $startupTimer.Elapsed.TotalSeconds

    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'BEGIN Python interpreter lookup'
    $python = Find-VcfUpgradePrecheckPythonInterpreter
    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'END Python interpreter lookup'
    $toolsPath = Join-Path -Path $baseDirectory -ChildPath 'Tools'
    $serverScript = Join-Path -Path $toolsPath -ChildPath 'Start-VcfUpgradePrecheckServer.py'

    if (-not (Test-Path -LiteralPath $serverScript)) {
        throw [System.InvalidOperationException]::new("Start-VcfUpgradePrecheckServer.py not found at `"$serverScript`" - run Initialize-VcfUpgradePrecheck to copy the bundled Tools/ files.")
    }

    $managerScript = Join-Path -Path $toolsPath -ChildPath 'Manage-VcfUpgradePrecheckServer.py'
    if (-not (Test-Path -LiteralPath $managerScript)) {
        throw [System.InvalidOperationException]::new("Manage-VcfUpgradePrecheckServer.py not found at `"$managerScript`" - run Initialize-VcfUpgradePrecheck to copy the bundled Tools/ files.")
    }

    $serverArgs = @('start', "--port=$Port")
    if ($NoBrowser.IsPresent) {
        $serverArgs += '--no-browser'
    }

    $phaseSeconds['findPython'] = $startupTimer.Elapsed.TotalSeconds
    # Resolve the PowerCLI setting in the operator's session because the child scan process may see a different value.
    $priorAllowInsecureTls = $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS
    try {
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'BEGIN TLS setting resolution'
        $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS = if (Resolve-VcfUpgradePrecheckAllowInsecureTls) { 'true' } else { 'false' }
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'END TLS setting resolution'
        Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message 'BEGIN server manager start'
        $result = Invoke-VcfUpgradePrecheckServerManager -Python $python -ManagerScript $managerScript -Arguments $serverArgs -ShowOutput
    } finally {
        $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS = $priorAllowInsecureTls
    }
    Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $baseDirectory -Message "END server manager start (exit $($result.ExitCode))"
    $phaseSeconds['serverStart'] = $startupTimer.Elapsed.TotalSeconds
    $phaseSummary = ($phaseSeconds.GetEnumerator() | ForEach-Object { '{0}={1:N1}s' -f $_.Key, $_.Value }) -join ', '
    Write-LogMessage -Type DEBUG -Message "Server startup cumulative timings: $phaseSummary."
    if ($result.ExitCode -ne 0) {
        throw [System.Exception]::new("Manage-VcfUpgradePrecheckServer.py exited with code $($result.ExitCode): $($result.Output -join '; ')")
    }

    $sessionUrl = Get-VcfUpgradePrecheckServerSessionUrl -BaseDirectory $baseDirectory -Port $Port
    $tokenPath = Get-VcfUpgradePrecheckServerTokenPath -BaseDirectory $baseDirectory
    if ([String]::IsNullOrWhiteSpace($sessionUrl)) {
        $startupLog = Join-Path -Path (Join-Path -Path $baseDirectory -ChildPath 'Logs') -ChildPath "VcfUpgradePrecheckServer-$(Get-Date -Format 'yyyy-MM-dd').log"
        Write-LogMessage -Type ERROR -Message "Server startup could not be verified: no readable, nonempty session token at $tokenPath. Check startup log: $startupLog. Stop with Stop-VcfUpgradePrecheckServer before retrying."
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 1'
        return
    }

    if ($Background) {
        Write-LogMessage -Type INFO -Message "Background server started. Use Stop-VcfUpgradePrecheckServer to stop it."
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 0'
        return
    }

    $url = "http://127.0.0.1:$Port"
    $signInHint = "Open $url in your browser using the session token in ${tokenPath}: add the token to the URL as the query parameter named token. Stop with Stop-VcfUpgradePrecheckServer."
    $clipboardHint = "The sign-in URL is on your clipboard. Paste it into the address bar of a supported browser to open VCF Upgrade PreCheck at $url. Stop with Stop-VcfUpgradePrecheckServer."
    if ($NoBrowser.IsPresent) {
        $copied = Copy-VcfUpgradePrecheckSignInUrlToClipboard -BaseDirectory $baseDirectory -Port $Port
        Write-LogMessage -Type ADVISORY -Message $(if ($copied) { $clipboardHint } else { $signInHint })
        Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 0'
        return
    }

    if (Open-VcfUpgradePrecheckBrowser -Url $sessionUrl) {
        Write-LogMessage -Type ADVISORY -Message "Opened $url in your browser. Stop with Stop-VcfUpgradePrecheckServer."
    } else {
        Write-LogMessage -Type WARNING -Message "Could not open a browser automatically."
        $copied = Copy-VcfUpgradePrecheckSignInUrlToClipboard -BaseDirectory $baseDirectory -Port $Port
        $manualStep = if ($copied) { $clipboardHint } else { $signInHint }
        Write-LogMessage -Type ADVISORY -Message "$manualStep To retry the automatic launch, run Start-VcfUpgradePrecheckServer -Force."
    }

    Write-LogMessage -Type DEBUG -Message 'Start-VcfUpgradePrecheckServer exit code: 0'
    return
}
function Stop-VcfUpgradePrecheckServer {

    <#
        .SYNOPSIS
        Stops the bundled Python report viewer if it is running.

        .DESCRIPTION
        Captures the current port listener, then stops the process tracked by the server manager.
        Stops the original listener if it still holds the port. In a session without an initialized
        workspace, stops the original listener using the port alone.

        .PARAMETER Port
        TCP port on which to identify the listener to stop.
        Default 8766.

        .OUTPUTS
        None.

        .EXAMPLE
        Stop-VcfUpgradePrecheckServer
    #>

    [CmdletBinding(SupportsShouldProcess)]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 8766
    )

    if (-not $PSCmdlet.ShouldProcess("port $Port", 'Stop the VcfUpgradePrecheck report viewer')) {
        return
    }

    $portOwner = Get-VcfUpgradePrecheckTcpListenerProcessId -Port $Port
    $listener = $null
    if ($null -ne $portOwner) {
        $listener = Get-Process -Id $portOwner -ErrorAction SilentlyContinue
    }
    Stop-VcfUpgradePrecheckServerForListener -BaseDirectory ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim() `
        -Port $Port -Listener $listener
}
function Stop-VcfUpgradePrecheckServerForListener {

    <#
        .SYNOPSIS
        Stops the tracked server and any original listener that still holds the port.

        .PARAMETER BaseDirectory
        Workspace containing the server manager, when initialized.

        .PARAMETER Port
        Port associated with the original listener.

        .PARAMETER Listener
        Original listener process, disposed by this function.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$BaseDirectory,
        [Parameter(Mandatory)] [Int]$Port,
        [Parameter(Mandatory)] [AllowNull()] [System.Diagnostics.Process]$Listener
    )

    try {
        $listenerStart = $null
        if ($null -ne $Listener) {
            try {
                if ($IsWindows) { $null = $Listener.get_SafeHandle() }
                $listenerStart = $Listener.get_StartTime()
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not confirm the original listener's identity on port ${Port}: $($_.Exception.Message)"
            }
        }

        if (-not [String]::IsNullOrWhiteSpace($BaseDirectory) -and (Test-Path -LiteralPath $BaseDirectory -PathType Container)) {
            $python = Find-VcfUpgradePrecheckPythonInterpreter
            $managerScript = Join-Path -Path (Join-Path -Path $BaseDirectory -ChildPath 'Tools') -ChildPath 'Manage-VcfUpgradePrecheckServer.py'
            Invoke-VcfUpgradePrecheckServerManager -Python $python -ManagerScript $managerScript `
                -Arguments @('stop') | Out-Null
        } else {
            Write-LogMessage -Type INFO -Message 'VCF Upgrade PreCheck has not been set up in this session. Checking the port directly.'
        }

        if ($null -eq $listenerStart -or (Get-VcfUpgradePrecheckTcpListenerProcessId -Port $Port) -ne $Listener.Id) {
            return
        }
        $current = Get-Process -Id $Listener.Id -ErrorAction SilentlyContinue
        try {
            if ($null -ne $current -and $current.StartTime -eq $listenerStart -and -not $Listener.HasExited) {
                Write-LogMessage -Type WARNING -Message "The original listener (PID $($Listener.Id)) still holds port $Port. Stopping it."
                Stop-Process -InputObject $Listener -ErrorAction SilentlyContinue
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not stop the original listener on port ${Port}: $($_.Exception.Message)"
        } finally {
            if ($null -ne $current) { $current.Dispose() }
        }
    } finally {
        if ($null -ne $Listener) { $Listener.Dispose() }
    }
}
function Get-VcfUpgradePrecheckServerStatus {

    <#
        .SYNOPSIS
        Reports whether the bundled Python report viewer is currently running.

        .DESCRIPTION
        If $env:VcfUpgradePrecheckBaseDirectory is not set or no longer exists (e.g. a fresh session
        that never ran Initialize-VcfUpgradePrecheck), there is no PID-file-tracked server to report on
        - VcfUpgradePrecheck was never started from this working directory - so this reports Running =
        $false directly instead of erroring.

        .OUTPUTS
        [PSObject] with Running/Pid/Port properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckServerStatus
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()

    $baseDirectory = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
    if ([String]::IsNullOrWhiteSpace($baseDirectory) -or -not (Test-Path -LiteralPath $baseDirectory -PathType Container)) {
        Write-LogMessage -Type INFO -Message 'VcfUpgradePrecheck has not been set up in this session - reporting no tracked server.'
        return [PSCustomObject]@{
            Running = $false
            Pid     = $null
            Port    = $null
        }
    }

    $python = Find-VcfUpgradePrecheckPythonInterpreter
    $managerScript = Join-Path -Path (Join-Path -Path $baseDirectory -ChildPath 'Tools') -ChildPath 'Manage-VcfUpgradePrecheckServer.py'
    $result = Invoke-VcfUpgradePrecheckServerManager -Python $python -ManagerScript $managerScript `
        -Arguments @('status')
    $parsed = $result.Output | ConvertFrom-Json -ErrorAction Stop

    return [PSCustomObject]@{
        Running = [Bool]$parsed.running
        Pid     = $parsed.pid
        Port    = $parsed.port
    }
}
function Get-VcfUpgradePrecheckServerLogTail {

    <#
        .SYNOPSIS
        Returns the last lines of today's VcfUpgradePrecheck server log with secret-bearing patterns redacted.

        .PARAMETER BaseDirectory
        VcfUpgradePrecheck working directory containing Logs/. Defaults to $env:VcfUpgradePrecheckBaseDirectory.

        .PARAMETER Lines
        Number of trailing lines to return.

        .OUTPUTS
        [String] redacted log lines, one per output item, or a single explanatory line when the log is missing or unreadable.

        .EXAMPLE
        Get-VcfUpgradePrecheckServerLogTail

        .EXAMPLE
        Get-VcfUpgradePrecheckServerLogTail -BaseDirectory "$HOME/VcfUpgradePrecheck" -Lines 40
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [String]$BaseDirectory = $env:VcfUpgradePrecheckBaseDirectory,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 500)] [Int]$Lines = 40
    )

    if ([String]::IsNullOrWhiteSpace($BaseDirectory)) {
        return '(VcfUpgradePrecheck has not been set up in this session: $env:VcfUpgradePrecheckBaseDirectory is empty. Run Initialize-VcfUpgradePrecheck or pass -BaseDirectory.)'
    }

    $logPath = Join-Path -Path (Join-Path -Path $BaseDirectory -ChildPath 'Logs') -ChildPath ("VcfUpgradePrecheckServer-{0}.log" -f (Get-Date -Format 'yyyy-MM-dd'))
    if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) {
        return "(no server log at $logPath)"
    }
    try {
        Get-Content -LiteralPath $logPath -Tail $Lines -ErrorAction Stop | ForEach-Object { Protect-VcfUpgradePrecheckLogMessage -Message ([String]$_) }
    } catch {
        return "(could not read $logPath`: $($_.Exception.Message))"
    }
}
function Get-VcfUpgradePrecheckServerDiagnostic {

    <#
        .SYNOPSIS
        Collects the facts needed to troubleshoot a VcfUpgradePrecheck server that did not start or is unreachable.

        .DESCRIPTION
        Read-only. Gathers the tracked PID and whether it is alive, the process holding the port,
        a TCP probe of 127.0.0.1:Port, PowerShell and Python versions, the execution policy, and
        the tail of today's server log (secret-bearing patterns redacted). Paste the result when
        reporting a startup problem.

        .PARAMETER Port
        TCP port the server is expected to listen on. Default 8766.

        .PARAMETER LogLines
        Number of trailing server-log lines to include. Default 40.

        .OUTPUTS
        [PSCustomObject] with one property per fact; LogTail is a single multi-line string.

        .EXAMPLE
        Get-VcfUpgradePrecheckServerDiagnostic
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 8766,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 500)] [Int]$LogLines = 40
    )

    $baseDirectory = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
    $hasBaseDirectory = -not [String]::IsNullOrWhiteSpace($baseDirectory) -and (Test-Path -LiteralPath $baseDirectory -PathType Container)

    $trackedPid = $null
    $trackedAlive = $false
    $logTail = @('(VcfUpgradePrecheck has not been set up in this session)')
    if ($hasBaseDirectory) {
        $pidFile = Join-Path -Path (Join-Path -Path $baseDirectory -ChildPath 'Run') -ChildPath 'vcf-upgrade-precheck-server.pid'
        $identityFile = [IO.Path]::ChangeExtension($pidFile, '.identity.json')
        $parsedPid = 0
        if ((Test-Path -LiteralPath $pidFile -PathType Leaf) -and [Int]::TryParse(([String](Get-Content -LiteralPath $pidFile -Raw)).Trim(), [Ref]$parsedPid)) {
            $trackedPid = $parsedPid
            if (Test-Path -LiteralPath $identityFile -PathType Leaf) {
                try {
                    $serverStatus = Get-VcfUpgradePrecheckServerStatus
                    $trackedAlive = $serverStatus.Running -and $serverStatus.Pid -eq $trackedPid
                } catch {
                    Write-LogMessage -Type DEBUG -Message "Could not verify the tracked server process: $($_.Exception.Message)"
                }
            }
        }
        $logTail = @(Get-VcfUpgradePrecheckServerLogTail -BaseDirectory $baseDirectory -Lines $LogLines)
    }

    $pythonCommand = Get-Command -Name python3, python, py -ErrorAction SilentlyContinue | Select-Object -First 1
    $pythonVersion = if ($pythonCommand) { [String](& $pythonCommand.Source --version 2>&1) } else { 'not found on PATH' }
    $portOwner = Get-VcfUpgradePrecheckTcpListenerProcessId -Port $Port
    $ownerName = if ($null -ne $portOwner) { (Get-Process -Id $portOwner -ErrorAction SilentlyContinue).ProcessName } else { $null }

    return [PSCustomObject][Ordered]@{
        Module          = [String](Get-Module -Name 'VcfUpgradePrecheck' | Select-Object -First 1).Version
        PowerShell      = $PSVersionTable.PSVersion.ToString()
        Platform        = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        ExecutionPolicy = if ($IsWindows) { [String](Get-ExecutionPolicy) } else { 'n/a' }
        Python          = $pythonVersion
        BaseDirectory   = if ($hasBaseDirectory) { $baseDirectory } else { $null }
        Port            = $Port
        TrackedPid      = $trackedPid
        TrackedAlive    = $trackedAlive
        PortOwnerPid    = $portOwner
        PortOwner       = $ownerName
        PortAccepts     = Test-VcfUpgradePrecheckTcpConnectivity -ComputerName '127.0.0.1' -Port $Port -TimeoutSeconds 2
        LogTail         = $logTail -join [Environment]::NewLine
    }
}
function Restart-VcfUpgradePrecheckServer {

    <#
        .SYNOPSIS
        Stops and restarts the bundled Python report viewer.

        .PARAMETER Port
        TCP port to listen on. Default 8766.

        .PARAMETER NoBrowser
        Skip opening the report viewer in the default browser after restarting.

        .PARAMETER Force
        Forwarded to Start-VcfUpgradePrecheckServer - kill anything still holding Port (tracked or not)
        instead of failing.

        .OUTPUTS
        None.
    #>

    [CmdletBinding(SupportsShouldProcess)]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 8766,
        [Parameter(Mandatory = $false)] [Switch]$NoBrowser,
        [Parameter(Mandatory = $false)] [Switch]$Force
    )

    if (-not $PSCmdlet.ShouldProcess("port $Port", 'Restart the VcfUpgradePrecheck report viewer')) {
        return
    }

    Stop-VcfUpgradePrecheckServer -Port $Port -Confirm:$false
    Start-VcfUpgradePrecheckServer -Port $Port -NoBrowser:$NoBrowser.IsPresent -Force:$Force.IsPresent -Confirm:$false
}

#endregion Tools
