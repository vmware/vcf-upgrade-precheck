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
#region Connections
#
# Connection/credential state lives on the explicit $Context object (New-VcfUpgradePrecheckContext),
# never in $Global:/$Script: scope. This enables multiple independent contexts (e.g., testing
# different SDDC Managers) in the same session. Plaintext passwords are only ever held in a local
# variable for the duration of a single statement; see Private/SecureStringHelpers.ps1.
#
# Resource/account type mapping was confirmed against a live SDDC Manager (VCF 9.x), NOT
# assumed from documentation: the credentials API returns "PSC" (AccountType SYSTEM,
# administrator@vsphere.local) for vCenter's SSO login, and a *separate* "VCENTER" resource
# type (AccountType USER/SERVICE, e.g. root) for the vCenter appliance's own guest OS account.
# A single resource can have multiple accounts of the same AccountType (e.g. NSX Manager's
# SYSTEM account type covers admin/audit/root) - Username must disambiguate.

function Get-VcfUpgradePrecheckModuleManifestPath {
    <#
        .SYNOPSIS
        Resolves the loaded VcfUpgradePrecheck module's manifest for isolated workers.
        .DESCRIPTION
        Uses the manifest export list when loading worker runspaces. Falls back to the
        loaded module file when no sibling manifest exists. Returns an empty string if
        VcfUpgradePrecheck is not loaded, allowing callers to retain their fallback.
        .OUTPUTS
        [String] Manifest path, loaded module path, or an empty string.
        .EXAMPLE
        $manifestPath = Get-VcfUpgradePrecheckModuleManifestPath
        .NOTES
        The module root and manifest share the VcfUpgradePrecheck basename in installed and development layouts.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $modulePath = [String](Get-Module -Name 'VcfUpgradePrecheck' | Select-Object -First 1).Path
    if ([String]::IsNullOrWhiteSpace($modulePath)) { return '' }
    $manifestPath = [IO.Path]::ChangeExtension($modulePath, '.psd1')
    if (Test-Path -LiteralPath $manifestPath -PathType Leaf) { return $manifestPath }
    return $modulePath
}
function Test-VcfUpgradePrecheckTcpConnectivity {

    <#
        .SYNOPSIS
        Checks TCP reachability to a host:port within a short, fixed timeout.

        .DESCRIPTION
        A cross-platform (no Test-NetConnection - Windows-only, unavailable on macOS/Linux
        PowerShell 7) fast-fail reachability check via System.Net.Sockets.TcpClient. Exists so a
        genuine network-path problem (VPN down, firewall block, wrong FQDN) fails in
        -TimeoutSeconds instead of whatever long default timeout the underlying PowerCLI connect
        cmdlet uses (confirmed against a live attempt: over 60 seconds with zero console feedback
        before finally surfacing "Operation timed out").

        .PARAMETER ComputerName
        Hostname or IP address to test.

        .PARAMETER Port
        TCP port to test.

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the connection to complete.

        .OUTPUTS
        [Boolean] $true if a TCP connection was established within the timeout, else $false.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ComputerName,
        [Parameter(Mandatory = $true)] [Int]$Port,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30
    )

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $connectTask = $client.ConnectAsync($ComputerName, $Port)
        $completedInTime = $connectTask.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))
        return ($completedInTime -and $client.Connected)
    } catch {
        Write-LogMessage -Type DEBUG -Message "TCP connect to `"$ComputerName`":$Port failed: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        return $false
    } finally {
        $client.Close()
        $client.Dispose()
    }
}
function Initialize-VcfUpgradePrecheckTimeoutCleanup {

    <#
        .SYNOPSIS
        Initializes process-wide cleanup for operations that outlive their timeout.
        .DESCRIPTION
        Native completion callbacks dispose stopped pipelines without a PowerShell callback
        runspace. Pending abandoned calls prevent new timed operations until cleanup completes.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckTimeoutCleanup
        .NOTES
        The type is compiled once on first timed operation, under a process-wide initialization lock.
    #>

    [CmdletBinding()]
    Param ()

    if ('VcfUpgradePrecheck.Runtime.TimeoutCleanup' -as [Type]) { return }
    $gate = [String]::Intern('VcfUpgradePrecheck.Runtime.TimeoutCleanup')
    [Threading.Monitor]::Enter($gate)
    try {
        if ('VcfUpgradePrecheck.Runtime.TimeoutCleanup' -as [Type]) { return }
        Add-Type -TypeDefinition @'
using System;
using System.Management.Automation;
using System.Threading;
namespace VcfUpgradePrecheck.Runtime {
    public static class TimeoutCleanup {
        private static int pending;
        public static int PendingCount => Volatile.Read(ref pending);
        public static void ThrowIfPending() {
            if (PendingCount != 0)
                throw new TimeoutException("A previous timed-out operation is still stopping; no additional request was started.");
        }
        public static void StopAndDispose(PowerShell shell) {
            Interlocked.Increment(ref pending);
            try {
                var stopped = shell.BeginStop(null, null);
                ThreadPool.RegisterWaitForSingleObject(stopped.AsyncWaitHandle, (state, timedOut) => {
                    try { shell.EndStop(stopped); }
                    catch (Exception) { }
                    finally {
                        try { shell.Dispose(); }
                        catch (Exception) { }
                        finally { Interlocked.Decrement(ref pending); }
                    }
                }, null, Timeout.Infinite, true);
            } catch {
                try { shell.Dispose(); }
                finally { Interlocked.Decrement(ref pending); }
                throw;
            }
        }
    }
}
'@ -ErrorAction Stop
    } finally {
        [Threading.Monitor]::Exit($gate)
    }
}
function Invoke-VcfUpgradePrecheckWithTimeout {

    <#
        .SYNOPSIS
        Runs a scriptblock on a background thread and enforces a hard wall-clock timeout.

        .DESCRIPTION
        Some PowerCLI/esxcli round trips (e.g. Get-EsxCli -V2 ... .Invoke()) have no cancellable
        timeout of their own: a single unresponsive host's hostd can block the call indefinitely
        and stall an entire check run (confirmed live: "ESX Image and Lifecycle Details" stuck at 0/27 for
        several minutes against a wedged host). This wraps such a call the same way
        Test-VcfUpgradePrecheckTcpConnectivity bounds TcpClient.ConnectAsync - via Task.Wait(timeout) -
        so a caller gets control back within -TimeoutSeconds. Timed-out pipelines are stopped
        asynchronously and disposed when native work returns. Additional timed operations are
        rejected while timed-out work is still stopping, preventing unbounded abandoned calls.

        .PARAMETER ScriptBlock
        The work to run. It executes in a separate runspace, so it cannot close over caller
        variables directly - pass them via -ArgumentList and a param() block instead (they remain
        the same object references; only session state, not object identity, is isolated per
        runspace).

        .PARAMETER ArgumentList
        Positional arguments passed to -ScriptBlock's param() block.

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the scriptblock to complete.

        .PARAMETER OperationName
        Internal diagnostic label without credentials or parameter contents.

        .OUTPUTS
        [PSObject] The scriptblock's output. Throws a [System.TimeoutException] if -TimeoutSeconds
        elapses first.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ScriptBlock]$ScriptBlock,
        [Parameter(Mandatory = $false)] [Object[]]$ArgumentList = @(),
        [Parameter()] [String]$OperationName = 'timed-operation',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600)] [Int]$TimeoutSeconds = 30
    )

    Initialize-VcfUpgradePrecheckTimeoutCleanup
    [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::ThrowIfPending()
    $operationId = [Guid]::NewGuid().ToString('N')
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $phase = 'failed'
    Write-VcfUpgradePrecheckOperationEvent -Id $operationId -Operation $OperationName -Phase start
    $powershell = [PowerShell]::Create()
    try {
        [Void]$powershell.AddScript($ScriptBlock)
        foreach ($argument in $ArgumentList) {
            [Void]$powershell.AddArgument($argument)
        }
        $asyncResult = $powershell.BeginInvoke()
        if (-not $asyncResult.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) {
            $phase = 'timeout'
            throw [System.TimeoutException]::new("Operation did not complete within $TimeoutSeconds second(s).")
        }
        try {
            $output = $powershell.EndInvoke($asyncResult)
            $phase = 'complete'
            return $output
        } catch [System.Management.Automation.MethodInvocationException] {
            throw $_.Exception.GetBaseException()
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Operation '$operationId' ($OperationName) failed: $($_.Exception.GetType().FullName): $($_.Exception.Message); location=$($_.ScriptStackTrace)"
        throw
    } finally {
        if ($powershell.InvocationStateInfo.State -eq [System.Management.Automation.PSInvocationState]::Running) {
            [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::StopAndDispose($powershell)
        } else {
            $powershell.Dispose()
        }
        Write-VcfUpgradePrecheckOperationEvent -Id $operationId -Operation $OperationName -Phase $phase -ElapsedMilliseconds $clock.Elapsed.TotalMilliseconds
    }
}
function New-VcfUpgradePrecheckNamedMutex {

    <#
        .SYNOPSIS
        Creates a named, initially unowned system mutex.

        .DESCRIPTION
        Thin wrapper over [System.Threading.Mutex]::new so callers can be tested when the
        operating system cannot create named mutexes.

        .PARAMETER Name
        The mutex name, including any scope prefix such as 'Local\'.

        .OUTPUTS
        [System.Threading.Mutex] The created mutex.
    #>

    [CmdletBinding()]
    [OutputType([System.Threading.Mutex])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name
    )

    return [System.Threading.Mutex]::new($false, $Name)
}
function Get-VcfUpgradePrecheckEsxCliSession {

    <#
        .SYNOPSIS
        Calls Get-EsxCli -V2 under a process-wide lock, retrying if PowerCLI reports collection corruption.

        .DESCRIPTION
        Get-EsxCli updates a static, non-concurrent collection inside PowerCLI. Checks that
        collect hosts with ForEach-Object -Parallel call it from several runspaces at once, which
        intermittently fails with "Operations that change non-concurrent collections must have
        exclusive access". Each runspace re-imports this module, so a script-scoped lock is not
        shared; a named mutex is (falling back to an AppDomain-shared mutex when the OS cannot create named mutexes, e.g. no usable temp directory on macOS/Linux), and it is held only for the Get-EsxCli call itself - the slow
        esxcli .Invoke() round trips on the returned session stay parallel. If the collection
        error still surfaces (e.g. another PowerCLI cmdlet touched the same state), the call is
        retried with a short randomized backoff before the error is rethrown.

        .PARAMETER VMHost
        The host to open an esxcli session for.

        .PARAMETER MaxAttempts
        Maximum number of Get-EsxCli attempts. Defaults to 3.

        .OUTPUTS
        [PSObject] The V2 esxcli session object returned by Get-EsxCli.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$MaxAttempts = 3
    )

    if ('VcfUpgradePrecheck.Runtime.TimeoutCleanup' -as [Type]) {
        [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::ThrowIfPending()
    }
    $collectionErrorPattern = 'non-concurrent collections'
    $mutexName = 'VcfUpgradePrecheck.GetEsxCli'
    $ownsMutex = $true
    try {
        $mutex = New-VcfUpgradePrecheckNamedMutex -Name "Local\$mutexName"
    } catch {
        $mutex = [AppDomain]::CurrentDomain.GetData($mutexName)
        if (-not $mutex) {
            $mutex = [System.Threading.Mutex]::new($false)
            [AppDomain]::CurrentDomain.SetData($mutexName, $mutex)
        }
        $ownsMutex = $false
    }
    try {
        for ($attempt = 1; ; $attempt++) {
            try {
                $mutex.WaitOne() | Out-Null
            } catch [System.Threading.AbandonedMutexException] {
                Write-LogMessage -Type DEBUG -Message 'Recovered an abandoned Get-EsxCli lock.'
            }
            try {
                if ('VcfUpgradePrecheck.Runtime.TimeoutCleanup' -as [Type]) {
                    [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::ThrowIfPending()
                }
                $operationId = [Guid]::NewGuid().ToString('N')
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $phase = 'failed'
                Write-VcfUpgradePrecheckOperationEvent -Id $operationId -Operation "Get-EsxCli host='$($VMHost.Name)' attempt=$attempt" -Phase start
                $session = Get-EsxCli -VMHost $VMHost -V2 -ErrorAction Stop
                $phase = 'complete'
                return $session
            } catch {
                if ($attempt -ge $MaxAttempts -or $_.Exception.Message -notmatch $collectionErrorPattern) {
                    throw
                }
            } finally {
                if ($operationId) {
                    Write-VcfUpgradePrecheckOperationEvent -Id $operationId -Operation "Get-EsxCli host='$($VMHost.Name)' attempt=$attempt" -Phase $phase -ElapsedMilliseconds $clock.Elapsed.TotalMilliseconds
                    $operationId = $null
                }
                $mutex.ReleaseMutex()
            }
            Start-Sleep -Milliseconds (Get-Random -Minimum 100 -Maximum 500)
        }
    } finally {
        if ($ownsMutex) { $mutex.Dispose() }
    }
}
function Connect-VcfUpgradePrecheckSddcManager {

    <#
        .SYNOPSIS
        Connects to SDDC Manager via VCF.PowerCLI and stores the connection on the context.

        .DESCRIPTION
        Wraps Connect-VcfSddcManagerServer. Never logs the password. On success, stores the
        connection object and FQDN on $Context so downstream checks/credential lookups can
        reuse it without re-authenticating.

        Runs a TCP reachability pre-flight check (Test-VcfUpgradePrecheckTcpConnectivity) against
        <Fqdn>:443 first, with a short timeout - a genuine network-path problem then fails fast
        with a specific, actionable message instead of waiting out whatever long default timeout
        Connect-VcfSddcManagerServer itself uses (confirmed over 60 seconds with zero console
        feedback in that case).

        After a successful connection, verifies the SDDC Manager's VCF version is at least 5.2
        (VCF Upgrade PreCheck's minimum supported version) via Get-VcfUpgradePrecheckVcfVersion. On an unsupported
        version, disconnects immediately and throws rather than letting downstream checks run
        against an environment VCF Upgrade PreCheck was never validated on.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object from New-VcfUpgradePrecheckContext.

        .PARAMETER Fqdn
        SDDC Manager FQDN.

        .PARAMETER User
        SDDC Manager username.

        .PARAMETER Password
        SDDC Manager password as a SecureString.

        .PARAMETER IgnoreInvalidCertificate
        Trust a self-signed/untrusted SDDC Manager certificate. Off by default; intended for
        lab environments. Production use should install a trusted certificate instead.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check. Defaults to 30 seconds.

        .PARAMETER OnReachable
        Optional scriptblock invoked with no arguments immediately after the TCP reachability
        pre-flight succeeds, before authentication is attempted. Lets a caller (e.g. the
        credential-check UI) report "Network Reachability: pass" as soon as it is known, rather
        than waiting for this entire function - reachability and authentication together - to
        return. Invocation failures are logged and otherwise ignored; they never fail the connect.

        .OUTPUTS
        None. Mutates $Context.SddcManagerConnection and $Context.SddcManagerFqdn.

        .EXAMPLE
        Connect-VcfUpgradePrecheckSddcManager -Context $Context -Fqdn $cred.Fqdn -User $cred.User -Password $cred.Password
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$User,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter(Mandatory = $false)] [Switch]$IgnoreInvalidCertificate,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 30,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnReachable
    )

    Assert-VcfUpgradePrecheckNoMemoryPressure
    Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Connect-VcfSddcManagerServer' -ModuleName 'VMware.Sdk.Vcf.SddcManager'
    Write-LogMessage -Type INFO -NoNewline -Message "Checking network reachability to SDDC Manager `"$Fqdn`":443 (up to $ConnectivityTimeoutSeconds second(s))..."
    if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Fqdn -Port 443 -TimeoutSeconds $ConnectivityTimeoutSeconds)) {
        Write-LogMessage -Type WARNING -Continuation -Message 'not reachable.'
        throw [System.InvalidOperationException]::new("Could not reach `"$Fqdn`" on port 443 within $ConnectivityTimeoutSeconds second(s). Check VPN/network connectivity to the environment, firewall rules, and that the FQDN resolves to the correct address, then retry.")
    }
    Write-LogMessage -Type INFO -Continuation -Message 'reachable.'
    if ($OnReachable) {
        try {
            & $OnReachable
        } catch {
            Write-LogMessage -Type DEBUG -Message "OnReachable callback for `"$Fqdn`" threw: $($_.Exception.Message)"
        }
    }

    Write-LogMessage -Type INFO -NoNewline -Message "Connecting to SDDC Manager `"$Fqdn`" as `"$User`"..."
    try {
        $connection = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "SDDC Manager login at $Fqdn" -Request {
            Connect-VcfSddcManagerServer -Server $Fqdn -User $User -Password $Password -IgnoreInvalidCertificate:$IgnoreInvalidCertificate.IsPresent -ErrorAction Stop
        }
        Write-LogMessage -Type INFO -Continuation -Message 'connected.'
    } catch {
        $category = Get-VcfUpgradePrecheckSddcManagerConnectionFailureCategory -ErrorMessage $_.Exception.Message
        $failureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
        $isTlsFailure = $failureKind -in @('CertificateExpired', 'CertificateUntrusted', 'TlsHandshakeFailed')
        if ($isTlsFailure -or $failureKind -eq 'ServiceUnavailable') { $category = $failureKind }
        $cleanMessage = switch ($category) {
            'CertificateExpired' { 'The SDDC Manager TLS certificate or an issuing CA certificate is expired or not yet valid. Check the clocks on both systems and renew or replace the affected certificate, then retry.' }
            'CertificateUntrusted' { 'This machine could not verify the SDDC Manager TLS certificate. Verify that the certificate matches the server name and that this machine trusts its issuing CA. Install the required CA certificates or replace the server certificate, then retry.' }
            'TlsHandshakeFailed' { 'The TLS handshake with SDDC Manager failed before sign-in. Check the server and any intervening proxy or load balancer for TLS errors, then retry.' }
            'ServiceUnavailable' { "The SDDC Manager service at $Fqdn is unavailable. Check service health, then retry." }
            'NetworkUnreachable' { "Could not reach SDDC Manager `"$Fqdn`" on port 443. Check VPN/network connectivity, firewall rules, and that the FQDN resolves correctly." }
            'AuthenticationFailed' { "Authentication failed for `"$Fqdn`". Verify the username and password are correct." }
            'TimedOut' { "Connecting to SDDC Manager `"$Fqdn`" did not complete in time - TCP reachability succeeded, but login never finished. This points at a slow/overloaded SDDC Manager or a network path that accepts the TCP handshake but stalls afterward." }
            default { "Failed to connect to SDDC Manager `"$Fqdn`". Check your network connectivity and credentials." }
        }
        $failure = [System.InvalidOperationException]::new($cleanMessage)
        if ($isTlsFailure) { $failure.Data['VcfSddcManagerTlsFailure'] = $true }
        Write-LogMessage -Type WARNING -Message "SDDC Manager `"$Fqdn`" connection failed. $cleanMessage"
        throw ($failure)
    }

    $Context.SddcManagerConnection = $connection
    $Context.SddcManagerFqdn = $Fqdn

    $vcfVersion = Get-VcfUpgradePrecheckVcfVersion -Context $Context
    $minimumSupportedVersion = [Version]'5.2'
    $versionMatch = [Regex]::Match($vcfVersion, '^\d+(?:\.\d+){1,3}')
    if (-not $versionMatch.Success) {
        throw [System.InvalidOperationException]::new("SDDC Manager `"$Fqdn`" returned an invalid VCF version: $vcfVersion")
    }
    $parsedVersion = [Version]$versionMatch.Value
    if ($parsedVersion -lt $minimumSupportedVersion) {
        try {
            Disconnect-VcfSddcManagerServer -Server $Fqdn -Force -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from SDDC Manager `"$Fqdn`" after rejecting an unsupported VCF version: $($_.Exception.Message)"
        }
        $Context.SddcManagerConnection = $null
        $Context.SddcManagerFqdn = $null
        throw [System.InvalidOperationException]::new("SDDC Manager `"$Fqdn`" is running VCF $vcfVersion, which is earlier than the minimum version VCF Upgrade PreCheck supports ($minimumSupportedVersion). Upgrade to VCF 5.2 or later, or point VCF Upgrade PreCheck at a supported environment.")
    }
}
function Get-VcfUpgradePrecheckSddcManagerConnectionFailureCategory {

    <#
        .SYNOPSIS
        Classifies a Connect-VcfUpgradePrecheckSddcManager failure message so the caller can show an
        accurate, specific remediation instead of one generic message for every failure.

        .DESCRIPTION
        Confirmed live: a real authentication failure (VCF API's own
        IDENTITY_UNAUTHORIZED_ENTITY/"User is not authorized" response) was being shown to the
        user with remediation text that led with "Verify network/VPN connectivity and DNS
        resolution" - actively misleading for a failure that has nothing to do with the network
        (the TCP reachability pre-flight in Connect-VcfUpgradePrecheckSddcManager had already succeeded
        by the time this kind of error is even possible). This classifies the exception message
        into NetworkUnreachable (matches the pre-flight's own message signature exactly, since
        that one IS a real network/DNS/firewall problem), AuthenticationFailed (a recognized
        credential/authorization rejection signature), or Unknown (anything else - e.g. a TLS
        trust problem or an unexpected API error) so the remediation text can match the actual
        cause instead of guessing at network issues by default.

        .PARAMETER ErrorMessage
        The exception message from a failed Connect-VcfUpgradePrecheckSddcManager call.

        .OUTPUTS
        [String] one of 'NetworkUnreachable', 'AuthenticationFailed', 'TimedOut', 'Unknown'.

        .EXAMPLE
        Get-VcfUpgradePrecheckSddcManagerConnectionFailureCategory -ErrorMessage $_.Exception.Message
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ErrorMessage
    )

    if ($ErrorMessage -match 'Could not reach ".*" on port \d+ within \d+ second') {
        return 'NetworkUnreachable'
    }
    if ($ErrorMessage -match '(?i)UNAUTHORIZED|not authorized|invalid credentials|incorrect user ?name or password|authentication failed|401\b') {
        return 'AuthenticationFailed'
    }
    if ($ErrorMessage -match '(?i)operation (has )?timed out|timeout period|the request was aborted|task was canceled') {
        return 'TimedOut'
    }
    return 'Unknown'
}
function Test-VcfUpgradePrecheckCertificateExpiredText {

    <#
        .SYNOPSIS
        Returns $true when error text reports an expired or not-yet-valid certificate.

        .DESCRIPTION
        Matches the .NET chain status NotTimeValid and the Java PKIX messages "validity check failed",
        CertificateExpiredException, and CertificateNotYetValidException. A bare "expired" is not
        matched so expired passwords and sessions are not mistaken for certificate expiry.

        .PARAMETER Text
        The error text to inspect, including inner exception text when available.

        .OUTPUTS
        [Bool]

        .EXAMPLE
        Test-VcfUpgradePrecheckCertificateExpiredText -Text $_.Exception.ToString()
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    return [Bool]($Text -match '(?i)NotTimeValid|CertPathValidatorException:?\s*validity check failed|CertificateExpiredException|CertificateNotYetValidException|certificate (is |has )?(expired|not yet valid)')
}
function Get-VcfUpgradePrecheckExpiredCertificateFinding {

    <#
        .SYNOPSIS
        Describes an expired or not-yet-valid certificate reported in error text.

        .DESCRIPTION
        Extracts the component named by SDDC Manager's "Cannot connect to <fqdn>." wording when present
        and builds certificate-specific remediation. Returns $null when the text does not report certificate
        expiry.

        .PARAMETER Text
        The error text to inspect.

        .OUTPUTS
        [PSObject] with Component and Remediation, or $null.

        .EXAMPLE
        Get-VcfUpgradePrecheckExpiredCertificateFinding -Text $message
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    if (-not (Test-VcfUpgradePrecheckCertificateExpiredText -Text $Text)) {
        return $null
    }

    $component = 'the component'
    if ($Text -match 'Cannot connect to (\S+?)\.?\s+Cause:') { $component = $Matches[1] }
    $remediation = "Check the validity dates of the certificate on $component and its issuing CAs (for example, `openssl s_client -connect ${component}:443 | openssl x509 -noout -dates`), and confirm the clocks on SDDC Manager and that component are in sync. Replace the expired certificate, then re-run this check."
    if ($component -eq 'the component') {
        $remediation = 'Check the validity dates of the certificate presented by the failing component and its issuing CAs (for example, `openssl s_client -connect <fqdn>:443 | openssl x509 -noout -dates`), and confirm the clocks on both ends are in sync. Replace the expired certificate, then re-run this check.'
    }
    return [PSCustomObject]@{ Component = $component; Remediation = $remediation }
}
function Get-VcfUpgradePrecheckRejectedCredentialFinding {

    <#
        .SYNOPSIS
        Describes a component sign-in rejection reported in SDDC Manager error text.

        .DESCRIPTION
        Matches SDDC Manager's "Cannot connect to <fqdn>" wording combined with an Unauthorized,
        HTTP 403, incorrect-credentials, or locked-account cause, and builds remediation that points
        to Password Management and the credential connectivity check. Returns $null otherwise.

        .PARAMETER Text
        The error text to inspect.

        .OUTPUTS
        [PSObject] with Component and Remediation, or $null.

        .EXAMPLE
        Get-VcfUpgradePrecheckRejectedCredentialFinding -Text $message
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    if ($Text -notmatch '(?i)Cannot connect to\s+\S+') {
        return $null
    }
    if ($Text -notmatch '(?i)Unauthorized|statusCode:\s*40[13]|credentials were incorrect|incorrect user name or password|InvalidLogin|account[^.]*locked') {
        return $null
    }

    $component = 'the component'
    if ($Text -match 'Cannot connect to (\S+?)\.?\s+Cause:') { $component = $Matches[1] }
    $remediation = "SDDC Manager's stored credentials for $component were rejected or the account is locked. In SDDC Manager, open Administration > Password Management and check whether the accounts for $component show Disconnected (see the SDDC Manager credential connectivity check in this report). Remediate or rotate the disconnected credentials, wait out any account lockout period, then re-run this check."
    return [PSCustomObject]@{ Component = $component; Remediation = $remediation }
}
function Get-VcfUpgradePrecheckTlsTrustErrorMessage {

    <#
        .SYNOPSIS
        Recognizes a TLS certificate-trust failure and returns an actionable, user-facing message
        for it, or $null if the given error is not a certificate-trust failure.

        .DESCRIPTION
        Every hand-written REST helper in this module (Aria Automation, Aria Operations, Aria
        Suite Lifecycle Manager, NSX Manager) now passes -SkipCertificateCheck only when the
        run's resolved AllowInsecureTls value (see New-VcfUpgradePrecheckContext) is $true, instead of
        unconditionally bypassing certificate validation. When it is $false and the target
        presents an untrusted/self-signed certificate, .NET's raw exception text ("The SSL
        connection could not be established... RemoteCertificateChainErrors") is confusing and
        gives no indication of how to resolve it. Callers pass that raw message here; a non-$null
        result replaces it before the exception is thrown or logged.

        .PARAMETER ComponentName
        Human-readable name of the component being connected to, e.g. 'Aria Automation'.

        .PARAMETER Fqdn
        The FQDN the failed request was made to.

        .PARAMETER ErrorMessage
        The raw exception message to inspect.

        .PARAMETER ExceptionDetail
        Optional full exception text including inner exceptions (Exception.ToString()). Classification
        uses it so a dropped connection is not mistaken for a certificate failure.

        .OUTPUTS
        [String] an actionable message, or $null if the error is not a certificate-trust failure.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ComponentName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ErrorMessage,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ExceptionDetail = ''
    )

    $failureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord "$ErrorMessage $ExceptionDetail"
    if ($failureKind -eq 'CertificateExpired') {
        return "$ComponentName `"$Fqdn`" presented a certificate that is expired or not yet valid: $ErrorMessage. Renew or replace the certificate (and any expired issuing CA) on $Fqdn, and confirm the clocks on this machine and on $Fqdn are in sync. Trusting the certificate or ignoring certificate errors does not fix an expired certificate."
    }
    if ($failureKind -ne 'CertificateUntrusted') {
        if ($failureKind -ne 'Unknown') {
            Write-LogMessage -Type DEBUG -Message "Connection failure to `"$Fqdn`" ($ComponentName) classified as $failureKind, not a certificate-trust failure: $ErrorMessage"
        }
        return $null
    }

    return "$ComponentName `"$Fqdn`" presented a certificate that is not trusted: $ErrorMessage. Run `"Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction Ignore`" if this is a self-signed lab certificate (check the current setting with `"Get-PowerCLIConfiguration`"), or install a certificate trusted by this machine."
}
function Get-VcfUpgradePrecheckSddcManagerRequestParameter {
    <#
        .SYNOPSIS
        Returns SDK request parameters bound to the owning VCF9 manager connection.
        .DESCRIPTION
        Requires exactly one connection in VCF9 and never falls back to the SDK default server.
        Legacy modes retain their existing default-server behavior.
        .PARAMETER Context
        Current manager-scoped scan context.
        .EXAMPLE
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $context
        Invoke-VcfGetDomains @request
        .NOTES
        Returns connection references and an error policy, not serialized credentials or report data.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $parameters = @{ ErrorAction = 'Stop' }
    if ($Context.Mode -eq 'VCF9') {
        if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) {
            throw [InvalidOperationException]::new('A single scoped SDDC Manager connection is required for VCF 9 requests.')
        }
        $parameters.Server = @($Context.SddcManagerConnection)
    }
    return $parameters
}
function Get-VcfUpgradePrecheckComponentCredential {

    <#
        .SYNOPSIS
        Retrieves and caches a component credential via the SDDC Manager credential API.

        .DESCRIPTION
        Wraps Invoke-VcfGetCredentials, filtering server-side by ResourceName/ResourceType/
        AccountType. Caches the resulting PSCredential on $Context so repeated checks against
        the same target/account don't re-hit the credentials API. The plaintext password from
        the API response is wrapped via ConvertTo-SecureStringForCredential and the source
        response object is immediately discarded with Remove-Variable so it never lingers on
        the call stack.

        VCF9 lookups require exactly one manager-scoped SDK connection and never use
        a default SDDC Manager session.

        A single resource can return more than one account under the same AccountType (e.g. NSX
        Manager's SYSTEM accounts include admin/audit/root). Pass -Username to disambiguate.
        The credentials inventory must identify exactly one matching account.

        Does NOT support PSC - a vCenter's PSC/SYSTEM (SSO) credential is registered in SDDC
        Manager against its owning SSO domain's name, not the vCenter's own FQDN, so filtering
        this function's -ResourceName by Fqdn silently returns no match for a workload domain
        vCenter. Use Get-VcfUpgradePrecheckVCenterSsoCredential instead, which resolves the credential
        by domain.

        For a VCENTER/USER lookup against an FQDN in $Context.AriaOnlyVCenterFqdns (a vCenter
        hosting an Aria component that SDDC Manager does not manage), delegates to
        Get-VcfUpgradePrecheckAriaVCenterRootCredential instead of the SDDC Manager credentials API, since
        that vCenter has no SDDC Manager registration to query.

        For a VCENTER/USER lookup against $Context.ManagementVCenterFqdn when
        $Context.VCenterRootCredential is set, returns that credential directly, since a directly
        connected vCenter has no SDDC Manager registration to query.

        For an NSXT_MANAGER SYSTEM lookup for the directly configured manager, returns
        $Context.NsxManagerCredential directly instead of calling SDDC Manager, since a directly
        supplied NSX Manager has no SDDC Manager to broker the credential.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER ResourceType
        VCENTER (vCenter appliance guest OS), NSXT_MANAGER, or ESX.

        .PARAMETER AccountType
        SYSTEM, USER, or SERVICE - confirmed against a live lab to materially change which
        account comes back even for the same ResourceType/Fqdn.

        .PARAMETER Fqdn
        FQDN of the target component.

        .PARAMETER Username
        Optional disambiguator when a resource has multiple accounts of the same AccountType.

        .OUTPUTS
        [PSCredential]

        .EXAMPLE
        $rootCred = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn 'm01-vc01.example.com' -Username root
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('VCENTER', 'NSXT_MANAGER', 'ESX')] [String]$ResourceType,
        [Parameter(Mandatory = $true)] [ValidateSet('SYSTEM', 'USER', 'SERVICE')] [String]$AccountType,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Username = ''
    )

    $cacheKey = "$ResourceType|$AccountType|$Fqdn|$Username"
    if ($Context.ComponentCredentialCache.ContainsKey($cacheKey)) {
        return $Context.ComponentCredentialCache[$cacheKey]
    }

    if ($ResourceType -eq 'VCENTER' -and $AccountType -eq 'USER' -and $Context.AriaOnlyVCenterFqdns.ContainsKey($Fqdn)) {
        $ariaUsername = if ([String]::IsNullOrWhiteSpace($Username)) { 'root' } else { $Username }
        $credential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $Fqdn -Username $ariaUsername
        $Context.ComponentCredentialCache[$cacheKey] = $credential
        return $credential
    }

    if ($ResourceType -eq 'VCENTER' -and $AccountType -eq 'USER' -and $Context.VCenterRootCredential -and $Fqdn.TrimEnd('.') -eq ([String]$Context.ManagementVCenterFqdn).TrimEnd('.')) {
        if ($Username -and $Username -ne $Context.VCenterRootCredential.UserName) {
            throw [InvalidOperationException]::new("The configured vCenter guest credential for `"$Fqdn`" does not match the requested account `"$Username`".")
        }
        $Context.ComponentCredentialCache[$cacheKey] = $Context.VCenterRootCredential
        return $Context.VCenterRootCredential
    }

    if ($ResourceType -eq 'NSXT_MANAGER' -and $Context.NsxManagerFqdn) {
        if ($Fqdn.TrimEnd('.') -ine $Context.NsxManagerFqdn.TrimEnd('.') -or $AccountType -ne 'SYSTEM') {
            throw [System.InvalidOperationException]::new("The configured NSX Manager credential does not apply to the requested $AccountType account on `"$Fqdn`".")
        }
        if (-not $Context.NsxManagerCredential) {
            throw [System.InvalidOperationException]::new('The context has an NSX Manager FQDN but no NSX Manager credential configured.')
        }
        if ($Username -and $Username -ne $Context.NsxManagerCredential.UserName) {
            throw [InvalidOperationException]::new("The configured NSX Manager credential for `"$Fqdn`" does not match the requested account `"$Username`".")
        }
        $Context.ComponentCredentialCache[$cacheKey] = $Context.NsxManagerCredential
        return $Context.NsxManagerCredential
    }

    Write-LogMessage -Type DEBUG -Message "Retrieving $ResourceType/$AccountType credential for `"$Fqdn`" from SDDC Manager."
    $lookup = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
    $lookup.ResourceName = $Fqdn
    $lookup.ResourceType = $ResourceType
    $lookup.AccountType = $AccountType
    $lookup.PageSize = 0
    try {
        $response = Invoke-VcfGetCredentials @lookup
    } catch {
        throw [System.InvalidOperationException]::new("Failed to retrieve credentials for `"$Fqdn`" from SDDC Manager. Verify the SDDC Manager connection and that the component is properly registered.")
    }

    $entries = @($response.Elements)
    if ($null -ne $response.PageMetadata) { $entries = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response) }
    $normalizedFqdn = $Fqdn.TrimEnd('.')
    $hasUsername = -not [String]::IsNullOrWhiteSpace($Username)
    $candidates = @($entries | Where-Object {
        $null -ne $_ -and
        (-not $_.Resource.ResourceType -or $_.Resource.ResourceType -eq $ResourceType) -and
        (-not $_.Resource.ResourceName -or ([String]$_.Resource.ResourceName).TrimEnd('.') -ieq $normalizedFqdn) -and
        (-not $_.AccountType -or $_.AccountType -eq $AccountType) -and
        (-not $hasUsername -or $_.Username -eq $Username)
    })

    if ($candidates.Count -eq 0) {
        $usernameNote = if ($Username) { " username `"$Username`"" } else { '' }
        throw [System.InvalidOperationException]::new("SDDC Manager returned no $ResourceType/$AccountType credential for `"$Fqdn`"$usernameNote.")
    }
    if ($candidates.Count -gt 1) {
        throw [System.InvalidOperationException]::new("SDDC Manager returned multiple $ResourceType/$AccountType credentials for `"$Fqdn`". Specify the expected username when available and resolve duplicate account records.")
    }

    $match = $candidates[0]
    $secure = ConvertTo-SecureStringForCredential -PlainText $match.Password
    $credential = [PSCredential]::new($match.Username, $secure)
    Remove-Variable -Name match, candidates, entries, response -ErrorAction SilentlyContinue

    $Context.ComponentCredentialCache[$cacheKey] = $credential
    return $credential
}
function Get-VcfUpgradePrecheckSddcManagerRootCredential {

    <#
        .SYNOPSIS
        Resolves the SDDC Manager appliance's own root/OS credential via an interactive prompt.

        .DESCRIPTION
        Confirmed against a live lab: SDDC Manager's own appliance root account is NOT
        retrievable via Invoke-VcfGetCredentials (it manages credentials for the components it
        deploys, not its own OS account) - so this is deliberately NOT an API call. Prompts once
        via Read-Host -AsSecureString and caches the result on $Context for the life of the run;
        the password is never read from or written to settings.json.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager (so
        $Context.SddcManagerFqdn is available for the prompt text).

        .PARAMETER Username
        Guest OS username to pair with the prompted password. Defaults to 'root'.

        .OUTPUTS
        [PSCredential]

        .EXAMPLE
        $rootCred = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Username = 'root'
    )

    if ($Context.SddcManagerRootCredential) {
        return $Context.SddcManagerRootCredential
    }

    try {
        $securePassword = Read-Host -Prompt "Enter the $Username password for the SDDC Manager appliance ($($Context.SddcManagerFqdn)) - not available via the VCF credentials API" -AsSecureString
    } catch {
        throw [System.InvalidOperationException]::new("SDDC Manager appliance root credential for `"$($Context.SddcManagerFqdn)`" was not supplied and this session cannot prompt interactively.")
    }
    if ($securePassword.Length -eq 0) {
        throw [System.InvalidOperationException]::new('SDDC Manager appliance root password must not be empty.')
    }

    $credential = [PSCredential]::new($Username, $securePassword)
    $Context.SddcManagerRootCredential = $credential
    return $credential
}
function Resolve-VcfUpgradePrecheckEndpointApiCredential {
    <#
        .SYNOPSIS
        Resolves credentials for independently configured product endpoints.
        .DESCRIPTION
        Rejects duplicate supplied credentials for a hostname and continues with other endpoints.
        An endpoint without supplied credentials reuses its cache entry or prompts for a password.
        .PARAMETER Component
        Product display name used in diagnostics and prompts.
        .PARAMETER CredentialCache
        Run-scoped credential cache for the product.
        .PARAMETER Endpoints
        Configured endpoints and their API usernames.
        .PARAMETER PreSuppliedCredentials
        Caller-supplied endpoint hostnames and SecureString passwords.
    #>

    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PreSuppliedCredentials', Justification = 'Each supplied password is a SecureString.')]
    Param (
        [Parameter(Mandatory)] [String]$Component,
        [Parameter(Mandatory)] [Hashtable]$CredentialCache,
        [Parameter(Mandatory)] [Object[]]$Endpoints,
        [Parameter()] [Object[]]$PreSuppliedCredentials = @()
    )

    $supplied = @{}
    foreach ($entry in $PreSuppliedCredentials) {
        $key = ([String]$entry.Fqdn).Trim().TrimEnd('.')
        if (-not $key) { continue }
        if ($supplied.ContainsKey($key)) { $supplied[$key] = $null }
        else { $supplied[$key] = $entry }
    }
    foreach ($endpoint in $Endpoints) {
        if (-not $endpoint) { continue }
        $fqdn = [String]$endpoint.Fqdn
        $key = $fqdn.Trim().TrimEnd('.')
        if ($supplied.ContainsKey($key) -and $null -eq $supplied[$key]) {
            $CredentialCache.Remove($fqdn)
            Write-LogMessage -Type WARNING -Message "Multiple credentials were supplied for $Component endpoint `"$fqdn`". Supply one credential for this endpoint."
            continue
        }
        if ($CredentialCache.ContainsKey($fqdn)) { continue }

        $entry = $supplied[$key]
        if ($entry) {
            $CredentialCache[$fqdn] = [PSCredential]::new($endpoint.Username, $entry.Password)
            continue
        }
        $securePassword = Read-Host -Prompt "Enter the password for $($endpoint.Username)@$fqdn ($Component - $($endpoint.Name))" -AsSecureString
        if ($securePassword.Length -eq 0) {
            throw [InvalidOperationException]::new("Password for $Component endpoint `"$fqdn`" must not be empty.")
        }
        $CredentialCache[$fqdn] = [PSCredential]::new($endpoint.Username, $securePassword)
    }
}
function Get-VcfUpgradePrecheckAriaVCenterCredential {

    <#
        .SYNOPSIS
        Resolves the vCenter SSO login for an Aria component's own vCenter (not SDDC-Manager-
        managed) via an interactive prompt, keyed by the deduped FQDN.

        .DESCRIPTION
        Counterpart to Get-VcfUpgradePrecheckVCenterSsoCredential for vCenters that
        Get-VcfUpgradePrecheckAllVCenterFqdn added from $Context.AriaOnlyVCenterFqdns rather than from an
        SDDC Manager domain - there is no SSO-domain credential to look up via the VCF API for
        these, so the username/password are supplied at run time instead. Cached in
        $Context.AriaVCenterEndpointCredentials keyed by a lowercased FQDN so a vCenter shared
        across SDDC Manager and multiple Aria components is still only prompted for once.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The Aria component's vCenter FQDN.

        .PARAMETER Username
        vCenter SSO username configured for this Aria component's vCenter.

        .OUTPUTS
        [PSCredential]

        .EXAMPLE
        $cred = Get-VcfUpgradePrecheckAriaVCenterCredential -Context $Context -Fqdn 'aria-vc01.example.com' -Username 'administrator@vsphere.local'
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username
    )

    $cacheKey = $Fqdn.TrimEnd('.').ToLowerInvariant()
    if ($Context.AriaVCenterEndpointCredentials.ContainsKey($cacheKey)) {
        $cached = $Context.AriaVCenterEndpointCredentials[$cacheKey]
        $accountPattern = '^([^\\]+)\\([^\\]+)$'
        if (($cached.UserName -replace $accountPattern, '$2@$1') -ine ($Username -replace $accountPattern, '$2@$1')) {
            throw [System.InvalidOperationException]::new("The configured credential for Aria vCenter `"$Fqdn`" belongs to another account. Verify the vCenter username in the Aria configuration.")
        }
        return $cached
    }

    $securePassword = Read-Host -Prompt "Enter the password for `"$Username`" on Aria component vCenter `"$Fqdn`"" -AsSecureString
    if ($securePassword.Length -eq 0) {
        throw [System.InvalidOperationException]::new("Password for `"$Username`" on Aria component vCenter `"$Fqdn`" must not be empty.")
    }

    $credential = [PSCredential]::new($Username, $securePassword)
    $Context.AriaVCenterEndpointCredentials[$cacheKey] = $credential
    return $credential
}
function Get-VcfUpgradePrecheckAriaSharedGuestCredential {

    <#
        .SYNOPSIS
        Looks up a shared Aria shell credential for the requested vCenter and account.
        .DESCRIPTION
        Supports the original vCenter-only cache entry when its account matches.
        .PARAMETER Context
        Scan context holding the shared Aria shell credentials.
        .PARAMETER Fqdn
        Hosting vCenter FQDN.
        .PARAMETER Username
        Guest OS account to look up.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $context -Fqdn 'vc.example.com' -Username support
        .NOTES
        Returns no credential when the cache has no matching account.
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username
    )

    $cacheKey = $Fqdn.TrimEnd('.').ToLowerInvariant()
    $credential = $Context.AriaVCenterRootCredentials["$cacheKey|$($Username.ToLowerInvariant())"]
    if ($credential -and $credential.UserName -eq $Username) { return $credential }
    $credential = $Context.AriaVCenterRootCredentials[$cacheKey]
    if ($credential -and $credential.UserName -eq $Username) { return $credential }
}
function Get-VcfUpgradePrecheckAriaVmGuestCredential {
    <#
        .SYNOPSIS
        Resolves a registered shell credential for one appliance and account.
        .DESCRIPTION
        Rejects missing required credentials and mappings for the wrong guest account.
        .PARAMETER Context
        Scan context containing the registered credentials and required mappings.
        .PARAMETER Fqdn
        Hosting vCenter FQDN.
        .PARAMETER Username
        Required shell account.
        .PARAMETER VmName
        Appliance inventory VM name.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaVmGuestCredential -Context $context -Fqdn 'vc.example.com' -Username support -VmName 'collector'
        .NOTES
        An unmapped appliance with no required override can use a shared credential.
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$Fqdn,
        [Parameter(Mandatory)] [String]$Username,
        [Parameter(Mandatory)] [String]$VmName
    )

    $vmKey = "$($Fqdn.TrimEnd('.').ToLowerInvariant())|$($VmName.ToLowerInvariant())"
    $credential = $Context.AriaVmRootCredentials[$vmKey]
    if ($credential) {
        if ($credential.UserName -ne $Username) {
            throw [InvalidOperationException]::new("Shell credential for appliance `"$VmName`" on `"$Fqdn`" does not match the required account `"$Username`".")
        }
        return $credential
    }
    if ($Context.AriaRequiredVmRootCredentials -and $Context.AriaRequiredVmRootCredentials.ContainsKey($vmKey)) {
        throw [InvalidOperationException]::new("Shell credential missing for appliance `"$VmName`". Re-enter its password.")
    }
}
function Get-VcfUpgradePrecheckAriaVCenterRootCredential {

    <#
        .SYNOPSIS
        Resolves the guestOS root credential for an Aria component's own vCenter appliance,
        keyed by the deduped FQDN.

        .DESCRIPTION
        Distinct from Get-VcfUpgradePrecheckAriaVCenterCredential (vCenter SSO login) - this is the guest
        OS root account used by guestOS-based checks (Invoke-VcfUpgradePrecheckGuestCommand-style calls
        via Private/ApplianceCommand.ps1), mirroring Get-VcfUpgradePrecheckSddcManagerRootCredential's
        pattern but keyed per Aria-vCenter FQDN instead of a single SDDC Manager appliance.
        Shared credentials are cached by vCenter and guest account so each required account
        is prompted for once.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The Aria component's vCenter FQDN.

        .PARAMETER VmName
        Appliance VM names for the guest operations. A single scoped credential is returned
        for its node. Multi-node callers use the returned shared credential only for nodes
        without their own mapping and resolve the other credentials per node.

        .PARAMETER Username
        GuestOS username for the shared credential lookup or prompt. Defaults to 'root'.

        .OUTPUTS
        [PSCredential] Scoped or shared credential. PSCredential.Empty signals that each node
        in a multi-node request already has its own mapped credential.

        .EXAMPLE
        $rootCred = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn 'aria-vc01.example.com' -VmName 'automation01a'
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [String[]]$VmName = @(),
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Username = 'root'
    )

    $cacheKey = $Fqdn.TrimEnd('.').ToLowerInvariant()
    $nodes = @($VmName | Where-Object { $_ } | Sort-Object -Unique)
    $unmapped = [System.Collections.Generic.List[String]]::new()
    $scopedCredential = $null
    foreach ($node in $nodes) {
        $scopedCredential = Get-VcfUpgradePrecheckAriaVmGuestCredential -Context $Context -Fqdn $Fqdn -Username $Username -VmName $node
        if (-not $scopedCredential) { $unmapped.Add($node) }
    }
    if ($nodes.Count -gt 0 -and $unmapped.Count -eq 0) {
        if ($nodes.Count -eq 1) { return $scopedCredential }
        return [PSCredential]::Empty
    }
    $sharedCredential = Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $Fqdn -Username $Username
    if ($sharedCredential) { return $sharedCredential }

    try {
        $securePassword = Read-Host -Prompt "Enter the $Username password for Aria component vCenter appliance `"$Fqdn`" (guestOS checks)" -AsSecureString
    } catch {
        throw [System.InvalidOperationException]::new("GuestOS $Username credential for Aria component vCenter appliance `"$Fqdn`" was not supplied and this session cannot prompt interactively.")
    }
    if ($securePassword.Length -eq 0) {
        throw [System.InvalidOperationException]::new("GuestOS $Username password for Aria component vCenter `"$Fqdn`" must not be empty.")
    }

    $credential = [PSCredential]::new($Username, $securePassword)
    $Context.AriaVCenterRootCredentials["$cacheKey|$($Username.ToLowerInvariant())"] = $credential
    Test-VcfUpgradePrecheckAriaVCenterRootCredentialAllNode -Context $Context -Fqdn $Fqdn -Credential $credential -VmName $unmapped.ToArray()
    return $credential
}
function Test-VcfUpgradePrecheckAriaVCenterRootCredentialAllNode {

    <#
        .SYNOPSIS
        Proactively probes a newly-resolved Aria guestOS root credential against the VM names
        it was requested for, instead of assuming one node's password speaks for all of them.

        .DESCRIPTION
        Appliances without VM-scoped credentials can share a credential for the same account
        on a vCenter. This runs immediately after prompting for that credential: it probes only the VM
        names the credential was requested for (-VmName), so one password is never replayed
        against nodes that belong to other components. Each VM name is probed in parallel via
        Test-VcfUpgradePrecheckApplianceGuestOsCredential. Deliberately does not throw on a per-node
        mismatch and still returns the credential to the caller - every downstream check already
        surfaces a per-node guest-ops failure on its own, so this call is diagnostic visibility
        (a clear, early log line naming which node disagrees), not a hard gate.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The Aria component's vCenter FQDN the credential was resolved for.

        .PARAMETER VmName
        Appliance VM name(s) the credential was requested for. Only these nodes are probed;
        when empty the probe is skipped.

        .PARAMETER Credential
        The guestOS root credential to probe against the nodes named in -VmName.

        .OUTPUTS
        None. Logs an INFO line per node that authenticates and a WARNING per node that does
        not; runs once per vCenter and account per session via
        $Context.AriaVCenterRootCredentialValidatedFqdns.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaVCenterRootCredentialAllNode -Context $Context -Fqdn 'vc01.example.com' -Credential $rootCred -VmName 'aria-ops01a'
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [String[]]$VmName = @()
    )

    $username = $Credential.UserName
    $cacheKey = "$($Fqdn.TrimEnd('.').ToLowerInvariant())|$($username.ToLowerInvariant())"
    if ($Context.AriaVCenterRootCredentialValidatedFqdns.ContainsKey($cacheKey)) {
        return
    }
    $Context.AriaVCenterRootCredentialValidatedFqdns[$cacheKey] = $true

    $vmNames = @($VmName | Where-Object { $_ } | Select-Object -Unique)

    if ($vmNames.Count -eq 0) {
        Write-LogMessage -Type DEBUG -Message "No Aria appliance VM name(s) supplied for vCenter `"$Fqdn`" - skipping proactive per-node root credential probe."
        return
    }

    Write-LogMessage -Type DEBUG -Message "Probing guestOS $username credential against $($vmNames.Count) Aria appliance node(s) on `"$Fqdn`" in parallel..."
    $probeResults = Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe -VmNames $vmNames -VCenterFqdn $Fqdn -Credential $Credential

    foreach ($probeResult in $probeResults) {
        if ($probeResult.Success) {
            Write-LogMessage -Type INFO -Message "Authentication successful: Aria appliance node `"$($probeResult.VmName)`" as `"$username`" via vCenter `"$Fqdn`"."
        } else {
            $mismatchNote = if ($probeResult.ErrorCategory -eq 'GuestAuthenticationFailed') { " This node likely uses a different $username password than the others on this vCenter." } else { '' }
            $probeErrorText = $probeResult.ErrorMessage
            if ($probeResult.ErrorCategory -eq 'TlsConnectionFailed') { $probeErrorText = Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage -Detail $probeResult.ErrorMessage }
            Write-LogMessage -Type WARNING -Message "GuestOS credential check failed for Aria appliance node `"$($probeResult.VmName)`" via `"$Fqdn`" (account `"$($probeResult.UserName)`") - [$($probeResult.ErrorCategory)] $probeErrorText$mismatchNote"
        }
    }
}
function Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe {

    <#
        .SYNOPSIS
        Runs Test-VcfUpgradePrecheckApplianceGuestOsCredential against every given VM name concurrently.

        .DESCRIPTION
        Isolated from Test-VcfUpgradePrecheckAriaVCenterRootCredentialAllNode so the orchestration logic
        (dedup, success/fail branching, logging) stays unit-testable: ForEach-Object -Parallel
        runs each iteration in its own runspace with a freshly-imported module copy, which Pester
        Mock cannot intercept - so this function is the one and only seam where that happens,
        letting callers mock this whole function instead of reaching for the untestable internals.

        .PARAMETER VmNames
        Appliance VM names to probe.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages every VM in -VmNames.

        .PARAMETER Credential
        GuestOS root credential to probe against every VM in -VmNames.

        .PARAMETER OnResult
        Optional script block called with the result, completed count, and total count as each node finishes.

        .OUTPUTS
        [Object[]] one Test-VcfUpgradePrecheckApplianceGuestOsCredential result per VM name - always exactly
        one per entry in -VmNames, even if that node's runspace throws, since ForEach-Object
        -Parallel drops the output of any iteration that throws instead of surfacing it as a
        failure (see .DESCRIPTION).

        .DESCRIPTION
        Runs Test-VcfUpgradePrecheckApplianceGuestOsCredential against every given VM name concurrently via
        ForEach-Object -Parallel. Each iteration is wrapped in its own try/catch: an uncaught
        exception inside a -Parallel script block (a failed module import, a command-not-found
        error, etc.) makes ForEach-Object -Parallel silently omit that iteration's output rather
        than emit a failure object, so without this catch a thrown error would shrink the result
        array below $VmNames.Count instead of appearing as a per-node failure - and callers that
        only check "any failures in the results" (never "did every VM get a result") would then
        report success by omission.

        Each fresh runspace imports the module by the calling session's own loaded manifest path
        (resolved once up front via Get-Module) rather than by bare name, since a bare
        `Import-Module -Name 'VcfUpgradePrecheck'` only resolves when the module happens to sit on
        $env:PSModulePath - it fails with "no valid module file was found in any module
        directory" whenever VcfUpgradePrecheck was instead imported from a dev checkout path, which is how
        every non-installed session runs it.

        Retries failed VM lookups once in the calling runspace after the parallel probes finish,
        using its existing vCenter connection and reporting the final result for each retried node.
        Worker lookup diagnostics are written to the caller's log file when logging is initialized.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe -VmNames @('node1', 'node2') -VCenterFqdn 'vc01.example.com' -Credential $rootCred
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$VmNames,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnResult
    )

    $moduleName = Get-VcfUpgradePrecheckModuleManifestPath
    if (-not $moduleName) { $moduleName = 'VcfUpgradePrecheck' }
    $logFilePath = $Script:VcfUpgradePrecheckLogFilePath
    $probeResults = [System.Collections.Generic.List[Object]]::new()
    $lookupRetries = [System.Collections.Generic.List[Object]]::new()

    $VmNames | ForEach-Object -ThrottleLimit 5 -Parallel {
        $probeVmName = $_
        try {
            $probeModule = Import-Module -Name $using:moduleName -PassThru -ErrorAction Stop
            if ($using:logFilePath) {
                & $probeModule {
                    Param ($Path)
                    $Script:VcfUpgradePrecheckLogFilePath = $Path
                } $using:logFilePath
            }
            Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName $probeVmName -VCenterFqdn $using:VCenterFqdn -Credential $using:Credential
        } catch {
            [PSCustomObject]@{
                VmName        = $probeVmName
                UserName      = ($using:Credential).UserName
                Success       = $false
                Detail        = $null
                ErrorCategory = 'ProbeException'
                ErrorMessage  = $_.Exception.Message
            }
        }
    } | ForEach-Object {
        if ($_.ErrorCategory -in 'VmNotFound', 'VmLookupFailed') {
            $lookupRetries.Add($_)
            return
        }
        $probeResults.Add($_)
        if ($OnResult) { $null = & $OnResult $_ $probeResults.Count $VmNames.Count }
    }

    foreach ($retry in $lookupRetries) {
        Write-LogMessage -Type DEBUG -Message "Retrying appliance VM lookup for `"$($retry.VmName)`" on `"$VCenterFqdn`" in the connected runspace after [$($retry.ErrorCategory)]."
        try {
            $result = Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName $retry.VmName -VCenterFqdn $VCenterFqdn -Credential $Credential
        } catch {
            $retry.ErrorCategory = 'ProbeException'
            $retry.ErrorMessage = $_.Exception.Message
            $result = $retry
        }
        if ($null -eq $result) { $result = $retry }
        $probeResults.Add($result)
        if ($OnResult) { $null = & $OnResult $result $probeResults.Count $VmNames.Count }
    }

    $missingVmNames = @($VmNames | Where-Object { $_ -notin @($probeResults | ForEach-Object { $_.VmName }) })
    foreach ($missingVmName in $missingVmNames) {
        $missingResult = [PSCustomObject]@{
            VmName        = $missingVmName
            Success       = $false
            Detail        = $null
            ErrorCategory = 'ProbeException'
            ErrorMessage  = 'No result was returned for this node - the probe runspace exited without producing a result.'
        }
        $probeResults.Add($missingResult)
        if ($OnResult) { $null = & $OnResult $missingResult $probeResults.Count $VmNames.Count }
    }

    return $probeResults.ToArray()
}
function Get-VcfUpgradePrecheckDomain {

    <#
        .SYNOPSIS
        Calls Invoke-VcfGetDomains and returns its Elements, with actionable error handling.

        .DESCRIPTION
        Every domain lookup in this file (management vCenter FQDN, all vCenter FQDNs, the
        management domain object, the management domain ID, the management NSX Manager FQDN)
        wrapped its own try/catch around Invoke-VcfGetDomains with an identical generic failure
        message. That message was misleading for a specific failure mode confirmed live: a
        VCF.PowerCLI/VMware.Sdk.Vcf.SddcManager module version mismatch (e.g. a stray newer
        VMware.Sdk.Vcf.SddcManager copy under WindowsPowerShell\Modules shadowing the version
        paired with the installed VCF.PowerCLI) throws a .NET MissingMethodException -
        "Method not found: ...DomainsApi.GetDomains(...)" - which is a broken module
        installation, not a dropped SDDC Manager connection. That distinction was only visible
        in the DEBUG log, never in the message shown to the user. This centralizes the call so
        the distinction is made once and surfaced to every caller.

        .PARAMETER Type
        Optional -Type filter to pass through to Invoke-VcfGetDomains (e.g. 'MANAGEMENT').
        Omit to return every domain.

        .OUTPUTS
        [PSObject[]] the domains API response's Elements.

        .EXAMPLE
        $domains = Get-VcfUpgradePrecheckDomain -Type 'MANAGEMENT'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [String]$Type
    )

    try {
        if ($Type) {
            return @((Invoke-VcfGetDomains -Type $Type -ErrorAction Stop).Elements)
        }
        return @((Invoke-VcfGetDomains -ErrorAction Stop).Elements)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Invoke-VcfGetDomains failed: $($_.Exception.Message)"
        if ($_.Exception.Message -match '(?i)Method not found|Could not load (type|file or assembly)|TypeLoadException|FileLoadException|BadImageFormatException') {
            throw [System.InvalidOperationException]::new("Failed to call the SDDC Manager domains API due to a VCF.PowerCLI module version mismatch, not a connection problem. Run 'Get-Module -ListAvailable VCF.PowerCLI, VMware.Sdk.Vcf.SddcManager -All' and confirm only one matched, paired version set resolves (check both the PowerShell and WindowsPowerShell module directories) - a stray duplicate module version is the most common cause.")
        }
        throw [System.InvalidOperationException]::new('Failed to retrieve domains from SDDC Manager. Verify the SDDC Manager connection is still active.')
    }
}
function Get-VcfUpgradePrecheckPrimaryVCenterFqdn {

    <#
        .SYNOPSIS
        Resolves and caches the management domain's vCenter FQDN.

        .DESCRIPTION
        Uses the single management domain reported by SDDC Manager. Appliance-command checks
        that target the SDDC Manager VM itself (e.g. sddc_lock_table) must call Invoke-VMScript
        against the vCenter that manages that VM, and the SDDC Manager appliance always lives in
        the management domain - confirmed against a live lab (VCenters.Fqdn on the management
        domain element).

        Filters on -Type 'MANAGEMENT', not -IsManagementSsoDomain $true: despite its name, the API's
        isManagementSsoDomain flag means "is this domain joined to the Management domain's SSO," not
        "is this the management domain." Confirmed live: in a topology where a VI workload domain
        joins the same SSO domain as the management domain (a common configuration), the SSO filter
        returned both domains, and Select-Object -First 1 picked whichever the API happened to list
        first - a workload domain's vCenter in the confirmed case, not the actual management domain.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [String] the management domain's vCenter FQDN.

        .EXAMPLE
        $mgmtVcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.ManagementVCenterFqdn) {
        return $Context.ManagementVCenterFqdn
    }

    $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
    $vcenters = @($managementDomain.VCenters.Fqdn | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    if ($vcenters.Count -eq 0) {
        throw [System.InvalidOperationException]::new('The management domain has no vCenter FQDN.')
    }
    if ($vcenters.Count -ne 1) {
        throw [System.InvalidOperationException]::new('The management domain returned multiple vCenter records. Verify the management vCenter in SDDC Manager.')
    }
    $Context.ManagementVCenterFqdn = $vcenters[0]
    return $Context.ManagementVCenterFqdn
}
function Get-VcfUpgradePrecheckAllVCenterFqdn {

    <#
        .SYNOPSIS
        Resolves and caches every vCenter FQDN attached to SDDC Manager.

        .DESCRIPTION
        Wraps Invoke-VcfGetDomains with no filter, returning every domain SDDC Manager manages
        (the management domain and every workload domain) and reading each domain's own VCenters
        collection - the same domain-owns-its-vcenters field Get-VcfUpgradePrecheckPrimaryVCenterFqdn
        already trusts for the management domain - rather than Invoke-VcfGetVcenters's per-vCenter
        Domain sub-object, which does not reliably carry the owning domain's Name/Type for a
        workload domain vCenter (confirmed live: a workload domain's vCenter came back with a
        blank Domain, while every domain's own VCenters.Fqdn field is always populated). Checks
        that inspect vCenter/ESXi/vSAN inventory (clusters, hosts, datastores, the vCenter
        appliance itself) use Get-VcfUpgradePrecheckExecutionVCenterFqdn to select targets from this
        complete topology rather than checking only the management vCenter.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        Does not filter by SelectedDomains. Execution uses Get-VcfUpgradePrecheckExecutionVCenterFqdn;
        complete topology is retained here for domain identity, shared SSO credentials, and
        appliance hosting dependencies outside the selected check targets.

        .OUTPUTS
        [String[]] every distinct vCenter FQDN known to SDDC Manager.

        .EXAMPLE
        $vcenterFqdns = Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.AllVCenterFqdns) {
        return $Context.AllVCenterFqdns
    }

    $domains = Get-VcfUpgradePrecheckDomain
    if ($domains.Count -eq 0) {
        throw [System.InvalidOperationException]::new('SDDC Manager returned no domains.')
    }

    $fqdns = [System.Collections.Generic.List[String]]::new()
    $domainsByName = @{}
    $ownersByVCenter = @{}
    $typesByVCenter = @{}
    foreach ($domain in $domains) {
        if (-not [String]::IsNullOrWhiteSpace($domain.Name)) {
            if ($domainsByName.ContainsKey($domain.Name)) {
                throw [System.InvalidOperationException]::new("SDDC Manager returned multiple domains named `"$($domain.Name)`".")
            }
            $domainsByName[$domain.Name] = $domain
        }
        foreach ($vcenterRef in @($domain.VCenters)) {
            if ([String]::IsNullOrWhiteSpace($vcenterRef.Fqdn)) {
                continue
            }
            $hostKey = ([String]$vcenterRef.Fqdn).TrimEnd('.')
            if ($ownersByVCenter.ContainsKey($hostKey)) {
                if ($ownersByVCenter[$hostKey] -ne $domain.Name -or [String]::IsNullOrWhiteSpace($domain.Name)) {
                    throw [System.InvalidOperationException]::new("SDDC Manager returned conflicting domain owners for vCenter `"$hostKey`".")
                }
                continue
            }
            $fqdns.Add($vcenterRef.Fqdn)
            $ownersByVCenter[$hostKey] = $domain.Name
            $typesByVCenter[$hostKey] = $domain.Type
        }
    }

    $sddcManagedFqdnsLower = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($fqdn in $fqdns) {
        $null = $sddcManagedFqdnsLower.Add($fqdn.TrimEnd('.'))
    }

    $ariaEndpoints = @($Context.AriaOpsEndpoints) + @($Context.AriaAutomationEndpoints) + @($Context.AriaOpsForLogsEndpoints) + @($Context.AriaOpsForNetworksEndpoints) + @($Context.VidmEndpoints)
    foreach ($ariaEndpoint in $ariaEndpoints) {
        $ariaFqdn = $ariaEndpoint.VCenterFqdn
        if ([String]::IsNullOrWhiteSpace($ariaFqdn)) {
            continue
        }
        if (-not $sddcManagedFqdnsLower.Add($ariaFqdn.TrimEnd('.'))) { continue }
        $fqdns.Add($ariaFqdn)
        $Context.AriaOnlyVCenterFqdns[$ariaFqdn] = $true
    }

    $fqdns = @($fqdns | Select-Object -Unique)
    if ($fqdns.Count -eq 0) {
        throw [System.InvalidOperationException]::new('SDDC Manager returned no vCenters.')
    }

    foreach ($name in $domainsByName.Keys) { $Context.DomainsByName[$name] = $domainsByName[$name] }
    foreach ($fqdn in $fqdns) {
        $hostKey = $fqdn.TrimEnd('.')
        if ($ownersByVCenter.ContainsKey($hostKey)) {
            $Context.VCenterDomainsByFqdn[$fqdn] = $ownersByVCenter[$hostKey]
            $Context.VCenterDomainTypesByFqdn[$fqdn] = $typesByVCenter[$hostKey]
        }
    }
    $Context.AllVCenterFqdns = $fqdns
    return $fqdns
}
function Get-VcfUpgradePrecheckExecutionVCenterFqdn {

    <#
        .SYNOPSIS
        Selects vCenter execution targets without changing the complete topology cache.

        .DESCRIPTION
        Returns all discovered vCenters for an unrestricted run. A selected-domain run returns
        only vCenters owned by those domains and rejects selections with no matching vCenter.
        Complete topology remains available for management hosting and shared SSO dependencies.

        .PARAMETER Context
        Run context containing the selected domain names and complete topology caches.

        .OUTPUTS
        [String[]] Unique vCenter execution targets.

        .EXAMPLE
        Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $context

        .NOTES
        Recomputes selection from cached topology so changing scope cannot reuse stale targets.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $allFqdns = @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context)
    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and $env:VCF_UPGRADE_PRECHECK_EXECUTION_VCENTERS) {
        $targets = @($env:VCF_UPGRADE_PRECHECK_EXECUTION_VCENTERS | ConvertFrom-Json -ErrorAction Stop)
        $available = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($fqdn in $allFqdns) { $null = $available.Add($fqdn.Trim().TrimEnd('.')) }
        $selected = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        $scopeError = 'The supervised vCenter scope does not belong to this execution context.'
        if ($targets.Count -eq 0) { throw [IO.InvalidDataException]::new($scopeError) }
        foreach ($target in $targets) {
            if ($target -isnot [String] -or -not $available.Contains($target.Trim().TrimEnd('.'))) {
                throw [IO.InvalidDataException]::new($scopeError)
            }
            $null = $selected.Add($target.Trim().TrimEnd('.'))
        }
        return [String[]]@($allFqdns | Where-Object { $selected.Contains($_.Trim().TrimEnd('.')) })
    }
    $selectedDomains = @($Context.SelectedDomains | Where-Object { $null -ne $_ })
    if ($selectedDomains.Count -eq 0) { return $allFqdns }

    $isVSphere = $Context.Mode -eq 'vSphere'
    $matchedDomains = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $targets = [System.Collections.Generic.List[String]]::new()
    foreach ($fqdn in $allFqdns) {
        $domainName = if ($isVSphere) { $fqdn } else { Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $fqdn }
        if ($domainName -in $selectedDomains) {
            $null = $matchedDomains.Add($domainName)
            if (-not $targets.Contains($fqdn)) { $targets.Add($fqdn) }
        }
    }
    $unmatched = @($selectedDomains | Where-Object { -not $matchedDomains.Contains($_) })
    if ($unmatched.Count -gt 0) {
        throw [System.InvalidOperationException]::new("No vCenters match selected domain(s): $($unmatched -join ', ').")
    }
    return $targets.ToArray()
}
function Get-VcfUpgradePrecheckVCenterDomainName {

    <#
        .SYNOPSIS
        Resolves a vCenter FQDN to its workload domain name.

        .DESCRIPTION
        Given a vCenter FQDN, returns the name of the workload domain it belongs to by looking it
        up in the cache populated by Get-VcfUpgradePrecheckAllVCenterFqdn. If the cache is not populated
        yet, calls Get-VcfUpgradePrecheckAllVCenterFqdn to populate it rather than re-implementing the
        same domain scan here - a single source of truth for the FQDN-to-domain mapping. Returns
        an empty string if the FQDN is not found in any domain.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The vCenter FQDN to look up.

        .OUTPUTS
        [String] the workload domain name, or empty string if not found.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    if ($Context.VCenterDomainsByFqdn[$Fqdn]) {
        return $Context.VCenterDomainsByFqdn[$Fqdn]
    }

    $null = Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context

    if ($Context.VCenterDomainsByFqdn[$Fqdn]) {
        return $Context.VCenterDomainsByFqdn[$Fqdn]
    }

    Write-LogMessage -Type DEBUG -Message "No domain found for vCenter FQDN: $Fqdn"
    return ''
}
function Get-VcfUpgradePrecheckVCenterDomainType {

    <#
        .SYNOPSIS
        Resolves a vCenter FQDN to its VCF domain type (MANAGEMENT or VI).

        .DESCRIPTION
        Given a vCenter FQDN, returns the type of the VCF domain it belongs to by looking it up
        in the cache populated by Get-VcfUpgradePrecheckAllVCenterFqdn. If the cache is not populated
        yet, calls Get-VcfUpgradePrecheckAllVCenterFqdn to populate it rather than re-implementing the
        same domain scan here - a single source of truth for the FQDN-to-domain mapping. Kept as a
        sibling to Get-VcfUpgradePrecheckVCenterDomainName (rather than changing that function's
        [String] return contract) so existing callers of the domain-name cache are unaffected.
        Returns an empty string if the FQDN is not found.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The vCenter FQDN to look up.

        .OUTPUTS
        [String] the VCF domain type ("MANAGEMENT" or "VI"), or empty string if not found.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    if ($Context.VCenterDomainTypesByFqdn[$Fqdn]) {
        return $Context.VCenterDomainTypesByFqdn[$Fqdn]
    }

    $null = Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context

    if ($Context.VCenterDomainTypesByFqdn[$Fqdn]) {
        return $Context.VCenterDomainTypesByFqdn[$Fqdn]
    }

    return ''
}
function Get-VcfUpgradePrecheckDefaultResultDomain {

    <#
        .SYNOPSIS
        Resolves the Domain/DomainType stamped on results from single-target checks.

        .DESCRIPTION
        Single-target checks (SDDC Manager, Aria Suite) return results with no Domain. For a
        directly connected vCenter (vSphere Mode, where the context registers the vCenter with
        domain type 'VCENTER'), the default is the vCenter FQDN with domain type 'VCENTER'.
        Otherwise it is the SDDC Manager management domain's name with domain type 'MANAGEMENT'.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .OUTPUTS
        [PSCustomObject] with Domain and DomainType properties.

        .EXAMPLE
        $default = Get-VcfUpgradePrecheckDefaultResultDomain -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $vcenterFqdn = $Context.ManagementVCenterFqdn
    if ($vcenterFqdn -and $Context.VCenterDomainTypesByFqdn[$vcenterFqdn] -eq 'VCENTER') {
        return [PSCustomObject]@{ Domain = [String]$vcenterFqdn; DomainType = 'VCENTER' }
    }

    $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
    return [PSCustomObject]@{ Domain = [String]$managementDomain.Name; DomainType = 'MANAGEMENT' }
}
function Get-VcfUpgradePrecheckNonDomainArea {

    <#
        .SYNOPSIS
        Returns the check areas whose results belong to no workload domain.

        .DESCRIPTION
        SDDC Manager, Aria Suite and VCF Management Services act on the whole fleet rather than
        on one workload domain, so their results are never stamped with a Domain by default and
        are grouped under "Non-Domain Components" in the report. A result in one of these areas
        that a check explicitly stamped with a per-domain Domain keeps that Domain.

        .OUTPUTS
        [String[]] the area names.

        .EXAMPLE
        $nonDomainAreas = Get-VcfUpgradePrecheckNonDomainArea
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param ()

    return [String[]]@('Aria Suite', 'SDDC Manager', 'VCF Management Services')
}
function Resolve-VcfUpgradePrecheckResultDomain {

    <#
        .SYNOPSIS
        Resolves the workload domain a result belongs to from the component it targeted.

        .DESCRIPTION
        Maps a result's TargetComponent to a domain through the vCenter-to-domain cache, so a
        result that targets a vCenter lands in that vCenter's domain. NSX-area results map to the
        management domain because only the management domain's NSX Manager is scanned. Results in
        a non-domain area (see Get-VcfUpgradePrecheckNonDomainArea) and results that cannot be mapped
        return $null; a lookup failure is logged and also returns $null so the result stays
        unassigned instead of being placed in a guessed domain.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result to resolve.

        .OUTPUTS
        [PSCustomObject] with Domain and DomainType properties, or $null.

        .EXAMPLE
        $scope = Resolve-VcfUpgradePrecheckResultDomain -Context $Context -Result $result
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    if ($Result.Area -in (Get-VcfUpgradePrecheckNonDomainArea)) { return $null }
    try {
        if (-not [String]::IsNullOrWhiteSpace($Result.TargetComponent)) {
            $domainName = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $Result.TargetComponent
            if (-not [String]::IsNullOrWhiteSpace($domainName)) {
                return [PSCustomObject]@{ Domain = [String]$domainName; DomainType = [String](Get-VcfUpgradePrecheckVCenterDomainType -Context $Context -Fqdn $Result.TargetComponent) }
            }
        }
        if ($Result.Area -eq 'NSX') {
            $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
            return [PSCustomObject]@{ Domain = [String]$managementDomain.Name; DomainType = 'MANAGEMENT' }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not resolve the domain for check `"$($Result.CheckId)`": $($_.Exception.Message)"
    }
    return $null
}
function Set-VcfUpgradePrecheckResultScope {

    <#
        .SYNOPSIS
        Stamps the owning domain and VCF Operations instance name onto VCF 9 results.

        .DESCRIPTION
        VCF 9 results do not pass through the orchestrator's Management-domain backfill, so this
        fills a blank Domain/DomainType from Resolve-VcfUpgradePrecheckResultDomain and records the VCF
        Operations instance name the owning SDDC Manager was discovered under. A Domain a check
        already set is never overwritten. Results that cannot be mapped keep a blank Domain.
        The owning SDDC Manager FQDN identifies the scope independently of its display name.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object for the SDDC Manager that produced the results.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result objects to update in place.

        .PARAMETER InstanceName
        VCF Operations adapter instance name of the owning SDDC Manager. Leave empty when it is
        unknown or only repeats the FQDN.

        .EXAMPLE
        Set-VcfUpgradePrecheckResultScope -Context $context -Result $checkResults -InstanceName 'San Francisco'
    #>

    [CmdletBinding()]
    [OutputType([void])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Result,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$InstanceName = ''
    )

    foreach ($resultItem in $Result) {
        $resultItem.InstanceName = $InstanceName
        if ($Context.SddcManagerFqdn) {
            $resultItem | Add-Member -NotePropertyName ExecutionManager -NotePropertyValue ([String]$Context.SddcManagerFqdn) -Force
        }
        if (-not [String]::IsNullOrWhiteSpace($resultItem.Domain)) { continue }
        $scope = Resolve-VcfUpgradePrecheckResultDomain -Context $Context -Result $resultItem
        if ($null -eq $scope) { continue }
        $resultItem.Domain = $scope.Domain
        $resultItem.DomainType = $scope.DomainType
    }
}
function New-VcfUpgradePrecheckPerDomainResult {

    <#
        .SYNOPSIS
        Turns one outcome per vCenter into one VcfUpgradePrecheck.Result per workload domain.

        .DESCRIPTION
        Shared by checks that iterate Get-VcfUpgradePrecheckExecutionVCenterFqdn instead of a single
        management-vCenter FQDN, so a check that must run against every vCenter attached to SDDC
        Manager reports its own pass/fail per domain - extracted here rather than duplicated per
        check, mirroring how New-VcfUpgradePrecheckApplianceCommandFailureResult centralizes a different
        shared per-check outcome shape (Private/ApplianceCommand.ps1).

        Each vCenter's domain name is resolved via Get-VcfUpgradePrecheckVCenterDomainName and stamped
        onto its own result - deliberately not merged into a single rolled-up row (an earlier
        design did that, prefixing Detail lines with the vCenter FQDN instead), so a report reader
        sees each domain's own status rather than a single worst-of-all-domains verdict that hides
        which domain actually failed.

        If domain resolution throws or comes back blank for a given vCenter, that vCenter's own
        FQDN is stamped on as Domain instead of leaving it blank. Orchestrator.ps1's dispatch loop
        backfills any still-blank Domain to the Management domain, on the assumption that only a
        genuinely single-target check (SDDC Manager, Aria Suite) ever leaves Domain unset - a blank
        Domain here would otherwise get silently mislabeled as belonging to the Management domain
        instead of whichever vCenter this outcome actually came from.

        An Error outcome whose Detail matches $Context.UnreachableVCenters' cached reason for that
        vCenter (a Connect-VcfUpgradePrecheckVCenter cache-hit fast-fail, not a fresh connection attempt) is
        downgraded to Skipped here - except the first such outcome seen for that vCenter in the
        run, which is left as Error so the underlying problem still surfaces exactly once. Tracked
        via $Context.UnreachableVCenterAcknowledged. Without this, one dead vCenter produces one
        identical-looking Error row per check that targets it instead of a single Error plus a
        run of Skipped rows pointing back at it.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to resolve each vCenter's domain name.

        .PARAMETER PerVCenterOutcome
        One object per vCenter checked, each with VCenterFqdn, Status (Pass/Warning/Fail/Error/
        Skipped), Detail, and Blocking (bool) properties. May also carry a Rows property (an
        array of structured per-object rows) and/or a HostDetails property (an array of per-host
        structured data), both passed straight through to the resulting Result when present. A
        HostDetailsLabel property, when present, is likewise passed straight through (falls back
        to New-VcfUpgradePrecheckResult's own "Hosts" default otherwise). A SkipReasonTag property, when
        present on a Skipped outcome, is passed straight through to New-VcfUpgradePrecheckResult so the
        report can show a short reason next to the badge instead of the full Detail sentence. A
        StartedAt/CompletedAt pair, stamped by the calling check around that vCenter's own work,
        is used for that domain's DurationMs when present - each vCenter can otherwise take a
        very different amount of time to check, so falling back to -StartedAt/"now" for every
        outcome would report the same total run duration against every domain instead of its own.

        A Remediation property overrides the shared remediation for Fail, Warning and Error outcomes.

        .PARAMETER CheckId
        .PARAMETER Area
        .PARAMETER DisplayName
        .PARAMETER ValidationCriteria
        .PARAMETER Remediation
        Passed straight through to New-VcfUpgradePrecheckResult when supplied; omitted parameters let
        New-VcfUpgradePrecheckResult resolve them from Data/CheckCatalog.json by -CheckId instead - the
        expected path for every real check, so its own catalog entry stays the single source of
        truth instead of a second copy living in the check's own file.

        .PARAMETER StartedAt
        UTC timestamp when the check began.

        .OUTPUTS
        [PSObject[]] one VcfUpgradePrecheck.Result per domain checked.

        .EXAMPLE
        New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId 'vcenter_check_host' -StartedAt $startedAt
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$PerVCenterOutcome,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Area = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ValidationCriteria = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Remediation = '',
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt
    )

    $results = [System.Collections.Generic.List[Object]]::new()

    foreach ($outcome in $PerVCenterOutcome) {
        $outcomeStartedAt = if ($outcome.StartedAt) { $outcome.StartedAt } else { $StartedAt }
        $outcomeCompletedAt = if ($outcome.CompletedAt) { $outcome.CompletedAt } else { Get-Date }
        try {
            $domain = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $outcome.VCenterFqdn
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not resolve the workload domain name for vCenter `"$($outcome.VCenterFqdn)`": $($_.Exception.Message)"
            $domain = ''
        }
        try {
            $domainType = Get-VcfUpgradePrecheckVCenterDomainType -Context $Context -Fqdn $outcome.VCenterFqdn
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not resolve the workload domain type for vCenter `"$($outcome.VCenterFqdn)`": $($_.Exception.Message)"
            $domainType = ''
        }
        if ([String]::IsNullOrWhiteSpace($domain)) {
            $domain = $outcome.VCenterFqdn
        }

        if ($outcome.Status -in @('Fail', 'Error') -and $Context.UnreachableVCenters.ContainsKey($outcome.VCenterFqdn) -and `
                $outcome.Detail -eq $Context.UnreachableVCenters[$outcome.VCenterFqdn]) {
            if ($Context.UnreachableVCenterAcknowledged.ContainsKey($outcome.VCenterFqdn)) {
                $outcome.Status = 'Skipped'
                $outcome.Detail = "Skipped - vCenter `"$($outcome.VCenterFqdn)`" is unavailable for this run: $($outcome.Detail)"
                $outcome | Add-Member -NotePropertyName Blocking -NotePropertyValue $false -Force
                $outcome | Add-Member -NotePropertyName SkipReasonTag -NotePropertyValue 'vCenter unavailable' -Force
                if ($null -ne $outcome.PSObject.Properties['Exception']) {
                    $outcome.Exception = $null
                }
            } else {
                $Context.UnreachableVCenterAcknowledged[$outcome.VCenterFqdn] = $true
            }
        }

        $resultParams = @{
            CheckId         = $CheckId
            Status          = $outcome.Status
            Domain          = $domain
            DomainType      = $domainType
            TargetComponent = $outcome.VCenterFqdn
            TargetType      = 'vCenter'
            Detail          = $outcome.Detail
            Rows            = $outcome.Rows
            HostDetails     = $outcome.HostDetails
            EnvironmentType = [String]$Context.Mode
            StartedAt       = $outcomeStartedAt
            CompletedAt     = $outcomeCompletedAt
        }
        if ($outcome.SkippedClusters) { $resultParams['SkippedClusters'] = @($outcome.SkippedClusters) }
        if ($outcome.HostDetailsLabel) { $resultParams['HostDetailsLabel'] = $outcome.HostDetailsLabel }
        if ($outcome.Status -eq 'Skipped' -and $outcome.SkipReasonTag) { $resultParams['SkipReasonTag'] = $outcome.SkipReasonTag }
        if ($outcome.Blocking) { $resultParams['Blocking'] = $true }
        if ($outcome.BlockedUpgradeSteps) { $resultParams['BlockedUpgradeSteps'] = @($outcome.BlockedUpgradeSteps) }
        if ($outcome.Exception) { $resultParams['Exception'] = $outcome.Exception }
        if ($PSBoundParameters.ContainsKey('Area')) { $resultParams['Area'] = $Area }
        if ($PSBoundParameters.ContainsKey('DisplayName')) { $resultParams['DisplayName'] = $DisplayName }
        if ($PSBoundParameters.ContainsKey('ValidationCriteria')) { $resultParams['ValidationCriteria'] = $ValidationCriteria }
        if ($outcome.Status -in @('Fail', 'Warning', 'Error')) {
            if ($outcome.Remediation) {
                $resultParams['Remediation'] = [String]$outcome.Remediation
            } elseif ($PSBoundParameters.ContainsKey('Remediation')) {
                $resultParams['Remediation'] = $Remediation
            }
        }
        $result = New-VcfUpgradePrecheckResult @resultParams
        $result | Add-Member -NotePropertyName PerVCenter -NotePropertyValue $true
        if ($outcome.VCenterVersion) { $result | Add-Member -NotePropertyName VCenterVersion -NotePropertyValue $outcome.VCenterVersion }
        if ($outcome.EvidenceUnavailable -eq $true) { $result | Add-Member -NotePropertyName EvidenceUnavailable -NotePropertyValue $true }
        $results.Add($result)
    }

    return $results.ToArray()
}
function Write-VcfUpgradePrecheckHostBatchSnapshot {

    <#
        .SYNOPSIS
        Samples a bounded host batch at lifecycle boundaries and every thirty seconds.
        .DESCRIPTION
        Reads aggregate counters only. Progress samples are rate-limited by the caller's
        monotonic batch clock; connection waits and slow module imports remain observable.
        .PARAMETER Stage
        Batch lifecycle stage; progress samples are rate-limited.
        .PARAMETER State
        Shared batch state, queue, counters, context and monotonic clock.
        .EXAMPLE
        Write-VcfUpgradePrecheckHostBatchSnapshot -State $state -Stage workers-end
        .NOTES
        CompletedHosts counts finished commands. ConnectionsOpened is cumulative, not live sessions.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [ValidateSet('workers-start', 'workers-progress', 'workers-end')] [String]$Stage = 'workers-progress',
        [Parameter(Mandatory = $true)] [Hashtable]$State
    )

    $elapsed = $State.Clock.ElapsedMilliseconds
    if ($Stage -eq 'workers-progress' -and $elapsed -lt $State.NextSampleMilliseconds) { return }
    $samplingIntervalMilliseconds = 30000
    $State.NextSampleMilliseconds = $elapsed + $samplingIntervalMilliseconds
    Write-VcfUpgradePrecheckResourceSnapshot -Stage $Stage -CheckId ([String]$State.CheckId) -Context $State.Context -Scope $State.VCenterFqdn -Counters @{
        ElapsedMs = $elapsed; HostCount = $State.Total; CompletedHosts = $State.Counter.Current
        QueuedHosts = $State.Queue.Count; WorkerLimit = $State.BatchSize; ConnectionsOpened = $State.ConnectedWorkers.Count
        TotalHostMs = $State.Counter.TotalHostMs; MaxHostMs = $State.Counter.MaxHostMs; CleanupDeferred = [Bool]$State.CleanupDeferred
    }
}
function Get-VcfUpgradePrecheckProcessMemory {

    <#
        .SYNOPSIS
        Samples private process memory and the runtime's available memory.
        .DESCRIPTION
        Returns plain byte counts and disposes the diagnostic process handle on every exit.
        .OUTPUTS
        [PSCustomObject] PrivateBytes and AvailableBytes.
        .EXAMPLE
        Get-VcfUpgradePrecheckProcessMemory
        .NOTES
        AvailableBytes is the runtime memory budget, not an operating-system free-memory probe.
        Platforms without private-memory accounting use resident memory as a conservative fallback.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()

    $process = [Diagnostics.Process]::GetCurrentProcess()
    try {
        $privateBytes = $process.PrivateMemorySize64
        if ($privateBytes -le 0) { $privateBytes = $process.WorkingSet64 }
        return [PSCustomObject]@{PrivateBytes=$privateBytes;AvailableBytes=[GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes}
    } finally { $process.Dispose() }
}
function Wait-VcfUpgradePrecheckHostWorkerBatch {

    <#
        .SYNOPSIS
        Collects newly available worker envelopes until completion or a stop condition.
        .DESCRIPTION
        Counts each received host once and retains failure state across idle polls. Connection
        deadlines and memory-pressure drain limits are checked at the existing polling interval.
        .PARAMETER ConnectDeadline
        Deadline for the first successful worker connection.
        .PARAMETER Job
        Worker job whose output is consumed by this invocation.
        .PARAMETER State
        Shared host queue, worker counters, connection state, and memory-pressure state.
        .OUTPUTS
        [PSCustomObject] Results, ConnectTimedOut, and AllHostsCompleted.
        .EXAMPLE
        Wait-VcfUpgradePrecheckHostWorkerBatch -ConnectDeadline $deadline -Job $job -State $state
        .NOTES
        The caller owns job cleanup and validates the complete result set.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$ConnectDeadline,
        [Parameter(Mandatory = $true)] [Object]$Job,
        [Parameter(Mandatory = $true)] [Hashtable]$State
    )

    $indexedResults = [System.Collections.Generic.List[Object]]::new()
    $completedCount = 0
    $hasFailure = $false
    $connectTimedOut = $false
    $pressureState = $State.MemoryPressure
    while ($true) {
        $jobFinished = $Job.State -notin @('NotStarted', 'Running')
        foreach ($received in @(Receive-Job -Job $Job)) {
            $indexedResults.Add($received)
            if ($received.PSObject.Properties['Failure']) { $hasFailure = $true }
            if ($received.Index -ge 0) { $completedCount++ }
        }
        Write-VcfUpgradePrecheckHostBatchSnapshot -State $State
        if ($pressureState -and $pressureState.Requested -and ($State.Counter.Active -eq 0 -or ([DateTime]::UtcNow-$pressureState.DetectedAt).TotalSeconds -ge 30)) { break }
        if ($jobFinished -or $hasFailure -or $completedCount -ge $State.Total) { break }
        if (-not $State.SkipVCenterConnection -and $State.ConnectedWorkers.Count -eq 0 -and [DateTime]::UtcNow -gt $ConnectDeadline) {
            $connectTimedOut = $true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    return [PSCustomObject]@{ Results = $indexedResults; ConnectTimedOut = $connectTimedOut; AllHostsCompleted = (-not $hasFailure -and $completedCount -eq $State.Total) }
}
function Invoke-VcfUpgradePrecheckPerHostParallel {

    <#
        .SYNOPSIS
        Runs a module command once per work item, up to MaxConcurrentHosts at a time, and returns the results in input order.

        .DESCRIPTION
        Starts at most MaxConcurrentHosts workers for this invocation. Each worker imports modules
        under a shared lock, optionally opens its own vCenter session, drains a shared host queue, and closes
        its session in finally. Workers and module state are isolated between invocations.
        Nonempty batches are rejected while a previous invocation still has workers stopping.

        The command is invoked as `& $CommandName -WorkItem $item @CommandParameters` and must be
        available in module scope. Each work item exposes VMHost.Name for progress; when using
        WorkItemParameterName VMHost, supply host objects directly and Name is used instead.

        A MaxConcurrentHosts of 1 (or a single work item) runs sequentially in the caller's runspace,
        which is what lets Pester mocks apply; Mock cannot see into a separate -Parallel runspace.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used for vCenter reconnection and sub-progress.

        .PARAMETER VCenterFqdn
        The vCenter each runspace connects to.

        .PARAMETER WorkItem
        Objects with a VMHost property, one per command invocation.

        .PARAMETER CommandName
        Name of the module command to invoke per work item.

        .PARAMETER CommandParameters
        Extra parameters splatted onto every invocation.

        .PARAMETER WorkItemParameterName
        Command parameter receiving each item. Defaults to WorkItem; VMHost accepts host objects directly.

        .PARAMETER SkipVCenterConnection
        Uses session-free workers for private direct-host SOAP reads; PowerCLI imports and vCenter connections are skipped.

        .PARAMETER ProgressUnit
        Work unit used in progress reporting; defaults to hosts.

        .PARAMETER ConnectTimeoutSeconds
        Longest wait for the first worker to open a vCenter session. Workers still stalled in
        Connect-VIServer after every host is processed are abandoned instead of waited for, because
        the PowerCLI web operation timeout (300 seconds by default) cannot be shortened without
        changing the operator's PowerCLI configuration.

        .PARAMETER MaxConcurrentHosts
        Maximum concurrent invocations (1-50).

        .OUTPUTS
        [Object[]] The command's output for each work item, in the order the work items were supplied.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckPerHostParallel -Context $context -VCenterFqdn 'vc.example.com' -WorkItem $items -CommandName 'Get-VcfUpgradePrecheckEsxCredentialHostResult' -CommandParameters @{Context=$context}
        .NOTES
        SkipVCenterConnection is reserved for commands owning their private direct-host sessions.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$WorkItem = @(),
        [Parameter(Mandatory = $true)] [String]$CommandName,
        [Parameter(Mandatory = $false)] [Hashtable]$CommandParameters = @{},
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(10, 600)] [Int]$ConnectTimeoutSeconds = 90,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$ProgressUnit = 'hosts',
        [Parameter()] [Switch]$SkipVCenterConnection,
        [Parameter(Mandatory = $false)] [ValidateSet('WorkItem', 'VMHost')] [String]$WorkItemParameterName = 'WorkItem'
    )

    $totalCount = $WorkItem.Count
    if ($totalCount -eq 0) {
        return @()
    }

    Initialize-VcfUpgradePrecheckHostWorkerCleanup
    [VcfUpgradePrecheck.Runtime.HostWorkerCleanup]::ThrowIfPending()
    $checkpointDirectory = New-VcfUpgradePrecheckHostCheckpointScope -Context $Context -VCenterFqdn $VCenterFqdn -CommandName $CommandName -CommandParameters $CommandParameters
    if ($checkpointDirectory) { $MaxConcurrentHosts = Get-VcfUpgradePrecheckEmergencyHostLimit -Requested $MaxConcurrentHosts }
    $pressureDirectory = $checkpointDirectory
    if ($CommandName -ceq 'Get-VcfUpgradePrecheckHostHardwareSection') {
        $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $Context -VCenterFqdn $VCenterFqdn
        if ($scope) { $pressureDirectory = $scope.Directory }
    }
    $pressureState = Initialize-VcfUpgradePrecheckMemoryPressureState -CheckpointDirectory $pressureDirectory -Workers ([Math]::Min($MaxConcurrentHosts,$totalCount))
    $scanStartedAt = [DateTime]::UtcNow
    if ($MaxConcurrentHosts -le 1 -or $totalCount -eq 1) {
        $sequentialStatistics = @{AdmittedWorkers=1;Current=0;Active=0;PeakActive=0}
        $Context | Add-Member -NotePropertyName HostWorkerStatistics -NotePropertyValue $sequentialStatistics -Force
        $itemIndex = 0
        $parameters = @{} + $CommandParameters
        return @($WorkItem | ForEach-Object {
            $itemIndex++
            $hostName = $_.VMHost.Name
            if ($WorkItemParameterName -eq 'VMHost') { $hostName = $_.Name }
            $parameters[$WorkItemParameterName] = $_
            $sequentialStatistics.Active = 1
            $sequentialStatistics.PeakActive = 1
            try {
                Assert-VcfUpgradePrecheckNoMemoryPressure
                Invoke-VcfUpgradePrecheckHostCommand -CommandName $CommandName -Directory $checkpointDirectory -Item $_ -Parameters $parameters
            } catch {
                if ($pressureState -and $_.Exception.GetBaseException() -is [OutOfMemoryException]) {
                    $null = Request-VcfUpgradePrecheckMemoryRecovery -State $pressureState
                    Assert-VcfUpgradePrecheckNoMemoryPressure
                }
                throw
            }
            finally { $sequentialStatistics.Active = 0 }
            $sequentialStatistics.Current++
            Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $itemIndex -Total $totalCount -Label $hostName -Unit $ProgressUnit -VCenterFqdn $VCenterFqdn -ScanStartedAt $scanStartedAt
        })
    }

    $queue = [System.Collections.Concurrent.ConcurrentQueue[Object]]::new()
    for ($i = 0; $i -lt $totalCount; $i++) {
        $queue.Enqueue([PSCustomObject]@{ Index = $i; Item = $WorkItem[$i] })
    }
    $state = @{
        CheckpointDirectory=$checkpointDirectory; MemoryPressure=$pressureState
        SkipVCenterConnection=$SkipVCenterConnection.IsPresent
        Context = $Context; VCenterFqdn = $VCenterFqdn; Queue = $queue; Total = $totalCount; ProgressUnit = $ProgressUnit; ScanStartedAt = $scanStartedAt
        CommandName = $CommandName; CommandParameters = $CommandParameters; WorkItemParameterName = $WorkItemParameterName
        Counter = [Hashtable]::Synchronized(@{ Current = 0; Active = 0; PeakActive = 0; TotalHostMs = 0.0; MaxHostMs = 0.0 }); ModuleLoadLock = [Object]::new()
        ConnectedWorkers = [System.Collections.Concurrent.ConcurrentBag[Int32]]::new()
        DisconnectsPending = [System.Threading.CountdownEvent]::new(1)
        ModulePath = Get-VcfUpgradePrecheckModuleManifestPath
        LogFilePath = $Script:VcfUpgradePrecheckLogFilePath; LogLevel = $Script:VcfUpgradePrecheckLogLevel; CheckId = $Script:VcfUpgradePrecheckCurrentCheckId
    }
    $workerCount = [Math]::Min($MaxConcurrentHosts, $totalCount)
    $state.Counter.AdmittedWorkers = $workerCount
    if ($pressureState) { $pressureState.Workers = $workerCount }
    $Context | Add-Member -NotePropertyName HostWorkerStatistics -NotePropertyValue $state.Counter -Force
    $state.BatchSize = $workerCount
    $state.Clock = [Diagnostics.Stopwatch]::StartNew()
    $state.NextSampleMilliseconds = 0
    Write-VcfUpgradePrecheckHostBatchSnapshot -State $state -Stage workers-start
    $connectDeadline = [DateTime]::UtcNow.AddSeconds($ConnectTimeoutSeconds)
    $workerJob = 1..$workerCount | ForEach-Object -ThrottleLimit $workerCount -AsJob -Parallel {
        $workerState = $using:state
        $moduleLock = $workerState.ModuleLoadLock
        $initializationTimer = [Diagnostics.Stopwatch]::StartNew()
        try {
            [System.Threading.Monitor]::Enter($moduleLock)
            try {
                $lockWaitMilliseconds = $initializationTimer.ElapsedMilliseconds
                $importTimer = [Diagnostics.Stopwatch]::StartNew()
                Import-Module -Name $workerState.ModulePath -Force -ErrorAction Stop
                if (-not $workerState.SkipVCenterConnection) {
                    Import-Module -Name VMware.VimAutomation.Core -ErrorAction Stop
                    Import-Module -Name VMware.VimAutomation.Vds -ErrorAction Stop
                }
            } finally {
                [System.Threading.Monitor]::Exit($moduleLock)
            }
            & (Get-Module -Name VcfUpgradePrecheck) {
                Param ($State, $InitializationMilliseconds, $LockWaitMilliseconds, $ImportMilliseconds)
                Invoke-VcfUpgradePrecheckHostWorker -State $State -InitializationMilliseconds $InitializationMilliseconds -LockWaitMilliseconds $LockWaitMilliseconds -ImportMilliseconds $ImportMilliseconds
            } $workerState $initializationTimer.ElapsedMilliseconds $lockWaitMilliseconds $importTimer.ElapsedMilliseconds
        } catch {
            [PSCustomObject]@{ Index = -1; Failure = $_ }
        }
    }
    try {
        $batchResult = Wait-VcfUpgradePrecheckHostWorkerBatch -ConnectDeadline $connectDeadline -Job $workerJob -State $state
    } finally {
        $state.CleanupDeferred = $workerJob.State -in @('NotStarted', 'Running')
        Stop-VcfUpgradePrecheckHostWorkerJob -Job $workerJob -DisconnectsPending $state.DisconnectsPending -DrainSessions:([Bool]$batchResult.AllHostsCompleted)
        Write-VcfUpgradePrecheckHostBatchSnapshot -State $state -Stage workers-end
    }
    Assert-VcfUpgradePrecheckNoMemoryPressure
    $indexedResults = $batchResult.Results
    if ($batchResult.ConnectTimedOut) {
        throw [System.TimeoutException]::new("No worker opened a vCenter session to `"$VCenterFqdn`" within $ConnectTimeoutSeconds second(s). Verify vCenter service health and network latency, then rerun.")
    }
    $failure = $indexedResults | Where-Object { $_.PSObject.Properties['Failure'] } | Select-Object -First 1
    if ($failure) { throw $failure.Failure }
    $outputResults = @($indexedResults | Where-Object { -not $_.PSObject.Properties['ConnectionFailure'] })
    $connectionFailure = $indexedResults | Where-Object { $_.PSObject.Properties['ConnectionFailure'] } | Select-Object -First 1
    if ($connectionFailure -and $outputResults.Count -ne $totalCount) { throw $connectionFailure.ConnectionFailure }
    if ($connectionFailure) {
        Write-LogMessage -Type WARNING -Message "Continued with the remaining workers after a worker connection to `"$VCenterFqdn`" failed: $($connectionFailure.ConnectionFailure.Exception.Message)"
        $removedReason = [String]::Empty
        $removedExpiry = [DateTime]::MinValue
        $null = $Context.UnreachableVCenters.TryRemove($VCenterFqdn, [Ref]$removedReason)
        $null = $Context.UnreachableVCenterExpiry.TryRemove($VCenterFqdn, [Ref]$removedExpiry)
    }
    $indexedResults = $outputResults
    if ($indexedResults.Count -ne $totalCount) {
        throw [System.InvalidOperationException]::new("Host workers returned $($indexedResults.Count) results for $totalCount work items.")
    }
    return @($indexedResults | Sort-Object -Property Index | ForEach-Object { $_.Output })
}
function Initialize-VcfUpgradePrecheckHostWorkerCleanup {

    <#
        .SYNOPSIS
        Initializes native cleanup for abandoned host worker jobs.
        .DESCRIPTION
        Stops and disposes detached jobs without creating a PowerShell runspace. The caller
        removes each job from its owning session before transferring ownership to the worker.
        Pending cleanup prevents later host batches from retaining additional worker runspaces.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckHostWorkerCleanup
        .NOTES
        The cleanup type is compiled once under a process-wide initialization lock.
    #>

    [CmdletBinding()]
    Param ()

    if ('VcfUpgradePrecheck.Runtime.HostWorkerCleanup' -as [Type]) { return }
    $gate = [String]::Intern('VcfUpgradePrecheck.Runtime.HostWorkerCleanup')
    [Threading.Monitor]::Enter($gate)
    try {
        if ('VcfUpgradePrecheck.Runtime.HostWorkerCleanup' -as [Type]) { return }
        Add-Type -TypeDefinition @'
using System;
using System.Management.Automation;
using System.Threading;
namespace VcfUpgradePrecheck.Runtime {
    public static class HostWorkerCleanup {
        private static int pending;
        private static readonly TimeSpan CleanupGracePeriod = TimeSpan.FromSeconds(1);
        public static int PendingCount => Volatile.Read(ref pending);
        public static void ThrowIfPending() {
            if (PendingCount != 0 && !SpinWait.SpinUntil(() => PendingCount == 0, CleanupGracePeriod))
                throw new TimeoutException("A previous host worker batch is still stopping; no additional host request was started. Retry after cleanup completes.");
        }
        public static void StopAndDispose(Job job, CountdownEvent disconnectsPending, bool drainSessions) {
            Interlocked.Increment(ref pending);
            try {
                ThreadPool.QueueUserWorkItem(state => {
                    try {
                        if (drainSessions) {
                            disconnectsPending.Signal();
                            disconnectsPending.Wait();
                        }
                        job.StopJob();
                    }
                    catch (Exception) { }
                    finally {
                        try { job.Dispose(); }
                        catch (Exception) { }
                        finally {
                            disconnectsPending?.Dispose();
                            Interlocked.Decrement(ref pending);
                        }
                    }
                });
            } catch {
                Interlocked.Decrement(ref pending);
                throw;
            }
        }
    }
}
'@ -ErrorAction Stop
    } finally {
        [Threading.Monitor]::Exit($gate)
    }
}
function Stop-VcfUpgradePrecheckHostWorkerJob {

    <#
        .SYNOPSIS
        Releases the worker job of a per-host run without waiting for workers stalled in a vCenter call.

        .DESCRIPTION
        A finished job is removed directly. A running job is detached so that stopping a worker
        blocked in PowerCLI cannot delay the caller. After a successful batch, native cleanup waits
        for workers already draining their sessions before stopping any remaining work.

        .PARAMETER DisconnectsPending
        The countdown of workers that finished their connection attempt and still own cleanup.
        The countdown starts at one so workers can register until native cleanup starts.

        .PARAMETER DrainSessions
        Waits for registered workers to disconnect before stopping the job.

        .PARAMETER Job
        The job created by Invoke-VcfUpgradePrecheckPerHostParallel.

        .EXAMPLE
        Stop-VcfUpgradePrecheckHostWorkerJob -Job $workerJob
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [System.Threading.CountdownEvent]$DisconnectsPending,
        [Parameter()] [Switch]$DrainSessions,
        [Parameter(Mandatory = $true)] [Object]$Job
    )

    if ($Job.State -notin @('NotStarted', 'Running')) {
        Remove-Job -Job $Job -Force -ErrorAction SilentlyContinue
        if ($DisconnectsPending) { $DisconnectsPending.Dispose() }
        return
    }
    Initialize-VcfUpgradePrecheckHostWorkerCleanup
    $PSCmdlet.JobRepository.Remove($Job)
    [VcfUpgradePrecheck.Runtime.HostWorkerCleanup]::StopAndDispose($Job, $DisconnectsPending, $DrainSessions.IsPresent)
}
function Invoke-VcfUpgradePrecheckHostWorker {

    <#
        .SYNOPSIS
        Drains one invocation's host queue using a worker-owned vCenter session.
        .DESCRIPTION
        Module imports are serialized by the caller. Logging state and sessions belong to this
        worker invocation; optional session references are released even when host collection fails or is stopped.
        Disconnect does not use Force: PowerCLI can share an underlying connection with the caller
        and sibling workers, and Force would invalidate their references as well.
        Parallel estimates measure throughput after the startup batch, excluding initialization and
        connection delays from the recurring per-host pace.
        .PARAMETER InitializationMilliseconds
        Time spent waiting for and importing worker modules.
        .PARAMETER ImportMilliseconds
        Time spent importing worker modules after acquiring the initialization lock.
        .PARAMETER LockWaitMilliseconds
        Time waiting for the serialized module initialization lock.
        .PARAMETER State
        Shared queue, progress counter, command parameters, and run logging context.
        .OUTPUTS
        Indexed command output envelopes consumed by Invoke-VcfUpgradePrecheckPerHostParallel.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHostWorker -State $state
        .NOTES
        The caller creates State; SkipVCenterConnection avoids opening a vCenter session.
        Mutates $Script:VcfUpgradePrecheckLogFilePath, $Script:VcfUpgradePrecheckLogLevel and
        $Script:VcfUpgradePrecheckCurrentCheckId to attach worker diagnostics to the caller's log.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$State,
        [Parameter()] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$InitializationMilliseconds = 0,
        [Parameter()] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$ImportMilliseconds = 0,
        [Parameter()] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$LockWaitMilliseconds = 0
    )

    $ErrorActionPreference = 'Stop'
    $Script:VcfUpgradePrecheckLogFilePath = $State.LogFilePath
    $Script:VcfUpgradePrecheckLogLevel = $State.LogLevel
    $Script:VcfUpgradePrecheckCurrentCheckId = $State.CheckId
    Write-LogMessage -Type DEBUG -Message "[$($State.VCenterFqdn)] Worker module initialization completed in $InitializationMilliseconds ms (lock wait $LockWaitMilliseconds ms; imports $ImportMilliseconds ms)."
    $progressParameters = @{ VCenterFqdn = $State.VCenterFqdn }
    if ($State.BatchSize) { $progressParameters.BatchSize = $State.BatchSize }
    if ($State.ProgressUnit) { $progressParameters.Unit = $State.ProgressUnit }
    if ($State.MemoryPressure) { $Script:VcfUpgradePrecheckMemoryPressureState = $State.MemoryPressure }
    $context = $State.Context
    $counter = $State.Counter
    $parameters = @{} + $State.CommandParameters
    $parameterName = $State.WorkItemParameterName
    $commandName = $State.CommandName
    $initialSessions = @($global:DefaultVIServers)
    $disconnectsPending = $State.DisconnectsPending
    $tracksDisconnect = $false
    try {
        $connectionTimer = [Diagnostics.Stopwatch]::StartNew()
        if (-not $State.SkipVCenterConnection) {
            try {
                Connect-VcfUpgradePrecheckVCenter -Context $context -Fqdn $State.VCenterFqdn -Quiet
            } catch {
                Write-LogMessage -Type DEBUG -Message "[$($State.VCenterFqdn)] Worker connection failed after $($connectionTimer.ElapsedMilliseconds) ms; remaining workers continue draining the queue."
                return [PSCustomObject]@{ Index = -1; ConnectionFailure = $_ }
            } finally {
                if ($disconnectsPending) { $tracksDisconnect = $disconnectsPending.TryAddCount() }
            }
            Write-LogMessage -Type DEBUG -Message "[$($State.VCenterFqdn)] Worker connection completed in $($connectionTimer.ElapsedMilliseconds) ms."
        }
        $State.ConnectedWorkers.Add(1)
        $indexed = $null
        while (-not $counter.Failed -and -not ($State.MemoryPressure -and $State.MemoryPressure.Requested) -and $State.Queue.TryDequeue([Ref]$indexed)) {
            $parameters[$parameterName] = $indexed.Item
            $hostName = $indexed.Item.VMHost.Name
            if ($parameterName -eq 'VMHost' -or [String]::IsNullOrEmpty($hostName)) { $hostName = $indexed.Item.Name }
            $hostTimer = [Diagnostics.Stopwatch]::StartNew()
            [Threading.Monitor]::Enter($counter)
            try { $counter.Active++; $counter.PeakActive = [Math]::Max($counter.PeakActive, $counter.Active) }
            finally { [Threading.Monitor]::Exit($counter) }
            try {
                try {
                    $output = @(Invoke-VcfUpgradePrecheckHostCommand -CommandName $commandName -Directory ([String]$State.CheckpointDirectory) -Item $indexed.Item -Parameters $parameters)
                } catch {
                    if ($State.MemoryPressure -and $State.MemoryPressure.Requested -and $_.Exception.Data['VcfMemoryPressure']) { break }
                    if ($State.MemoryPressure -and $_.Exception.GetBaseException() -is [OutOfMemoryException]) {
                        $null = Request-VcfUpgradePrecheckMemoryRecovery -State $State.MemoryPressure
                        break
                    }
                    $counter.Failed = $true
                    $failureLocation = ($_.ScriptStackTrace -split '\r?\n', 2)[0]
                    Write-LogMessage -Type ERROR -Message "[$($State.VCenterFqdn)] Host '$hostName' $commandName failed: $($_.Exception.Message) (errorId=$($_.FullyQualifiedErrorId); location=$failureLocation)."
                    Write-LogMessage -Type DEBUG -Message "[$($State.VCenterFqdn)] Host '$hostName' $commandName stack trace: $($_.ScriptStackTrace)"
                    throw
                }
                $elapsedHostMs = $hostTimer.Elapsed.TotalMilliseconds
                Write-LogMessage -Type DEBUG -Message "[$($State.VCenterFqdn)] Host `"$hostName`" $commandName completed in $(Format-VcfUpgradePrecheckDuration -Milliseconds $elapsedHostMs)."
                [System.Threading.Monitor]::Enter($counter)
                try {
                    $counter.Current++
                    $counter.TotalHostMs += $elapsedHostMs
                    if ($elapsedHostMs -gt $counter.MaxHostMs) { $counter.MaxHostMs = $elapsedHostMs }
                    if ($State.BatchSize) {
                        if ($counter.Current -eq $State.BatchSize) { $counter.TimingStartedAt = [DateTime]::UtcNow }
                        if ($counter.TimingStartedAt) {
                            $progressParameters.ScanStartedAt = $counter.TimingStartedAt
                            $progressParameters.TimingBaselineCurrent = $State.BatchSize
                        }
                    }
                    Write-VcfUpgradePrecheckSubProgress -Context $context -Current $counter.Current -Total $State.Total -Label $hostName @progressParameters
                } finally {
                    [System.Threading.Monitor]::Exit($counter)
                }
                [PSCustomObject]@{ Index = $indexed.Index; Output = $output }
            } finally {
                [Threading.Monitor]::Enter($counter)
                try { $counter.Active-- } finally { [Threading.Monitor]::Exit($counter) }
            }
        }
    } finally {
        try {
            $sessions = @($global:DefaultVIServers | Where-Object { $_ -notin $initialSessions -and $_.Name -eq $State.VCenterFqdn })
            foreach ($session in $sessions) {
                try {
                    Disconnect-VIServer -Server $session -Confirm:$false -ErrorAction Stop
                } catch {
                    Write-LogMessage -Type WARNING -Message "Failed to close host worker session to '$($State.VCenterFqdn)': $($_.Exception.Message)"
                }
            }
        } finally {
            if ($tracksDisconnect) { $null = $disconnectsPending.Signal() }
        }
    }
}
function Get-VcfUpgradePrecheckVCenterCollectionFailure {
    <#
        .SYNOPSIS
        Classifies known vCenter collection failures and preserves unexpected exceptions.
        Reports structured and PowerCLI-wrapped HTTP 503 as unverified evidence.
        .PARAMETER Failure
        The caught PowerShell error record.
        .PARAMETER Target
        The vCenter endpoint whose data could not be collected.
        .PARAMETER Evidence
        The requested data or the display name of the check.
        .EXAMPLE
        Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$Failure,
        [Parameter()] [String]$Target,
        [Parameter()] [String]$Evidence
    )

    $authenticationDetail = 'The vCenter API rejected the session. Verify vCenter and vSAN service authentication, then rerun the check.'
    $authenticationAction = "Verify network access and authentication for $Target from the scan runner, then rerun the check."
    if ($Failure.ErrorDetails.Message -match '"_typeName"\s*:\s*"NotAuthenticated"') {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $authenticationDetail; Remediation = $authenticationAction }
    }
    for ($exception = $Failure.Exception; $null -ne $exception; $exception = $exception.InnerException) {
        if ($exception.GetType().Name -eq 'NotAuthenticated' -or $exception.Message -match '(?i)\bnot authenticated\b') {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = $authenticationDetail; Remediation = $authenticationAction }
        }
        if ($exception -is [TimeoutException] -and $exception.Message.StartsWith('A previous host worker batch is still stopping;', [StringComparison]::Ordinal)) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = $exception.Message; Remediation = 'Wait for the previous host workers to stop, then rerun the check.' }
        }
    }
    if ($Target -and $Evidence) {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $Failure -Target $Target -Evidence $Evidence
        if ($outage) { return [PSCustomObject]$outage }
    }
    $collectionAction = "Review the collection error for $Evidence on $Target. Verify that the scan account can read the required data, then rerun the check."
    if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $Failure) {
        return [PSCustomObject]@{ Status = 'Warning'; Detail = "Could not verify $Evidence on $Target."; Remediation = $collectionAction }
    }
    return [PSCustomObject]@{ Status = 'Error'; Detail = $Failure.Exception.Message; Remediation = $collectionAction }
}
function Invoke-VcfUpgradePrecheckVCenterRead {

    <#
        .SYNOPSIS
        Retries a read once after the owning vCenter rejects its session.
        .DESCRIPTION
        Discards buffered output from a failed attempt, closes the stale connection and clears
        session-bound inventory through component teardown. Other failures are never retried.
        .PARAMETER Context
        Run context owning the connection and inventory caches.
        .PARAMETER Request
        Read-only operation, rebuilt after reconnection when authentication expires.
        .PARAMETER Server
        Owning vCenter FQDN, including the hosting vCenter for appliance simulations.
        .OUTPUTS
        [Object[]] Complete successful request output.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVCenterRead -Context $context -Server $server -Request { Get-Cluster -Server $server -ErrorAction Stop }
        .NOTES
        Authentication retries are bounded across nested readers. Never use for mutations.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Request,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        try {
            $output = @(& $Request)
            return $output
        } catch {
            $failure = $_
            if ((Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $failure).Status -ne 'Fail') { throw }
            $exception = $failure.Exception
            $alreadyRetried = $false
            while ($null -ne $exception) {
                $alreadyRetried = $alreadyRetried -or $exception.Data.Contains('VcfSessionRetried')
                $exception = $exception.InnerException
            }
            if ($alreadyRetried) { throw }
            if ($attempt -eq 1) {
                $failure.Exception.Data['VcfSessionRetried'] = $true
                throw
            }
            Write-LogMessage -Type WARNING -Message "vCenter '$Server' rejected its session; reconnecting and retrying this read once."
            Disconnect-VcfUpgradePrecheckComponent -Context $Context -Fqdn $Server
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Server
        }
    }
}
function Invoke-VcfUpgradePrecheckPerVCenterCheck {

    <#
        .SYNOPSIS
        Runs a scriptblock against every vCenter attached to SDDC Manager and turns the outcomes
        into one VcfUpgradePrecheck.Result per workload domain.

        .DESCRIPTION
        Centralizes the "resolve catalog/displayName/blocking -> enumerate every vCenter FQDN
        (Error result on enumeration failure) -> foreach FQDN { connect, invoke -Body, stamp
        StartedAt/CompletedAt, classify collection failures } -> New-VcfUpgradePrecheckPerDomainResult"
        skeleton that was duplicated near-verbatim across every vCenter/vSAN check under
        Private/Checks/VCenter and Private/Checks/Vsan - the PowerCLI/API-based counterpart to
        Invoke-VcfUpgradePrecheckVCenterApplianceCliCheck, which already centralizes the equivalent
        shape for appliance-CLI (guest-command) checks.

        -Body is invoked once per vCenter FQDN, after Connect-VcfUpgradePrecheckVCenter has already
        connected to it, as `& $Body $Context $vcenterFqdn`. It must return a PSCustomObject
        with Status and Detail (Rows, HostDetails, BlockedUpgradeSteps, and SkipReasonTag are optional and passed
        through untouched - SkipReasonTag only matters when Status is Skipped). VCenterFqdn and
        the catalog's default Blocking are added by this function. An outcome can explicitly
        identify a blocking condition and the affected upgrade steps.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER CheckId
        The check's catalog ID (Data/CheckCatalog.json), used to resolve DisplayName/
        ValidationCriteria/Remediation/Blocking and passed through to the result objects.

        .PARAMETER Area
        Passed straight through to New-VcfUpgradePrecheckResult (e.g. 'vCenter', 'vSAN').

        .PARAMETER DisplayName
        Overrides the catalog's own displayName when supplied.

        .PARAMETER Body
        ScriptBlock invoked per vCenter as `param($Context, $VCenterFqdn) ...`, returning an
        outcome PSCustomObject with at least Status and Detail.

        .OUTPUTS
        [PSObject[]] one VcfUpgradePrecheck.Result per domain checked.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_check_host' -Area vCenter -DisplayName $DisplayName -Body {
            param($Context, $VCenterFqdn)
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $VCenterFqdn)
            [PSCustomObject]@{ Status = 'Pass'; Detail = "Checked $($hosts.Count) host(s)." }
        }
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Area,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [ScriptBlock]$Body
    )

    $startedAt = Get-Date
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$CheckId]
    $resolvedDisplayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $blocking = Get-VcfUpgradePrecheckBlockingStatusFromCatalog -CheckId $CheckId
    $validationCriteria = $catalogEntry.validationCriteria
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode

    try {
        $vcenterFqdns = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        if ($vcenterFqdns.Count -eq 0) { throw [System.InvalidOperationException]::new('No vCenters match the selected scope.') }
    } catch {
        $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Area $Area -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName `
            -Remediation 'Review the target discovery error and verify the selected vCenter targets in the scan setup. Rerun the check.'
        $result | Add-Member -NotePropertyName PerVCenter -NotePropertyValue $true
        return $result
    }

    $includeVCenterVersion = $CheckId -in @('vcenter_detect_vsphere_supervisor', 'vcenter_vsphere_supervisor_cluster_version',
        'vcenter_supervisor_health', 'vcenter_supervisor_upgrade_path', 'vcenter_vkr_compatibility')
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $connected = $false
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $connected = $true
            $bodyResult = Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $vcenterFqdn -Request { & $Body $Context $vcenterFqdn }
            $bodyResult | Add-Member -NotePropertyName VCenterFqdn -NotePropertyValue $vcenterFqdn -Force
            $bodyResult | Add-Member -NotePropertyName Blocking -NotePropertyValue ($blocking -or $bodyResult.Blocking -eq $true) -Force
            if ($includeVCenterVersion) {
                $bodyResult | Add-Member -NotePropertyName VCenterVersion -NotePropertyValue (Get-VcfUpgradePrecheckVCenterRelease -Fqdn $vcenterFqdn) -Force
            }
            $bodyResult
        } catch {
            $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $vcenterFqdn -Evidence $resolvedDisplayName
            if (-not $connected -and $failure.Status -eq 'Error') {
                $failure.Status = 'Fail'
                $failure.Remediation = "Verify network access and authentication for $vcenterFqdn from the scan runner, then rerun the check."
            }
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $failure.Status; Detail = $failure.Detail; Blocking = $blocking
                Rows = @(); Remediation = $failure.Remediation; EvidenceUnavailable = $true }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $CheckId -Area $Area `
        -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -DisplayName $resolvedDisplayName
}
function Get-VcfUpgradePrecheckManagementDomain {

    <#
        .SYNOPSIS
        Resolves and caches the management domain object.

        .DESCRIPTION
        Queries Invoke-VcfGetDomains with -Type 'MANAGEMENT' and requires exactly one domain object
        (with Id, Name, and other properties). Used to get domain-wide information. Filters on
        domain Type, not -IsManagementSsoDomain - see Get-VcfUpgradePrecheckPrimaryVCenterFqdn for why
        that flag does not identify the management domain.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [PSObject] the management domain object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.ManagementDomainObject) {
        return $Context.ManagementDomainObject
    }

    $domains = @(Get-VcfUpgradePrecheckDomain -Type 'MANAGEMENT' | Where-Object { $null -ne $_ -and (-not $_.Type -or $_.Type -eq 'MANAGEMENT') })
    if ($domains.Count -eq 0) {
        throw [System.InvalidOperationException]::new('SDDC Manager did not return a management domain.')
    }
    if ($domains.Count -ne 1) {
        throw [System.InvalidOperationException]::new('SDDC Manager returned multiple management domains. Verify the domain inventory.')
    }
    $Context.ManagementDomainObject = $domains[0]
    return $Context.ManagementDomainObject
}
function Get-VcfUpgradePrecheckManagementDomainId {

    <#
        .SYNOPSIS
        Resolves and caches the management domain's SDDC Manager domain ID.

        .DESCRIPTION
        Reads the ID from the resolved management domain for domain-scoped inventory calls (e.g. Invoke-VcfGetVcenters
        -DomainId, Invoke-VcfGetNsxUpgradeResources -DomainId).

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [String] the management domain's ID.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.ManagementDomainId) {
        return $Context.ManagementDomainId
    }

    $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
    if ([String]::IsNullOrWhiteSpace($managementDomain.Id)) {
        throw [System.InvalidOperationException]::new('SDDC Manager did not return a management domain ID.')
    }

    $Context.ManagementDomainId = $managementDomain.Id
    return $managementDomain.Id
}
function Get-VcfUpgradePrecheckVcfVersion {

    <#
        .SYNOPSIS
        Returns the SDDC Manager version string.

        .DESCRIPTION
        Queries the SDDC Manager API to retrieve its version (e.g. "5.2.1.0-24305054")
        and caches the result to avoid repeated API calls. Returns the Version property
        of the management domain's SDDC Manager.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .OUTPUTS
        [String] The SDDC Manager version string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.VcfVersion) {
        return $Context.VcfVersion
    }

    try {
        $discoveryClock = [Diagnostics.Stopwatch]::StartNew()
        Write-LogMessage -Type DEBUG -Message 'Resolving management domain for SDDC Manager version discovery...'
        $managementDomainId = Get-VcfUpgradePrecheckManagementDomainId -Context $Context
        Write-LogMessage -Type DEBUG -Message "Management domain resolved in $([Math]::Round($discoveryClock.Elapsed.TotalSeconds, 2)) second(s)."
        $discoveryClock.Restart()
        Write-LogMessage -Type DEBUG -Message 'Retrieving SDDC Manager version inventory...'
        $response = Invoke-VcfGetSddcManagers -ErrorAction Stop
        Write-LogMessage -Type DEBUG -Message "SDDC Manager version inventory retrieved in $([Math]::Round($discoveryClock.Elapsed.TotalSeconds, 2)) second(s)."
        $managers = @($response.Elements | Where-Object { $_.Domain.Id -eq $managementDomainId })
        if ($managers.Count -gt 1) {
            throw [System.InvalidOperationException]::new('Multiple SDDC Manager version records match the management domain.')
        }
        $version = if ($managers.Count -eq 1) { $managers[0].Version }

        if ([String]::IsNullOrWhiteSpace($version)) {
            throw [System.InvalidOperationException]::new("SDDC Manager did not return a version string.")
        }

        $Context.VcfVersion = $version
        return $version
    } catch {
        throw [System.InvalidOperationException]::new("Failed to retrieve the SDDC Manager version: $($_.Exception.Message)", $_.Exception)
    }
}
function Get-VcfUpgradePrecheckSddcVersionSupportMessage {

    <#
        .SYNOPSIS
        Returns a user-facing message when an SDDC Manager version cannot use the VCF 5 workflow.

        .DESCRIPTION
        The VCF 5 workflow supports SDDC Manager 5.x only. A 9.0.x release belongs to the VCF 9
        workflow, so the message tells the user to reconfigure the environment for VCF 9.0. Any
        other release, including versions below 5.0, 9.1.x, and strings that do not start with a
        major.minor version, is reported as not supported.

        .PARAMETER Fqdn
        SDDC Manager FQDN used in the message.

        .PARAMETER Version
        SDDC Manager version string, for example "5.2.1.0-24305054".

        .OUTPUTS
        [String] the message to show the user, or $null when the version is supported.

        .EXAMPLE
        $message = Get-VcfUpgradePrecheckSddcVersionSupportMessage -Fqdn 'sddc.example.com' -Version '9.0.0.0-24703748'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Version
    )

    $parsed = [Regex]::Match($Version, '^\s*(\d+)\.(\d+)')
    if ($parsed.Success -and $parsed.Groups[1].Value -eq '5') {
        return $null
    }
    if ($parsed.Success -and $parsed.Groups[1].Value -eq '9' -and $parsed.Groups[2].Value -eq '0') {
        return "SDDC Manager '$Fqdn' is running VCF 9.0 ($Version). Reconfigure your environment for VCF 9.0."
    }
    return "SDDC Manager '$Fqdn' is running version '$Version', which is not supported. This workflow supports VCF 5.x."
}
function Get-VcfUpgradePrecheckVCenterSsoDomainName {

    <#
        .SYNOPSIS
        Resolves the name of the SSO domain that owns a vCenter's PSC/SYSTEM credential.

        .DESCRIPTION
        SDDC Manager registers a vCenter's PSC/SYSTEM credential against the SSO domain that owns
        it, not against the vCenter's own FQDN - looking a credential up via -ResourceName
        <vCenter FQDN> silently returns no match for a workload domain vCenter (confirmed live:
        SDDC Manager returned no PSC/SYSTEM credential for a workload domain vCenter with a
        working SSO login).

        A workload domain either owns an isolated SSO domain (its own PSC/SYSTEM credential,
        registered under its own domain name) or joined the Management domain's shared SSO domain
        (IsManagementSsoDomain = $true on the domain object) - in the latter case the Management
        domain's own PSC/SYSTEM credential must be used instead, since no separate credential is
        ever registered under the workload domain's name. Shared by
        Get-VcfUpgradePrecheckVCenterSsoCredential (needs a PSCredential) and
        Test-VcfVcenterPasswordPolicyExpiry (needs the raw credential ID).

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER Fqdn
        vCenter FQDN whose owning SSO domain name should be resolved.

        .OUTPUTS
        [String] the name of the domain whose PSC/SYSTEM credential owns this vCenter's SSO login.

        .EXAMPLE
        $ssoDomainName = Get-VcfUpgradePrecheckVCenterSsoDomainName -Context $Context -Fqdn 'w01-vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $domainName = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $Fqdn
    if ([String]::IsNullOrWhiteSpace($domainName)) {
        throw [System.InvalidOperationException]::new("Could not resolve the workload domain that owns vCenter `"$Fqdn`" - cannot determine which domain's PSC/SYSTEM credential to use.")
    }

    $domain = $Context.DomainsByName[$domainName]
    if ($domain -and $domain.IsManagementSsoDomain) {
        return (Get-VcfUpgradePrecheckManagementDomain -Context $Context).Name
    }
    return $domainName
}
function Get-VcfUpgradePrecheckVCenterSsoCredential {

    <#
        .SYNOPSIS
        Resolves and caches a vCenter's PSC/SYSTEM (SSO) credential via its owning domain.

        .DESCRIPTION
        Resolves the vCenter's owning SSO domain via Get-VcfUpgradePrecheckVCenterSsoDomainName, then
        queries Invoke-VcfGetCredentials by that domain's name (-DomainName) instead of the
        vCenter's FQDN - see that function's comment for why FQDN-based lookup (as
        Get-VcfUpgradePrecheckComponentCredential does for every other resource type) does not work for
        PSC/SYSTEM credentials.

        Returns $Context.VCenterCredential directly, without querying SDDC Manager, when it is set
        and Fqdn is $Context.ManagementVCenterFqdn (vSphere Mode's directly connected vCenter).

        When SDDC Manager returns no matching credential, the thrown exception names the vCenter's
        own domain and states whether it shares the Management domain's SSO (re-check domain/SSO
        alignment) or owns an isolated SSO domain (points at KB 434886 to verify that domain's PSC
        account record in the SDDC Manager database), instead of a bare "no credential" message.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER Fqdn
        vCenter FQDN whose owning domain's PSC/SYSTEM credential should be resolved.

        .OUTPUTS
        [PSCredential]

        .EXAMPLE
        $ssoCredential = Get-VcfUpgradePrecheckVCenterSsoCredential -Context $Context -Fqdn 'w01-vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    if ($Context.VCenterCredential -and $Fqdn -eq $Context.ManagementVCenterFqdn) {
        return $Context.VCenterCredential
    }

    $ssoDomainName = Get-VcfUpgradePrecheckVCenterSsoDomainName -Context $Context -Fqdn $Fqdn

    $cacheKey = "PSC|SYSTEM|$ssoDomainName"
    if ($Context.ComponentCredentialCache.ContainsKey($cacheKey)) {
        return $Context.ComponentCredentialCache[$cacheKey]
    }

    Write-LogMessage -Type DEBUG -Message "Retrieving PSC/SYSTEM credential for domain `"$ssoDomainName`" (vCenter `"$Fqdn`")."
    $lookup = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
    try {
        $response = Invoke-VcfGetCredentials @lookup -ResourceType PSC -AccountType SYSTEM -DomainName $ssoDomainName -PageSize 0
    } catch {
        throw [System.InvalidOperationException]::new("Failed to retrieve the PSC/SYSTEM credential for domain `"$ssoDomainName`" from SDDC Manager. Verify the SDDC Manager connection and that the domain is properly registered.")
    }

    $entries = @($response.Elements)
    if ($null -ne $response.PageMetadata) { $entries = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response) }
    $candidates = @($entries | Where-Object {
        $null -ne $_ -and (-not $_.AccountType -or $_.AccountType -eq 'SYSTEM') -and
        (-not $_.Resource.ResourceType -or $_.Resource.ResourceType -eq 'PSC') -and
        (-not $_.Resource.DomainName -or $_.Resource.DomainName -eq $ssoDomainName)
    })
    if ($candidates.Count -eq 0) {
        $domainName = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $Fqdn
        $domain = $Context.DomainsByName[$domainName]
        $diagnosis = if ($domain -and $domain.IsManagementSsoDomain) {
            "Domain `"$domainName`" reports IsManagementSsoDomain = True (joined to the Management domain's shared SSO domain), so the credential was expected under the Management domain `"$ssoDomainName`" - re-check that domain/SSO alignment in SDDC Manager."
        } else {
            "Domain `"$domainName`" owns an isolated SSO domain (SsoName `"$($domain.SsoName)`") - verify the PSC/SYSTEM account record for this domain in the SDDC Manager database is present and correct (see KB 434886: https://knowledge.broadcom.com/external/article/434886/retrieving-nsx-credentials-via-the-sddc.html)."
        }
        throw [System.InvalidOperationException]::new("SDDC Manager returned no PSC/SYSTEM credential for domain `"$ssoDomainName`" (vCenter `"$Fqdn`"). $diagnosis")
    }
    if ($candidates.Count -gt 1) {
        throw [System.InvalidOperationException]::new("SDDC Manager returned multiple PSC/SYSTEM credentials for domain `"$ssoDomainName`" (vCenter `"$Fqdn`"). Resolve the ambiguous credential records and rerun.")
    }

    $match = $candidates[0]
    $secure = ConvertTo-SecureStringForCredential -PlainText $match.Password
    $credential = [PSCredential]::new($match.Username, $secure)
    Remove-Variable -Name match, candidates, entries, response -ErrorAction SilentlyContinue

    $Context.ComponentCredentialCache[$cacheKey] = $credential
    return $credential
}
function Test-VcfUpgradePrecheckTcpConnectivityWithRetry {

    <#
        .SYNOPSIS
        Runs Test-VcfUpgradePrecheckTcpConnectivity up to a fixed number of attempts and logs each failure.

        .DESCRIPTION
        A single failed pre-flight can be a transient stall or reset while many parallel workers
        open connections to the same endpoint at once. Retrying before the caller records a
        run-wide "unreachable" verdict keeps one blip from skipping every later check.

        .PARAMETER ComputerName
        Hostname or IP address to test.

        .PARAMETER Port
        TCP port to test.

        .PARAMETER TimeoutSeconds
        Maximum time to wait for each attempt.

        .PARAMETER Attempts
        Total number of attempts before reporting failure.

        .PARAMETER RetryDelaySeconds
        Seconds to wait between attempts.

        .OUTPUTS
        [Boolean] $true if any attempt connected, else $false.

        .EXAMPLE
        Test-VcfUpgradePrecheckTcpConnectivityWithRetry -ComputerName 'vc01.example.com' -Port 443 -TimeoutSeconds 15
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ComputerName,
        [Parameter(Mandatory = $true)] [Int]$Port,
        [Parameter(Mandatory = $true)] [Int]$TimeoutSeconds,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 10)] [Int]$Attempts = 3,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 60)] [Int]$RetryDelaySeconds = 2
    )

    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        if (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $ComputerName -Port $Port -TimeoutSeconds $TimeoutSeconds) {
            return $true
        }
        Write-LogMessage -Type WARNING -Message "TCP reachability check to `"$ComputerName`":$Port failed (attempt $attempt of $Attempts)."
        if ($attempt -lt $Attempts -and $RetryDelaySeconds -gt 0) {
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }
    return $false
}
function Get-VcfUpgradePrecheckExceptionTypeChain {

    <#
        .SYNOPSIS
        Returns the type and message of an exception and each inner exception on one line.

        .PARAMETER Exception
        The exception to describe.

        .OUTPUTS
        [String] "Type: message > InnerType: message" for the full inner-exception chain.

        .EXAMPLE
        Get-VcfUpgradePrecheckExceptionTypeChain -Exception $_.Exception
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [System.Exception]$Exception
    )

    $links = [System.Collections.Generic.List[String]]::new()
    for ($current = $Exception; $null -ne $current; $current = $current.InnerException) {
        $links.Add("$($current.GetType().FullName): $($current.Message)")
    }
    return ($links -join ' > ')
}
function Get-VcfUpgradePrecheckConnectionFailureKind {

    <#
        .SYNOPSIS
        Classifies certificate, transport, TLS handshake, and service availability failures.

        .DESCRIPTION
        PowerCLI and .NET report every TLS handshake failure as "The SSL connection could not be
        established"; the cause is only in the inner exceptions. Certificate trust is reported only
        when the exception text contains certificate evidence (chain errors, name mismatch,
        untrusted root, "remote certificate is invalid"). A transport closed mid-handshake
        (unexpected EOF, 0 bytes from the transport, reset) is ConnectionDropped. A handshake
        failure with neither kind of evidence is TlsHandshakeFailed and must not be described as a
        certificate problem. An expired or not-yet-valid certificate is CertificateExpired, checked
        before CertificateUntrusted because renewing the certificate, not trusting it, is the fix.

        .PARAMETER ErrorRecord
        An error record, exception, or text to inspect. The full exception text, including inner exceptions, is searched.

        .OUTPUTS
        [String] CertificateExpired, CertificateUntrusted, ConnectionDropped, TlsHandshakeFailed,
        ServiceUnavailable, or Unknown.

        .EXAMPLE
        Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [Object]$ErrorRecord
    )

    $errorText = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception.ToString() } else { [String]$ErrorRecord }
    if (Test-VcfUpgradePrecheckCertificateExpiredText -Text $errorText) {
        return 'CertificateExpired'
    }
    if ($errorText -match '(?i)RemoteCertificateChainErrors|RemoteCertificateNameMismatch|RemoteCertificateNotAvailable|SslPolicyErrors|UntrustedRoot|PartialChain|NotTimeValid|remote certificate is invalid|trust relationship|PKIX|invalid.{0,40}certificate|certificate.{0,40}(invalid|not trusted|untrusted|chain|expired)') {
        return 'CertificateUntrusted'
    }
    if ($errorText -match '(?i)unexpected EOF|0 bytes from the transport|connection (was )?(forcibly )?(closed|reset)|connection reset by peer|broken pipe') {
        return 'ConnectionDropped'
    }
    if ($errorText -match '(?i)SSL connection could not be established|handshake') {
        return 'TlsHandshakeFailed'
    }
    if ($errorText -match '(?i)\bServerTooBusyException\b|(?:HTTP service located at|vCenter API at) https://[^\s/]+/sdk is unavailable|\bHTTP(?:/\d(?:\.\d)?)? 503\b|\b503 \(Service Unavailable\)|\(503\) Service Unavailable|Response status code does not indicate success: 503\b|^The [^\r\n]+ service at \S+ is unavailable\.') {
        return 'ServiceUnavailable'
    }
    return 'Unknown'
}
function Test-VcfUpgradePrecheckRemoteEvidenceUnavailable {
    <#
        .SYNOPSIS
        Identifies recognized remote access failures that leave check evidence unverified.
        .PARAMETER Failure
        The terminating error from a remote connection or read.
        .EXAMPLE
        Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_
        .OUTPUTS
        [Bool] True when the failure identifies a permissions, transport, or service problem.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$Failure
    )

    if ($Failure.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError', 'ConnectionError', 'OperationTimeout', 'ResourceUnavailable') { return $true }
    for ($exception = $Failure.Exception; $null -ne $exception; $exception = $exception.InnerException) {
        if ($exception -is [IO.InvalidDataException] -or $exception -is [FormatException] -or $exception -is [ArgumentException] -or
            $exception -is [System.Management.Automation.CommandNotFoundException]) { return $false }
        if ($exception -is [Net.Sockets.SocketException] -or $exception -is [TimeoutException] -or $exception -is [Security.Authentication.AuthenticationException]) { return $true }
        $status = $null
        if ($exception -is [Microsoft.PowerShell.Commands.HttpResponseException]) { $status = $exception.Response.StatusCode }
        if ($exception -is [Net.Http.HttpRequestException]) {
            $status = $exception.StatusCode
            if ($null -eq $status) { return $true }
        }
        if ([Int]$status -in 401, 403, 408, 429, 500, 502, 503, 504) { return $true }
        if ($exception.Message -match '(?i)\bauthentication (failed|failure)\b|\binvalid credentials\b|\blogin rejected\b|\bHTTP\s*\(?\s*(401|403|408|429|50[0234])\b') { return $true }
    }
    if (Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail (Get-VcfExceptionDetail -ErrorRecord $Failure)) { return $true }
    return (Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $Failure) -ne 'Unknown'
}
function Connect-VcfUpgradePrecheckVIServerWithRetry {

    <#
        .SYNOPSIS
        Calls Connect-VIServer with bounded retries for transient failures.

        .DESCRIPTION
        Connect-VcfUpgradePrecheckVCenter caches connection failures. Retries let a connection
        recover before a transient failure is cached. Retries cover timeouts, dropped connections,
        and temporary SDK service unavailability. Authentication, certificate, and prompt errors
        are rethrown immediately.

        .PARAMETER Fqdn
        vCenter FQDN to connect to.

        .PARAMETER Credential
        SSO credential for the connection.

        .PARAMETER RetryDelaySeconds
        Delay before each retry. The number of elements is the number of retries. Defaults to two retries after 5 and 15 seconds.

        .EXAMPLE
        Connect-VcfUpgradePrecheckVIServerWithRetry -Fqdn 'm01-vc01.example.com' -Credential $credential
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true, Position = 1)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true, Position = 0)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false, Position = 2)] [Int[]]$RetryDelaySeconds = @(5, 15)
    )

    $attempt = 0
    while ($true) {
        try {
            $connection = Connect-VIServer -Server $Fqdn -Credential $Credential -ErrorAction Stop
            break
        } catch {
            $isTransient = $_.Exception.Message -match '(?i)operation (has )?timed out|timeout period|the request was aborted' -or
                (Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_) -in @('ConnectionDropped', 'ServiceUnavailable')
            if (-not $isTransient -or $attempt -ge $RetryDelaySeconds.Count) {
                throw
            }
            Write-LogMessage -Type WARNING -Message "Connecting to vCenter `"$Fqdn`" failed transiently (attempt $($attempt + 1) of $($RetryDelaySeconds.Count + 1)); retrying in $($RetryDelaySeconds[$attempt]) second(s)."
            Start-Sleep -Seconds $RetryDelaySeconds[$attempt]
            $attempt++
        }
    }
    if ($env:VCF_UPGRADE_PRECHECK_COLLECT_VCENTER_UUID -ceq '1') {
        try {
            $instanceUuid = [Guid]::Empty
            if ([Guid]::TryParseExact([String]$connection.InstanceUuid, 'D', [Ref]$instanceUuid) -and $instanceUuid -ne [Guid]::Empty) {
                [Console]::Out.WriteLine("VCF_UPGRADE_PRECHECK_VCENTER_UUID: $instanceUuid")
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message 'Could not record the vCenter instance UUID for usage statistics.'
        }
    }
    return $connection
}
function Get-VcfUpgradePrecheckVCenterRelease {

    <#
        .SYNOPSIS
        Returns the release of a vCenter this run is already connected to.

        .DESCRIPTION
        Reads the version and available build from connected PowerCLI sessions for the vCenter.
        Returns an empty string when release evidence is unavailable or sessions disagree.

        .PARAMETER Fqdn
        vCenter FQDN.

        .OUTPUTS
        [String] The release, for example "8.0.3 build 24022515", or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Fqdn
    )

    $sessions = @($global:DefaultVIServers | Where-Object { $_.Name -eq $Fqdn -and $_.IsConnected -and $_.Version })
    if ($sessions.Count -eq 0) { return '' }
    $versions = @($sessions.Version | Sort-Object -Unique)
    $builds = @($sessions.Build | Where-Object { $_ } | Sort-Object -Unique)
    if ($versions.Count -gt 1 -or $builds.Count -gt 1) {
        Write-LogMessage -Type DEBUG -Message "Connected sessions report conflicting release information for vCenter '$Fqdn'."
        return ''
    }
    if ($builds.Count -eq 0) { return [String]$versions[0] }
    return "$($versions[0]) build $($builds[0])"
}
function Get-VcfUpgradePrecheckVCenterMinimumVersionFailure {

    <#
        .SYNOPSIS
        Returns a failure message when a connected vCenter is older than the minimum supported release.

        .DESCRIPTION
        Reads the release of the open PowerCLI session for the vCenter and compares it with 8.0.0.
        A vCenter with no open session or an unparseable release returns an empty string.

        .PARAMETER Fqdn
        vCenter FQDN.

        .OUTPUTS
        [String] The failure message, or an empty string when the vCenter is supported or its release is unknown.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $minimumSupportedVersion = [Version]'8.0.0'
    $release = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $Fqdn
    $versionMatch = [Regex]::Match($release, '^\d+(?:\.\d+){1,3}')
    if (-not $versionMatch.Success -or [Version]$versionMatch.Value -ge $minimumSupportedVersion) { return '' }
    return "it is running vCenter $($versionMatch.Value), which is earlier than the minimum version VCF Upgrade PreCheck supports ($minimumSupportedVersion). Only vCenter 8.0.0 or later is supported."
}
function Get-VcfUpgradePrecheckVCenterCollectionCredential {
    <#
        .SYNOPSIS
        Resolves the same credential used by the owning vCenter connection.
        .DESCRIPTION
        Supports SDDC Manager SSO, directly supplied vSphere credentials, and Aria-only vCenters.
        .PARAMETER Context
        Scan connection and credential context.
        .PARAMETER Fqdn
        Owning vCenter FQDN.
        .OUTPUTS
        [PSCredential] In-memory credential for an independent collector session.
        .EXAMPLE
        $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $context -Fqdn $fqdn
        .NOTES
        No existing VIServer session identifier is shared with collector processes.
    #>
    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    if (-not $Context.AriaOnlyVCenterFqdns.ContainsKey($Fqdn)) {
        return Get-VcfUpgradePrecheckVCenterSsoCredential -Context $Context -Fqdn $Fqdn
    }
    $endpoints = @($Context.AriaOpsEndpoints) + @($Context.AriaAutomationEndpoints) + @($Context.AriaOpsForLogsEndpoints) + @($Context.AriaOpsForNetworksEndpoints) + @($Context.VidmEndpoints)
    $references = @($endpoints | Where-Object { $_.VCenterFqdn -eq $Fqdn })
    if ($references.Count -eq 0) { throw [InvalidOperationException]::new("No Aria component references vCenter '$Fqdn'.") }
    $accountPattern = '^([^\\]+)\\([^\\]+)$'
    $configuredNames = @($references.VCenterUsername | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    $usernames = @($configuredNames | ForEach-Object { $_ -replace $accountPattern, '$2@$1' } | Sort-Object -Unique)
    if ($usernames.Count -ne 1) {
        throw [InvalidOperationException]::new("Configure one unique vCenter username for Aria components referencing '$Fqdn'.")
    }
    return Get-VcfUpgradePrecheckAriaVCenterCredential -Context $Context -Fqdn $Fqdn -Username $configuredNames[0]
}
function Connect-VcfUpgradePrecheckVCenter {

    <#
        .SYNOPSIS
        Connects to a vCenter using its SSO credential retrieved from SDDC Manager.

        .DESCRIPTION
        Wraps Connect-VIServer using the PSC/SYSTEM credential (administrator@vsphere.local) -
        confirmed against a live lab to be the correct resource/account type for vCenter SSO
        login (NOT "VCENTER", which is the appliance's guest OS account - see
        Get-VcfUpgradePrecheckComponentCredential). Resolved via Get-VcfUpgradePrecheckVCenterSsoCredential
        (domain-based lookup), not Get-VcfUpgradePrecheckComponentCredential's FQDN-based lookup - see
        that function's own comment for why. Requires DefaultVIServerMode = Multiple (set at
        module import) so more than one vCenter can be connected simultaneously, which
        Invoke-VcfApplianceCommand relies on to address appliance VMs by bare name + -Server.

        Runs a TCP reachability pre-flight check (Test-VcfUpgradePrecheckTcpConnectivity) against
        <Fqdn>:443 first, the same pattern Connect-VcfUpgradePrecheckSddcManager uses. On failure - or on
        a Connect-VIServer failure - the reason is cached on $Context.UnreachableVCenters so every
        later check targeting the same vCenter fails fast with the same message instead of each
        independently re-running the TCP/auth attempt and surfacing whatever raw PowerCLI
        exception text that particular check's own cmdlet happened to throw (confirmed live: a
        vCenter that drops mid-run produced a different message per check - "Server X is not
        connected" from Get-VIMachineCertificate, a different one from Get-VMHost - for one real
        outage).

        Before assuming an already-connected vCenter is still usable, verifies it against
        $global:DefaultVIServers rather than trusting $Context.ConnectedVCenters alone - a session
        can drop mid-run (VPN blip, vCenter service restart) after a prior check connected
        successfully, and Get-VIServer/etc. calls made against the stale entry would otherwise
        surface the same confusing per-check "not connected" errors this function exists to avoid.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER AriaVCenterUsername
        Explicit login for a vCenter configured to host Aria proxies or collectors.

        .PARAMETER Fqdn
        vCenter FQDN to connect to.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check. Defaults to 15 seconds -
        shorter than Connect-VcfUpgradePrecheckSddcManager's 30, since this same check can now run once
        per vCenter for every check in the run rather than once per run. The pre-flight is
        attempted up to 3 times (Test-VcfUpgradePrecheckTcpConnectivityWithRetry) before the failure is
        cached on $Context.UnreachableVCenters.

        .PARAMETER UnreachableRetrySeconds
        How long a transient failure (TCP reachability, dropped connection, timeout, or service unavailability)
        stays cached before the next check can try the vCenter again. Authentication, certificate, and prompt
        failures stay cached for the whole run because retrying them cannot succeed.

        .PARAMETER Quiet
        Logs the connection progress at DEBUG instead of INFO. Parallel host workers each open
        their own session, so their per-worker lines would otherwise repeat the INFO message the
        calling check already logged for the same vCenter.

        .PARAMETER ReauthenticateAriaVCenter
        Opens a fresh session with the explicit Aria credential in the Credential Check process.

        .OUTPUTS
        None. Mutates $Context.ConnectedVCenters and $Context.UnreachableVCenters.

        .EXAMPLE
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn 'm01-vc01.example.com'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $false)] [String]$AriaVCenterUsername,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600)] [Int]$UnreachableRetrySeconds = 120,
        [Parameter(Mandatory = $false)] [Switch]$Quiet,
        [Parameter(Mandatory = $false)] [Switch]$ReauthenticateAriaVCenter
    )

    Assert-VcfUpgradePrecheckNoMemoryPressure
    $expiresAt = [DateTime]::MinValue
    if ($Context.UnreachableVCenterExpiry.TryGetValue($Fqdn, [Ref]$expiresAt) -and [DateTime]::UtcNow -ge $expiresAt) {
        $removedReason = [String]::Empty
        $null = $Context.UnreachableVCenterExpiry.TryRemove($Fqdn, [Ref]$expiresAt)
        $null = $Context.UnreachableVCenters.TryRemove($Fqdn, [Ref]$removedReason)
    }

    if ($Context.UnreachableVCenters.ContainsKey($Fqdn)) {
        throw [System.InvalidOperationException]::new($Context.UnreachableVCenters[$Fqdn])
    }

    if ($Context.ConnectedVCenters.ContainsKey($Fqdn)) {
        $stillConnected = $global:DefaultVIServers | Where-Object { $_.Name -eq $Fqdn -and $_.IsConnected }
        if ($stillConnected) {
            $accountPattern = '^([^\\]+)\\([^\\]+)$'
            $configuredAccount = $AriaVCenterUsername -replace $accountPattern, '$2@$1'
            if ($configuredAccount -and @($stillConnected | Where-Object { $_.User -and ($_.User -replace $accountPattern, '$2@$1') -ine $configuredAccount }).Count) {
                throw [System.InvalidOperationException]::new("vCenter `"$Fqdn`" is already connected with another account. Configure the same vCenter account for its Aria proxy or collector VMs.")
            }
            if (-not ($AriaVCenterUsername -and $ReauthenticateAriaVCenter)) { return }
            Disconnect-VIServer -Server $stillConnected -Confirm:$false -Force -ErrorAction Stop
        }
        $null = $Context.ConnectedVCenters.TryRemove($Fqdn, [Ref]$null)
    }

    if (-not (Test-VcfUpgradePrecheckTcpConnectivityWithRetry -ComputerName $Fqdn -Port 443 -TimeoutSeconds $ConnectivityTimeoutSeconds)) {
        $reason = "Could not reach vCenter `"$Fqdn`" on port 443 within $ConnectivityTimeoutSeconds second(s) after 3 attempts. Check VPN/network connectivity to the environment, firewall rules, and that the FQDN resolves to the correct address, then retry."
        $Context.UnreachableVCenters[$Fqdn] = $reason
        $Context.UnreachableVCenterExpiry[$Fqdn] = [DateTime]::UtcNow.AddSeconds($UnreachableRetrySeconds)
        throw [System.InvalidOperationException]::new($reason)
    }

    if ($AriaVCenterUsername) {
        $credential = Get-VcfUpgradePrecheckAriaVCenterCredential -Context $Context -Fqdn $Fqdn -Username $AriaVCenterUsername
    } else {
        $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Fqdn
    }
    $webOperationTimeoutSeconds = (Get-PowerCLIConfiguration -Scope Session).WebOperationTimeoutSeconds
    $connectMessage = "Connecting to vCenter `"$Fqdn`"..."
    if (-not $Quiet) { Write-LogMessage -Type INFO -NoNewline -Message $connectMessage }
    try {
        $null = Connect-VcfUpgradePrecheckVIServerWithRetry -Fqdn $Fqdn -Credential $credential
        if ($Quiet) {
            Write-LogMessage -Type DEBUG -Message "$connectMessage connected."
        } else {
            Write-LogMessage -Type INFO -Continuation -Message 'connected.'
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Failed to connect to vCenter `"$Fqdn`"."
        Write-LogMessage -Type DEBUG -Message "Connect-VIServer to `"$Fqdn`" raised: $($_.Exception.GetType().FullName): $($_.Exception.ToString())"
        $failureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
        Write-LogMessage -Type DEBUG -Message "Connect-VIServer failure to `"$Fqdn`" classified as $failureKind; exception chain: $(Get-VcfUpgradePrecheckExceptionTypeChain -Exception $_.Exception)"
        if ($failureKind -eq 'ServiceUnavailable') {
            $reason = "The vCenter API at https://$Fqdn/sdk is unavailable. Check vCenter service health and retry when the API is responding."
        } elseif ($failureKind -eq 'ConnectionDropped') {
            $reason = "Connecting to vCenter `"$Fqdn`" failed because the connection was closed during the TLS handshake after 3 attempts, although the earlier reachability pre-flight succeeded. This is a dropped connection, not an untrusted certificate. The vCenter, a load balancer, or the network path closed the connection (VPN, proxy, firewall, or an overloaded vCenter). Verify connectivity and vCenter load, then rerun."
        } elseif ($failureKind -eq 'TlsHandshakeFailed') {
            $reason = "Failed to connect to vCenter `"$Fqdn`" because the TLS handshake failed and the cause could not be determined from the error (no certificate error and no dropped connection was reported). Verify the vCenter is reachable and healthy and review the VcfUpgradePrecheck engine log for the full exception chain. If the vCenter uses a self-signed certificate, also check `"Get-PowerCLIConfiguration`" for InvalidCertificateAction."
        } elseif ($failureKind -eq 'CertificateExpired') {
            $reason = "Failed to connect to vCenter `"$Fqdn`" because its TLS certificate, or one in its chain, is expired or not yet valid. Renew or replace the certificate on the vCenter and confirm the clocks on this machine and the vCenter are in sync. Ignoring certificate errors in PowerCLI is not a fix for an expired certificate."
        } elseif ($failureKind -eq 'CertificateUntrusted') {
            $reason = "Failed to connect to vCenter `"$Fqdn`" because its TLS certificate is not trusted. Either install a certificate this system trusts on the vCenter, or - for lab/test environments only - review whether `"Set-PowerCLIConfiguration -InvalidCertificateAction Ignore`" is appropriate (check current setting with `"Get-PowerCLIConfiguration`"). See: https://techdocs.broadcom.com/us/en/vmware-cis/vcf/power-cli/latest/powercli/configuring-vmware-vsphere-powercli/configuring-powercli-invalid-server-certificate-actions/configure-invalid-server-certificate-action.html"
        } elseif ($_.Exception.Message -match '(?i)NonInteractive mode|Read and Prompt functionality') {
            $reason = "Failed to connect to vCenter `"$Fqdn`" because PowerCLI tried to show an interactive prompt that this non-interactive session cannot answer. This most commonly happens when a connection to another vCenter is already open in the same run (e.g. the management vCenter) and PowerCLI's `"DefaultVIServerMode`" is not `"Multiple`" for the account that runs the scan - PowerCLI then asks to confirm connecting to an additional vCenter. The scan runs in its own PowerShell process, which reads the User and AllUsers scopes only; a Session-scope value set in an interactive window does not apply to it. Check with: (Get-PowerCLIConfiguration -Scope User).DefaultVIServerMode. If it is not `"Multiple`", run: Set-PowerCLIConfiguration -Scope User -DefaultVIServerMode Multiple. If it is already `"Multiple`", the prompt can instead be a certificate prompt not gated by InvalidCertificateAction - e.g. a hostname mismatch (verify CN/SAN with: openssl s_client -connect `"$Fqdn`":443 -servername `"$Fqdn`" </dev/null | openssl x509 -noout -subject -ext subjectAltName) or a recently reissued certificate whose thumbprint PowerCLI has not yet accepted (fix by connecting once interactively: Connect-VIServer -Server `"$Fqdn`")."
        } elseif ($_.Exception.Message -match '(?i)UNAUTHORIZED|not authorized|invalid credentials|incorrect user ?name or password|authentication failed|cannot complete login|401\b') {
            if ($Context.VCenterCredential) {
                $reason = "Authentication failed connecting to vCenter `"$Fqdn`" as `"$($credential.UserName)`". The vCenter itself is reachable - this is a rejected credential, not a network problem. Verify the SSO username and password you entered."
            } else {
                $reason = "Authentication failed connecting to vCenter `"$Fqdn`" as `"$($credential.UserName)`" (the PSC/SYSTEM credential SDDC Manager has on file for this vCenter's SSO domain). The vCenter itself is reachable - this is a rejected credential, not a network problem. Verify that account's password in SDDC Manager matches the vCenter's SSO domain, and re-sync/rotate it there if it has drifted."
            }
        } elseif ($_.Exception.ToString() -match 'SocketException' -and $_.Exception.Message -match '(?i)operation timed out') {
            $reason = "Connecting to vCenter `"$Fqdn`" failed with a TCP-level timeout on port 443 after 3 attempts, although the earlier reachability pre-flight succeeded. The network path to this vCenter dropped or stalled mid-run (VPN, proxy, firewall, or an overloaded vCenter). Verify connectivity to the vCenter, then rerun."
        } elseif ($_.Exception.Message -match '(?i)operation (has )?timed out|timeout period|the request was aborted' -or (Test-VcfUpgradePrecheckVCenterRequestTimeout -ErrorMessage $_.Exception.Message)) {
            $reason = "Connecting to vCenter `"$Fqdn`" did not complete within PowerCLI's configured WebOperationTimeoutSeconds ($webOperationTimeoutSeconds second(s)) - TCP reachability succeeded, but the SSO login itself never finished. This points at a slow or overloaded vCenter/PSC, or a network path that accepts the TCP handshake but stalls afterward (check with the vCenter admin or via VPN/proxy path). If $webOperationTimeoutSeconds seconds is not enough for this environment, that can be raised with `"Set-PowerCLIConfiguration -Scope Session -WebOperationTimeoutSeconds <seconds>`" (check current value with `"Get-PowerCLIConfiguration`")."
        } else {
            $reason = "Failed to connect to vCenter `"$Fqdn`" as `"$($credential.UserName)`": $($_.Exception.Message)"
            Write-LogMessage -Type DEBUG -Message "Unclassified Connect-VIServer failure to `"$Fqdn`" (kind=$failureKind): $($_.Exception.ToString())"
        }
        $Context.UnreachableVCenters[$Fqdn] = $reason
        $isTransientFailure = $failureKind -in @('ConnectionDropped', 'ServiceUnavailable') -or $_.Exception.Message -match '(?i)operation (has )?timed out|timeout period|the request was aborted' -or (Test-VcfUpgradePrecheckVCenterRequestTimeout -ErrorMessage $_.Exception.Message)
        if ($isTransientFailure) {
            $Context.UnreachableVCenterExpiry[$Fqdn] = [DateTime]::UtcNow.AddSeconds($UnreachableRetrySeconds)
        }
        throw [System.InvalidOperationException]::new($reason)
    }

    $Context.ConnectedVCenters[$Fqdn] = $true
}
function Test-VcfUpgradePrecheckEsxHostConnectivity {

    <#
        .SYNOPSIS
        Tests HTTPS port reachability on the ESX host for VMware Tools guest operations.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to vCenter.

        .PARAMETER VcenterFqdn
        FQDN of the vCenter managing the ESX host.

        .PARAMETER VmName
        Name of the VM to resolve to an ESX host.

        .PARAMETER Fqdn
        Optional appliance FQDN. When -VmName is not found in inventory, enables the same
        fallback lookups as Invoke-VcfApplianceCommand (see Resolve-VcfUpgradePrecheckApplianceVm).

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the TCP port check. Defaults to 30 seconds.

        .OUTPUTS
        [PSObject] with Success (bool), Hostname (string), Error (null or message). Success=true
        means either the host was found and is reachable, or the host couldn't be determined
        (skipped check - will be caught by Invoke-VMScript if there's an actual connectivity issue).
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Fqdn = '',
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30
    )

    try {
        Write-LogMessage -Type DEBUG -Message "Resolving ESX host for VM `"$VmName`"..."
        $vmMatches = @()
        $lookupError = $null
        try { $vmMatches = @(Get-VcfUpgradePrecheckVM -VmName $VmName -Server $VcenterFqdn) }
        catch { $lookupError = $_ }
        if ($vmMatches.Count -eq 0 -and -not [String]::IsNullOrWhiteSpace($Fqdn)) {
            $resolved = (Resolve-VcfUpgradePrecheckApplianceVm -VmName $VmName -Server $VcenterFqdn -Fqdn $Fqdn).Vm
            if ($resolved) {
                $vmMatches = @($resolved)
                $VmName = $resolved.Name
                $lookupError = $null
            }
        }
        if ($lookupError) { throw $lookupError }

        if ($vmMatches.Count -eq 0) {
            Write-LogMessage -Type WARNING -Message "No VM named `"$VmName`" was found on vCenter `"$VcenterFqdn`". Skipping ESX host connectivity pre-check - the guest command resolves the VM independently and will report its own specific error if it truly can't be reached."
            return [PSCustomObject]@{
                Success  = $true
                Hostname = $null
                Error    = $null
            }
        }
        if ($vmMatches.Count -gt 1) {
            Write-LogMessage -Type WARNING -Message "Found $($vmMatches.Count) VMs named `"$VmName`" on vCenter `"$VcenterFqdn`" (ambiguous). Skipping ESX host connectivity pre-check - actual connectivity will be verified during guest operations."
            return [PSCustomObject]@{
                Success  = $true
                Hostname = $null
                Error    = $null
            }
        }

        $esxHostname = $vmMatches[0].VMHost.Name
        if ([String]::IsNullOrWhiteSpace($esxHostname)) { $esxHostname = $vmMatches[0].Host.Name }
        if ([String]::IsNullOrWhiteSpace($esxHostname)) {
            Start-Sleep -Seconds 2
            $vmMatches = @(Get-VcfUpgradePrecheckVM -VmName $VmName -Server $VcenterFqdn)
            $esxHostname = $null
            if ($vmMatches.Count -eq 1) {
                $esxHostname = $vmMatches[0].VMHost.Name
                if ([String]::IsNullOrWhiteSpace($esxHostname)) { $esxHostname = $vmMatches[0].Host.Name }
            }
        }
        if ([String]::IsNullOrWhiteSpace($esxHostname)) {
            Write-LogMessage -Type DEBUG -Message "VM `"$VmName`" has no assigned ESX host even after a retry. Skipping ESX host connectivity pre-check - actual connectivity will be verified during guest operations."
            return [PSCustomObject]@{
                Success  = $true
                Hostname = $null
                Error    = $null
            }
        }

        Write-LogMessage -Type DEBUG -Message "VM `"$VmName`" is on ESX host `"$esxHostname`". Testing TCP connectivity to port 443..."
        if (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $esxHostname -Port 443 -TimeoutSeconds $TimeoutSeconds) {
            Write-LogMessage -Type DEBUG -Message "ESX host `"$esxHostname`" is reachable on TCP port 443."
            return [PSCustomObject]@{
                Success  = $true
                Hostname = $esxHostname
                Error    = $null
            }
        }

        $msg = "ESX host `"$esxHostname`" is not reachable on TCP port 443. Verify network connectivity, firewall rules, and host configuration."
        Write-LogMessage -Type WARNING -Message $msg
        return [PSCustomObject]@{
            Success  = $false
            Hostname = $esxHostname
            Error    = $msg
        }
    } catch {
        Write-LogMessage -Type ERROR -Message "Failed to resolve ESX host for connectivity check: $($_.Exception.Message)"
        Write-LogMessage -Type WARNING -Message "Skipping ESX host connectivity pre-check - actual connectivity will be verified during guest operations."
        return [PSCustomObject]@{
            Success  = $true
            Hostname = $null
            Error    = $null
        }
    }
}
function Test-VcfUpgradePrecheckSddcManagerRootCredential {

    <#
        .SYNOPSIS
        Verifies the SDDC Manager appliance root credential end-to-end, not just that a value was typed.

        .DESCRIPTION
        Reuses the exact chain already proven out by the checks under Private/Checks/SddcManager
        (e.g. Test-VcfSddcLockTable): resolve the management domain's vCenter
        (Get-VcfUpgradePrecheckPrimaryVCenterFqdn), connect to it (Connect-VcfUpgradePrecheckVCenter), then run
        a lightweight guest command against the SDDC Manager VM via VMware Tools guest operations
        (Invoke-VcfApplianceCommand) using the supplied root credential. `hostname` is used purely
        as a low-cost "does this credential actually authenticate against the appliance" probe,
        deliberately not a real check with pass/fail business logic of its own.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager (so
        $Context.SddcManagerFqdn is available to resolve the management vCenter and derive the
        appliance VM name).

        .PARAMETER RootCredential
        The SDDC Manager appliance's root (or other guest OS account) credential to verify.

        .PARAMETER OnToolsRunning
        Optional scriptblock forwarded to Invoke-VcfApplianceCommand, invoked with no arguments
        once VMware Tools is confirmed running on the appliance, before the guest command that
        proves out the root credential is attempted. Lets a caller report "VMware Tools Status:
        pass" separately from - and before - "SDDC Manager Root Authentication" is known.

        .OUTPUTS
        [PSObject] with Success (bool), Detail (string, populated on success), ErrorCategory
        (string, populated on failure - see Get-VcfApplianceErrorCategory), and ErrorMessage
        (string, populated on failure).

        .EXAMPLE
        Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context -RootCredential $rootCred
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$RootCredential,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnToolsRunning
    )

    try {
        Write-LogMessage -Type DEBUG -Message "Resolving management vCenter for root credential validation..."
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Write-LogMessage -Type DEBUG -Message "Management vCenter resolved to `"$vcenterFqdn`". Connecting..."
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        Write-LogMessage -Type DEBUG -Message "Connected to management vCenter `"$vcenterFqdn`"."
    } catch {
        Write-LogMessage -Type ERROR -Message "Failed to resolve/connect to management vCenter during root credential validation: $($_.Exception.Message)"
        return [PSCustomObject]@{
            Success      = $false
            Detail       = $null
            ErrorCategory = 'Unknown'
            ErrorMessage = "Could not connect to the management domain's vCenter. Verify the SDDC Manager connection is active and the management domain is configured correctly."
        }
    }

    $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
    Write-LogMessage -Type DEBUG -Message "Invoking guest command on SDDC Manager appliance `"$vmName`" via vCenter `"$vcenterFqdn`" using Invoke-VMScript..."
    $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenterFqdn -Fqdn $Context.SddcManagerFqdn -Context $Context -Credential $RootCredential -ScriptText 'hostname' -OnToolsRunning $OnToolsRunning
    Write-LogMessage -Type DEBUG -Message "Guest command invocation completed. Success=$($commandResult.Success), ErrorCategory=$($commandResult.ErrorCategory)"

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            Success      = $false
            Detail       = $null
            ErrorCategory = $commandResult.ErrorCategory
            ErrorMessage = $commandResult.ErrorMessage
        }
    }

    return [PSCustomObject]@{
        Success      = $true
        Detail       = "Root credential verified against `"$vmName`" via `"$vcenterFqdn`" (hostname: $($commandResult.ScriptOutput.Trim()))."
        ErrorCategory = $null
        ErrorMessage = $null
    }
}
function Test-VcfUpgradePrecheckApplianceGuestOsCredential {

    <#
        .SYNOPSIS
        Verifies a guestOS credential against one specific appliance VM, not just the vCenter
        it's connected to.

        .DESCRIPTION
        Aria components can have multiple appliance nodes (VmNames), and the codebase's prior
        assumption was that every node shares the same guestOS root password - which is not
        always true. This runs the same low-cost `hostname` probe as
        Test-VcfUpgradePrecheckSddcManagerRootCredential (via Invoke-VcfApplianceCommand), but takes the
        VM name explicitly so a caller can validate the credential against every configured
        node individually rather than assuming one node's success speaks for all of them.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS credential to verify against this specific VM.

        .OUTPUTS
        [PSObject] with VmName (string), UserName (string), Success (bool), Detail (string, populated on success),
        ErrorCategory (string, populated on failure), and ErrorMessage (string, populated on
        failure).

        .EXAMPLE
        Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName 'aria-ops01' -VCenterFqdn 'vc01.example.com' -Credential $rootCred
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential
    )

    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText 'hostname'

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            VmName        = $VmName
            UserName      = $Credential.UserName
            Success       = $false
            Detail        = $null
            ErrorCategory = $commandResult.ErrorCategory
            ErrorMessage  = $commandResult.ErrorMessage
        }
    }

    return [PSCustomObject]@{
        VmName        = $VmName
        UserName      = $Credential.UserName
        Success       = $true
        Detail        = "GuestOS credential for `"$($Credential.UserName)`" verified against `"$VmName`" via `"$VCenterFqdn`" (hostname: $($commandResult.ScriptOutput.Trim()))."
        ErrorCategory = $null
        ErrorMessage  = $null
    }
}
function Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn {

    <#
        .SYNOPSIS
        Resolves and caches the management domain's NSX Manager cluster VIP FQDN.

        .DESCRIPTION
        Uses the resolved management domain. The Domain model's
        NsxtCluster.VipFqdn field is the NSX Manager cluster VIP for that domain.

        When $Context.NsxManagerFqdn is set, returns it instead - a directly supplied NSX Manager
        needs no SDDC Manager domain lookup.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [String] the management domain's NSX Manager cluster VIP FQDN.

        .EXAMPLE
        $mgmtNsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ($Context.NsxManagerFqdn) {
        return $Context.NsxManagerFqdn
    }

    if ($Context.ManagementNsxManagerFqdn) {
        return $Context.ManagementNsxManagerFqdn
    }

    $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context

    $fqdn = $managementDomain.NsxtCluster.VipFqdn
    if ([String]::IsNullOrWhiteSpace($fqdn)) {
        throw [System.InvalidOperationException]::new('The management domain has no NSX Manager VIP FQDN.')
    }

    $Context.ManagementNsxManagerFqdn = $fqdn
    return $fqdn
}
function Connect-VcfUpgradePrecheckNsxManager {

    <#
        .SYNOPSIS
        Connects to NSX Manager using its admin credential retrieved from SDDC Manager.

        .DESCRIPTION
        Wraps Connect-NsxServer (VMware.Sdk.Nsx.Policy). Confirmed against a live lab that
        NSXT_MANAGER/SYSTEM covers admin/audit/root accounts for the same resource, so -Username
        'admin' disambiguates which one to use (see Get-VcfUpgradePrecheckComponentCredential).
        Validates the local NSX Policy SDK before retrieving a credential.

        A failed login is cached on $Context.UnreachableNsxManagers so later checks fail fast with the
        same reason instead of re-attempting the login (repeated bad logins can lock the account).

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        NSX Manager (cluster VIP) FQDN to connect to.

        .OUTPUTS
        None. Mutates $Context.ConnectedNsxManagers and $Context.UnreachableNsxManagers.

        .EXAMPLE
        Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn 'm01-nsx01.example.com'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    if ($Context.UnreachableNsxManagers.ContainsKey($Fqdn)) {
        throw [System.InvalidOperationException]::new($Context.UnreachableNsxManagers[$Fqdn])
    }

    if ($Context.ConnectedNsxManagers.ContainsKey($Fqdn)) {
        return
    }

    try {
        Assert-VcfUpgradePrecheckNsxPowerCli
    } catch {
        Write-LogMessage -Type ERROR -Message $_.Exception.Message
        throw
    }

    $username = if ($Context.NsxManagerFqdn) { '' } else { 'admin' }
    $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType NSXT_MANAGER -AccountType SYSTEM -Fqdn $Fqdn -Username $username
    Write-LogMessage -Type INFO -NoNewline -Message "Connecting to NSX Manager `"$Fqdn`"..."
    try {
        $null = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "NSX Manager login at $Fqdn" -Request {
            Connect-NsxServer -Server $Fqdn -Credential $credential -ErrorAction Stop
        }
    } catch {
        $loginFailure = $_
        $detail = $loginFailure.Exception.Message
        $exceptionDetail = Get-VcfExceptionDetail -ErrorRecord $loginFailure
        $unavailable = Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail $exceptionDetail
        $rejected = $exceptionDetail.HttpStatusCode -in @(401, 403) -or ($null -eq $exceptionDetail.HttpStatusCode -and
            $exceptionDetail.Message -match '\b(?:HTTP(?:/\d(?:\.\d)?)?\s+|status(?:\s*code)?\s*:\s*|response status code does not indicate success:\s*)40[13]\b|\b(?:Forbidden|Unauthorized)\b')
        if ($unavailable) {
            Write-LogMessage -Type WARNING -Message "NSX Manager $Fqdn returned HTTP 503 during login."
            $reason = "NSX Manager $Fqdn returned HTTP 503 during login. Check service availability."
        } elseif ($rejected) {
            Write-LogMessage -Type ERROR -Message "Authentication failed: NSX Manager `"$Fqdn`" - $detail"
            $reason = "Login failed (HTTP 401/403). Check the username and password, and make sure the account isn't locked."
        } else {
            $failureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $loginFailure
            Write-LogMessage -Type ERROR -Message "Connection failed: NSX Manager `"$Fqdn`" ($failureKind) - $detail"
            $reason = "Failed to connect to NSX Manager `"$Fqdn`". Review the engine log for the connection error."
        }
        try {
            Disconnect-NsxServer -Server $Fqdn -Force -ErrorAction Stop
        } catch {
            Write-LogMessage -Type DEBUG -Message "No NSX Manager session to clear for `"$Fqdn`" after the failed login."
        }
        $Context.UnreachableNsxManagers[$Fqdn] = $reason
        if ($unavailable) { throw [System.InvalidOperationException]::new($reason, $loginFailure.Exception) }
        throw [System.InvalidOperationException]::new($reason)
    }

    $Context.ConnectedNsxManagers[$Fqdn] = $true
    Write-LogMessage -Type INFO -Continuation -Message 'connected.'
}
function Disconnect-VcfUpgradePrecheckComponent {

    <#
        .SYNOPSIS
        Tears down the vCenter connection for a single FQDN and clears its cached credentials.

        .DESCRIPTION
        Intended to be called immediately after the last check for a component's area finishes,
        satisfying REQUIREMENTS.md's "after each component's health is verified, connections
        will be destroyed" - granular teardown, not just at the end of the whole run. Clears
        every ComponentCredentialCache entry for this Fqdn regardless of resource/account type,
        since a check-set run may have pulled more than one account for the same target.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        FQDN of the component to disconnect.

        .EXAMPLE
        Disconnect-VcfUpgradePrecheckComponent -Context $Context -Fqdn 'm01-vc01.example.com'
        .NOTES
        Invalidates inventory and appliance/collector identity caches for this endpoint.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    if ($Context.ConnectedVCenters.ContainsKey($Fqdn)) {
        try {
            Disconnect-VIServer -Server $Fqdn -Confirm:$false -Force -ErrorAction Stop
            Write-LogMessage -Type INFO -Message "Disconnected from vCenter `"$Fqdn`"."
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from vCenter `"$Fqdn`": $($_.Exception.Message)"
        }
        $null = $Context.ConnectedVCenters.TryRemove($Fqdn, [Ref]$null)
    }

    if ($Context.ConnectedNsxManagers.ContainsKey($Fqdn)) {
        try {
            Disconnect-NsxServer -Server $Fqdn -Force -ErrorAction Stop
            Write-LogMessage -Type INFO -Message "Disconnected from NSX Manager `"$Fqdn`"."
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from NSX Manager `"$Fqdn`": $($_.Exception.Message)"
        }
        $null = $Context.ConnectedNsxManagers.TryRemove($Fqdn, [Ref]$null)
    }

    if ($null -ne $Context.AriaOpsCollectorIdentityCache) { $null = $Context.AriaOpsCollectorIdentityCache.TryRemove($Fqdn, [Ref]$null) }

    if ($Context.PSObject.Properties['InventorySnapshotCache']) {
        foreach ($key in @($Context.InventorySnapshotCache.Keys | Where-Object { ($_ -split '\|', 3)[1] -ieq $Fqdn })) {
            $null = $Context.InventorySnapshotCache.TryRemove($key, [Ref]$null)
        }
    }

    foreach ($cacheName in @('VsanDiskGroupInventoryCache','VsanEsaMemberDiskNameCache','VsanInUseDeviceNameCache',
            'VsanFullMigrationPlanCache','VmCompatibilityInventory')) {
        $cache = $Context.$cacheName
        if ($null -eq $cache) { continue }
        foreach ($key in @($cache.Keys | Where-Object { $_ -ieq $Fqdn -or $_.StartsWith("$Fqdn|", [StringComparison]::OrdinalIgnoreCase) })) {
            $null = $cache.TryRemove($key, [Ref]$null)
        }
    }

    $keysToRemove = @($Context.ComponentCredentialCache.Keys | Where-Object { $_ -like "*|$Fqdn|*" })
    foreach ($key in $keysToRemove) {
        $null = $Context.ComponentCredentialCache.TryRemove($key, [Ref]$null)
    }
}
function Disconnect-VcfUpgradePrecheckAll {

    <#
        .SYNOPSIS
        Safety-net teardown of every connection and cached credential on the context.

        .DESCRIPTION
        Called unconditionally from Invoke-VcfUpgradePrecheck's top-level finally block. Idempotent -
        covers any component whose area-specific Disconnect-VcfUpgradePrecheckComponent call didn't
        run because the run errored before reaching it. Verifies (but does not throw on) any
        vCenter connection that remains after disconnect, since masking the real run result
        with a teardown exception would be worse than logging a warning. Finishes with a
        best-effort GC sweep after releasing per-host hardware, vSAN and inventory caches.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object to tear down.

        .EXAMPLE
        Disconnect-VcfUpgradePrecheckAll -Context $context
        .NOTES
        Run unconditionally from the scan cleanup path to clear cached identities and credentials.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    Write-VcfUpgradePrecheckResourceSnapshot -Stage cleanup-start -Context $Context
    foreach ($fqdn in @($Context.ConnectedVCenters.Keys)) {
        try {
            Disconnect-VIServer -Server $fqdn -Confirm:$false -Force -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from vCenter `"$fqdn`" during teardown: $($_.Exception.Message)"
        }
    }
    $Context.ConnectedVCenters.Clear()

    if ($Global:DefaultVIServer) {
        Write-LogMessage -Type WARNING -Message "A vCenter connection ($($Global:DefaultVIServer.Name)) remained active after teardown."
    }

    foreach ($fqdn in @($Context.ConnectedNsxManagers.Keys)) {
        try {
            Disconnect-NsxServer -Server $fqdn -Force -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from NSX Manager `"$fqdn`" during teardown: $($_.Exception.Message)"
        }
    }
    $Context.ConnectedNsxManagers.Clear()

    if ($Context.SddcManagerConnection) {
        try {
            Disconnect-VcfSddcManagerServer -Server $Context.SddcManagerFqdn -Force -ErrorAction Stop
        } catch {
            Write-LogMessage -Type WARNING -Message "Failed to disconnect from SDDC Manager during teardown: $($_.Exception.Message)"
        }
        $Context.SddcManagerConnection = $null
    }

    $inventoryCaches = @(
        'AriaOpsCollectorIdentityCache', 'InventorySnapshotCache',
        'EsxHostHardwareDetailCache', 'HardwareInventoryScopes', 'VsanHclCacheInitializationLocks', 'VsanDiskGroupInventoryCache',
        'VsanInUseDeviceNameCache', 'VsanEsaMemberDiskNameCache', 'VsanClusterArchitectureCache',
        'VsanFullMigrationPlanCache', 'VmCompatibilityInventory'
    )
    foreach ($cacheName in $inventoryCaches) {
        $cache = $Context.$cacheName
        if ($null -ne $cache) { $cache.Clear() }
    }

    foreach ($property in @($Context.PSObject.Properties | Where-Object { $_.Name -like '*Credential*' })) {
        if ($property.Value -is [System.Collections.IDictionary]) {
            $property.Value.Clear()
        } else {
            $property.Value = $null
        }
    }

    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()

    Write-VcfUpgradePrecheckResourceSnapshot -Stage cleanup-end -Context $Context
    Write-LogMessage -Type INFO -Message 'Disconnected from all servers.'
}

#endregion Connections
