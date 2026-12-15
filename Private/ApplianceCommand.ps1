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
#region ApplianceCommand
#
# Guest OS command execution via VMware Tools guest operations. Provides proactive VMware Tools
# status checking (fail immediately rather than timing out), exit-code handling, and error
# classification so callers receive deterministic pass/fail semantics with actionable error messages.
#
# Get-VM and Invoke-VMScript are wrapped for unit testing: PowerCLI's parameter binding
# transformations occur before Pester mocks, making direct testing impossible. Wrappers with
# plain parameter types bypass this, enabling full test coverage of the business logic.

function Get-VcfUpgradePrecheckVM {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VM (see file header for why this wrapper exists).
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    return Get-VM -Name ([WildcardPattern]::Escape($VmName)) -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVMsByServer {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VM -Server (see file header for why this wrapper exists).
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-VM -Server $Server -ErrorAction Stop
}
function Get-VcfApplianceHostAddress {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around [System.Net.Dns]::GetHostAddresses.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )
    return @([System.Net.Dns]::GetHostAddresses($Fqdn) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString })
}
function Get-VcfUpgradePrecheckApplianceVmLookupLease {

    <#
        .SYNOPSIS
        Locates a run-owned lookup cache and its current vCenter connection.
        .DESCRIPTION
        Caching requires an opted-in context and one unambiguous connected server reference.
        .PARAMETER Context
        Optional run context containing ApplianceVmResolutionCache.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] Cache entry and connection, or null when caching is unavailable.
        .EXAMPLE
        Get-VcfUpgradePrecheckApplianceVmLookupLease -Context $context -Server $server
        .NOTES
        Cached identities contain no guest credentials or command results.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    if ($null -eq $Context -or $Context.ApplianceVmResolutionCache -isnot [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]) { return $null }
    $connections = @($global:DefaultVIServers | Where-Object { $_.Name -ieq $Server -and $_.IsConnected })
    if ($connections.Count -ne 1) { return $null }
    $entry = $Context.ApplianceVmResolutionCache.GetOrAdd($Server, [PSCustomObject]@{
        SyncRoot = [Object]::new(); Connection = $null
        ByFqdn = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        ByIp = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
    })
    return [PSCustomObject]@{ Entry = $entry; Connection = $connections[0] }
}
function New-VcfUpgradePrecheckApplianceGuestIpIndex {

    <#
        .SYNOPSIS
        Indexes guest IP addresses using scalar VM identity descriptors.
        .DESCRIPTION
        Retains inventory order and ambiguous addresses. Incomplete identities are not reusable;
        unreadable inventory metadata disables index reuse.
        .PARAMETER VM
        Fresh inventory from the owning vCenter.
        .OUTPUTS
        [System.Collections.Generic.Dictionary[String, Object]] Descriptor lists keyed by IP.
        .EXAMPLE
        New-VcfUpgradePrecheckApplianceGuestIpIndex -VM $vms
        .NOTES
        SDK VM objects and their changing Tools state are not retained.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '', Justification = 'Comma operator prevents dictionary enumeration; the emitted object is the Dictionary.')]
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[String, Object]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VM
    )

    $index = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $VM) {
        try {
            $name = [String]$item.Name
            $id = [String]$item.Id
            $addresses = @($item.Guest.IPAddress)
        } catch { return ,([System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)) }
        if ([String]::IsNullOrEmpty($name) -or [String]::IsNullOrEmpty($id)) {
            return ,([System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase))
        }
        $descriptor = [PSCustomObject]@{ Name = $name; Id = $id }
        $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($address in $addresses) {
            $ip = [String]$address
            if ([String]::IsNullOrWhiteSpace($ip) -or -not $seen.Add($ip)) { continue }
            if (-not $index.ContainsKey($ip)) { $index[$ip] = [System.Collections.Generic.List[Object]]::new() }
            $index[$ip].Add($descriptor)
        }
    }
    return ,$index
}
function Get-VcfUpgradePrecheckCachedApplianceVm {

    <#
        .SYNOPSIS
        Validates a cached fallback identity against a fresh VM read and DNS answer.
        .DESCRIPTION
        Requires one matching current name, unchanged VM ID, and a current guest-IP match.
        Missing, ambiguous, changed or unreadable candidates require normal inventory resolution.
        .PARAMETER Entry
        Locked run-owned lookup entry.
        .PARAMETER Key
        Normalized appliance FQDN.
        .PARAMETER IpAddress
        Fresh DNS result selected by the existing resolver.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        [PSObject] Fresh VM object, or null if full resolution is required.
        .EXAMPLE
        Get-VcfUpgradePrecheckCachedApplianceVm -Entry $entry -Key $fqdn -IpAddress $ip -Server $server
        .NOTES
        The caller holds Entry.SyncRoot. Tools status is checked on the returned fresh VM.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [String]$Key,
        [Parameter(Mandatory = $true)] [String]$IpAddress,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $descriptor = $null
    if ($Entry.ByFqdn.ContainsKey($Key)) { $descriptor = $Entry.ByFqdn[$Key] }
    elseif ($Entry.ByIp.ContainsKey($IpAddress) -and $Entry.ByIp[$IpAddress].Count -eq 1) { $descriptor = $Entry.ByIp[$IpAddress][0] }
    if ($null -eq $descriptor -or [String]::IsNullOrEmpty($descriptor.Name) -or [String]::IsNullOrEmpty($descriptor.Id)) { return $null }
    try { $candidates = @(Get-VcfUpgradePrecheckVM -VmName $descriptor.Name -Server $Server) }
    catch { return $null }
    if ($candidates.Count -ne 1) { return $null }
    $candidate = $candidates[0]
    if ($candidate.Id -cne $descriptor.Id -or $candidate.Name -cne $descriptor.Name -or @($candidate.Guest.IPAddress) -notcontains $IpAddress) { return $null }
    $Entry.ByFqdn[$Key] = $descriptor
    return $candidate
}
function Find-VcfUpgradePrecheckVMByToolsIpAddress {

    <#
        .SYNOPSIS
        Falls back to locating an appliance VM by its VMware Tools-reported IP address when a
        name lookup fails.

        .DESCRIPTION
        Helper for Invoke-VcfApplianceCommand. Resolves -Fqdn to an IPv4 address via DNS, then
        scans every VM on -Server for a VMware Tools guest IP matching it - covers the case where
        an appliance is registered in SDDC Manager under an FQDN whose hostname label does not
        match the VM's inventory display name (confirmed live: a WSA/Workspace ONE Access node
        with no vCenter VM named after its FQDN's short hostname).

        .PARAMETER Context
        Optional run context enabling validated fallback-identity reuse.

        .PARAMETER Fqdn
        Appliance FQDN to resolve to an IP address.

        .PARAMETER Server
        FQDN of the already-connected vCenter to search.

        .OUTPUTS
        The matching VM object, or $null if DNS resolution fails or no VM's guest IP matches.
        .EXAMPLE
        Find-VcfUpgradePrecheckVMByToolsIpAddress -Fqdn $fqdn -Server $server -Context $context
        .NOTES
        DNS and candidate VM state remain fresh. Without Context, every call reads full inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter()] [AllowNull()] [PSObject]$Context
    )

    try {
        $ipAddress = Get-VcfApplianceHostAddress -Fqdn $Fqdn | Select-Object -First 1
    } catch {
        Write-LogMessage -Type DEBUG -Message "DNS resolution failed for `"$Fqdn`": $($_.Exception.Message)"
        return $null
    }
    if (-not $ipAddress) {
        return $null
    }

    $lease = Get-VcfUpgradePrecheckApplianceVmLookupLease -Context $Context -Server $Server
    $entry = $null
    if ($lease) { $entry = $lease.Entry }
    $key = $Fqdn.TrimEnd('.').ToLowerInvariant()
    $match = $null
    if ($entry) { [System.Threading.Monitor]::Enter($entry.SyncRoot) }
    try {
        if ($entry) {
            if (-not [Object]::ReferenceEquals($entry.Connection, $lease.Connection)) {
                $entry.ByFqdn.Clear()
                $entry.ByIp.Clear()
                $entry.Connection = $lease.Connection
            }
            $match = Get-VcfUpgradePrecheckCachedApplianceVm -Entry $entry -Key $key -IpAddress $ipAddress -Server $Server
        }
        if (-not $match) {
            try { $vms = @(Get-VcfUpgradePrecheckVMsByServer -Server $Server) }
            catch { return $null }
            $match = $vms | Where-Object { @($_.Guest.IPAddress) -contains $ipAddress } | Select-Object -First 1
            if ($entry) {
                $entry.ByIp = New-VcfUpgradePrecheckApplianceGuestIpIndex -VM $vms
                $entry.ByFqdn.Clear()
                if ($match -and $entry.ByIp.ContainsKey($ipAddress) -and $entry.ByIp[$ipAddress].Count -eq 1) {
                    $descriptor = $entry.ByIp[$ipAddress][0]
                    if (-not [String]::IsNullOrEmpty($descriptor.Id) -and $descriptor.Id -ceq $match.Id -and $descriptor.Name -ceq $match.Name) {
                        $entry.ByFqdn[$key] = $descriptor
                    }
                }
            }
        }
    } finally {
        if ($entry) { [System.Threading.Monitor]::Exit($entry.SyncRoot) }
    }

    if ($match) {
        Write-LogMessage -Type DEBUG -Message "Resolved `"$Fqdn`" to IP `"$ipAddress`" and matched VM `"$($match.Name)`" by VMware Tools guest IP."
    }
    return $match
}
function Find-VcfUpgradePrecheckVMByToolsHostName {
    <#
        .SYNOPSIS
        Falls back to locating an appliance VM by its VMware Tools-reported guest hostname when
        a name lookup fails.

        .DESCRIPTION
        Helper for Invoke-VcfApplianceCommand. Scans every VM on -Server for a VMware Tools
        Guest.HostName equal to -HostName (case-insensitive). Needs no
        DNS, so it still resolves when the FQDN does not resolve from the machine running
        VcfUpgradePrecheck. A match is returned only when exactly one VM reports that hostname, so a
        duplicate is never guessed between.

        .PARAMETER HostName
        Hostname to compare against each VM's Tools-reported hostname.

        .PARAMETER Server
        FQDN of the already-connected vCenter to search.

        .OUTPUTS
        The single matching VM object, or $null if inventory cannot be read or zero or multiple
        VMs report the hostname.
        .EXAMPLE
        Find-VcfUpgradePrecheckVMByToolsHostName -HostName 'sddcman01.example.com' -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    try { $vms = @(Get-VcfUpgradePrecheckVMsByServer -Server $Server) }
    catch {
        Write-LogMessage -Type DEBUG -Message "Could not list VMs on `"$Server`" for hostname lookup: $($_.Exception.Message)"
        return $null
    }
    $target = $HostName.TrimEnd('.')
    $hostMatches = @($vms | Where-Object { -not [String]::IsNullOrWhiteSpace($_.Guest.HostName) -and $_.Guest.HostName.TrimEnd('.') -ieq $target })
    if ($hostMatches.Count -ne 1) {
        if ($hostMatches.Count -gt 1) {
            Write-LogMessage -Type WARNING -Message "$($hostMatches.Count) VMs on `"$Server`" report VMware Tools hostname `"$HostName`" - not selecting one."
        }
        return $null
    }
    Write-LogMessage -Type DEBUG -Message "Matched VM `"$($hostMatches[0].Name)`" to `"$HostName`" by VMware Tools guest hostname."
    return $hostMatches[0]
}
function Resolve-VcfUpgradePrecheckApplianceVm {
    <#
        .SYNOPSIS
        Locates an appliance VM by inventory name, then by VMware Tools guest IP address, then by
        VMware Tools-reported FQDN, logging every attempt once a fallback is needed.

        .DESCRIPTION
        Helper for Invoke-VcfApplianceCommand. Attempts, in order: inventory name (short),
        inventory name (FQDN), the VMware Tools guest IP address that -Fqdn resolves to (served
        by the run-scoped cache when available, so repeat commands avoid an inventory read), and
        the VMware Tools hostname equal to -Fqdn. A short VMware Tools hostname is never matched,
        since it cannot distinguish same-named appliances in different domains. The FQDN and later
        attempts are skipped when -Fqdn is empty. The first match wins. Every attempt is logged at
        DEBUG; a fallback success or total failure logs the full list of attempts.

        .PARAMETER VmName
        Short inventory name of the VM.

        .PARAMETER Server
        FQDN of the already-connected vCenter to search.

        .PARAMETER Fqdn
        Optional appliance FQDN enabling the fallback attempts.

        .PARAMETER Context
        Optional run context for validated Tools-IP fallback identity reuse.

        .OUTPUTS
        [PSCustomObject] with Vm (the VM object or $null) and Attempts (string array describing
        each attempt made).
        .EXAMPLE
        Resolve-VcfUpgradePrecheckApplianceVm -VmName 'sddcman01' -Server 'vc01.example.com' -Fqdn 'sddcman01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Fqdn = '',
        [Parameter()] [AllowNull()] [PSObject]$Context
    )

    $attempts = [System.Collections.Generic.List[String]]::new()
    $hasFqdn = -not [String]::IsNullOrWhiteSpace($Fqdn)
    $steps = [System.Collections.Generic.List[Object]]::new()
    $steps.Add(@{ Label = "VM name (short) `"$VmName`""; Lookup = { Get-VcfUpgradePrecheckVM -VmName $VmName -Server $Server } })
    if ($hasFqdn) {
        $steps.Add(@{ Label = "VM name (FQDN) `"$Fqdn`""; Lookup = { Get-VcfUpgradePrecheckVM -VmName $Fqdn -Server $Server } })
        $steps.Add(@{ Label = "VMware Tools IP address of `"$Fqdn`""; Lookup = { Find-VcfUpgradePrecheckVMByToolsIpAddress -Fqdn $Fqdn -Server $Server -Context $Context } })
        $steps.Add(@{ Label = "VMware Tools hostname (FQDN) `"$Fqdn`""; Lookup = { Find-VcfUpgradePrecheckVMByToolsHostName -HostName $Fqdn -Server $Server } })
    }

    foreach ($step in $steps) {
        try { $found = @(& $step.Lookup) }
        catch { $found = @() }
        if ($found.Count -gt 1) {
            $attempts.Add("$($step.Label): ambiguous ($($found.Count) VMs)")
            Write-LogMessage -Type DEBUG -Message "Appliance VM lookup on `"$Server`" - $($step.Label): $($found.Count) VMs matched, not selecting one."
            continue
        }
        $vm = $found | Select-Object -First 1
        if ($vm) {
            if ($attempts.Count -gt 0) {
                $attempts.Add("$($step.Label): found `"$($vm.Name)`"")
                Write-LogMessage -Type INFO -Message "Resolved appliance VM on `"$Server`" via fallback. Attempts: $($attempts -join '; ')."
            }
            return [PSCustomObject]@{ Vm = $vm; Attempts = $attempts.ToArray() }
        }
        $attempts.Add("$($step.Label): not found")
        Write-LogMessage -Type DEBUG -Message "Appliance VM lookup on `"$Server`" - $($step.Label): not found."
    }
    if ($attempts.Count -gt 1) {
        Write-LogMessage -Type WARNING -Message "No VM found for `"$VmName`" on `"$Server`". Attempts: $($attempts -join '; ')."
    }
    return [PSCustomObject]@{ Vm = $null; Attempts = $attempts.ToArray() }
}
function Invoke-VcfUpgradePrecheckVMScript {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-VMScript (see file header for why this wrapper exists).

        .DESCRIPTION
        Invoke-VMScript writes its own "[percent complete: N]" progress record while it waits on
        the guest operation - confirmed live that this renders as raw, unstyled noise in the
        console (Write-Progress's default host rendering), unrelated to and inconsistent with
        this module's own Write-LogMessage-based console output. Suppressed by setting
        $ProgressPreference to SilentlyContinue for the scope of this function only - a plain
        (non-$script:/$global:) variable assignment in PowerShell is function-scoped and reverts
        automatically on return, so this has no effect on the caller's session preference.
        .PARAMETER ResolvedVm
        VM object selected from the requested vCenter inventory.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter()] [Object]$ResolvedVm,
        [Parameter(Mandatory = $true)] [String]$ScriptText,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Int]$ToolsWaitSecs,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $ProgressPreference = 'SilentlyContinue'
    $targetVm = $ResolvedVm ?? $VmName
    return Invoke-VMScript -VM $targetVm -Server $Server -ScriptText $ScriptText -GuestCredential $Credential -ToolsWaitSecs $ToolsWaitSecs -ErrorAction Stop
}
function Get-VcfApplianceErrorCategory {
    <#
        .SYNOPSIS
        Classifies an Invoke-VMScript exception message into a stable error category.

        .DESCRIPTION
        Pure string matching, no PowerCLI calls - kept as its own function so the
        classification rules are unit-testable independent of any live/mocked cmdlet call.

        .PARAMETER ErrorMessage
        The exception message text to classify.

        .OUTPUTS
        [String] one of VmNotFound, GuestAuthenticationFailed, ToolsNotRunning,
        TlsConnectionFailed, or Unknown.

        .NOTES
        TlsConnectionFailed (originally named UntrustedCertificate) was renamed after live-lab
        testing showed the top-level "The SSL connection could not be established" message can
        wrap a variety of unrelated inner causes (confirmed case: an IOException "unexpected EOF"
        from a TLS handshake being dropped mid-negotiation, not a certificate-trust decision at
        all) - "untrusted certificate" was an incorrect assumption baked into the category name.
        Do not assume Set-PowerCLIConfiguration -InvalidCertificateAction Ignore or any other
        certificate-trust override will resolve this category; the real cause needs the full
        exception chain (see $_.Exception.InnerException), which this classifier deliberately
        does not have access to.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ErrorMessage
    )

    $category = switch -Regex ($ErrorMessage) {
        'Value cannot be found for the mandatory parameter VM' { 'VmNotFound'; break }
        'Failed to authenticate with the guest operating system' { 'GuestAuthenticationFailed'; break }
        'The guest operations agent could not be contacted' { 'ToolsNotRunning'; break }
        'The SSL connection could not be established' { 'TlsConnectionFailed'; break }
        default { 'Unknown' }
    }
    return $category
}
function New-VcfUpgradePrecheckApplianceCommandResult {

    <#
        .SYNOPSIS
        Builds a standardized result object for an appliance command execution.

        .PARAMETER Success
        Whether the command succeeded.

        .PARAMETER ExitCode
        The exit code from the guest command (null if the guest operation itself failed).

        .PARAMETER ScriptOutput
        The captured output from the guest command (null if not applicable).

        .PARAMETER ErrorCategory
        One of VmNotFound, VmAmbiguous, GuestAuthenticationFailed, ToolsNotRunning, TlsConnectionFailed, NonZeroExitCode, or Unknown.

        .PARAMETER ErrorMessage
        Human-readable error message (populated only on failure).

        .PARAMETER SensitiveScript
        Marks -ScriptText as carrying credential material. On a non-zero exit, guest output (which
        bash can echo back with the full script text) is dropped from the log, ErrorMessage and
        ScriptOutput; only whitelisted ===VCF_*=== marker lines are retained.

        .OUTPUTS
        [PSCustomObject] with PSTypeName 'VcfUpgradePrecheck.ApplianceCommandResult'.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$Success,
        [Parameter(Mandatory = $false)] [AllowNull()] [Int]$ExitCode = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$ScriptOutput = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$ErrorCategory = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$ErrorMessage = $null
    )

    return [PSCustomObject]@{
        PSTypeName    = 'VcfUpgradePrecheck.ApplianceCommandResult'
        Success       = $Success
        ExitCode      = $ExitCode
        ScriptOutput  = $ScriptOutput
        ErrorCategory = $ErrorCategory
        ErrorMessage  = $ErrorMessage
    }
}
function Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage {

    <#
        .SYNOPSIS
        Builds the user-facing text for a guest-operation TLS failure, with the steps to fix it.

        .DESCRIPTION
        Invoke-VMScript transfers guest-operation data directly to the ESX host that runs the VM,
        so an "SSL connection could not be established" failure is about that host's TLS
        certificate or handshake, not the vCenter or the guest password. PowerCLI's
        InvalidCertificateAction does not apply to this transfer. A certificate-trust failure
        (chain, name, expiry) and a dropped handshake need different fixes, so the text branches
        on the exception detail. Both name Test-VcfUpgradePrecheckHostCertificate as the way to see which
        step fails, and point to the DEBUG log lines that list every step.

        .PARAMETER Detail
        The exception detail to append. When it contains 'ESX host: "<name>"' that host is named
        in the text and in the validation command.

        .PARAMETER ApplianceLabel
        Optional name of the appliance the guest operation targeted, for example
        'Aria Automation (vm01)' or 'SDDC Manager (sddc01)'. Defaults to 'the guest operation'.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Detail = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ApplianceLabel = ''
    )

    $target = if ($ApplianceLabel) { "guest operation for $ApplianceLabel" } else { 'guest operation' }
    $hostName = '<esx-host>'
    if ($Detail -match 'ESX host: "([^"]+)"') { $hostName = $Matches[1] }
    $manifestPath = Get-VcfUpgradePrecheckModuleManifestPath
    $importTarget = if ($manifestPath) { $manifestPath } else { 'VcfUpgradePrecheck' }
    $validateCommand = "Import-Module '$importTarget'; (Test-VcfUpgradePrecheckHostCertificate -HostName '$hostName').Steps | Format-List"
    $logPointer = "The DEBUG log lines starting 'Guest-ops TLS diagnostics' show which step passed or failed."

    if (Test-VcfUpgradePrecheckCertificateExpiredText -Text $Detail) {
        return "The $target could not use the TLS certificate of ESX host `"$hostName`" (the host that runs the VM, not vCenter) because it, or a certificate in its chain, is expired or not yet valid. This is not a wrong password and installing CA certificates will not fix it. Renew or replace the ESX host certificate (for example, from the vSphere Client under the host's Certificate settings) and confirm the clocks on this machine and the host are in sync. To see which step fails, run in PowerShell: $validateCommand $logPointer $Detail".Trim()
    }
    if ($Detail -match 'PartialChain|RemoteCertificateChainErrors|RemoteCertificateNameMismatch|RemoteCertificateNotAvailable|UntrustedRoot|NotTimeValid|certificate') {
        return "The $target could not trust the TLS certificate of ESX host `"$hostName`" (the host that runs the VM, not vCenter). This is not a wrong password. To see which step fails, run in PowerShell: $validateCommand To fix it, install the root and intermediate CA certificates that issued the ESX host certificate into this machine's trust store (on Windows, import them into the Local Machine store, Cert:\LocalMachine\Root and Cert:\LocalMachine\CA, not only the current user's store, so every account that runs VCF Upgrade PreCheck trusts them), or give the host a certificate whose chain is trusted here; PowerCLI InvalidCertificateAction does not apply to guest operations. $logPointer $Detail".Trim()
    }
    return "The TLS handshake for the $target to ESX host `"$hostName`" (the host that runs the VM, not vCenter) was dropped before it completed. This is not a wrong password. To see which step fails, run in PowerShell: $validateCommand Check that this machine can reach the host on TCP 443 without a firewall, proxy or TLS-inspection device resetting the connection, and that the host's management services are healthy. $logPointer $Detail".Trim()
}
function Get-VcfUpgradePrecheckVmHostName {

    <#
        .SYNOPSIS
        Returns the name of the ESX host currently running a VM, or an empty string when unknown.

        .PARAMETER Vm
        VM object returned by Get-VcfUpgradePrecheckVM.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Vm
    )

    try {
        return [String]$Vm.VMHost.Name
    } catch {
        return ''
    }
}
function Get-VcfUpgradePrecheckGuestOpsVmContext {

    <#
        .SYNOPSIS
        Summarizes the VM, its ESX host, VMware Tools and the guest credential for DEBUG logging.

        .DESCRIPTION
        Collects the facts that decide whether a guest operation can work: power state, VMware
        Tools status and version state, guest OS, guest IP, the ESX host's version, build and
        connection state, and the guest account with credential hygiene flags (empty value,
        leading or trailing whitespace, non-ASCII characters). The password itself and its length
        are never included. Properties that cannot be read are reported as 'unknown'.

        .PARAMETER Vm
        VM object returned by Get-VcfUpgradePrecheckVM.

        .PARAMETER Credential
        The guest OS credential used for the operation.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Vm,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential
    )

    $facts = [ordered]@{
        PowerState   = { $Vm.PowerState }
        ToolsRunning = { $Vm.ExtensionData.Guest.ToolsRunningStatus }
        ToolsVersion = { "$($Vm.ExtensionData.Guest.ToolsVersionStatus2) ($($Vm.ExtensionData.Guest.ToolsVersion))" }
        GuestOS      = { $Vm.ExtensionData.Guest.GuestFullName }
        GuestIP      = { $Vm.ExtensionData.Guest.IpAddress }
        EsxHost      = { $Vm.VMHost.Name }
        EsxVersion   = { "$($Vm.VMHost.Version) build $($Vm.VMHost.Build)" }
        EsxState     = { "$($Vm.VMHost.ConnectionState)/$($Vm.VMHost.PowerState)" }
    }
    $parts = foreach ($name in $facts.Keys) {
        try { $value = [String](& $facts[$name]) } catch { $value = '' }
        "$name=$(if ([String]::IsNullOrWhiteSpace($value)) { 'unknown' } else { $value })"
    }

    return "$($parts -join '; '); GuestAccount=`"$($Credential.UserName)`"; PasswordWarnings=$(Get-VcfUpgradePrecheckPasswordWarning -SecureString $Credential.Password)"
}
function New-VcfUpgradePrecheckCertificateStep {

    <#
        .SYNOPSIS
        Creates one named pass/fail step of a certificate validation.

        .PARAMETER Step
        Step name.

        .PARAMETER Status
        PASS, FAIL or SKIP.

        .PARAMETER Detail
        What was observed.

        .OUTPUTS
        [PSCustomObject] with Step, Status and Detail.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Step,
        [Parameter(Mandatory = $true)] [ValidateSet('PASS', 'FAIL', 'SKIP')] [String]$Status,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Detail
    )

    return [PSCustomObject]@{ Step = $Step; Status = $Status; Detail = $Detail }
}
function Get-VcfUpgradePrecheckCertificateChainStep {

    <#
        .SYNOPSIS
        Builds a certificate's chain against this machine's trust store and reports it as steps.

        .PARAMETER Certificate
        The certificate a server presented.

        .OUTPUTS
        [PSCustomObject[]] steps from New-VcfUpgradePrecheckCertificateStep.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $built = $chain.Build($Certificate)
        $elements = @($chain.ChainElements | ForEach-Object { $_.Certificate })
        $path = ($elements | ForEach-Object { $_.Subject }) -join ' -> '
        $statuses = (@($chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" }) -join '; ')
        $top = $elements[-1]
    } finally {
        $chain.Dispose()
    }

    if ($built) {
        return @(
            New-VcfUpgradePrecheckCertificateStep -Step 'Chain build against this machine trust store' -Status PASS -Detail "Chain: $path"
            New-VcfUpgradePrecheckCertificateStep -Step 'Chain ends at a trusted root' -Status PASS -Detail "Trusted root: $($top.Subject)"
        )
    }
    $rootDetail = if ($top.Subject -eq $top.Issuer) {
        "Root `"$($top.Subject)`" is not in this machine's trust store."
    } else {
        "The chain is incomplete: issuer `"$($top.Issuer)`" was not sent by the host and is not in this machine's trust store."
    }
    return @(
        New-VcfUpgradePrecheckCertificateStep -Step 'Chain build against this machine trust store' -Status FAIL -Detail "Chain: $path; Status: $statuses"
        New-VcfUpgradePrecheckCertificateStep -Step 'Chain ends at a trusted root' -Status FAIL -Detail $rootDetail
    )
}
function Get-VcfUpgradePrecheckCertificateAlternativeName {

    <#
        .SYNOPSIS
        Lists the subject alternative names of a certificate.

        .PARAMETER Certificate
        The certificate to read.

        .OUTPUTS
        [String] comma-separated names, or 'none' when the certificate has no such extension.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $extension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if (-not $extension) { return 'none' }
    return ($extension.Format($false) -replace '\s*,\s*', ', ')
}
function Test-VcfUpgradePrecheckHostCertificate {

    <#
        .SYNOPSIS
        Validates, step by step, the TLS certificate an ESX host or other HTTPS endpoint presents.

        .DESCRIPTION
        Opens a TCP connection, performs a TLS handshake that accepts any certificate so it can be
        inspected, then checks the validity period, the host name match, and whether the chain
        builds to a root in this machine's trust store. Each step is reported PASS, FAIL or SKIP
        so the failing step identifies the problem: network (TCP connect), handshake, expired
        certificate, wrong name, or an untrusted or incomplete chain. Independent of PowerCLI
        settings, so it shows what the .NET TLS stack used by guest operations sees.

        .PARAMETER HostName
        Host name or IP address.

        .PARAMETER Port
        TCP port. Default 443.

        .PARAMETER TimeoutSeconds
        TCP connect timeout. Default 10.

        .OUTPUTS
        [PSCustomObject] with HostName, Port, Passed, Subject, Issuer, Thumbprint and Steps
        (Step, Status, Detail).

        .EXAMPLE
        (Test-VcfUpgradePrecheckHostCertificate -HostName 'esx01.example.com').Steps | Format-List
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 443,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 120)] [Int]$TimeoutSeconds = 10
    )

    $steps = [System.Collections.Generic.List[Object]]::new()
    $captured = @{}
    try {
        $callback = [System.Net.Security.RemoteCertificateValidationCallback]({
            Param ($TlsSource, $Certificate, $Chain, $SslPolicyErrors)
            $captured.PolicyErrors = [String]$SslPolicyErrors
            $captured.Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate)
            return $true
        }.GetNewClosure())

        try {
            $addresses = @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString })
            $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'DNS resolution' -Status PASS -Detail "$HostName resolves to $($addresses -join ', ')."))
        } catch {
            $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'DNS resolution' -Status FAIL -Detail "$HostName did not resolve: $($_.Exception.Message)"))
        }

        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $connected = $false
            try {
                $connected = $client.ConnectAsync($HostName, $Port).Wait($TimeoutSeconds * 1000)
                $connectDetail = if ($connected) { "Connected to ${HostName}:$Port." } else { "No response from ${HostName}:$Port within $TimeoutSeconds second(s)." }
            } catch {
                $connectDetail = "Could not connect to ${HostName}:$Port - $($_.Exception.InnerException.Message)"
            }
            $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'TCP connect' -Status $(if ($connected) { 'PASS' } else { 'FAIL' }) -Detail $connectDetail))

            if ($connected) {
                $sslStream = [System.Net.Security.SslStream]::new($client.GetStream(), $false, $callback)
                try {
                    $sslStream.AuthenticateAsClient($HostName)
                    $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'TLS handshake' -Status PASS -Detail "Negotiated $($sslStream.SslProtocol) with $($sslStream.NegotiatedCipherSuite)."))
                } catch {
                    $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'TLS handshake' -Status FAIL -Detail "$($_.Exception.Message) | $($_.Exception.InnerException.Message)"))
                } finally {
                    $sslStream.Dispose()
                }
            }
        } finally {
            $client.Dispose()
        }

        $certificate = $captured.Certificate
        if ($certificate) {
            $now = Get-Date
            $validNow = ($now -ge $certificate.NotBefore) -and ($now -le $certificate.NotAfter)
            $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'Certificate validity period' -Status $(if ($validNow) { 'PASS' } else { 'FAIL' }) -Detail "Valid $($certificate.NotBefore.ToString('u')) to $($certificate.NotAfter.ToString('u')); signature $($certificate.SignatureAlgorithm.FriendlyName); public key $($certificate.PublicKey.Oid.FriendlyName)."))
            $nameMatches = $captured.PolicyErrors -notmatch 'RemoteCertificateNameMismatch'
            $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step 'Certificate name matches host' -Status $(if ($nameMatches) { 'PASS' } else { 'FAIL' }) -Detail "Requested `"$HostName`"; certificate subject `"$($certificate.Subject)`", subject alternative names: $(Get-VcfUpgradePrecheckCertificateAlternativeName -Certificate $certificate)."))
            foreach ($chainStep in (Get-VcfUpgradePrecheckCertificateChainStep -Certificate $certificate)) { $steps.Add($chainStep) }
        } else {
            foreach ($skipped in 'Certificate validity period', 'Certificate name matches host', 'Chain build against this machine trust store', 'Chain ends at a trusted root') {
                $steps.Add((New-VcfUpgradePrecheckCertificateStep -Step $skipped -Status SKIP -Detail 'No certificate was presented.'))
            }
        }

        return [PSCustomObject]@{
            HostName   = $HostName
            Port       = $Port
            Passed     = (@($steps | Where-Object { $_.Status -eq 'FAIL' }).Count -eq 0)
            Subject    = if ($certificate) { $certificate.Subject } else { $null }
            Issuer     = if ($certificate) { $certificate.Issuer } else { $null }
            Thumbprint = if ($certificate) { $certificate.Thumbprint } else { $null }
            Steps      = @($steps)
        }
    } finally {
        if ($null -ne $captured.Certificate) { $captured.Certificate.Dispose() }
    }
}
function Write-VcfUpgradePrecheckGuestOpsStep {

    <#
        .SYNOPSIS
        Logs one step of a guest operation as PASS or FAIL at DEBUG level.

        .PARAMETER VmName
        Display name of the target VM.

        .PARAMETER Step
        Step name, such as 'VM lookup'.

        .PARAMETER Status
        PASS or FAIL.

        .PARAMETER Detail
        What was observed.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [String]$VmName,
        [Parameter(Mandatory = $true)] [String]$Step,
        [Parameter(Mandatory = $true)] [ValidateSet('PASS', 'FAIL')] [String]$Status,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Detail = ''
    )

    Write-LogMessage -Type DEBUG -Message "Guest-ops step [$Status] $Step for `"$VmName`". $Detail".Trim()
}
function Write-VcfUpgradePrecheckGuestOpsTlsDiagnostic {

    <#
        .SYNOPSIS
        Logs DEBUG context for a guest-operation TLS failure so it can be diagnosed remotely.

        .DESCRIPTION
        Writes the PowerShell and OS versions, the PowerCLI InvalidCertificateAction value at
        each scope, the ESX host running the VM, and one PASS/FAIL/SKIP line per
        Test-VcfUpgradePrecheckHostCertificate step for that host, followed by a summary naming the first
        failing step.

        .PARAMETER VmName
        Display name of the target VM.

        .PARAMETER Server
        vCenter that manages the VM.

        .PARAMETER HostName
        ESX host running the VM, when known.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$HostName = ''
    )

    $powerCliSettings = foreach ($scope in 'Session', 'User', 'AllUsers') {
        try {
            "$scope=$((Get-PowerCLIConfiguration -Scope $scope -ErrorAction Stop).InvalidCertificateAction)"
        } catch {
            "$scope=unavailable"
        }
    }
    Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`" via `"$Server`": PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.OS)); .NET $([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription); PowerCLI InvalidCertificateAction: $($powerCliSettings -join ', ')."
    $environmentNames = 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'no_proxy', 'SSL_CERT_FILE', 'SSL_CERT_DIR'
    $environmentText = @($environmentNames | ForEach-Object { $value = [Environment]::GetEnvironmentVariable($_); if ($value) { "$_=$value" } }) -join '; '
    Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`": proxy and trust-store environment: $(if ($environmentText) { $environmentText } else { 'none set' }); local time (UTC) $([DateTime]::UtcNow.ToString('u'))."

    if ([String]::IsNullOrWhiteSpace($HostName)) {
        Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`": the ESX host running the VM could not be determined."
        return
    }
    Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`": VM runs on ESX host `"$HostName`"; validating its certificate from this machine."
    $certificateResult = Test-VcfUpgradePrecheckHostCertificate -HostName $HostName
    foreach ($step in $certificateResult.Steps) {
        Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`": [$($step.Status)] $($step.Step) - $($step.Detail)"
    }
    $firstFailure = $certificateResult.Steps | Where-Object { $_.Status -eq 'FAIL' } | Select-Object -First 1
    $summary = if ($firstFailure) { "FAIL at step `"$($firstFailure.Step)`"" } else { 'all steps passed from this machine, so the failure is not the certificate chain, name or expiry (look at the handshake error and the network path)' }
    Write-LogMessage -Type DEBUG -Message "Guest-ops TLS diagnostics for `"$VmName`": certificate validation of `"$HostName`" - $summary."
}
function Invoke-VcfApplianceCommand {

    <#
        .SYNOPSIS
        Runs a guest-OS command inside an appliance VM via VMware Tools guest operations.

        .DESCRIPTION
        Runs Invoke-VMScript against the VM object resolved from the requested vCenter inventory.

        Before invoking the script, proactively checks that VMware Tools is actually running on
        the target VM and returns a ToolsNotRunning result immediately rather than waiting on
        Invoke-VMScript to time out and fail with a generic error.

        On failure, classifies the exception message against known PowerCLI/Invoke-VMScript
        error text (bad VM name, bad guest credentials, guest-ops agent down, untrusted cert) so
        callers can give an actionable error rather than a raw exception string.

        If the short-name lookup finds no VM and -Fqdn is supplied, Resolve-VcfUpgradePrecheckApplianceVm
        tries the FQDN as an inventory name, then the VMware Tools guest IP that -Fqdn resolves
        to, then a VMware Tools hostname equal to -Fqdn, before giving up.

        A script that runs but exits non-zero (Invoke-VMScript itself does not throw for this -
        it only throws when the guest-ops call itself fails) is also reported as a failure with
        ErrorCategory 'NonZeroExitCode' and an ErrorMessage naming the exit code and any captured
        output - confirmed live that without this, a caller reading only .ErrorMessage on failure
        (e.g. vcenter_machine_ssl_mismatch's lstool.py call) saw a blank Detail with no indication
        of what went wrong.

        A guest-ops call that fails with ErrorCategory 'TlsConnectionFailed' or 'Unknown' is
        retried up to 3 attempts total (10 second delay between attempts) before being reported
        as a failure, matching the retry pattern already used by Invoke-VcfUpgradePrecheckVrslcmApi
        (VrslcmHelpers.ps1) - both categories have been observed live to wrap transient network
        blips (a dropped TLS handshake, a momentarily unreachable guest-ops agent) rather than a
        durable condition, unlike 'VmNotFound', 'GuestAuthenticationFailed', and 'ToolsNotRunning'
        (checked before any guest-ops call is attempted, or caused by something retrying cannot
        fix) or 'NonZeroExitCode' (the guest command ran to completion; an immediate re-run would
        not change its outcome).

        .PARAMETER Context
        Optional run context for validated Tools-IP fallback identity reuse.

        .PARAMETER VmName
        Display name of the target VM in vCenter inventory (e.g. the short hostname).

        .PARAMETER Server
        FQDN of the already-connected vCenter that manages this VM.

        .PARAMETER Fqdn
        Optional appliance FQDN enabling the fallback lookups when -VmName is not found in
        vCenter inventory (see Resolve-VcfUpgradePrecheckApplianceVm for the order).

        .PARAMETER Credential
        Guest OS credential (e.g. root) to authenticate the guest operation.

        .PARAMETER ScriptText
        Bash command/script to run inside the guest. ScriptType is intentionally left at its
        Invoke-VMScript default (Bash) - every appliance guest this tool targets is Photon/Linux.
        Multiline scripts travel as one command because Windows PowerCLI can replace newlines with semicolons.

        .PARAMETER ToolsWaitSecs
        Seconds to wait for VMware Tools guest operations to become available. Default 30.

        .PARAMETER OnToolsRunning
        Optional scriptblock invoked with no arguments once the proactive VMware Tools check
        passes, before the guest-ops command itself is attempted. Lets a caller (e.g. the
        credential-check UI) report "VMware Tools Status: pass" as soon as it is known, rather
        than waiting for the guest-ops call - which can retry up to 3 times - to also finish.
        Invocation failures are logged and otherwise ignored; they never fail the command.

        .OUTPUTS
        [PSCustomObject] with PSTypeName 'VcfUpgradePrecheck.ApplianceCommandResult': Success (bool),
        ExitCode (int or $null), ScriptOutput (string or $null), ErrorCategory (string or $null),
        ErrorMessage (string or $null).

        .EXAMPLE
        Invoke-VcfApplianceCommand -VmName 'vcf01' -Server 'm01-vc01.example.com' -Credential $rootCred -ScriptText 'df -h /'
        .NOTES
        Primary name selection, DNS, Tools checks, credentials and command execution remain fresh.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Fqdn = '',
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ScriptText,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$ToolsWaitSecs = 30,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnToolsRunning,
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter()] [Switch]$SensitiveScript
    )

    $resolution = Resolve-VcfUpgradePrecheckApplianceVm -VmName $VmName -Server $Server -Fqdn $Fqdn -Context $Context
    $vm = $resolution.Vm
    if (-not $vm) {
        if ($resolution.Attempts -match ': ambiguous \(') {
            return New-VcfUpgradePrecheckApplianceCommandResult -Success $false -ErrorCategory 'VmAmbiguous' `
                -ErrorMessage "Multiple VMs match `"$VmName`" on vCenter `"$Server`". Configure a unique inventory name for the appliance."
        }
        $errorMessage = "No VM named `"$VmName`" found on `"$Server`"."
        if ($resolution.Attempts.Count -gt 1) {
            $errorMessage += " Attempts: $($resolution.Attempts -join '; ')."
        }
        return New-VcfUpgradePrecheckApplianceCommandResult -Success $false -ErrorCategory 'VmNotFound' -ErrorMessage $errorMessage
    }
    if ($resolution.Attempts.Count -gt 0) { $VmName = $vm.Name }
    $esxHostName = Get-VcfUpgradePrecheckVmHostName -Vm $vm
    Write-VcfUpgradePrecheckGuestOpsStep -VmName $VmName -Step 'VM lookup' -Status PASS -Detail "Found on `"$Server`". $(Get-VcfUpgradePrecheckGuestOpsVmContext -Vm $vm -Credential $Credential)"

    if ($vm.ExtensionData.Guest.ToolsRunningStatus -ne 'guestToolsRunning') {
        Write-VcfUpgradePrecheckGuestOpsStep -VmName $VmName -Step 'VMware Tools running' -Status FAIL -Detail "Status: $($vm.ExtensionData.Guest.ToolsRunningStatus)."
        Write-LogMessage -Type WARNING -Message "VMware Tools is not running on `"$VmName`" (status: $($vm.ExtensionData.Guest.ToolsRunningStatus))."
        return New-VcfUpgradePrecheckApplianceCommandResult -Success $false -ErrorCategory 'ToolsNotRunning' `
            -ErrorMessage "VMware Tools is not running on `"$VmName`" (status: $($vm.ExtensionData.Guest.ToolsRunningStatus))."
    }
    Write-VcfUpgradePrecheckGuestOpsStep -VmName $VmName -Step 'VMware Tools running' -Status PASS
    if ($OnToolsRunning) {
        try {
            & $OnToolsRunning
        } catch {
            Write-LogMessage -Type DEBUG -Message "OnToolsRunning callback for `"$VmName`" threw: $($_.Exception.Message)"
        }
    }

    $encodedScript = ''
    if ($ScriptText.Contains("`n")) {
        $encodedScript = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ScriptText.Replace("`r`n", "`n")))
        $ScriptText = "set +x; set -o pipefail; printf '%s' '$encodedScript' | base64 -d | bash"
    }
    $maxAttempts = 3
    $retryDelaySeconds = 10
    $transientErrorCategories = @('TlsConnectionFailed', 'Unknown')

    Write-LogMessage -Type DEBUG -Message "Invoking Invoke-VMScript on `"$VmName`"."
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $result = Invoke-VcfUpgradePrecheckVMScript -VmName $VmName -ResolvedVm $vm -Server $Server -ScriptText $ScriptText -Credential $Credential -ToolsWaitSecs $ToolsWaitSecs
            Write-LogMessage -Type DEBUG -Message "Invoke-VMScript succeeded. ExitCode=$($result.ExitCode)"
            Write-VcfUpgradePrecheckGuestOpsStep -VmName $VmName -Step "Guest operation attempt $attempt" -Status PASS -Detail "Exit code $($result.ExitCode) after $([Math]::Round($stopwatch.Elapsed.TotalSeconds, 1)) second(s)."
            break
        } catch {
            # The top-level message alone can be misleading - "The SSL connection could not be
            # established" turned out (against a live lab) to wrap an unrelated IOException
            # ("unexpected EOF") rather than a certificate-trust decision. Get-VcfExceptionDetail
            # walks the full chain so the real cause is visible in the result rather than just the
            # generic wrapper text.
            $detail = Get-VcfExceptionDetail -ErrorRecord $_
            $errorMessage = $detail.Message
            if ($SensitiveScript -and $encodedScript) {
                $errorMessage = $errorMessage.Replace($encodedScript, '[guest script withheld]')
            }
            $category = Get-VcfApplianceErrorCategory -ErrorMessage $_.Exception.Message

            Write-VcfUpgradePrecheckGuestOpsStep -VmName $VmName -Step "Guest operation attempt $attempt of $maxAttempts" -Status FAIL -Detail "Category=$category after $([Math]::Round($stopwatch.Elapsed.TotalSeconds, 1)) second(s)."
            if ($transientErrorCategories -contains $category -and $attempt -lt $maxAttempts) {
                Write-LogMessage -Type DEBUG -Message "Transient error invoking Invoke-VMScript on `"$VmName`" (attempt $attempt of $maxAttempts). Category=$category. ExceptionTypes=$($detail.ExceptionTypes). Error=$errorMessage. Retrying in $retryDelaySeconds seconds."
                Start-Sleep -Seconds $retryDelaySeconds
                continue
            }

            Write-LogMessage -Type DEBUG -Message "Invoke-VMScript on `"$VmName`" exhausted $attempt of $maxAttempts attempts. Category=$category. ExceptionTypes=$($detail.ExceptionTypes). Error=$errorMessage"
            if ($category -eq 'TlsConnectionFailed') {
                Write-VcfUpgradePrecheckGuestOpsTlsDiagnostic -VmName $VmName -Server $Server -HostName $esxHostName
                if ($esxHostName) { $errorMessage = "$errorMessage (ESX host: `"$esxHostName`")" }
            }
            Write-LogMessage -Type ERROR -Message "Invoke-VMScript failed on `"$VmName`". Category=$category. Error=$errorMessage"
            return New-VcfUpgradePrecheckApplianceCommandResult -Success $false -ErrorCategory $category -ErrorMessage $errorMessage
        }
    }

    if ($result.ExitCode -ne 0) {
        $failureOutput = [String]$result.ScriptOutput
        if ($SensitiveScript) {
            $failureOutput = (@($failureOutput -split '\r?\n' | Where-Object { $_ -cmatch '^===VCF_[A-Z_]+(:[A-Za-z0-9]+)?===$' }) -join "`n")
        }
        $exitMessage = "Guest command exited with code $($result.ExitCode)."
        if ($SensitiveScript) {
            $exitMessage = "$exitMessage Guest output withheld because the script carried credentials."
        } elseif (-not [String]::IsNullOrWhiteSpace($failureOutput)) {
            $exitMessage = "$exitMessage Output: $($failureOutput.Trim())"
        }
        Write-LogMessage -Type ERROR -Message "Invoke-VMScript on `"$VmName`" exited non-zero. $exitMessage"
        return New-VcfUpgradePrecheckApplianceCommandResult -Success $false -ExitCode $result.ExitCode -ScriptOutput $failureOutput `
            -ErrorCategory 'NonZeroExitCode' -ErrorMessage $exitMessage
    }

    Write-LogMessage -Type DEBUG -Message "GuestOS command succeeded on `"$VmName`" via `"$Server`" (exit code $($result.ExitCode))."
    return New-VcfUpgradePrecheckApplianceCommandResult -Success $true -ExitCode $result.ExitCode -ScriptOutput $result.ScriptOutput
}
function New-VcfUpgradePrecheckApplianceCommandFailureResult {

    <#
        .SYNOPSIS
        Turns a failed ApplianceCommandResult into the appropriate VcfUpgradePrecheck.Result - Skipped
        when VMware Tools isn't running, Error for every other failure category.

        .DESCRIPTION
        Invoke-VcfApplianceCommand proactively checks VMware Tools' running status before ever
        attempting a guest operation, and reports that specific case via ErrorCategory
        'ToolsNotRunning' rather than a generic failure. Every check built on top of it treats
        that case as Skipped, not Error, via this shared helper - VMware Tools being stopped on
        an appliance (mid-patch, recently rebooted, etc.) is a normal, expected condition, not a
        defect in the check itself or something requiring the same investigation a genuine
        execution failure (bad VM name, bad guest credentials, guest-ops agent down) does.

        .PARAMETER CommandResult
        The ApplianceCommandResult returned by a failed Invoke-VcfApplianceCommand call
        (Success = $false).

        .PARAMETER CheckId
        .PARAMETER Area
        .PARAMETER DisplayName
        .PARAMETER TargetComponent
        .PARAMETER ValidationCriteria
        .PARAMETER Remediation
        .PARAMETER StartedAt
        Passed straight through to New-VcfUpgradePrecheckResult when supplied; omitted parameters let
        New-VcfUpgradePrecheckResult resolve them from Data/CheckCatalog.json by -CheckId instead - the
        expected path for every real check, so its own catalog entry stays the single source of
        truth instead of a second copy living in the check's own file.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result with Status Skipped (ToolsNotRunning) or Error (anything
        else).
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$CommandResult,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Area = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$TargetComponent = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ValidationCriteria = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Remediation = '',
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt
    )

    $resultParams = @{
        TargetComponent = $TargetComponent
        StartedAt       = $StartedAt
        CompletedAt     = (Get-Date)
    }
    if ($PSBoundParameters.ContainsKey('Area')) { $resultParams['Area'] = $Area }
    if ($PSBoundParameters.ContainsKey('DisplayName')) { $resultParams['DisplayName'] = $DisplayName }
    if ($PSBoundParameters.ContainsKey('ValidationCriteria')) { $resultParams['ValidationCriteria'] = $ValidationCriteria }

    if ($CommandResult.ErrorCategory -eq 'ToolsNotRunning') {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "This check cannot run without VMware Tools running on the target appliance - skipped for now. $($CommandResult.ErrorMessage)" `
            -SkipReasonTag 'VMware Tools not running' `
            @resultParams
    }

    if ($PSBoundParameters.ContainsKey('Remediation')) { $resultParams['Remediation'] = $Remediation }
    return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail -Exception $CommandResult.ErrorMessage @resultParams
}
function Invoke-VcfUpgradePrecheckVCenterApplianceCliCheck {

    <#
        .SYNOPSIS
        Shared driver for a vCenter-appliance check that runs one guest-OS CLI command per
        vCenter and parses its output.

        .DESCRIPTION
        Factors out the identical skeleton previously duplicated across Test-VcfVcenterCRL,
        Test-VcfVcenterMachineIdCheck, Test-VcfVcenterVmdirDatabaseSizeCheck, and
        Test-VcfVcenterVmdirLocalStateCheck: resolve the catalog entry, iterate every vCenter
        selected for execution (Get-VcfUpgradePrecheckExecutionVCenterFqdn), connect and fetch the guest
        root credential through the management vCenter (every vCenter appliance VM - including a
        workload domain's - is hosted on the management domain's compute, never on the vCenter it
        represents), run -ScriptText via Invoke-VcfApplianceCommand, handle the ToolsNotRunning/
        error cases, and turn the per-vCenter outcomes into one VcfUpgradePrecheck.Result per domain via
        New-VcfUpgradePrecheckPerDomainResult. Each check now supplies only its -ScriptText and a
        -ParseOutcome scriptblock for the logic that's actually specific to it.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER CheckId
        The catalog check ID (e.g. 'vcenter_machine_id_check'), used to resolve displayName,
        validationCriteria, remediation, and blocking status from Data/CheckCatalog.json.

        .PARAMETER ScriptText
        Guest-OS command to run on each vCenter appliance via Invoke-VcfApplianceCommand.

        .PARAMETER ParseOutcome
        Scriptblock invoked once per vCenter with the successful ApplianceCommandResult as its
        first positional argument. Must return a PSCustomObject with Status/Detail/Rows
        properties - Rows may be omitted or empty.

        .PARAMETER AssessTarget
        Optional scriptblock that receives the vCenter FQDN and can return a result before guest access.

        .PARAMETER UnverifiedOnCommandFailure
        Reports unavailable guest evidence as Error when the command cannot run or returns an error.

        .PARAMETER DisplayName
        Overrides the catalog's displayName when supplied.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ScriptText,
        [Parameter(Mandatory = $true)] [ScriptBlock]$ParseOutcome,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ScriptBlock]$AssessTarget,
        [Parameter(Mandatory = $false)] [Switch]$UnverifiedOnCommandFailure
    )

    $startedAt = Get-Date
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$CheckId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    $blocking = Get-VcfUpgradePrecheckBlockingStatusFromCatalog -CheckId $CheckId

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
        $managementVCenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Area vCenter -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $commandFailureStatus = 'Fail'
    if ($UnverifiedOnCommandFailure) { $commandFailureStatus = 'Error' }

    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = & {
            try {
                if ($AssessTarget) {
                    $assessment = & $AssessTarget $vcenterFqdn
                    if ($assessment) {
                        $assessment | Add-Member -NotePropertyName VCenterFqdn -NotePropertyValue $vcenterFqdn
                        return $assessment
                    }
                }
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $managementVCenterFqdn
                $rootCredential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $vcenterFqdn -Username 'root'
                $vmName = ($vcenterFqdn -split '\.')[0]

                $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $managementVCenterFqdn -Fqdn $vcenterFqdn -Context $Context -Credential $rootCredential -ScriptText $ScriptText

                if (-not $commandResult.Success) {
                    if (-not $UnverifiedOnCommandFailure -and $commandResult.ErrorCategory -eq 'ToolsNotRunning') {
                        $detail = "This check cannot run without VMware Tools running on the target appliance - skipped for now. $($commandResult.ErrorMessage)"
                        return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Skipped'; Detail = $detail; Blocking = $blocking; Rows = @() }
                    }
                    return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $commandFailureStatus; Detail = $commandResult.ErrorMessage; Blocking = $blocking; Rows = @() }
                }

                $parsed = & $ParseOutcome $commandResult
                return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $parsed.Status; Detail = $parsed.Detail; Blocking = $blocking; Rows = @($parsed.Rows) }
            } catch {
                return [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $commandFailureStatus; Detail = $_.Exception.Message; Blocking = $blocking; Rows = @() }
            }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $CheckId -Area vCenter `
        -ValidationCriteria $validationCriteria -Remediation $remediation -StartedAt $startedAt -DisplayName $displayName
}
function ConvertFrom-VcfUpgradePrecheckDfOutput {

    <#
        .SYNOPSIS
        Parses `df -h` output into one row object per filesystem.

        .DESCRIPTION
        Shared by every check that runs `df -h` on an appliance (SDDC Manager, vCenter) so the
        report can render an actual per-filesystem table instead of dumping the raw `df -h` text
        into Detail. Skips the header line; a data row with fewer than the expected 6 whitespace-separated
        fields (Filesystem, Size, Used, Available, Use%, Mounted-on) is skipped rather than guessed at.
        A mount path containing an embedded space (rare, but not impossible) is rejoined from
        whatever fields remain after the first 5, rather than truncated.

        .PARAMETER ScriptOutput
        The raw stdout of a `df -h` guest command.

        .OUTPUTS
        [Object[]] one PSCustomObject per filesystem, each with Filesystem/Size/Used/Available/
        UsedPercent/MountedOn properties. Empty array for blank/header-only input.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ScriptOutput = ''
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $lines = @($ScriptOutput -split "`r?`n" | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -le 1) {
        return $rows.ToArray()
    }

    foreach ($line in ($lines | Select-Object -Skip 1)) {
        $fields = $line.Trim() -split '\s+'
        if ($fields.Count -lt 6) { continue }
        $rows.Add([PSCustomObject]@{
            Filesystem  = $fields[0]
            Size        = $fields[1]
            Used        = $fields[2]
            Available   = $fields[3]
            UsedPercent = $fields[4]
            MountedOn   = ($fields[5..($fields.Count - 1)] -join ' ')
        })
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPsqlExecutablePath {

    <#
        .SYNOPSIS
        Resolves the correct, version-specific psql client path for an SDDC Manager appliance
        appliance guest-ops command, instead of relying on a bare `psql` PATH lookup.

        .DESCRIPTION
        SDDC Manager checks querying its internal PostgreSQL database (platform.lock,
        platform.vx_manager, platform.credentialhistory) require an absolute, version-pinned
        psql path per SDDC Manager major(.minor) version. Relying on a bare `psql` PATH lookup
        can fail with `fe_sendauth: error sending password authentication` if PATH resolves to a
        version not trusted by the local pg_hba.conf for passwordless loopback access.

        Resolves absolute paths based on VCF version (e.g., '/usr/pgsql/13/bin/psql' for VCF
        4.x/5.x, '/usr/pgsql/15/bin/psql' for VCF 9.0, '/usr/pgsql/16/bin/psql' for VCF 9.1+) to
        ensure deterministic database interaction across all environment versions.

        .PARAMETER VcfVersion
        The SDDC Manager version string (e.g. from Get-VcfUpgradePrecheckVcfVersion, "5.2.1.0-24305054").

        .OUTPUTS
        [String] an absolute path to the version-appropriate psql client, or the bare string
        'psql' if VcfVersion doesn't parse or no mapping matches (falls back to standard PATH lookup).
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [AllowNull()] [String]$VcfVersion
    )

    $versionMap = @{
        '4'   = '/usr/pgsql/13/bin/psql'
        '5'   = '/usr/pgsql/13/bin/psql'
        '9'   = '/usr/pgsql/15/bin/psql'
        '9.1' = '/usr/pgsql/16/bin/psql'
    }

    if ([String]::IsNullOrWhiteSpace($VcfVersion)) {
        return 'psql'
    }

    $match = [Regex]::Match($VcfVersion, '^(\d+)(?:\.(\d+))?')
    if (-not $match.Success) {
        return 'psql'
    }

    $major = $match.Groups[1].Value
    $majorMinor = if ($match.Groups[2].Success) { "$major.$($match.Groups[2].Value)" } else { $major }

    if ($versionMap.ContainsKey($majorMinor)) {
        return $versionMap[$majorMinor]
    }
    if ($versionMap.ContainsKey($major)) {
        return $versionMap[$major]
    }
    return 'psql'
}

#endregion ApplianceCommand
