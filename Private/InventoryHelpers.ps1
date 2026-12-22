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
#region InventoryHelpers
#
# Thin, mockable wrappers around PowerCLI inventory cmdlets. PowerCLI applies automatic
# parameter transformation before Pester mocks execute, preventing unit testing. These wrappers
# accept plain string parameters, enabling full test coverage of check functions.

function Get-VcfUpgradePrecheckMachineCertificate {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VIMachineCertificate (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER EsxOnly
        Return only ESXi host certificates.

        .PARAMETER VCenterOnly
        Return only the vCenter machine SSL certificate.

        .PARAMETER VMHost
        Scope ESX certificate retrieval to these specific hosts, instead of every host known to
        Server. Callers should pass only hosts that pass Test-VcfUpgradePrecheckVMHostIsResponding - a
        disconnected or not-responding host in the unscoped, Server-wide query causes
        Get-VIMachineCertificate itself to throw "Object reference not set to an instance of an
        object". Mutually exclusive with VCenterOnly.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [Switch]$EsxOnly,
        [Parameter(Mandatory = $false)] [Switch]$VCenterOnly,
        [Parameter(Mandatory = $false)] [PSObject[]]$VMHost
    )
    # Confirmed live: Get-VIMachineCertificate's -EsxOnly/-VCenterOnly/-VMHost form mutually
    # exclusive parameter sets. Explicitly binding a switch - even with one set to $false via
    # -EsxOnly:$false - makes the parameter set ambiguous ("Parameter set cannot be resolved").
    # Only the parameter that's actually requested may be passed at all.
    $parameters = @{ Server = $Server; ErrorAction = 'Stop' }
    if ($VMHost) {
        $parameters['VMHost'] = $VMHost
    } elseif ($EsxOnly.IsPresent) {
        $parameters['EsxOnly'] = $true
    } elseif ($VCenterOnly.IsPresent) {
        $parameters['VCenterOnly'] = $true
    }
    return Get-VIMachineCertificate @parameters
}
function Get-VcfUpgradePrecheckInventorySnapshot {
    <#
        .SYNOPSIS
        Reuses a successful inventory read within one context and vCenter connection.
        .DESCRIPTION
        Callers opt in with Context. Snapshots include membership and SDK object properties;
        health, connection, Tools, and placement readers should omit Context or request Refresh.
        Empty reads are cached. Failed reads propagate and leave the entry uninitialized so a
        later caller retries. Refresh discards the old snapshot before attempting a new read.
        A connection change also invalidates SDK objects tied to the previous session.
        Session-bound snapshots require an unambiguous vCenter connection.
        Primitive cluster image-mode values remain valid for the run across worker sessions.
        .PARAMETER CanReuse
        Optional predicate that determines whether a completed read can be retained.
        .PARAMETER Context
        Run context containing InventorySnapshotCache. Omit for a fresh read on every call.
        .PARAMETER Kind
        Inventory category, isolated from other categories on the same vCenter.
        .PARAMETER Scope
        Optional category-specific cache scope, such as a cluster managed object ID.
        .PARAMETER Read
        Inventory reader accepting Server. Its complete successful output becomes the snapshot.
        .PARAMETER Refresh
        Replace the snapshot with current membership and properties.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        Inventory items, preserving the reader's object types and order.
        .EXAMPLE
        Get-VcfUpgradePrecheckInventorySnapshot -Context $context -Kind VMs -Server 'vc.example.com' -Read { Param ($Server) Get-VM -Server $Server -ErrorAction Stop }
        .NOTES
        Only complete successful reads authorize reuse within the owning session.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [ScriptBlock]$CanReuse,
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('Hosts', 'VMs', 'Extensions', 'ClusterImageMode', 'DistributedPortGroups', 'NsxTopology')] [String]$Kind,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Read,
        [Parameter()] [Switch]$Refresh,
        [Parameter()] [String]$Scope = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $ErrorActionPreference = 'Stop'
    $cache = $null
    if ($null -ne $Context) { $cache = $Context.InventorySnapshotCache }
    if ($null -eq $cache) { return @(& $Read -Server $Server) }
    $session = $null
    if ($Kind -notin 'ClusterImageMode', 'NsxTopology') {
        $sessions = @($Global:DefaultVIServers | Where-Object { $_.Name -ieq $Server -and $_.IsConnected })
        if ($sessions.Count -gt 1) {
            throw [InvalidOperationException]::new("Multiple active vCenter sessions match '$Server'. Inventory ownership cannot be verified.")
        }
        if ($sessions.Count -eq 1) { $session = $sessions[0] }
    }
    $key = "$Kind|$Server"
    if (-not [String]::IsNullOrEmpty($Scope)) { $key = "$key|$Scope" }
    $entry = $null
    if (-not $cache.TryGetValue($key, [Ref]$entry)) {
        $entry = $cache.GetOrAdd($key, [PSCustomObject]@{ SyncRoot = [Object]::new(); Ready = $false; Items = @(); Session = $null })
    }
    [System.Threading.Monitor]::Enter($entry.SyncRoot)
    try {
        if ($Refresh -or -not [Object]::ReferenceEquals($entry.Session, $session)) {
            $entry.Ready = $false
            $entry.Items = @()
        }
        if (-not $entry.Ready) {
            $items = @(& $Read -Server $Server)
            if ($null -ne $CanReuse -and -not (& $CanReuse -Item $items)) { return $items }
            $entry.Items = $items
            $entry.Session = $session
            $entry.Ready = $true
        }
        return @($entry.Items)
    } finally {
        [System.Threading.Monitor]::Exit($entry.SyncRoot)
    }
}
function Get-VcfUpgradePrecheckVMInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VM (see file header for why this wrapper exists).

        .DESCRIPTION
        With Context, reuses a run-scoped snapshot; omit Context for current state on each call.
        Refresh replaces the snapshot, including changes to inventory membership.
        .PARAMETER Context
        Optional run context enabling inventory reuse.
        .PARAMETER Refresh
        Read current inventory and replace the cached snapshot.
        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Switch]$Refresh,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    return Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind VMs -Server $Server -Refresh:$Refresh.IsPresent -Read {
        Param ($Server)
        Get-VM -Server $Server -ErrorAction Stop
    }
}
function Get-VcfUpgradePrecheckHardDiskInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VM | Get-HardDisk (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-VM -Server $Server -ErrorAction Stop | Get-HardDisk -ErrorAction Stop
}
function Get-VcfUpgradePrecheckHardDiskInventoryForVM {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-HardDisk -VM (see file header for why this wrapper exists).

        .PARAMETER VM
        The VM object (as returned by Get-VcfUpgradePrecheckVMInventory) to list hard disks for.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [Object]$VM
    )
    return Get-HardDisk -VM $VM -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVMSnapshotInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VM | Get-Snapshot (see file header for why this wrapper exists).

        .DESCRIPTION
        Streams snapshots one VM at a time so a VM deleted or still being created mid-scan is
        skipped rather than failing the whole inventory. VM listing failures still surface.
        .PARAMETER Server
        The connected vCenter FQDN.
        .PARAMETER VMId
        Stable IDs of identified management appliances. Resolves one VM at a time; failures propagate.
        Omit to list all VMs with legacy per-VM failure handling.
        .EXAMPLE
        Get-VcfUpgradePrecheckVMSnapshotInventory -Server $server -VMId $managementVmIds
        .NOTES
        Individual reads preserve per-VM failure isolation; no concurrent requests are started.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyCollection()] [ValidateNotNull()] [String[]]$VMId
    )

    if ($PSBoundParameters.ContainsKey('VMId')) {
        $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($identity in $VMId) {
            if ([String]::IsNullOrWhiteSpace($identity)) { throw [System.ArgumentException]::new('Snapshot appliance VM identity cannot be empty.') }
            if (-not $seen.Add($identity)) { continue }
            $current = @(Get-VM -Id $identity -Server $Server -ErrorAction Stop)
            if ($current.Count -ne 1 -or [String]$current[0].Id -cne $identity) {
                throw [System.InvalidOperationException]::new("Snapshot appliance VM '$identity' could not be resolved uniquely on '$Server'.")
            }
            Get-Snapshot -VM $current[0] -Server $Server -ErrorAction Stop | ForEach-Object {
                if ([String]$_.VM.Id -cne $identity) {
                    throw [System.InvalidOperationException]::new("Snapshot ownership could not be verified for appliance VM '$identity' on '$Server'.")
                }
                [PSCustomObject]@{ VM = [PSCustomObject]@{ Id = [String]$_.VM.Id }; SizeGB = $_.SizeGB; Created = $_.Created }
            }
        }
        return
    }
    foreach ($currentVm in @(Get-VM -Server $Server -ErrorAction Stop)) {
        try {
            $snapshots = @(Get-Snapshot -VM $currentVm -ErrorAction Stop)
        } catch {
            Write-LogMessage -Type WARNING -Message "Skipping snapshots for VM `"$($currentVm.Name)`" on `"$Server`": $($_.Exception.Message)"
            continue
        }
        $snapshots
    }
}
function Get-VcfUpgradePrecheckVCenterExtension {
    <#
        .SYNOPSIS
        Thin, mockable wrapper returning the vCenter ExtensionManager's ExtensionList (see file header for why this wrapper exists).

        .DESCRIPTION
        With Context, reuses a run-scoped snapshot; omit Context for current state on each call.
        Refresh replaces the snapshot, including changes to inventory membership.
        .PARAMETER Context
        Optional run context enabling inventory reuse.
        .PARAMETER Refresh
        Read current inventory and replace the cached snapshot.
        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Switch]$Refresh,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    return Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind Extensions -Server $Server -Refresh:$Refresh.IsPresent -Read {
        Param ($Server)
        (Get-View -Id 'ExtensionManager' -Server $Server -ErrorAction Stop).ExtensionList
    }
}
function Get-VcfUpgradePrecheckSupervisorCluster {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-WMCluster (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-WMCluster -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVMHostInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VMHost (see file header for why this wrapper exists).

        .DESCRIPTION
        Excludes the HCX Mobility Agent's synthetic ESX host, which PowerCLI otherwise returns
        alongside real hosts - see https://knowledge.broadcom.com/external/article/394030.

        Context enables a snapshot of host membership and SDK properties shared by stable
        inventory checks. Omit Context for live health/connection state; Refresh replaces the
        snapshot. Failed retrievals are never cached as empty inventories. Confirmed disconnected
        hosts are remembered in the context so dependent host reads can be skipped for this run.
        .PARAMETER Context
        Optional run context enabling inventory reuse.
        .PARAMETER IncludeWitness
        Return vSAN witness appliances. Witnesses are excluded by default because SDDC Manager
        neither deploys ESX credentials to them nor manages their lifecycle like cluster hosts.
        .PARAMETER Refresh
        Read current inventory and replace the cached snapshot.
        .PARAMETER Server
        The connected vCenter FQDN. Required so hosts from other, still-connected vCenters aren't
        also returned - PowerCLI's DefaultVIServerMode is Multiple (see VcfUpgradePrecheck.psm1), and
        Connect-VcfUpgradePrecheckVCenter never disconnects a prior vCenter, so an unscoped Get-VMHost
        call returns hosts from every connected vCenter, not just this one.

        HCX detection reads only the two identifying properties for all hosts in a single
        Get-View request, rather than lazily loading each host's full ExtensionData one request
        per host.

        A single stalled vCenter request (PowerCLI "request channel timed out") is retried once
        before the error is surfaced.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Switch]$IncludeWitness,
        [Parameter()] [Switch]$Refresh,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    $includeWitnessHosts = $IncludeWitness.IsPresent
    $scope = if ($includeWitnessHosts) { 'IncludeWitness' } else { '' }
    $hosts = @(Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind Hosts -Scope $scope -Server $Server -Refresh:$Refresh.IsPresent -Read {
        Param ($Server)
        Get-VcfUpgradePrecheckFreshVMHostInventory -Server $Server -IncludeWitness:$includeWitnessHosts
    })
    if ($null -ne $Context) {
        foreach ($vmHost in $hosts) { $null = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $Server -VMHost $vmHost }
    }
    return $hosts
}
function Get-VcfUpgradePrecheckVsanWitnessHostId {
    <#
        .SYNOPSIS
        Returns inventory IDs of hosts configured as vSAN witnesses for stretched clusters.
        .DESCRIPTION
        Reads the configured witness of each stretched vSAN cluster. A failed read returns an
        empty set so host inventory is never blocked by vSAN configuration errors.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        Witness host inventory IDs.
    #>
    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    try {
        $configs = @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server | Where-Object { $_.StretchedClusterEnabled -eq $true })
        return [String[]]@($configs | Where-Object { $_.WitnessHost -and $_.WitnessHost.Id } | ForEach-Object { [String]$_.WitnessHost.Id })
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read vSAN witness configuration from `"$Server`"; witness hosts are not excluded: $($_.Exception.Message)"
        return [String[]]@()
    }
}
function Get-VcfUpgradePrecheckFreshVMHostInventory {
    <#
        .SYNOPSIS
        Retrieves current host inventory with HCX and vSAN witness exclusion and one timeout retry.
        .PARAMETER IncludeWitness
        Keep configured vSAN witness hosts in the result.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        Current PowerCLI host objects, excluding synthetic HCX Mobility Agent hosts and, unless requested, vSAN witnesses.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$IncludeWitness,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    $maxAttempts = 2
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            $hcxHostIds = @(Get-View -ViewType HostSystem -Property 'Hardware.SystemInfo.Model', 'Summary.Hardware.CpuModel' -Server $Server -ErrorAction Stop |
                Where-Object { Test-VcfUpgradePrecheckHcxMobilityAgentHost -HostView $_ } |
                ForEach-Object { "HostSystem-$($_.MoRef.Value)" })
            $witnessHostIds = @()
            if (-not $IncludeWitness) { $witnessHostIds = @(Get-VcfUpgradePrecheckVsanWitnessHostId -Server $Server) }
            return @(Get-VMHost -Server $Server -ErrorAction Stop | Where-Object {
                if ($_.Id -in $hcxHostIds) {
                    Write-LogMessage -Type DEBUG -Message "Ignoring HCX Mobility Agent host `"$($_.Name)`" (not a real ESX host)."
                    return $false
                }
                if ($_.Id -in $witnessHostIds) {
                    Write-LogMessage -Type DEBUG -Message "Ignoring vSAN witness host `"$($_.Name)`" (not managed as a cluster ESX host)."
                    return $false
                }
                return $true
            })
        } catch {
            if ($attempt -ge $maxAttempts -or -not (Test-VcfUpgradePrecheckVCenterRequestTimeout -ErrorMessage $_.Exception.Message)) {
                throw
            }
            Write-LogMessage -Type WARNING -Message "Host inventory request to `"$Server`" timed out (attempt $attempt of $maxAttempts); retrying."
        }
    }
}
function Test-VcfUpgradePrecheckVCenterRequestTimeout {
    <#
        .SYNOPSIS
        Reports whether an error message is a vCenter SDK request timeout.
        .PARAMETER ErrorMessage
        The exception message to classify.
        .OUTPUTS
        [Bool] $true for a PowerCLI "request channel timed out" message.
    #>
    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ErrorMessage
    )
    return $ErrorMessage -match '(?i)request channel timed out|SendTimeout'
}
function ConvertTo-VcfUpgradePrecheckFriendlyVCenterError {
    <#
        .SYNOPSIS
        Converts raw PowerCLI/SDK error text into report-safe text without cmdlet names or timeout values.
        .DESCRIPTION
        Removes every "<date> <Cmdlet>" prefix PowerCLI embeds in a message, collapses repeated
        " | " segments, and rewrites SDK request timeouts and the null-reference response error into
        plain statements. Text without these signatures is returned unchanged.
        .PARAMETER ErrorMessage
        The raw exception or detail text.
        .PARAMETER Server
        Optional vCenter FQDN to name in the request-channel timeout message.
        .OUTPUTS
        [String] Report-safe text.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckFriendlyVCenterError -Server 'vc.example.com' -ErrorMessage $_.Exception.Message
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ErrorMessage,
        [Parameter()] [AllowEmptyString()] [String]$Server = ''
    )
    if (Test-VcfUpgradePrecheckVCenterRequestTimeout -ErrorMessage $ErrorMessage) {
        $subject = if ([String]::IsNullOrWhiteSpace($Server)) { 'A vCenter request' } else { "vCenter `"$Server`"" }
        return "$subject did not respond in time. Verify vCenter service health and network latency, then rerun."
    }
    $prefixPattern = '\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}\s+\d{1,2}:\d{2}:\d{2}(\s*[AP]M)?\s+[A-Za-z]+-[A-Za-z]+\s+'
    $segments = foreach ($segment in ($ErrorMessage -split ' \| ')) {
        $cleaned = ($segment -replace $prefixPattern, '').Trim("`t")
        if ($cleaned -match '^(One or more errors occurred\. \()?Operation timed out \(([^()\s]+)\)\)?$') {
            "Request to `"$($Matches[2])`" timed out. Verify the endpoint is reachable and responsive, then rerun."
        } elseif ($cleaned -match '^Object reference not set to an instance of an object\.?$') {
            'vCenter returned an incomplete response. Verify the vCenter session and inventory are healthy, then rerun.'
        } else {
            $cleaned
        }
    }
    return (@($segments | Select-Object -Unique) -join ' | ')
}
function Invoke-VcfUpgradePrecheckVCenterRequestWithRetry {
    <#
        .SYNOPSIS
        Runs a vCenter request and retries it once when it times out.
        .PARAMETER Request
        The request to run. Output is passed through.
        .PARAMETER Server
        The vCenter FQDN, used for logging.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVCenterRequestWithRetry -Server 'vc.example.com' -Request { Get-View -Id $ids -Server $Server }
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ScriptBlock]$Request,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )
    $maxRequestAttempts = 2
    for ($requestAttempt = 1; $requestAttempt -le $maxRequestAttempts; $requestAttempt++) {
        try {
            return & $Request
        } catch {
            if ($requestAttempt -ge $maxRequestAttempts -or -not (Test-VcfUpgradePrecheckVCenterRequestTimeout -ErrorMessage $_.Exception.Message)) {
                throw
            }
            Write-LogMessage -Type WARNING -Message "vCenter request to `"$Server`" timed out (attempt $requestAttempt of $maxRequestAttempts); retrying."
        }
    }
}
function Get-VcfUpgradePrecheckHostInventoryKey {
    <#
        .SYNOPSIS
        Identifies a host within the vCenter that owns its managed object.
        .PARAMETER Server
        Owning vCenter endpoint. Defaults to the endpoint in the PowerCLI host UID.
        .PARAMETER VMHost
        Host inventory object.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostInventoryKey -Server vc.example.com -VMHost $vmHost
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    $hostId = ''
    try { $hostId = [String]$VMHost.Id } catch { $hostId = '' }
    if (-not $hostId) {
        try { $hostId = [String]$VMHost.ExtensionData.MoRef.Value } catch { $hostId = '' }
    }
    $id = $hostId -creplace '^HostSystem-', ''
    if (-not $id) { return '' }
    if (-not $Server -and $VMHost.PSObject.Properties['Uid']) {
        $Server = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost
    }
    if (-not $Server) { return '' }
    return "$($Server.TrimEnd('.'))|$id"
}
function Get-VcfUpgradePrecheckHostUnavailableReason {

    <#
        .SYNOPSIS
        Remembers confirmed host unavailability for the current run.
        .DESCRIPTION
        Disconnected inventory is shared across host workers. Direct socket failures suppress
        only direct requests; they do not establish that vCenter cannot reach the host.
        Authentication, certificate and unrelated collection errors do not mark a host unreachable.
        .PARAMETER Context
        Optional run context containing the concurrent host availability cache.
        .PARAMETER DirectHostRequest
        Also considers failures on the client's direct API route to the ESX host.
        .PARAMETER Failure
        Optional failed direct host request whose exception chain is inspected for socket failures.
        .PARAMETER Server
        Owning vCenter endpoint when available.
        .PARAMETER VMHost
        Host identity and vCenter connection state.
        .OUTPUTS
        [String] Reason for skipping dependent host reads, or null if unavailability is unproven.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostUnavailableReason -Context $context -VMHost $vmHost
        .NOTES
        Entries expire with the run context; a new run reassesses reachability.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Switch]$DirectHostRequest,
        [Parameter()] [System.Management.Automation.ErrorRecord]$Failure,
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $cache = $Context.UnavailableEsxHosts
    $key = ''
    if ($null -ne $cache) { $key = Get-VcfUpgradePrecheckHostInventoryKey -Server $Server -VMHost $VMHost }
    if ($key -and $cache.ContainsKey($key)) { return $cache[$key] }
    $directCache = $Context.UnavailableEsxDirectHosts
    $directKey = ''
    if ($DirectHostRequest) { $directKey = ([String]$VMHost.Name).TrimEnd('.') }
    if ($null -ne $directCache -and $directKey -and $directCache.ContainsKey($directKey)) { return $directCache[$directKey] }
    $reason = $null
    if ($VMHost.ConnectionState -in @('Disconnected', 'NotResponding')) {
        $reason = "Host is not connected ($($VMHost.ConnectionState)); not assessed. See ESX Host Connectivity."
    }
    $exception = $Failure.Exception
    while ($null -ne $exception -and -not $reason) {
        if ($DirectHostRequest -and $exception -is [System.Net.Sockets.SocketException]) {
            $directReason = 'Direct host API could not be reached; further direct requests were skipped for this run. Verify host API connectivity and rerun.'
            if ($null -ne $directCache -and $directKey) { $null = $directCache.TryAdd($directKey, $directReason) }
            return $directReason
        }
        $exception = $exception.InnerException
    }
    if ($reason -and $null -ne $cache -and $key) {
        $null = $cache.TryAdd($key, $reason)
        if ($null -ne $Failure) { $null = $Context.UnavailableEsxHostFailures.TryAdd($key, $true) }
    }
    return $reason
}
function Test-VcfUpgradePrecheckVMHostIsResponding {
    <#
        .SYNOPSIS
        Reports whether a host's ConnectionState allows per-host API calls (advanced settings,
        HostAccessManager, machine certificates) to succeed against it.

        .DESCRIPTION
        A Disconnected or NotResponding host still appears in Get-VcfUpgradePrecheckVMHostInventory results,
        but its ExtensionData/ConfigManager is not populated, so per-host cmdlets like
        Get-AdvancedSetting or Get-View -Id fail against it ("Invalid host state" / "Cannot
        validate argument on parameter 'Id'"). Connected and Maintenance are the only two states
        in which those calls are expected to succeed.

        .PARAMETER Server
        Owning vCenter endpoint when available.
        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER Context
        Optional run context retaining confirmed host unavailability across checks.

        .OUTPUTS
        [Bool] $true if the host is Connected or in Maintenance mode.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )
    if (Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $Server -VMHost $VMHost) { return $false }
    return $VMHost.ConnectionState -in @('Connected', 'Maintenance')
}
function Get-VcfUpgradePrecheckHostNotAssessedDetail {
    <#
        .SYNOPSIS
        Builds the shared detail for a host that another check could not assess because vCenter cannot reach it.
        .DESCRIPTION
        ESX Host Connectivity owns the failure for an unreachable host. Other checks report the host as not
        assessed with this wording so the same cause is not repeated as a failure.
        .PARAMETER Context
        Optional run context containing an earlier reachability failure.
        .PARAMETER Server
        Owning vCenter endpoint when available.
        .PARAMETER VMHost
        A VMHost inventory object with a ConnectionState.
        .OUTPUTS
        [String] Detail text naming the connection state.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostNotAssessedDetail -VMHost $vmHost
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $reason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $Server -VMHost $VMHost
    if ($reason) { return $reason }
    return "Host is not connected ($($VMHost.ConnectionState)); not assessed. See ESX Host Connectivity."
}
function Test-VcfUpgradePrecheckHcxMobilityAgentHost {
    <#
        .SYNOPSIS
        Detects the HCX Mobility Agent's synthetic ESX host so it can be excluded from inventory.

        .DESCRIPTION
        The HCX Mobility Agent registers a non-physical "host" in vCenter to represent its
        interconnect appliance. It reports a Model of "VMware Mobility Platform" and a CPU model
        of "VMware Virtual Processor", and must not be treated as a real ESX host by any check -
        see https://knowledge.broadcom.com/external/article/394030.

        .PARAMETER HostView
        The HostSystem view (as returned by Get-View -ViewType HostSystem) to test.
    #>
    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HostView
    )
    $model = $HostView.Hardware.SystemInfo.Model
    $cpuModel = $HostView.Summary.Hardware.CpuModel
    return ($model -eq 'VMware Mobility Platform') -or ($cpuModel -eq 'VMware Virtual Processor')
}
function Get-VcfUpgradePrecheckClusterInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-Cluster -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckScanInventoryCount {
    <#
        .SYNOPSIS
        Counts the vCenters, clusters, and ESX hosts a run scanned.

        .DESCRIPTION
        Covers the vCenters selected for execution. A vCenter that cannot be connected or read is
        left out of every count. Marks the remaining totals partial.

        .PARAMETER Context
        Run context used to select and connect vCenters.

        .OUTPUTS
        [PSCustomObject] with vCenters, clusters, and hosts counts, or null when inventory
        cannot be obtained for any selected vCenter or the selection cannot be read.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $vcenterCount = 0
    $clusterCount = 0
    $hostCount = 0
    try {
        $vcenterFqdns = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context -ErrorAction Stop)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not determine which vCenters to count in the scan inventory: $($_.Exception.Message)"
        return $null
    }
    foreach ($vcenterFqdn in $vcenterFqdns) {
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn -Quiet
            $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $vcenterFqdn).Count
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $vcenterFqdn).Count
        } catch {
            Write-LogMessage -Type DEBUG -Message "Scan inventory count skipped $vcenterFqdn`: $($_.Exception.Message)"
            continue
        }
        $vcenterCount++
        $clusterCount += $clusters
        $hostCount += $hosts
    }
    if ($vcenterFqdns.Count -gt 0 -and $vcenterCount -eq 0) { return $null }
    $counts = [PSCustomObject]@{ vCenters = $vcenterCount; clusters = $clusterCount; hosts = $hostCount }
    if ($vcenterCount -lt $vcenterFqdns.Count) { $counts | Add-Member -NotePropertyName partial -NotePropertyValue $true }
    return $counts
}
function Get-VcfUpgradePrecheckVMHostForVM {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VMHost -VM (see file header for why this wrapper exists).

        .DESCRIPTION
        Resolves a VM's current host via a live query rather than the VM object's own cached
        `.Host` property, which can be a stale/incomplete stub depending on how that object was
        originally fetched.

        .PARAMETER VM
        The VM (as returned by Get-VcfUpgradePrecheckVM) to resolve the host for.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VM,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-VMHost -VM $VM -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckClusterForVMHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster -VMHost (see file header for why this wrapper exists).

        .DESCRIPTION
        Resolves a host's cluster via a live query rather than the host object's own cached
        `.Parent` property, which can be a stale/incomplete stub depending on how that object was
        originally fetched.

        .PARAMETER VMHost
        The host (as returned by Get-VcfUpgradePrecheckVMHostForVM) to resolve the cluster for.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-Cluster -VMHost $VMHost -Server $Server -ErrorAction SilentlyContinue
}
function Get-VcfUpgradePrecheckVsanClusterHealth {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster | Test-VsanClusterHealth (see file header for why this wrapper exists).

        .DESCRIPTION
        Test-VsanClusterHealth runs live per-host tests against vCenter's vSAN Health Service and can take
        60-120+ seconds per cluster. Clusters are health-checked one at a time (rather than piped through in a
        single call) so Write-VcfUpgradePrecheckSubProgress can report which cluster is currently being scanned.
        VCF9 explicitly suppresses VM creation tests while retaining current health-summary queries.
        Reads current vCenter host inventory once and skips live tests for clusters with disconnected
        or nonresponding members.

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, passed through to Write-VcfUpgradePrecheckSubProgress.

        .PARAMETER ExcludedClusterId
        Cluster managed object IDs confirmed outside vSAN scope by native configuration.

        .PARAMETER SkippedCluster
        Optional list that receives connectivity skips as cluster report details.

        .EXAMPLE
        Get-VcfUpgradePrecheckVsanClusterHealth -Context $context -Server 'vc.example.com'

        .NOTES
        A zero VM creation timeout is preserved by the installed PowerCLI command and disables native VM creation.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String[]]$ExcludedClusterId = @(),
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyCollection()] [Collections.Generic.List[Object]]$SkippedCluster
    )

    try { $clusters = @(Get-Cluster -Server $Server -ErrorAction Stop) }
    catch {
        Write-LogMessage -Type WARNING -Message "Cluster enumeration failed on ${Server} [$($_.Exception.GetType().FullName)]: $($_.Exception.Message)"
        throw
    }
    if ($ExcludedClusterId.Count -gt 0) {
        $clusters = @($clusters | Where-Object { $_.ExtensionData.MoRef.Value -notin $ExcludedClusterId })
    }
    if ($clusters.Count -eq 0) { return }
    $unavailableByCluster = @{}
    foreach ($vmHost in @(Get-VcfUpgradePrecheckVMHostInventory -Server $Server -IncludeWitness)) {
        $parentId = [String]$vmHost.ParentId
        if (-not $parentId -or $vmHost.ConnectionState -notin @('NotResponding', 'Disconnected')) { continue }
        if (-not $unavailableByCluster.ContainsKey($parentId)) {
            $unavailableByCluster[$parentId] = [Collections.Generic.List[String]]::new()
        }
        $unavailableByCluster[$parentId].Add("$($vmHost.Name) ($($vmHost.ConnectionState))")
    }
    $clusterIndex = 0
    $healthParameters = @{ ErrorAction = 'Stop' }
    if ($Context.Mode -eq 'VCF9') { $healthParameters.VMCreateTimeoutSeconds = 0 }
    Write-LogMessage -Type DEBUG -Message "vSAN health collection on ${Server}: $($clusters.Count) cluster(s), mode $($Context.Mode), VM creation tests $(if ($Context.Mode -eq 'VCF9') { 'suppressed' } else { 'default' })"
    $completedHealth = [Collections.Generic.List[Object]]::new()
    foreach ($cluster in $clusters) {
        $clusterIndex++
        $clusterName = $cluster.Name
        Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $clusterIndex -Total $clusters.Count -Label $clusterName -Unit 'clusters'
        $unavailableHosts = $unavailableByCluster[[String]$cluster.Id]
        if ($unavailableHosts -and $cluster.VsanEnabled -ne $false) {
            $description = "Live vSAN health was not assessed for $clusterName because vCenter reports unavailable hosts: $($unavailableHosts -join ', '). See ESX Host Connectivity."
            if ($null -ne $SkippedCluster) {
                $SkippedCluster.Add([PSCustomObject]@{
                    HostName = $clusterName; Status = 'Skipped'; OverallHealthDescription = $description; SubTests = @()
                })
            }
            Write-LogMessage -Type DEBUG -Message $description
            continue
        }
        Write-LogMessage -Type DEBUG -Message "Running vSAN health test on cluster ${clusterName} ($clusterIndex of $($clusters.Count)) on ${Server}"
        try {
            foreach ($health in @($cluster | Test-VsanClusterHealth @healthParameters)) { $completedHealth.Add($health) }
        }
        catch {
            Write-LogMessage -Type WARNING -Message "vSAN health test failed for cluster ${clusterName} on ${Server} [$($_.Exception.GetType().FullName)]: $($_.Exception.Message)"
            $healthDetail = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -Message "vSAN health test exception chain for cluster ${clusterName} on ${Server} [$($healthDetail.ExceptionTypes)]: $($healthDetail.FullDetail)"
            $_.Exception.Data['VsanClusterName'] = $clusterName
            $_.Exception.Data['VsanClusterId'] = [String]$cluster.Id
            $_.Exception.Data['VsanCompletedHealth'] = $completedHealth.ToArray()
            $_.Exception.Data['VsanCollectionPosition'] = "$clusterIndex of $($clusters.Count)"
            $_.Exception.Data['VsanNotAttemptedCount'] = $clusters.Count - $clusterIndex
            throw
        }
    }
    return $completedHealth.ToArray()
}
function Get-VcfUpgradePrecheckVsanDiskGroupInventory {

    <#
        .SYNOPSIS
        Reads disk groups in bounded batches of available hosts.
        .DESCRIPTION
        A disconnected host is never sent to the storage cmdlet. Failed collection throws with
        completed disk groups and unassessed host details in exception Data for partial reporting. Gaps identify hosts confirmed unavailable by vCenter.
        .PARAMETER Server
        Owning connected vCenter FQDN.
        .PARAMETER VMHost
        Optional explicit host scope, used to isolate per-host HCL membership failures.
        .OUTPUTS
        [Object[]] Native disk groups on complete successful collection.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanDiskGroupInventory -Server 'vc.example.com'
        .NOTES
        Serial sixteen-host batches stop on the first collection failure.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    if (-not $PSBoundParameters.ContainsKey('VMHost')) { $VMHost = @(Get-VcfUpgradePrecheckVMHostInventory -Server $Server) }
    $hosts = @($VMHost | Sort-Object -Property Id, Name -Unique)
    $available = [Collections.Generic.List[Object]]::new()
    $gaps = [Collections.Generic.List[Object]]::new()
    foreach ($targetHost in $hosts) {
        if ($targetHost.ConnectionState -in @('Disconnected', 'NotResponding')) {
            $gaps.Add([PSCustomObject]@{ Target = $targetHost.Name; Inventory = 'Disk groups'; Detail = "vCenter reports this host as $($targetHost.ConnectionState). See ESX Host Connectivity."; HostUnavailable = $true })
        } else {
            $available.Add($targetHost)
        }
    }
    $groups = [Collections.Generic.List[Object]]::new()
    $batchSize = 16
    $failure = $null
    for ($offset = 0; $offset -lt $available.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $available.Count) - 1
        try {
            $batchGroups = @(Get-VsanDiskGroup -VMHost @($available[$offset..$last]) -Server $Server -ErrorAction Stop)
            foreach ($group in $batchGroups) { $groups.Add($group) }
        } catch {
            $failure = $_.Exception
            for ($index = $offset; $index -lt $available.Count; $index++) {
                $reason = if ($index -le $last) { 'The disk-group query failed for this host batch.' } else { 'Collection stopped before this host was queried because an earlier disk-group query failed.' }
                $gaps.Add([PSCustomObject]@{ Target = $available[$index].Name; Inventory = 'Disk groups'; Detail = $reason })
            }
            break
        }
    }
    if ($gaps.Count -gt 0) {
        $message = "vSAN disk-group inventory is incomplete for $($gaps.Count) host(s) on '$Server'. Restore host connectivity and API access, then rerun."
        if ($null -ne $failure) { $message = "$message $($failure.Message)" }
        $exception = [InvalidOperationException]::new($message, $failure)
        $exception.Data['VsanDiskGroups'] = $groups.ToArray()
        $exception.Data['VsanUnassessedHostCount'] = $gaps.Count
        $exception.Data['VsanInventoryGaps'] = $gaps.ToArray()
        throw $exception
    }
    return $groups.ToArray()
}
function Get-VcfUpgradePrecheckVsanDiskInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VsanDisk -VsanDiskGroup (see file header for why this wrapper exists).

        .PARAMETER VsanDiskGroup
        A VsanDiskGroup object retrieved via Get-VcfUpgradePrecheckVsanDiskGroupInventory.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VsanDiskGroup
    )
    return Get-VsanDisk -VsanDiskGroup $VsanDiskGroup -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVsanStorageListForHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-EsxCli -V2 | vsan.storage.list.Invoke() (see file header
        for why this wrapper exists).

        .DESCRIPTION
        Reads the vsan.storage.list esxcli namespace. Several of its per-disk fields (Checksum/
        Checksum OK, In CMMDS, Used by this host, Deduplication/Compression/Encryption/Encryption
        Metadata Checksum OK) have no PowerCLI SDK equivalent (Get-VsanDisk/Get-VsanDiskGroup don't
        expose them), so this is a best-effort supplement to those cmdlets rather than the check's
        primary source - callers should treat a failure here as "detail unavailable", not a check failure.

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the esxcli round trip before giving up on this host (see
        Invoke-VcfUpgradePrecheckWithTimeout for why this call needs a hard timeout).
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30
    )
    $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
    return Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds $TimeoutSeconds -ArgumentList $esxcli -ScriptBlock {
        param($EsxCli)
        $EsxCli.vsan.storage.list.Invoke()
    }
}
function Get-VcfUpgradePrecheckVMHostInClusterInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VMHost -Location (see file header for why this wrapper exists).

        .PARAMETER Cluster
        A cluster object, e.g. the .Cluster property of a Get-VsanClusterConfiguration result.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster
    )
    return Get-VMHost -Location $Cluster -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVsanStoragePoolListForHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-EsxCli -V2 | vsan.storagepool.list.Invoke() (see file
        header for why this wrapper exists).

        .DESCRIPTION
        Reads the vsan.storagepool.list esxcli namespace, the vSAN ESA counterpart of
        vsan.storage.list: an ESA host has no disk groups, so vsan.storage.list returns nothing and
        the host's member drives are listed here instead, with the same per-disk fields (Device,
        Used by this host, In CMMDS, ...).

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the esxcli round trip before giving up on this host (see
        Invoke-VcfUpgradePrecheckWithTimeout for why this call needs a hard timeout).
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30
    )
    $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
    return Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds $TimeoutSeconds -ArgumentList $esxcli -ScriptBlock {
        param($EsxCli)
        $EsxCli.vsan.storagepool.list.Invoke()
    }
}
function Get-VcfUpgradePrecheckVsanControllerListForHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-EsxCli -V2 | vsan.debug.controller.list.Invoke() (see file
        header for why this wrapper exists).

        .DESCRIPTION
        Reads the vsan.debug.controller.list esxcli namespace filtered to controllers currently
        used by vSAN (the esxcli equivalent of `esxcli vsan debug controller list --used-by-vsan`) -
        no PowerCLI SDK cmdlet exposes this, since Get-VMHostHba has no vSAN-usage property.

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER EsxCli
        Optional invocation-owned V2 proxy shared with other reads of the same host.

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the esxcli round trip before giving up on this host (see
        Invoke-VcfUpgradePrecheckWithTimeout for why this call needs a hard timeout).
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30,
        [Parameter()] [PSObject]$EsxCli
    )

    if ($null -eq $EsxCli) { $EsxCli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost }
    return Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds $TimeoutSeconds -ArgumentList $esxcli -ScriptBlock {
        param($EsxCli)
        $EsxCli.vsan.debug.controller.list.Invoke(@{ usedbyvsan = $true })
    }
}
function Get-VcfUpgradePrecheckVsanNetworkListForHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-EsxCli -V2 | vsan.network.list.Invoke() (see file header
        for why this wrapper exists).

        .DESCRIPTION
        Reads the vsan.network.list esxcli namespace, reporting the VMkernel network adapter(s)
        currently carrying vSAN traffic on this host - no PowerCLI SDK cmdlet exposes this.

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER EsxCli
        Optional invocation-owned V2 proxy shared with other reads of the same host.

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the esxcli round trip before giving up on this host (see
        Invoke-VcfUpgradePrecheckWithTimeout for why this call needs a hard timeout).
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30,
        [Parameter()] [PSObject]$EsxCli
    )

    if ($null -eq $EsxCli) { $EsxCli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost }
    return Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds $TimeoutSeconds -ArgumentList $esxcli -ScriptBlock {
        param($EsxCli)
        $EsxCli.vsan.network.list.Invoke()
    }
}
function Get-VcfUpgradePrecheckVMHostVmkNicPortGroupName {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VMHostNetworkAdapter -VMKernel (see file header for why
        this wrapper exists).

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER Name
        The VMkernel adapter's device name (e.g. "vmk1").

        .OUTPUTS
        [String] the adapter's port group name.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [String]$Name
    )
    $vmkNic = Get-VMHostNetworkAdapter -VMHost $VMHost -VMKernel -Name $Name -ErrorAction Stop
    return $vmkNic.PortGroupName
}
function Get-VcfUpgradePrecheckStandardPortGroupTeamingNicName {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VirtualPortGroup -Standard | Get-NicTeamingPolicy (see
        file header for why this wrapper exists).

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER PortGroupName
        The standard vSwitch port group name to resolve teaming NICs for.

        .OUTPUTS
        [String[]] active and standby physical NIC device names.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [String]$PortGroupName
    )
    $teamingPolicy = Get-VirtualPortGroup -VMHost $VMHost -Standard -Name $PortGroupName -ErrorAction Stop | Get-NicTeamingPolicy -ErrorAction Stop
    return @(@($teamingPolicy.ActiveNic) + @($teamingPolicy.StandbyNic) | Where-Object { -not [String]::IsNullOrEmpty($_) })
}
function Get-VcfUpgradePrecheckDistributedPortGroupUplinkName {
    <#
        .SYNOPSIS
        Thin, mockable wrapper resolving a distributed port group's owning switch to that switch's
        physical uplink device names on a host (see file header for why this wrapper exists).

        .DESCRIPTION
        No PowerCLI cmdlet reports a distributed port group's active uplinks directly, so this
        returns every physical uplink of the port group's owning distributed switch instead - a
        best-effort superset, not the exact active-teaming subset.

        .PARAMETER Context
        Optional collector context reusing port group names per owning vCenter and switch.

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER PortGroupName
        The distributed port group name to resolve uplinks for.

        .OUTPUTS
        [String[]] physical NIC device names, or an empty array if PortGroupName is not a
        distributed port group on this host.
        .EXAMPLE
        Get-VcfUpgradePrecheckDistributedPortGroupUplinkName -Context $context -PortGroupName 'vSAN' -VMHost $vmHost
        .NOTES
        Cached names retain switch ownership. A name shared by multiple switches is ambiguous.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$PortGroupName,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $server = ''
    if ($null -ne $Context) { $server = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost }
    $distributedSwitch = $null
    foreach ($currentSwitch in @(Get-VDSwitch -VMHost $VMHost -ErrorAction Stop -WarningAction SilentlyContinue)) {
        if ($null -eq $Context) {
            $names = @(Get-VDPortgroup -VDSwitch $currentSwitch -ErrorAction Stop -WarningAction SilentlyContinue | ForEach-Object { [String]$_.Name })
        } else {
            $identity = [String]$currentSwitch.ExtensionData.MoRef.Value
            if ([String]::IsNullOrWhiteSpace($identity) -or [String]::IsNullOrWhiteSpace($server)) {
                throw [IO.InvalidDataException]::new('Distributed uplink inventory requires owning vCenter and switch identities.')
            }
            $names = @(Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind DistributedPortGroups -Scope $identity -Server $server -Read {
                Param ($Server)
                Get-VcfUpgradePrecheckVDSwitchPortGroupInventory -Server $Server -VDSwitch @($currentSwitch) |
                    ForEach-Object { [String]$_.PortGroup.Name }
            })
        }
        if ($names -notcontains $PortGroupName) { continue }
        if ($null -ne $distributedSwitch) {
            throw [IO.InvalidDataException]::new("Distributed port group '$PortGroupName' matches multiple switches on host '$($VMHost.Name)'.")
        }
        $distributedSwitch = $currentSwitch
    }
    if (-not $distributedSwitch) { return @() }
    return @(Get-VMHostNetworkAdapter -VMHost $VMHost -Physical -DistributedSwitch $distributedSwitch -ErrorAction Stop | ForEach-Object { $_.Name })
}
function Get-VcfUpgradePrecheckEsxImageProfileForHost {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-EsxCli -V2 | software.profile.get.Invoke() (see file header
        for why this wrapper exists).

        .DESCRIPTION
        The applied image profile name, vendor, and acceptance level have no PowerCLI SDK equivalent
        (Config.Product.FullName only exposes the build string, not the profile that was actually
        applied) - this is a best-effort supplement, so callers should treat a failure here as
        "detail unavailable", not a check failure.

        .PARAMETER VMHost
        The host to query (as returned by Get-VcfUpgradePrecheckVMHostInventory).

        .PARAMETER TimeoutSeconds
        Maximum time to wait for the esxcli round trip before giving up on this host (see
        Invoke-VcfUpgradePrecheckWithTimeout for why this call needs a hard timeout).
    #>
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $false)] [Int]$TimeoutSeconds = 30
    )
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try { $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost } finally {
        Write-LogMessage -Type DEBUG -Message "Host '$($VMHost.Name)' ESXCLI session creation and lock wait completed in $($timer.ElapsedMilliseconds) ms."
    }
    $timer.Restart()
    try {
        return Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds $TimeoutSeconds -ArgumentList $esxcli -ScriptBlock {
            Param ($EsxCli)
            $EsxCli.software.profile.get.Invoke()
        }
    } finally {
        Write-LogMessage -Type DEBUG -Message "Host '$($VMHost.Name)' ESXCLI image profile read completed in $($timer.ElapsedMilliseconds) ms."
    }
}
function Get-VcfUpgradePrecheckClusterImageBasedByMoRef {
    <#
        .SYNOPSIS
        Resolves, for every cluster in a vCenter, whether it is vLCM image-managed or still vLCM
        baseline (VUM) managed.

        .DESCRIPTION
        Asks the vCenter itself (Invoke-GetClusterEnablementSoftware, GET
        /api/esx/settings/clusters/{cluster}/enablement/software) whether each cluster is managed with a
        single software specification, so no SDDC Manager connection is needed. Results are keyed by the
        vCenter ClusterComputeResource MoRef value (Cluster.ExtensionData.MoRef.Value), so a caller can
        look up a cluster fetched via PowerCLI without a second round trip. A VUM baseline-managed
        cluster has no vLCM desired software specification, so AddOn/Components/Firmware & Drivers
        Add-on do not apply to it. A cluster whose lookup fails is left out of the result and logged,
        so callers can tell "unknown" from "baseline".

        .PARAMETER Context
        Optional run context caching successful management-mode reads. Failures are retried.
        .PARAMETER ClusterId
        Optional cluster IDs restricting discovery without enumerating vCenter clusters.
        .PARAMETER Server
        The connected vCenter FQDN whose clusters are queried.

        .OUTPUTS
        [Hashtable] vCenter ClusterComputeResource MoRef value -> [Bool] IsImageBased.
    #>
    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [AllowEmptyCollection()] [String[]]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    $isImageBasedByMoRef = @{}
    $clusters = @($ClusterId | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique | ForEach-Object {
        [PSCustomObject]@{ Name = $_; Id = $_ }
    })
    if (-not $PSBoundParameters.ContainsKey('ClusterId')) {
        $clusters = @(Get-Cluster -Server $Server -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; Id = $_.ExtensionData.MoRef.Value }
        })
    }
    foreach ($cluster in $clusters) {
        $currentClusterId = $cluster.Id
        $timer = [Diagnostics.Stopwatch]::StartNew()
        try {
            $mode = @(Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind ClusterImageMode -Scope $currentClusterId -Server $Server -Read {
                Param ($Server)
                $enablement = Invoke-GetClusterEnablementSoftware -Cluster $currentClusterId -Server $Server -ErrorAction Stop
                if ($enablement.Enabled -isnot [Bool]) {
                    throw [IO.InvalidDataException]::new('Cluster lifecycle-management state is missing or malformed.')
                }
                $enablement.Enabled
            })
            $isImageBasedByMoRef[$currentClusterId] = [Bool]$mode[0]
        } catch {
            Write-LogMessage -Type INFO -Message "Could not determine the lifecycle management mode for cluster `"$($cluster.Name)`" on $Server; related vLCM details will be unavailable."
            Write-LogMessage -Type DEBUG -Message "vLCM image/baseline lookup for cluster `"$($cluster.Name)`" on $Server failed: $($_.Exception.ToString())"
        } finally {
            Write-LogMessage -Type DEBUG -Message "[$Server] Cluster '$currentClusterId' lifecycle mode read completed in $($timer.ElapsedMilliseconds) ms."
        }
    }
    return $isImageBasedByMoRef
}
function Get-VcfUpgradePrecheckClusterLcmSoftware {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetClusterSoftware (see file header for why this wrapper exists).

        .DESCRIPTION
        Returns the cluster's desired vSphere Lifecycle Manager software specification - base image,
        vendor Add-on, Components, and Firmware & Drivers Add-on (hardware support package) - the same
        breakdown shown on the vSphere Client's Cluster > Updates > Image page. Confirmed live (2026-08-17)
        against a real cluster: AddOn/Components/HardwareSupport.Packages can each be null or empty when
        not configured, and a HardwareSupport package entry can have blank Pkg/Version fields - callers
        must not assume any of these are populated.

        Not wrapped in Invoke-VcfUpgradePrecheckWithTimeout, unlike the esxcli wrappers above: this calls a
        cmdlet (not a bound object's own method), and a cmdlet invoked inside a bare
        [PowerShell]::Create() runspace has neither the module imported nor the caller's vCenter session
        - only a raw object's own method call survives crossing runspaces that way.

        .PARAMETER ClusterId
        The cluster's ClusterComputeResource MoRef value (Cluster.ExtensionData.MoRef.Value) - NOT the
        cluster's display name or PowerCLI Id string (which includes the MoRef type prefix).

        .PARAMETER Server
        The vCenter FQDN that owns ClusterId. Required: a domain-cNNN MoRef is only unique within its
        own vCenter, and a VCF instance keeps the management and every workload domain vCenter connected
        simultaneously, so an unscoped call can resolve against the wrong vCenter and 404.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetClusterSoftware -Cluster $ClusterId -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckClusterLcmCompliance {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetClusterSoftwareCompliance.

        .DESCRIPTION
        Returns vCenter's latest vLCM software compliance result for a cluster. The result
        identifies the overall status and the hosts that are non-compliant, incompatible, or
        unavailable, which is required to explain why an image cannot be applied.

        .PARAMETER ClusterId
        The cluster's ClusterComputeResource MoRef value.

        .PARAMETER Server
        The vCenter FQDN that owns the cluster.

        .OUTPUTS
        [PSObject] vCenter's cluster software compliance result.
    #>
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetClusterSoftwareCompliance -Cluster $ClusterId -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVsanClusterConfig {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster | Get-VsanClusterConfiguration (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-Cluster -Server $Server -ErrorAction Stop | Get-VsanClusterConfiguration -ErrorAction Stop
}
function Get-VcfUpgradePrecheckHostLockdownExceptionUser {
    <#
        .SYNOPSIS
        Thin, mockable wrapper returning a host's Lockdown Mode exception-user list (see file header for why this wrapper exists).

        .DESCRIPTION
        No PowerCLI cmdlet wraps HostAccessManager.QueryLockdownExceptions(), so this resolves the
        host's HostAccessManager MoRef via ExtensionData.ConfigManager and invokes it directly.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER Server
        The connected vCenter FQDN.

        .OUTPUTS
        [String[]] Usernames currently in the host's Lockdown Mode exception list.
    #>
    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    $hostAccessManager = Get-View -Id $VMHost.ExtensionData.ConfigManager.HostAccessManager -Server $Server -ErrorAction Stop
    return [String[]]@($hostAccessManager.QueryLockdownExceptions())
}
function Get-VcfUpgradePrecheckVCenterAdvancedSetting {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-AdvancedSetting for a vCenter-level (not per-object)
        setting (see file header for why this wrapper exists).

        .DESCRIPTION
        PowerCLI's Get-AdvancedSetting accepts the connected vCenter's own Server FQDN as both
        -Server and -Entity for a VC-level setting (as opposed to a per-host/per-VM setting,
        which needs a specific inventory object as -Entity).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER SettingName
        The advanced setting name (e.g. 'config.SDDC.Deployed.Type').
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$SettingName
    )
    return Get-AdvancedSetting -Server $Server -Entity $Server -Name $SettingName -ErrorAction Stop
}
function Get-VcfUpgradePrecheckEsxPasswordQualityControl {
    <#
        .SYNOPSIS
        Thin, mockable wrapper that reads an ESX host's Security.PasswordQualityControl advanced
        setting (see file header for why this wrapper exists).

        .PARAMETER HostId
        The ESX host managed-object ID within the owning vCenter.

        .PARAMETER Server
        The connected vCenter FQDN that manages the host.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$HostId,
        [Parameter(Mandatory = $true)] [String]$Server
    )
    $hosts = @(Get-VMHost -Server $Server -Id $HostId -ErrorAction Stop)
    if ($hosts.Count -ne 1 -or $hosts[0].Id -cne $HostId) {
        throw [IO.InvalidDataException]::new('Could not verify the ESX host identity for its password policy.')
    }
    $vmHost = $hosts[0]
    $setting = Get-AdvancedSetting -Server $Server -Entity $vmHost -Name 'Security.PasswordQualityControl' -ErrorAction Stop
    return [String]@($setting)[0].Value
}
function Get-VcfUpgradePrecheckSddcType {
    <#
        .SYNOPSIS
        Resolves a connected vCenter's "config.SDDC.Deployed.Type" advanced setting (e.g.
        "VCF-VxRail" for a VxRail-managed SDDC, or another value/absent for a non-VxRail one).

        .DESCRIPTION
        Queries the vCenter advanced settings to determine if the SDDC is VxRail-managed,
        which is used to gate VxRail-specific check logic. Never throws: returns $null if the
        setting cannot be resolved (e.g. not present on a non-VxRail-managed vCenter, or if the
        query itself fails), so callers treat "unknown" as non-VxRail rather than failing the check.

        .PARAMETER Server
        The connected vCenter FQDN to query.

        .OUTPUTS
        [String] the SDDC type value (e.g. "VCF-VxRail"), or $null if it could not be resolved.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    try {
        $setting = Get-VcfUpgradePrecheckVCenterAdvancedSetting -Server $Server -SettingName 'config.SDDC.Deployed.Type'
        return $setting.Value
    } catch {
        return $null
    }
}
function Get-VcfUpgradePrecheckVsanObjectInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster | Get-VsanObject (see file header for why this wrapper exists).

        .DESCRIPTION
        Iterates clusters individually (rather than one flat Get-Cluster | Get-VsanObject pipeline)
        so each returned object can be tagged with its owning cluster's ID and display name.
        Get-VsanObject output carries no owning cluster reference. On collection failure, records
        the operation and cluster context before propagating the error.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $operation = 'Get-Cluster'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        $clusters = Get-Cluster -Server $Server -ErrorAction Stop
        return @(
            foreach ($cluster in $clusters) {
                $clusterName = $cluster.Name
                $clusterId = [String]$cluster.Id
                $operation = "Get-VsanObject for cluster '$clusterName' ($clusterId)"
                $timer.Restart()
                $cluster | Get-VsanObject -ErrorAction Stop | ForEach-Object {
                    $_ | Add-Member -NotePropertyMembers @{ ClusterName = $clusterName; ClusterId = $clusterId } -Force -PassThru
                }
            }
        )
    } catch {
        $failure = Get-VcfExceptionDetail -ErrorRecord $_
        Write-LogMessage -Type DEBUG -FileOnly -Message "[$Server] $operation failed after $($timer.ElapsedMilliseconds) ms. Error ID: $($_.FullyQualifiedErrorId). Exception types: $($failure.ExceptionTypes). $($failure.FullDetail)"
        throw
    }
}
function Get-VcfUpgradePrecheckVsanResyncSummary {
    <#
        .SYNOPSIS
        Reads the current vSAN resynchronization summary for one cluster.
        .DESCRIPTION
        Calls QuerySyncingVsanObjectsSummary on the cluster object system view without a filter.
        Returns $null when the view is missing, ambiguous, or the query fails, so callers treat
        the backlog as unknown rather than empty.
        .PARAMETER Cluster
        Cluster inventory object from the owning vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .OUTPUTS
        [PSObject] Native summary or $null.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanResyncSummary -Cluster $cluster -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    try {
        $reference = [VMware.Vim.ManagedObjectReference]::new()
        $reference.Type = 'ClusterComputeResource'
        $reference.Value = $Cluster.Id -replace '^ClusterComputeResource-', ''
        $views = @(Get-VsanView -Id 'VsanObjectSystem-vsan-cluster-object-system' -Server $Server -ErrorAction Stop)
        if ($views.Count -ne 1) { throw [InvalidOperationException]::new('Object view is missing or ambiguous.') }
        return $views[0].QuerySyncingVsanObjectsSummary($reference, $null)
    } catch {
        Write-LogMessage -Type DEBUG -Message "[$Server] vSAN resync summary for cluster '$($Cluster.Name)' could not be collected: $($_.Exception.Message)"
        return $null
    }
}
function Get-VcfUpgradePrecheckVsanResyncInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper returning each cluster's vSAN resync summary.
        .PARAMETER Server
        The connected vCenter FQDN.
        .OUTPUTS
        [Object[]] ClusterId, ClusterName and Summary records; Summary is $null when unavailable.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanResyncInventory -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $clusters = @(Get-Cluster -Server $Server -ErrorAction Stop)
    return @($clusters | ForEach-Object {
        [PSCustomObject]@{ ClusterId = [String]$_.Id; ClusterName = [String]$_.Name; Summary = Get-VcfUpgradePrecheckVsanResyncSummary -Cluster $_ -Server $Server }
    })
}
function Get-VcfUpgradePrecheckVsanHeadroomFaultDomain {
    <#
        .SYNOPSIS
        Reads fault domains from cluster-scoped host views when PowerCLI's lookup fails.
        .PARAMETER ClusterReference
        Managed object reference for the cluster on the owning vCenter.
        .PARAMETER Server
        The connected vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] Named fault domain and its member hosts.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHeadroomFaultDomain -ClusterReference $reference -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$ClusterReference,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $hostViews = @(Get-View -ViewType HostSystem -SearchRoot $ClusterReference -Property Name,Config.VsanHostConfig -Server $Server -ErrorAction Stop)
    if ($hostViews.Count -eq 0 -or @($hostViews | Where-Object { $null -eq $_.Config.VsanHostConfig }).Count -gt 0) {
        throw [InvalidOperationException]::new('vCenter did not return vSAN configuration for every cluster host.')
    }
    $hostViews | Where-Object { $_.Config.VsanHostConfig.FaultDomainInfo.Name } |
        Group-Object -Property { $_.Config.VsanHostConfig.FaultDomainInfo.Name } | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; VMHost = @($_.Group) }
        }
}
function Get-VcfUpgradePrecheckVsanHeadroomResourcePlan {
    <#
        .SYNOPSIS
        Projects a native full-migration host simulation into rebuild-headroom evidence.
        .PARAMETER ClusterReference
        Managed object reference for the owning cluster.
        .PARAMETER View
        Native resource-check view for the owning vCenter.
        .PARAMETER VMHost
        Host inventory object containing the native vSAN node UUID.
        .OUTPUTS
        [PSCustomObject] Predicted remaining cluster capacity and data movement.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHeadroomResourcePlan -ClusterReference $reference -View $view -VMHost $vmHost
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$ClusterReference,
        [Parameter(Mandatory = $true)] [PSObject]$View,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $uuid = [String]$VMHost.ExtensionData.Config.VsanHostConfig.ClusterInfo.NodeUuid
    if ([String]::IsNullOrWhiteSpace($uuid)) { throw [InvalidOperationException]::new('vCenter did not return a vSAN node UUID for the host.') }
    $result = Invoke-VcfUpgradePrecheckVsanFormatResourceCheck -ClusterReference $ClusterReference -Device $uuid -Operation EnterMaintenanceMode -View $View
    if ($result.Status -notin @('green', 'yellow', 'red')) { throw [InvalidOperationException]::new('Native evacuation simulation did not return a placement status.') }
    $postFree = $null
    if ($result.PostOperationCapacity -gt 0 -and $null -ne $result.PostOperationUsedCapacity -and $result.PostOperationUsedCapacity -ge 0) {
        $postFree = ($result.PostOperationCapacity - $result.PostOperationUsedCapacity) / 1GB
    }
    return [PSCustomObject]@{
        HostName = [String]$VMHost.Name
        HostId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost).HostId
        EvacuationSuccess = ($result.Status -ne 'red' -and @($result.InaccessibleObjects | Where-Object { $_ }).Count -eq 0 -and @($result.NonCompliantObjects | Where-Object { $_ }).Count -eq 0)
        DataToSyncGB = $(if ($null -ne $result.DataToMove) { $result.DataToMove / 1GB })
        PostEvacuationFreeGB = $postFree
        TotalCapacityGB = $(if ($null -ne $result.PostOperationCapacity) { $result.PostOperationCapacity / 1GB })
        ExtraSpaceNeededGB = $(if ($null -ne $result.AdditionalRequiredCapacity) { $result.AdditionalRequiredCapacity / 1GB })
    }
}
function Get-VcfUpgradePrecheckVsanFullMigrationPlanKey {

    <#
        .SYNOPSIS
        Identifies a full-migration plan by vCenter, cluster, and host.
        .DESCRIPTION
        Only stable host and cluster managed object IDs are eligible for reuse.
        .PARAMETER ClusterId
        The raw cluster managed object ID.
        .PARAMETER Server
        Owning vCenter FQDN.
        .PARAMETER VMHost
        The vCenter host inventory object.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanFullMigrationPlanKey -ClusterId 'domain-c9' -Server 'vc.example.com' -VMHost $vmHost
        .NOTES
        Host IDs are scoped to their owning vCenter.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $hostId = [String]$VMHost.Id -creplace '^HostSystem-', ''
    if ($ClusterId -cmatch '^domain-c[0-9]+$' -and $hostId -cmatch '^host-[0-9]+$') {
        return "$Server|$ClusterId|$hostId"
    }
}
function Get-VcfUpgradePrecheckVsanHeadroomInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper collecting rebuild-headroom evidence for each vSAN cluster.
        .DESCRIPTION
        For every vSAN-enabled cluster returns the native configuration, fault domains, one
        full-migration evacuation plan per eligible host, and the resync summary. Falls back to
        native inventory and resource simulations for known PowerCLI lookup errors. Hosts in
        maintenance mode carry their connection state without requesting a plan. An unresolved
        read failure records the reason in Errors.
        .PARAMETER FullMigrationPlanCache
        Optional scalar evidence from Maintenance Readiness in this scan.
        .PARAMETER Server
        The connected vCenter FQDN.
        .OUTPUTS
        [PSCustomObject[]] One record per vSAN-enabled cluster.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHeadroomInventory -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter()] [AllowNull()] [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]$FullMigrationPlanCache,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $reuseWindow = [TimeSpan]::FromMinutes(5)
    $records = foreach ($cluster in @(Get-Cluster -Server $Server -ErrorAction Stop)) {
        if ($cluster.VsanEnabled -isnot [Bool] -or -not $cluster.VsanEnabled) { continue }
        $record = [PSCustomObject]@{ ClusterName = [String]$cluster.Name; Config = $null; FaultDomains = @(); Plans = @(); Summary = $null; Errors = @() }
        $reference = [VMware.Vim.ManagedObjectReference]::new()
        $reference.Type = 'ClusterComputeResource'
        $reference.Value = $cluster.Id -replace '^ClusterComputeResource-', ''
        try { $record.Config = Get-VsanClusterConfiguration -Cluster $cluster -Server $Server -ErrorAction Stop } catch { $record.Errors += "configuration: $($_.Exception.Message)" }
        try {
            $record.FaultDomains = @(Get-VsanFaultDomain -Cluster $cluster -Server $Server -ErrorAction Stop)
        } catch {
            if ($reference.Value -and ($_.FullyQualifiedErrorId -like '*ClusterNotFound*' -or $_.Exception.Message -like '*does not exist or has already been removed*')) {
                try {
                    $record.FaultDomains = @(Get-VcfUpgradePrecheckVsanHeadroomFaultDomain -ClusterReference $reference -Server $Server)
                } catch { $record.Errors += "fault domains: $($_.Exception.Message)" }
            } else { $record.Errors += "fault domains: $($_.Exception.Message)" }
        }
        $resourceView = $null
        $targetName = ''
        try {
            foreach ($vmHost in @(Get-VMHost -Location $cluster -Server $Server -ErrorAction Stop)) {
                $targetName = [String]$vmHost.Name
                if ([String]$vmHost.ConnectionState -eq 'Maintenance') {
                    $record.Plans += [PSCustomObject]@{ HostName = $targetName; HostId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $vmHost).HostId; ConnectionState = 'Maintenance' }
                    continue
                }
                if ([String]$vmHost.ConnectionState -in @('Disconnected', 'NotResponding')) {
                    throw [InvalidOperationException]::new("vCenter reports the host as $($vmHost.ConnectionState).")
                }
                if ($null -eq $resourceView) {
                    if ($null -ne $FullMigrationPlanCache) {
                        $planKey = Get-VcfUpgradePrecheckVsanFullMigrationPlanKey -ClusterId $reference.Value -Server $Server -VMHost $vmHost
                        $entry = $null
                        if ($planKey -and $FullMigrationPlanCache.TryRemove($planKey, [Ref]$entry)) {
                            $age = [DateTime]::UtcNow - $entry.CollectedAt
                            if ($age -ge [TimeSpan]::Zero -and $age -le $reuseWindow) {
                                $targetId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $vmHost).HostId
                                $entry.Plan.HostName = $targetName
                                $entry.Plan.HostId = $targetId
                                $record.Plans += $entry.Plan
                                continue
                            }
                        }
                    }
                    try {
                        $plans = @(Get-VsanEvacuationPlan -Entity $vmHost -EvacuationMode Full -Server $Server -ErrorAction Stop)
                        if ($plans.Count -ne 1) { throw [InvalidOperationException]::new('PowerCLI did not return exactly one full-migration plan.') }
                        $targetId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $vmHost).HostId
                        $record.Plans += $plans[0] | Select-Object @{ n = 'HostName'; e = { $targetName } }, @{ n = 'HostId'; e = { $targetId } }, EvacuationSuccess, DataToSyncGB, FreeCapacityGB, TotalCapacityGB, ExtraSpaceNeededGB
                        continue
                    } catch {
                        if (-not $reference.Value -or ($_.Exception.GetBaseException() -isnot [NullReferenceException] -and $_.Exception.Message -notlike '*Object reference not set to an instance of an object*')) { throw }
                        $views = @(Get-VsanView -Id 'VsanResourceCheckSystem-vsan-cluster-resource-check-system' -Server $Server -ErrorAction Stop)
                        if ($views.Count -ne 1) { throw [InvalidOperationException]::new('Native resource-check view is missing or ambiguous.') }
                        $resourceView = $views[0]
                    }
                }
                $record.Plans += Get-VcfUpgradePrecheckVsanHeadroomResourcePlan -ClusterReference $reference -View $resourceView -VMHost $vmHost
            }
        } catch {
            $scope = if ($targetName) { "host '$targetName': " } else { '' }
            $record.Errors += "evacuation plans: $scope$($_.Exception.Message)"
        }
        $record.Summary = Get-VcfUpgradePrecheckVsanResyncSummary -Cluster $cluster -Server $Server
        $record
    }
    return @($records)
}
function Get-VcfUpgradePrecheckVDSwitchInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VDSwitch (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-VDSwitch -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVDSwitchPortGroupInventory {
    <#
        .SYNOPSIS
        Retrieves distributed port groups in bounded switch batches.
        .DESCRIPTION
        Associates each port group with its exact owning switch on the specified vCenter.
        Rejects missing or duplicate identities and ownership outside the requested batch.
        .PARAMETER BatchSize
        Maximum switches per sequential query. Defaults to 32; use 1 for individual queries.
        .PARAMETER Server
        Owning vCenter FQDN.
        .PARAMETER VDSwitch
        Distributed switches from the owning vCenter; an empty collection performs no query.
        .OUTPUTS
        [PSCustomObject[]] Switch and PortGroup pairs for internal inventory consumers.
        .EXAMPLE
        Get-VcfUpgradePrecheckVDSwitchPortGroupInventory -Server 'vc.example.com' -VDSwitch $switches
        .NOTES
        Queries run sequentially and stop on the first failure. Batch size limits switch input,
        not returned port-group count or PowerCLI internal requests. Live load limits are unmeasured.
        SDK objects remain internal and must be projected to scalar report evidence by callers.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$BatchSize = 32,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [ValidateNotNull()] [Object[]]$VDSwitch
    )

    $owners = @{}
    foreach ($switch in $VDSwitch) {
        $identity = [String]$switch.ExtensionData.MoRef.Value
        if ([String]::IsNullOrWhiteSpace($identity) -or $owners.ContainsKey($identity)) {
            throw [FormatException]::new('Distributed switch identity is missing or duplicated.')
        }
        $owners[$identity] = $switch
    }
    $seenGroups = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    for ($offset = 0; $offset -lt $VDSwitch.Count; $offset += $BatchSize) {
        $last = [Math]::Min($offset + $BatchSize - 1, $VDSwitch.Count - 1)
        $batch = @($VDSwitch[$offset..$last])
        $batchOwners = @($batch | ForEach-Object { [String]$_.ExtensionData.MoRef.Value })
        foreach ($group in @(Get-VDPortgroup -VDSwitch $batch -Server $Server -ErrorAction Stop -WarningAction SilentlyContinue)) {
            $key = [String]$group.ExtensionData.Key
            $owner = [String]$group.ExtensionData.Config.DistributedVirtualSwitch.Value
            if ([String]::IsNullOrWhiteSpace($key) -or $owner -cnotin $batchOwners -or -not $seenGroups.Add("$owner/$key")) {
                throw [FormatException]::new('Distributed port-group ownership is missing, duplicated or inconsistent.')
            }
            [PSCustomObject]@{ Switch = $owners[$owner]; PortGroup = $group }
        }
    }
}
function Get-VcfUpgradePrecheckDatastoreInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Datastore (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Get-Datastore -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckDrsRule {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Cluster | Get-DrsRule (see file header for why this wrapper exists).

        .DESCRIPTION
        Explicitly requests all three DRS rule types (VMAffinity, VMAntiAffinity, VMHostAffinity).
        Get-DrsRule without -Type or -VMHost only returns VMAffinity/VMAntiAffinity (VM/VM) rules
        - VM/Host affinity rules are silently excluded, which previously made a cluster with only
        VM/Host rules configured (a common VCF pattern for pinning management VMs to specific
        hosts) report as having no DRS rules at all.

        Supplied owning clusters are reused without repeating inventory discovery.

        .PARAMETER Cluster
        Optional clusters already collected from Server. An explicit empty collection returns no rules.

        .PARAMETER Server
        The connected vCenter FQDN.

        .EXAMPLE
        Get-VcfUpgradePrecheckDrsRule -Server 'vc.example.com' -Cluster $clusters

        .NOTES
        Reads rules only; never changes DRS configuration or rule state.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    if (-not $PSBoundParameters.ContainsKey('Cluster')) { $Cluster = @(Get-VcfUpgradePrecheckClusterInventory -Server $Server) }
    if ($Cluster.Count -eq 0) { return @() }
    return $Cluster | Get-DrsRule -Type VMAffinity, VMAntiAffinity, VMHostAffinity -ErrorAction Stop
}
function Get-VcfUpgradePrecheckClusterEnablementSoftware {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetClusterEnablementSoftware (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Cluster
        The cluster's raw MoRef value (e.g. 'domain-c9') - not the PowerCLI-formatted Id string.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Cluster
    )
    return Invoke-GetClusterEnablementSoftware -Server $Server -Cluster $Cluster -ErrorAction Stop
}
function Get-VcfUpgradePrecheckClusterVMHostInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-VMHost -Location $Cluster (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Cluster
        The cluster object (as returned by Get-VcfUpgradePrecheckClusterInventory) to scope hosts to.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$Cluster
    )
    return Get-VMHost -Location $Cluster -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckClusterDatastoreInventory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Get-Datastore -VMHost $VMHost (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed live (2026-07-16, real lab) that Get-Datastore -Location does NOT accept a
        Cluster object: "The Location parameter accepts only Datacenter, Folder and
        DatastoreCluster objects. You specified 'ClusterImpl'." - an assumption that had never
        actually been live-tested until this check ran against a real environment. Datastores
        associated with a cluster are resolved via the cluster's own hosts (-VMHost) instead,
        which still correctly handles a datastore shared across multiple clusters - each
        cluster's own -VMHost query returns it independently, matching this check's documented
        intent (a shared datastore is evaluated against every cluster it belongs to).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER VMHost
        The cluster's ESXi hosts (as returned by Get-VcfUpgradePrecheckClusterVMHostInventory) to scope
        datastores to.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject[]]$VMHost
    )
    return Get-Datastore -Server $Server -VMHost $VMHost -ErrorAction Stop
}
function Get-VcfUpgradePrecheckSupervisorClusterSoftware {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListNamespaceManagementSoftwareClusters (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/vcenter/namespace-management/software/clusters'
        (VMware.Sdk.vSphere) - replaces an earlier hand-rolled REST call to the same endpoint.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-ListNamespaceManagementSoftwareClusters -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceHealth {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around the six Invoke-GetHealth* cmdlets (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/health/<item>' (VMware.Sdk.vSphere).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Item
        Which health item to query: System, Mem, Storage, Swap, SoftwarePackages, or Applmgmt.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateSet('System', 'Mem', 'Storage', 'Swap', 'SoftwarePackages', 'Applmgmt')] [String]$Item
    )
    switch ($Item) {
        'System'           { return Invoke-GetHealthSystem -Server $Server -ErrorAction Stop }
        'Mem'              { return Invoke-GetHealthMem -Server $Server -ErrorAction Stop }
        'Storage'          { return Invoke-GetHealthStorage -Server $Server -ErrorAction Stop }
        'Swap'             { return Invoke-GetHealthSwap -Server $Server -ErrorAction Stop }
        'SoftwarePackages' { return Invoke-GetHealthSoftwarePackages -Server $Server -ErrorAction Stop }
        'Applmgmt'         { return Invoke-GetHealthApplmgmt -Server $Server -ErrorAction Stop }
    }
}
function Get-VcfUpgradePrecheckApplianceHealthMessage {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetItemHealthMessages (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/health/item/messages/<item>' (VMware.Sdk.vSphere).
        Returns the VAMI health item's ApplianceNotification list - the same "Appliance is running
        low on memory. Add more memory to the machine." text VAMI's UI shows for a non-green health
        item - which the plain /appliance/health/<item> traffic-light endpoints do not carry.

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER Item
        Which health item to query: System, Mem, Storage, Swap, SoftwarePackages, or Applmgmt.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateSet('System', 'Mem', 'Storage', 'Swap', 'SoftwarePackages', 'Applmgmt')] [String]$Item
    )
    $apiItemId = switch ($Item) {
        'SoftwarePackages' { 'software-packages' }
        default            { $Item.ToLowerInvariant() }
    }
    return Invoke-GetItemHealthMessages -Server $Server -Item $apiItemId -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceUptime {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetSystemUptime (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetSystemUptime -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceBackupJobDetail {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListBackupJobDetails (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/recovery/backup/job/details' (VMware.Sdk.vSphere).
        Returns a Dictionary<String, ApplianceRecoveryBackupJobDetailsInfo> keyed by backup job id,
        covering current and historical jobs, with typed StartTime/EndTime/Status/Type values.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-ListBackupJobDetails -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceNetworkingProxy {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListNetworkingProxy (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/networking/proxy' (VMware.Sdk.vSphere).
        Returns a Dictionary<String, ApplianceNetworkingProxyConfig> keyed by protocol, with
        typed Enabled (bool)/Port/Username values rather than raw string values.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-ListNetworkingProxy -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVCenterService {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetServices (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/vcenter/services' (VMware.Sdk.vSphere) - replaces
        an earlier hand-rolled REST call to the same endpoint. Returns a
        Dictionary<String, VcenterServicesServiceInfo> keyed by service id, with typed State/Health.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetServices -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceSystemStorage {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListSystemStorage (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/system/storage' (VMware.Sdk.vSphere).
        Returns partition/disk mappings only, without usage numbers—see
        Get-VcfUpgradePrecheckApplianceStorageUsage for usage metrics.

        .PARAMETER Server
        The connected vCenter FQDN.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-ListSystemStorage -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckApplianceStorageUsage {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetMonitoringQuery (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-vSphereOperation -Path '/appliance/monitoring/query' (VMware.Sdk.vSphere).
        Queries monitored item names in a single 1-hour MAX request.

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER ItemName
        The monitored item names to query, e.g. 'storage.totalsize.filesystem.root'.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$ItemName
    )
    $spec = Initialize-VcfUpgradePrecheckMonitoringItemDataRequest
    return Invoke-GetMonitoringQuery -Server $Server -Item $spec -Names @($ItemName) -ErrorAction Stop
}
function Initialize-VcfUpgradePrecheckMonitoringItemDataRequest {
    <#
        .SYNOPSIS
        Builds an ApplianceMonitoringMonitoredItemDataRequest for a 1-hour MAX-function lookback.

        .DESCRIPTION
        Thin wrapper around Initialize-ApplianceMonitoringMonitoredItemDataRequest so the request
        shape lives in one place.
    #>
    [CmdletBinding()]
    Param ()
    return Initialize-ApplianceMonitoringMonitoredItemDataRequest -Function 'MAX' -Interval 'MINUTES30' `
        -StartTime ([DateTime]::UtcNow.AddHours(-1)) -EndTime ([DateTime]::UtcNow)
}
function Get-VcfUpgradePrecheckSupervisorNamespace {
    <#
        .SYNOPSIS
        Reads namespace inventory using cluster or Supervisor identity.

        .DESCRIPTION
        Uses the installed SDK for GET /vcenter/namespaces/instances or its /v2 variant.
        The v2 response identifies the hosting Supervisor and does not assume one cluster.
        Neither namespace summary establishes workload Kubernetes cluster health or version.

        .PARAMETER Server
        The connected vCenter FQDN.
        .PARAMETER SupervisorTopology
        Uses the Supervisor-aware list API introduced in vSphere 8.0.0.1.
        .OUTPUTS
        [PSObject[]] Namespace summary records.
    #>
    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [Switch]$SupervisorTopology
    )

    if ($SupervisorTopology) {
        return Invoke-GetNamespacesInstancesV2 -Server $Server -ErrorAction Stop
    }
    return Invoke-ListNamespacesInstances -Server $Server -ErrorAction Stop
}

#endregion InventoryHelpers
