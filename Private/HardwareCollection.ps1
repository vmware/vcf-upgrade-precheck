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
#region Hardware collection
function Get-VcfUpgradePrecheckHardwareCollectionSetting {
    <#
        .SYNOPSIS
        Resolves and freezes hardware collection controls for one scan context.
        .DESCRIPTION
        Validates persisted settings independently of the web server. Invalid individual values
        use conservative defaults. Settings are read once per context, before host workers start.
        .PARAMETER Context
        Scan context owning the shared hardware cache.
        .OUTPUTS
        [PSCustomObject] Mode, BatchSize and MaxProcesses.
        .EXAMPLE
        $setting = Get-VcfUpgradePrecheckHardwareCollectionSetting -Context $context
        .NOTES
        Adds HardwareCollectionSettings to the supplied context when first called.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Context)

    if ($Context.PSObject.Properties['HardwareCollectionSettings']) { return $Context.HardwareCollectionSettings }
    $raw = $null
    if ($env:VCF_UPGRADE_PRECHECK_HARDWARE_SETTINGS_JSON) {
        $raw = $env:VCF_UPGRADE_PRECHECK_HARDWARE_SETTINGS_JSON | ConvertFrom-Json -Depth 5 -ErrorAction Stop
    } elseif ($env:VcfUpgradePrecheckBaseDirectory) {
        $path = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Config/settings.json'
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            try { $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop }
            catch { Write-LogMessage -Type WARNING -Message 'Hardware collection settings could not be read; conservative defaults apply.' }
        }
    }
    $mode = 'Automatic'
    $batchSize = 16
    $maxProcesses = 4
    if ($raw.HardwareCollectionMode -cin @('Automatic', 'Isolated', 'InProcess')) { $mode = [String]$raw.HardwareCollectionMode }
    if ($raw.HardwareCollectionBatchSize -is [Long] -and $raw.HardwareCollectionBatchSize -ge 1 -and $raw.HardwareCollectionBatchSize -le 64) { $batchSize = [Int]$raw.HardwareCollectionBatchSize }
    if ($raw.HardwareCollectionMaxProcesses -is [Long] -and $raw.HardwareCollectionMaxProcesses -ge 1 -and $raw.HardwareCollectionMaxProcesses -le 8) { $maxProcesses = [Int]$raw.HardwareCollectionMaxProcesses }
    $setting = [PSCustomObject]@{ Mode = $mode; BatchSize = $batchSize; MaxProcesses = $maxProcesses }
    $Context | Add-Member -NotePropertyName HardwareCollectionSettings -NotePropertyValue $setting
    return $setting
}
function New-VcfUpgradePrecheckHardwareCollectionError {
    <#
        .SYNOPSIS
        Creates explicit unavailable hardware evidence without claiming devices are absent.
        .DESCRIPTION
        Consumers must check CollectionError before evaluating the empty device arrays.
        .PARAMETER Message
        Bounded collection failure description, without credentials.
        .OUTPUTS
        [PSCustomObject] Failed hardware cache entry.
        .EXAMPLE
        $detail = New-VcfUpgradePrecheckHardwareCollectionError -Message 'Collector process exited unexpectedly.'
        .NOTES
        Empty arrays are transport placeholders and never establish compatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [String]$Message)

    return [PSCustomObject]@{ CollectionError = $Message; NetworkAdapters = @(); StorageAdapters = @(); Drives = @() }
}
function Write-VcfUpgradePrecheckHardwareWorkerRecord {
    <#
        .SYNOPSIS
        Writes one framed hardware collector record to its private stdout pipe.
        .DESCRIPTION
        JSON escaping prevents host data from creating protocol boundaries. Never include credentials.
        .PARAMETER Record
        Plain transport record containing scalar identity and projected hardware evidence.
        .EXAMPLE
        Write-VcfUpgradePrecheckHardwareWorkerRecord -Record @{ Kind = 'HostStart'; HostId = 'HostSystem-host-1' }
        .NOTES
        Console output is intentional process IPC rather than user diagnostic output.
    #>

    [CmdletBinding()]
    Param ([Parameter(Mandatory = $true)] [Hashtable]$Record)

    $Record.Version = 1
    [Console]::Out.WriteLine("VCF_HW $($Record | ConvertTo-Json -Depth 16 -Compress)")
    [Console]::Out.Flush()
}
function Invoke-VcfUpgradePrecheckHardwareBatchWorker {
    <#
        .SYNOPSIS
        Collects one bounded host batch inside a disposable PowerShell process.
        .DESCRIPTION
        Opens its own vCenter session and bulk-loads the requested host IDs. Each host returns
        one plain result. Systemic connection/inventory failures abort further requests.
        .PARAMETER Request
        In-memory request containing the credential, host IDs, logging state and TLS policy.
        .OUTPUTS
        [Int] Process completion code; evidence uses framed stdout records.
        .EXAMPLE
        $exitCode = Invoke-VcfUpgradePrecheckHardwareBatchWorker -Request $request
        .NOTES
        Logging script variables attach child diagnostics to the owning scan's engine log.
        Per-host payloads are released after transport; only the parent owns durable inventory.
        Section selects Platform, full Devices, reduced IoDevices, Boot, or vSAN usage; omitted sections retain the device protocol.
    #>

    [CmdletBinding()]
    [OutputType([Int])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Request)

    $Script:VcfUpgradePrecheckLogFilePath = [String]$Request.LogFilePath
    $Script:VcfUpgradePrecheckLogLevel = [String]$Request.LogLevel
    $Script:VcfUpgradePrecheckCurrentCheckId = [String]$Request.CheckId
    $connection = $null
    $phase = 'connect'
    try {
        $certificateAction = 'Fail'
        if ($Request.AllowInsecureTls) { $certificateAction = 'Ignore' }
        $null = Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction $certificateAction -Confirm:$false
        if ($null -ne $Request.WebOperationTimeoutSeconds) {
            $null = Set-PowerCLIConfiguration -Scope Session -WebOperationTimeoutSeconds $Request.WebOperationTimeoutSeconds -Confirm:$false
        }
        $connection = Connect-VcfUpgradePrecheckVIServerWithRetry -Fqdn $Request.VCenterFqdn -Credential $Request.Credential
        $phase = 'inventory'
        $ids = @($Request.Hosts | ForEach-Object { [String]$_.Id })
        $hostsById = @{}
        foreach ($hostEntry in @(Get-VMHost -Server $connection -Id $ids -ErrorAction Stop)) {
            $id = [String]$hostEntry.Id
            if ($hostsById.ContainsKey($id)) { $hostsById[$id] = $null }
            else { $hostsById[$id] = $hostEntry }
        }
        $context = New-VcfUpgradePrecheckContext
        $section = 'Devices'
        if ($Request.Section) { $section = [String]$Request.Section }
        if ($section -cnotin @('Platform', 'Devices', 'IoDevices', 'Boot', 'VsanUsage')) { throw [IO.InvalidDataException]::new('Unsupported hardware collector section.') }
        foreach ($requestedHost in $Request.Hosts) {
            Write-VcfUpgradePrecheckHardwareWorkerRecord -Record @{ Kind = 'HostStart'; HostId = $requestedHost.Id }
            $phase = 'host'
            try {
                if (-not $hostsById.ContainsKey([String]$requestedHost.Id)) { throw [IO.InvalidDataException]::new('The requested host was not returned by vCenter.') }
                $hostEntry = $hostsById[[String]$requestedHost.Id]
                if ($null -eq $hostEntry) { throw [IO.InvalidDataException]::new('vCenter returned multiple records for the requested host ID.') }
                $detail = switch ($section) {
                    'Devices' { Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $context -VMHost $hostEntry -MemoryOnly }
                    'IoDevices' { Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $context -VMHost $hostEntry -MemoryOnly -IoOnly }
                    'Platform' { Get-VcfUpgradePrecheckHostPlatformInventory -Context $context -VMHost $hostEntry }
                    'Boot' { Get-VcfUpgradePrecheckEsxBootStorageEvidence -VMHost $hostEntry -CollectOnly }
                    'VsanUsage' { Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $context -VMHost $hostEntry -CollectOnly }
                }
                if ($section -ne 'Devices') { $detail = ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section $section -Evidence $detail }
                $response = @{ Kind = 'HostResult'; HostId = $requestedHost.Id; Detail = $detail }
                if ($section -eq 'Devices' -and $Request.IncludeVsanUsage) {
                    try { $response.VsanUsage = Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $context -VMHost $hostEntry -CollectOnly }
                    catch [OutOfMemoryException] { throw }
                    catch {
                        $response.VsanUsageError = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
                        $response.VsanUsageUnavailable = Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_
                    }
                }
                Write-VcfUpgradePrecheckHardwareWorkerRecord -Record $response
                $response = $null
                $cacheKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section $section -Server $Request.VCenterFqdn -VMHost $hostEntry
                if ($cacheKey) { $null = $context.EsxHostHardwareDetailCache.TryRemove($cacheKey, [Ref]$null) }
                $detail = $null
            } catch {
                $baseException = $_.Exception.GetBaseException()
                if ($baseException -is [OutOfMemoryException]) { return 5 }
                if ($baseException -is [TimeoutException]) { return 4 }
                $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
                if ($message.Length -gt 4000) { $message = $message.Substring(0, 4000) }
                $response = @{ Kind = 'HostResult'; HostId = $requestedHost.Id; Error = $message }
                if ($section -eq 'VsanUsage') { $response.VsanUsageUnavailable = Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_ }
                Write-VcfUpgradePrecheckHardwareWorkerRecord -Record $response
            }
        }
        return 0
    } catch {
        $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        Write-VcfUpgradePrecheckHardwareWorkerRecord -Record @{ Kind = 'BatchError'; Phase = $phase; Error = $message.Substring(0, [Math]::Min(4000, $message.Length)) }
        return 2
    } finally {
        if ($null -ne $connection) {
            try { Disconnect-VIServer -Server $connection -Confirm:$false -ErrorAction Stop } catch { Write-LogMessage -Type DEBUG -Message 'Hardware collector session cleanup failed.' }
        }
    }
}
function Initialize-VcfUpgradePrecheckHostHardwareCache {
    <#
        .SYNOPSIS
        Prefetches uncached hardware through bounded disposable collector processes.
        .DESCRIPTION
        Supervised Automatic scans bulk-read platform properties and admit disposable collectors
        in fixed-size batches for device, boot and vSAN usage sections. Standalone Automatic device scans isolate at 64 hosts. InProcess retains
        shared host workers. Failed batches retry missing hosts individually once.
        .PARAMETER Context
        Scan context owning the shared data-only cache.
        .PARAMETER MaxConcurrentHosts
        Existing host concurrency ceiling, also limiting collector process concurrency.
        .PARAMETER IoEsxVersion
        Optional IO target used to preserve the existing uncertified-server exclusion before collection.
        .PARAMETER VCenterFqdn
        Already connected vCenter owning these hosts.
        .PARAMETER VMHost
        Scoped host inventory, including each host's stable PowerCLI ID.
        .PARAMETER Section
        Evidence capability collected before assessment; unrelated sections are never requested.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckHostHardwareCache -Context $context -VCenterFqdn $fqdn -VMHost $hosts -MaxConcurrentHosts 10
        .NOTES
        Batch size and process concurrency are independent controls. No SDK object crosses IPC.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$IoEsxVersion = '',
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [ValidateSet('Platform','Devices','IoDevices','Boot','VsanUsage')] [String]$Section = 'Devices',
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    if ($VMHost.Count -eq 0) { return }
    if ($Context.HardwareCollectorCleanupFailure) { throw [InvalidOperationException]::new([String]$Context.HardwareCollectorCleanupFailure) }
    Assert-VcfUpgradePrecheckNoMemoryPressure
    $MaxConcurrentHosts = Get-VcfUpgradePrecheckEmergencyHostLimit -Requested $MaxConcurrentHosts
    $setting = Get-VcfUpgradePrecheckHardwareCollectionSetting -Context $Context
    if ($setting.Mode -eq 'InProcess') { return }
    $supervised = -not [String]::IsNullOrEmpty($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN)
    if ($Section -notin @('Devices','IoDevices') -and -not $supervised) { return }
    $pending = [Collections.Generic.List[Object]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $hostById = @{}
    foreach ($hostEntry in $VMHost) {
        $id = [String]$hostEntry.Id
        if (-not $id) { continue }
        if ($hostById.ContainsKey($id)) {
            if ([Object]::ReferenceEquals($hostById[$id], $hostEntry)) { continue }
            throw [IO.InvalidDataException]::new("Hardware collection received different inventory records for vCenter host ID '$id'.")
        }
        $hostById[$id] = $hostEntry
    }
    $reused = 0
    $unidentified = 0
    foreach ($hostEntry in $VMHost) {
        $unavailableReason = $null
        if ($Section -ne 'Platform') { $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $VCenterFqdn -VMHost $hostEntry }
        if ($unavailableReason) { continue }
        $key = Get-VcfUpgradePrecheckHardwareCacheKey -Section $Section -Server $VCenterFqdn -VMHost $hostEntry
        if (-not $key -or [String]::IsNullOrWhiteSpace([String]$hostEntry.Id)) { $unidentified++; continue }
        if ($Context.EsxHostHardwareDetailCache.ContainsKey($key)) {
            if ($Context.EsxHostHardwareDetailCache[$key].HardwareInventoryCommitted) { $reused++ }
            continue
        }
        if ($seen.Add($key)) {
            if ($Section -eq 'IoDevices') {
                $fullKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section Devices -Server $VCenterFqdn -VMHost $hostEntry
                $fullInventory = Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $hostEntry -Section Devices -ReadOnly
                if ($null -ne $fullInventory) { $reused++; $fullInventory=$null; continue }
                if ($Context.EsxHostHardwareDetailCache.ContainsKey($fullKey)) {
                    if ($Context.EsxHostHardwareDetailCache[$fullKey].HardwareInventoryCommitted) { throw [IO.InvalidDataException]::new('Committed hardware inventory is missing its durable record.') }
                    $reused++; continue
                }
            }
            $inventory = Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $hostEntry -Section $Section -ReadOnly
            if ($null -ne $inventory) { $reused++; $inventory=$null; continue }
            $pending.Add([PSCustomObject]@{
                Id=[String]$hostEntry.Id; Name=[String]$hostEntry.Name; CacheKey=$key
                Version=[String]$hostEntry.Version; Build=[String]$hostEntry.Build; Uid=[String]$hostEntry.Uid; VCenterFqdn=$VCenterFqdn
            })
        }
    }
    Write-LogMessage -Type INFO -Message "Hardware inventory [$VCenterFqdn/$Section]: reused=$reused; pending=$($pending.Count)."
    $remainingCount = $pending.Count + $unidentified
    if ($remainingCount -eq 0) { return }
    if ($supervised -and $setting.Mode -eq 'Automatic' -and $Section -eq 'Platform') {
        if ($unidentified -gt 0) { throw [IO.InvalidDataException]::new('Hardware collection requires a stable ID for every host.') }
        Initialize-VcfUpgradePrecheckHostPlatformInventory -Context $Context -HostEntry $pending.ToArray() -VCenterFqdn $VCenterFqdn
        return
    }
    if ($setting.Mode -eq 'Automatic' -and -not $supervised -and ($Context.EsxHostHardwareDetailCache.Count + $remainingCount) -lt 64) { return }
    if ($unidentified -gt 0) { throw [IO.InvalidDataException]::new('Isolated hardware collection requires a stable ID for every host.') }
    if ($IoEsxVersion) {
        for ($index = $pending.Count - 1; $index -ge 0; $index--) {
            $hardware = (Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $hostById[$pending[$index].Id]).Hardware
            $compatibility = Resolve-VcfUpgradePrecheckEsxServerCompatibility -Vendor $hardware.Vendor -Model $hardware.Model -EsxVersion $IoEsxVersion
            if ($compatibility.Status -eq 'NotCertified') { $pending.RemoveAt($index) }
        }
        if ($pending.Count -eq 0) { return }
    }
    if ($supervised -and $setting.Mode -eq 'Automatic' -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
        $activeHosts = @($pending | ForEach-Object { $hostById[[String]$_.Id] })
        $parameters = @{ Context=$Context; Section=$Section; VCenterFqdn=$VCenterFqdn; IncludeVsanUsage=($Section -eq 'Devices' -and 'vsan_hcl_compliance' -in @($Context.HardwareCheckIds)) }
        Write-LogMessage -Type INFO -Message "Domain hardware collection [$VCenterFqdn/$Section]: hosts=$($pending.Count), parallelism=$MaxConcurrentHosts."
        $null = Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $VCenterFqdn -WorkItem $activeHosts -CommandName Get-VcfUpgradePrecheckHostHardwareSection `
            -CommandParameters $parameters -WorkItemParameterName VMHost -MaxConcurrentHosts $MaxConcurrentHosts
        return
    }
    if ('VcfUpgradePrecheck.Runtime.TimeoutCleanup' -as [Type]) { [VcfUpgradePrecheck.Runtime.TimeoutCleanup]::ThrowIfPending() }
    $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $VCenterFqdn
    $request = [PSCustomObject]@{
        ModulePath = Get-VcfUpgradePrecheckModuleManifestPath; VCenterFqdn = $VCenterFqdn; Credential = $credential
        CoreModulePath = [String](Get-Module -Name VMware.VimAutomation.Core | Select-Object -First 1).Path
        WebOperationTimeoutSeconds = (Get-PowerCLIConfiguration -Scope Session).WebOperationTimeoutSeconds
        AllowInsecureTls = [Bool]$Context.AllowInsecureTls; LogFilePath = $Script:VcfUpgradePrecheckLogFilePath
        LogLevel = $Script:VcfUpgradePrecheckLogLevel; CheckId = $Script:VcfUpgradePrecheckCurrentCheckId; Section = $Section
        IncludeVsanUsage = $Section -eq 'Devices' -and 'vsan_hcl_compliance' -in @($Context.HardwareCheckIds)
    }
    $limit = [Math]::Min($MaxConcurrentHosts, $setting.MaxProcesses)
    $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $Context -VCenterFqdn $VCenterFqdn
    $checkpointDirectory = ''
    if ($scope) { $checkpointDirectory = $scope.Directory }
    $null = Initialize-VcfUpgradePrecheckMemoryPressureState -CheckpointDirectory $checkpointDirectory -Workers $limit
    Write-LogMessage -Type INFO -Message "Dedicated hardware collection [$VCenterFqdn/$Section]: hosts=$($pending.Count), batch=$($setting.BatchSize), processLimit=$limit."
    Invoke-VcfUpgradePrecheckHardwareProcessPool -Context $Context -HostEntry $pending.ToArray() -Request $request -BatchSize $setting.BatchSize -MaxProcesses $limit
}
#endregion
function Get-VcfUpgradePrecheckHostHardwareSection {
    <#
        .SYNOPSIS
        Collects and commits one host section inside the owning domain's worker pool.
        .DESCRIPTION
        SDK objects stay inside the active worker. Only plain evidence reaches durable inventory,
        and the dispatcher receives a small completion marker rather than hardware payloads.
        .PARAMETER Context
        Domain context owning durable inventory and shared plain lookup caches.
        .PARAMETER IncludeVsanUsage
        Collects usage alongside full devices when HCL is selected, before reference feeds load.
        .PARAMETER Section
        Required evidence capability; unrelated device sections are not collected.
        .PARAMETER VCenterFqdn
        Owning vCenter for the worker's live SDK handle.
        .PARAMETER VMHost
        Original host identity used to validate the fresh handle and inventory record.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostHardwareSection -Context $context -VMHost $hostEntry -Section Devices -VCenterFqdn $fqdn
        .OUTPUTS
        [PSCustomObject] HostName and the committed section identity.
        .NOTES
        A fresh per-host handle prevents lazy SDK hydration from attaching device graphs to
        the domain's long-lived inventory snapshot. Bulk hydration would retain inactive hosts.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [Switch]$IncludeVsanUsage,
        [Parameter(Mandatory)] [ValidateSet('Platform','Devices','IoDevices','Boot','VsanUsage')] [String]$Section,
        [Parameter(Mandatory)] [String]$VCenterFqdn,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    $hosts = @(Get-VMHost -Id $VMHost.Id -Server $VCenterFqdn -ErrorAction Stop)
    if ($hosts.Count -ne 1 -or $hosts[0].Id -cne $VMHost.Id -or $hosts[0].Name -ine $VMHost.Name -or
        [String]$hosts[0].Version -cne [String]$VMHost.Version -or [String]$hosts[0].Build -cne [String]$VMHost.Build) {
        throw [IO.InvalidDataException]::new("Host identity changed during collection for '$($VMHost.Name)'.")
    }
    $activeHost = $hosts[0]
    $null = switch ($Section) {
        Devices { Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $Context -VMHost $activeHost }
        IoDevices { Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $Context -VMHost $activeHost -IoOnly }
        Platform { Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $activeHost }
        Boot {
            Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $activeHost -Section Boot -Collect {
                Param ($ScanContext, $HostEntry)
                Get-VcfUpgradePrecheckEsxBootStorageEvidence -VMHost $HostEntry -CollectOnly
            }
        }
    }
    if ($IncludeVsanUsage -or $Section -eq 'VsanUsage') {
        try { $null = Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $Context -VMHost $activeHost }
        catch {
            if (-not (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) { throw }
            $usageKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section VsanUsage -Server $VCenterFqdn -VMHost $VMHost
            $failure = New-VcfUpgradePrecheckHardwareCollectionError -Message (Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message)
            $failure | Add-Member -NotePropertyName RemoteEvidenceUnavailable -NotePropertyValue $true
            $Context.EsxHostHardwareDetailCache[$usageKey] = $failure
            if ($Section -eq 'VsanUsage') { return [PSCustomObject]@{HostName=[String]$VMHost.Name;Section=$Section} }
        }
    }
    $key = Get-VcfUpgradePrecheckHardwareCacheKey -Section $Section -Server $VCenterFqdn -VMHost $VMHost
    if ($key) { $Context.EsxHostHardwareDetailCache[$key] = [PSCustomObject]@{HardwareInventoryCommitted=$true} }
    return [PSCustomObject]@{HostName=[String]$VMHost.Name;Section=$Section}
}
