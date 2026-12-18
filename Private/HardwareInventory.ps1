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
#region Run-scoped hardware inventory
function Get-VcfUpgradePrecheckHardwareCacheKey {
    <#
        .SYNOPSIS
        Identifies hardware evidence by host inventory identity and collection section.
        .PARAMETER Section
        Hardware evidence section.
        .PARAMETER Server
        Owning vCenter endpoint when the host UID lacks it.
        .PARAMETER VMHost
        Host inventory or worker identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckHardwareCacheKey -Section Devices -VMHost $vmHost
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [ValidateSet('Boot','Devices','IoDevices','Platform','VsanUsage')] [String]$Section,
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    $owner = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost
    if (-not $owner) { $owner = $Server }
    $identity = Get-VcfUpgradePrecheckHostInventoryKey -Server $owner -VMHost $VMHost
    if (-not $identity) { return '' }
    return "$($identity.ToLowerInvariant())|$Section"
}
function Get-VcfUpgradePrecheckHardwareInventoryScope {
    <#
        .SYNOPSIS
        Opens a private inventory scope shared by a supervised run's hardware consumers.
        .DESCRIPTION
        Separates managers and vCenters while surviving check and process boundaries.
        Directory setup occurs once per owning context and endpoint.
        .PARAMETER Context
        Owning scan context; direct calls without supervision retain their existing behavior.
        .PARAMETER VCenterFqdn
        Owning vCenter identity obtained from the host inventory.
        .OUTPUTS
        [PSCustomObject] Scope identity, directory and bounded synchronization gates, or null.
        .EXAMPLE
        $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $context -VCenterFqdn 'vc.example.com'
        .NOTES
        The supervisor removes the enclosing host-evidence tree after final publication.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$VCenterFqdn
    )

    if (-not $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -or -not $env:VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT -or $null -eq $Context.HardwareInventoryScopes) { return $null }
    if ([String]::IsNullOrWhiteSpace($VCenterFqdn)) { throw [IO.InvalidDataException]::new('Hardware inventory requires an owning vCenter identity.') }
    $identity = @('hardware-inventory-v1', $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN, [String]$Context.SddcManagerFqdn, $VCenterFqdn.ToLowerInvariant()) | ConvertTo-Json -Compress
    $key = "$env:VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT|$identity"
    $scopes = $Context.HardwareInventoryScopes
    [Threading.Monitor]::Enter($scopes)
    try {
        if ($scopes.ContainsKey($key)) { return $scopes[$key] }
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
        $root = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $env:VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT -Force
        $directory = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path (Join-Path $root.FullName "inventory-$hash") -Force
        $gates = @(1..64 | ForEach-Object { [Object]::new() })
        $scope = [PSCustomObject]@{ Identity=$identity; Directory=$directory.FullName; Gates=$gates }
        $scopes[$key] = $scope
        return $scope
    } finally { [Threading.Monitor]::Exit($scopes) }
}
function ConvertTo-VcfUpgradePrecheckHardwareInventorySection {
    <#
        .SYNOPSIS
        Projects hardware evidence to a fixed scalar-only JSON contract.
        .DESCRIPTION
        Preserves unknown values and independent boot partition errors without serializing SDK objects.
        .PARAMETER Section
        Platform, full Devices, reduced IoDevices, Boot, or vSAN usage evidence.
        .PARAMETER Evidence
        Collected facts; compatibility verdicts and credentials are excluded.
        .PARAMETER ValidateRecord
        Requires every projected property when reading the persisted contract.
        .OUTPUTS
        [PSCustomObject] Normalized evidence with explicit collection arrays.
        .EXAMPLE
        $plain = ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section Devices -Evidence $devices
        .NOTES
        Missing top-level sections are corruption, not empty successful inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [ValidateSet('Platform','Devices','IoDevices','Boot','VsanUsage')] [String]$Section,
        [Parameter(Mandatory)] [PSObject]$Evidence,
        [Parameter()] [Switch]$ValidateRecord
    )

    if ($Section -eq 'Devices' -and $Evidence.PSObject.Properties['DeviceScope'] -and ($Evidence.DeviceScope -isnot [String] -or $Evidence.DeviceScope -cne 'Full')) {
        throw [IO.InvalidDataException]::new('Reduced device inventory cannot establish full hardware coverage.')
    }
    if ($Section -eq 'IoDevices' -and ($Evidence.DeviceScope -isnot [String] -or $Evidence.DeviceScope -cne 'Io')) {
        throw [IO.InvalidDataException]::new('IO device inventory requires an explicit reduced coverage marker.')
    }
    $schema = switch ($Section) {
        Platform { @{ Hardware=@('Vendor','Model'); Bios=@('BiosVersion','FirmwareType','MajorRelease','MinorRelease'); Cpu=@('CpuSeries','TotalCores','TotalThreads','Sockets','MhzPerCpu') } }
        { $_ -in @('Devices','IoDevices') } { @{
            NetworkAdapters=@('Name','Vendor','Model','VendorId','DeviceId','SubVendorId','SubDeviceId','Driver','DriverVersion','DriverType','FirmwareVersion','DeviceType')
            StorageAdapters=@('Name','Vendor','Model','VendorId','DeviceId','SubVendorId','SubDeviceId','Type','Driver','DriverVersion','DriverType','Status','DeviceType')
            Drives=@('Name','Vendor','Model','Type','Capacity','CapacityMiB','Status','DeviceType','Revision','UsedByMemoryTiering','HbaName')
        } }
        Boot { @{ Devices=@('Device','IsBootDevice','IsUSB','Size'); Partitions=@('Device','Partition','Size') } }
        VsanUsage { @{ Metadata=@('Mode'); MemberDisks=@('Name'); Controllers=@('Name'); NetworkAdapters=@('Name') } }
    }
    $result = [Ordered]@{}
    foreach ($name in $schema.Keys) {
        if ($null -eq $Evidence.PSObject.Properties[$name] -or $null -eq $Evidence.$name) { throw [IO.InvalidDataException]::new("Hardware inventory $Section evidence is missing $name.") }
        $rows = @(foreach ($row in $Evidence.$name) {
            if ($null -eq $row) { throw [IO.InvalidDataException]::new("Hardware inventory $Section contains a null $name record.") }
            $projected = [Ordered]@{}
            foreach ($property in $schema[$name]) {
                if ($ValidateRecord -and $null -eq $row.PSObject.Properties[$property]) { throw [IO.InvalidDataException]::new("Hardware inventory $Section.$name is missing $property.") }
                $value = $row.$property
                if ($null -ne $value -and $value -isnot [String] -and $value -isnot [ValueType]) { throw [IO.InvalidDataException]::new("Hardware inventory $Section.$name.$property is not scalar.") }
                if ($value -is [Enum]) { $value = [String]$value }
                $projected[$property] = $value
            }
            [PSCustomObject]$projected
        })
        if ($Section -eq 'Platform' -or ($Section -eq 'VsanUsage' -and $name -eq 'Metadata')) {
            if ($rows.Count -ne 1) { throw [IO.InvalidDataException]::new("Hardware inventory Platform requires one $name record.") }
            $result[$name] = $rows[0]
        } else { $result[$name] = $rows }
    }
    if ($Section -in @('Devices','IoDevices') -and $Evidence.CollectionError) { $result['CollectionError'] = [String]$Evidence.CollectionError }
    if ($Section -in @('Devices','IoDevices')) {
        $result['DeviceScope'] = 'Full'
        if ($Section -eq 'IoDevices') { $result['DeviceScope'] = 'Io' }
    }
    if ($Section -eq 'Boot') {
        if ($ValidateRecord -and $null -eq $Evidence.PSObject.Properties['PartitionError']) { throw [IO.InvalidDataException]::new('Hardware inventory Boot evidence is missing PartitionError.') }
        $result['PartitionError'] = [String]$Evidence.PartitionError
    }
    return [PSCustomObject]$result
}
function Read-VcfUpgradePrecheckHardwareInventorySection {
    <#
        .SYNOPSIS
        Reads one bounded host section and rejects incomplete or mismatched evidence.
        .DESCRIPTION
        Uses a stable file handle and never reads the entire fleet into memory.
        .PARAMETER Path
        Hash-derived path beneath the private inventory scope.
        .PARAMETER Identity
        Expected run, endpoint, host, source version and evidence section identity.
        .PARAMETER Section
        Expected evidence schema.
        .OUTPUTS
        [PSCustomObject] Validated evidence, or null when no record has been committed.
        .EXAMPLE
        $evidence = Read-VcfUpgradePrecheckHardwareInventorySection -Path $path -Identity $identity -Section Devices
        .NOTES
        A malformed existing record terminates assessment rather than triggering a silent recollection.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$Path,
        [Parameter(Mandatory)] [String]$Identity,
        [Parameter(Mandatory)] [ValidateSet('Platform','Devices','IoDevices','Boot','VsanUsage')] [String]$Section
    )

    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $file = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw [IO.InvalidDataException]::new('Hardware inventory records must not be linked.') }
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
    try {
        if ($stream.Length -gt 16MB) { throw [IO.InvalidDataException]::new('Hardware inventory exceeds the per-host record limit.') }
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true, 4096, $true)
        try { $record = $reader.ReadToEnd() | ConvertFrom-Json -Depth 12 -ErrorAction Stop }
        finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    if ($record.Version -ne 1 -or $record.Identity -cne $Identity -or $record.Complete -isnot [Bool] -or -not $record.Complete -or $null -eq $record.Evidence -or $record.CollectedAtUtc -isnot [Int64] -or $record.CollectedAtUtc -le 0) {
        throw [IO.InvalidDataException]::new('Hardware inventory is incomplete or mismatched.')
    }
    $expectedState = 'Collected'
    if ($Section -in @('Devices','IoDevices') -and $record.Evidence.CollectionError) { $expectedState = 'Error' }
    if ($Section -eq 'Boot' -and $record.Evidence.PartitionError) { $expectedState = 'Partial' }
    if ($record.CollectionState -cne $expectedState) { throw [IO.InvalidDataException]::new('Hardware inventory collection state does not match its evidence.') }
    return ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section $Section -Evidence $record.Evidence -ValidateRecord
}
function Invoke-VcfUpgradePrecheckHardwareInventorySection {
    <#
        .SYNOPSIS
        Collects each host evidence section once and reuses its atomic JSON record.
        .DESCRIPTION
        Shares facts across five hardware consumers and process recovery, independently of targets.
        Only the active host section is retained; a bounded set of locks serializes duplicate requests.
        .PARAMETER Context
        Owning scan context; unsupervised calls preserve their existing cache contracts.
        .PARAMETER VMHost
        Source host with a stable ID and owning vCenter.
        .PARAMETER Section
        Requested evidence capability; unrelated collection is never started.
        .PARAMETER Collect
        Existing read-only collector receiving Context and VMHost as positional parameters.
        .PARAMETER ReadOnly
        Returns only previously committed evidence; never calls a collector.
        .OUTPUTS
        [PSCustomObject] Collected or reused facts, including handled collection errors.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $context -VMHost $vmHost -Section Platform -Collect $collector
        .NOTES
        Thrown collection failures and failed writes never authorize reuse. Native memory guards remain active.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory)] [PSObject]$VMHost,
        [Parameter(Mandatory)] [ValidateSet('Platform','Devices','IoDevices','Boot','VsanUsage')] [String]$Section,
        [Parameter()] [ScriptBlock]$Collect,
        [Parameter()] [Switch]$ReadOnly
    )

    if (-not $ReadOnly -and $null -eq $Collect) { throw [ArgumentException]::new('Hardware inventory requires a collector unless ReadOnly is selected.') }
    $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $Context -VCenterFqdn (Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost)
    if ($null -eq $scope) {
        if ($ReadOnly) { return $null }
        return & $Collect $Context $VMHost
    }
    foreach ($property in 'Id','Name','Version','Build') {
        if ([String]::IsNullOrWhiteSpace([String]$VMHost.$property)) { throw [IO.InvalidDataException]::new("Hardware inventory requires host $property.") }
    }
    $identity = @($scope.Identity, [String]$VMHost.Id, ([String]$VMHost.Name).ToLowerInvariant(), [String]$VMHost.Version, [String]$VMHost.Build, $Section) | ConvertTo-Json -Compress
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
    $path = Join-Path $scope.Directory "$hash.json"
    $gate = $scope.Gates[[Convert]::ToInt32($hash.Substring(0,2),16) % $scope.Gates.Count]
    $cacheKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section $Section -VMHost $VMHost
    [Threading.Monitor]::Enter($gate)
    try {
        $evidence = Read-VcfUpgradePrecheckHardwareInventorySection -Path $path -Identity $identity -Section $Section
        if ($null -ne $evidence) { return $evidence }
        if ($ReadOnly) { return $null }
        if ($cacheKey -and $Context.EsxHostHardwareDetailCache.ContainsKey($cacheKey)) {
            $cached = $Context.EsxHostHardwareDetailCache[$cacheKey]
            if ($cached.CollectionError -and $cached.RemoteEvidenceUnavailable) {
                $exception = [InvalidOperationException]::new([String]$cached.CollectionError)
                $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new($exception, 'HardwareEvidenceUnavailable', 'ResourceUnavailable', $VMHost.Name))
            }
            if ($cached.CollectionError) { throw [IO.InvalidDataException]::new([String]$cached.CollectionError) }
            if ($cached.HardwareInventoryCommitted) { throw [IO.InvalidDataException]::new('Committed hardware inventory is missing its durable record.') }
        }
        $evidence = ConvertTo-VcfUpgradePrecheckHardwareInventorySection -Section $Section -Evidence (& $Collect $Context $VMHost)
        $collectionState = 'Collected'
        if ($Section -in @('Devices','IoDevices') -and $evidence.CollectionError) { $collectionState = 'Error' }
        if ($Section -eq 'Boot' -and $evidence.PartitionError) { $collectionState = 'Partial' }
        $record = @{ Version=1; Identity=$identity; Complete=$true; CollectionState=$collectionState; CollectedAtUtc=[DateTime]::UtcNow.Ticks; Evidence=$evidence }
        $json = $record | ConvertTo-Json -Depth 12 -Compress -WarningAction Stop -ErrorAction Stop
        if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 16MB) { throw [IO.InvalidDataException]::new('Hardware inventory exceeds the per-host record limit.') }
        $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value $json -CommittedLength 0 -Reset
        return $evidence
    } finally {
        if ($cacheKey -and $Section -in @('Devices','IoDevices') -and -not $ReadOnly) {
            $null = $Context.EsxHostHardwareDetailCache.TryRemove($cacheKey, [Ref]$null)
        }
        [Threading.Monitor]::Exit($gate)
    }
}
function Initialize-VcfUpgradePrecheckHostPlatformInventory {
    <#
        .SYNOPSIS
        Publishes platform facts from bounded vCenter property reads.
        .DESCRIPTION
        Reads only CPU, system identity and BIOS properties for pending host identities.
        Avoids disposable collector startup and full host hardware hydration for platform facts.
        Stops further batches on a failed or incomplete response; committed hosts remain reusable.
        .PARAMETER Context
        Owning supervised scan context.
        .PARAMETER HostEntry
        Unique pending host identities with ID, name, installed release and owning vCenter UID.
        .PARAMETER VCenterFqdn
        Connected vCenter owning every requested host.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckHostPlatformInventory -Context $context -HostEntry $pending -VCenterFqdn $server
        .NOTES
        Property views remain local to one batch; only projected scalar facts enter durable inventory.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$HostEntry,
        [Parameter(Mandatory)] [String]$VCenterFqdn
    )

    $batchSize = 100
    $properties = @('Summary.Hardware', 'Hardware.BiosInfo')
    for ($offset = 0; $offset -lt $HostEntry.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $HostEntry.Count) - 1
        $batch = @($HostEntry[$offset..$last])
        $viewsById = @{}
        foreach ($view in @(Get-View -Id @($batch.Id) -Server $VCenterFqdn -Property $properties -ErrorAction Stop)) {
            $id = [String]$view.MoRef.Value
            if ([String]::IsNullOrWhiteSpace($id) -or $viewsById.ContainsKey($id)) {
                throw [IO.InvalidDataException]::new('Platform property collection returned an invalid or duplicate host identity.')
            }
            $viewsById[$id] = $view
        }
        foreach ($entry in $batch) {
            $id = [String]$entry.Id -replace '^HostSystem-', ''
            if (-not $viewsById.ContainsKey($id)) { throw [IO.InvalidDataException]::new("Platform property collection did not return host '$($entry.Name)'.") }
            $hostIdentity = [PSCustomObject]@{
                Id=$entry.Id; Name=$entry.Name; Version=$entry.Version; Build=$entry.Build; Uid=$entry.Uid
                ExtensionData=$viewsById[$id]
            }
            $null = Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $hostIdentity
        }
        $viewsById.Clear()
        $view = $null
        $hostIdentity = $null
    }
}
function Get-VcfUpgradePrecheckHostPlatformInventory {
    <#
        .SYNOPSIS
        Supplies shared platform, CPU and BIOS facts without adapter collection.
        .DESCRIPTION
        Projects only fields consumed by hardware summary, server compatibility and IO host selection.
        .PARAMETER Context
        Owning scan context.
        .PARAMETER VMHost
        Source vCenter host inventory object.
        .OUTPUTS
        [PSCustomObject] Hardware, Bios and Cpu records.
        .EXAMPLE
        $platform = Get-VcfUpgradePrecheckHostPlatformInventory -Context $context -VMHost $vmHost
        .NOTES
        CPU compatibility and BIOS certification remain the consumers' responsibility.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    return Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $VMHost -Section Platform -Collect {
        Param ($ScanContext, $HostEntry)
        $hardware = $HostEntry.ExtensionData.Summary.Hardware
        $bios = $HostEntry.ExtensionData.Hardware.BiosInfo
        [PSCustomObject]@{
            Hardware = [PSCustomObject]@{ Vendor=$hardware.Vendor; Model=$hardware.Model }
            Bios = [PSCustomObject]@{ BiosVersion=$bios.BiosVersion; FirmwareType=$bios.FirmwareType; MajorRelease=$bios.MajorRelease; MinorRelease=$bios.MinorRelease }
            Cpu = Get-VcfUpgradePrecheckVMHostCpuInfo -VMHost $HostEntry -ErrorAction SilentlyContinue
        }
    }
}
#endregion Run-scoped hardware inventory
function Get-VcfUpgradePrecheckHostVsanUsageInventory {
    <#
        .SYNOPSIS
        Persists plain vSAN usage facts independently of device inventory.
        .DESCRIPTION
        Live membership, controller and uplink queries belong to collection. HCL assessment
        reuses these run-scoped facts without creating another SDK worker pool.
        .PARAMETER CollectOnly
        Returns projected facts inside the disposable collector; the parent owns publication.
        .PARAMETER Context
        Owning inventory and vSAN lookup caches.
        .PARAMETER VMHost
        Host identity and live SDK handle when collection is required.
        .EXAMPLE
        $usage = Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $context -VMHost $vmHost
        .OUTPUTS
        [PSCustomObject] Architecture and named disk, controller and uplink membership.
        .NOTES
        Failed queries propagate and never establish an empty successful membership.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$CollectOnly,
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    if (-not $CollectOnly) {
        return Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $VMHost -Section VsanUsage -Collect {
            Param ($ScanContext, $HostEntry)
            Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $ScanContext -VMHost $HostEntry -CollectOnly
        }
    }
    $members = @(Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName -Context $Context -VMHost $VMHost)
    $devices = Get-VcfUpgradePrecheckVsanHclHostInUseDeviceName -Context $Context -VMHost $VMHost
    $mode = Get-VcfUpgradePrecheckVsanHclHostVsanMode -Context $Context -VMHost $VMHost
    return [PSCustomObject]@{
        Metadata=[PSCustomObject]@{Mode=$mode}
        MemberDisks=@($members | ForEach-Object { [PSCustomObject]@{Name=[String]$_} })
        Controllers=@($devices.ControllerNames | ForEach-Object { [PSCustomObject]@{Name=[String]$_} })
        NetworkAdapters=@($devices.NetworkAdapterNames | ForEach-Object { [PSCustomObject]@{Name=[String]$_} })
    }
}
