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
#region ESX boot storage readiness
function Resolve-VcfUpgradePrecheckEsxBootStorageTarget {
    <#
        .SYNOPSIS
        Resolves the selected upgrade destination to an ESX release.
        .DESCRIPTION
        Uses the owning manager BOM for VCF 5 destinations and shipped release data for
        modern VCF families. Direct callers retain the explicit ESX destination.
        .PARAMETER Context
        Owning environment and manager connection.
        .PARAMETER Destination
        Optional shared VCF destination.
        .PARAMETER EsxVersion
        Explicit ESX destination used without a shared destination.
        .OUTPUTS
        [String] Resolved ESX version, or empty when resolution fails.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $context -Destination '9.1.0' -EsxVersion '9.1'
        .NOTES
        Unresolved targets must not inherit the default CPU target as storage evidence.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$Destination = '',
        [Parameter(Mandatory = $true)] [String]$EsxVersion
    )

    if ([String]::IsNullOrWhiteSpace($Destination)) { return $EsxVersion }
    try {
        if ($Destination -match '^5\.') {
            return Resolve-VcfUpgradePrecheckManagerComponentRelease -Context $Context -Component ESX -Destination $Destination
        }
        return Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component ESX -Family $Destination
    } catch { return '' }
}
function Get-VcfUpgradePrecheckEsxBootStorageScope {
    <#
        .SYNOPSIS
        Collects owning-vCenter and cluster lifecycle metadata once.
        .DESCRIPTION
        Sources already on ESX 9 and targets below 9 require no metadata reads.
        Unavailable metadata stays unknown rather than defaulting to image management.
        .PARAMETER Hosts
        Host inventory for this vCenter.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER Target
        Resolved target ESX release.
        .OUTPUTS
        [PSCustomObject] Scalar vCenter version, target and cluster lifecycle map.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxBootStorageScope -Hosts $hosts -Server 'vc.example.com' -Target '9.1.0.0'
        .NOTES
        Cluster keys are exact vSphere managed-object IDs.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Hosts,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowEmptyString()] [String]$Target = ''
    )

    $scope = [PSCustomObject]@{ Target = $Target; VCenterVersion = ''; ImageByCluster = @{} }
    if ($Target -notmatch '^9\.' -or @($Hosts | Where-Object { [String]$_.Version -notmatch '^9\.' }).Count -eq 0) { return $scope }
    try {
        $service = @(Get-View -Id ServiceInstance -Server $Server -Property Content.About.Version -ErrorAction Stop)
        if ($service.Count -eq 1) { $scope.VCenterVersion = [String]$service[0].Content.About.Version }
    } catch { $scope.VCenterVersion = '' }
    try { $scope.ImageByCluster = Get-VcfUpgradePrecheckClusterImageBasedByMoRef -Server $Server }
    catch { $scope.ImageByCluster = @{} }
    return $scope
}
function ConvertTo-VcfUpgradePrecheckEsxBootBoolean {
    <#
        .SYNOPSIS
        Parses native ESXCLI Boolean values without truthiness coercion.
        .DESCRIPTION
        Accepts Boolean values and true/false strings; other types remain unknown.
        .PARAMETER Value
        Native ESXCLI property value.
        .OUTPUTS
        [Boolean] Parsed value, or null when the input is not a Boolean.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxBootBoolean -Value 'false'
        .NOTES
        A nonempty false string must never become true through a Boolean cast.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param ([Parameter()] [AllowNull()] [Object]$Value)

    if ($Value -is [Bool]) { return $Value }
    $parsed = $false
    if ($Value -is [String] -and [Bool]::TryParse($Value, [Ref]$parsed)) { return $parsed }
    return $null
}
function Get-VcfUpgradePrecheckEsxBootStorageEvidence {
    <#
        .SYNOPSIS
        Reads boot-device and partition-5 capacities through ESXCLI.
        .DESCRIPTION
        Uses the shared V2 session lock. Device size is native MiB; partition size is bytes.
        Partition collection failure preserves independently collected device evidence.
        .PARAMETER VMHost
        The connected host inventory object.
        .PARAMETER Context
        Optional scan context for durable boot inventory.
        .PARAMETER CollectOnly
        Internal collector path that bypasses durable inventory.
        .OUTPUTS
        [PSCustomObject] Device inventory and partition evidence with independent errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxBootStorageEvidence -VMHost $vmHost
        .NOTES
        Invokes only storage core device list and device partition list.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter()] [PSObject]$Context,
        [Parameter()] [Switch]$CollectOnly
    )

    if (-not $CollectOnly) {
        return Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $VMHost -Section Boot -Collect {
            Param ($ScanContext, $HostEntry)
            Get-VcfUpgradePrecheckEsxBootStorageEvidence -VMHost $HostEntry -CollectOnly
        }
    }

    $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
    $devices = @($esxcli.storage.core.device.list.Invoke())
    $boot = @($devices | Where-Object { (ConvertTo-VcfUpgradePrecheckEsxBootBoolean -Value $_.IsBootDevice) -eq $true })
    $partitions = @()
    $partitionError = ''
    if ($boot.Count -eq 1 -and -not [String]::IsNullOrWhiteSpace([String]$boot[0].Device)) {
        try { $partitions = @($esxcli.storage.core.device.partition.list.Invoke(@{ device = [String]$boot[0].Device })) }
        catch { $partitionError = 'Bootbank partition collection failed.' }
    }
    return [PSCustomObject]@{ Devices = $devices; Partitions = $partitions; PartitionError = $partitionError }
}
function Get-VcfUpgradePrecheckEsxBootStorageReadiness {
    <#
        .SYNOPSIS
        Evaluates target-aware boot-device and bootbank readiness independently.
        .DESCRIPTION
        Checks ESX 7 and 8 sources targeting ESX 9. The device minimum is 7,629 MiB
        for non-USB media and 3,814 MiB for USB media. Partition 5 has a separate
        500 MiB warning threshold. Unknown lifecycle scope preserves bootbank evidence.
        .PARAMETER Scope
        Target and owning-vCenter lifecycle metadata.
        .PARAMETER Context
        Optional scan context for shared boot inventory.
        .PARAMETER VMHost
        Host inventory object.
        .OUTPUTS
        [PSCustomObject] Scalar per-host storage findings for hardware reports.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxBootStorageReadiness -Scope $scope -VMHost $vmHost
        .NOTES
        Standalone diagnostic policy does not infer the deployed native feature-flag state.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Scope,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter()] [PSObject]$Context
    )

    $result = [PSCustomObject]@{
        BootStorageTarget = [String]$Scope.Target; BootDevice = ''; BootDeviceSizeMiB = $null
        BootBankSizeBytes = $null; BootDeviceStatus = 'Fail'; BootBankStatus = 'Fail'
        BootStorageStatus = 'Fail'; BootStorageDetail = 'Source or selected target ESX version is unavailable or unsupported.'
    }
    $source = [Regex]::Match([String]$VMHost.Version, '^(\d+)\.').Groups[1].Value
    $target = [Regex]::Match([String]$Scope.Target, '^(\d+)\.').Groups[1].Value
    if ($source -eq '9' -or ($target -ne '' -and [Int]$target -lt 9)) {
        $result.BootDeviceStatus = 'Skipped'; $result.BootBankStatus = 'Skipped'; $result.BootStorageStatus = 'Skipped'
        $result.BootStorageDetail = 'Not applicable: selected target is below ESX 9.'
        if ($source -eq '9') { $result.BootStorageDetail = 'Not applicable: host already runs ESX 9.' }
        return $result
    }
    if ($source -notin @('7', '8') -or $target -ne '9') { return $result }
    try { $evidence = Get-VcfUpgradePrecheckEsxBootStorageEvidence -VMHost $VMHost -Context $Context }
    catch {
        Write-LogMessage -Type WARNING -Message "Host '$($VMHost.Name)' boot storage evidence collection failed: $($_.Exception.GetType().Name): $($_.Exception.Message)"
        $result.BootStorageDetail = 'Boot storage evidence could not be collected through the read-only ESXCLI API.'
        return $result
    }
    $boot = @($evidence.Devices | Where-Object { (ConvertTo-VcfUpgradePrecheckEsxBootBoolean -Value $_.IsBootDevice) -eq $true })
    $unknownBootFlags = @($evidence.Devices | Where-Object { $null -eq (ConvertTo-VcfUpgradePrecheckEsxBootBoolean -Value $_.IsBootDevice) }).Count
    if ($boot.Count -ne 1 -or $unknownBootFlags -gt 0 -or [String]::IsNullOrWhiteSpace([String]$boot[0].Device)) {
        $result.BootStorageDetail = 'Exactly one identified boot device is required; absent or ambiguous evidence cannot establish readiness.'
        return $result
    }
    $minimumDeviceMiB = 7629L
    $minimumUsbMiB = 3814L
    $roundingAllowanceMiB = 1L
    $minimumBankBytes = 500L * 1024L * 1024L
    $device = $boot[0]
    $result.BootDevice = [String]$device.Device
    $clusterId = [String]$VMHost.Parent.ExtensionData.MoRef.Value
    $image = $null
    if ($Scope.ImageByCluster -is [System.Collections.IDictionary] -and $Scope.ImageByCluster.ContainsKey($clusterId)) { $image = $Scope.ImageByCluster[$clusterId] }
    $vcMajor = [Regex]::Match([String]$Scope.VCenterVersion, '^(\d+)\.').Groups[1].Value
    $deviceApplicable = $image -is [Bool] -and ($image -or $vcMajor -eq '8')
    if ($image -is [Bool] -and -not $image -and $vcMajor -ne '' -and $vcMajor -ne '8') { $result.BootDeviceStatus = 'Skipped' }
    if ($deviceApplicable) {
        $isUsb = ConvertTo-VcfUpgradePrecheckEsxBootBoolean -Value $device.IsUSB
        if ($isUsb -is [Bool]) {
            if ($isUsb) { $minimumDeviceMiB = $minimumUsbMiB }
            $size = 0L
            if ([Int64]::TryParse([String]$device.Size, [Ref]$size) -and $size -gt 0) {
                $result.BootDeviceSizeMiB = $size
                $result.BootDeviceStatus = 'Pass'
                if ($size -lt ($minimumDeviceMiB - $roundingAllowanceMiB)) { $result.BootDeviceStatus = 'Fail' }
            }
        }
    }
    $partition = @($evidence.Partitions | Where-Object { [String]$_.Partition -eq '5' -and [String]$_.Device -eq $result.BootDevice })
    $bankSize = 0L
    if (-not $evidence.PartitionError -and $partition.Count -eq 1 -and [Int64]::TryParse([String]$partition[0].Size, [Ref]$bankSize) -and $bankSize -gt 0) {
        $result.BootBankSizeBytes = $bankSize
        $result.BootBankStatus = 'Pass'
        if ($bankSize -le $minimumBankBytes) { $result.BootBankStatus = 'Warning' }
    }
    $result.BootStorageStatus = 'Pass'
    foreach ($severity in @('Fail', 'Fail', 'Warning')) {
        if ($severity -in @($result.BootDeviceStatus, $result.BootBankStatus)) { $result.BootStorageStatus = $severity; break }
    }
    $result.BootStorageDetail = "Boot device reports $($result.BootDeviceStatus). The minimum is 7,629 MiB for non-USB and 3,814 MiB for USB, with a 1 MiB rounding allowance for both device types. Bootbank reports $($result.BootBankStatus) and warns at 500 MiB or less."
    return $result
}
function Test-VcfEsxBootStorageReadiness {
    <#
        .SYNOPSIS
        Reports boot-device and bootbank capacity readiness per domain.
        .DESCRIPTION
        Evaluates boot storage independently of adapter inventory and CPU compatibility.
        Collects and evaluates boot storage in one bounded host pass within a domain process.
        Isolated collection evaluates its committed evidence in the caller runspace.
        .PARAMETER Context
        Connected scan context.
        .PARAMETER DisplayName
        Optional report display name.
        .PARAMETER EsxDestinationVersion
        Direct ESX target when no VCF destination is supplied.
        .PARAMETER MaxConcurrentHosts
        Maximum concurrent host workers; one runs in the caller runspace.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination used to resolve the ESX target.
        .EXAMPLE
        Test-VcfEsxBootStorageReadiness -Context $context -VcfDestinationRelease '9.1.0'
        .OUTPUTS
        [PSObject[]] Per-domain boot-storage results.
        .NOTES
        Uses read-only ESXCLI and does not change host storage.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion = '9.1',
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_boot_storage_readiness'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    if ([String]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName = $catalogEntry.displayName }
    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -DisplayName $DisplayName `
            -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $target = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $EsxDestinationVersion
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $hostDetails = @()
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $vcenterFqdn)
            $status = 'Fail'
            $detail = 'No ESX hosts found.'
            $skipReasonTag = $null
            if ($hosts.Count -gt 0) {
                $scope = Get-VcfUpgradePrecheckEsxBootStorageScope -Hosts $hosts -Server $vcenterFqdn -Target $target
                $assessmentConcurrency = 1
                if ($scope.Target -match '^9\.') {
                    $applicableHosts = @($hosts | Where-Object { $_.Version -match '^[78]\.' })
                    if ($applicableHosts.Count -gt 0) {
                        $setting = Get-VcfUpgradePrecheckHardwareCollectionSetting -Context $Context
                        $supervised = -not [String]::IsNullOrEmpty($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN)
                        $domainCollection = $supervised -and $setting.Mode -eq 'Automatic' -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN
                        $assessmentConcurrency = $MaxConcurrentHosts
                        if (-not $domainCollection) {
                            Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $vcenterFqdn -VMHost $applicableHosts -MaxConcurrentHosts $MaxConcurrentHosts -Section Boot
                            if ($supervised -and $setting.Mode -ne 'InProcess') { $assessmentConcurrency = 1 }
                        }
                    }
                }
                $hostDetails = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $vcenterFqdn -WorkItem $hosts `
                    -CommandName 'Get-VcfUpgradePrecheckEsxHostBootStorageDetail' -CommandParameters @{ Scope = $scope; Context = $Context } `
                    -WorkItemParameterName VMHost -MaxConcurrentHosts $assessmentConcurrency)
                $status = 'Skipped'
                foreach ($severity in @('Fail', 'Fail', 'Warning', 'Pass')) {
                    if ($severity -in $hostDetails.Status) { $status = $severity; break }
                }
                $statusCounts = @($hostDetails | Group-Object -Property Status | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
                $detail = "Evaluated boot storage on $($hostDetails.Count) host$(if ($hostDetails.Count -ne 1) { 's' }): $statusCounts."
                $skipReasons = @($hostDetails.BootStorageDetail | Where-Object { $_ } | Select-Object -Unique)
                if ($status -eq 'Skipped' -and $skipReasons.Count -eq 1) {
                    $detail = "$($hostDetails.Count) host$(if ($hostDetails.Count -ne 1) { 's' }) skipped. $($skipReasons[0])"
                    $skipReasonTag = 'Target below ESX 9'
                    if ($skipReasons[0] -match 'already runs ESX 9') { $skipReasonTag = 'Already on ESX 9' }
                }
            }
        } catch {
            $status = 'Fail'
            $detail = $_.Exception.Message
        }
        [PSCustomObject]@{
            VCenterFqdn = $vcenterFqdn; Status = $status; Detail = $detail; SkipReasonTag = $skipReasonTag; HostDetails = $hostDetails; HostDetailsLabel = 'Hosts'
            StartedAt = $iterationStartedAt; CompletedAt = Get-Date
        }
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -DisplayName $DisplayName -StartedAt $startedAt
}
function Get-VcfUpgradePrecheckEsxHostBootStorageDetail {
    <#
        .SYNOPSIS
        Projects one host's boot-storage findings into report evidence.
        .DESCRIPTION
        Adds host identity, cluster and the standard row status to the independent capacity findings.
        Omits the target version, raw bootbank size and repeated criteria text; explanatory detail
        is retained only for hosts that are not Pass.
        .PARAMETER Scope
        Owning-vCenter lifecycle metadata and selected ESX target.
        .PARAMETER Context
        Optional scan context for shared boot inventory.
        .PARAMETER VMHost
        Host inventory object.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostBootStorageDetail -Scope $scope -VMHost $vmHost
        .OUTPUTS
        [PSCustomObject] Host identity, status and boot-storage evidence.
        .NOTES
        Does not collect CPU or adapter inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Scope,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter()] [PSObject]$Context
    )

    $finding = Get-VcfUpgradePrecheckEsxBootStorageReadiness -Scope $Scope -VMHost $VMHost -Context $Context
    $clusterName = $null
    if ($VMHost.Parent -and $VMHost.Parent.Name) { $clusterName = $VMHost.Parent.Name }
    $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost
    $result = [Ordered]@{
        HostName = $VMHost.Name; HostId = $identity.HostId; ClusterName = $clusterName; ClusterId = $identity.ClusterId; Status = $finding.BootStorageStatus
        BootDevice = $finding.BootDevice; BootDeviceSizeMiB = $finding.BootDeviceSizeMiB
        BootDeviceStatus = $finding.BootDeviceStatus; BootBankStatus = $finding.BootBankStatus
    }
    if ($finding.BootStorageStatus -ne 'Pass') { $result['BootStorageDetail'] = $finding.BootStorageDetail }
    return [PSCustomObject]$result
}
#endregion
