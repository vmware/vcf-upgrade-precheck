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
#region IoDeviceCompatibility

function Get-VcfUpgradePrecheckVMHostCpuInfo {

    <#
        .SYNOPSIS
        Returns CPU series information and specifications for an ESX host.

        .OUTPUTS
        [PSCustomObject] with CpuSeries, TotalCores, TotalThreads, Sockets, MhzPerCpu.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $cpuInfo = $VMHost.ExtensionData.Summary.Hardware.CpuModel
    $numCpuCores = $VMHost.ExtensionData.Summary.Hardware.NumCpuCores
    $numCpuThreads = $VMHost.ExtensionData.Summary.Hardware.NumCpuThreads
    $numCpuPkgs = $VMHost.ExtensionData.Summary.Hardware.NumCpuPkgs
    $cpuHz = $VMHost.ExtensionData.Summary.Hardware.CpuMhz

    return [PSCustomObject]@{
        CpuSeries    = $cpuInfo
        TotalCores   = $numCpuCores
        TotalThreads = $numCpuThreads
        Sockets      = $numCpuPkgs
        MhzPerCpu    = $cpuHz
    }
}
function ConvertTo-VcfUpgradePrecheckPciHexId {

    <#
        .SYNOPSIS
        Normalizes a PCI VendorId/DeviceId/SubVendorId/SubDeviceId to a lowercase 4-hex-digit
        string, matching the id format used by the packaged vSAN HCL asset.

        .DESCRIPTION
        vSphere reports these ids as signed 16-bit values, so any id with the high bit set (>=
        0x8000, common for storage controller and NIC subsystem ids) arrives as a negative
        [Int]. Masking with 0xFFFF before formatting discards the sign-extended high bits so the
        result is always the correct 4-hex-digit code instead of an 8-digit two's-complement
        string that can never match a shipped HCL entry.

        .OUTPUTS
        [String] lowercase 4-hex-digit id, or '' if Value is $null or not convertible.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [Object]$Value
    )

    if ($null -eq $Value) { return '' }
    try {
        return ('{0:x4}' -f ([Int]$Value -band 0xFFFF))
    } catch {
        return ''
    }
}
function Get-VcfUpgradePrecheckHbaPciIdentity {

    <#
        .SYNOPSIS
        Resolves an HBA's vendor/model strings and normalized PCI VendorId/DeviceId/SubVendorId/
        SubDeviceId from the host's PCI device list.

        .OUTPUTS
        [PSCustomObject] with Vendor, Model, VendorId, DeviceId, SubVendorId, SubDeviceId - all ''
        if the HBA has no unique matching PCI device.

        .PARAMETER PciDeviceById
        Optional invocation-owned PCI address index with null values for ambiguous addresses.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Hba,
        [Parameter(Mandatory = $false)] [PSObject[]]$PciDevices = @(),
        [Parameter()] [Hashtable]$PciDeviceById
    )

    $identity = [PSCustomObject]@{ Vendor = ''; Model = ''; VendorId = ''; DeviceId = ''; SubVendorId = ''; SubDeviceId = '' }
    if (-not $Hba.ExtensionData.Pci) { return $identity }

    $pciDevice = $null
    if ($null -ne $PciDeviceById) { $pciDevice = $PciDeviceById[[String]$Hba.ExtensionData.Pci] }
    else {
        $pciMatches = @($PciDevices | Where-Object { $_.Id -eq $Hba.ExtensionData.Pci })
        if ($pciMatches.Count -eq 1) { $pciDevice = $pciMatches[0] }
    }
    if (-not $pciDevice) { return $identity }

    $identity.Vendor = $pciDevice.VendorName
    $identity.Model = $pciDevice.DeviceName
    $identity.VendorId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.VendorId
    $identity.DeviceId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.DeviceId
    $identity.SubVendorId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.SubVendorId
    $identity.SubDeviceId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.SubDeviceId
    return $identity
}
function Get-VcfUpgradePrecheckHbaDriverVersion {

    <#
        .SYNOPSIS
        Resolves the installed driver version for an HBA via the loaded VMkernel module's esxcli
        details.

        .OUTPUTS
        [String] driver version, or '' if unavailable.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [PSObject]$EsxCli,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$DriverName,
        [Parameter()] [AllowEmptyString()] [String]$HostName = ''
    )

    if (-not $EsxCli -or -not $DriverName) { return '' }

    try {
        $moduleDetails = Invoke-VcfUpgradePrecheckWithTimeout -OperationName "esxcli system module get host='$HostName' driver='$DriverName'" -TimeoutSeconds 30 -ArgumentList $EsxCli, $DriverName -ScriptBlock {
            param($InnerEsxCli, $InnerDriverName)
            $InnerEsxCli.system.module.get.Invoke(@{module = $InnerDriverName })
        }
        if ($moduleDetails -and $moduleDetails.Version) { return $moduleDetails.Version }
        return ''
    } catch [System.TimeoutException] {
        throw
    } catch [System.OutOfMemoryException] {
        throw
    } catch {
        Write-LogMessage -Type DEBUG -Message "HBA driver query failed for host '$HostName', driver '$DriverName': $($_.Exception.GetType().FullName): $($_.Exception.Message); location=$($_.ScriptStackTrace)"
        return ''
    }
}
function Get-VcfUpgradePrecheckHostImageConfigSource {
    <#
        .SYNOPSIS
        Reads native image-manager references in bounded host inventory requests.
        .DESCRIPTION
        Shares the owning connection without loading complete HostSystem views. A failed
        batch stops later requests; unavailable references retain the ESXCLI collection path.
        .PARAMETER HostId
        Exact selected HostSystem inventory IDs.
        .PARAMETER Server
        Explicit owning vCenter connection or endpoint.
        .EXAMPLE
        $sources = Get-VcfUpgradePrecheckHostImageConfigSource -HostId $ids -Server $connection
        .NOTES
        Only collector-local client references are retained; no SDK objects enter hardware evidence.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$HostId,
        [Parameter(Mandatory)] [PSObject]$Server
    )

    $sources = @{}
    $ids = @($HostId | Where-Object { $_ -cmatch '^HostSystem-host-[0-9]+$' } | Sort-Object -Unique)
    $batchSize = 32
    for ($offset = 0; $offset -lt $ids.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $ids.Count) - 1
        $batch = @($ids[$offset..$last])
        try { $views = @(Get-View -Id $batch -Server $Server -Property 'ConfigManager.ImageConfigManager' -ErrorAction Stop) }
        catch [TimeoutException] { throw }
        catch [OutOfMemoryException] { throw }
        catch {
            Write-LogMessage -Type DEBUG -Message 'Native host image inventory is unavailable; remaining hosts retain ESXCLI driver-origin collection.'
            break
        }
        foreach ($group in @($views | Group-Object { "$($_.MoRef.Type)-$($_.MoRef.Value)" })) {
            if ($group.Name -notin $batch -or $group.Count -ne 1) { continue }
            $view = $group.Group[0]
            $reference = $view.ConfigManager.ImageConfigManager
            if ($null -eq $view.Client -or $reference.Type -cne 'HostImageConfigManager' -or -not $reference.Value) { continue }
            $sources[$group.Name] = [PSCustomObject]@{ Client = $view.Client; Reference = $reference }
        }
        $views = $null
        $view = $null
        $group = $null
    }
    Write-LogMessage -Type DEBUG -Message "Native driver-origin inventory: $($sources.Count) of $($ids.Count) host image-manager references available; other hosts retain ESXCLI collection."
    return $sources
}
function Get-VcfUpgradePrecheckNativeDriverTypeMap {
    <#
        .SYNOPSIS
        Collects installed driver origins through the native host image API.
        .DESCRIPTION
        Projects package names and vendors inside the bounded operation. Full software
        package objects never leave its temporary runspace or enter the collector cache.
        .PARAMETER HostName
        Host name used only in operation diagnostics.
        .PARAMETER Source
        Image-manager reference and the exact owning VIM client from current inventory.
        .EXAMPLE
        $map = Get-VcfUpgradePrecheckNativeDriverTypeMap -HostName $hostName -Source $sources[$hostId]
        .NOTES
        FetchSoftwarePackages is read-only and requires Host.Config.Image. Unsupported or
        inaccessible native inventory is handled by the caller's existing ESXCLI fallback.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$HostName = '',
        [Parameter(Mandatory)] [PSObject]$Source
    )

    return Invoke-VcfUpgradePrecheckWithTimeout -OperationName "FetchSoftwarePackages host='$HostName'" -TimeoutSeconds 60 -ArgumentList $Source -ScriptBlock {
        Param ($NativeSource)

        $manager = $NativeSource.Client.GetView($NativeSource.Reference, $null)
        if ($null -eq $manager -or $manager.MoRef.Type -cne 'HostImageConfigManager' -or $manager.MoRef.Value -cne $NativeSource.Reference.Value) {
            throw [IO.InvalidDataException]::new('The native host image manager identity is unavailable or mismatched.')
        }
        $map = @{}
        foreach ($package in $manager.FetchSoftwarePackages()) {
            if ([String]::IsNullOrWhiteSpace($package.Name) -or [String]::IsNullOrWhiteSpace($package.Vendor)) {
                throw [IO.InvalidDataException]::new('The native software package identity or vendor is incomplete.')
            }
            $key = $package.Name.ToLowerInvariant()
            $type = if ($package.Vendor -eq 'VMW') { 'Native' } else { 'Async' }
            if ($map.ContainsKey($key) -and $map[$key] -ne $type) {
                throw [IO.InvalidDataException]::new('The native software package inventory contains conflicting vendors.')
            }
            $map[$key] = $type
        }
        if ($map.Count -eq 0) { throw [IO.InvalidDataException]::new('The native software package inventory is empty.') }
        return $map
    }
}
function Get-VcfUpgradePrecheckDriverTypeMap {

    <#
        .SYNOPSIS
        Builds an installed package name to driver-origin lookup.
        .DESCRIPTION
        Prefers native image inventory when its owning source is supplied. Ordinary native
        failures fall back to ESXCLI; timeout and memory failures abort without another request.
        .PARAMETER EsxCli
        Existing host ESXCLI proxy for legacy collection and native-API fallback.
        .PARAMETER HostName
        Host identity for operation diagnostics.
        .PARAMETER NativeSource
        Optional image-manager reference and owning VIM client from bounded collector inventory.
        .EXAMPLE
        $map = Get-VcfUpgradePrecheckDriverTypeMap -EsxCli $esxcli -HostName $vmHost.Name
        .NOTES
        Vendor classification and driver-name resolution are identical across both sources.
        .OUTPUTS
        [Hashtable] keyed by lowercase VIB name; value is 'Native' when the VIB vendor is VMW,
        otherwise 'Async'. Empty when the VIB list cannot be read.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $false)] [PSObject]$EsxCli,
        [Parameter()] [AllowEmptyString()] [String]$HostName = '',
        [Parameter()] [PSObject]$NativeSource
    )

    $map = @{}
    if ($null -ne $NativeSource) {
        try { return Get-VcfUpgradePrecheckNativeDriverTypeMap -HostName $HostName -Source $NativeSource }
        catch [TimeoutException] { throw }
        catch [OutOfMemoryException] { throw }
        catch { Write-LogMessage -Type DEBUG -Message "Native software package inventory is unavailable for host '$HostName' ($($_.Exception.GetBaseException().GetType().FullName)); using ESXCLI driver-origin collection." }
    }
    if (-not $EsxCli) { return $map }

    try {
        $vibs = Invoke-VcfUpgradePrecheckWithTimeout -OperationName "esxcli software vib list host='$HostName'" -TimeoutSeconds 60 -ArgumentList $EsxCli -ScriptBlock {
            param($InnerEsxCli)
            $InnerEsxCli.software.vib.list.Invoke()
        }
        foreach ($vib in @($vibs)) {
            if ($vib -and $vib.Name) {
                $map[([String]$vib.Name).ToLowerInvariant()] = if ($vib.Vendor -eq 'VMW') { 'Native' } else { 'Async' }
            }
        }
    } catch [System.TimeoutException] {
        throw
    } catch [System.OutOfMemoryException] {
        throw
    } catch {
        Write-LogMessage -Type DEBUG -Message "esxcli software vib list failed; driver type (native/async) will not be reported: $($_.Exception.Message)"
    }
    return $map
}
function Resolve-VcfUpgradePrecheckDriverType {

    <#
        .SYNOPSIS
        Classifies a VMkernel driver as Native (VMware-provided) or Async (vendor-provided).

        .DESCRIPTION
        Matches the driver name to its VIB, treating underscores as hyphens (nmlx5_core ->
        nmlx5-core) and accepting a vendor prefix (icen -> intel-icen).

        .OUTPUTS
        [String] 'Native', 'Async', or '' when the driver has no matching VIB.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Hashtable]$DriverTypeMap,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName
    )

    if (-not $DriverName -or $DriverTypeMap.Count -eq 0) { return '' }

    $vibName = $DriverName.ToLowerInvariant().Replace('_', '-')
    if ($DriverTypeMap.ContainsKey($vibName)) { return $DriverTypeMap[$vibName] }
    $suffixMatch = @($DriverTypeMap.Keys | Where-Object { $_.EndsWith("-$vibName") })
    if ($suffixMatch.Count -eq 1) { return $DriverTypeMap[$suffixMatch[0]] }
    return ''
}
function Get-VcfUpgradePrecheckHostAdapterInventory {
    <#
        .SYNOPSIS
        Reads shared PCI and driver-origin evidence for one host collection.
        .DESCRIPTION
        Reuses the esxcli proxy, PCI inventory and projected VIB map across network and storage
        collectors. The optional state belongs to a single host invocation, never to the run cache.
        .PARAMETER CollectionState
        Invocation-owned state shared by adapter collectors for the same host.
        .PARAMETER VMHost
        Connected host whose adapters are being collected.
        .EXAMPLE
        Get-VcfUpgradePrecheckHostAdapterInventory -VMHost $vmHost -CollectionState $state
        .NOTES
        Timeouts and memory failures abort collection. Ordinary esxcli failures retain PCI evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Hashtable]$CollectionState,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    if ($null -ne $CollectionState -and $CollectionState.ContainsKey('AdapterInventory')) {
        return $CollectionState.AdapterInventory
    }
    $pciDevices = @($VMHost | Get-VMHostPciDevice -ErrorAction SilentlyContinue)
    $pciDeviceById = @{}
    foreach ($device in $pciDevices) {
        $id = [String]$device.Id
        if (-not $id) { continue }
        if ($pciDeviceById.ContainsKey($id)) { $pciDeviceById[$id] = $null }
        else { $pciDeviceById[$id] = $device }
    }
    $esxcli = $null
    try {
        $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
    } catch [System.TimeoutException] {
        throw
    } catch [System.OutOfMemoryException] {
        throw
    } catch {
        $esxcli = $null
    }
    $driverTypeMap = @{}
    if (-not $CollectionState.SkipDriverOrigin) {
        $driverTypeMap = Get-VcfUpgradePrecheckDriverTypeMap -EsxCli $esxcli -HostName $VMHost.Name -NativeSource $CollectionState.ImageConfigSource
    }
    $inventory = [PSCustomObject]@{
        PciDevices = $pciDevices
        PciDeviceById = $pciDeviceById
        EsxCli = $esxcli
        DriverTypeMap = $driverTypeMap
    }
    if ($null -ne $CollectionState) { $CollectionState.AdapterInventory = $inventory }
    return $inventory
}
function Get-VcfUpgradePrecheckVMHostNetworkDevice {

    <#
        .SYNOPSIS
        Returns physical network adapters (vmnics) for an ESX host, including driver and firmware details.

        .DESCRIPTION
        Shares PCI inventory, esxcli and the VIB origin map within one host collection.
        .PARAMETER CollectionState
        Optional invocation-owned state for this host, released by the caller after collection.
        .PARAMETER VMHost
        Connected host to assess.
        .EXAMPLE
        Get-VcfUpgradePrecheckVMHostNetworkDevice -VMHost $vmHost
        .NOTES
        Standalone calls own their inventory for the duration of this invocation.

        .OUTPUTS
        [PSCustomObject[]] with Name, Vendor, Model, VendorId, DeviceId, SubVendorId, SubDeviceId,
        Driver, DriverVersion, DriverType, FirmwareVersion, DeviceType.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Hashtable]$CollectionState,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $devices = [Collections.Generic.List[Object]]::new()
    $nics = @(Get-VMHostNetworkAdapter -VMHost $VMHost -Physical -ErrorAction Stop)
    $inventory = Get-VcfUpgradePrecheckHostAdapterInventory -CollectionState $CollectionState -VMHost $VMHost
    $pciDeviceById = $inventory.PciDeviceById
    $esxcli = $inventory.EsxCli
    $driverTypeMap = $inventory.DriverTypeMap

    foreach ($nic in $nics) {
        if ($nic) {
            $vendor = ''
            $model = ''
            $vendorId = ''
            $deviceId = ''
            $subVendorId = ''
            $subDeviceId = ''
            $driver = ''
            $driverVersion = ''
            $firmwareVersion = ''

            if ($nic.ExtensionData.Pci) {
                $pciDevice = $pciDeviceById[[String]$nic.ExtensionData.Pci]
                if ($pciDevice) {
                    $vendor = $pciDevice.VendorName
                    $model = $pciDevice.DeviceName
                    $vendorId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.VendorId
                    $deviceId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.DeviceId
                    $subVendorId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.SubVendorId
                    $subDeviceId = ConvertTo-VcfUpgradePrecheckPciHexId -Value $pciDevice.SubDeviceId
                }
            }

            if ($esxcli) {
                try {
                    $nicDetails = Invoke-VcfUpgradePrecheckWithTimeout -OperationName "esxcli network nic get host='$($VMHost.Name)' nic='$($nic.Name)'" -TimeoutSeconds 30 -ArgumentList $esxcli, $nic.Name -ScriptBlock {
                        param($EsxCli, $NicName)
                        $EsxCli.network.nic.get.Invoke(@{nicname = $NicName })
                    }
                    $driverInfo = if ($nicDetails) { $nicDetails.DriverInfo } else { $null }
                    if ($driverInfo) {
                        $driver = if ($driverInfo.Driver) { [String]$driverInfo.Driver } else { '' }
                        $driverVersion = if ($driverInfo.Version) { [String]$driverInfo.Version } else { '' }
                        $firmwareVersion = if ($driverInfo.FirmwareVersion) { [String]$driverInfo.FirmwareVersion } else { '' }
                    }
                } catch [System.TimeoutException] {
                    throw
                } catch [System.OutOfMemoryException] {
                    throw
                } catch {
                    Write-LogMessage -Type DEBUG -Message "esxcli network nic get failed for '$($nic.Name)' on host '$($VMHost.Name)': $($_.Exception.Message)"
                    $driver = ''
                    $driverVersion = ''
                    $firmwareVersion = ''
                }
            }

            if ([String]::IsNullOrWhiteSpace($driver)) {
                Write-LogMessage -Type WARNING -Message "No driver information read for '$($nic.Name)' on host '$($VMHost.Name)'; its HCL compatibility cannot be evaluated."
            }

            $devices.Add([PSCustomObject]@{
                Name            = $nic.Name
                Vendor          = $vendor
                Model           = $model
                VendorId        = $vendorId
                DeviceId        = $deviceId
                SubVendorId     = $subVendorId
                SubDeviceId     = $subDeviceId
                Driver          = $driver
                DriverVersion   = $driverVersion
                DriverType      = Resolve-VcfUpgradePrecheckDriverType -DriverTypeMap $driverTypeMap -DriverName $driver
                FirmwareVersion = $firmwareVersion
                DeviceType      = 'Network'
            })
        }
    }

    return $devices.ToArray()
}
function Get-VcfUpgradePrecheckVMHostStorageAdapter {

    <#
        .SYNOPSIS
        Returns storage Host Bus Adapters (SAS, Fibre Channel, SATA, NVMe) for an ESX host with human-readable type descriptions.

        .DESCRIPTION
        Shares PCI inventory, esxcli and the VIB origin map within one host collection.
        .PARAMETER CollectionState
        Optional invocation-owned state for this host, released by the caller after collection.
        .PARAMETER VMHost
        Connected host to assess.
        .EXAMPLE
        Get-VcfUpgradePrecheckVMHostStorageAdapter -VMHost $vmHost
        .NOTES
        Standalone calls own their inventory for the duration of this invocation.

        .OUTPUTS
        [PSCustomObject[]] with Name, Vendor, Model, VendorId, DeviceId, SubVendorId, SubDeviceId,
        Type, Driver, DriverVersion, DriverType, Status, DeviceType.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Hashtable]$CollectionState,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $devices = [Collections.Generic.List[Object]]::new()
    $hbas = @(Get-VMHostHba -VMHost $VMHost -ErrorAction Stop)
    $inventory = Get-VcfUpgradePrecheckHostAdapterInventory -CollectionState $CollectionState -VMHost $VMHost
    $pciDeviceById = $inventory.PciDeviceById
    $esxcli = $inventory.EsxCli
    $driverTypeMap = $inventory.DriverTypeMap
    $driverVersions = @{}

    foreach ($hba in $hbas) {
        if ($hba) {
            $pciIdentity = Get-VcfUpgradePrecheckHbaPciIdentity -Hba $hba -PciDeviceById $pciDeviceById
            $vendor = $pciIdentity.Vendor
            $model = $pciIdentity.Model
            $vendorId = $pciIdentity.VendorId
            $deviceId = $pciIdentity.DeviceId
            $subVendorId = $pciIdentity.SubVendorId
            $subDeviceId = $pciIdentity.SubDeviceId
            $driverName = [String]$hba.Driver
            if (-not $driverVersions.ContainsKey($driverName)) {
                $driverVersions[$driverName] = Get-VcfUpgradePrecheckHbaDriverVersion -EsxCli $esxcli -DriverName $driverName -HostName $VMHost.Name
            }
            $driverVersion = $driverVersions[$driverName]

            if (-not $vendor) {
                $vendor = $hba.Vendor
            }
            if (-not $model) {
                $model = if ($hba.Model -and $hba.Model -ne 'N/A') { $hba.Model } else { $hba.Name }
            }

            $rawType = switch ($hba.Type) {
                0 { 'Block' }
                1 { 'FibreChannel' }
                2 { 'iSCSI' }
                3 { 'ParallelScsi' }
                'FibreChannel' { 'FibreChannel' }
                'iSCSI' { 'iSCSI' }
                'SAS' { 'SAS' }
                'SATA' { 'SATA' }
                'ParallelScsi' { 'ParallelScsi' }
                'SoftwareNVMe' { 'SoftwareNVMe' }
                default { $hba.Type }
            }

            $humanType = switch -Wildcard ($rawType) {
                'FibreChannel' { 'Fibre Channel Host Bus Adapter (HBA)' }
                'iSCSI' {
                    if ($hba.IsSoftware) { 'Software iSCSI Initiator' } else { 'Hardware iSCSI Adapter' }
                }
                'Block' {
                    if ($model -like '*NVMe*') {
                        'NVMe Controller'
                    } elseif ($model -like '*RAID*' -or $model -like '*PERC*' -or $model -like '*Smart Array*') {
                        'Hardware RAID Controller'
                    } else {
                        'SAS / SATA Host Bus Adapter'
                    }
                }
                'SAS' { 'SAS Host Bus Adapter' }
                'SATA' { 'SATA Controller' }
                'ParallelScsi' { 'Parallel SCSI Controller' }
                'SoftwareNVMe' { 'Software NVMe over Fabrics (NVMe-oF)' }
                default {
                    if ($model -like '*NVMe*') { 'NVMe Controller' } else { $rawType }
                }
            }

            $devices.Add([PSCustomObject]@{
                Name          = $hba.Name
                Vendor        = $vendor
                Model         = $model
                VendorId      = $vendorId
                DeviceId      = $deviceId
                SubVendorId   = $subVendorId
                SubDeviceId   = $subDeviceId
                Type          = $humanType
                Driver        = $hba.Driver
                DriverVersion = $driverVersion
                DriverType    = Resolve-VcfUpgradePrecheckDriverType -DriverTypeMap $driverTypeMap -DriverName $hba.Driver
                Status        = $hba.Status
                DeviceType    = $humanType
            })
        }
    }

    return $devices.ToArray()
}
function Get-VcfUpgradePrecheckVMHostScsiDevice {

    <#
        .SYNOPSIS
        Returns SCSI logical units (storage devices) for an ESX host with protocol and media type information.

        .DESCRIPTION
        Retains drive firmware, owning adapter and the memory-tiering use flag in the shared inventory.
        Collection failures propagate so checks cannot mistake unavailable inventory for absent devices.

        .PARAMETER VMHost
        Connected ESX host inventory object.

        .PARAMETER MemoryTieringOnly
        Projects only drives explicitly used by memory tiering; the API still enumerates all disks.

        .EXAMPLE
        Get-VcfUpgradePrecheckVMHostScsiDevice -VMHost $vmHost

        .NOTES
        An absent UsedByMemoryTiering property defaults to false, as defined by the vSphere API.

        .OUTPUTS
        [PSCustomObject[]] with Name, Vendor, Model, Type, Capacity (GiB), CapacityMiB, Status, DeviceType, Revision,
        UsedByMemoryTiering (the vSphere tiering-use flag), HbaName (the owning vmhbaN parsed from RuntimeName - for an NVMe drive this is the drive's
        own PCIe endpoint and can be joined back to Get-VcfUpgradePrecheckVMHostStorageAdapter for its PCI
        identity; for a SAS/SATA drive it is a shared HBA and carries no drive-specific identity).
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)]
        [PSObject]$VMHost,
        [Parameter()] [Switch]$MemoryTieringOnly
    )

    $luns = Get-ScsiLun -VMHost $VMHost -LunType disk -ErrorAction Stop

    # Assign directly to array to avoid expensive array rebuilding (+=$)
    $devices = foreach ($lun in $luns) {
        if (-not $lun) { continue }
        if ($MemoryTieringOnly -and -not $lun.ExtensionData.UsedByMemoryTiering) { continue }

        $media = if ($lun.IsSsd) { 'SSD' } else { 'HDD' }

        # Determine protocol using switch statement
        $protocol = switch ($lun) {
            { $_.CanonicalName -like 'nvme.*' -or $_.CanonicalName -like 'eui.*' -or $_.Model -like '*NVMe*' } { 'NVMe'; break }
            { $_.CanonicalName -like 't10.ATA*' -or $_.Model -like '*SATA*' } { 'SATA'; break }
            { $_.CanonicalName -like 'naa.5*' } { 'SAS'; break }
            default { 'SCSI' }
        }

        # Trim vendor to handle fixed-width trailing spaces typical in vSphere SCSI inquiry data
        $trimmedVendor = "$($lun.Vendor)".Trim()

        # Check Vendor and override generic bus protocol names with 'Unknown'
        $vendor = switch -Exact ($trimmedVendor) {
            'ATA'     { 'Unknown' }
            'NVMe'    { 'Unknown' }
            'SAS'     { 'Unknown' }
            'SATA'    { 'Unknown' }
            'SCSI'    { 'Unknown' }
            default   { $trimmedVendor }
        }

        [PSCustomObject]@{
            Name        = $lun.CanonicalName
            Vendor      = $vendor
            Model       = $lun.Model
            Type        = "$protocol $media"
            Capacity    = [Math]::Round($lun.CapacityGB, 2)
            CapacityMiB = $lun.CapacityMB
            Status      = $lun.RuntimeStatus
            DeviceType  = 'SCSI'
            Revision    = "$($lun.ExtensionData.Revision)".Trim()
            UsedByMemoryTiering = [Bool]$lun.ExtensionData.UsedByMemoryTiering
            HbaName     = "$($lun.RuntimeName)".Split(':')[0]
        }
    }

    return $devices
}
function Get-VcfUpgradePrecheckVMHostVCenterFqdn {

    <#
        .SYNOPSIS
        Reads the owning vCenter from the PowerCLI host UID or an explicit worker scope.

        .OUTPUTS
        [String] the vCenter FQDN, or an empty string if it cannot be determined.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    if ($VMHost.Uid -match '@([^@/]+):\d+/') {
        return $Matches[1]
    }
    return [String]$VMHost.VCenterFqdn
}
function Get-VcfUpgradePrecheckNestedLabHostReason {

    <#
        .SYNOPSIS
        Identifies nested ESX hosts from their adapter inventory.
        .DESCRIPTION
        Requires both the VMware PVSCSI storage controller and the VMware vmxnet3 NIC.
        .PARAMETER HardwareDetail
        Cached network and storage adapter inventory for one host.
        .EXAMPLE
        Get-VcfUpgradePrecheckNestedLabHostReason -HardwareDetail $cachedDeviceDetail
        .OUTPUTS
        [String] The skip reason, or an empty string when the pair is absent or collection failed.
        .NOTES
        Applies to both full and I/O-only inventory.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$HardwareDetail
    )

    if ($null -eq $HardwareDetail -or $HardwareDetail.CollectionError) { return '' }
    $hasPvscsi = @($HardwareDetail.StorageAdapters | Where-Object { $_.Vendor -eq 'VMware Inc.' -and $_.Model -eq 'PVSCSI SCSI Controller' } | Select-Object -First 1).Count -gt 0
    if (-not $hasPvscsi) { return '' }
    $hasVmxnet3 = @($HardwareDetail.NetworkAdapters | Where-Object { $_.Vendor -eq 'VMware Inc.' -and $_.Model -eq 'vmxnet3 Virtual Ethernet Controller' } | Select-Object -First 1).Count -gt 0
    if ($hasVmxnet3) { return 'Nested lab environment detected (VMware PVSCSI and vmxnet3 adapters).' }
    return ''
}
function Get-VcfUpgradePrecheckCachedHostHardwareDetail {

    <#
        .SYNOPSIS
        Returns network and storage adapter hardware detail for an ESX host, cached per run.

        .DESCRIPTION
        Wraps Get-VcfUpgradePrecheckVMHostNetworkDevice, Get-VcfUpgradePrecheckVMHostStorageAdapter, and
        Get-VcfUpgradePrecheckVMHostScsiDevice behind a per-run cache on
        $Context.EsxHostHardwareDetailCache, keyed by owning vCenter, managed-object ID, and section, so multiple checks
        that need the same host's device data (e.g. Test-VcfEsxIoDeviceCompatibility and
        Test-VcfVsanHclCompliance) don't each pay for the expensive per-host esxcli/SCSI
        collection independently. Shared PCI, VIB and esxcli state is released after each host,
        including failed collection; only projected device evidence enters the run cache.
        Supervised scans use per-host JSON inventory across process boundaries and release
        the context's device entry after publication. Direct calls retain the in-memory cache.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER MemoryOnly
        Internal collector path; bypasses durable inventory while retaining the legacy context cache.

        .PARAMETER IoOnly
        Requests separate reduced coverage without driver origins or ordinary drive projection.
        Full inventory, when available, satisfies this request; reduced evidence never satisfies HCL.

        .OUTPUTS
        [PSCustomObject] with NetworkAdapters, StorageAdapters, and Drives - the raw arrays
        returned by Get-VcfUpgradePrecheckVMHostNetworkDevice / Get-VcfUpgradePrecheckVMHostStorageAdapter /
        Get-VcfUpgradePrecheckVMHostScsiDevice.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter()] [Switch]$MemoryOnly,
        [Parameter()] [Switch]$IoOnly
    )

    $selected = @($Context.HardwareCheckIds)
    if ($IoOnly -and $Context.PSObject.Properties['HardwareCheckIds'] -and ($selected.Count -eq 0 -or 'vsan_hcl_compliance' -in $selected)) { $IoOnly = [Switch]$false }
    $vcenterFqdn = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost
    $section = if ($IoOnly) { 'IoDevices' } else { 'Devices' }
    $cacheKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section $section -VMHost $VMHost

    $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $vcenterFqdn -VMHost $VMHost
    if ($unavailableReason) {
        return New-VcfUpgradePrecheckHardwareCollectionError -Message $unavailableReason
    }
    $scope = $null
    if (-not $MemoryOnly) { $scope = Get-VcfUpgradePrecheckHardwareInventoryScope -Context $Context -VCenterFqdn $vcenterFqdn }
    if ($IoOnly) {
        if ($null -ne $scope) {
            $full = Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $VMHost -Section Devices -ReadOnly
            if ($null -ne $full) { return $full }
        }
        $fullKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section Devices -VMHost $VMHost
        if ($fullKey -and $Context.EsxHostHardwareDetailCache.ContainsKey($fullKey)) {
            $full = $Context.EsxHostHardwareDetailCache[$fullKey]
            if ($full.HardwareInventoryCommitted) { throw [IO.InvalidDataException]::new('Committed hardware inventory is missing its durable record.') }
            if ($full.DeviceScope -and $full.DeviceScope -cne 'Full') { throw [IO.InvalidDataException]::new('Reduced inventory was stored under a full coverage key.') }
            return $full
        }
    }
    if ($null -ne $scope) {
        return Invoke-VcfUpgradePrecheckHardwareInventorySection -Context $Context -VMHost $VMHost -Section $section -Collect {
            Param ($ScanContext, $HostEntry)
            Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $ScanContext -VMHost $HostEntry -MemoryOnly -IoOnly:($section -eq 'IoDevices')
        }
    }
    if ($cacheKey -and $Context.EsxHostHardwareDetailCache.ContainsKey($cacheKey)) {
        $cached = $Context.EsxHostHardwareDetailCache[$cacheKey]
        if ($cached.HardwareInventoryCommitted) { throw [IO.InvalidDataException]::new('Committed hardware inventory is missing its durable record.') }
        if ($section -eq 'Devices' -and $cached.DeviceScope -and $cached.DeviceScope -cne 'Full') { throw [IO.InvalidDataException]::new('Reduced inventory was stored under a full coverage key.') }
        return $cached
    }

    $collectionState = @{SkipDriverOrigin=$IoOnly.IsPresent}
    if ($null -ne $Context.PSObject.Properties['HostImageConfigSources']) { $collectionState.ImageConfigSource = $Context.HostImageConfigSources[[String]$VMHost.Id] }
    try {
        $detail = [PSCustomObject]@{
            NetworkAdapters = @(Get-VcfUpgradePrecheckVMHostNetworkDevice -CollectionState $collectionState -VMHost $VMHost -ErrorAction SilentlyContinue)
            StorageAdapters = @(Get-VcfUpgradePrecheckVMHostStorageAdapter -CollectionState $collectionState -VMHost $VMHost -ErrorAction SilentlyContinue)
            Drives          = @(Get-VcfUpgradePrecheckVMHostScsiDevice -VMHost $VMHost -MemoryTieringOnly:$IoOnly.IsPresent -ErrorAction SilentlyContinue)
        }
    } finally { $collectionState.Clear() }
    if ($IoOnly) { $detail | Add-Member DeviceScope 'Io' }
    if ($cacheKey) { $Context.EsxHostHardwareDetailCache[$cacheKey] = $detail }
    return $detail
}

#endregion
