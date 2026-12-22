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
function Test-VcfUpgradePrecheckEsxBnxtnetFirmwareIssue {

    <#
        .SYNOPSIS
        Identifies reported OEM firmware in the scope of KB 460367.
        .DESCRIPTION
        Requires Broadcom BCM57-series identity, bnxtnet, and an affected installed ESX release.
        .PARAMETER Adapter
        NIC inventory with model, PCI identity, driver, and reported firmware.
        .PARAMETER CurrentEsxVersion
        Installed ESX version.
        .EXAMPLE
        Test-VcfUpgradePrecheckEsxBnxtnetFirmwareIssue -Adapter $adapter -CurrentEsxVersion '9.1.2'
        .NOTES
        Dell packages and HPE or Lenovo device firmware use separate version formats.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Adapter,
        [Parameter()] [AllowEmptyString()] [String]$CurrentEsxVersion
    )

    if ($CurrentEsxVersion -notmatch '^(?:8\.0\.3|9\.1)(?:[.\s-]|$)' -or $Adapter.Driver -ine 'bnxtnet' -or
        ([String]$Adapter.VendorId -replace '^0x', '') -ne '14e4' -or
        $Adapter.Model -notmatch '\bBCM57[0-9]{3}\b') { return $false }
    $firmware = ([String]$Adapter.FirmwareVersion).Trim()
    switch ([String]$Adapter.SubVendorId -replace '^0x', '') {
        '1028' { return (ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName bnxtnet -FirmwareVersion $firmware) -in @('38.11.70.00', '38.11.91.00') }
        { $_ -in @('103c', '17aa') } { return $firmware -match '^238\.1\.\d+(?:\.\d+)*(?:\s+/\s*pkg\s+\S+)?$' }
    }
    return $false
}
function Get-VcfUpgradePrecheckEsxIoDeviceRow {

    <#
        .SYNOPSIS
        Resolves one NIC or HBA against the IO snapshot and returns a display row.

        .DESCRIPTION
        Preserves the adapter's PCI identity and upgrade plan for grouping and diagnostic logging. Controller firmware
        is not evaluated because the inventory does not collect it.

        .PARAMETER Category
        'Network' or 'Controller'.

        .PARAMETER Adapter
        One adapter from Get-VcfUpgradePrecheckVMHostNetworkDevice or Get-VcfUpgradePrecheckVMHostStorageAdapter.

        .PARAMETER CurrentEsxVersion
        Installed ESX version for verifying firmware across the upgrade.

        .PARAMETER EsxVersion
        The ESX release family or version being evaluated.

        .OUTPUTS
        [PSCustomObject] with Name, Category, VendorId, DeviceId, SubVendorId, SubDeviceId, Vendor, Model, Driver, DriverVersion, FirmwareVersion, Status, Restricted,
        SupportedDriver and SupportedFirmware (joined text), FirmwareEvaluated and UpgradePlan.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxIoDeviceRow -Adapter $adapter -Category Network -EsxVersion '9.1'

        .NOTES
        PCI identifiers retain the representation reported by the inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Network', 'Controller')] [String]$Category,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion
    )

    $firmware = if ($Category -eq 'Network') { [String]$Adapter.FirmwareVersion } else { '' }
    $verdict = Resolve-VcfUpgradePrecheckEsxIoDeviceCompatibility -VendorId $Adapter.VendorId -DeviceId $Adapter.DeviceId `
        -SubVendorId $Adapter.SubVendorId -SubDeviceId $Adapter.SubDeviceId -EsxVersion $EsxVersion `
        -DriverName $Adapter.Driver -DriverVersion $Adapter.DriverVersion -FirmwareVersion $firmware `
        -DeviceKind $Category -CurrentEsxVersion $CurrentEsxVersion

    $firmwareAdvisory = $Category -eq 'Network' -and
        (Test-VcfUpgradePrecheckEsxBnxtnetFirmwareIssue -Adapter $Adapter -CurrentEsxVersion ([String]$CurrentEsxVersion))
    Write-LogMessage -Type DEBUG -Message "ESX IO identity: adapter=$($Adapter.Name) vendorId=$($Adapter.VendorId) deviceId=$($Adapter.DeviceId) subVendorId=$($Adapter.SubVendorId) subDeviceId=$($Adapter.SubDeviceId) target=$EsxVersion"
    return [PSCustomObject]@{
        Source            = $verdict.Source
        SourceSnapshot    = $verdict.SourceSnapshot
        SourceLink        = $verdict.SourceLink
        UpgradePlan       = $verdict.UpgradePlan
        Name              = [String]$Adapter.Name
        Category          = $Category
        VendorId          = [String]$Adapter.VendorId
        DeviceId          = [String]$Adapter.DeviceId
        SubVendorId       = [String]$Adapter.SubVendorId
        SubDeviceId       = [String]$Adapter.SubDeviceId
        Vendor            = [String]$Adapter.Vendor
        Model             = [String]$Adapter.Model
        Driver            = [String]$Adapter.Driver
        DriverVersion     = [String]$Adapter.DriverVersion
        FirmwareVersion   = $firmware
        Status            = $verdict.Status
        Restricted        = $verdict.Restricted
        SupportedDriver   = @($verdict.SupportedDriver) -join ', '
        SupportedFirmware = @($verdict.SupportedFirmware) -join ', '
        FirmwareEvaluated = $verdict.FirmwareEvaluated
        FirmwareAdvisory  = $firmwareAdvisory
    }
}
function Test-VcfUpgradePrecheckEsxIoPeripheral {

    <#
        .SYNOPSIS
        Identifies software initiators and unused USB NICs outside PCI hardware certification.
        .DESCRIPTION
        Excludes the software iSCSI initiator only when no PCI identity is reported. A cdce
        USB NIC is excluded only when complete host networking inventory confirms it is
        unattached to standard, distributed and opaque switches. Missing usage evidence
        retains the adapter for assessment.
        .PARAMETER Adapter
        Collected NIC or storage adapter.
        .PARAMETER Category
        Network or Controller.
        .PARAMETER VMHost
        Host with vCenter network configuration and physical NIC inventory.
        .EXAMPLE
        Test-VcfUpgradePrecheckEsxIoPeripheral -Adapter $adapter -Category Network -VMHost $vmHost
        .OUTPUTS
        [Bool] Whether the adapter is outside the physical PCI assessment scope.
        .NOTES
        Physical iSCSI adapters and USB NICs attached to switches remain assessed.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Network', 'Controller')] [String]$Category,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    if ($Adapter.VendorId -or $Adapter.DeviceId -or $Adapter.SubVendorId -or $Adapter.SubDeviceId) { return $false }
    if ($Category -eq 'Controller') { return $Adapter.Driver -eq 'iscsi_vmk' }
    if ($Adapter.Driver -ne 'cdce' -or $Adapter.Name -notmatch '^vusb[0-9]+$') { return $false }
    $network = $VMHost.ExtensionData.Config.Network
    if ($null -eq $network) { return $false }
    foreach ($property in 'Pnic', 'Vswitch', 'ProxySwitch', 'OpaqueSwitch') {
        if ($null -eq $network.PSObject.Properties[$property]) { return $false }
    }
    if ($Adapter.Name -notin @($network.Pnic.Device) -or @($network.OpaqueSwitch | Where-Object { $_ }).Count -gt 0) { return $false }
    $pnic = @($network.Pnic | Where-Object { $_.Device -eq $Adapter.Name })
    foreach ($virtualSwitch in @($network.Vswitch) + @($network.ProxySwitch)) {
        if ($null -eq $virtualSwitch) { continue }
        if ($null -eq $virtualSwitch.PSObject.Properties['Pnic']) { return $false }
        if ($Adapter.Name -in @($virtualSwitch.Pnic) -or ($pnic.Key -and $pnic.Key -in @($virtualSwitch.Pnic))) { return $false }
        if ($Adapter.Name -in @($virtualSwitch.Spec.Backing.PnicSpec.PnicDevice)) { return $false }
    }
    return $true
}
function Get-VcfUpgradePrecheckEsxIoDeviceHostDetail {

    <#
        .SYNOPSIS
        Evaluates one ESX host's NICs and HBAs against the shipped Compatibility Guide IO snapshot.

        .DESCRIPTION
        Skips hosts whose server model is in the Guide without the target release and nested lab hosts with both VMware
        PVSCSI and vmxnet3 adapters. Assesses NICs, non-NVMe HBAs and memory-tiering drives on the remaining hosts.
        Software iSCSI initiators and confirmed unattached cdce USB NICs are listed in the host note instead of PCI findings. Tiering drives claimed by vSAN
        are excluded because the vSAN HCL check covers them. Other tiering drives use their own Guide program.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to read the shared per-host device cache.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER EsxDestinationVersion
        The ESX release family to evaluate against, for example '9.1'.

        .PARAMETER ReferenceData
        Shared vSAN HCL snapshot and indexes used for supplemental NIC certification.

        .OUTPUTS
        [PSCustomObject] with HostName, ClusterName, Status ('Pass', 'Warning', 'Skipped' or 'Error'), DeviceCount, Note and Devices.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxIoDeviceHostDetail -Context $context -VMHost $vmHost -EsxDestinationVersion '9.1'

        .NOTES
        Uses the same nested lab detection as the vSAN HCL check.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter()] [PSObject]$ReferenceData
    )

    if ($null -ne $ReferenceData) { Set-VcfUpgradePrecheckVsanHclReferenceData -ReferenceData $ReferenceData }
    $hostName = $VMHost.Name
    $clusterName = Get-VcfUpgradePrecheckVMHostClusterName -VMHost $VMHost
    $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost
    $unavailable = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost $VMHost
    if ($unavailable) {
        return [PSCustomObject]@{
            HostName = $hostName; HostId = $identity.HostId; ClusterName = $clusterName; ClusterId = $identity.ClusterId
            Status = 'Warning'; DeviceCount = 0; Note = $unavailable; Devices = @(); Unreachable = $true
        }
    }
    $hardware = (Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $VMHost).Hardware
    $server = Resolve-VcfUpgradePrecheckEsxServerCompatibility -Vendor $hardware.Vendor -Model $hardware.Model -EsxVersion $EsxDestinationVersion
    if ($server.Status -eq 'NotCertified') {
        return [PSCustomObject]@{ HostName = $hostName; HostId = $identity.HostId; ClusterName = $clusterName; ClusterId = $identity.ClusterId; Status = 'Skipped'; DeviceCount = 0; Note = "Server model $($hardware.Vendor) $($hardware.Model) is not certified for ESX $EsxDestinationVersion."; Devices = @() }
    }

    $cached = Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $Context -VMHost $VMHost -IoOnly
    if ($cached.CollectionError) {
        return [PSCustomObject]@{ HostName=$hostName; HostId=$identity.HostId; ClusterName=$clusterName; ClusterId=$identity.ClusterId; Status='Error'; DeviceCount=0; Note=[String]$cached.CollectionError; Devices=@() }
    }
    $nestedLabReason = Get-VcfUpgradePrecheckNestedLabHostReason -HardwareDetail $cached
    if ($nestedLabReason) {
        return [PSCustomObject]@{ HostName = $hostName; HostId = $identity.HostId; ClusterName = $clusterName; ClusterId = $identity.ClusterId; Status = 'Skipped'; DeviceCount = 0; Note = $nestedLabReason; Devices = @() }
    }
    $candidates = @(
        @($cached.NetworkAdapters | Where-Object { $_ } | ForEach-Object { [PSCustomObject]@{ Category = 'Network'; Adapter = $_ } })
        @($cached.StorageAdapters | Where-Object { $_ -and "$($_.Type)" -notlike 'NVMe*' } | ForEach-Object { [PSCustomObject]@{ Category = 'Controller'; Adapter = $_ } })
    )
    $excluded = @($candidates | Where-Object { Test-VcfUpgradePrecheckEsxIoPeripheral -Adapter $_.Adapter -Category $_.Category -VMHost $VMHost })
    $candidates = @($candidates | Where-Object { $_ -notin $excluded })
    $currentEsxVersion = [String]$VMHost.Version
    $devices = @($candidates | ForEach-Object {
        Get-VcfUpgradePrecheckEsxIoDeviceRow -Category $_.Category -Adapter $_.Adapter -EsxVersion $EsxDestinationVersion -CurrentEsxVersion $currentEsxVersion
    })
    $tieringDrives = @($cached.Drives | Where-Object { $_ -and $_.UsedByMemoryTiering })
    $vsanDiskNames = @()
    $adapterByName = @{}
    $ambiguousTieringAdapters = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($tieringDrives.Count -gt 0) {
        $vsanDiskNames = @(Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName -Context $Context -VMHost $VMHost)
        foreach ($adapterGroup in ($cached.StorageAdapters | Where-Object { $_.Name } | Group-Object -Property { $_.Name })) {
            $identities = @($adapterGroup.Group | Group-Object -Property VendorId, DeviceId, SubVendorId, SubDeviceId, Driver, DriverVersion)
            $adapterByName[$adapterGroup.Name] = if ($identities.Count -eq 1) { $identities[0].Group[0] }
        }
    }
    $devices += @(foreach ($drive in $tieringDrives) {
        if ($drive.Name -in $vsanDiskNames) { continue }
        $name = [String]$drive.HbaName
        $adapter = $adapterByName[$name]
        if ($adapterByName.ContainsKey($name) -and $null -eq $adapter) { $null = $ambiguousTieringAdapters.Add($name) }
        Get-VcfUpgradePrecheckEsxMemoryTierDeviceRow -Drive $drive -Adapter $adapter -EsxVersion $EsxDestinationVersion
    })
    $sortRank = @{ FirmwareNotCertified = 0; NotCertifiedForRelease = 0; Unknown = 1; NotListed = 2; Certified = 3 }
    $sorted = @($devices | Sort-Object -Property @{ Expression = { $sortRank["$($_.Status)"] } }, Name)
    $hasProblem = @($sorted | Where-Object { $_.Status -ne 'Certified' -or $_.Restricted -or $_.FirmwareAdvisory }).Count -gt 0
    $status = if ($sorted.Count -eq 0) { 'Skipped' } elseif ($hasProblem) { 'Warning' } else { 'Pass' }
    $note = if ($sorted.Count -eq 0) { 'No physical NIC, HBA or memory-tiering device required assessment.' } else { '' }
    if ($excluded.Count -gt 0) { $note = "$note Outside PCI hardware certification: $(($excluded.Adapter.Name | Sort-Object) -join ', ') (software iSCSI or confirmed unattached USB NIC).".Trim() }
    if ($ambiguousTieringAdapters.Count -gt 0) {
        $note = "$note Conflicting adapter records prevent verification of memory-tier compatibility for drives on $(($ambiguousTieringAdapters | Sort-Object) -join ', ').".Trim()
    }

    return [PSCustomObject]@{ HostName = $hostName; HostId = $identity.HostId; ClusterName = $clusterName; ClusterId = $identity.ClusterId; Status = $status; DeviceCount = $sorted.Count; Note = $note; Devices = $sorted }
}
function Write-VcfUpgradePrecheckEsxIoDataGapLog {

    <#
        .SYNOPSIS
        Logs each NIC or HBA the bundled IO data could not resolve, so shared logs show what the data set is missing.

        .DESCRIPTION
        Writes one INFO line per distinct PCI tuple, driver, versions and status, prefixed with "ESX IO data gap:".
        Lines carry only hardware identifiers and counts, never host, cluster or adapter names. A device the Guide lists
        without the target release is a finding, not a gap, and is not logged.

        .PARAMETER HostDetail
        Rows from Get-VcfUpgradePrecheckEsxIoDeviceHostDetail.

        .PARAMETER EsxDestinationVersion
        The ESX release family the rows were evaluated against.

        .EXAMPLE
        Write-VcfUpgradePrecheckEsxIoDataGapLog -EsxDestinationVersion '9.1' -HostDetail $hostDetails

        .NOTES
        Only NotListed and Unknown devices contribute to these diagnostic counts.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$HostDetail
    )

    $gapDevices = foreach ($hostRow in $HostDetail) {
        foreach ($device in @($hostRow.Devices | Where-Object { $_.Category -ne 'Memory tiering' -and $_.Status -in @('NotListed', 'Unknown') })) {
            [PSCustomObject]@{ HostName = $hostRow.HostName; Device = $device }
        }
    }
    $groups = @($gapDevices) | Where-Object { $_ } | Group-Object -Property {
        $device = $_.Device
        "$($device.Status)|$($device.Category)|$($device.VendorId)|$($device.DeviceId)|$($device.SubVendorId)|$($device.SubDeviceId)|$($device.Driver)|$($device.DriverVersion)|$($device.FirmwareVersion)"
    }
    foreach ($group in $groups) {
        $device = $group.Group[0].Device
        $hostCount = @($group.Group.HostName | Select-Object -Unique).Count
        Write-LogMessage -Type INFO -Message "ESX IO data gap: status=$($device.Status) category=$($device.Category) vendorId=$($device.VendorId) deviceId=$($device.DeviceId) subVendorId=$($device.SubVendorId) subDeviceId=$($device.SubDeviceId) vendor=`"$($device.Vendor)`" model=`"$($device.Model)`" driver=`"$($device.Driver)`" driverVersion=`"$($device.DriverVersion)`" firmware=`"$($device.FirmwareVersion)`" target=$EsxDestinationVersion devices=$($group.Count) hosts=$hostCount"
    }
}
function Format-VcfUpgradePrecheckEsxIoGroupSummary {

    <#
        .SYNOPSIS
        Summarizes host and device pairs as one phrase per distinct device model and label, with the number of hosts each affects.

        .PARAMETER Pair
        Objects with HostName and Device (a row from Get-VcfUpgradePrecheckEsxIoDeviceRow).

        .PARAMETER LabelProperty
        Device property that, with Model, defines a group ('Status' or 'Restricted').

        .PARAMETER Limit
        Most groups to name; the remainder is counted.

        .OUTPUTS
        [String] for example "Model A (FirmwareNotCertified) on 40 hosts; Model B (NotCertifiedForRelease) on 3 hosts; and 2 more combinations".
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Status', 'Restricted')] [String]$LabelProperty,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$Limit = 5,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$Pair
    )

    $groups = @($Pair | Group-Object -Property { "$($_.Device.Model)|$($_.Device.$LabelProperty)" } | ForEach-Object {
            $hostCount = @($_.Group | ForEach-Object { $_.HostName } | Sort-Object -Unique).Count
            [PSCustomObject]@{ Text = "$($_.Group[0].Device.Model) ($($_.Group[0].Device.$LabelProperty)) on $hostCount host$(if ($hostCount -ne 1) { 's' })"; HostCount = $hostCount }
        } | Sort-Object -Property @{ Expression = 'HostCount'; Descending = $true }, Text)
    $named = @($groups | Select-Object -First $Limit | ForEach-Object { $_.Text })
    if ($groups.Count -gt $Limit) { $named += "and $($groups.Count - $Limit) more combination$(if ($groups.Count - $Limit -ne 1) { 's' })" }
    return $named -join '; '
}
function Resolve-VcfUpgradePrecheckEsxIoDeviceOutcome {

    <#
        .SYNOPSIS
        Rolls per-host IO device findings up to one vCenter status and detail message.

        .DESCRIPTION
        Never returns 'Fail'. Missing target drivers, uncertified firmware, unmatched or unverified devices,
        and restricted entries raise a Warning. Installed driver differences do not affect target readiness. HBA
        firmware is not collected and is called out as unchecked. Returns 'Skipped' when no device was evaluated.

        .PARAMETER HostDetail
        Output of Get-VcfUpgradePrecheckEsxIoDeviceHostDetail for every host in the vCenter.

        .PARAMETER EsxDestinationVersion
        The ESX release family evaluated, for the message text.

        .OUTPUTS
        [PSCustomObject] with Status ('Pass', 'Warning', 'Skipped' or 'Error'), Detail and HostDetails.
        Includes SkipReasonTag when every host was skipped as a nested lab host.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxIoDeviceOutcome -HostDetail $hostDetails -EsxDestinationVersion '9.1'

        .NOTES
        Skipped hosts contribute to the summary but do not affect device counts.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$HostDetail
    )

    $pairs = @($HostDetail | ForEach-Object { $hostEntry = $_; @($hostEntry.Devices) | Where-Object { $_ } | ForEach-Object { [PSCustomObject]@{ HostName = $hostEntry.HostName; Device = $_ } } })
    $devices = @($pairs | ForEach-Object { $_.Device })
    $collectionErrors = @($HostDetail | Where-Object Status -EQ 'Error')
    $unreachableCount = @($HostDetail | Where-Object { $_.Unreachable }).Count
    $skippedHosts = @($HostDetail | Where-Object { $_.Status -eq 'Skipped' -and $_.DeviceCount -eq 0 -and $_.Note -like 'Server model*' })
    $skipNote = ''
    if ($skippedHosts.Count -gt 0) {
        $skippedNames = @($skippedHosts | Select-Object -First 5 | ForEach-Object { $_.HostName }) -join ', '
        $skippedMore = if ($skippedHosts.Count -gt 5) { ", and $($skippedHosts.Count - 5) more" } else { '' }
        $skipNote = " $($skippedHosts.Count) host$(if ($skippedHosts.Count -ne 1) { 's' }) skipped because the server model isn't certified: $skippedNames$skippedMore."
    }
    $nestedHosts = @($HostDetail | Where-Object { $_.Status -eq 'Skipped' -and $_.Note -like 'Nested lab environment detected*' })
    if ($nestedHosts.Count -gt 0) {
        $skipNote += " Skipped $($nestedHosts.Count) host$(if ($nestedHosts.Count -ne 1) { 's' }) with both VMware PVSCSI and vmxnet3 adapters (nested lab environment)."
    }
    if ($unreachableCount -gt 0) {
        $skipNote += " Could not assess devices on $unreachableCount unreachable ESX host(s). See ESX Host Connectivity."
    }
    if ($devices.Count -eq 0) {
        if ($collectionErrors.Count -gt 0) {
            return [PSCustomObject]@{ Status='Error'; Detail="Hardware collection failed for $($collectionErrors.Count) host(s); no compatibility verdict was inferred from missing inventory.$skipNote"; HostDetails=@($HostDetail) }
        }
        $skipReasonTag = if ($nestedHosts.Count -gt 0 -and $nestedHosts.Count -eq $HostDetail.Count) { 'lab system' } else { '' }
        $emptyStatus = if ($unreachableCount -gt 0) { 'Warning' } else { 'Skipped' }
        return [PSCustomObject]@{ Status = $emptyStatus; Detail = "No NIC, HBA or memory-tiering device was evaluated.$skipNote"; HostDetails = @($HostDetail); SkipReasonTag = $skipReasonTag }
    }

    $problemStatuses = @('NotCertifiedForRelease', 'FirmwareNotCertified')
    $problems = @($pairs | Where-Object { $_.Device.Status -in $problemStatuses })
    $restricted = @($pairs | Where-Object { $_.Device.Restricted })
    $firmwareAdvisories = @($pairs | Where-Object { $_.Device.FirmwareAdvisory })
    $notListed = @($devices | Where-Object { $_.Status -eq 'NotListed' })
    $unknown = @($devices | Where-Object { $_.Status -eq 'Unknown' })
    $statusRank = @{ Error = -1; Warning = 0; Pass = 1; Skipped = 2 }
    $sorted = @($HostDetail | ForEach-Object {
        $hostStatus = $_.Status
        if (@($_.Devices | Where-Object { $_.Status -ne 'Certified' -or $_.Restricted -or $_.FirmwareAdvisory }).Count -gt 0) { $hostStatus = 'Warning' }
        [PSCustomObject]@{ HostName = $_.HostName; HostId = $_.HostId; ClusterName = $_.ClusterName; ClusterId = $_.ClusterId; Status = $hostStatus; DeviceCount = $_.DeviceCount; Note = $_.Note; Devices = @($_.Devices) }
    } | Sort-Object -Property @{ Expression = { $statusRank["$($_.Status)"] } }, ClusterName, HostName)

    $hostCount = @($HostDetail | Where-Object { $_.DeviceCount -gt 0 }).Count
    $status = if ($unreachableCount -gt 0) { 'Warning' } else { 'Pass' }
    $detail = "Checked $($devices.Count) device$(if ($devices.Count -ne 1) { 's' }) on $hostCount host$(if ($hostCount -ne 1) { 's' }) against ESX $EsxDestinationVersion. The check excludes HBA firmware.$skipNote"
    if ($problems.Count -gt 0) {
        $status = 'Warning'
        $detail += " Not certified for the target: $($problems.Count) device$(if ($problems.Count -ne 1) { 's' }), $(Format-VcfUpgradePrecheckEsxIoGroupSummary -Pair $problems -LabelProperty Status)."
    }
    if ($restricted.Count -gt 0) {
        $status = 'Warning'
        $detail += " Restricted Guide entries: $($restricted.Count) device$(if ($restricted.Count -ne 1) { 's' }), $(Format-VcfUpgradePrecheckEsxIoGroupSummary -Pair $restricted -LabelProperty Restricted)."
    }
    if ($notListed.Count -gt 0) {
        $status = 'Warning'
        $detail += " Not in the bundled Guide data: $($notListed.Count) device$(if ($notListed.Count -ne 1) { 's' })."
    }
    if ($unknown.Count -gt 0) {
        $status = 'Warning'
        $detail += " Could not verify target support for $($unknown.Count) device$(if ($unknown.Count -ne 1) { 's' })."
    }
    if ($firmwareAdvisories.Count -gt 0) {
        $status = 'Warning'
        $detail += " KB 460367 documents packet loss with the installed bnxtnet firmware on $($firmwareAdvisories.Count) adapter(s)."
    }
    if ($status -eq 'Warning') { $detail += ' Expand a host for device details.' }
    if ($collectionErrors.Count -gt 0) { $status='Error'; $detail += " Hardware collection failed for $($collectionErrors.Count) host(s); those hosts were not assessed." }

    return [PSCustomObject]@{ Status = $status; Detail = $detail; HostDetails = @($sorted | ForEach-Object {
        [PSCustomObject]@{ HostName = $_.HostName; HostId = $_.HostId; ClusterName = $_.ClusterName; ClusterId = $_.ClusterId; Status = $_.Status; DeviceCount = $_.DeviceCount; Note = $_.Note
            Devices = @(ConvertTo-VcfUpgradePrecheckEsxIoDisplayRow -Device @($_.Devices) -EsxDestinationVersion $EsxDestinationVersion) }
    }) }
}
function ConvertTo-VcfUpgradePrecheckEsxIoDisplayRow {

    <#
        .SYNOPSIS
        Groups equivalent physical adapters into compact upgrade-oriented display rows.
        .DESCRIPTION
        Presents upgrade actions, installed versions, and alternative certified pairs in details. Includes PCI
        IDs for manual lookup when the bundled data has no match. Different installed versions,
        verdicts, restricted entries or upgrade plans never merge.
        .PARAMETER Device
        Evaluated adapter rows, before report projection.
        .PARAMETER EsxDestinationVersion
        ESX release used to label the supported driver column.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxIoDisplayRow -Device $devices -EsxDestinationVersion '9.1'
        .OUTPUTS
        [PSCustomObject] compact rows with structured details cells.
        .NOTES
        Physical device counts remain on the enclosing host, independent of grouping.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Device,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion
    )

    $groups = $Device | Group-Object -Property {
        @($_.Category, $_.Vendor, $_.Model, $_.VendorId, $_.DeviceId, $_.SubVendorId, $_.SubDeviceId, $_.Status, $_.Restricted, $_.FirmwareAdvisory, $_.Driver, $_.DriverVersion, $_.FirmwareVersion, $_.SupportedDriver, $_.Source, $_.SourceSnapshot, $_.SourceLink, ($_.UpgradePlan | ConvertTo-Json -Compress -Depth 5)) | ConvertTo-Json -Compress
    }
    $labels = @{ Certified = 'Supported'; FirmwareNotCertified = 'Firmware update required'; NotCertifiedForRelease = 'Device not certified for target'; NotListed = 'Device not found in Guide data'; Unknown = 'Could not verify' }
    $attentionRank = @{ Certified = 2; Unknown = 1; NotListed = 1 }
    foreach ($group in @($groups | Sort-Object -Stable -Property @{ Expression = { if ($_.Group[0].Restricted -or $_.Group[0].FirmwareAdvisory) { 0 } elseif ($attentionRank.ContainsKey([String]$_.Group[0].Status)) { $attentionRank[[String]$_.Group[0].Status] } else { 0 } } })) {
        $deviceRow = $group.Group[0]
        $status = $labels[[String]$deviceRow.Status]
        if ($deviceRow.FirmwareAdvisory) { $status = 'Known firmware issue' }
        if ($deviceRow.Restricted) { $status = 'Vendor restrictions apply' }
        $details = Get-VcfUpgradePrecheckEsxIoDisplayDetail -Device $deviceRow -EsxDestinationVersion $EsxDestinationVersion
        if ($details.action) {
            if ($details.action.comparison -and $deviceRow.Category -eq 'Network' -and $deviceRow.Driver) {
                $otherNics = @($Device | Where-Object { $_.Category -eq 'Network' -and $_.Driver -ieq $deviceRow.Driver -and $_.Name -notin $group.Group.Name } |
                    Select-Object -ExpandProperty Name | Sort-Object -Unique)
                if ($otherNics.Count -gt 0) {
                    $details.action.nextStep += " Verify the proposed driver against the firmware on $($otherNics -join ', ') before updating the shared driver."
                }
            }
            $copyLines = @("$($deviceRow.Vendor) $($deviceRow.Model)", "Devices: $(@($group.Group.Name | Sort-Object -Unique) -join ', ')", $details.summary, $details.action.description)
            if ($details.action.comparison) {
                $columns = $details.action.comparison.columns
                foreach ($row in $details.action.comparison.rows) {
                    $values = for ($column = 1; $column -lt $columns.Count; $column++) { "$($columns[$column]) $($row[$column])" }
                    $copyLines += "$($row[0]): $($values -join '; ')"
                }
            }
            $pciIds = @($deviceRow.VendorId, $deviceRow.DeviceId, $deviceRow.SubVendorId, $deviceRow.SubDeviceId)
            if ($pciIds -notcontains $null -and $pciIds -notcontains '') { $copyLines += "PCI IDs: $($pciIds -join ':')" }
            $copyLines += @($details.action.nextStep, $details.action.reason, $deviceRow.SourceSnapshot, $details.action.url) | Where-Object { $_ }
            $details.action.copyText = $copyLines -join "`n"
        }
        [PSCustomObject][Ordered]@{
            'Vendor / model' = "$($deviceRow.Vendor) · $($deviceRow.Model)$(if ($deviceRow.Category -eq 'Memory tiering') { ' (Memory tiering)' })"
            Devices = @($group.Group.Name | Sort-Object -Unique) -join ', '
            Status = $status
            Details = $details
        }
    }
}
function Get-VcfUpgradePrecheckEsxIoDisplayDetail {

    <#
        .SYNOPSIS
        Builds device upgrade actions and supporting evidence for all report surfaces.
        .DESCRIPTION
        Shows installed versions and the certified pair. A pair shared across releases appears
        once. Preserves raw firmware inventory and labels the bnxtnet package used for certification comparisons.
        .PARAMETER Device
        One assessed device with optional structured upgrade-plan evidence.
        .PARAMETER EsxDestinationVersion
        Target ESX release label.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxIoDisplayDetail -Device $device -EsxDestinationVersion '9.1'
        .OUTPUTS
        [PSCustomObject] details cell with optional action and comparison table.
        .NOTES
        Missing target pairs never become suggested versions.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Device,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion
    )

    $installedDriver = "$($Device.Driver) $($Device.DriverVersion)".Trim()
    if (-not $installedDriver) { $installedDriver = 'Not reported' }
    $installed = @("Driver: $installedDriver")
    if ($Device.Category -in @('Network', 'Memory tiering')) {
        $rawFirmware = if ($Device.FirmwareVersion) { $Device.FirmwareVersion } else { 'Not reported' }
        $installed += "Firmware: $rawFirmware"
    }
    $groups = @()
    $action = $null
    $summary = 'Installed versions and certified combinations'
    if ($Device.Category -eq 'Controller') { $summary = 'Installed driver details (HBA firmware not checked)' }
    if ($Device.Status -in @('NotListed', 'Unknown') -and -not $Device.Restricted) {
        $summary = "Compatibility unverified for ESX $EsxDestinationVersion"
        $guide = 'https://compatibilityguide.broadcom.com/search?program=io&persona=live'
        $lookup = 'If the warning remains, look up the exact device and target ESX release in the I/O Devices Guide. Use the PCI IDs and confirm the vendor and model.'
        if ($Device.Category -eq 'Memory tiering') {
            $guide = 'https://compatibilityguide.broadcom.com/search?program=memorytier&persona=live'
            $lookup = 'If the warning remains, look up the exact drive model and target ESX release in the Memory Tiering Guide.'
        }
        $action = [PSCustomObject]@{
            description = "VCF Upgrade PreCheck couldn’t verify this device’s compatibility using its local copy of the Broadcom Compatibility Guide."
            nextStep = 'Open Data updates and check for newer compatibility data. If an update is available, apply it and rerun the check.'
            reason = ''
            url = $guide
            comparison = $null
            copyText = ''
        }
        $steps = @($lookup)
        $pciIds = @($Device.VendorId, $Device.DeviceId, $Device.SubVendorId, $Device.SubDeviceId)
        if (@($pciIds | Where-Object { $_ }).Count -eq 4) {
            $steps += "PCI IDs (VID / DID / SVID / SDID): $($pciIds -join ' / ')"
        } elseif ($Device.Category -ne 'Memory tiering') {
            $steps += 'See KB 323110 in Remediation to find missing PCI IDs.'
        }
        $steps += "If listed for ESX $EsxDestinationVersion, verify the certified driver and any firmware requirements."
        $steps += "If the live guide still doesn’t confirm compatibility, contact Broadcom Support. Include the device model, PCI IDs, target ESX release, and reported driver and firmware versions."
        $groups += [PSCustomObject]@{ label = 'Manual verification'; items = $steps }
    }
    $plan = $Device.UpgradePlan
    if ($Device.Category -eq 'Network' -and (-not $action -or ($plan.SelectedDriver -and $plan.SelectedFirmware))) {
        $summary = "Review compatibility for ESX $EsxDestinationVersion"
        $description = 'Confirm device support in the Compatibility Guide before planning the upgrade.'
        if ($Device.Status -eq 'FirmwareNotCertified') {
            $summary = "Firmware change needed for ESX $EsxDestinationVersion"
            $description = 'The installed firmware does not match a certified target combination in the loaded compatibility data.'
        } elseif ($Device.Status -eq 'Certified') {
            $summary = "Firmware compatible with ESX $EsxDestinationVersion"
            $description = 'The loaded data supports the installed firmware with a target driver. Confirm the driver in the planned ESX image.'
            if (-not $plan.SelectedFirmware -and @($plan.Alternatives | Where-Object { $_ }).Count -eq 0) {
                $summary = "Target driver listed for ESX $EsxDestinationVersion"
                $description = 'A target driver is listed in the loaded data. Verify firmware requirements and the driver in the planned ESX image.'
            }
        }
        $nextStep = 'Verify device certification and the vendor update procedure before finalizing the host upgrade plan.'
        $reason = [String]$plan.Recommendation
        $comparison = $null
        if ($plan.SelectedDriver -and $plan.SelectedFirmware) {
            $firmwareLabel = 'Firmware'
            if ($Device.Driver -ieq 'bnxtnet') { $firmwareLabel = 'Firmware package' }
            $firmware = ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName $Device.Driver -FirmwareVersion $Device.FirmwareVersion
            if (-not $firmware) { $firmware = 'Not reported' }
            $comparison = [PSCustomObject]@{ label = 'Proposed upgrade combination'; columns = @('Component', 'Installed', "Proposed ESX $EsxDestinationVersion combination"); rows = @(
                ,@($firmwareLabel, $firmware, $plan.SelectedFirmware)
                ,@('Driver', $installedDriver, $plan.SelectedDriver)
            ) }
            $reason = $plan.SelectionReason
            $nextStep = 'Verify this combination and the vendor update procedure, then include the firmware and driver in the host upgrade plan.'
            if ($plan.PSObject.Properties['CurrentPairing']) {
                $nextStep = 'Confirm the vendor update sequence and verify the driver in the planned ESX image.'
                $hasSharedPair = $plan.CurrentPairing -eq 'SamePair' -and -not $Device.Restricted
                if ($hasSharedPair -and $plan.CurrentRelease -ne (ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $EsxDestinationVersion)) {
                    $summary = "Target driver and firmware certified for both ESX $($plan.CurrentRelease) and $EsxDestinationVersion"
                    $comparison.columns = @('Component', 'Installed', 'Recommended')
                    $nextStep = 'If staging this pair before the ESX upgrade, confirm the vendor update sequence. Verify the driver in the planned ESX image.'
                    $reason = ''
                } else {
                    $currentLabel = if ($plan.CurrentRelease) { "Current ESX $($plan.CurrentRelease)" } else { 'Current ESX release' }
                    $currentDriver = if ($plan.CurrentDriver) { $plan.CurrentDriver } else { '—' }
                    $currentFirmware = if ($plan.CurrentDriver) { $plan.SelectedFirmware }
                    elseif ($plan.CurrentPairing -eq 'NoSharedFirmware') { 'No matching firmware listed' }
                    else { 'Unverified' }
                    $comparison.columns = @('Component', 'Installed', $currentLabel, "Target ESX $EsxDestinationVersion")
                    $comparison.rows = @(
                        ,@($firmwareLabel, $firmware, $currentFirmware, $plan.SelectedFirmware)
                        ,@('Driver', $installedDriver, $currentDriver, $plan.SelectedDriver)
                    )
                    if ($hasSharedPair) {
                        $description = "$description $reason"
                        $reason = ''
                    }
                }
            }
        }
        if ($Device.Restricted) {
            $summary = 'Review vendor restrictions before upgrading'
            $description = $Device.Restricted
            $nextStep = 'Resolve the vendor restrictions and verify the supported configuration before planning the upgrade.'
        }
        if ($action) {
            $action.comparison = $comparison
            $action.reason = $reason
        } else {
            $action = [PSCustomObject]@{ description = $description; nextStep = $nextStep; reason = $reason; url = [String]$Device.SourceLink; comparison = $comparison; copyText = '' }
        }
    }
    $groups += [PSCustomObject]@{ label = 'Installed versions'; items = $installed; collapsed = $true }
    if ($Device.UpgradePlan -and @($Device.UpgradePlan.Alternatives).Count -gt 0) {
        $groups += [PSCustomObject]@{ label = "Certified combinations for ESX $EsxDestinationVersion"; items = @($Device.UpgradePlan.Alternatives); collapsed = $true }
    } elseif ($Device.SupportedDriver) {
        $groups += [PSCustomObject]@{ label = "Certified drivers for ESX $EsxDestinationVersion"; items = @($Device.SupportedDriver); collapsed = $true }
    }
    if ($Device.Source) {
        $groups += [PSCustomObject]@{ label = 'Certification evidence'; items = @('Evaluated offline using the local JSON export.', $Device.Source, $Device.SourceSnapshot) | Where-Object { $_ }; collapsed = $true }
    }
    if ($Device.FirmwareAdvisory) {
        $firmwareAction = 'Confirm the fixed firmware and driver with the hardware vendor. Apply the supported pair and verify host and VM connectivity. Rerun VCF Upgrade PreCheck.'
        if ($Device.Status -eq 'Certified' -and -not $Device.Restricted) {
            $summary = 'Review bnxtnet packet loss'
            $action.description = 'KB 460367 documents intermittent packet loss with this firmware.'
            $action.nextStep = $firmwareAction
            $action.url = 'https://knowledge.broadcom.com/external/article/460367'
        } else {
            $groups += [PSCustomObject]@{
                label = 'Known firmware issue'
                items = @($firmwareAction, '[Resolve bnxtnet packet loss (KB 460367)](https://knowledge.broadcom.com/external/article/460367)')
            }
        }
    }
    if ($Device.SourceLink -and $Device.SourceLink -ne $action.url) {
        $groups += [PSCustomObject]@{ label = 'Compatibility Guide reference (manual verification)'; items = @($Device.SourceLink) }
    }
    if ($Device.Restricted) { $groups += [PSCustomObject]@{ label = 'Vendor restriction'; items = @($Device.Restricted) } }
    return [PSCustomObject]@{ kind = 'details'; open = ($Device.Status -ne 'Certified' -or [Bool]$Device.Restricted -or [Bool]$Device.FirmwareAdvisory); summary = $summary; action = $action; groups = $groups }
}
function Initialize-VcfUpgradePrecheckEsxIoHardwareInventory {
    <#
        .SYNOPSIS
        Collects selected hardware before loading IO assessment reference data and workers.
        .DESCRIPTION
        Keeps completed assessment runspaces and HCL reference graphs out of subsequent
        vCenter collector admission. Retains scoped inventory and independent collection errors.
        .PARAMETER Context
        Run context owning connections and durable hardware inventory.
        .PARAMETER EsxDestinationVersion
        Target used by the existing uncertified-server exclusion.
        .PARAMETER MaxConcurrentHosts
        Configured host concurrency upper bound.
        .PARAMETER VCenterFqdn
        Selected vCenters in assessment order.
        .OUTPUTS
        [Hashtable] Host inventory, collection start time and any collection error per vCenter.
        .EXAMPLE
        $inventory = Initialize-VcfUpgradePrecheckEsxIoHardwareInventory -Context $context -EsxDestinationVersion '9.1' -VCenterFqdn $servers
        .NOTES
        Collector batch size, process concurrency and retry policy remain unchanged.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$EsxDestinationVersion,
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$VCenterFqdn
    )

    $inventory = @{}
    $section = 'IoDevices'
    $selected = @($Context.HardwareCheckIds)
    if ($Context.PSObject.Properties['HardwareCheckIds'] -and ($selected.Count -eq 0 -or 'vsan_hcl_compliance' -in $selected)) { $section = 'Devices' }
    foreach ($server in $VCenterFqdn) {
        $state = [PSCustomObject]@{ Hosts=@(); StartedAt=Get-Date; Error=$null; AssessmentConcurrency=$MaxConcurrentHosts }
        $inventory[$server] = $state
        try {
            Assert-VcfUpgradePrecheckNoMemoryPressure
            if ($Context.HardwareCollectorCleanupFailure) { throw [InvalidOperationException]::new([String]$Context.HardwareCollectorCleanupFailure) }
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            $state.Hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $server)
            $reachableHosts = @($state.Hosts | Where-Object {
                -not (Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $server -VMHost $_)
            })
            if ($reachableHosts.Count -gt 0) {
                Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $server -VMHost $reachableHosts -MaxConcurrentHosts $MaxConcurrentHosts -Section Platform
                Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $server -VMHost $reachableHosts -MaxConcurrentHosts $MaxConcurrentHosts -IoEsxVersion $EsxDestinationVersion -Section $section
            }
            $setting = Get-VcfUpgradePrecheckHardwareCollectionSetting -Context $Context
            $prefetched = $setting.Mode -eq 'Isolated' -or ($setting.Mode -eq 'Automatic' -and ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -or $state.Hosts.Count -ge 64))
            if ($prefetched) { $state.AssessmentConcurrency = 1 }
        } catch { $state.Error = $_.Exception }
    }
    return $inventory
}
function Test-VcfEsxIoDeviceCompatibility {

    <#
        .SYNOPSIS
        Checks every host's NICs, HBAs and memory-tiering drives against the Broadcom Compatibility Guide for the target ESX release.

        .DESCRIPTION
        Matches each device's exact PCI identity against the bundled Compatibility Guide IO snapshot, entirely offline, and
        verifies that a target driver is listed and that installed NIC firmware works with a target driver. Installed driver
        differences are informational because the OS upgrade can supply a new driver. Drives used by memory tiering are checked
        against the separate memory-tiering snapshot using exact PCI and model identity, target driver and installed firmware,
        excluding drives claimed by vSAN because the vSAN HCL check covers them. Unmatched devices warn. Skips hosts whose
        server model is not certified for the target release and nested lab hosts with both VMware PVSCSI and vmxnet3 adapters.
        HBA firmware is not checked. Reports 'Skipped' when the snapshot is unavailable or no device was evaluated. Results
        are returned per domain using New-VcfUpgradePrecheckPerDomainResult, with one detail entry per host.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional display name for the check. If omitted, defaults to the catalog display name for 'esx_io_device_compatibility'.

        .PARAMETER EsxDestinationVersion
        The ESX release family to evaluate against, for example '9.0' or '9.1'. Defaults to '9.1'.

        .PARAMETER MaxConcurrentHosts
        Maximum platform and device collector concurrency (1-50), default 10. Prefetched assessment uses the existing session; paths collecting on demand retain host concurrency.

        .PARAMETER VcfDestinationRelease
        Optional selected VCF destination; resolves the ESX target from its release metadata.

        .EXAMPLE
        Test-VcfEsxIoDeviceCompatibility -Context $context -EsxDestinationVersion '9.1'

        .OUTPUTS
        [PSObject[]] Array of per-domain check result objects created by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion = '9.1',
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_io_device_compatibility'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area ESX -Status Error `
            -Remediation 'Review the target discovery error and verify the selected vCenter targets in the scan setup. Rerun the check.' `
            -Exception $_.Exception.Message -ValidationCriteria $catalogEntry.validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $target = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $EsxDestinationVersion
    if ([String]::IsNullOrWhiteSpace($target)) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -DisplayName $displayName `
            -Detail "Could not resolve the ESX release for VCF $VcfDestinationRelease. Hardware compatibility is unverified." `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    if (-not [String]::IsNullOrWhiteSpace($target)) {
        $targetFamily = [Regex]::Match($target, '^\d+\.\d+').Value
        $EsxDestinationVersion = if ($targetFamily -and $targetFamily -notlike '8.*') { $targetFamily } else { $target }
    }

    $snapshotAvailable = (Get-VcfUpgradePrecheckEsxIoCompatibilityIndex).Count -gt 0 -or (Get-VcfUpgradePrecheckEsxMemoryTierCompatibilityIndex).Count -gt 0
    $inventory = @{}
    if ($snapshotAvailable) {
        $inventory = Initialize-VcfUpgradePrecheckEsxIoHardwareInventory -Context $Context -EsxDestinationVersion $EsxDestinationVersion -VCenterFqdn $vcenterFqdns -MaxConcurrentHosts $MaxConcurrentHosts
    }
    $referenceData = $null
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            if (-not $snapshotAvailable) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Skipped'; Detail = 'The bundled IO and memory-tiering compatibility data is unavailable, so NICs, HBAs and memory-tiering drives were not evaluated.'; HostDetails = @(); HostDetailsLabel = 'Summary' }
            } else {
                $iterationStartedAt = $inventory[$vcenterFqdn].StartedAt
                if ($null -ne $inventory[$vcenterFqdn].Error) { throw $inventory[$vcenterFqdn].Error }
                $hosts = @($inventory[$vcenterFqdn].Hosts)
                if ($hosts.Count -eq 0) {
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = 'No ESX hosts found.'; Remediation = "Verify that $vcenterFqdn manages the ESX hosts in scope and that the scan account can list them. Rerun the check."; HostDetails = @(); HostDetailsLabel = 'Summary' }
                } else {
                    if ($null -eq $referenceData) { $referenceData = Get-VcfUpgradePrecheckVsanHclReferenceData -Refresh }
                    $hostDetails = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $vcenterFqdn -WorkItem $hosts `
                        -WorkItemParameterName VMHost -CommandName 'Get-VcfUpgradePrecheckEsxIoDeviceHostDetail' `
                        -CommandParameters @{ Context = $Context; EsxDestinationVersion = $EsxDestinationVersion; ReferenceData = $referenceData } -MaxConcurrentHosts $inventory[$vcenterFqdn].AssessmentConcurrency)
                    Write-VcfUpgradePrecheckEsxIoDataGapLog -HostDetail $hostDetails -EsxDestinationVersion $EsxDestinationVersion
                    $rollup = Resolve-VcfUpgradePrecheckEsxIoDeviceOutcome -HostDetail $hostDetails -EsxDestinationVersion $EsxDestinationVersion
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $rollup.Status; Detail = $rollup.Detail; HostDetails = $rollup.HostDetails; HostDetailsLabel = 'Summary'; SkipReasonTag = $rollup.SkipReasonTag }
                }
            }
        } catch {
            $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $vcenterFqdn -Evidence 'ESX I/O hardware inventory'
            if ($Context.HardwareCollectorCleanupFailure -eq $_.Exception.Message) {
                $failure.Status = 'Error'
                $failure.Detail = $_.Exception.Message
                $failure.Remediation = 'Review the hardware collector shutdown in the engine log before retrying the scan.'
            }
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $failure.Status; Detail = $failure.Detail; Remediation = $failure.Remediation; HostDetails = @(); HostDetailsLabel = 'Summary' }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId -StartedAt $startedAt
}
