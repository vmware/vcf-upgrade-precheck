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
#region EsxMemoryTierCompatibilityHelpers

$Script:VcfUpgradePrecheckEsxMemoryTierIndexCache = $null

function ConvertTo-VcfUpgradePrecheckEsxMemoryTierSnapshotEntry {

    <#
        .SYNOPSIS
        Converts a memory-tiering Guide response into an offline certification entry.
        .DESCRIPTION
        Retains exact identities, release-specific driver/firmware pairs, minimum firmware and qualification notes.
        .PARAMETER Detail
        Parsed Guide viewDetails data.
        .PARAMETER Row
        Guide viewResults row.
        .OUTPUTS
        [PSCustomObject] certification entry, verdict or report row.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxMemoryTierSnapshotEntry -Row $row -Detail $detail
        .NOTES
        Memory-tiering certification is independent of IO and vSAN certification.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Detail,
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $fields = @{}
    foreach ($field in @($Detail.details | ForEach-Object { $_.subsections } | Where-Object { $_.type -eq 'kv' } | ForEach-Object { $_.fields })) {
        $fields[[String]$field.displayKey] = @($field.fieldValues)[0]
    }
    $releases = [Ordered]@{}
    $table = @($Detail.details | ForEach-Object { $_.subsections } | Where-Object { $_.type -eq 'table' } | ForEach-Object { $_.fieldValues })
    foreach ($item in $table) {
        $family = [Regex]::Match([String]$item.release, '^ESXi ((?:9|[1-9]\d+)\.\d+)$').Groups[1].Value
        if (-not $family) { continue }
        if (-not $releases.Contains($family)) { $releases[$family] = [System.Collections.Generic.List[PSObject]]::new() }
        $driver = [Regex]::Match([String]$item.deviceDriver, '^(\S+)\s+(.+)$')
        $releases[$family].Add([PSCustomObject]@{ Driver = $driver.Groups[1].Value; Version = $driver.Groups[2].Value
            Firmware = @([String]$item.firmwareVersion | Where-Object { $_ }); MinimumFirmware = [String]$item.minimumFirmwareVersion
            Notes = [String]$item.notes; DriverType = [String]$item.driverType })
    }
    if ($releases.Count -eq 0) { return }
    $ids = @{}
    foreach ($key in @('vid', 'did', 'svid', 'ssid')) {
        $value = ([String]$fields[$key]).Trim().ToLowerInvariant()
        if ($value -notmatch '^[0-9a-f]{4}$') { throw [System.IO.InvalidDataException]::new("Memory-tiering entry $($Row.uuid) has invalid $key.") }
        $ids[$key] = $value
    }
    if ([String]::IsNullOrWhiteSpace([String]$fields.model)) { throw [System.IO.InvalidDataException]::new("Memory-tiering entry $($Row.uuid) has no model.") }
    return [PSCustomObject]@{ Uuid = [String]$Row.uuid; Vid = $ids.vid; Did = $ids.did; Svid = $ids.svid; Ssid = $ids.ssid
        Brand = [String]$fields.partnerName; Model = [String]$fields.model; ProductId = [String]$fields.productId
        Capacity = [String]$fields.capacity; DeviceType = 'Memory tiering'; Restricted = [String]$fields.notes
        SupportedEsx = @($releases.Keys | Sort-Object); Releases = [PSCustomObject]$releases
        RefreshSignature = (@($Row.supportedReleases | Sort-Object) -join ',') }
}
function Get-VcfUpgradePrecheckEsxMemoryTierCompatibilityIndex {

    <#
        .SYNOPSIS
        Loads memory-tiering certifications into a cached exact PCI tuple index.
        .DESCRIPTION
        All entries sharing a tuple are retained; drive identity resolves variants.
        .OUTPUTS
        [Hashtable] PCI tuple index.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMemoryTierCompatibilityIndex
        .NOTES
        Memory-tiering certification is independent of IO and vSAN certification.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (

    )

    if ($null -eq $Script:VcfUpgradePrecheckEsxMemoryTierIndexCache) {
        $index = @{}
        $entries = @(Get-VcfUpgradePrecheckEsxHardwareDataFile -FileName 'EsxMemoryTierCompatibility.json' -Description 'ESX memory-tiering compatibility data')
        $snapshot = ''
        if ($entries.Count -gt 0) { $snapshot = (Get-VcfUpgradePrecheckEsxHardwareSnapshotSentence -FileName 'EsxMemoryTierCompatibility.json').Trim() }
        foreach ($entry in $entries) {
            $entry | Add-Member -NotePropertyName SourceSnapshot -NotePropertyValue $snapshot -Force
            $key = "$($entry.Vid)|$($entry.Did)|$($entry.Svid)|$($entry.Ssid)"
            if (-not $index.ContainsKey($key)) { $index[$key] = [System.Collections.Generic.List[PSObject]]::new() }
            $index[$key].Add($entry)
        }
        $index | Add-Member -NotePropertyName CoveredEsxFamilies -NotePropertyValue @(Get-VcfUpgradePrecheckEsxSnapshotFamily -Entry $entries)
        $Script:VcfUpgradePrecheckEsxMemoryTierIndexCache = $index
    }
    return $Script:VcfUpgradePrecheckEsxMemoryTierIndexCache
}
function Resolve-VcfUpgradePrecheckEsxMemoryTierEntry {

    <#
        .SYNOPSIS
        Evaluates target-release driver and installed firmware evidence.
        .DESCRIPTION
        Alphanumeric firmware is compared exactly. Minimum-only evidence and qualification notes require vendor confirmation.
        .PARAMETER Drive
        Cached drive inventory, including installed firmware revision.
        .PARAMETER Entry
        Matched memory-tiering snapshot entry.
        .PARAMETER EsxVersion
        Destination ESX release family.
        .OUTPUTS
        [PSCustomObject] certification entry, verdict or report row.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxMemoryTierEntry -Entry $entry -Drive $drive -EsxVersion 9.1
        .NOTES
        Memory-tiering certification is independent of IO and vSAN certification.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Drive,
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion
    )

    $rows = @($Entry.Releases.$EsxVersion | Where-Object { $_ })
    if ($rows.Count -eq 0) { return New-VcfUpgradePrecheckEsxIoVerdict -Status NotCertifiedForRelease }
    $drivers = @($rows | Where-Object { $_.Driver -and $_.Version })
    $driverNames = @($drivers | ForEach-Object { "$($_.Driver) $($_.Version)" } | Select-Object -Unique)
    $firmware = @($drivers | ForEach-Object { $_.Firmware } | Where-Object { $_ } | Select-Object -Unique)
    $installed = ([String]$Drive.Revision).Trim()
    $matched = @($drivers | Where-Object { $installed -and @($_.Firmware | Where-Object { $_ -ieq $installed }).Count -gt 0 })
    $unqualified = @($matched | Where-Object { -not $_.Notes })
    $status = 'Unknown'
    if ($unqualified.Count -gt 0 -and -not $Entry.Restricted) { $status = 'Certified' }
    elseif ($drivers.Count -gt 0 -and $installed -and $firmware.Count -gt 0 -and $matched.Count -eq 0 -and @($drivers | Where-Object { $_.MinimumFirmware }).Count -eq 0) { $status = 'FirmwareNotCertified' }
    $verdict = New-VcfUpgradePrecheckEsxIoVerdict -Status $status -SupportedDriver $driverNames -SupportedFirmware $firmware -FirmwareEvaluated ($installed -ne '')
    $alternatives = @($drivers | ForEach-Object {
        $text = "$($_.Driver) $($_.Version) / firmware $(@($_.Firmware) -join ', ')"
        if ($_.MinimumFirmware) { $text += "; minimum firmware $($_.MinimumFirmware) (vendor version ordering requires confirmation)" }
        if ($_.Notes) { $text += "; $($_.Notes)" }
        $text
    })
    $recommendation = switch ($status) {
        'Certified' { 'Installed firmware is certified with a target driver. Confirm the destination image supplies a listed driver.' }
        'FirmwareNotCertified' { 'Installed firmware is not listed for the target. Confirm a certified firmware and upgrade sequence with the vendor.' }
        default { 'Could not verify firmware or release qualifications. Confirm the listed pairs, minimum firmware and certification notes with the vendor.' }
    }
    $verdict | Add-Member -NotePropertyName UpgradePlan -NotePropertyValue ([PSCustomObject]@{ Recommendation = $recommendation; Alternatives = $alternatives })
    return $verdict
}
function Resolve-VcfUpgradePrecheckEsxMemoryTierDevice {

    <#
        .SYNOPSIS
        Matches a tiering drive using exact PCI and drive model or product identity.
        .DESCRIPTION
        No generic PCI, fuzzy model or vSAN fallback can establish memory-tiering certification. Ambiguous identities remain unverified.
        .PARAMETER Adapter
        Owning NVMe adapter, when available.
        .PARAMETER Drive
        Cached drive inventory, including exact model and capacity.
        .PARAMETER EsxVersion
        Destination ESX release family.
        .OUTPUTS
        [PSCustomObject] certification entry, verdict or report row.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxMemoryTierDevice -Drive $drive -Adapter $adapter -EsxVersion 9.1
        .NOTES
        Memory-tiering certification is independent of IO and vSAN certification.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [PSObject]$Drive,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion
    )

    $esxFamily = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    $index = Get-VcfUpgradePrecheckEsxMemoryTierCompatibilityIndex
    $key = "$($Adapter.VendorId)|$($Adapter.DeviceId)|$($Adapter.SubVendorId)|$($Adapter.SubDeviceId)".ToLowerInvariant()
    if ($esxFamily -notin $index.CoveredEsxFamilies -or $key -notmatch '^[0-9a-f]{4}\|[0-9a-f]{4}\|[0-9a-f]{4}\|[0-9a-f]{4}$' -or [String]::IsNullOrWhiteSpace($Drive.Model)) {
        return New-VcfUpgradePrecheckEsxIoVerdict -Status Unknown
    }
    $model = ([String]$Drive.Model).Trim()
    $candidates = @($index[$key] | Where-Object { $_ -and ($model -ieq ([String]$_.Model).Trim() -or ($_.ProductId -and $model -ieq ([String]$_.ProductId).Trim())) })
    if ($Drive.CapacityMiB -gt 0) {
        $bytes = [Double]$Drive.CapacityMiB * 1MB
        $candidates = @($candidates | Where-Object {
            $capacity = [Regex]::Match([String]$_.Capacity, '^(\d+(?:\.\d+)?) GB$')
            if (-not $capacity.Success) { return $true }
            $expectedBytes = [Double]::Parse($capacity.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture) * 1000000000
            # Nominal decimal capacities differ slightly from the namespace capacity reported in MiB.
            [Math]::Abs($bytes - $expectedBytes) -le $expectedBytes * 0.01
        })
    }
    if ($candidates.Count -eq 0) { return New-VcfUpgradePrecheckEsxIoVerdict -Status NotListed }
    if ($candidates.Count -ne 1) { return New-VcfUpgradePrecheckEsxIoVerdict -Status Unknown }
    $entry = $candidates[0]
    $verdict = Resolve-VcfUpgradePrecheckEsxMemoryTierEntry -Entry $entry -Drive $Drive -EsxVersion $esxFamily
    $verdict | Add-Member -NotePropertyMembers @{ Source = 'Memory Tiering Compatibility Guide'
        SourceSnapshot = $entry.SourceSnapshot
        SourceLink = "https://compatibilityguide.broadcom.com/detail?program=memorytier&productId=$($entry.Uuid)&persona=live" }
    if ($entry.Restricted) { $verdict.Restricted = $entry.Restricted }
    return $verdict
}
function Get-VcfUpgradePrecheckEsxMemoryTierDeviceRow {

    <#
        .SYNOPSIS
        Builds an IO check row for a drive in use by memory tiering.
        .DESCRIPTION
        Unmatched and unverified hardware is logged at DEBUG without host names, serial numbers or disk identifiers.
        .PARAMETER Adapter
        Owning NVMe adapter, when available.
        .PARAMETER Drive
        Cached drive inventory row.
        .PARAMETER EsxVersion
        Destination ESX release family.
        .OUTPUTS
        [PSCustomObject] certification entry, verdict or report row.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxMemoryTierDeviceRow -Drive $drive -Adapter $adapter -EsxVersion 9.1
        .NOTES
        Memory-tiering certification is independent of IO and vSAN certification.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [PSObject]$Drive,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion
    )

    $verdict = Resolve-VcfUpgradePrecheckEsxMemoryTierDevice -Drive $Drive -Adapter $Adapter -EsxVersion $EsxVersion
    if ($verdict.Status -in @('NotListed', 'Unknown')) {
        Write-LogMessage -Type DEBUG -Message "ESX memory tiering data gap: status=$($verdict.Status) vendorId=$($Adapter.VendorId) deviceId=$($Adapter.DeviceId) subVendorId=$($Adapter.SubVendorId) subDeviceId=$($Adapter.SubDeviceId) vendor=`"$($Drive.Vendor)`" model=`"$($Drive.Model)`" capacityMiB=$($Drive.CapacityMiB) driver=`"$($Adapter.Driver)`" driverVersion=`"$($Adapter.DriverVersion)`" firmware=`"$($Drive.Revision)`" target=$EsxVersion"
    }
    return [PSCustomObject]@{ Name = $Drive.Name; Category = 'Memory tiering'; Vendor = $Drive.Vendor; Model = $Drive.Model
        VendorId = [String]$Adapter.VendorId; DeviceId = [String]$Adapter.DeviceId; SubVendorId = [String]$Adapter.SubVendorId; SubDeviceId = [String]$Adapter.SubDeviceId
        Driver = [String]$Adapter.Driver; DriverVersion = [String]$Adapter.DriverVersion; FirmwareVersion = $Drive.Revision
        CapacityMiB = $Drive.CapacityMiB; Status = $verdict.Status; Restricted = $verdict.Restricted
        SupportedDriver = @($verdict.SupportedDriver) -join ', '; SupportedFirmware = @($verdict.SupportedFirmware) -join ', '
        FirmwareEvaluated = $verdict.FirmwareEvaluated; UpgradePlan = $verdict.UpgradePlan
        Source = $verdict.Source; SourceSnapshot = $verdict.SourceSnapshot; SourceLink = $verdict.SourceLink }
}

#endregion
