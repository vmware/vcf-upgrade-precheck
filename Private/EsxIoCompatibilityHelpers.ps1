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
#region EsxIoCompatibilityHelpers

$Script:VcfUpgradePrecheckEsxIoCompatibilityIndexCache = $null
$Script:VcfUpgradePrecheckEsxIoVsanNicCandidateCache = @{}

function Get-VcfUpgradePrecheckEsxIoCompatibilityIndex {

    <#
        .SYNOPSIS
        Loads the shipped Compatibility Guide IO snapshot (Data/EsxHardware/EsxIoCompatibility.json) into a cached PCI tuple index.

        .DESCRIPTION
        Keys are 'vid|did|svid|ssid' in lowercase 4-hex form. Every entry sharing a tuple is kept, in file order.

        .OUTPUTS
        [Hashtable] mapping each tuple key to an array of entries, or an empty hashtable if the snapshot is unavailable.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckEsxIoCompatibilityIndexCache) {
        $index = @{}
        $entries = @(Get-VcfUpgradePrecheckEsxHardwareDataFile -FileName 'EsxIoCompatibility.json' -Description 'ESX IO compatibility data')
        foreach ($entry in $entries) {
            $key = "$($entry.Vid)|$($entry.Did)|$($entry.Svid)|$($entry.Ssid)"
            if (-not $index.ContainsKey($key)) { $index[$key] = [System.Collections.Generic.List[PSObject]]::new() }
            $index[$key].Add($entry)
        }
        $index | Add-Member -NotePropertyName CoveredEsxFamilies -NotePropertyValue @(Get-VcfUpgradePrecheckEsxSnapshotFamily -Entry $entries)
        $Script:VcfUpgradePrecheckEsxIoCompatibilityIndexCache = $index
    }
    return $Script:VcfUpgradePrecheckEsxIoCompatibilityIndexCache
}
function ConvertTo-VcfUpgradePrecheckEsxIoSnapshotEntry {

    <#
        .SYNOPSIS
        Reduces one Compatibility Guide IO viewResults row and its viewDetails response to a snapshot entry.

        .DESCRIPTION
        Keeps only ESX 9.0 and later release rows and only the fields the check consumes: PCI tuple, brand, model, device type, restricted
        link, and per release the driver name, driver version and certified firmware strings.

        .PARAMETER Row
        One element of data.fieldValues from the io program.

        .PARAMETER Detail
        The data object returned by viewDetails for the same device.

        .OUTPUTS
        [PSObject] with Uuid, Vid, Did, Svid, Ssid, Brand, Model, DeviceType, SupportedEsx, Restricted and Releases, or $null when the row
        lacks a complete PCI tuple or lists no ESX 9.0 or later release.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Detail,
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $ids = @{}
    $pciFields = @('VID', 'DID', 'SVID', 'SSID')
    foreach ($item in @($Row.hoverData)) {
        $field = [String]$item.displayName
        if ($field -notin $pciFields) { continue }
        $value = ([String]$item.value).Trim().ToLowerInvariant()
        if ($ids.ContainsKey($field) -and $ids[$field] -cne $value) { return $null }
        $ids[$field] = $value
    }
    if ($pciFields | Where-Object { [String]::IsNullOrWhiteSpace($ids[$_]) }) { return $null }

    $supported = @(@($Row.supportedReleases) | ForEach-Object { [Regex]::Match([String]$_.name, '^ESXi ((?:9|[1-9]\d+)\.\d+)$').Groups[1].Value } | Where-Object { $_ } | Sort-Object -Unique)
    if ($supported.Count -eq 0) { return $null }

    $releases = [Ordered]@{}
    $table = @(@($Detail.details) | ForEach-Object { @($_.subsections) } | Where-Object { $_.type -eq 'table' } | ForEach-Object { @($_.fieldValues) })
    foreach ($tableRow in $table) {
        $family = [Regex]::Match([String]$tableRow.release, '^ESXi ((?:9|[1-9]\d+)\.\d+)$').Groups[1].Value
        if (-not $family) { continue }
        if (-not $releases.Contains($family)) { $releases[$family] = [System.Collections.Generic.List[PSObject]]::new() }
        $firmware = @(@($tableRow.firmwareVersion, $tableRow.additionalFirmwareVersion) | ForEach-Object { ([String]$_).Trim() } | Where-Object { $_ })
        $releases[$family].Add([PSCustomObject]@{ Driver = [String]$tableRow.driverName; Version = [String]$tableRow.driverVersion; Firmware = $firmware })
    }

    $restrictedUrls = @($Row.'_' | ForEach-Object { [String]$_.url } | Where-Object { $_ } | Sort-Object -Unique)
    $models = @($Row.model | ForEach-Object { [String]$_.name } | Where-Object { $_ } | Sort-Object -Unique)
    return [PSCustomObject]@{
        Uuid         = [String]$Row.uuid
        Vid          = $ids['VID']
        Did          = $ids['DID']
        Svid         = $ids['SVID']
        Ssid         = $ids['SSID']
        Brand        = [String]$Row.brandName
        Model        = $models -join ', '
        DeviceType   = (@($Row.deviceType) -join ',')
        SupportedEsx = $supported
        Restricted   = $restrictedUrls -join '; '
        Releases     = [PSCustomObject]$releases
    }
}
function New-VcfUpgradePrecheckEsxIoVerdict {

    <#
        .SYNOPSIS
        Builds the verdict object returned by the ESX IO device resolvers.

        .PARAMETER Status
        'Certified', 'FirmwareNotCertified', 'NotCertifiedForRelease', 'NotListed' or 'Unknown'.

        .PARAMETER Restricted
        Knowledge Base link of a restricted entry, or an empty string.

        .PARAMETER SupportedDriver
        Driver name and version strings the Guide certifies for the release.

        .PARAMETER SupportedFirmware
        Firmware strings the Guide certifies for the matched driver version.

        .PARAMETER FirmwareEvaluated
        Whether firmware took part in the verdict.

        .OUTPUTS
        [PSObject] verdict.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [Bool]$FirmwareEvaluated = $false,
        [Parameter(Mandatory = $false)] [String]$Restricted = '',
        [Parameter(Mandatory = $true)] [ValidateSet('Certified', 'FirmwareNotCertified', 'NotCertifiedForRelease', 'NotListed', 'Unknown')] [String]$Status,
        [Parameter(Mandatory = $false)] [String[]]$SupportedDriver = @(),
        [Parameter(Mandatory = $false)] [String[]]$SupportedFirmware = @()
    )

    return [PSCustomObject]@{
        Status            = $Status
        Restricted        = $Restricted
        SupportedDriver   = @($SupportedDriver)
        SupportedFirmware = @($SupportedFirmware)
        FirmwareEvaluated = $FirmwareEvaluated
    }
}
function ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware {

    <#
        .SYNOPSIS
        Extracts the Broadcom firmware package version used by the Guide.
        .DESCRIPTION
        bnxtnet inventory can contain a device version and a package version after "pkg".
        Use the package version for bnxtnet and the complete string for other drivers.
        .PARAMETER DriverName
        Installed NIC driver name.
        .PARAMETER FirmwareVersion
        Firmware text reported by ESX.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName bnxtnet -FirmwareVersion '218.0.0 / pkg 22.1.0'
        .OUTPUTS
        [String] trimmed comparison version.
        .NOTES
        Does not infer equivalence between different numeric firmware versions.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion
    )

    $version = "$FirmwareVersion".Trim()
    if ("$DriverName".Trim() -ieq 'bnxtnet' -and $version -match '(?i)\bpkg\s*(\S.*?)\s*$') { return $Matches[1].Trim() }
    return $version
}
function Get-VcfUpgradePrecheckEsxIoVsanNicCandidate {

    <#
        .SYNOPSIS
        Converts exact vSAN NIC HCL matches into target-driver entries for the IO check.
        .DESCRIPTION
        Uses the shared cached PCI index and only rdmanic entries. Controller entries, partial
        tuples and model-name similarity cannot establish a NIC match. The HCL driver name
        bnxtroce maps to the host driver name bnxtnet. Firmware
        remains paired with its release and driver. vSAN architecture compliance stays with the
        vSAN check; this fallback establishes ESX driver/firmware support only.
        .PARAMETER PciKey
        Complete normalized vendor, device, subvendor and subdevice tuple.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxIoVsanNicCandidate -PciKey '14e4|16d6|14e4|1202'
        .OUTPUTS
        [PSCustomObject] entries in IO snapshot shape, with certification source and snapshot metadata.
        .NOTES
        Called only when the IO snapshot has neither an exact nor a generic match.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$PciKey
    )

    if ($PciKey -notmatch '^[0-9a-f]{4}\|[0-9a-f]{4}\|[0-9a-f]{4}\|[0-9a-f]{4}$') { return }
    if ($Script:VcfUpgradePrecheckEsxIoVsanNicCandidateCache.ContainsKey($PciKey)) { return $Script:VcfUpgradePrecheckEsxIoVsanNicCandidateCache[$PciKey] }
    $index = Get-VcfUpgradePrecheckVsanHclDataIndex
    $candidates = @($index[$PciKey] | Where-Object { $_.BcgProgram -eq 'rdmanic' })
    if ($candidates.Count -eq 0) { $Script:VcfUpgradePrecheckEsxIoVsanNicCandidateCache[$PciKey] = @(); return }
    $snapshot = Get-VcfUpgradePrecheckVsanHclSnapshotSentence
    $converted = @(foreach ($entry in $candidates) {
        $releaseData = Get-VcfUpgradePrecheckVsanHclEntryRelease -Entry $entry
        $releases = [Ordered]@{}
        foreach ($releaseProperty in $releaseData.PSObject.Properties) {
            $rows = @(foreach ($driverProperty in $releaseProperty.Value.drv.PSObject.Properties) {
                $driver = $driverProperty.Name
                if ($driver -eq 'bnxtroce') { $driver = 'bnxtnet' }
                foreach ($versionProperty in $driverProperty.Value.PSObject.Properties) {
                    [PSCustomObject]@{ Driver = $driver; Version = $versionProperty.Name; Firmware = @($versionProperty.Value.fws | Where-Object { -not [String]::IsNullOrWhiteSpace($_.fw) } | ForEach-Object { $_.fw.Trim() }) }
                }
            })
            $releases[$releaseProperty.Name] = $rows
        }
        [PSCustomObject]@{ Uuid = "vsan-nic-$($entry.id)"; Releases = [PSCustomObject]$releases; Restricted = ''
            Source = 'vSAN NIC HCL'; SourceSnapshot = $snapshot.Trim(); SourceLink = "https://compatibilityguide.broadcom.com/detail?program=rdmanic&productId=$($entry.id)&persona=live" }
    })
    $Script:VcfUpgradePrecheckEsxIoVsanNicCandidateCache[$PciKey] = $converted
    return $converted
}
function Resolve-VcfUpgradePrecheckEsxIoEntryVerdict {

    <#
        .SYNOPSIS
        Verifies target driver availability and whether installed NIC firmware works with a target driver.

        .DESCRIPTION
        Installed drivers are inventory context: an OS upgrade can supply a different driver.
        A controller passes when a complete target driver row exists. NIC firmware is compared
        with all target driver rows, so a firmware match remains paired with an available driver.

        .PARAMETER Entry
        One snapshot entry from Get-VcfUpgradePrecheckEsxIoCompatibilityIndex.

        .PARAMETER EsxFamily
        ESX release family, for example '9.1'.

        .PARAMETER DriverName
        Driver module name in use on the host.

        .PARAMETER DriverVersion
        Driver version in use on the host.

        .PARAMETER FirmwareVersion
        Firmware version in use on the host. Ignored for 'Controller' because host HBA firmware is not collected.

        .PARAMETER DeviceKind
        'Controller' or 'Network'.

        .OUTPUTS
        [PSObject] verdict from New-VcfUpgradePrecheckEsxIoVerdict.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverVersion,
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion
    )

    $restricted = [String]$Entry.Restricted
    $releaseRows = @($Entry.Releases.$EsxFamily | Where-Object { $_ })
    if ($releaseRows.Count -eq 0) {
        $status = if ($EsxFamily -in $Entry.SupportedEsx) { 'Unknown' } else { 'NotCertifiedForRelease' }
        return New-VcfUpgradePrecheckEsxIoVerdict -Status $status -Restricted $restricted
    }

    $driverRows = @($releaseRows | Where-Object { -not [String]::IsNullOrWhiteSpace($_.Driver) -and -not [String]::IsNullOrWhiteSpace($_.Version) })
    $supportedDriver = @($driverRows | ForEach-Object { "$($_.Driver) $($_.Version)" } | Select-Object -Unique)
    if ($driverRows.Count -eq 0) { return New-VcfUpgradePrecheckEsxIoVerdict -Status 'Unknown' -Restricted $restricted }
    if ($DeviceKind -eq 'Controller') {
        return New-VcfUpgradePrecheckEsxIoVerdict -Status 'Certified' -Restricted $restricted -SupportedDriver $supportedDriver
    }

    $supportedFirmware = @($driverRows | ForEach-Object { @($_.Firmware) } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    $unconstrainedRows = @($driverRows | Where-Object { @($_.Firmware | Where-Object { -not [String]::IsNullOrWhiteSpace($_) }).Count -eq 0 })
    if ($unconstrainedRows.Count -gt 0) {
        return New-VcfUpgradePrecheckEsxIoVerdict -Status 'Certified' -Restricted $restricted -SupportedDriver $supportedDriver
    }
    $hostFirmware = ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName $DriverName -FirmwareVersion $FirmwareVersion
    if ($hostFirmware -eq '') {
        return New-VcfUpgradePrecheckEsxIoVerdict -Status 'Unknown' -Restricted $restricted -SupportedDriver $supportedDriver -SupportedFirmware $supportedFirmware
    }
    $firmwareStatus = if (@($supportedFirmware | Where-Object { $_ -ieq $hostFirmware }).Count -gt 0) { 'Certified' } else { 'FirmwareNotCertified' }
    return New-VcfUpgradePrecheckEsxIoVerdict -Status $firmwareStatus -Restricted $restricted -SupportedDriver $supportedDriver -SupportedFirmware $supportedFirmware -FirmwareEvaluated $true
}
function Get-VcfUpgradePrecheckEsxIoUpgradePlan {

    <#
        .SYNOPSIS
        Lists target driver/firmware pairs and selects a planning option for a NIC.
        .DESCRIPTION
        Keeps pairs within the same Guide entry. Prefers an identical driver package and firmware
        on both releases, then firmware shared with a different driver, then installed firmware,
        then an installed driver match. Preserves Guide order on ties.
        .PARAMETER CurrentEsxVersion
        Installed ESX version; empty when inventory did not report it.
        .PARAMETER DriverName
        Installed driver module.
        .PARAMETER DriverVersion
        Installed driver version.
        .PARAMETER Entry
        The exact Guide entry used for the verdict.
        .PARAMETER EsxFamily
        Destination ESX family.
        .PARAMETER FirmwareVersion
        Installed firmware version.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxIoUpgradePlan -Entry $entry -EsxFamily '9.1' -CurrentEsxVersion '9.0'
        .OUTPUTS
        [PSCustomObject] with Recommendation, Alternatives, the selected target pair, and
        current-release pairing evidence.
        .NOTES
        An absent firmware constraint is not treated as evidence of a specific certified firmware.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverVersion,
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion
    )

    $currentFamily = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $CurrentEsxVersion
    $source = @()
    if ($currentFamily) { $source = @($Entry.Releases.$currentFamily | Where-Object { $_ -and $_.Driver -and $_.Version }) }
    $sourceHasFirmware = @($source.Firmware | Where-Object { -not [String]::IsNullOrWhiteSpace($_) }).Count -gt 0
    $target = @($Entry.Releases.$EsxFamily | Where-Object { $_ -and $_.Driver -and $_.Version })
    $installedFirmware = ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName $DriverName -FirmwareVersion $FirmwareVersion
    $pairs = @(foreach ($row in $target) {
        $driverMatch = $row.Driver -ieq $DriverName -and (Test-VcfUpgradePrecheckVsanHclDriverVersionMatch -HostVersion $DriverVersion -HclVersion $row.Version -DeviceKind Network)
        foreach ($firmware in @($row.Firmware | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })) {
            $sourceRows = @($source | Where-Object { @($_.Firmware | ForEach-Object { ([String]$_).Trim() }) -contains $firmware.Trim() })
            $exactSources = @($sourceRows | Where-Object { $_.Driver -ieq $row.Driver -and $_.Version -ieq $row.Version })
            $preferredSources = $exactSources
            if ($preferredSources.Count -eq 0) {
                $preferredSources = @($sourceRows | Where-Object { $_.Driver -ieq $DriverName -and (Test-VcfUpgradePrecheckVsanHclDriverVersionMatch -HostVersion $DriverVersion -HclVersion $_.Version -DeviceKind Network) })
                if ($preferredSources.Count -eq 0) { $preferredSources = $sourceRows }
            }
            [PSCustomObject]@{
                Text = "$($row.Driver) $($row.Version) / firmware $($firmware.Trim())"
                Driver = "$($row.Driver) $($row.Version)"
                Firmware = $firmware.Trim()
                SourceDrivers = @($preferredSources | ForEach-Object { "$($_.Driver) $($_.Version)" } | Sort-Object -Unique)
                SamePair = ($exactSources.Count -gt 0)
                Common = ($sourceRows.Count -gt 0)
                FirmwareMatch = ($firmware.Trim() -ieq $installedFirmware)
                DriverMatch = $driverMatch
            }
        }
    })
    $ranked = @($pairs | Sort-Object -Property SamePair, Common, FirmwareMatch, DriverMatch -Descending)
    $best = $ranked[0]
    $topPairs = @($ranked | Where-Object {
        $_.SamePair -eq $best.SamePair -and $_.Common -eq $best.Common -and
        $_.FirmwareMatch -eq $best.FirmwareMatch -and $_.DriverMatch -eq $best.DriverMatch
    } | Sort-Object -Property Text -Unique)
    $sourceLabel = if ($currentFamily) { "ESX $CurrentEsxVersion" } else { 'the installed ESX release' }
    $recommendation = 'No explicit driver/firmware pair is listed; confirm firmware with the device vendor.'
    $currentPairing = 'Unverified'
    $currentDriver = ''
    if ($topPairs.Count -gt 1) {
        $best = $null
        $recommendation = "$($topPairs.Count) driver and firmware combinations are equally ranked for ESX $EsxFamily."
        if (-not $sourceHasFirmware) {
            $recommendation += " Cannot verify $sourceLabel support from this snapshot."
        } elseif (-not $topPairs[0].Common) {
            $currentPairing = 'NoSharedFirmware'
            $recommendation += " No shared firmware is listed for ESX $currentFamily and $EsxFamily."
        }
        $recommendation += ' Review the listed combinations and confirm the update sequence with the vendor.'
    } elseif ($null -ne $best) {
        if ($best.Common) {
            $currentDriver = $best.SourceDrivers -join ' or '
            $currentPairing = if ($best.SamePair) { 'SamePair' } else { 'SharedFirmware' }
            $recommendation = "Proposed combination for ESX ${EsxFamily}: $($best.Text). Also certified on ESX $currentFamily with $currentDriver."
        } elseif (-not $sourceHasFirmware) {
            $recommendation = "Target option: $($best.Text). Cannot verify $sourceLabel support from this snapshot; confirm the update sequence with the vendor."
        } else {
            $currentPairing = 'NoSharedFirmware'
            $recommendation = "Target option: $($best.Text). No shared firmware is listed for ESX $currentFamily and ${EsxFamily}; confirm the update sequence with the vendor."
        }
    }
    $reason = $recommendation
    if ($currentPairing -eq 'SamePair' -and $currentFamily -eq $EsxFamily) {
        $reason = "This driver and firmware are listed for ESX $EsxFamily."
    } elseif ($currentPairing -eq 'SamePair') {
        $reason = "The same driver and firmware are listed for ESX $currentFamily and $EsxFamily."
    } elseif ($currentPairing -eq 'SharedFirmware') {
        $reason = "This firmware is also listed for ESX $currentFamily with $currentDriver. Applying it before the ESX upgrade requires confirming the source-release driver and vendor procedure."
    }
    return [PSCustomObject]@{ Recommendation = $recommendation; Alternatives = @($pairs.Text | Sort-Object -Unique)
        SelectedDriver = [String]$best.Driver; SelectedFirmware = [String]$best.Firmware; SelectionReason = $reason
        CurrentRelease = $currentFamily; CurrentDriver = $currentDriver; CurrentPairing = $currentPairing }
}
function Resolve-VcfUpgradePrecheckEsxIoDeviceCompatibility {

    <#
        .SYNOPSIS
        Looks up a host NIC or HBA on the Compatibility Guide IO snapshot for an ESX release and checks its driver and firmware.

        .DESCRIPTION
        Matches the exact (vid, did, svid, ssid) tuple and falls back to svid/ssid '0000', the same fallback the vSAN HCL
        resolver uses. Missing NICs can use an exact rdmanic tuple from the vSAN NIC HCL feed. When several entries share the tuple, every one is evaluated and the best verdict wins (Certified, then
        FirmwareNotCertified, NotCertifiedForRelease, Unknown). Tied entries retain certified
        options and restrictions without selecting one entry's upgrade plan. Host HBA
        firmware is not collected, so Controller verdicts never evaluate firmware.

        .PARAMETER CurrentEsxVersion
        Installed ESX version, used to verify firmware support across the upgrade.

        .PARAMETER VendorId
        Host PCI vendor id, lowercase 4-hex.

        .PARAMETER DeviceId
        Host PCI device id, lowercase 4-hex.

        .PARAMETER SubVendorId
        Host PCI subvendor id, lowercase 4-hex.

        .PARAMETER SubDeviceId
        Host PCI subdevice id, lowercase 4-hex.

        .PARAMETER EsxVersion
        ESX release family or version, for example '9.1'.

        .PARAMETER DriverName
        Driver module name in use on the host.

        .PARAMETER DriverVersion
        Driver version in use on the host.

        .PARAMETER FirmwareVersion
        Firmware version in use on the host (NICs only).

        .PARAMETER DeviceKind
        'Controller' (default) or 'Network'.

        .OUTPUTS
        [PSObject] verdict from New-VcfUpgradePrecheckEsxIoVerdict. 'NotListed' means no entry matched the tuple. 'Unknown' means
        input or snapshot data was missing, or driver or firmware could not be compared.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DeviceId,
        [Parameter(Mandatory = $false)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind = 'Controller',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubDeviceId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubVendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VendorId
    )

    $unknown = New-VcfUpgradePrecheckEsxIoVerdict -Status 'Unknown'
    if ([String]::IsNullOrWhiteSpace($VendorId) -or [String]::IsNullOrWhiteSpace($DeviceId)) { return $unknown }
    $esxFamily = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    if ($esxFamily -eq '') { return $unknown }

    $index = Get-VcfUpgradePrecheckEsxIoCompatibilityIndex
    $covered = $esxFamily -in $index.CoveredEsxFamilies
    $targetRelease = $esxFamily
    $pciKey = "$VendorId|$DeviceId|$SubVendorId|$SubDeviceId"
    $candidates = $null
    if ($covered) {
        $candidates = $index[$pciKey]
        if ($null -eq $candidates) { $candidates = $index["$VendorId|$DeviceId|0000|0000"] }
    }
    if ($null -eq $candidates -and $DeviceKind -eq 'Network' -and ($covered -or $esxFamily -like '8.*')) {
        $targetRelease = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $EsxVersion
        $candidates = @(Get-VcfUpgradePrecheckEsxIoVsanNicCandidate -PciKey $pciKey |
            Where-Object { $_.Releases.$targetRelease })
    }
    if (@($candidates | Where-Object { $_ }).Count -eq 0) {
        if (-not $covered) { return $unknown }
        return New-VcfUpgradePrecheckEsxIoVerdict -Status 'NotListed'
    }

    $rank = @{ Certified = 0; FirmwareNotCertified = 1; NotCertifiedForRelease = 3; Unknown = 4 }
    $verdicts = @($candidates | ForEach-Object {
        $verdict = Resolve-VcfUpgradePrecheckEsxIoEntryVerdict -Entry $_ -EsxFamily $targetRelease -DriverName $DriverName -DriverVersion $DriverVersion -FirmwareVersion $FirmwareVersion -DeviceKind $DeviceKind
        if ($DeviceKind -eq 'Network') {
            $plan = Get-VcfUpgradePrecheckEsxIoUpgradePlan -Entry $_ -EsxFamily $targetRelease -CurrentEsxVersion $CurrentEsxVersion -DriverName $DriverName -DriverVersion $DriverVersion -FirmwareVersion $FirmwareVersion
            $verdict | Add-Member -NotePropertyName UpgradePlan -NotePropertyValue $plan
            if ($_.Source) {
                $verdict | Add-Member -NotePropertyMembers @{ Source = $_.Source; SourceSnapshot = $_.SourceSnapshot; SourceLink = $_.SourceLink }
            }
        }
        $verdict
    })
    $bestRank = ($verdicts | ForEach-Object { $rank[$_.Status] } | Measure-Object -Minimum).Minimum
    $best = @($verdicts | Where-Object { $rank[$_.Status] -eq $bestRank })
    if ($best.Count -eq 1) { return $best[0] }
    $restrictions = @($best.Restricted | Where-Object { $_ } | Sort-Object -Unique)
    return New-VcfUpgradePrecheckEsxIoVerdict -Status $best[0].Status -Restricted ($restrictions -join '; ') `
        -SupportedDriver @($best.SupportedDriver | Sort-Object -Unique) `
        -SupportedFirmware @($best.SupportedFirmware | Sort-Object -Unique) `
        -FirmwareEvaluated ($false -notin $best.FirmwareEvaluated)
}

#endregion
