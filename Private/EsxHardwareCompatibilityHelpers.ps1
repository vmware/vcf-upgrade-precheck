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
#region EsxHardwareCompatibilityHelpers

$Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache = $null
$Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache = $null
$Script:VcfUpgradePrecheckEsxVendorAliasDataCache = $null

function Get-VcfUpgradePrecheckEsxHardwareDataFile {

    <#
        .SYNOPSIS
        Reads one shipped ESX hardware compatibility JSON file (Data/EsxHardware), preferring a verified downloaded interop bundle.

        .PARAMETER FileName
        File name inside the EsxHardware dataset directory.

        .PARAMETER Description
        Human-readable dataset name used in log messages.

        .OUTPUTS
        [PSObject[]] parsed content, or an empty array if the file is missing or fails to parse. Callers treat that as
        "could not confirm," never as "not compatible."
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Description,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$FileName
    )

    try {
        $snapshot = Get-VcfUpgradePrecheckInteropDataSnapshot -Dataset 'EsxHardware' -FileName $FileName
        if ($null -eq $snapshot.Content) {
            Write-LogMessage -Type WARNING -Message "No shipped $Description file found: `"$($snapshot.Path)`" not found"
            return @()
        }
        return @($snapshot.Content | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not parse $Description file `"$FileName`": $($_.Exception.Message)"
        return @()
    }
}
function Get-VcfUpgradePrecheckEsxHardwareSnapshotDate {

    <#
        .SYNOPSIS
        Reads the retrieval date recorded for one ESX hardware snapshot file (Data/EsxHardware/EsxHardwareSnapshot.json).

        .PARAMETER FileName
        Snapshot file name, for example 'EsxServerCompatibility.json'.

        .OUTPUTS
        [Object] the retrieval date as a UTC [DateTime], or $null when the date file or the entry is missing or malformed.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$FileName
    )

    $meta = @(Get-VcfUpgradePrecheckEsxHardwareDataFile -FileName 'EsxHardwareSnapshot.json' -Description 'ESX hardware snapshot date') | Select-Object -First 1
    $text = if ($meta -and $null -ne $meta.PSObject.Properties[$FileName]) { [String]$meta.$FileName } else { '' }
    $date = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($text, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal, [Ref]$date)) { return $null }
    return $date
}
function Test-VcfUpgradePrecheckEsxHardwareSnapshotStale {

    <#
        .SYNOPSIS
        Tells whether an ESX hardware snapshot is too old, or has no recorded date, to support a blocking verdict.

        .PARAMETER FileName
        Snapshot file name, for example 'EsxServerCompatibility.json'.

        .PARAMETER MaxAgeDays
        Oldest acceptable age in whole days. Defaults to 14.

        .PARAMETER Now
        Reference time. Defaults to the current UTC time.

        .OUTPUTS
        [Boolean] $true when the snapshot is older than MaxAgeDays or its date is unknown.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$FileName,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$MaxAgeDays = 14,
        [Parameter(Mandatory = $false)] [DateTime]$Now = [DateTime]::UtcNow
    )

    $date = Get-VcfUpgradePrecheckEsxHardwareSnapshotDate -FileName $FileName
    if ($null -eq $date) { return $true }
    return ($Now.ToUniversalTime() - $date).TotalDays -gt $MaxAgeDays
}
function Get-VcfUpgradePrecheckEsxServerCompatibilityData {

    <#
        .SYNOPSIS
        Loads and caches the shipped Broadcom Compatibility Guide server snapshot (Data/EsxHardware/EsxServerCompatibility.json).

        .DESCRIPTION
        Reads the snapshot written by InternalTools/Update-VcfEsxServerCompatibilityData.ps1 so server make, model and
        BIOS can be checked entirely offline.

        .OUTPUTS
        [PSObject[]] rows (.Vendor, .Model, .CpuSeries, .SupportedEsx, .Bios, and optional .BiosByRelease), or an empty array if unavailable.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache) {
        $Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache = @(Get-VcfUpgradePrecheckEsxHardwareDataFile -FileName 'EsxServerCompatibility.json' -Description 'ESX server compatibility data')
    }
    return $Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache
}
function Get-VcfUpgradePrecheckEsxVendorAliasData {

    <#
        .SYNOPSIS
        Loads and caches the vendor alias table (Data/EsxHardware/EsxVendorAliases.json).

        .OUTPUTS
        [Hashtable] mapping a normalized host-reported vendor string to the Compatibility Guide partner name, or an empty
        hashtable if the file is unavailable.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckEsxVendorAliasDataCache) {
        $aliases = @{}
        foreach ($entry in @(Get-VcfUpgradePrecheckEsxHardwareDataFile -FileName 'EsxVendorAliases.json' -Description 'ESX vendor alias')) {
            foreach ($property in $entry.PSObject.Properties) { $aliases[$property.Name] = [String]$property.Value }
        }
        $Script:VcfUpgradePrecheckEsxVendorAliasDataCache = $aliases
    }
    return $Script:VcfUpgradePrecheckEsxVendorAliasDataCache
}
function ConvertTo-VcfUpgradePrecheckEsxHardwareKey {

    <#
        .SYNOPSIS
        Normalizes a vendor or model string for exact comparison: trimmed, lower case, internal whitespace collapsed.

        .PARAMETER Value
        The raw string.

        .OUTPUTS
        [String] normalized key, or an empty string for null or blank input.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Value
    )

    if ([String]::IsNullOrWhiteSpace($Value)) { return '' }
    return ([Regex]::Replace($Value.Trim(), '\s+', ' ')).ToLowerInvariant()
}
function Get-VcfUpgradePrecheckEsxSnapshotFamily {
    <#
        .SYNOPSIS
        Lists ESX release families represented in a hardware snapshot.
        .PARAMETER Entry
        Snapshot rows with supported releases or release-specific records.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxSnapshotFamily -Entry $rows
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Entry
    )

    $families = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($row in $Entry) {
        foreach ($family in @($row.SupportedEsx) + @($row.Releases.PSObject.Properties.Name)) {
            if ($family -match '^\d+\.\d+$') { $null = $families.Add($family) }
        }
    }
    return [String[]]@($families)
}
function Get-VcfUpgradePrecheckEsxServerCompatibilityIndex {

    <#
        .SYNOPSIS
        Indexes server snapshot rows by exact normalized vendor and model.
        .DESCRIPTION
        Retains every CPU-specific row in file order and rebuilds when the loaded snapshot changes.
        .EXAMPLE
        $index = Get-VcfUpgradePrecheckEsxServerCompatibilityIndex
        .OUTPUTS
        [Hashtable] Vendor keys containing model keys and lists of snapshot rows.
        .NOTES
        Mutates $Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache to reuse normalized keys.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    if ($null -ne $Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache -and
        [Object]::ReferenceEquals($Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache.Source, $Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache)) {
        return $Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache.Index
    }
    $data = @(Get-VcfUpgradePrecheckEsxServerCompatibilityData)
    $index = @{}
    foreach ($row in $data) {
        $vendorKey = ConvertTo-VcfUpgradePrecheckEsxHardwareKey -Value $row.Vendor
        $modelKey = ConvertTo-VcfUpgradePrecheckEsxHardwareKey -Value $row.Model
        if (-not $index.ContainsKey($vendorKey)) { $index[$vendorKey] = @{} }
        if (-not $index[$vendorKey].ContainsKey($modelKey)) { $index[$vendorKey][$modelKey] = [Collections.Generic.List[Object]]::new() }
        $index[$vendorKey][$modelKey].Add($row)
    }
    $index | Add-Member -NotePropertyName CoveredEsxFamilies -NotePropertyValue @(Get-VcfUpgradePrecheckEsxSnapshotFamily -Entry $data)
    $Script:VcfUpgradePrecheckEsxServerCompatibilityIndexCache = @{
        Source = $Script:VcfUpgradePrecheckEsxServerCompatibilityDataCache; Index = $index
    }
    return $index
}
function ConvertTo-VcfUpgradePrecheckEsxServerSnapshotRow {

    <#
        .SYNOPSIS
        Reduces one Compatibility Guide server viewResults row to the fields the check consumes.

        .PARAMETER Row
        One element of data.fieldValues from the server program.

        .OUTPUTS
        [PSObject] with .Vendor, .Model, .CpuSeries (String[]) and .SupportedEsx (String[]), or $null if the row has no
        vendor or model. GuideReleases retains exact Guide labels for BIOS lookups.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $modelName = [String]@($Row.model)[0].name
    if ([String]::IsNullOrWhiteSpace($Row.partnerName) -or [String]::IsNullOrWhiteSpace($modelName)) { return $null }

    return [PSCustomObject]@{
        Vendor       = [String]$Row.partnerName
        Model        = $modelName
        CpuSeries    = @(@($Row.cpuSeries) | ForEach-Object { [String]$_.name } | Where-Object { $_ } | Sort-Object -Unique)
        GuideReleases = @($Row.supportedReleases.name | Where-Object { $_ -match '^ESXi \d+\.\d+(?: U\d+)?$' } | Sort-Object -Unique)
        SupportedEsx = @(@($Row.supportedReleases) | ForEach-Object { [Regex]::Match([String]$_.name, '^ESXi ((?:9|[1-9]\d+)\.\d+)$').Groups[1].Value } | Where-Object { $_ } | Sort-Object -Unique)
    }
}
function Get-VcfUpgradePrecheckEsxServerBiosString {

    <#
        .SYNOPSIS
        Extracts the certified BIOS strings from a Compatibility Guide server viewDetails response.

        .PARAMETER Detail
        The data object of a viewDetails response (called with filterBy set to one ESX release).

        .OUTPUTS
        [String[]] BIOS strings, newest first as the Guide lists them. Empty when the response has no BIOS table.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Detail
    )

    $biosStrings = [System.Collections.Generic.List[String]]::new()
    foreach ($section in @($Detail.details)) {
        foreach ($subsection in @($section.subsections)) {
            if ($subsection.type -ne 'table') { continue }
            foreach ($tableRow in @($subsection.fieldValues)) {
                if (-not [String]::IsNullOrWhiteSpace($tableRow.bios)) { $biosStrings.Add([String]$tableRow.bios) }
            }
        }
    }
    return @($biosStrings | Select-Object -Unique)
}
function Get-VcfUpgradePrecheckEsxServerBiosListing {

    <#
        .SYNOPSIS
        Extracts an available BIOS listing from a release-filtered server detail response.

        .PARAMETER Detail
        Guide server detail response data.
        .PARAMETER GuideRelease
        Exact release requested from the Guide.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxServerBiosListing -Detail $response.data -GuideRelease 'ESXi 9.1'

        .NOTES
        A recognized BIOS table with zero rows represents an empty listing. Missing release or table evidence returns null.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Detail,
        [Parameter(Mandatory = $true)] [String]$GuideRelease
    )

    $sections = @($Detail.details | ForEach-Object { $_.subsections })
    $releases = @($sections | Where-Object { $_.type -eq 'filter' } | ForEach-Object {
            $_.fields | Where-Object { $_.displayKey -eq 'vmwareProductName' } | ForEach-Object { $_.fieldValues }
        })
    $biosTables = @($sections | Where-Object {
            $_.type -eq 'table' -and $_.fieldHeaders.displayKey -contains 'bios' -and $_.fieldValues -is [Array]
        })
    if ($GuideRelease -notin $releases -or $biosTables.Count -eq 0) { return $null }
    foreach ($table in $biosTables) {
        foreach ($row in $table.fieldValues) {
            if ([String]::IsNullOrWhiteSpace($row.bios)) { return $null }
        }
    }
    $biosDetail = [PSCustomObject]@{ details = @([PSCustomObject]@{ subsections = $biosTables }) }
    return [PSCustomObject]@{ Versions = @(Get-VcfUpgradePrecheckEsxServerBiosString -Detail $biosDetail) }
}
function ConvertTo-VcfUpgradePrecheckBiosVersionInfo {

    <#
        .SYNOPSIS
        Parses a dotted BIOS version, and the boot mode when present, from a Guide BIOS string or a host-reported version.

        .DESCRIPTION
        Only standalone dotted numeric versions (for example "2.27.0" in "Dell Inc. 2.27.0 UEFI Mode (Boot Mode:UEFI)") are parsed; a version glued to letters, as in "VMW71.00.02", is not.
        Vendors whose BIOS strings are date- or build-based are not parsed and report $null, so the caller says Unknown
        rather than guessing an ordering.

        .PARAMETER Text
        The BIOS string.

        .OUTPUTS
        [PSObject] with .Version ([Version]) and .BootMode (String or $null), or $null if no dotted version is found.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Text
    )

    if ([String]::IsNullOrWhiteSpace($Text)) { return $null }
    $versionMatch = [Regex]::Match($Text, '(?<![\w.])(\d+(?:\.\d+){1,3})(?![\w.])')
    if (-not $versionMatch.Success) { return $null }
    $parsed = $null
    if (-not [Version]::TryParse($versionMatch.Groups[1].Value, [Ref]$parsed)) { return $null }
    $bootMatch = [Regex]::Match($Text, 'Boot Mode:\s*(\w+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    return [PSCustomObject]@{
        Version  = $parsed
        BootMode = if ($bootMatch.Success) { $bootMatch.Groups[1].Value.ToUpperInvariant() } else { $null }
    }
}
function Resolve-VcfUpgradePrecheckEsxHpeBiosFamilyCompatibility {

    <#
        .SYNOPSIS
        Compares an HPE host's BIOS family code (for example 'U46') with the families in the Compatibility Guide's certified BIOS strings.

        .DESCRIPTION
        HPE hosts report only the ROM family code in BiosVersion, while the Guide lists strings such as
        "HPE U46_2.30 UEFI Mode (Boot Mode:UEFI)". A listed family is certified unless the SMBIOS ROM version is
        below its lowest certified version. If the version cannot be compared, only the family is checked.

        .PARAMETER HostBios
        The host-reported BIOS version, for example 'U46'.

        .PARAMETER CertifiedBios
        The certified BIOS strings for the matching Guide rows.

        .PARAMETER HostBiosRelease
        The ROM version from the host's SMBIOS major and minor release numbers, for example '1.72'. When given, a version
        below the lowest certified version for the family is 'NotListed'; between or above certified versions passes,
        because the Guide list is sparse and a newer BIOS is supported.

        .OUTPUTS
        [PSObject] with .Status ('Certified', 'NotListed' or 'Unknown'), .Detail (String), and .Remediation for BIOS findings.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxHpeBiosFamilyCompatibility -CertifiedBios @('HPE U46_1.76') -HostBios 'U46' -HostBiosRelease '1.80'

        .NOTES
        SMBIOS ROM release numbers describe the BIOS; firmware release numbers describe iLO.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [AllowNull()] [String[]]$CertifiedBios,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HostBios,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HostBiosRelease
    )

    $hostMatch = [Regex]::Match([String]$HostBios, '^\s*([A-Za-z]\d{2,3})\b')
    if (-not $hostMatch.Success) {
        return [PSCustomObject]@{ Status = 'Unknown'; Detail = "Host BIOS version `"$HostBios`" has no HPE ROM family code." }
    }
    $family = $hostMatch.Groups[1].Value.ToUpperInvariant()
    $certifiedFamilies = @(@($CertifiedBios) | ForEach-Object { [Regex]::Match([String]$_, '^\s*HPE\s+([A-Za-z]\d{2,3})(?:_|\s|$)').Groups[1].Value.ToUpperInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    if ($certifiedFamilies.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Unknown'; Detail = 'The Compatibility Guide lists no HPE BIOS families for this server.' }
    }
    if ($certifiedFamilies -contains $family) {
        $hostVersion = $null
        $versionPattern = "^\s*HPE\s+$family[_\s](\d+(?:\.\d+)+)"
        $certifiedVersions = @($CertifiedBios | ForEach-Object {
            [Regex]::Match([String]$_, $versionPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Groups[1].Value
        } | Where-Object { $_ } | ForEach-Object { [Version]$_ } | Sort-Object)
        $lowest = $certifiedVersions | Select-Object -First 1
        if ($null -eq $lowest -or -not [Version]::TryParse([String]$HostBiosRelease, [Ref]$hostVersion)) {
            return [PSCustomObject]@{ Status = 'Certified'; Detail = "BIOS family $family is certified. The host does not report a version, so it was not checked." }
        }
        if ($hostVersion -lt $lowest) {
            return [PSCustomObject]@{ Status = 'NotListed'; Detail = "BIOS $family $hostVersion is below the lowest certified version $lowest."; Remediation = 'Update the BIOS to a certified version using the server vendor''s supported update procedure.' }
        }
        return [PSCustomObject]@{ Status = 'Certified'; Detail = "BIOS $family $hostVersion is at or above the lowest certified version $lowest." }
    }
    return [PSCustomObject]@{ Status = 'NotListed'; Detail = "BIOS family $family is not a certified family (certified: $($certifiedFamilies -join ', '))."; Remediation = 'Confirm the BIOS ROM family with the server vendor before choosing a BIOS update.' }
}
function Resolve-VcfUpgradePrecheckEsxBiosCompatibility {

    <#
        .SYNOPSIS
        Compares a host BIOS version against the BIOS versions the Compatibility Guide lists as certified.

        .DESCRIPTION
        The certified list is sparse and is not a minimum, and vCenter treats a newer BIOS as compatible. A host BIOS equal
        to or above the highest certified version is therefore 'Certified'. A host BIOS below the lowest certified
        version, or between certified versions, is 'NotListed'. Only Dell dotted versions are parsed. HPE hosts are compared by
        ROM family code and, when the host reports it, a version floor. Any other vendor, or an unparseable string, is 'Unknown'.

        .PARAMETER Vendor
        The Compatibility Guide partner name the host resolved to, for example 'Dell'.

        .PARAMETER HostBios
        The host-reported BIOS version.

        .PARAMETER CertifiedBios
        The certified BIOS strings for the matching Guide rows.

        .PARAMETER HostBiosRelease
        The ROM version from the host's SMBIOS major and minor release numbers. Used for HPE only.

        .OUTPUTS
        [PSObject] with .Status ('Certified', 'NotListed' or 'Unknown'), .Detail (String), and .Remediation for BIOS findings.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [AllowNull()] [String[]]$CertifiedBios,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HostBios,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HostBiosRelease,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Vendor
    )

    if ($Vendor -eq 'Hewlett Packard Enterprise') {
        return Resolve-VcfUpgradePrecheckEsxHpeBiosFamilyCompatibility -HostBios $HostBios -CertifiedBios $CertifiedBios -HostBiosRelease $HostBiosRelease
    }
    if ($Vendor -ne 'Dell') {
        return [PSCustomObject]@{ Status = 'Unknown'; Detail = "BIOS ordering is not evaluated for vendor `"$Vendor`"." }
    }
    $hostInfo = ConvertTo-VcfUpgradePrecheckBiosVersionInfo -Text $HostBios
    if (-not $hostInfo) {
        return [PSCustomObject]@{ Status = 'Unknown'; Detail = "Host BIOS version `"$HostBios`" could not be parsed." }
    }
    $certifiedVersions = @(@($CertifiedBios) | ForEach-Object { (ConvertTo-VcfUpgradePrecheckBiosVersionInfo -Text $_).Version } | Where-Object { $_ } | Sort-Object -Unique)
    if ($certifiedVersions.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Unknown'; Detail = 'The Compatibility Guide lists no parseable certified BIOS versions for this server.' }
    }

    if ($certifiedVersions -contains $hostInfo.Version) {
        return [PSCustomObject]@{ Status = 'Certified'; Detail = "BIOS $($hostInfo.Version) is listed as certified." }
    }
    $highest = $certifiedVersions[-1]
    if ($hostInfo.Version -gt $highest) {
        return [PSCustomObject]@{ Status = 'Certified'; Detail = "BIOS $($hostInfo.Version) is newer than the highest certified version $highest." }
    }
    $lowest = $certifiedVersions[0]
    $position = if ($hostInfo.Version -lt $lowest) { "below the lowest certified version $lowest" } else { 'between the certified versions' }
    return [PSCustomObject]@{ Status = 'NotListed'; Detail = "Installed BIOS $($hostInfo.Version) is $position. Certified versions: $($certifiedVersions -join ', ')."; Remediation = 'Update the BIOS to a certified version using the server vendor''s supported update procedure.' }
}
function Get-VcfUpgradePrecheckEsxBiosUpgradeRevision {
    <#
        .SYNOPSIS
        Selects a newer shared BIOS revision in the installed ROM family.

        .PARAMETER Installed
        Installed BIOS revision, including the ROM family when present.

        .PARAMETER Revisions
        Explicit BIOS revisions shared by the source and destination releases.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxBiosUpgradeRevision -Installed '1.12.1' -Revisions @('1.23.1')

        .OUTPUTS
        [String] The newest eligible revision, or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$Installed,
        [Parameter()] [AllowEmptyCollection()] [String[]]$Revisions
    )

    $installedParts = $Installed -split '_', 2
    $installedVersion = (ConvertTo-VcfUpgradePrecheckBiosVersionInfo -Text $installedParts[-1]).Version
    if (-not $installedVersion) { return '' }

    $newest = ''
    $newestVersion = $installedVersion
    foreach ($revision in $Revisions) {
        $parts = $revision -split '_', 2
        if ($parts.Count -ne $installedParts.Count -or ($parts.Count -eq 2 -and $parts[0] -ine $installedParts[0])) { continue }
        $version = (ConvertTo-VcfUpgradePrecheckBiosVersionInfo -Text $parts[-1]).Version
        if ($version -gt $newestVersion) {
            $newestVersion = $version
            $newest = $revision
        }
    }
    return $newest
}
function Get-VcfUpgradePrecheckEsxBiosCertificationComparison {

    <#
        .SYNOPSIS
        Compares explicit BIOS listings for one server and CPU series across two Guide releases.

        .PARAMETER BootMode
        Host firmware type reported by vCenter.
        .PARAMETER Destination
        Destination Guide release key.
        .PARAMETER Installed
        Host-reported BIOS revision, including the ROM family and revision for HPE.
        .PARAMETER ServerRow
        Unambiguous Compatibility Guide model and CPU series row.
        .PARAMETER Source
        Installed Guide release key.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxBiosCertificationComparison -ServerRow $row -Source '8.0 U3' -Destination '9.1' -BootMode efi -Installed '1.12.1'

        .NOTES
        Missing release data is distinct from an empty set. Boot mode restrictions apply independently to both lists.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$BootMode,
        [Parameter()] [AllowEmptyString()] [String]$Destination,
        [Parameter()] [AllowEmptyString()] [String]$Installed,
        [Parameter()] [AllowNull()] [PSObject]$ServerRow,
        [Parameter()] [AllowEmptyString()] [String]$Source
    )

    $mode = switch -Regex (([String]$BootMode).Trim()) {
        '^(efi|uefi)$' { 'UEFI' }
        '^(bios|legacy(?:\s+bios)?)$' { '(?:BIOS|Legacy)' }
        default { '' }
    }
    $comparison = [PSCustomObject]@{
        Source = $Source; Destination = $Destination; Installed = $Installed; Message = ''
        SourceOnly = @(); Both = @(); DestinationOnly = @()
        Recommendation = ''; RecommendedRevision = ''; RequiresUefi = $false; SourceNote = ''
        BootMode = if ($mode -eq 'UEFI') { 'UEFI' } elseif ($mode) { 'Legacy BIOS' } else { '' }
    }
    if (-not $Source -or -not $Destination) {
        $role = if (-not $Source -and -not $Destination) { 'source and destination' } elseif (-not $Source) { 'source' } else { 'destination' }
        $comparison.Message = "Comparison unavailable. The $role ESX release could not be identified."
        return $comparison
    }
    if (-not $ServerRow) {
        $comparison.Message = 'Comparison unavailable. The server model and CPU series could not be matched to a single Guide record.'
        return $comparison
    }
    $listingsByRelease = $ServerRow.BiosByRelease
    $bootRestrictions = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $lists = @{}
    $uefiLists = @{}
    $unrestrictedLists = @{}
    $sortProperties = @(@{ Expression = { (ConvertTo-VcfUpgradePrecheckBiosVersionInfo -Text $_).Version } }, @{ Expression = { $_ } })
    foreach ($release in @($Source, $Destination) | Select-Object -Unique) {
        $property = if ($null -ne $listingsByRelease) { $listingsByRelease.PSObject.Properties[$release] }
        if ($null -eq $property -or $property.Value -isnot [Array]) {
            $comparison.Message = "Comparison unavailable. The snapshot has no BIOS listing for ESX $release for this server and CPU series."
            return $comparison
        }
        $listings = [System.Collections.Generic.List[String]]::new()
        $uefiListings = [System.Collections.Generic.List[String]]::new()
        $unrestrictedListings = [System.Collections.Generic.List[String]]::new()
        foreach ($bios in $property.Value) {
            $bootRestriction = [Regex]::Match($bios, '\(Boot Mode:\s*([^)]+)\)', 'IgnoreCase').Groups[1].Value.Trim()
            if ($bootRestriction) { [void]$bootRestrictions.Add($bootRestriction) }

            $revision = if (($ServerRow.Vendor -eq 'Dell' -and $bios -match '^(?:Dell(?: Inc\.)?\s+)?(\d+(?:\.\d+){1,3})(?:\.?\s|$)') -or
                ($ServerRow.Vendor -eq 'Hewlett Packard Enterprise' -and $bios -match '^HPE\s+([A-Za-z]\d{2,3}_\d+(?:\.\d+)+)')) {
                $Matches[1]
            } else {
                ($bios -replace '\s+(?:(?:UEFI|BIOS|Legacy(?: BIOS)?) Mode\s*)?\(Boot Mode:[^)]+\)\s*$', '').Trim()
            }
            if (-not $bootRestriction) { $unrestrictedListings.Add($revision) }
            if (-not $bootRestriction -or -not $mode -or $bootRestriction -match "\b$mode\b") { $listings.Add($revision) }
            if (-not $bootRestriction -or $bootRestriction -match '\bUEFI\b') { $uefiListings.Add($revision) }
        }
        $lists[$release] = @($listings | Sort-Object -Unique -Property $sortProperties -Descending)
        $uefiLists[$release] = $uefiListings
        $unrestrictedLists[$release] = $unrestrictedListings
    }

    $sourceList = $lists[$Source]
    $destinationList = $lists[$Destination]
    $both = @($sourceList | Where-Object { $_ -in $destinationList })
    if ($Installed -and $Installed -notin $sourceList) {
        $modeScope = if ($comparison.BootMode) { " in $($comparison.BootMode) mode" } else { '' }
        $comparison.SourceNote = "Installed BIOS $Installed has no exact listing for the current release, ESX $Source$modeScope, in the bundled Compatibility Guide. Confirm support with the server vendor before continuing to run this BIOS or starting the upgrade."
    }
    if (-not $mode -and $bootRestrictions.Count -gt 0) {
        $comparison.Message = "VCF Upgrade PreCheck couldn't detect the host's boot mode. Verify whether the host boots in UEFI or legacy BIOS mode before choosing a BIOS for ESX $Source and $Destination."
        if ($bootRestrictions.Count -eq 1 -and $bootRestrictions.Contains('UEFI')) {
            if ($Installed -and $Installed -in $sourceList -and $Installed -notin $unrestrictedLists[$Source]) {
                $comparison.SourceNote = "Installed BIOS $Installed is listed for the current release, ESX $Source, in UEFI mode."
            }
            $revision = Get-VcfUpgradePrecheckEsxBiosUpgradeRevision -Installed $Installed -Revisions $both
            if ($revision) {
                $comparison.RecommendedRevision = $revision
                $certification = "The Compatibility Guide lists this configuration for both ESX $Source and $Destination."
                if ($revision -notin $unrestrictedLists[$Source] -or $revision -notin $unrestrictedLists[$Destination]) {
                    $certification = "Legacy BIOS mode falls outside the Compatibility Guide's shared certification for ESX $Source and $Destination. See KB 313152 for guidance on switching to UEFI."
                }
                $comparison.Recommendation = "Upgrade to BIOS $revision and ensure the host boots successfully in UEFI mode. $certification VCF Upgrade PreCheck could not verify the current boot mode."
                $comparison.Message = $comparison.Recommendation
            }
        }
        if (-not $comparison.Recommendation) { $comparison.Recommendation = $comparison.Message }
        return $comparison
    }
    if ($Source -ne $Destination -and $Installed -notin $both) {
        if ($both.Count -gt 0) {
            $revision = Get-VcfUpgradePrecheckEsxBiosUpgradeRevision -Installed $Installed -Revisions $both
            if ($revision) {
                $comparison.RecommendedRevision = $revision
                $comparison.Recommendation = "Upgrade to BIOS $revision using the vendor's procedure. The Compatibility Guide lists this version for both ESX $Source and $Destination."
            }
        } elseif ($mode -eq '(?:BIOS|Legacy)') {
            $sharedUefi = @($uefiLists[$Source] | Where-Object { $_ -in $uefiLists[$Destination] })
            $revision = Get-VcfUpgradePrecheckEsxBiosUpgradeRevision -Installed $Installed -Revisions $sharedUefi
            if ($Installed -and $Installed -in $sharedUefi) {
                $comparison.RequiresUefi = $true
                $comparison.RecommendedRevision = $Installed
                $comparison.Recommendation = "Switch from Legacy BIOS to UEFI and keep BIOS $Installed. It is certified for both ESX $Source and $Destination in UEFI mode. Confirm boot-device compatibility and the conversion procedure with the server vendor. See KB 313152 for guidance on switching to UEFI."
            } elseif ($revision) {
                $comparison.RequiresUefi = $true
                $comparison.RecommendedRevision = $revision
                $comparison.Recommendation = "Upgrade to BIOS $revision and switch from Legacy BIOS to UEFI. This revision is certified for both ESX $Source and $Destination in UEFI mode. Confirm boot-device compatibility and the order of changes with the server vendor. See KB 313152 for guidance on switching to UEFI."
            }
        }
        if (-not $comparison.Recommendation -and $both.Count -eq 0) {
            $comparison.Recommendation = "Confirm BIOS and ESX upgrade sequencing with the server vendor. The Compatibility Guide lists no shared BIOS for ESX $Source and $Destination in the applicable boot mode."
        }
    }
    $comparison.SourceOnly = @($sourceList | Where-Object { $_ -notin $destinationList })
    $comparison.Both = $both
    $comparison.DestinationOnly = @($destinationList | Where-Object { $_ -notin $sourceList })
    return $comparison
}
function Resolve-VcfUpgradePrecheckEsxServerCompatibility {

    <#
        .SYNOPSIS
        Looks up a host's server make and model on the Compatibility Guide snapshot for an ESX release.

        .DESCRIPTION
        Vendor is normalized through the alias table and model is compared by exact equality after case and whitespace
        normalization, never by substring. A model with several Guide rows (one per CPU series) is certified for the
        release if any row lists it. When CpuSeries is given and a row carries that series, only those rows are used for the
        BIOS comparison.

        .PARAMETER Vendor
        Host-reported manufacturer, for example 'Dell Inc.'.

        .PARAMETER Model
        Host-reported model, for example 'PowerEdge R650'.

        .PARAMETER EsxVersion
        ESX release family, for example '9.1'.

        .PARAMETER CpuSeries
        Optional Guide CPU series name the host resolved to.

        .OUTPUTS
        [PSObject] with .Status ('Certified', 'NotCertified', 'NotListed' or 'Unknown'), .Vendor (Guide partner name or
        $null), .Rows (matching Guide rows), .CertifiedBios (String[]) and .BiosRow (the unambiguous hardware record).
        'NotCertified' means the model is in the snapshot
        and no row lists the release. 'NotListed' means the model is not in the snapshot. 'Unknown' means input or data was
        missing.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CpuSeries,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Model,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Vendor
    )

    $result = [PSCustomObject]@{ Status = 'Unknown'; Vendor = $null; Rows = @(); CertifiedBios = @(); BiosRow = $null }
    $vendorKey = ConvertTo-VcfUpgradePrecheckEsxHardwareKey -Value $Vendor
    $modelKey = ConvertTo-VcfUpgradePrecheckEsxHardwareKey -Value $Model
    if ($vendorKey -eq '' -or $modelKey -eq '') { return $result }

    $esxFamily = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    $index = Get-VcfUpgradePrecheckEsxServerCompatibilityIndex
    if ($esxFamily -notin $index.CoveredEsxFamilies) { return $result }

    $aliases = Get-VcfUpgradePrecheckEsxVendorAliasData
    $guideVendor = if ($aliases.ContainsKey($vendorKey)) { $aliases[$vendorKey] } else { $Vendor.Trim() }
    $guideVendorKey = ConvertTo-VcfUpgradePrecheckEsxHardwareKey -Value $guideVendor
    $result.Vendor = $guideVendor

    $modelRows = @()
    if ($index.ContainsKey($guideVendorKey) -and $index[$guideVendorKey].ContainsKey($modelKey)) {
        $modelRows = @($index[$guideVendorKey][$modelKey].ToArray())
    }
    if ($modelRows.Count -eq 0) {
        $result.Status = 'NotListed'
        return $result
    }

    $certifiedRows = @($modelRows | Where-Object { $_.SupportedEsx -contains $esxFamily })
    if ($certifiedRows.Count -eq 0) {
        $result.Status = 'NotCertified'
        $result.Rows = $modelRows
        return $result
    }

    $seriesRows = @($certifiedRows | Where-Object { $CpuSeries -and @($_.CpuSeries | ForEach-Object { ([String]$_).Trim() }) -contains $CpuSeries.Trim() })
    $biosRows = @(if ($seriesRows.Count -gt 0) { $seriesRows } else { $certifiedRows })
    $result.Status = 'Certified'
    $result.Rows = $certifiedRows
    if ($seriesRows.Count -eq 1 -or ($biosRows.Count -eq 1 -and -not $biosRows[0].CpuSeries)) {
        $result.BiosRow = $biosRows[0]
    }
    $result.CertifiedBios = @($biosRows | ForEach-Object {
            $listing = if ($null -ne $_.BiosByRelease) { $_.BiosByRelease.PSObject.Properties[$esxFamily] }
            if ($null -ne $listing) { $listing.Value } elseif ($null -eq $_.BiosByRelease) { $_.Bios }
        } | Where-Object { $_ } | Select-Object -Unique)
    return $result
}
function Get-VcfUpgradePrecheckVMHostClusterName {

    <#
        .SYNOPSIS
        Returns the name of the cluster that contains an ESX host, or an empty string when it cannot be read.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .OUTPUTS
        [String] the cluster name, or an empty string for a standalone host or an unreadable parent.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    try {
        if ($VMHost.Parent -and $VMHost.Parent.Name) { return [String]$VMHost.Parent.Name }
        if ($VMHost.ExtensionData.Parent -and $VMHost.ExtensionData.Parent.Name) { return [String]$VMHost.ExtensionData.Parent.Name }
    } catch {
        return ''
    }
    return ''
}

function Get-VcfUpgradePrecheckVMHostReportIdentity {
    <#
        .SYNOPSIS
        Reads stable IDs for a host and its parent in the owning vCenter.
        .PARAMETER VMHost
        VMHost inventory object.
        .EXAMPLE
        Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $hostItem
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$VMHost
    )

    $hostId = ''
    $clusterId = ''
    try { $hostId = [String]$VMHost.Id } catch { $hostId = '' }
    try { $clusterId = [String]$VMHost.Parent.Id } catch { $clusterId = '' }
    if (-not $hostId) {
        try { $hostId = [String]$VMHost.ExtensionData.MoRef.Value } catch { $hostId = '' }
    }
    if (-not $clusterId) {
        try { $clusterId = [String]$VMHost.ExtensionData.Parent.Value } catch { $clusterId = '' }
    }
    return [PSCustomObject]@{ HostId = $hostId; ClusterId = $clusterId }
}
#endregion
