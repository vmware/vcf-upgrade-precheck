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
#region VsanHclFeedLoader
# Loads the raw vSAN HCL feed (Data/VsanHcl/VsanHclFeed.json) one entry at a time through
# System.Text.Json.JsonDocument. Each entry keeps its match keys; its release data is normalized
# into the shape the resolvers in VsanHclHelpers.ps1 consume the first time the entry is scored.

$Script:VcfUpgradePrecheckVsanHclFeedCache = $null
$Script:VcfUpgradePrecheckVsanHclEsxReleases = @('ESXi 9.0', 'ESXi 9.1', 'ESXi 8.0', 'ESXi 8.0 U1', 'ESXi 8.0 U2', 'ESXi 8.0 U3')

function ConvertTo-VcfUpgradePrecheckVsanHclDriverVersionEntry {

    <#
        .SYNOPSIS
        Normalizes one vSAN HCL driver-version object into the `fws` array shape, regardless of
        which of the two source shapes it was written in.

        .DESCRIPTION
        A driver-version object either carries a `firmwares` array of `{firmware, vsanSupport}`
        objects, or - for some entries - carries `vsanSupport` directly with no `firmwares` array
        at all. Both are normalized to the same `fws: [{fw, vs}]` list so the compliance check's
        match logic never has to branch on source shape.

        .PARAMETER VersionData
        The raw driver-version object from the vSAN HCL feed.

        .OUTPUTS
        [PSObject] with .Fws (PSObject[] of {fw, vs}).
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VersionData
    )

    if ($null -ne $VersionData.firmwares) {
        $fws = @($VersionData.firmwares | ForEach-Object { [PSCustomObject]@{ fw = $_.firmware; vs = @(@($_.vsanSupport) | Where-Object { $null -ne $_ }) } })
    } else {
        $fws = @([PSCustomObject]@{ fw = $null; vs = @(@($VersionData.vsanSupport) | Where-Object { $null -ne $_ }) })
    }

    return [PSCustomObject]@{ Fws = $fws }
}
function ConvertTo-VcfUpgradePrecheckVsanHclControllerRelease {

    <#
        .SYNOPSIS
        Builds the per-release match data for one raw vSAN HCL `controller`/`nic` entry.

        .DESCRIPTION
        Keeps the release/driver/firmware data for the release keys in EsxRelease, normalized via
        ConvertTo-VcfUpgradePrecheckVsanHclDriverVersionEntry. Release keys the entry does not carry are
        skipped.

        .PARAMETER EsxRelease
        Release keys (e.g. 'ESXi 9.0') to retain from the entry's `releases` object.

        .PARAMETER RawEntry
        An object with the entry's `releases` property, parsed from the entry's `RelJson`.

        .OUTPUTS
        [PSObject] keyed by normalized release (e.g. '9.0'); each value has .vs and .drv.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$EsxRelease,
        [Parameter(Mandatory = $true)] [PSObject]$RawEntry
    )

    $rel = [Ordered]@{}
    foreach ($releaseKey in $EsxRelease) {
        $releaseData = $RawEntry.releases.$releaseKey
        if ($null -eq $releaseData) { continue }

        $drv = [Ordered]@{}
        foreach ($driverName in $releaseData.PSObject.Properties.Name) {
            if ($driverName -eq 'vsanSupport') { continue }
            $driverVersions = $releaseData.$driverName
            $versionsOut = [Ordered]@{}
            foreach ($versionKey in $driverVersions.PSObject.Properties.Name) {
                $normalized = ConvertTo-VcfUpgradePrecheckVsanHclDriverVersionEntry -VersionData $driverVersions.$versionKey
                $versionsOut[$versionKey] = [PSCustomObject]@{ fws = $normalized.Fws }
            }
            $drv[$driverName] = [PSCustomObject]$versionsOut
        }

        $normalizedReleaseKey = $releaseKey -replace '^ESXi ', ''
        $rel[$normalizedReleaseKey] = [PSCustomObject]@{ vs = @(@($releaseData.vsanSupport) | Where-Object { $null -ne $_ }); drv = [PSCustomObject]$drv }
    }

    return [PSCustomObject]$rel
}
function ConvertTo-VcfUpgradePrecheckVsanHclDriveFirmwareRow {

    <#
        .SYNOPSIS
        Normalizes one drive entry's raw release value into the `fws` row shape.

        .DESCRIPTION
        The feed stores a drive's release value two ways: an array of `{firmware, tier}` objects,
        or an object keyed by driver name, then driver version, each version carrying a
        `firmwares` array of `{firmware, vsanSupport: {tier}}` (the controller/nic shape; a version
        with no `firmwares` array yields one row with a blank `fw`). Both become `{fw, vs}` rows;
        rows read from the keyed shape also carry `drv` (driver name) and `ver` (driver version) so
        the check can list driver and firmware combinations.

        .PARAMETER ReleaseData
        The raw value of one key of a drive entry's `releases` object.

        .OUTPUTS
        [Object[]] Rows with .fw, .vs and, for the keyed shape, .drv and .ver.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$ReleaseData
    )

    if ($ReleaseData -is [Array]) {
        $arrayRows = [System.Collections.Generic.List[PSObject]]::new()
        foreach ($item in $ReleaseData) { $arrayRows.Add([PSCustomObject]@{ fw = "$($item.firmware)".Trim(); vs = @(@($item.tier) | Where-Object { $null -ne $_ }) }) }
        return $arrayRows.ToArray()
    }

    $rows = foreach ($driverProperty in $ReleaseData.PSObject.Properties) {
        if ($driverProperty.Value -isnot [PSCustomObject]) { continue }
        foreach ($versionProperty in $driverProperty.Value.PSObject.Properties) {
            $firmwareRows = @($versionProperty.Value.firmwares)
            if ($firmwareRows.Count -eq 0) {
                [PSCustomObject]@{ fw = ''; vs = @(@($versionProperty.Value.vsanSupport.tier) | Where-Object { $null -ne $_ }); drv = $driverProperty.Name; ver = $versionProperty.Name }
                continue
            }
            foreach ($firmwareRow in $firmwareRows) {
                [PSCustomObject]@{ fw = "$($firmwareRow.firmware)".Trim(); vs = @(@($firmwareRow.vsanSupport.tier) | Where-Object { $null -ne $_ }); drv = $driverProperty.Name; ver = $versionProperty.Name }
            }
        }
    }

    return @($rows)
}
function ConvertTo-VcfUpgradePrecheckVsanHclDriveRelease {

    <#
        .SYNOPSIS
        Builds the per-release match data for one raw vSAN HCL `ssd`/`hdd` entry.

        .DESCRIPTION
        Reads each retained release's raw value through ConvertTo-VcfUpgradePrecheckVsanHclDriveFirmwareRow
        into `fws: [{fw, vs}]`, the same firmware-match shape the controller/nic entries use. A
        release with no firmware rows is skipped.

        .PARAMETER EsxRelease
        Release keys (e.g. 'ESXi 9.0') to retain from the entry's `releases` object.

        .PARAMETER RawEntry
        An object with the entry's `releases` and `vsanSupport` properties, parsed from the entry's
        `RelJson`.

        .OUTPUTS
        [PSObject] keyed by normalized release (e.g. '9.0'); each value has .vs and .fws.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$EsxRelease,
        [Parameter(Mandatory = $true)] [PSObject]$RawEntry
    )

    $rel = [Ordered]@{}
    foreach ($releaseKey in $EsxRelease) {
        $releaseData = $RawEntry.releases.$releaseKey
        if ($null -eq $releaseData) { continue }

        $fws = @(ConvertTo-VcfUpgradePrecheckVsanHclDriveFirmwareRow -ReleaseData $releaseData)
        if ($fws.Count -eq 0) { continue }
        $normalizedReleaseKey = $releaseKey -replace '^ESXi ', ''
        $rel[$normalizedReleaseKey] = [PSCustomObject]@{ vs = @(@($RawEntry.vsanSupport.tier) | Where-Object { $null -ne $_ }); fws = $fws }
    }

    return [PSCustomObject]$rel
}
function ConvertTo-VcfUpgradePrecheckVsanHclLinkProgram {

    <#
        .SYNOPSIS
        Extracts the `program` query parameter from a vSAN HCL feed entry's `vcglink`.

        .DESCRIPTION
        Every `vcglink` in the feed is `.../detail?program=<program>&productId=<id>&persona=live`
        with `productId` always equal to the entry's own `id`, so only `program` needs to be kept
        to let Get-VcfUpgradePrecheckVsanHclLink reconstruct the full URL later from `id` alone.

        .PARAMETER BcgLink
        The raw `vcglink` value from a vSAN HCL feed entry.

        .OUTPUTS
        [String] the `program` value, or $null if BcgLink does not match the expected shape.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$BcgLink
    )

    $match = [Regex]::Match($BcgLink, 'program=([a-z]+)')
    if (-not $match.Success) { return $null }

    return $match.Groups[1].Value
}
function Write-VcfUpgradePrecheckVsanHclHeapDebug {

    <#
        .SYNOPSIS
        Logs the current .NET GC heap size at DEBUG level for one stage of the vSAN HCL feed load.

        .DESCRIPTION
        Reads the heap size without forcing a collection, so the value reflects what the load
        currently holds. Read-VcfUpgradePrecheckVsanHclFeed calls it before and after the parse, after entry
        extraction, and after its explicit collection.

        .PARAMETER Stage
        Short label for the point in the load being measured.

        .EXAMPLE
        Write-VcfUpgradePrecheckVsanHclHeapDebug -Stage 'after parse'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Stage
    )

    $heapMegabytes = [Math]::Round([System.GC]::GetTotalMemory($false) / 1MB)
    Write-LogMessage -Type DEBUG -Message "vSAN HCL feed load ($Stage): GC heap $heapMegabytes MB."
}
function Test-VcfUpgradePrecheckVsanHclFeedStructure {

    <#
        .SYNOPSIS
        Checks that a parsed vSAN HCL feed has the structure the loader depends on.

        .DESCRIPTION
        Requires `jsonUpdatedTime`, `totalCount` and a `data` object holding the `controller`,
        `nic`, `ssd` and `hdd` arrays, and requires `totalCount` to equal the number of entries
        actually present across all `data` arrays, which catches a truncated or partial file.
        Logs a WARNING naming the first failed check.

        .PARAMETER Root
        The root element of the parsed feed document.

        .OUTPUTS
        [Bool] $true when the structure is valid.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [System.Text.Json.JsonElement]$Root
    )

    $requiredCategories = @('controller', 'nic', 'ssd', 'hdd')
    if ($Root.ValueKind -ne 'Object') {
        Write-LogMessage -Type WARNING -Message 'vSAN HCL feed is not a JSON object.'
        return $false
    }
    $rootNames = @($Root.EnumerateObject() | ForEach-Object { $_.Name })
    foreach ($name in @('jsonUpdatedTime', 'totalCount', 'data')) {
        if ($rootNames -notcontains $name) {
            Write-LogMessage -Type WARNING -Message "vSAN HCL feed is missing the top-level `"$name`" property."
            return $false
        }
    }

    $categoryLengths = @{}
    foreach ($property in $Root.GetProperty('data').EnumerateObject()) {
        if ($property.Value.ValueKind -eq 'Array') { $categoryLengths[$property.Name] = $property.Value.GetArrayLength() }
    }
    $missingCategories = @($requiredCategories | Where-Object { -not $categoryLengths.ContainsKey($_) })
    if ($missingCategories.Count -gt 0) {
        Write-LogMessage -Type WARNING -Message "vSAN HCL feed is missing data categories: $($missingCategories -join ', ')."
        return $false
    }

    $actualCount = 0
    foreach ($length in $categoryLengths.Values) { $actualCount += $length }
    $totalCount = $Root.GetProperty('totalCount').GetInt32()
    if ($totalCount -ne $actualCount) {
        Write-LogMessage -Type WARNING -Message "vSAN HCL feed totalCount $totalCount does not match the $actualCount entries present; the file may be truncated."
        return $false
    }

    return $true
}
function ConvertTo-VcfUpgradePrecheckVsanHclLazyEntry {

    <#
        .SYNOPSIS
        Reads one feed entry's match keys and keeps its retained release data as JSON text.

        .DESCRIPTION
        Walks the entry once through its JsonElement. The identifying fields the indexes and
        candidate narrowing use (id, vendor, trimmed lowercased model, productid, partnumber,
        capacity, PCI identifiers) are read directly. The `releases` the retained ESX lines carry
        stay as JSON text in `RelJson` and are normalized into `rel` only when a matched entry is
        scored, by Get-VcfUpgradePrecheckVsanHclEntryRelease; normalizing every release of every entry
        dominated the load time. Returns $null for an entry that cannot be matched (a controller
        or NIC with no VID/DID, a drive with no model) or that has no retained release.

        .PARAMETER Element
        One entry of a `data` category array.

        .PARAMETER EsxRelease
        Release keys (e.g. 'ESXi 9.0') to retain.

        .PARAMETER Kind
        `Controller` for the `controller`/`nic` categories, `Drive` for `ssd`/`hdd`.

        .OUTPUTS
        [PSObject] with .id, the match keys for the Kind, .BcgProgram, .Kind, .RelJson and a $null
        .rel, or $null when the entry is unusable.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVsanHclLazyEntry -Element $element -EsxRelease $releaseSet -Kind Drive
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Text.Json.JsonElement]$Element,
        [Parameter(Mandatory = $true)] [System.Collections.Generic.HashSet[String]]$EsxRelease,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Drive')] [String]$Kind
    )

    $fields = @{}
    $releaseTexts = [System.Collections.Generic.List[String]]::new()
    $vsanSupportText = $null
    foreach ($property in $Element.EnumerateObject()) {
        $name = $property.Name
        $value = $property.Value
        if ($name -eq 'releases') {
            if ($value.ValueKind -ne 'Object') { continue }
            foreach ($release in $value.EnumerateObject()) {
                $releaseValue = $release.Value
                if ($releaseValue.ValueKind -eq 'Null' -or -not $EsxRelease.Contains($release.Name)) { continue }
                if ($Kind -eq 'Drive' -and $releaseValue.ValueKind -eq 'Array' -and $releaseValue.GetArrayLength() -eq 0) { continue }
                $releaseTexts.Add("`"$($release.Name)`":$($releaseValue.GetRawText())")
            }
        } elseif ($name -eq 'vsanSupport') {
            $vsanSupportText = $value.GetRawText()
        } elseif ($value.ValueKind -eq 'String') {
            $fields[$name] = $value.GetString()
        } elseif ($value.ValueKind -eq 'Number') {
            if ($name -eq 'id') { $fields[$name] = $value.GetInt64() } else { $fields[$name] = $value.GetRawText() }
        }
    }
    if ($releaseTexts.Count -eq 0) { return $null }

    $model = "$($fields.model)".Trim()
    if ($Kind -eq 'Controller' -and ([String]::IsNullOrEmpty($fields.vid) -or [String]::IsNullOrEmpty($fields.did))) { return $null }
    if ($Kind -eq 'Drive' -and [String]::IsNullOrEmpty($model)) { return $null }

    $program = $null
    if (-not [String]::IsNullOrEmpty($fields.vcglink)) {
        $program = ConvertTo-VcfUpgradePrecheckVsanHclLinkProgram -BcgLink $fields.vcglink
        if ($null -eq $program) {
            Write-LogMessage -Type WARNING -Message "vSAN HCL entry $($fields.id) has an unrecognized vcglink shape and no BCG link."
        }
    }

    $relJson = "{`"releases`":{$($releaseTexts -join ',')}"
    if ($Kind -eq 'Drive' -and $null -ne $vsanSupportText) { $relJson += ",`"vsanSupport`":$vsanSupportText" }
    $relJson += '}'

    if ($Kind -eq 'Controller') {
        return [PSCustomObject]@{
            id = $fields.id; vid = $fields.vid; did = $fields.did; ssid = $fields.ssid; svid = $fields.svid
            BcgProgram = $program; Kind = $Kind; RelJson = $relJson; rel = $null; ReleaseSyncRoot = [Object]::new()
        }
    }

    $capacity = $null
    $parsedCapacity = 0.0
    if ([Double]::TryParse("$($fields.capacity)", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [Ref]$parsedCapacity)) {
        $capacity = $parsedCapacity
    }

    return [PSCustomObject]@{
        id         = $fields.id
        vendor     = $fields.vendor
        model      = $model.ToLowerInvariant()
        productid  = "$($fields.productid)".Trim().ToLowerInvariant()
        partnumber = "$($fields.partnumber)".Trim()
        capacity   = $capacity
        vid        = "$($fields.vid)"
        did        = "$($fields.did)"
        svid       = "$($fields.svid)"
        ssid       = "$($fields.ssid)"
        BcgProgram = $program
        Kind       = $Kind
        RelJson    = $relJson
        rel        = $null
        ReleaseSyncRoot = [Object]::new()
    }
}
function Get-VcfUpgradePrecheckVsanHclEntryRelease {

    <#
        .SYNOPSIS
        Returns an HCL entry's per-release match data, building it on first use.

        .DESCRIPTION
        Entries from ConvertTo-VcfUpgradePrecheckVsanHclLazyEntry carry their release data as JSON text in
        `RelJson`. The first call parses and normalizes it into `rel` and stores the result on the
        entry; later calls return the stored value. Concurrent workers normalize a shared entry
        once, then release its JSON text. An entry with no `RelJson` (one built directly
        with a `rel`) returns its `rel` unchanged.

        .NOTES
        Mutates the entry's `rel` and `RelJson` properties under the entry's monitor.

        .PARAMETER Entry
        A controller/NIC or drive entry from the feed loader.

        .OUTPUTS
        [PSObject] keyed by normalized release (e.g. '9.0'), or $null when the entry has neither
        `rel` nor `RelJson`.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry
    )

    if ($null -ne $Entry.rel) { return $Entry.rel }
    $syncRoot = $Entry.ReleaseSyncRoot
    if ($null -eq $syncRoot) { $syncRoot = $Entry }
    [Threading.Monitor]::Enter($syncRoot)
    try {
        if ($null -ne $Entry.rel) { return $Entry.rel }
        if ([String]::IsNullOrEmpty($Entry.RelJson)) { return $null }
        $rawEntry = $Entry.RelJson | ConvertFrom-Json
        if ($Entry.Kind -eq 'Controller') {
            $rel = ConvertTo-VcfUpgradePrecheckVsanHclControllerRelease -RawEntry $rawEntry -EsxRelease $Script:VcfUpgradePrecheckVsanHclEsxReleases
        } else {
            $rel = ConvertTo-VcfUpgradePrecheckVsanHclDriveRelease -RawEntry $rawEntry -EsxRelease $Script:VcfUpgradePrecheckVsanHclEsxReleases
        }
        $Entry.rel = $rel
        $Entry.RelJson = $null
        return $rel
    } finally {
        [Threading.Monitor]::Exit($syncRoot)
    }
}
function Add-VcfUpgradePrecheckVsanHclFeedEntry {

    <#
        .SYNOPSIS
        Reads every entry of one feed category and appends the usable ones to a list.

        .DESCRIPTION
        Passes each array element through ConvertTo-VcfUpgradePrecheckVsanHclLazyEntry, so only one raw entry
        is live at once and no full object tree is built. Each usable entry is added to Entries, and
        its BCG `program` value is recorded in Links keyed by entry id.

        .PARAMETER CategoryElement
        The JSON array element for one `data` category.

        .PARAMETER Entries
        List that receives the entries.

        .PARAMETER EsxRelease
        Release keys (e.g. 'ESXi 9.0') to retain.

        .PARAMETER Kind
        `Controller` for the `controller`/`nic` categories, `Drive` for `ssd`/`hdd`.

        .PARAMETER Links
        Hashtable that receives id-to-program pairs.

        .EXAMPLE
        Add-VcfUpgradePrecheckVsanHclFeedEntry -CategoryElement $dataElement.GetProperty('nic') -Entries $entries -EsxRelease $releaseSet -Kind Controller -Links $links
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [System.Text.Json.JsonElement]$CategoryElement,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [ValidateNotNull()] [System.Collections.Generic.List[PSObject]]$Entries,
        [Parameter(Mandatory = $true)] [System.Collections.Generic.HashSet[String]]$EsxRelease,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Drive')] [String]$Kind,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [ValidateNotNull()] [Hashtable]$Links
    )

    foreach ($element in $CategoryElement.EnumerateArray()) {
        $entry = ConvertTo-VcfUpgradePrecheckVsanHclLazyEntry -Element $element -EsxRelease $EsxRelease -Kind $Kind
        if ($null -eq $entry) { continue }
        $Entries.Add($entry)
        if ($null -ne $entry.BcgProgram) { $Links["$($entry.id)"] = $entry.BcgProgram }
    }
}
function Read-VcfUpgradePrecheckVsanHclFeed {

    <#
        .SYNOPSIS
        Reads a raw vSAN HCL feed file into controller/NIC entries, drive entries and a BCG link
        table.

        .DESCRIPTION
        Parses the file with System.Text.Json.JsonDocument and reads it one entry at a time
        (Add-VcfUpgradePrecheckVsanHclFeedEntry). Entries keep their match keys and their retained release
        data as JSON text; `rel` is built on demand by Get-VcfUpgradePrecheckVsanHclEntryRelease. A full
        ConvertFrom-Json of the 21.6 MB feed held about 880 MB of GC heap and a 1.1 GB peak
        process size; the streamed read peaks near 290 MB. The document and file stream are
        disposed and a single [GC]::Collect() runs before returning, because the runtime does not
        release the parse working set on its own while the process is otherwise idle. GC heap size
        and the time spent in each category are logged at DEBUG. The structure is validated by
        Test-VcfUpgradePrecheckVsanHclFeedStructure first.

        .PARAMETER EsxRelease
        Release keys (e.g. 'ESXi 9.0') to retain.

        .PARAMETER Path
        Path of the raw feed file.

        .OUTPUTS
        [PSCustomObject] with .Controllers, .Drives, .Links (id-to-program property bag),
        .JsonUpdatedTime, .TotalCount and .RetrievedAt (UTC last-write time of the feed file), or $null if the file cannot be read or fails
        validation (a WARNING is logged).

        .EXAMPLE
        Read-VcfUpgradePrecheckVsanHclFeed -Path ./Data/VsanHcl/VsanHclFeed.json -EsxRelease @('ESXi 9.0', 'ESXi 9.1')
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$EsxRelease,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $feed = $null
    $stream = $null
    $document = $null
    $loadTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $categoryTimer = [System.Diagnostics.Stopwatch]::new()
    $releaseSet = [System.Collections.Generic.HashSet[String]]::new([String[]]$EsxRelease)
    $categoryKinds = [Ordered]@{ controller = 'Controller'; nic = 'Controller'; ssd = 'Drive'; hdd = 'Drive' }
    Write-VcfUpgradePrecheckVsanHclHeapDebug -Stage 'before parse'
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        $document = [System.Text.Json.JsonDocument]::Parse($stream)
        Write-VcfUpgradePrecheckVsanHclHeapDebug -Stage 'after parse'
        Write-LogMessage -Type DEBUG -Message "vSAN HCL feed load (parse): $($loadTimer.ElapsedMilliseconds) ms."
        $root = $document.RootElement
        if (Test-VcfUpgradePrecheckVsanHclFeedStructure -Root $root) {
            $dataElement = $root.GetProperty('data')
            $links = @{}
            $targets = @{ Controller = [System.Collections.Generic.List[PSObject]]::new(); Drive = [System.Collections.Generic.List[PSObject]]::new() }
            foreach ($category in $categoryKinds.Keys) {
                $kind = $categoryKinds[$category]
                $categoryElement = $dataElement.GetProperty($category)
                $keptBefore = $targets[$kind].Count
                $categoryTimer.Restart()
                Add-VcfUpgradePrecheckVsanHclFeedEntry -CategoryElement $categoryElement -Entries $targets[$kind] -EsxRelease $releaseSet -Kind $kind -Links $links
                Write-LogMessage -Type DEBUG -Message "vSAN HCL feed load ($category): kept $($targets[$kind].Count - $keptBefore) of $($categoryElement.GetArrayLength()) entries in $($categoryTimer.ElapsedMilliseconds) ms."
            }
            Write-VcfUpgradePrecheckVsanHclHeapDebug -Stage 'after entry extraction'
            $declaredReleases = [System.Text.Json.JsonElement]::new()
            $coveredFamilies = $null
            if ($root.TryGetProperty('supportedReleases', [Ref]$declaredReleases)) {
                $coveredFamilies = @(if ($declaredReleases.ValueKind -eq 'Array') {
                    foreach ($release in $declaredReleases.EnumerateArray()) {
                        if ($release.ValueKind -ne 'String') { continue }
                        $name = $release.GetString()
                        if ($releaseSet.Contains($name)) { ($name -split ' ')[1] }
                    }
                })
                $coveredFamilies = @($coveredFamilies | Select-Object -Unique)
            }
            $feed = [PSCustomObject]@{
                CoveredEsxFamilies = $coveredFamilies
                Controllers     = $targets['Controller'].ToArray()
                Drives          = $targets['Drive'].ToArray()
                Links           = [PSCustomObject]$links
                JsonUpdatedTime = $root.GetProperty('jsonUpdatedTime').GetString()
                TotalCount      = $root.GetProperty('totalCount').GetInt32()
                RetrievedAt     = [System.IO.File]::GetLastWriteTimeUtc($Path)
            }
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read vSAN HCL feed file `"$Path`": $($_.Exception.Message)"
        $feed = $null
    } finally {
        if ($null -ne $document) { $document.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }

    [System.GC]::Collect()
    Write-VcfUpgradePrecheckVsanHclHeapDebug -Stage 'after collection'
    Write-LogMessage -Type DEBUG -Message "vSAN HCL feed load (total): $($loadTimer.ElapsedMilliseconds) ms."

    return $feed
}
function Get-VcfUpgradePrecheckVsanHclFeedUpdatedTime {

    <#
        .SYNOPSIS
        Reads the `jsonUpdatedTime` of a vSAN HCL feed file from its first bytes.

        .DESCRIPTION
        `jsonUpdatedTime` is one of the first body fields, so only the leading 512 bytes are read
        and the multi-megabyte file is never parsed. The value is a human-formatted string such
        as "September 29, 2026, 9:08 AM UTC".

        .PARAMETER Path
        Path of the feed file.

        .OUTPUTS
        [String] The `jsonUpdatedTime` text, or $null when the file is unreadable or has no such field.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $buffer = New-Object -TypeName 'System.Byte[]' -ArgumentList 512
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            $bytesRead = $stream.Read($buffer, 0, $buffer.Length)
        } finally {
            $stream.Dispose()
        }
    } catch {
        return $null
    }

    $prefix = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $bytesRead)
    if ($prefix -match '"jsonUpdatedTime"\s*:\s*"([^"]+)"') {
        return $Matches[1]
    }

    return $null
}
function Get-VcfUpgradePrecheckVsanHclSnapshotSentence {

    <#
        .SYNOPSIS
        Describes the loaded vSAN HCL snapshot for a check's Detail text.

        .DESCRIPTION
        Reports the entry count, the publication and retrieval times in the scan host's local time,
        and the age in whole days since publication. The feed file's last-write time records when the
        server downloaded the copy or when the shipped snapshot was refreshed. Returns an empty
        string when no feed is loaded.

        .PARAMETER Now
        Reference time for the age calculation. Defaults to the current UTC time.

        .OUTPUTS
        [String] A sentence starting with a leading space, or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [DateTime]$Now = [DateTime]::UtcNow
    )

    $feed = Get-VcfUpgradePrecheckVsanHclFeedData
    if ([String]::IsNullOrEmpty($feed.JsonUpdatedTime)) { return '' }

    $published = [DateTime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $hasPublishedTime = [DateTime]::TryParseExact($feed.JsonUpdatedTime, "MMMM d, yyyy, h:mm tt 'UTC'", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$published)
    $publishedText = if ($hasPublishedTime) { "published $(Format-VcfUpgradePrecheckSnapshotTime -Timestamp $published)" } else { "version $($feed.JsonUpdatedTime)" }
    $sentence = " vSAN HCL snapshot: $publishedText ($($feed.TotalCount) entries)"
    if ($null -ne $feed.RetrievedAt) {
        $sentence += ", retrieved $(Format-VcfUpgradePrecheckSnapshotTime -Timestamp $feed.RetrievedAt)"
    }
    if ($hasPublishedTime) {
        $sentence += ", $(Get-VcfUpgradePrecheckSnapshotAgeText -Published $published -Now $Now)"
    }

    return "$sentence."
}
function Get-VcfUpgradePrecheckVsanHclFeedPath {

    <#
        .SYNOPSIS
        Chooses the vSAN HCL feed file the loader reads.

        .DESCRIPTION
        Returns the copy downloaded by the VcfUpgradePrecheck server
        ($env:VcfUpgradePrecheckBaseDirectory/Config/VsanHcl/VsanHclFeed.json) when it exists, unless the
        shipped snapshot is verifiably newer (for example after a module upgrade). A
        `jsonUpdatedTime` that cannot be parsed never excludes the downloaded copy.

        .OUTPUTS
        [String[]] The feed paths to try, in order. The shipped snapshot is always last.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param ()

    $shippedPath = Join-Path -Path $PSScriptRoot -ChildPath '../Data/VsanHcl/VsanHclFeed.json'
    if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
        return [String[]]@($shippedPath)
    }

    $downloadedPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'Config/VsanHcl/VsanHclFeed.json'
    if (-not (Test-Path -LiteralPath $downloadedPath -PathType Leaf)) {
        return [String[]]@($shippedPath)
    }

    $timeFormat = "MMMM d, yyyy, h:mm tt 'UTC'"
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $downloadedTime = [DateTime]::MinValue
    $shippedTime = [DateTime]::MinValue
    $downloadedParsed = [DateTime]::TryParseExact((Get-VcfUpgradePrecheckVsanHclFeedUpdatedTime -Path $downloadedPath), $timeFormat, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$downloadedTime)
    $shippedParsed = [DateTime]::TryParseExact((Get-VcfUpgradePrecheckVsanHclFeedUpdatedTime -Path $shippedPath), $timeFormat, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$shippedTime)
    if ($downloadedParsed -and $shippedParsed -and $shippedTime -gt $downloadedTime) {
        Write-LogMessage -Type DEBUG -Message "Shipped vSAN HCL feed ($shippedTime) is newer than the downloaded copy ($downloadedTime); using the shipped feed."
        return [String[]]@($shippedPath)
    }

    return [String[]]@($downloadedPath, $shippedPath)
}
function Get-VcfUpgradePrecheckVsanHclFeedData {

    <#
        .SYNOPSIS
        Loads and caches the raw vSAN HCL feed.

        .DESCRIPTION
        Reads the first valid file from Get-VcfUpgradePrecheckVsanHclFeedPath (a copy downloaded by the
        VcfUpgradePrecheck server, else the snapshot shipped in Data/VsanHcl/ and saved by
        InternalTools/Update-VcfVsanHclData.ps1) through Read-VcfUpgradePrecheckVsanHclFeed, retaining the releases in $Script:VcfUpgradePrecheckVsanHclEsxReleases.
        The result feeds Get-VcfUpgradePrecheckVsanHclData, Get-VcfUpgradePrecheckVsanHclDriveData and
        Get-VcfUpgradePrecheckVsanHclLinkData. Host workers receive the caller's snapshot and indexes.

        .NOTES
        Mutates $Script:VcfUpgradePrecheckVsanHclFeedCache - the feed is loaded once and reused for the life
        of this module instance. A missing or unreadable file caches an empty feed, which callers treat as
        "could not confirm", never as "not compatible".

        .OUTPUTS
        [PSCustomObject] with .Controllers, .Drives, .Links, .JsonUpdatedTime, .TotalCount and .RetrievedAt.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclFeedCache) {
        $feed = $null
        foreach ($path in (Get-VcfUpgradePrecheckVsanHclFeedPath)) {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $feed = Read-VcfUpgradePrecheckVsanHclFeed -Path $path -EsxRelease $Script:VcfUpgradePrecheckVsanHclEsxReleases
            } else {
                Write-LogMessage -Type WARNING -Message "No vSAN HCL feed file found: `"$path`" not found"
            }
            if ($null -ne $feed) {
                Write-LogMessage -Type DEBUG -Message "Loaded vSAN HCL feed from `"$path`"."
                break
            }
        }
        if ($null -eq $feed) {
            $feed = [PSCustomObject]@{ CoveredEsxFamilies = @(); Controllers = @(); Drives = @(); Links = [PSCustomObject]@{}; JsonUpdatedTime = $null; TotalCount = 0; RetrievedAt = $null }
        }
        $Script:VcfUpgradePrecheckVsanHclFeedCache = $feed
    }

    return $Script:VcfUpgradePrecheckVsanHclFeedCache
}
#endregion
