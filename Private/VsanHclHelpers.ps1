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
#region VsanHclHelpers

$Script:VcfUpgradePrecheckVsanHclDataCache = $null
$Script:VcfUpgradePrecheckVsanHclDataIndexCache = $null
$Script:VcfUpgradePrecheckVsanHclDataIndexEntryCount = 0
$Script:VcfUpgradePrecheckVsanHclDriveDataCache = $null
$Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache = $null
$Script:VcfUpgradePrecheckVsanHclDriveDataIndexEntryCount = 0
$Script:VcfUpgradePrecheckVsanHclLinksCache = $null

function Get-VcfUpgradePrecheckVsanHclReferenceData {

    <#
        .SYNOPSIS
        Captures one HCL snapshot and its indexes for all host workers.
        .DESCRIPTION
        Builds indexes in the caller before workers start. Workers share these references across
        vCenters rather than parsing and indexing a separate snapshot in each module instance.
        .PARAMETER Refresh
        Reads a fresh snapshot for a new check invocation, including any validated feed update.
        .OUTPUTS
        [PSCustomObject] Feed and indexes shared only within the current PowerShell process.
        .EXAMPLE
        $referenceData = Get-VcfUpgradePrecheckVsanHclReferenceData
        .NOTES
        Refresh clears the caller's HCL caches. Existing workers retain their snapshot references.
        Lazy release normalization synchronizes on each shared entry.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$Refresh
    )

    if ($Refresh) {
        $Script:VcfUpgradePrecheckVsanHclFeedCache = $null
        $Script:VcfUpgradePrecheckVsanHclDataCache = $null
        $Script:VcfUpgradePrecheckVsanHclDriveDataCache = $null
        $Script:VcfUpgradePrecheckVsanHclLinksCache = $null
        $Script:VcfUpgradePrecheckVsanHclDataIndexCache = $null
        $Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache = $null
    }

    return [PSCustomObject]@{
        Feed = Get-VcfUpgradePrecheckVsanHclFeedData
        ControllerIndex = Get-VcfUpgradePrecheckVsanHclDataIndex
        DriveIndex = Get-VcfUpgradePrecheckVsanHclDriveDataIndex
    }
}
function Set-VcfUpgradePrecheckVsanHclReferenceData {

    <#
        .SYNOPSIS
        Attaches a caller's HCL snapshot and indexes to a host worker.
        .DESCRIPTION
        Assigns shared references without copying entries or building indexes in the worker.
        .PARAMETER ReferenceData
        Snapshot returned by Get-VcfUpgradePrecheckVsanHclReferenceData.
        .EXAMPLE
        Set-VcfUpgradePrecheckVsanHclReferenceData -ReferenceData $referenceData
        .NOTES
        Replaces this module instance's HCL caches. Call before resolving host components.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$ReferenceData
    )

    if ([Object]::ReferenceEquals($Script:VcfUpgradePrecheckVsanHclFeedCache, $ReferenceData.Feed)) { return }
    $Script:VcfUpgradePrecheckVsanHclFeedCache = $ReferenceData.Feed
    $Script:VcfUpgradePrecheckVsanHclDataCache = $ReferenceData.Feed.Controllers
    $Script:VcfUpgradePrecheckVsanHclDriveDataCache = $ReferenceData.Feed.Drives
    $Script:VcfUpgradePrecheckVsanHclLinksCache = $ReferenceData.Feed.Links
    $Script:VcfUpgradePrecheckVsanHclDataIndexCache = $ReferenceData.ControllerIndex
    $Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache = $ReferenceData.DriveIndex
    $Script:VcfUpgradePrecheckVsanHclDataIndexEntryCount = $ReferenceData.Feed.Controllers.Count
    $Script:VcfUpgradePrecheckVsanHclDriveDataIndexEntryCount = $ReferenceData.Feed.Drives.Count
}
function Get-VcfUpgradePrecheckVsanHclData {

    <#
        .SYNOPSIS
        Returns and caches the vSAN Hardware Compatibility List controller/NIC entries from the
        shipped raw feed (Data/VsanHcl/VsanHclFeed.json).

        .DESCRIPTION
        Takes the entries Get-VcfUpgradePrecheckVsanHclFeedData normalized from the snapshot saved by
        InternalTools/Update-VcfVsanHclData.ps1 from the public feed backing
        https://vvs.broadcom.com/service/vsan/all.json, so
        Resolve-VcfUpgradePrecheckVsanHclCompatibility can match host storage controller/NIC PCI identities
        against the vSAN HCL entirely offline.

        .NOTES
        Mutates $Script:VcfUpgradePrecheckVsanHclDataCache - the entry list is read once and reused.

        .OUTPUTS
        [PSObject[]] array of controller/NIC entries (.id, .vid, .did, .ssid, .svid, .rel), or an
        empty array if the file is missing or fails to parse - callers treat that as "could not
        confirm," never as "not compatible."
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclDataCache) {
        $Script:VcfUpgradePrecheckVsanHclDataCache = @((Get-VcfUpgradePrecheckVsanHclFeedData).Controllers)
    }

    return $Script:VcfUpgradePrecheckVsanHclDataCache
}
function Get-VcfUpgradePrecheckVsanHclDataIndex {

    <#
        .SYNOPSIS
        Builds and caches a PCI-identity lookup index over the shipped vSAN HCL controller/NIC
        snapshot, so Resolve-VcfUpgradePrecheckVsanHclCompatibility can match in O(1) instead of scanning
        every shipped entry per host component.

        .DESCRIPTION
        Keys Get-VcfUpgradePrecheckVsanHclData's entries by "vid|did|svid|ssid"; entries with no vid are
        skipped since Resolve-VcfUpgradePrecheckVsanHclCompatibility never looks one up with an empty
        VendorId. Entries that share a key (different vendors or models with the same PCI tuple)
        are all kept, in feed order; Resolve-VcfUpgradePrecheckVsanHclCompatibility evaluates every
        candidate and keeps the best verdict. Controller and NIC entries carry no capacity field,
        so the capacity-based disambiguation vSAN's own HCL engine uses cannot be replicated here.

        .OUTPUTS
        [Hashtable] keyed by "vid|did|svid|ssid" to a List of the matching HCL entries.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclDataIndexCache) {
        $index = @{}
        $entries = @(Get-VcfUpgradePrecheckVsanHclData)
        $Script:VcfUpgradePrecheckVsanHclDataIndexEntryCount = $entries.Count
        foreach ($entry in $entries) {
            if ([String]::IsNullOrEmpty($entry.vid)) { continue }
            $key = "$($entry.vid)|$($entry.did)|$($entry.svid)|$($entry.ssid)"
            if (-not $index.ContainsKey($key)) { $index[$key] = [System.Collections.Generic.List[PSObject]]::new() }
            $index[$key].Add($entry)
        }
        $Script:VcfUpgradePrecheckVsanHclDataIndexCache = $index
    }

    return $Script:VcfUpgradePrecheckVsanHclDataIndexCache
}
function Get-VcfUpgradePrecheckVsanHclDriveData {

    <#
        .SYNOPSIS
        Returns and caches the vSAN Hardware Compatibility List drive entries from the shipped raw
        feed (Data/VsanHcl/VsanHclFeed.json).

        .DESCRIPTION
        Takes the entries Get-VcfUpgradePrecheckVsanHclFeedData normalized from the snapshot saved by
        InternalTools/Update-VcfVsanHclData.ps1 from the public feed backing
        https://vvs.broadcom.com/service/vsan/all.json, so
        Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility can match host SSD/HDD drives against the vSAN
        HCL entirely offline. Every entry is keyed by trimmed, lowercased model string, with a
        trimmed, lowercased productid string as a secondary key for entries whose model is a
        marketing description rather than the terse string ESX actually reports; NVMe drive entries
        (roughly a third of the asset) also carry vid/did/svid/ssid, since an NVMe drive is its own
        PCIe endpoint rather than sitting behind a shared HBA like SAS/SATA.

        .OUTPUTS
        [PSObject[]] array of drive entries (.id, .vendor, .model, .productid, .partnumber,
        .capacity, .vid, .did, .svid,
        .ssid, .rel - the PCI id and productid properties are empty strings when the feed had none
        for that entry), or an empty array if the file is missing or fails to parse - callers treat
        that as "could not confirm," never as "not compatible."
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclDriveDataCache) {
        $Script:VcfUpgradePrecheckVsanHclDriveDataCache = @((Get-VcfUpgradePrecheckVsanHclFeedData).Drives)
    }

    return $Script:VcfUpgradePrecheckVsanHclDriveDataCache
}
function Add-VcfUpgradePrecheckVsanHclIndexEntry {

    <#
        .SYNOPSIS
        Appends an HCL entry to the list stored under a key in a lookup index.

        .PARAMETER Index
        The [Hashtable] of entry list by key to update.

        .PARAMETER Key
        The index key.

        .PARAMETER Entry
        The HCL entry to append.
    #>

    [CmdletBinding()]
    [OutputType([void])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Index,
        [Parameter(Mandatory = $true)] [String]$Key,
        [Parameter(Mandatory = $true)] [PSObject]$Entry
    )

    if (-not $Index.ContainsKey($Key)) { $Index[$Key] = [System.Collections.Generic.List[PSObject]]::new() }
    $Index[$Key].Add($Entry)
}
function Get-VcfUpgradePrecheckVsanHclDriveDataIndex {

    <#
        .SYNOPSIS
        Builds and caches PCI-identity, model, and productid lookup indexes over the shipped vSAN
        HCL drive snapshot, so Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility can match in O(1) instead
        of scanning every shipped entry per host drive.

        .DESCRIPTION
        Keys Get-VcfUpgradePrecheckVsanHclDriveData's entries three ways: PciIndex by "vid|did|svid|ssid"
        (entries with no vid are skipped, mirroring Get-VcfUpgradePrecheckVsanHclDataIndex), ModelIndex by
        the entry's already-normalized model string, and ProductIdIndex by productid. Every index
        maps a key to a list of all entries sharing it, because no single field identifies a drive;
        Get-VcfUpgradePrecheckVsanHclDriveCandidate narrows each list by the fields the host reports.
        Model and productid keys longer than 16 characters also populate separate prefix indexes.

        .OUTPUTS
        [PSCustomObject] with PCI, exact model/productid and 16-character prefix indexes.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclDriveDataIndex
        .NOTES
        Prefix lists preserve exact-index key traversal and retain every candidate per key.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache) {
        $pciIndex = @{}
        $modelIndex = @{}
        $productIdIndex = @{}
        $entries = @(Get-VcfUpgradePrecheckVsanHclDriveData)
        $Script:VcfUpgradePrecheckVsanHclDriveDataIndexEntryCount = $entries.Count
        foreach ($entry in $entries) {
            if (-not [String]::IsNullOrEmpty($entry.vid)) {
                Add-VcfUpgradePrecheckVsanHclIndexEntry -Index $pciIndex -Key "$($entry.vid)|$($entry.did)|$($entry.svid)|$($entry.ssid)" -Entry $entry
            }
            if (-not [String]::IsNullOrEmpty($entry.model)) { Add-VcfUpgradePrecheckVsanHclIndexEntry -Index $modelIndex -Key $entry.model -Entry $entry }
            if (-not [String]::IsNullOrEmpty($entry.productid)) { Add-VcfUpgradePrecheckVsanHclIndexEntry -Index $productIdIndex -Key $entry.productid -Entry $entry }
        }
        $prefixIndexes = @(@{}, @{})
        $exactIndexes = @($modelIndex, $productIdIndex)
        $prefixLength = 16
        for ($index = 0; $index -lt $exactIndexes.Count; $index++) {
            foreach ($key in $exactIndexes[$index].Keys) {
                if ($key.Length -le $prefixLength) { continue }
                $prefix = $key.Substring(0, $prefixLength)
                foreach ($entry in $exactIndexes[$index][$key]) {
                    Add-VcfUpgradePrecheckVsanHclIndexEntry -Index $prefixIndexes[$index] -Key $prefix -Entry $entry
                }
            }
        }
        $Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache = [PSCustomObject]@{
            PciIndex = $pciIndex; ModelIndex = $modelIndex; ProductIdIndex = $productIdIndex
            ModelPrefixIndex = $prefixIndexes[0]; ProductIdPrefixIndex = $prefixIndexes[1]
        }
    }

    return $Script:VcfUpgradePrecheckVsanHclDriveDataIndexCache
}
function Get-VcfUpgradePrecheckVsanHclLinkData {

    <#
        .SYNOPSIS
        Returns and caches the vSAN HCL id-to-BCG-program side table built from the shipped raw
        feed (Data/VsanHcl/VsanHclFeed.json).

        .DESCRIPTION
        Takes the table Get-VcfUpgradePrecheckVsanHclFeedData built from each entry's `vcglink`. Every BCG "view in Compatibility Guide" link is
        https://compatibilityguide.broadcom.com/detail?program=<program>&productId=<id>&persona=live
        with productId always equal to the entry's own id, so this table only needs to carry the
        per-id program value (e.g. "ssd", "hdd", "rdmanic", "vsanio") rather than the full URL;
        Get-VcfUpgradePrecheckVsanHclLink reconstructs the URL from it.

        .NOTES
        Mutates $Script:VcfUpgradePrecheckVsanHclLinksCache - the table is read once and reused.

        .OUTPUTS
        [PSObject] property bag keyed by HCL entry id (string) with the matching program value,
        or an empty PSObject if the feed file is missing or fails to parse.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    if ($null -eq $Script:VcfUpgradePrecheckVsanHclLinksCache) {
        $Script:VcfUpgradePrecheckVsanHclLinksCache = (Get-VcfUpgradePrecheckVsanHclFeedData).Links
    }

    return $Script:VcfUpgradePrecheckVsanHclLinksCache
}
function Get-VcfUpgradePrecheckVsanHclLink {

    <#
        .SYNOPSIS
        Reconstructs the "view in BCG" URL for a matched vSAN HCL entry id.

        .DESCRIPTION
        Looks up Id's program value via Get-VcfUpgradePrecheckVsanHclLinkData and formats it back into the
        Broadcom Compatibility Guide detail URL. Id is used as-is for productId, since every
        BCG link carries the entry's own id.

        .PARAMETER Id
        The matched HCL entry's numeric id (as returned in .MatchedId by
        Resolve-VcfUpgradePrecheckVsanHclCompatibility or Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility).

        .OUTPUTS
        [String] the full BCG detail URL, or $null if Id has no entry in the links side table.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Id
    )

    $links = Get-VcfUpgradePrecheckVsanHclLinkData
    $program = $links.$Id
    if ([String]::IsNullOrEmpty($program)) { return $null }

    return "https://compatibilityguide.broadcom.com/detail?program=$program&productId=$Id&persona=live"
}
function Test-VcfUpgradePrecheckVsanHclTargetCoverage {

    <#
        .SYNOPSIS
        Verifies that the local HCL data covers an ESX release family.
        .DESCRIPTION
        Uses the feed's declared releases after the loader's filter. Legacy feeds without release metadata
        use the loader's release list.
        .PARAMETER EsxVersion
        Target ESX release, with optional patch and build components.
        .PARAMETER Feed
        The optional feed snapshot. Defaults to the feed already loaded in this module instance.
        .EXAMPLE
        Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion '9.1.0.0300'
        .NOTES
        Does not load the feed or query the online guide.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$EsxVersion,
        [Parameter()] [AllowNull()] [PSObject]$Feed = $Script:VcfUpgradePrecheckVsanHclFeedCache
    )

    $family = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    if ([String]::IsNullOrEmpty($family)) { return $false }
    if ($null -ne $Feed.CoveredEsxFamilies) { return $family -in $Feed.CoveredEsxFamilies }
    return "ESXi $family" -in $Script:VcfUpgradePrecheckVsanHclEsxReleases
}
function Resolve-VcfUpgradePrecheckVsanHclOlderFamily {

    <#
        .SYNOPSIS
        Finds the newest pre-target-family ESX release a matched vSAN HCL entry is certified for.

        .DESCRIPTION
        Used by Resolve-VcfUpgradePrecheckVsanHclCompatibility and Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility
        when a matched entry has no release data for the target ESX family (e.g. '9.1'), to tell
        "on the HCL but only certified for an older release" (IncompatibleWithTargetRelease) apart from
        "no release data at all for this entry" (Unknown). Shipped release keys for a given major
        version can include update releases (e.g. '8.0', '8.0 U1', '8.0 U2', '8.0 U3'); the highest
        numeric major and minor version is returned with any update suffix stripped.

        .PARAMETER Rel
        The matched HCL entry's .rel property (PSCustomObject keyed by normalized release, e.g.
        '9.1', '8.0 U3'), or $null.

        .PARAMETER TargetFamily
        The target ESX major.minor family being checked against, e.g. '9.1' - release keys
        in this family's major version or a newer major version are excluded.

        .OUTPUTS
        [String] the newest older major.minor family found (e.g. '8.0'), or $null if Rel is $null,
        has no properties, or has no release key before TargetFamily's major version.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Rel,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$TargetFamily
    )

    if ($null -eq $Rel) { return $null }

    $target = [Version]$TargetFamily
    $families = foreach ($key in $Rel.PSObject.Properties.Name) {
        $family = $null
        if ([Version]::TryParse(($key -split ' ')[0], [Ref]$family) -and $family.Major -lt $target.Major) { $family }
    }
    $newest = $families | Sort-Object -Descending | Select-Object -First 1
    if ($newest) { return $newest.ToString(2) }
    return $null
}
function ConvertTo-VcfUpgradePrecheckVsanHclControllerDriverVersion {

    <#
        .SYNOPSIS
        Normalizes a storage controller driver version for comparison with an HCL driver version.

        .DESCRIPTION
        Mirrors vSAN's controller driver version normalization: keeps the text up to and including
        'vmw', or the text before '-1OEM', and otherwise returns the trimmed value.

        .PARAMETER Version
        The driver version string from the host or the HCL.

        .OUTPUTS
        [String] the normalized version.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Version
    )

    $trimmed = ([String]$Version).Trim()
    $vmwMatch = [Regex]::Match($trimmed, '^.*?vmw')
    if ($vmwMatch.Success) { return $vmwMatch.Value }
    $oemIndex = $trimmed.IndexOf('-1OEM', [StringComparison]::Ordinal)
    if ($oemIndex -ge 0) { return $trimmed.Substring(0, $oemIndex) }
    return $trimmed
}
function Test-VcfUpgradePrecheckVsanHclDriverVersionMatch {

    <#
        .SYNOPSIS
        Tests whether a host driver version matches an HCL driver version.

        .DESCRIPTION
        'Controller' compares both versions after ConvertTo-VcfUpgradePrecheckVsanHclControllerDriverVersion.
        'Network' compares both base versions before their first '-'.

        .PARAMETER HostVersion
        The driver version reported by the host.

        .PARAMETER HclVersion
        The driver version listed in the HCL.

        .PARAMETER DeviceKind
        'Controller' or 'Network'.

        .OUTPUTS
        [Bool] $true when the versions match; $false when either is blank or they differ.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HostVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$HclVersion,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind
    )

    if ([String]::IsNullOrWhiteSpace($HostVersion) -or [String]::IsNullOrWhiteSpace($HclVersion)) { return $false }

    if ($DeviceKind -eq 'Network') {
        $hostPrefix = ($HostVersion.Trim() -split '-')[0]
        $hclBaseVersion = ($HclVersion.Trim() -split '-')[0]
        return $hclBaseVersion -ceq $hostPrefix
    }

    $normalizedHost = ConvertTo-VcfUpgradePrecheckVsanHclControllerDriverVersion -Version $HostVersion
    $normalizedHcl = ConvertTo-VcfUpgradePrecheckVsanHclControllerDriverVersion -Version $HclVersion
    return $normalizedHost -ceq $normalizedHcl
}
function Test-VcfUpgradePrecheckVsanHclModeMatch {

    <#
        .SYNOPSIS
        Tests whether a certified vSAN support list includes the host's architecture.

        .DESCRIPTION
        NIC support uses vSAN or vSAN ESA labels; drive support uses OSA tier or ESA single-tier labels.

        .PARAMETER SupportedVsanTypes
        Support labels from the matched HCL firmware row.

        .PARAMETER VsanMode
        The host cluster's OSA or ESA architecture.

        .PARAMETER DeviceKind
        Network or Drive, which use different feed labels.

        .OUTPUTS
        [Bool] whether the support labels include the requested architecture.

        .EXAMPLE
        Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes @('vSAN ESA') -VsanMode ESA -DeviceKind Network
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [String[]]$SupportedVsanTypes = @(),
        [Parameter(Mandatory = $true)] [ValidateSet('OSA', 'ESA')] [String]$VsanMode,
        [Parameter(Mandatory = $true)] [ValidateSet('Network', 'Drive')] [String]$DeviceKind
    )

    if ($DeviceKind -eq 'Network') {
        if ($VsanMode -eq 'ESA') { return $SupportedVsanTypes -contains 'vSAN ESA' }
        return $SupportedVsanTypes -contains 'vSAN'
    }
    if ($VsanMode -eq 'ESA') { return $SupportedVsanTypes -contains 'vSANESA-Singletier' }
    return @($SupportedVsanTypes | Where-Object { $_ -match '^(AF|HY)-' }).Count -gt 0
}
function New-VcfUpgradePrecheckVsanHclVerdict {

    <#
        .SYNOPSIS
        Builds the verdict object returned by Resolve-VcfUpgradePrecheckVsanHclCompatibility.

        .PARAMETER Status
        The verdict status.

        .PARAMETER SupportedVsanTypes
        Supported vSAN types for the matched release or firmware.

        .PARAMETER MatchedId
        The matched HCL entry id.

        .PARAMETER Release
        The ESX family reported as LatestCompatibleRelease.

        .PARAMETER SupportedDriverVersions
        Driver versions the HCL lists for the matched driver.

        .PARAMETER SupportedFirmwareVersions
        Firmware versions the HCL lists for the matched driver version.

        .PARAMETER SupportedCombinations
        Driver version and firmware combinations the HCL lists for the matched release, as
        display strings (see Get-VcfUpgradePrecheckVsanHclSupportedCombination).

        .PARAMETER CurrentRelease
        The HCL release key of the host's installed ESX release (e.g. '8.0 U3'), or $null when it
        could not be derived.

        .PARAMETER CommonFirmwareState
        'Common' (firmware certified on both the installed and target release exists), 'NoneCommon'
        (both releases list firmware but none is shared) or 'NotEvaluated'.

        .PARAMETER CommonFirmwareVersions
        Firmware revisions certified on both the installed and target release.

        .PARAMETER RecommendedCombination
        The one driver and firmware combination to apply, as a display string. Empty when none is
        recommended.

        .PARAMETER RecommendedCertifiedOnBoth
        Whether the recommended firmware is certified on both the installed and target release.

        .OUTPUTS
        [PSObject] with Status, SupportedVsanTypes, MatchedId, LatestCompatibleRelease,
        SupportedDriverVersions, SupportedFirmwareVersions, SupportedCombinations, CurrentRelease,
        CommonFirmwareState, CommonFirmwareVersions, RecommendedCombination and
        RecommendedCertifiedOnBoth.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Status,
        [Parameter(Mandatory = $false)] [String[]]$SupportedVsanTypes = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$MatchedId = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$Release = $null,
        [Parameter(Mandatory = $false)] [String[]]$SupportedDriverVersions = @(),
        [Parameter(Mandatory = $false)] [String[]]$SupportedFirmwareVersions = @(),
        [Parameter(Mandatory = $false)] [String[]]$SupportedCombinations = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$CurrentRelease = $null,
        [Parameter(Mandatory = $false)] [ValidateSet('Common', 'NoneCommon', 'NotEvaluated')] [String]$CommonFirmwareState = 'NotEvaluated',
        [Parameter(Mandatory = $false)] [String[]]$CommonFirmwareVersions = @(),
        [Parameter(Mandatory = $false)] [String]$RecommendedCombination = '',
        [Parameter(Mandatory = $false)] [Bool]$RecommendedCertifiedOnBoth = $false
    )

    return [PSCustomObject]@{
        Status                    = $Status
        SupportedVsanTypes        = @($SupportedVsanTypes)
        MatchedId                 = $MatchedId
        LatestCompatibleRelease   = $Release
        SupportedDriverVersions   = @($SupportedDriverVersions)
        SupportedFirmwareVersions = @($SupportedFirmwareVersions)
        SupportedCombinations     = @($SupportedCombinations)
        CurrentRelease            = $CurrentRelease
        CommonFirmwareState       = $CommonFirmwareState
        CommonFirmwareVersions    = @($CommonFirmwareVersions)
        RecommendedCombination    = $RecommendedCombination
        RecommendedCertifiedOnBoth = $RecommendedCertifiedOnBoth
    }
}
function Get-VcfUpgradePrecheckVsanHclCombinationPair {

    <#
        .SYNOPSIS
        Lists the driver version and firmware pairs an HCL release accepts, one object per pair.

        .DESCRIPTION
        Flattens the release's per-driver version and firmware rows into pair objects. A driver
        version with no firmware listed yields one pair with an empty Firmware. When DriverName
        names a driver present in the release, only that driver's pairs are returned; otherwise
        every driver's pairs are returned, so a component running a driver the HCL does not list
        still sees what would be supported. For network adapters with a VsanMode, firmware rows
        whose support labels exclude that architecture are dropped.

        .PARAMETER Release
        The matched entry's release object (.drv keyed by driver name, then driver version, each
        with an .fws array of .fw rows).

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture to filter network firmware rows by. Optional.

        .PARAMETER DeviceKind
        'Controller' or 'Network'; controller rows are not filtered by mode.

        .OUTPUTS
        [PSObject[]] with Driver, DriverVersion and Firmware, in HCL order; empty when the release
        lists no drivers.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Release,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VsanMode,
        [Parameter(Mandatory = $false)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind = 'Controller'
    )

    $drivers = $Release.drv
    if ($null -eq $drivers) { return @() }

    $driverNames = @($drivers.PSObject.Properties.Name)
    if (-not [String]::IsNullOrWhiteSpace($DriverName) -and $driverNames -contains $DriverName) {
        $driverNames = @($DriverName)
    }

    $modeAware = -not [String]::IsNullOrWhiteSpace($VsanMode) -and $DeviceKind -eq 'Network'
    $pairs = @(foreach ($name in $driverNames) {
            foreach ($versionProperty in $drivers.$name.PSObject.Properties) {
                $rows = @($versionProperty.Value.fws | Where-Object { -not [String]::IsNullOrWhiteSpace($_.fw) })
                if ($modeAware) { $rows = @($rows | Where-Object { Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes @($_.vs) -VsanMode $VsanMode -DeviceKind Network }) }
                $firmwares = @($rows | ForEach-Object { $_.fw.Trim() } | Select-Object -Unique)
                if ($firmwares.Count -eq 0 -and @($versionProperty.Value.fws | Where-Object { -not [String]::IsNullOrWhiteSpace($_.fw) }).Count -gt 0) { continue }
                if ($firmwares.Count -eq 0) {
                    [PSCustomObject]@{ Driver = $name; DriverVersion = $versionProperty.Name; Firmware = '' }
                    continue
                }
                foreach ($firmware in $firmwares) { [PSCustomObject]@{ Driver = $name; DriverVersion = $versionProperty.Name; Firmware = $firmware } }
            }
        })

    return $pairs
}
function ConvertTo-VcfUpgradePrecheckVsanHclCombinationText {

    <#
        .SYNOPSIS
        Formats a driver version and firmware pair as the combination display string.

        .PARAMETER Pair
        A pair object from Get-VcfUpgradePrecheckVsanHclCombinationPair (.Driver, .DriverVersion, .Firmware).

        .OUTPUTS
        [String] e.g. "lsi_msgpt35 37.00.00.00-1vmw.910 / firmware 33.15.00.00", or
        "lsi_msgpt35 37.00.00.00-1vmw.910 (any firmware)" when the pair lists no firmware.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Pair
    )

    if ([String]::IsNullOrWhiteSpace($Pair.Firmware)) { return "$($Pair.Driver) $($Pair.DriverVersion) (any firmware)" }
    return "$($Pair.Driver) $($Pair.DriverVersion) / firmware $($Pair.Firmware)"
}
function Get-VcfUpgradePrecheckVsanHclSupportedCombination {

    <#
        .SYNOPSIS
        Lists the driver version and firmware combinations an HCL entry accepts for one ESX release.

        .DESCRIPTION
        Formats each pair from Get-VcfUpgradePrecheckVsanHclCombinationPair as one display string,
        e.g. "lsi_msgpt35 37.00.00.00-1vmw.910 / firmware 33.15.00.00". A driver version with no
        firmware listed reads "(any firmware)".

        .PARAMETER Release
        The matched entry's release object (.drv keyed by driver name, then driver version, each
        with an .fws array of .fw rows).

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture to filter network firmware rows by. Optional.

        .PARAMETER DeviceKind
        'Controller' or 'Network'; controller rows are not filtered by mode.

        .OUTPUTS
        [String[]] One string per supported combination, empty when the release lists no drivers.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Release,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VsanMode,
        [Parameter(Mandatory = $false)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind = 'Controller'
    )

    $pairs = @(Get-VcfUpgradePrecheckVsanHclCombinationPair -Release $Release -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind)
    return @($pairs | ForEach-Object { ConvertTo-VcfUpgradePrecheckVsanHclCombinationText -Pair $_ })
}
function Select-VcfUpgradePrecheckVsanHclRecommendedPair {

    <#
        .SYNOPSIS
        Picks the single driver and firmware pair to recommend from a release's pairs.

        .DESCRIPTION
        Prefers pairs whose firmware is certified on both the installed and target release (when
        CommonFirmware is supplied), then the highest driver version compared numerically on its
        dotted prefix. If distinct pairs tie, the report retains the supported combinations
        without selecting one. Pairs with no firmware are only recommended when no pair lists one.

        .PARAMETER Pair
        Pair objects from Get-VcfUpgradePrecheckVsanHclCombinationPair.

        .PARAMETER CommonFirmware
        Firmware revisions certified on both releases. Optional.

        .OUTPUTS
        [PSObject] the chosen pair with an added CertifiedOnBoth ([Bool]) property, or $null when
        there is no unique best pair.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Pair,
        [Parameter(Mandatory = $false)] [String[]]$CommonFirmware = @()
    )

    $withFirmware = @($Pair | Where-Object { -not [String]::IsNullOrWhiteSpace($_.Firmware) })
    $candidates = $Pair
    if ($withFirmware.Count -gt 0) { $candidates = $withFirmware }
    if ($candidates.Count -eq 0) { return $null }

    $common = @($CommonFirmware | Where-Object { $_ })
    $ranked = @(foreach ($candidate in $candidates) {
            $numericParts = @(($candidate.DriverVersion -split '-')[0] -split '\.' | ForEach-Object { $number = 0L; if ([Int64]::TryParse($_, [Ref]$number)) { $number } else { 0L } })
            [PSCustomObject]@{
                Pair     = $candidate
                OnBoth   = ($common -contains $candidate.Firmware)
                SortKey  = (($numericParts | ForEach-Object { $_.ToString('D12') }) -join '.')
            }
        })

    $best = ($ranked | Sort-Object -Property OnBoth, SortKey -Descending)[0]
    $tied = @($ranked | Where-Object { $_.OnBoth -eq $best.OnBoth -and $_.SortKey -ceq $best.SortKey } |
        ForEach-Object Pair | Group-Object -Property Driver, DriverVersion, Firmware)
    if ($tied.Count -ne 1) { return $null }
    return [PSCustomObject]@{
        Driver          = $best.Pair.Driver
        DriverVersion   = $best.Pair.DriverVersion
        Firmware        = $best.Pair.Firmware
        CertifiedOnBoth = $best.OnBoth
    }
}
function ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey {

    <#
        .SYNOPSIS
        Maps an installed ESX version to the vSAN HCL release key it is certified under.

        .DESCRIPTION
        ESX 9.x and later are keyed by major.minor ('9.0', '9.1'); the update number is a patch
        level. ESX 8.x and earlier are keyed by update release: '8.0.3' becomes '8.0 U3' and
        '8.0.0' becomes '8.0'.

        .PARAMETER EsxVersion
        The installed ESX version, e.g. '8.0.3' or '9.0.1.0.24755229'.

        .OUTPUTS
        [String] the HCL release key, or $null when the version cannot be parsed.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion '8.0.3'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$EsxVersion
    )

    $match = [Regex]::Match("$EsxVersion".Trim(), '^(?<major>\d+)\.(?<minor>\d+)(?:\.(?<update>\d+))?')
    if (-not $match.Success) { return $null }

    $family = "$($match.Groups['major'].Value).$($match.Groups['minor'].Value)"
    if ([Int]$match.Groups['major'].Value -ge 9) { return $family }

    $update = if ($match.Groups['update'].Success) { [Int]$match.Groups['update'].Value } else { 0 }
    if ($update -gt 0) { return "$family U$update" }
    return $family
}
function Get-VcfUpgradePrecheckVsanHclReleaseFirmware {

    <#
        .SYNOPSIS
        Lists the firmware revisions an HCL entry certifies for one ESX release.

        .DESCRIPTION
        Collects the firmware rows of a controller/NIC release (restricted to DriverName when the
        release lists that driver) or of a drive release. For network and drive rows with a VsanMode,
        only rows whose support labels include that architecture count. A release is unrestricted
        when it lists no firmware rows or when any row carries no firmware value, because the HCL
        then accepts any firmware.

        .PARAMETER Release
        The entry's release object from Get-VcfUpgradePrecheckVsanHclEntryRelease (.drv or .fws).

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture to filter rows by. Optional.

        .PARAMETER DeviceKind
        'Controller', 'Network' or 'Drive'; controller rows are not filtered by mode.

        .OUTPUTS
        [PSObject] with Restricted ([Bool]) and Firmware ([String[]], trimmed, unique).
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Release,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VsanMode,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Network', 'Drive')] [String]$DeviceKind
    )

    $rows = @()
    $drivers = $Release.drv
    if ($null -ne $drivers) {
        $driverNames = @($drivers.PSObject.Properties.Name)
        if (-not [String]::IsNullOrWhiteSpace($DriverName) -and $driverNames -contains $DriverName) { $driverNames = @($DriverName) }
        $rows = @(foreach ($name in $driverNames) {
                foreach ($versionProperty in $drivers.$name.PSObject.Properties) { $versionProperty.Value.fws }
            })
    } else {
        $rows = @($Release.fws)
    }
    $rows = @($rows | Where-Object { $null -ne $_ })

    $hasUntrackedRow = @($rows | Where-Object { [String]::IsNullOrWhiteSpace($_.fw) }).Count -gt 0
    if ($rows.Count -eq 0 -or $hasUntrackedRow) { return [PSCustomObject]@{ Restricted = $false; Firmware = @() } }

    $modeAware = -not [String]::IsNullOrWhiteSpace($VsanMode) -and $DeviceKind -ne 'Controller'
    $eligible = @($rows | Where-Object { -not $modeAware -or (Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes @($_.vs) -VsanMode $VsanMode -DeviceKind $DeviceKind) })
    return [PSCustomObject]@{ Restricted = $true; Firmware = @($eligible | ForEach-Object { $_.fw.Trim() } | Select-Object -Unique) }
}
function Get-VcfUpgradePrecheckVsanHclCommonFirmware {

    <#
        .SYNOPSIS
        Finds the firmware an HCL entry certifies on both the host's installed ESX release and the
        target release.

        .DESCRIPTION
        Firmware is usually updated while the host still runs the installed release, then the host
        is upgraded. A firmware revision is only safe across both steps when the entry certifies it
        for each release, so this intersects the two releases' firmware lists (trimmed,
        case-insensitive, as vSAN compares them). A release that accepts any firmware does not
        narrow the other release's list. Driver versions are not compared: they differ by release
        because the driver ships with the ESX image.

        .PARAMETER Entry
        The matched controller/NIC or drive HCL entry.

        .PARAMETER CurrentReleaseKey
        The installed release's HCL key (see ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey).

        .PARAMETER TargetFamily
        The target ESX major.minor family, e.g. '9.1'.

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture to filter rows by. Optional.

        .PARAMETER DeviceKind
        'Controller', 'Network' or 'Drive'.

        .OUTPUTS
        [PSObject] with State ('Common', 'NoneCommon' or 'NotEvaluated') and Firmware ([String[]]).
        NotEvaluated means the installed release is unknown, equals the target, either release has
        no data for the entry, or neither release tracks firmware.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentReleaseKey,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$TargetFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VsanMode,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Network', 'Drive')] [String]$DeviceKind
    )

    $notEvaluated = [PSCustomObject]@{ State = 'NotEvaluated'; Firmware = @() }
    if ([String]::IsNullOrEmpty($CurrentReleaseKey) -or $CurrentReleaseKey -eq $TargetFamily) { return $notEvaluated }

    $entryRelease = Get-VcfUpgradePrecheckVsanHclEntryRelease -Entry $Entry
    $currentRelease = $entryRelease.$CurrentReleaseKey
    $targetRelease = $entryRelease.$TargetFamily
    if ($null -eq $currentRelease -or $null -eq $targetRelease) { return $notEvaluated }

    $current = Get-VcfUpgradePrecheckVsanHclReleaseFirmware -Release $currentRelease -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind
    $target = Get-VcfUpgradePrecheckVsanHclReleaseFirmware -Release $targetRelease -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind
    if (-not $current.Restricted -and -not $target.Restricted) { return $notEvaluated }

    $common = @(if (-not $current.Restricted) { $target.Firmware } elseif (-not $target.Restricted) { $current.Firmware } else { $current.Firmware | Where-Object { $target.Firmware -contains $_ } })
    $state = if ($common.Count -gt 0) { 'Common' } else { 'NoneCommon' }
    return [PSCustomObject]@{ State = $state; Firmware = $common }
}
function Add-VcfUpgradePrecheckVsanHclCommonFirmware {

    <#
        .SYNOPSIS
        Adds the installed-release and common-firmware properties to a resolver's final verdict.

        .DESCRIPTION
        Looks up the candidate entry the verdict matched (by MatchedId) and sets CurrentRelease,
        CommonFirmwareState and CommonFirmwareVersions on the verdict, using
        Get-VcfUpgradePrecheckVsanHclCommonFirmware. A verdict with no matched entry, or no installed ESX
        version, keeps CommonFirmwareState 'NotEvaluated'. For a FirmwareNotCertified controller or
        network verdict it also sets RecommendedCombination and RecommendedCertifiedOnBoth from
        Select-VcfUpgradePrecheckVsanHclRecommendedPair.

        .NOTES
        Mutates the supplied verdict.

        .PARAMETER Verdict
        The verdict chosen by Select-VcfUpgradePrecheckVsanHclBestVerdict.

        .PARAMETER Candidate
        The HCL entries the verdict was chosen from.

        .PARAMETER CurrentEsxVersion
        The host's installed ESX version, e.g. '8.0.3'. Optional.

        .PARAMETER EsxFamily
        The target ESX major.minor family, e.g. '9.1'.

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture. Optional.

        .PARAMETER DeviceKind
        'Controller', 'Network' or 'Drive'.

        .OUTPUTS
        [PSObject] the same verdict with the added properties.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Verdict,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Candidate,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VsanMode,
        [Parameter(Mandatory = $true)] [ValidateSet('Controller', 'Network', 'Drive')] [String]$DeviceKind
    )

    $currentKey = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $CurrentEsxVersion
    $common = [PSCustomObject]@{ State = 'NotEvaluated'; Firmware = @() }
    $recommended = $null
    $entry = $null
    if ($null -ne $Verdict.MatchedId) {
        foreach ($candidateEntry in $Candidate) {
            if ($candidateEntry.id -eq $Verdict.MatchedId) {
                $entry = $candidateEntry
                break
            }
        }
    }
    if ($null -ne $entry) {
        $common = Get-VcfUpgradePrecheckVsanHclCommonFirmware -Entry $entry -CurrentReleaseKey $currentKey -TargetFamily $EsxFamily -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind
        if ($Verdict.Status -eq 'FirmwareNotCertified' -and $DeviceKind -ne 'Drive') {
            $targetRelease = (Get-VcfUpgradePrecheckVsanHclEntryRelease -Entry $entry).$EsxFamily
            if ($null -ne $targetRelease) {
                $pairs = @(Get-VcfUpgradePrecheckVsanHclCombinationPair -Release $targetRelease -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind)
                $recommended = Select-VcfUpgradePrecheckVsanHclRecommendedPair -Pair $pairs -CommonFirmware @($common.Firmware)
            }
        }
    }

    $recommendedText = ''
    if ($null -ne $recommended) { $recommendedText = ConvertTo-VcfUpgradePrecheckVsanHclCombinationText -Pair $recommended }
    return Add-Member -InputObject $Verdict -PassThru -Force -NotePropertyMembers @{
        CurrentRelease             = $currentKey
        TargetRelease              = $EsxFamily
        CommonFirmwareState        = $common.State
        CommonFirmwareVersions     = @($common.Firmware)
        RecommendedCombination     = $recommendedText
        RecommendedCertifiedOnBoth = ($null -ne $recommended -and $recommended.CertifiedOnBoth)
    }
}
function Resolve-VcfUpgradePrecheckVsanHclEntryVerdict {

    <#
        .SYNOPSIS
        Produces the vSAN HCL verdict for one matched controller or NIC entry.

        .DESCRIPTION
        Applies the release, driver version and firmware rules to a single HCL entry. Used by
        Resolve-VcfUpgradePrecheckVsanHclCompatibility once per candidate entry sharing a PCI identity.
        An exact driver package wins over a normalized match. Multiple normalized matches leave the firmware verdict unknown.

        .PARAMETER Entry
        The matched HCL entry (.id, .rel).

        .PARAMETER EsxFamily
        The target ESX major.minor family, e.g. '9.1'.

        .PARAMETER DriverName
        The driver module name in use on the host. Optional.

        .PARAMETER DriverVersion
        The driver version in use on the host. Optional.

        .PARAMETER FirmwareVersion
        The firmware version in use on the host. Optional.

        .PARAMETER DeviceKind
        'Controller' or 'Network'; selects the driver version comparison.

        .PARAMETER VsanMode
        OSA or ESA architecture to verify for a network adapter.

        .OUTPUTS
        [PSObject] a verdict from New-VcfUpgradePrecheckVsanHclVerdict.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion,
        [Parameter(Mandatory = $false)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind = 'Controller',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VsanMode
    )

    if (-not (Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion $EsxFamily)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'NotVerifiableOffline'
    }
    $entryRelease = Get-VcfUpgradePrecheckVsanHclEntryRelease -Entry $Entry
    $release = $entryRelease.$EsxFamily
    if ($null -eq $release) {
        $olderFamily = Resolve-VcfUpgradePrecheckVsanHclOlderFamily -Rel $entryRelease -TargetFamily $EsxFamily
        if ($null -ne $olderFamily) {
            return New-VcfUpgradePrecheckVsanHclVerdict -Status 'IncompatibleWithTargetRelease' -MatchedId $Entry.id -Release $olderFamily
        }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown'
    }

    $combinations = @(Get-VcfUpgradePrecheckVsanHclSupportedCombination -Release $release -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind)
    if ([String]::IsNullOrWhiteSpace($DriverName)) {
        if ($DeviceKind -eq 'Network') {
            return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown' -MatchedId $Entry.id -Release $EsxFamily -SupportedCombinations $combinations
        }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Compatible' -SupportedVsanTypes @($release.vs) -MatchedId $Entry.id -Release $EsxFamily -SupportedCombinations $combinations
    }

    if ($DeviceKind -eq 'Network' -and [String]::IsNullOrWhiteSpace($DriverVersion)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown' -MatchedId $Entry.id -Release $EsxFamily -SupportedCombinations $combinations
    }

    $driverVersions = $release.drv.$DriverName
    $supportedDrivers = @()
    if ($driverVersions) { $supportedDrivers = @($driverVersions.PSObject.Properties.Name) }

    $matchingVersions = @($supportedDrivers | Where-Object { $_ -ceq ([String]$DriverVersion).Trim() })
    if ($matchingVersions.Count -eq 0) {
        $matchingVersions = @($supportedDrivers | Where-Object { Test-VcfUpgradePrecheckVsanHclDriverVersionMatch -HostVersion $DriverVersion -HclVersion $_ -DeviceKind $DeviceKind })
    }
    if ($matchingVersions.Count -gt 1) {
        $verdict = New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown' -MatchedId $Entry.id -Release $EsxFamily -SupportedDriverVersions @($matchingVersions | Sort-Object) -SupportedCombinations $combinations
        return Add-Member -InputObject $verdict -NotePropertyName DriverPackageAmbiguous -NotePropertyValue $true -PassThru
    }
    if ($matchingVersions.Count -eq 0) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'FirmwareNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedDriverVersions $supportedDrivers -SupportedCombinations $combinations
    }

    $firmwareRows = @($driverVersions.($matchingVersions[0]).fws)
    $supportedFirmware = @($firmwareRows | Where-Object { -not [String]::IsNullOrWhiteSpace($_.fw) } | ForEach-Object { $_.fw } | Select-Object -Unique)
    if ($supportedFirmware.Count -eq 0) {
        if ($DeviceKind -eq 'Network' -and $VsanMode -and -not (Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes @($release.vs) -VsanMode $VsanMode -DeviceKind Network)) {
            return New-VcfUpgradePrecheckVsanHclVerdict -Status 'VsanModeNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedVsanTypes @($release.vs) -SupportedCombinations $combinations
        }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Compatible' -SupportedVsanTypes @($release.vs) -MatchedId $Entry.id -Release $EsxFamily -SupportedDriverVersions $supportedDrivers -SupportedCombinations $combinations
    }

    $hostFirmware = ([String]$FirmwareVersion).Trim()
    if ([String]::IsNullOrWhiteSpace($hostFirmware)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown' -MatchedId $Entry.id -Release $EsxFamily -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
    }
    $matchedFirmwareRows = @($firmwareRows | Where-Object { -not [String]::IsNullOrWhiteSpace($_.fw) -and $_.fw.Trim() -ieq $hostFirmware })
    if ($matchedFirmwareRows.Count -eq 0) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'FirmwareNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedDriverVersions $supportedDrivers -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
    }

    $supportedTypes = @($matchedFirmwareRows | ForEach-Object { $_.vs } | Select-Object -Unique)
    if ($DeviceKind -eq 'Network' -and $VsanMode -and -not (Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes $supportedTypes -VsanMode $VsanMode -DeviceKind Network)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'VsanModeNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedVsanTypes $supportedTypes -SupportedCombinations $combinations
    }
    return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Compatible' -SupportedVsanTypes $supportedTypes -MatchedId $Entry.id -Release $EsxFamily -SupportedDriverVersions $supportedDrivers -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
}
function Resolve-VcfUpgradePrecheckVsanHclCompatibility {

    <#
        .SYNOPSIS
        Flags whether an ESX host's storage controller or NIC appears on Broadcom's published
        vSAN Hardware Compatibility List for a given ESX release, and whether its driver/firmware
        is a supported combination.

        .DESCRIPTION
        Matches VendorId/DeviceId/SubVendorId/SubDeviceId against each shipped HCL entry's
        vid/did/svid/ssid. When several entries share the tuple, every one is evaluated and the
        best verdict wins (Compatible, then FirmwareNotCertified, then IncompatibleWithTargetRelease,
        then Unknown). Tied entries retain their supported options without claiming one match.
        Falls back to svid/ssid "0000" when the exact tuple has no
        match, mirroring vSAN's own controller lookup (VsanHclUtil.lookupController's Intel VMD
        case), since some controllers report their real subvendor/subdevice while the shipped HCL
        entry only carries the wildcard form. ESXi 9.0/9.1 data drives this check's Compatible/
        FirmwareNotCertified verdicts; ESXi 8.0.x data is also shipped solely so a component with
        no 9.x release data can be told apart as IncompatibleWithTargetRelease rather than Unknown (see
        Resolve-VcfUpgradePrecheckVsanHclOlderFamily). When DriverName/DriverVersion/FirmwareVersion are
        supplied, the match drills into
        the entry's per-driver firmware list; when they are omitted, the release-level supported
        vSAN types are returned without a driver/firmware-specific verdict.

        .PARAMETER VendorId
        The host PCI VendorId, normalized lowercase 4-hex-digit (e.g. "1000").

        .PARAMETER DeviceId
        The host PCI DeviceId, normalized lowercase 4-hex-digit.

        .PARAMETER SubVendorId
        The host PCI SubVendorId, normalized lowercase 4-hex-digit.

        .PARAMETER SubDeviceId
        The host PCI SubDeviceId, normalized lowercase 4-hex-digit.

        .PARAMETER EsxVersion
        The ESX release family to check against, e.g. '9.0' or '9.1'.

        .PARAMETER DriverName
        The driver module name in use on the host, e.g. "lsi_msgpt3". Optional - omit to skip the
        driver/firmware-specific match and only resolve release-level HCL presence.

        .PARAMETER DriverVersion
        The driver version in use on the host. Optional, ignored unless DriverName is supplied.

        .PARAMETER FirmwareVersion
        The firmware version in use on the host, compared trimmed and case-insensitively. Optional,
        ignored unless DriverName is supplied. A matched driver version with no firmware listed in
        the HCL accepts any firmware.

        .PARAMETER DeviceKind
        'Controller' (default) normalizes both driver versions before comparing; 'Network' compares
        complete base versions before their first '-'.

        .PARAMETER VsanMode
        OSA or ESA architecture to verify for a network adapter. Omit for release-only matching.

        .PARAMETER CurrentEsxVersion
        The host's installed ESX version, e.g. '8.0.3'. Optional - when supplied, the verdict also
        carries .CurrentRelease, .CommonFirmwareState and .CommonFirmwareVersions: the firmware the
        matched entry certifies on both the installed release and EsxVersion's family.

        .OUTPUTS
        [PSObject] with .SupportedDriverVersions and .SupportedFirmwareVersions (string arrays listing
        what the HCL accepts for the matched driver/version, empty when not applicable),
        .SupportedCombinations (string array of every driver version and firmware pair the HCL lists
        for the release, for the host's driver when it is listed, otherwise for all drivers), .Status ('Compatible', 'FirmwareNotCertified', 'VsanModeNotCertified', 'IncompatibleWithTargetRelease',
        'NotListed', or 'Unknown'), .SupportedVsanTypes (string array, e.g.
        "All Flash:Pass-Through"), .MatchedId (the matched HCL entry's numeric id, or $null), and
        .LatestCompatibleRelease (the ESX major.minor family the component is certified for, e.g.
        '9.0', when Status is 'Compatible' or 'FirmwareNotCertified'; the newest older family it IS
        certified for, e.g. '8.0', when Status is 'IncompatibleWithTargetRelease'; $null otherwise).
        'NotListed'
        means no shipped entry's PCI identity matched, even after the svid/ssid "0000" fallback -
        this may be a genuinely unsupported component, or this check's shipped data is out of date;
        it is not a certified verdict. For DeviceKind 'Network' the same no-match outcome is
        reported as 'NotVerifiableOffline' instead, because the shipped vSAN program feed carries
        no Intel inbox-driver NICs and no rdmnic/pnic categories, so absence from it says nothing
        about the NIC's certification.
        'VsanModeNotCertified' means a listed combination lacks support for the host's vSAN mode.
        'FirmwareNotCertified' means the component matched but the supplied driver/version/firmware
        combination did not. 'IncompatibleWithTargetRelease' means the component matched an HCL entry
        that has release data for an older ESX family but none for EsxVersion's family - it is
        certified, just not for the target release. 'Unknown' means VendorId/DeviceId was empty,
        EsxVersion could not be parsed to a major.minor family, no HCL data could be loaded, or the
        matched entry has no release data for EsxVersion's family or any older family shipped.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DeviceId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubVendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubDeviceId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DriverVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareVersion,
        [Parameter(Mandatory = $false)] [ValidateSet('Controller', 'Network')] [String]$DeviceKind = 'Controller',
        [Parameter(Mandatory = $false)] [ValidateSet('OSA', 'ESA')] [String]$VsanMode,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion
    )

    if ($DeviceKind -eq 'Network') {
        $FirmwareVersion = ConvertTo-VcfUpgradePrecheckEsxIoNicFirmware -DriverName $DriverName -FirmwareVersion $FirmwareVersion
        if ($DriverName -ieq 'bnxtnet') { $DriverName = 'bnxtroce' }
    }
    $unknown = New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown'
    if ([String]::IsNullOrWhiteSpace($VendorId) -or [String]::IsNullOrWhiteSpace($DeviceId)) { return $unknown }

    $esxFamily = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    if ([String]::IsNullOrEmpty($esxFamily)) { return $unknown }

    $hclIndex = Get-VcfUpgradePrecheckVsanHclDataIndex
    if ($Script:VcfUpgradePrecheckVsanHclDataIndexEntryCount -eq 0) { return $unknown }
    if (-not (Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion $esxFamily)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'NotVerifiableOffline'
    }
    $candidates = $hclIndex["$VendorId|$DeviceId|$SubVendorId|$SubDeviceId"]
    if ($null -eq $candidates) { $candidates = $hclIndex["$VendorId|$DeviceId|0000|0000"] }
    if ($null -eq $candidates) {
        $absentStatus = if ($DeviceKind -eq 'Network') { 'NotVerifiableOffline' } else { 'NotListed' }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status $absentStatus
    }

    $verdicts = @($candidates | ForEach-Object { Resolve-VcfUpgradePrecheckVsanHclEntryVerdict -Entry $_ -EsxFamily $esxFamily -DriverName $DriverName -DriverVersion $DriverVersion -FirmwareVersion $FirmwareVersion -DeviceKind $DeviceKind -VsanMode $VsanMode })
    $best = Select-VcfUpgradePrecheckVsanHclBestVerdict -Verdict $verdicts
    return Add-VcfUpgradePrecheckVsanHclCommonFirmware -Verdict $best -Candidate $candidates -CurrentEsxVersion $CurrentEsxVersion -EsxFamily $esxFamily `
        -DriverName $DriverName -VsanMode $VsanMode -DeviceKind $DeviceKind
}
function Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity {

    <#
        .SYNOPSIS
        Resolves an NVMe drive's PCI identity via its owning HBA, for vSAN HCL drive matching.

        .DESCRIPTION
        An NVMe drive is its own PCIe endpoint, so ESX enumerates it as its own single-LUN HBA
        (e.g. `vmhba6`) - unlike a SAS/SATA drive, which sits behind a shared HBA/RAID controller
        whose PCI identity describes the controller chip, not any one drive behind it. Joins
        Drive.HbaName (from Get-VcfUpgradePrecheckVMHostScsiDevice) to the matching entry in
        StorageAdapters (from Get-VcfUpgradePrecheckVMHostStorageAdapter) only when Drive.Type indicates
        NVMe, so a shared SAS/RAID HBA's identity is never misattributed to the drives behind it.

        .PARAMETER Drive
        One drive entry as returned by Get-VcfUpgradePrecheckVMHostScsiDevice.

        .PARAMETER StorageAdapters
        The host's storage adapters, as returned by Get-VcfUpgradePrecheckVMHostStorageAdapter.

        .OUTPUTS
        [PSCustomObject] with PCI IDs and an Ambiguous flag. PCI IDs are empty without a verified adapter identity.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Drive,
        [Parameter(Mandatory = $false)] [PSObject[]]$StorageAdapters = @()
    )

    $empty = [PSCustomObject]@{ VendorId = ''; DeviceId = ''; SubVendorId = ''; SubDeviceId = ''; Ambiguous = $false }
    if ("$($Drive.Type)" -notlike 'NVMe *' -or [String]::IsNullOrEmpty($Drive.HbaName)) { return $empty }

    $identities = @($StorageAdapters | Where-Object { $_.Name -eq $Drive.HbaName } |
        Group-Object -Property VendorId, DeviceId, SubVendorId, SubDeviceId)
    if ($identities.Count -ne 1) {
        $empty.Ambiguous = $identities.Count -gt 1
        return $empty
    }
    $owningHba = $identities[0].Group[0]

    return [PSCustomObject]@{
        VendorId    = $owningHba.VendorId
        DeviceId    = $owningHba.DeviceId
        SubVendorId = $owningHba.SubVendorId
        SubDeviceId = $owningHba.SubDeviceId
        Ambiguous   = $false
    }
}
function ConvertTo-VcfUpgradePrecheckVsanHclDriveCapacityGB {

    <#
        .SYNOPSIS
        Converts a host drive size in MiB to the decimal-GB capacity the vSAN HCL feed lists.

        .DESCRIPTION
        The feed's `capacity` is the drive's marketing size (for example 3840 for a 3.84 TB SSD),
        derived with the IDEMA formula vSAN's own HCL engine uses:
        round((blocks - 97696368) / 1953504 + 50), where blocks is the number of 512-byte sectors.
        The block count is computed from bytes, so the result does not depend on the drive's
        logical sector size. ESX reports `Size` in whole MiB (truncated), which shifts the result
        by far less than the rounding step.

        .PARAMETER SizeMiB
        The drive size in MiB, as reported by `esxcli storage core device list` (`Size`) or
        Get-ScsiLun (`CapacityMB`).

        .OUTPUTS
        [Int32] the feed-comparable capacity in decimal GB, or $null when SizeMiB is not a positive
        number or is too small for the formula to yield a positive capacity.
    #>

    [CmdletBinding()]
    [OutputType([Int32])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Double]$SizeMiB
    )

    if ($null -eq $SizeMiB -or $SizeMiB -le 0) { return $null }

    $idemaBlockOffset = 97696368
    $idemaBlocksPerGB = 1953504
    $blocks = $SizeMiB * 2048
    $capacityGB = [Math]::Round(($blocks - $idemaBlockOffset) / $idemaBlocksPerGB + 50, [MidpointRounding]::AwayFromZero)
    if ($capacityGB -lt 1) { return $null }

    return [Int32]$capacityGB
}
function Get-VcfUpgradePrecheckVsanHclDrivePrefixCandidate {

    <#
        .SYNOPSIS
        Returns the shipped drive HCL entries whose model or productid starts with a truncated
        host model string.

        .DESCRIPTION
        Uses prebuilt indexes for ESX 16-character truncation. Legacy indexes and other prefix
        lengths retain the longer-key lookup contract.

        .PARAMETER Index
        The lookup indexes from Get-VcfUpgradePrecheckVsanHclDriveDataIndex.

        .PARAMETER Model
        The normalized (trimmed, lowercased) host model string.

        .OUTPUTS
        [PSObject[]] the entries under the first index (model, then productid) holding longer keys
        that start with Model, or an empty array when none do.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclDrivePrefixCandidate -Index $index -Model 'intel ssdsc2bx400'
        .NOTES
        Exact-length keys are excluded from prefix candidates.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Index,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Model
    )

    if ($Model.Length -eq 16 -and $null -ne $Index.ModelPrefixIndex -and $null -ne $Index.ProductIdPrefixIndex) {
        $modelEntries = $Index.ModelPrefixIndex[$Model]
        if ($modelEntries) { return @($modelEntries) }
        return @($Index.ProductIdPrefixIndex[$Model]) | Where-Object { $null -ne $_ }
    }
    foreach ($lookup in @($Index.ModelIndex, $Index.ProductIdIndex)) {
        $matched = @($lookup.Keys | Where-Object { $_.Length -gt $Model.Length -and $_.StartsWith($Model, [StringComparison]::Ordinal) } | ForEach-Object { $lookup[$_] })
        if ($matched.Count -gt 0) { return $matched }
    }

    return @()
}
function Get-VcfUpgradePrecheckVsanHclDriveCandidate {

    <#
        .SYNOPSIS
        Returns every shipped drive HCL entry that could describe a host drive.

        .DESCRIPTION
        Looks up the PCI identity first (NVMe drives only, retrying with the "0000" svid/ssid
        fallback), then the normalized Model against each entry's model, then against each entry's
        productid. ESX truncates reported SCSI model strings to 16 characters, so a 16-character
        Model that matches nothing exactly is matched as a prefix of longer model and productid
        values. The first lookup that yields entries supplies the candidates. The list is then narrowed by each field the host reports: for a
        PCI match the Model (against model or productid), for a model or productid match the Vendor,
        and in both cases the CapacityGB. A narrowing step that would remove every candidate is
        skipped, so reported values that the feed spells differently never turn a listed drive into
        NotListed.

        .PARAMETER Index
        The lookup indexes from Get-VcfUpgradePrecheckVsanHclDriveDataIndex.

        .PARAMETER Model
        The drive's reported Model string. Optional.

        .PARAMETER Vendor
        The drive's reported Vendor string. Optional.

        .PARAMETER VendorId
        The owning HBA PCI VendorId. Optional; all four PCI values are required to use the PCI lookup.

        .PARAMETER DeviceId
        The owning HBA PCI DeviceId.

        .PARAMETER SubVendorId
        The owning HBA PCI SubVendorId.

        .PARAMETER SubDeviceId
        The owning HBA PCI SubDeviceId.

        .PARAMETER CapacityGB
        The drive capacity in the feed's decimal GB, from ConvertTo-VcfUpgradePrecheckVsanHclDriveCapacityGB.
        Optional.

        .OUTPUTS
        [PSObject[]] the candidate entries, or an empty array when nothing matched.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Index,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Model,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Vendor,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DeviceId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubVendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubDeviceId,
        [Parameter(Mandatory = $false)] [AllowNull()] [Nullable[Int32]]$CapacityGB
    )

    $hasPciIdentity = -not ([String]::IsNullOrWhiteSpace($VendorId) -or [String]::IsNullOrWhiteSpace($DeviceId) -or `
            [String]::IsNullOrWhiteSpace($SubVendorId) -or [String]::IsNullOrWhiteSpace($SubDeviceId))
    $normalizedModel = "$Model".Trim().ToLowerInvariant()
    $normalizedVendor = "$Vendor".Trim().ToLowerInvariant()
    $esxModelMaxLength = 16

    $candidates = @()
    $narrowByModel = $false
    if ($hasPciIdentity) {
        $pciMatches = $Index.PciIndex["$VendorId|$DeviceId|$SubVendorId|$SubDeviceId"]
        if (-not $pciMatches) { $pciMatches = $Index.PciIndex["$VendorId|$DeviceId|0000|0000"] }
        if ($pciMatches) { $candidates = @($pciMatches); $narrowByModel = $true }
    }
    if ($candidates.Count -eq 0 -and $normalizedModel.Length -gt 0) {
        $modelMatches = $Index.ModelIndex[$normalizedModel]
        if (-not $modelMatches) { $modelMatches = $Index.ProductIdIndex[$normalizedModel] }
        if (-not $modelMatches -and $normalizedModel.Length -eq $esxModelMaxLength) {
            $modelMatches = Get-VcfUpgradePrecheckVsanHclDrivePrefixCandidate -Index $Index -Model $normalizedModel
        }
        if ($modelMatches) { $candidates = @($modelMatches) }
    }
    if ($candidates.Count -le 1) { return $candidates }

    if ($narrowByModel -and $normalizedModel.Length -gt 0) {
        $narrowed = @($candidates | Where-Object { $_.model -eq $normalizedModel -or $_.productid -eq $normalizedModel })
        if ($narrowed.Count -gt 0) { $candidates = $narrowed }
    } elseif (-not $narrowByModel -and $normalizedVendor.Length -gt 0) {
        $narrowed = @($candidates | Where-Object { "$($_.vendor)".Trim().ToLowerInvariant() -eq $normalizedVendor })
        if ($narrowed.Count -gt 0) { $candidates = $narrowed }
    }
    if ($null -ne $CapacityGB -and $candidates.Count -gt 1) {
        $narrowed = @($candidates | Where-Object { $null -ne $_.capacity -and $_.capacity -eq $CapacityGB })
        if ($narrowed.Count -gt 0) { $candidates = $narrowed }
    }

    return $candidates
}
function Resolve-VcfUpgradePrecheckVsanHclDriveEntryVerdict {

    <#
        .SYNOPSIS
        Produces the vSAN HCL verdict for one matched drive entry.

        .DESCRIPTION
        Applies the release and firmware rules to a single drive HCL entry. Used by
        Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility once per candidate entry.

        .PARAMETER Entry
        The matched drive HCL entry (.id, .rel).

        .PARAMETER EsxFamily
        The target ESX major.minor family, e.g. '9.1'.

        .PARAMETER FirmwareRevision
        The drive's reported firmware revision. Optional.

        .PARAMETER VsanMode
        OSA or ESA architecture to verify for the matched firmware row.

        .OUTPUTS
        [PSObject] a verdict from New-VcfUpgradePrecheckVsanHclVerdict, or an Unknown verdict when the entry
        has no release data for the family or any older family.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxFamily,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareRevision,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VsanMode
    )

    if (-not (Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion $EsxFamily)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'NotVerifiableOffline'
    }
    $entryRelease = Get-VcfUpgradePrecheckVsanHclEntryRelease -Entry $Entry
    $release = $entryRelease.$EsxFamily
    if ($null -eq $release) {
        $olderFamily = Resolve-VcfUpgradePrecheckVsanHclOlderFamily -Rel $entryRelease -TargetFamily $EsxFamily
        if ($null -ne $olderFamily) {
            return New-VcfUpgradePrecheckVsanHclVerdict -Status 'IncompatibleWithTargetRelease' -MatchedId $Entry.id -Release $olderFamily
        }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown'
    }

    $trackedFirmwares = @($release.fws | Where-Object { -not [String]::IsNullOrEmpty($_.fw) })
    if ($trackedFirmwares.Count -eq 0) {
        if ($VsanMode -and -not (Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes @($release.vs) -VsanMode $VsanMode -DeviceKind Drive)) {
            return New-VcfUpgradePrecheckVsanHclVerdict -Status 'VsanModeNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedVsanTypes @($release.vs)
        }
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Compatible' -SupportedVsanTypes @($release.vs) -MatchedId $Entry.id -Release $EsxFamily
    }

    $supportedFirmware = @($trackedFirmwares | ForEach-Object { $_.fw.Trim() } | Select-Object -Unique)
    $combinations = @($trackedFirmwares | ForEach-Object {
            if ([String]::IsNullOrEmpty($_.drv)) { "firmware $($_.fw.Trim())" } else { "$($_.drv) $($_.ver) / firmware $($_.fw.Trim())" }
        } | Select-Object -Unique)
    if ([String]::IsNullOrWhiteSpace($FirmwareRevision)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown' -MatchedId $Entry.id -Release $EsxFamily -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
    }
    $matchedFirmwareRows = @($trackedFirmwares | Where-Object { $_.fw.Trim() -ieq $FirmwareRevision.Trim() })
    if ($matchedFirmwareRows.Count -eq 0) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'FirmwareNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
    }

    $supportedTypes = @($matchedFirmwareRows | ForEach-Object { $_.vs } | Select-Object -Unique)
    if ($VsanMode -and -not (Test-VcfUpgradePrecheckVsanHclModeMatch -SupportedVsanTypes $supportedTypes -VsanMode $VsanMode -DeviceKind Drive)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'VsanModeNotCertified' -MatchedId $Entry.id -Release $EsxFamily -SupportedVsanTypes $supportedTypes -SupportedCombinations $combinations
    }
    return New-VcfUpgradePrecheckVsanHclVerdict -Status 'Compatible' -SupportedVsanTypes $supportedTypes -MatchedId $Entry.id -Release $EsxFamily -SupportedFirmwareVersions $supportedFirmware -SupportedCombinations $combinations
}
function Select-VcfUpgradePrecheckVsanHclBestVerdict {

    <#
        .SYNOPSIS
        Picks the most favorable verdict from several candidate entries' verdicts.

        .DESCRIPTION
        Ranks Compatible, VsanModeNotCertified, FirmwareNotCertified,
        IncompatibleWithTargetRelease, then Unknown. Tied verdicts share a status and retain
        the supported options without choosing one HCL entry for firmware guidance.

        .PARAMETER Verdict
        The verdicts to rank, each with a .Status.

        .OUTPUTS
        [PSObject] the best verdict, or $null when Verdict is empty.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$Verdict
    )

    $statusRank = @{ Compatible = 0; VsanModeNotCertified = 1; FirmwareNotCertified = 2; IncompatibleWithTargetRelease = 3; Unknown = 4 }
    $best = [Collections.Generic.List[Object]]::new()
    $bestRank = [Int]::MaxValue
    foreach ($candidate in $Verdict) {
        $rank = $statusRank[$candidate.Status]
        if ($rank -lt $bestRank) {
            $best.Clear()
            $bestRank = $rank
        }
        if ($rank -eq $bestRank) { $best.Add($candidate) }
    }
    if ($best.Count -eq 0) { return $null }
    if ($best.Count -eq 1) { return $best[0] }
    $releases = @($best.LatestCompatibleRelease | Sort-Object -Unique)
    $release = $null
    if ($releases.Count -eq 1) { $release = $releases[0] }
    return New-VcfUpgradePrecheckVsanHclVerdict -Status $best[0].Status -Release $release `
        -SupportedVsanTypes @($best.SupportedVsanTypes | Sort-Object -Unique) `
        -SupportedDriverVersions @($best.SupportedDriverVersions | Sort-Object -Unique) `
        -SupportedFirmwareVersions @($best.SupportedFirmwareVersions | Sort-Object -Unique) `
        -SupportedCombinations @($best.SupportedCombinations | Sort-Object -Unique)
}
function Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility {

    <#
        .SYNOPSIS
        Flags whether an ESX host's SSD/HDD drive appears on Broadcom's published vSAN Hardware
        Compatibility List for a given ESX release, and whether its firmware revision is a
        supported combination.

        .DESCRIPTION
        Prefers matching the drive's PCI VendorId/DeviceId/SubVendorId/SubDeviceId (available only
        for NVMe drives, which are their own PCIe endpoint - see
        Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity) against a shipped drive HCL entry's vid/did/svid/
        ssid when all four are supplied and present on an entry, since OEMs frequently rebrand a
        drive's reported Model string without changing its underlying PCI identity. Falls back to
        matching the reported Model string (trimmed, case-insensitive) against each shipped drive
        HCL entry's model, then - since some HCL entries carry a marketing description in `model`
        rather than the terse string ESX actually reports (e.g. a Dell-rebranded Toshiba SAS SSD
        whose HCL `model` is "1920GB Solid State Drive..." while ESX reports "PX05SRB192Y", which
        matches the HCL entry's `productid` instead) - to matching Model against each shipped
        entry's productid. productid is not unique across entries (the same physical part is
        sometimes re-listed under multiple HCL ids, occasionally under different vendor strings), so
        every lookup returns all entries sharing the key and Get-VcfUpgradePrecheckVsanHclDriveCandidate
        narrows them by Vendor and CapacityGB. Each remaining candidate gets its own verdict and the
        most favorable one is returned, so a drive is Compatible when any candidate lists it as
        compatible. SAS/SATA drives carry no PCI identity of their own. ESXi 9.0/9.1 data drives this
        check's Compatible/FirmwareNotCertified verdicts;
        ESXi 8.0.x data is also shipped solely so a drive with no 9.x release data can be told
        apart as IncompatibleWithTargetRelease rather than Unknown (see Resolve-VcfUpgradePrecheckVsanHclOlderFamily).
        Some HCL entries carry no firmware value at all (the feed's `firmware` field is blank), in which case any
        reported FirmwareRevision is accepted and the release-level supported vSAN types are
        returned; entries that do carry firmware values require FirmwareRevision to match one of
        them.

        .PARAMETER Model
        The drive's reported Model string, as returned by Get-VcfUpgradePrecheckVMHostScsiDevice.

        .PARAMETER Vendor
        The drive's reported Vendor string, as returned by Get-VcfUpgradePrecheckVMHostScsiDevice. Optional -
        only used to narrow model and productid matches when more than one shipped entry shares the
        key; omitting it leaves the verdict to the best-ranked candidate.

        .PARAMETER VendorId
        The drive's owning HBA PCI VendorId, normalized lowercase 4-hex-digit. Optional - omit (or
        supply alongside an empty DeviceId/SubVendorId/SubDeviceId) to skip PCI-identity matching
        and match on Model alone. Only meaningful for NVMe drives (see
        Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity) - passing a SAS/SATA HBA's shared PCI identity here
        would incorrectly attribute every drive behind that HBA with the controller's identity.

        .PARAMETER DeviceId
        The drive's owning HBA PCI DeviceId, normalized lowercase 4-hex-digit.

        .PARAMETER SubVendorId
        The drive's owning HBA PCI SubVendorId, normalized lowercase 4-hex-digit.

        .PARAMETER SubDeviceId
        The drive's owning HBA PCI SubDeviceId, normalized lowercase 4-hex-digit.

        .PARAMETER EsxVersion
        The ESX release family to check against, e.g. '9.0' or '9.1'.

        .PARAMETER FirmwareRevision
        The drive's reported firmware revision. Optional - omit to skip the firmware-specific
        match and only resolve release-level HCL presence.

        .PARAMETER CapacityGB
        The drive capacity in the feed's decimal GB (see ConvertTo-VcfUpgradePrecheckVsanHclDriveCapacityGB).
        Optional - narrows candidates that share a PCI identity, model, or productid.

        .PARAMETER VsanMode
        OSA or ESA architecture to verify for the matched drive firmware. Omit for release-only matching.

        .PARAMETER CurrentEsxVersion
        The host's installed ESX version, e.g. '8.0.3'. Optional - when supplied, the verdict also
        carries .CurrentRelease, .CommonFirmwareState and .CommonFirmwareVersions: the firmware the
        matched entry certifies on both the installed release and EsxVersion's family.

        .OUTPUTS
        [PSObject] with .Status ('Compatible', 'FirmwareNotCertified', 'VsanModeNotCertified', 'IncompatibleWithTargetRelease',
        'NotListed', or 'Unknown'), .SupportedFirmwareVersions and .SupportedCombinations (the
        firmware revisions the HCL lists for the release, the latter as "firmware <revision>"
        strings, or "<driver> <version> / firmware <revision>" when the entry lists drivers), .SupportedVsanTypes (string array, e.g. "AF-Cache"),
        .MatchedId (the matched HCL entry's numeric id, or $null), and .LatestCompatibleRelease (the
        ESX major.minor family the drive is certified for, e.g. '9.0', when Status is 'Compatible'
        or 'FirmwareNotCertified'; the newest older family it IS certified for, e.g. '8.0', when
        Status is 'IncompatibleWithTargetRelease'; $null otherwise). 'NotListed' means no shipped entry's PCI
        identity, model, or productid matched - this may be a genuinely unsupported drive, or this
        check's shipped data is out of date; it is not a certified verdict. 'VsanModeNotCertified'
        means the listed firmware lacks support for the host's vSAN mode. 'FirmwareNotCertified'
        means the drive matched but the supplied firmware revision did not, for an entry that does
        track firmware. 'IncompatibleWithTargetRelease' means the drive matched an HCL entry that has
        release data for an older ESX family but none for EsxVersion's family - it is certified,
        just not for the target release. 'Unknown' means Model was empty with no usable PCI
        identity supplied, EsxVersion could not be parsed to a major.minor family, no HCL drive
        data could be loaded, or the matched entry has no release data for EsxVersion's family or
        any older family shipped.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Model,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Vendor,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$VendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$DeviceId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubVendorId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$SubDeviceId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$FirmwareRevision,
        [Parameter(Mandatory = $false)] [AllowNull()] [Nullable[Int32]]$CapacityGB,
        [Parameter(Mandatory = $false)] [ValidateSet('OSA', 'ESA')] [String]$VsanMode,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion
    )

    $unknown = New-VcfUpgradePrecheckVsanHclVerdict -Status 'Unknown'
    $hasPciIdentity = -not ([String]::IsNullOrWhiteSpace($VendorId) -or [String]::IsNullOrWhiteSpace($DeviceId) -or `
            [String]::IsNullOrWhiteSpace($SubVendorId) -or [String]::IsNullOrWhiteSpace($SubDeviceId))
    if (-not $hasPciIdentity -and [String]::IsNullOrWhiteSpace($Model)) { return $unknown }

    $esxFamily = [Regex]::Match($EsxVersion, '^\d+\.\d+').Value
    if ([String]::IsNullOrEmpty($esxFamily)) { return $unknown }

    $driveIndex = Get-VcfUpgradePrecheckVsanHclDriveDataIndex
    if ($Script:VcfUpgradePrecheckVsanHclDriveDataIndexEntryCount -eq 0) { return $unknown }
    if (-not (Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion $esxFamily)) {
        return New-VcfUpgradePrecheckVsanHclVerdict -Status 'NotVerifiableOffline'
    }

    $candidates = @(Get-VcfUpgradePrecheckVsanHclDriveCandidate -Index $driveIndex -Model $Model -Vendor $Vendor `
        -VendorId $VendorId -DeviceId $DeviceId -SubVendorId $SubVendorId -SubDeviceId $SubDeviceId -CapacityGB $CapacityGB)
    if ($candidates.Count -eq 0) { return New-VcfUpgradePrecheckVsanHclVerdict -Status 'NotListed' }

    $verdicts = @($candidates | ForEach-Object { Resolve-VcfUpgradePrecheckVsanHclDriveEntryVerdict -Entry $_ -EsxFamily $esxFamily -FirmwareRevision $FirmwareRevision -VsanMode $VsanMode })
    $best = Select-VcfUpgradePrecheckVsanHclBestVerdict -Verdict $verdicts
    return Add-VcfUpgradePrecheckVsanHclCommonFirmware -Verdict $best -Candidate $candidates -CurrentEsxVersion $CurrentEsxVersion -EsxFamily $esxFamily `
        -VsanMode $VsanMode -DeviceKind Drive
}
function Resolve-VcfUpgradePrecheckVsanHclStorageAdapterVerdict {

    <#
        .SYNOPSIS
        Resolves the vSAN HCL verdict for a host storage adapter by PCI identity.

        .DESCRIPTION
        Matches the adapter against the controller entries. An NVMe adapter that matches none is
        retried against the drive entries, because the feed lists NVMe devices under the SSD
        category with their PCI identity.

        .PARAMETER Adapter
        One storage adapter as returned by Get-VcfUpgradePrecheckVMHostStorageAdapter.

        .PARAMETER EsxVersion
        The target ESX release, e.g. '9.1.0.0300'.

        .PARAMETER CurrentEsxVersion
        The host's installed ESX version, e.g. '8.0.3'. Optional; see
        Resolve-VcfUpgradePrecheckVsanHclCompatibility.

        .OUTPUTS
        [PSObject] a verdict from Resolve-VcfUpgradePrecheckVsanHclCompatibility or
        Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$CurrentEsxVersion
    )

    $verdict = Resolve-VcfUpgradePrecheckVsanHclCompatibility -VendorId $Adapter.VendorId -DeviceId $Adapter.DeviceId `
        -SubVendorId $Adapter.SubVendorId -SubDeviceId $Adapter.SubDeviceId -EsxVersion $EsxVersion -CurrentEsxVersion $CurrentEsxVersion
    if ($verdict.Status -ne 'NotListed' -or "$($Adapter.Type)" -notlike 'NVMe*') { return $verdict }

    return Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility -VendorId $Adapter.VendorId -DeviceId $Adapter.DeviceId `
        -SubVendorId $Adapter.SubVendorId -SubDeviceId $Adapter.SubDeviceId -EsxVersion $EsxVersion -CurrentEsxVersion $CurrentEsxVersion
}
function Test-VcfUpgradePrecheckVsanHclBootOrOnboardDevice {

    <#
        .SYNOPSIS
        Identifies boot-class and onboard chipset storage hardware by its model string.

        .DESCRIPTION
        Dell BOSS boot adapters and drives and onboard AHCI SATA controllers are not vSAN data-path
        hardware. The vSAN HCL engine only evaluates adapters that carry vSAN disks, so callers use
        this to leave such devices out of the report when vSAN does not use them.

        .PARAMETER Model
        The adapter or drive model string.

        .OUTPUTS
        [Bool] $true when the model names a BOSS or AHCI device.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [AllowNull()] [String]$Model
    )

    return "$Model" -match 'BOSS|AHCI'
}
function Get-VcfUpgradePrecheckVsanHclCachedValue {

    <#
        .SYNOPSIS
        Initializes one run-scoped vSAN membership cache entry at a time.
        .DESCRIPTION
        Serializes reads of the same key and caches only successful results. Different cache
        keys use independent locks. Legacy contexts without a lock registry lock the cache itself.
        .PARAMETER Context
        Run context containing membership caches and their initialization locks.
        .PARAMETER CacheName
        Membership cache to populate.
        .PARAMETER Key
        vCenter or vCenter and host identity.
        .PARAMETER Read
        Reader returning one value; wrap collection values with the unary comma operator.
        .OUTPUTS
        [Object] Cached value, retaining the reader's shape and object references.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclCachedValue -Context $context -CacheName VsanDiskGroupInventoryCache -Key $server -Read { ,@(Get-VcfUpgradePrecheckVsanDiskGroupInventory -Server $server) }
        .NOTES
        Initialization locks share the context lifetime; failures leave the cached value unset.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('VsanDiskGroupInventoryCache', 'VsanEsaMemberDiskNameCache', 'VsanInUseDeviceNameCache', 'VsanClusterArchitectureCache')] [String]$CacheName,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Key,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Read
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Key) { return & $Read }
    $cache = $Context.$CacheName
    if ($cache.ContainsKey($Key)) { return $cache[$Key] }
    $syncRoot = $cache
    $locks = $Context.VsanHclCacheInitializationLocks
    if ($null -ne $locks) { $syncRoot = $locks.GetOrAdd("$CacheName|$Key", [Object]::new()) }
    [System.Threading.Monitor]::Enter($syncRoot)
    try {
        if (-not $cache.ContainsKey($Key)) {
            $value = & $Read
            $cache[$Key] = $value
        }
        return $cache[$Key]
    } finally {
        [System.Threading.Monitor]::Exit($syncRoot)
    }
}
function Get-VcfUpgradePrecheckVsanHclHostVsanMode {

    <#
        .SYNOPSIS
        Returns the vSAN architecture (OSA or ESA) configured on a host's cluster.

        .DESCRIPTION
        Reads each cluster's vSAN configuration once per vCenter (Get-VcfUpgradePrecheckVsanClusterConfig),
        cached per vCenter FQDN on $Context.VsanClusterArchitectureCache, and looks up the
        host's parent cluster by ID. A cluster is reported only when vSAN is enabled and the
        configuration states VsanEsaEnabled as a Boolean. A host without a parent cluster ID, a
        cluster without a configuration, or a configuration with a missing or non-Boolean flag
        returns $null so callers match by release only instead of guessing an architecture.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to cache the per-vCenter cluster architecture map.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .OUTPUTS
        [String] 'OSA' or 'ESA', or $null when the architecture cannot be determined.

        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclHostVsanMode -Context $context -VMHost $vmHost
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $clusterId = [String]$VMHost.Parent.Id
    if ([String]::IsNullOrWhiteSpace($clusterId)) { return $null }

    $vcenterFqdn = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost
    $architectureByClusterId = Get-VcfUpgradePrecheckVsanHclCachedValue -Context $Context -CacheName VsanClusterArchitectureCache -Key $vcenterFqdn -Read {
        try {
            $map = @{}
            foreach ($config in @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $vcenterFqdn)) {
                $id = [String]$config.Cluster.Id
                if ($id -and $config.VsanEnabled -is [Bool] -and $config.VsanEnabled -and $config.VsanEsaEnabled -is [Bool]) {
                    $map[$id] = if ($config.VsanEsaEnabled) { 'ESA' } else { 'OSA' }
                }
            }
            $map
        } catch {
            throw [System.InvalidOperationException]::new("Could not retrieve vSAN cluster configuration for '$vcenterFqdn'.", $_.Exception)
        }
    }

    return $architectureByClusterId[$clusterId]
}
function Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName {

    <#
        .SYNOPSIS
        Returns the canonical names of a host's drives that belong to a vSAN disk group.

        .DESCRIPTION
        Reads the host's vCenter's vSAN disk group inventory (Get-VcfUpgradePrecheckVsanDiskGroupInventory),
        cached by scoped host ID on $Context.VsanDiskGroupInventoryCache, filters to
        the disk groups owned by VMHost, and
        collects the CanonicalName of each member disk (Get-VcfUpgradePrecheckVsanDiskInventory) - the same
        identity Get-VcfUpgradePrecheckVMHostScsiDevice reports as .Name, so Get-VcfUpgradePrecheckVsanHclHostDetail
        can flag whether each drive is currently used by vSAN. vSAN ESA has no disk groups at all -
        a storage pool's drives are never reported by Get-VsanDiskGroup. Known ESA hosts skip
        that API and read storage-pool membership directly. When the architecture is unknown and VMHost has no
        disk groups, this falls back to esxcli's vsan.storagepool.list (Get-VcfUpgradePrecheckVsanStoragePoolListForHost),
        keeping every drive esxcli reports as "Used by this host", cached by scoped host ID on $Context.VsanEsaMemberDiskNameCache since it is a per-host esxcli round-trip.
        Per-key locks prevent duplicate concurrent cache fills. Lookup failures raise an error
        so the compliance check cannot pass without knowing which
        drives vSAN uses.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to cache plain per-host disk membership and the
        per-host esxcli fallback.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .OUTPUTS
        [String[]] canonical names (e.g. "naa.xxx", "eui.xxx") of VMHost's drives that belong to a
        vSAN disk group, or - for a vSAN ESA host with no disk groups - that esxcli reports as
        used by the host, or an empty array.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName -Context $context -VMHost $vmHost
        .NOTES
        OSA and ESA reads retain their native canonical device names.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $vcenterFqdn = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $VMHost
    $cacheKey = (Get-VcfUpgradePrecheckHostInventoryKey -Server $vcenterFqdn -VMHost $VMHost).ToLowerInvariant()

    $vsanMode = Get-VcfUpgradePrecheckVsanHclHostVsanMode -Context $Context -VMHost $VMHost
    $membership = $null
    if ($vsanMode -ne 'ESA') {
        $membership = Get-VcfUpgradePrecheckVsanHclCachedValue -Context $Context -CacheName VsanDiskGroupInventoryCache -Key $cacheKey -Read {
            try {
                $diskGroups = @(Get-VcfUpgradePrecheckVsanDiskGroupInventory -Server $vcenterFqdn -VMHost @($VMHost))
            } catch {
                $message = Protect-VcfUpgradePrecheckLogMessage -Message "Could not retrieve vSAN disk group inventory for '$vcenterFqdn': $($_.Exception.Message)"
                Write-LogMessage -Type ERROR -Message $message
                throw [System.InvalidOperationException]::new($message, $_.Exception)
            }
            $hostGroups = @(foreach ($group in $diskGroups) {
                if ($group.VMHost -and [Object]::ReferenceEquals($group.VMHost, $VMHost)) { $group; continue }
                $owner = ''
                if ($group.VMHost) { $owner = Get-VcfUpgradePrecheckHostInventoryKey -Server $vcenterFqdn -VMHost $group.VMHost }
                if (-not $owner -or -not $cacheKey) {
                    throw [IO.InvalidDataException]::new("Could not verify vSAN disk group ownership for '$($VMHost.Name)'.")
                }
                if ($owner -ieq $cacheKey) { $group }
            })
            $names = @(foreach ($group in $hostGroups) {
                try { Get-VcfUpgradePrecheckVsanDiskInventory -VsanDiskGroup $group | ForEach-Object { [String]$_.CanonicalName } | Where-Object { $_ } }
                catch { throw [System.InvalidOperationException]::new("Could not retrieve vSAN disks for host '$($VMHost.Name)'.", $_.Exception) }
            })
            [PSCustomObject]@{HasGroups=($hostGroups.Count -gt 0);Names=$names}
        }
    }
    if ($membership -and $membership.HasGroups) { return @($membership.Names) }

    return Get-VcfUpgradePrecheckVsanHclCachedValue -Context $Context -CacheName VsanEsaMemberDiskNameCache -Key $cacheKey -Read {
        try {
            ,@(Get-VcfUpgradePrecheckVsanStoragePoolListForHost -VMHost $VMHost | Where-Object {
                    "$(Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'Used by this host')" -eq 'true'
                } | ForEach-Object { Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'Device' } | Where-Object { -not [String]::IsNullOrEmpty($_) })
        } catch {
            throw [System.InvalidOperationException]::new("Could not retrieve vSAN ESA storage pool membership for '$($VMHost.Name)'.", $_.Exception)
        }
    }
}
function Get-VcfUpgradePrecheckVsanHclHostInUseDeviceName {

    <#
        .SYNOPSIS
        Returns the storage controller and network adapter device names currently used by vSAN on
        a host.

        .DESCRIPTION
        Storage controllers: reads vsan.debug.controller.list filtered to controllers used by
        vSAN (Get-VcfUpgradePrecheckVsanControllerListForHost, the esxcli equivalent of `esxcli vsan debug
        controller list --used-by-vsan`) and returns each controller's device name (e.g.
        "vmhba0") - the same identity Get-VcfUpgradePrecheckVMHostStorageAdapter reports as .Name.

        Network adapters: reads vsan.network.list (Get-VcfUpgradePrecheckVsanNetworkListForHost) to find the
        VMkernel adapter(s) carrying vSAN traffic, resolves each to its port group
        (Get-VMHostNetworkAdapter), and returns the physical uplink(s) backing that port group -
        the active/standby NICs of the port group's teaming policy for a standard vSwitch
        (Get-VirtualPortGroup | Get-NicTeamingPolicy), or every physical uplink of the owning
        distributed switch as a best-effort fallback when the port group is distributed, since no
        PowerCLI cmdlet reports a distributed port group's active uplinks directly.

        Both esxcli round trips and the network-to-uplink resolution are cached per vCenter FQDN +
        host inventory ID on $Context.VsanInUseDeviceNameCache for the owning collector. Lookup failures raise an
        error so the compliance check cannot pass without knowing which devices vSAN uses.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to cache the per-host in-use device names.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .OUTPUTS
        [PSCustomObject] with ControllerNames and NetworkAdapterNames ([String[]] each).
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanHclHostInUseDeviceName -Context $context -VMHost $vmHost
        .NOTES
        Only complete successful usage reads are cached.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $cacheKey = (Get-VcfUpgradePrecheckHostInventoryKey -VMHost $VMHost).ToLowerInvariant()

    return Get-VcfUpgradePrecheckVsanHclCachedValue -Context $Context -CacheName VsanInUseDeviceNameCache -Key $cacheKey -Read {
        $controllerNames = try {
            $esxcli = Get-VcfUpgradePrecheckEsxCliSession -VMHost $VMHost
            @(Get-VcfUpgradePrecheckVsanControllerListForHost -VMHost $VMHost -EsxCli $esxcli | ForEach-Object { Get-VcfUpgradePrecheckVsanHclEsxCliFieldValue -EsxCliResult $_ -CandidateNames @('Device', 'VmhbaName', 'DeviceName', 'Name') } | Where-Object { -not [String]::IsNullOrEmpty($_) })
        } catch {
            throw [System.InvalidOperationException]::new("Could not retrieve vSAN controller usage for '$($VMHost.Name)': $($_.Exception.Message)", $_.Exception)
        }

        $networkAdapterNames = try {
            $vmkNicNames = @(Get-VcfUpgradePrecheckVsanNetworkListForHost -VMHost $VMHost -EsxCli $esxcli | ForEach-Object { Get-VcfUpgradePrecheckVsanHclEsxCliFieldValue -EsxCliResult $_ -CandidateNames @('VmkNicName', 'InterfaceName', 'VmknicName') } | Where-Object { -not [String]::IsNullOrEmpty($_) })
            @($vmkNicNames | Select-Object -Unique | ForEach-Object { Resolve-VcfUpgradePrecheckVsanHclVmkNicUplinkName -Context $Context -VMHost $VMHost -VmkNicName $_ } | Select-Object -Unique)
        } catch {
            throw [System.InvalidOperationException]::new("Could not retrieve vSAN network usage for '$($VMHost.Name)': $($_.Exception.Message)", $_.Exception)
        }

        [PSCustomObject]@{
            ControllerNames      = @($controllerNames)
            NetworkAdapterNames  = @($networkAdapterNames)
        }
    }
}
function Get-VcfUpgradePrecheckVsanHclEsxCliFieldValue {

    <#
        .SYNOPSIS
        Reads the first present property from an esxcli V2 Invoke() result, tolerating the
        display-name-derived property naming that varies across ESX releases.

        .PARAMETER EsxCliResult
        A single row object returned by an esxcli V2 Invoke() call.

        .PARAMETER CandidateNames
        Property names to try, in order of preference.

        .OUTPUTS
        [String] the first matching property's value, or $null if none of CandidateNames is present.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$EsxCliResult,
        [Parameter(Mandatory = $true)] [String[]]$CandidateNames
    )

    $propertyNames = @($EsxCliResult.PSObject.Properties.Name)
    foreach ($candidateName in $CandidateNames) {
        if ($propertyNames -contains $candidateName) { return "$($EsxCliResult.$candidateName)" }
    }
    return $null
}
function Resolve-VcfUpgradePrecheckVsanHclVmkNicUplinkName {

    <#
        .SYNOPSIS
        Resolves the physical NIC(s) backing a VMkernel adapter's port group.

        .DESCRIPTION
        Looks up the VMkernel adapter's port group (Get-VcfUpgradePrecheckVMHostVmkNicPortGroupName) and,
        for a standard vSwitch port group, returns its teaming policy's active and standby
        physical NICs (Get-VcfUpgradePrecheckStandardPortGroupTeamingNicName). For a distributed port
        group, falls back to every physical uplink of the owning distributed switch
        (Get-VcfUpgradePrecheckDistributedPortGroupUplinkName) - a best-effort superset, not the exact
        active-teaming subset, since no PowerCLI cmdlet reports a distributed port group's active
        uplinks directly. An unresolved VMkernel adapter or physical uplink raises an error.

        .PARAMETER Context
        Optional collector context reusing distributed port group inventory across hosts.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER VmkNicName
        The VMkernel adapter's device name (e.g. "vmk1"), as reported by vsan.network.list.

        .OUTPUTS
        [String[]] physical NIC device names (e.g. "vmnic0").
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVsanHclVmkNicUplinkName -Context $context -VmkNicName 'vmk1' -VMHost $vmHost
        .NOTES
        Standard teaming remains preferred over the distributed switch uplink superset.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VmkNicName,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $portGroupName = Get-VcfUpgradePrecheckVMHostVmkNicPortGroupName -VMHost $VMHost -Name $VmkNicName
    if ([String]::IsNullOrEmpty($portGroupName)) {
        throw [System.InvalidOperationException]::new("Could not resolve vSAN VMkernel adapter '$VmkNicName' on host '$($VMHost.Name)'.")
    }

    $standardUplinkNames = try { @(Get-VcfUpgradePrecheckStandardPortGroupTeamingNicName -VMHost $VMHost -PortGroupName $portGroupName) } catch { @() }
    if ($standardUplinkNames.Count -gt 0) { return @($standardUplinkNames | Select-Object -Unique) }

    $distributedUplinkNames = @(Get-VcfUpgradePrecheckDistributedPortGroupUplinkName -Context $Context -VMHost $VMHost -PortGroupName $portGroupName)
    if ($distributedUplinkNames.Count -eq 0) {
        throw [System.InvalidOperationException]::new("Could not resolve physical uplinks for vSAN VMkernel adapter '$VmkNicName' on host '$($VMHost.Name)'.")
    }
    return @($distributedUplinkNames | Select-Object -Unique)
}
function Group-VcfUpgradePrecheckVsanHclComponentsByModel {

    <#
        .SYNOPSIS
        Collapses a host's per-device vSAN HCL component verdicts into one row per distinct
        Category/Vendor/Model/installed version/Status combination, for display.

        .DESCRIPTION
        A host with several identical NICs or drives otherwise produces one component row per
        device (Name vmnic0, vmnic1, ...), which makes the vSAN HCL Compliance Check's per-host
        component table far longer than it needs to be. Groups by Category/DeviceType/Vendor/Model/Status/
        SupportedVsanTypes/SupportedCombinations/LatestCompatibleRelease/CurrentRelease/TargetRelease/
        CommonFirmwareState/CommonFirmwareVersions/RecommendedCombination/CurrentlyUsedByvSAN/VsanMode plus the
        installed driver version and firmware (not just Vendor/Model, since
        identical models can carry different driver/firmware and therefore different verdicts, or
        one device can currently be used by vSAN while an identical device in the same host is
        not) and rolls the grouped device names into a single comma-delimited Devices property.

        .PARAMETER Components
        Array of per-component PSCustomObjects as built by Get-VcfUpgradePrecheckVsanHclHostDetail (.Name,
        .Category, .DeviceType, .InstalledDriverVersion, .InstalledFirmware, .Vendor, .Model, .Status,
        .SupportedVsanTypes, .SupportedCombinations, .LatestCompatibleRelease, .CurrentRelease, .TargetRelease,
        .CommonFirmwareState, .CommonFirmwareVersions, .RecommendedCombination,
        .RecommendedCertifiedOnBoth, .CurrentlyUsedByvSAN, .VsanMode).

        .OUTPUTS
        [PSCustomObject[]] one row per distinct Category/DeviceType/Vendor/Model/Status/SupportedVsanTypes/
        LatestCompatibleRelease/CurrentRelease/TargetRelease/CurrentlyUsedByvSAN/VsanMode/installed version combination, with .Devices
        (comma-delimited, sorted device names) in place of .Name. Drive rows omit
        .InstalledDriverVersion. Compatible rows carry an empty .SupportedCombinations, and
        .InstalledFirmware / .SupportedCombinations / .CommonFirmwareVersions / .RecommendedCombination are removed from every
        row when no row has a value.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Components = @()
    )

    $groups = [Ordered]@{}
    foreach ($component in @($Components)) {
        $vsanTypesKey = ($component.SupportedVsanTypes -join ',')
        $combinations = @(if ($component.Status -ne 'Compatible') { $component.SupportedCombinations })
        $combinationsKey = ($combinations -join ';')
        $commonFirmware = @($component.CommonFirmwareVersions | Where-Object { $_ })
        $key = @(
            $component.Category, $component.DeviceType, $component.Vendor, $component.Model, $component.Status,
            $vsanTypesKey, $component.LatestCompatibleRelease, $component.CurrentlyUsedByvSAN, $combinationsKey,
            $component.InstalledDriverVersion, $component.InstalledDriverType, $component.InstalledFirmware,
            $component.CurrentRelease, $component.TargetRelease, $component.CommonFirmwareState, ($commonFirmware -join ';'),
            $component.RecommendedCombination, $component.RecommendedCertifiedOnBoth, $component.VsanMode
        ) -join '|'
        if (-not $groups.Contains($key)) {
            $groups[$key] = [Ordered]@{
                Category            = $component.Category
                InstalledDriverVersion = $component.InstalledDriverVersion
                InstalledDriverType = $component.InstalledDriverType
                InstalledFirmware   = $component.InstalledFirmware
                DeviceType          = $component.DeviceType
                Vendor              = $component.Vendor
                Model               = $component.Model
                Status              = $component.Status
                SupportedVsanTypes  = $component.SupportedVsanTypes
                SupportedCombinations = $combinations
                LatestCompatibleRelease  = $component.LatestCompatibleRelease
                CurrentRelease      = $component.CurrentRelease
                TargetRelease       = $component.TargetRelease
                CommonFirmwareState = $component.CommonFirmwareState
                CommonFirmwareVersions = $commonFirmware
                RecommendedCombination = [String]$component.RecommendedCombination
                RecommendedCertifiedOnBoth = [Bool]$component.RecommendedCertifiedOnBoth
                CurrentlyUsedByvSAN = $component.CurrentlyUsedByvSAN
                VsanMode            = $component.VsanMode
                DeviceNames         = [System.Collections.Generic.List[String]]::new()
            }
        }
        $groups[$key].DeviceNames.Add($component.Name)
    }

    $rows = @($groups.Values | ForEach-Object {
            $row = [Ordered]@{
                Category            = $_.Category
                DeviceType          = $_.DeviceType
                Vendor              = $_.Vendor
                Model               = $_.Model
                Devices             = (($_.DeviceNames | Sort-Object) -join ', ')
            }
            if ($_.Category -ne 'Drive') {
                $row['InstalledDriverVersion'] = $_.InstalledDriverVersion
                $row['InstalledDriverType'] = $_.InstalledDriverType
            }
            $row['InstalledFirmware'] = $_.InstalledFirmware
            $row['Status'] = $_.Status
            $row['SupportedVsanTypes'] = $_.SupportedVsanTypes
            $row['SupportedCombinations'] = @($_.SupportedCombinations)
            $row['LatestCompatibleRelease'] = $_.LatestCompatibleRelease
            $row['CurrentRelease'] = $_.CurrentRelease
            $row['TargetRelease'] = $_.TargetRelease
            $row['CommonFirmwareState'] = $_.CommonFirmwareState
            $row['CommonFirmwareVersions'] = @($_.CommonFirmwareVersions)
            $row['RecommendedCombination'] = $_.RecommendedCombination
            $row['RecommendedCertifiedOnBoth'] = $_.RecommendedCertifiedOnBoth
            $row['CurrentlyUsedByvSAN'] = $_.CurrentlyUsedByvSAN
            $row['VsanMode'] = $_.VsanMode
            [PSCustomObject]$row
        })
    foreach ($optionalColumn in 'InstalledFirmware', 'SupportedCombinations', 'CommonFirmwareVersions', 'RecommendedCombination') {
        if (-not ($rows | Where-Object { @($_.$optionalColumn | Where-Object { $_ }).Count -gt 0 })) {
            foreach ($row in $rows) { $row.PSObject.Properties.Remove($optionalColumn) }
        }
    }
    if (-not ($rows | Where-Object { $_.RecommendedCombination })) {
        foreach ($row in $rows) { $row.PSObject.Properties.Remove('RecommendedCertifiedOnBoth') }
    }

    return ,$rows
}
function Get-VcfUpgradePrecheckVsanHclStatusLegend {

    <#
        .SYNOPSIS
        Returns the vSAN HCL per-device Status reference table: what each status means, what to do
        about it, and whether it fails the check.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.HCL_STATUS_LEGEND in Tools/ui/common.js, which renders the same table in
        the web UI and the JavaScript HTML export. Keep the two in sync.

        .OUTPUTS
        [PSCustomObject[]] with Status, Meaning, 'What To Do' and 'Fails Check' properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ()

    $legend = @(
        @('Compatible', 'Certified for the target ESX release.', 'None.', 'No'),
        @('FirmwareNotCertified', 'Listed, but this driver/firmware isn''t certified for the target release.', 'Change the driver or firmware to a certified combination.', 'Yes, if in use by vSAN'),
        @('VsanModeNotCertified', 'Not certified for this cluster''s vSAN architecture (OSA or ESA).', 'Replace the device with one certified for this cluster''s architecture.', 'Yes, if in use by vSAN'),
        @('IncompatibleWithTargetRelease', 'Certified only for an older ESX release, not the target.', 'Ask the vendor about target release support before upgrading.', 'Yes, if in use by vSAN'),
        @('NotListed', 'Not in this tool''s packaged HCL data.', 'Search the Compatibility Guide. If listed, update the HCL data.', 'Yes, if in use by vSAN'),
        @('NotVerifiableOffline', "Network adapter missing from the packaged HCL data; not verified.", 'Check the online Broadcom Compatibility Guide.', 'No (warning)'),
        @('Unknown', 'Missing or unreadable device, driver or HCL data.', 'Check the device on the Broadcom Compatibility Guide.', 'No')
    )

    $rows = foreach ($entry in $legend) {
        [PSCustomObject][Ordered]@{
            'Status'      = $entry[0]
            'Meaning'     = $entry[1]
            'What To Do'  = $entry[2]
            'Fails Check' = $entry[3]
        }
    }

    return @($rows)
}
function Format-VcfUpgradePrecheckVsanHclHostSentence {

    <#
        .SYNOPSIS
        Builds one sentence naming the hosts a vSAN HCL finding applies to without listing every host.

        .DESCRIPTION
        Says "All N hosts" when every host is affected, names up to three hosts, and otherwise names
        three and counts the rest. The full per-host breakdown is in the host details table, so the
        sentence stays the same length at any host count.

        .PARAMETER HostName
        Names of the affected hosts.

        .PARAMETER TotalCount
        Number of hosts the check covered.

        .PARAMETER Predicate
        What is true of the affected hosts, for example "devices not listed in the vSAN HCL".

        .PARAMETER Advice
        Optional follow-up sentence appended after the predicate.

        .OUTPUTS
        [String] sentence beginning with a space.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [String[]]$HostName,

        [Parameter(Mandatory = $true)]
        [Int]$TotalCount,

        [Parameter(Mandatory = $true)]
        [String]$Predicate,

        [Parameter(Mandatory = $false)]
        [String]$Advice = ''
    )

    $maxNamedHosts = 3
    $count = @($HostName).Count
    $verb = 'have'
    if ($count -eq $TotalCount -and $count -gt 1) {
        $subject = "All $count hosts"
    } elseif ($count -eq 1) {
        $subject = $HostName[0]
        $verb = 'has'
    } elseif ($count -le $maxNamedHosts) {
        $subject = "$(($HostName[0..($count - 2)]) -join ', ') and $($HostName[$count - 1])"
    } else {
        $subject = "$(($HostName[0..($maxNamedHosts - 1)]) -join ', ') and $($count - $maxNamedHosts) more hosts"
    }

    $sentence = " $subject $verb $Predicate."
    if ($Advice) { $sentence += " $Advice" }
    return $sentence
}

#endregion
