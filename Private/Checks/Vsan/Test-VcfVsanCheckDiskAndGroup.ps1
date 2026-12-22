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

function Get-VcfUpgradePrecheckVsanTroubleshootingKbText {

    <#
        .SYNOPSIS
        Formats a standard troubleshooting KB message sentence.

        .DESCRIPTION
        Formats a standardized KB reference string used across vSAN precheck fail and warning messages,
        ensuring consistent formatting and central maintenance of KB numbers and URLs.

        .PARAMETER Number
        The KB article number (e.g. '326929').

        .PARAMETER Url
        The full KB article URL.

        .PARAMETER Prefix
        Text preceding the KB reference (defaults to 'For troubleshooting guidance, see').

        .OUTPUTS
        [String] Formatted troubleshooting KB message string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Number,
        [Parameter(Mandatory = $true)] [String]$Url,
        [Parameter(Mandatory = $false)] [String]$Prefix = 'For troubleshooting guidance, see'
    )

    return "$Prefix KB $Number`: $Url"
}
function Get-VcfUpgradePrecheckEsxCliPropertyValue {

    <#
        .SYNOPSIS
        Reads a property off an ESXCLI V2 result object, tolerant of field name and casing variations.

        .DESCRIPTION
        Inspects ESXCLI result objects case-insensitively after stripping spaces and underscores
        to handle varying ESX schemas. Conflicting values under equivalent field names are ambiguous.

        .PARAMETER InputObject
        One ESXCLI result entry (e.g., an element returned by ESXCLI invocation).

        .PARAMETER Name
        The property field name to retrieve.

        .OUTPUTS
        [Object] The matched property value, or $null if not found.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$InputObject,
        [Parameter(Mandatory = $true)] [String]$Name
    )

    $normalizedTarget = $Name -replace '[\s_]', ''
    $matchesByName = @($InputObject.PSObject.Properties | Where-Object { ($_.Name -replace '[\s_]', '') -eq $normalizedTarget })
    if ($matchesByName.Count -eq 0) { return $null }
    $value = $matchesByName[0].Value
    foreach ($property in $matchesByName) {
        if (([String]$property.Value).Trim() -ine ([String]$value).Trim()) {
            throw [Reflection.AmbiguousMatchException]::new("ESXCLI returned conflicting values for the '$Name' field.")
        }
    }
    return $value
}
function ConvertTo-VcfUpgradePrecheckVsanDiskEsxCliDetail {

    <#
        .SYNOPSIS
        Extracts ESXCLI disk attributes for a specified canonical disk device.

        .DESCRIPTION
        Queries ESXCLI `vsan.storage.list` entries for a matching canonical device name and extracts
        disk-level attributes including Checksum, Checksum OK, In CMMDS, Used by host, Deduplication,
        Compression, Encryption, and Encryption Metadata Checksum OK.

        Returns $null if no matching device entry is found, allowing the caller to fall back to
        cluster-level configuration values. Multiple rows for the same device are ambiguous.

        .PARAMETER EsxCliEntries
        Array of ESXCLI `vsan.storage.list` entries for the host, or $null if unavailable.

        .PARAMETER CanonicalName
        The canonical device name of the disk to match.

        .OUTPUTS
        [PSCustomObject] Structured disk attributes from ESXCLI, or $null if unmatched.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$EsxCliEntries,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$CanonicalName
    )

    if (-not $EsxCliEntries -or $EsxCliEntries.Count -eq 0) {
        return $null
    }

    if ([String]::IsNullOrEmpty($CanonicalName)) {
        return $null
    }

    $entries = @($EsxCliEntries | Where-Object { [String](Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'Device') -eq $CanonicalName })
    if ($entries.Count -eq 0) { return $null }
    if ($entries.Count -gt 1) { throw [System.Reflection.AmbiguousMatchException]::new("ESXCLI returned multiple vSAN storage rows for device '$CanonicalName'.") }

    return ConvertTo-VcfUpgradePrecheckVsanDiskEsxCliDetailFromEntry -Entry $entries[0]
}
function ConvertTo-VcfUpgradePrecheckVsanDiskEsxCliDetailFromEntry {

    <#
        .SYNOPSIS
        Projects a single ESXCLI vSAN storage entry into a structured disk detail object.

        .DESCRIPTION
        Reads the disk-level attributes from one ESXCLI entry without matching on device name,
        so entries that report no device name can still be evaluated.

        .PARAMETER Entry
        A single ESXCLI `vsan.storage.list` or `vsan.storagepool.list` entry.

        .OUTPUTS
        [PSCustomObject] Structured disk attributes from the ESXCLI entry.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry
    )

    return [PSCustomObject]@{
        DisplayName                  = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Display Name'
        InCmmds                      = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'In CMMDS'
        UsedByThisHost               = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Used by this host'
        Deduplication                = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Deduplication'
        Compression                  = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Compression'
        Checksum                     = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Checksum'
        ChecksumOk                   = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Checksum OK'
        Encryption                   = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Encryption'
        IsMounted                    = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Is Mounted'
        EncryptionMetadataChecksumOk = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $Entry -Name 'Encryption Metadata Checksum OK'
    }
}
function Test-VcfUpgradePrecheckEsxCliValueIsFalse {

    <#
        .SYNOPSIS
        Determines whether an ESXCLI property explicitly evaluates to false.

        .DESCRIPTION
        Parses string-based or boolean property values returned by ESXCLI queries, returning $true
        only when the value explicitly matches 'false' (case-insensitive). Treats $null or empty
        values as false signals to avoid false-positive failure reporting when ESXCLI data is unavailable.

        .PARAMETER Value
        The raw property value to evaluate.

        .OUTPUTS
        [Bool] $true if the value explicitly equals 'false'; otherwise $false.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    if ($null -eq $Value -or [String]::IsNullOrWhiteSpace([String]$Value)) {
        return $false
    }
    return [String]$Value -ieq 'false'
}
function Get-VcfUpgradePrecheckVsanDiskRowFailureReason {

    <#
        .SYNOPSIS
        Evaluates failure conditions for an individual vSAN disk-group member disk.

        .DESCRIPTION
        Evaluates disk group mount status and granular ESXCLI health attributes (Checksum OK,
        In CMMDS, Used by this host, Encryption Metadata Checksum OK) to identify specific
        disk failure reasons.

        .PARAMETER IsMounted
        Indicates whether the parent disk group is currently mounted.

        .PARAMETER EsxCliDetail
        Structured ESXCLI detail object for the disk, or $null if unavailable.

        .OUTPUTS
        [String[]] Array of identified failure reason keys (e.g., 'Unmounted', 'ChecksumFailed', 'NotInCmmds').
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$IsMounted,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$EsxCliDetail
    )

    $reasons = @()
    if (-not $IsMounted) { $reasons += 'Unmounted' }

    if ($EsxCliDetail) {
        if (Test-VcfUpgradePrecheckEsxCliValueIsFalse -Value $EsxCliDetail.ChecksumOk) { $reasons += 'ChecksumFailed' }
        if (Test-VcfUpgradePrecheckEsxCliValueIsFalse -Value $EsxCliDetail.EncryptionMetadataChecksumOk) { $reasons += 'EncryptionMetadataChecksumFailed' }
        if (Test-VcfUpgradePrecheckEsxCliValueIsFalse -Value $EsxCliDetail.InCmmds) { $reasons += 'NotInCmmds' }
        if (Test-VcfUpgradePrecheckEsxCliValueIsFalse -Value $EsxCliDetail.UsedByThisHost) { $reasons += 'NotUsedByThisHost' }
    }

    return $reasons
}
function ConvertTo-VcfUpgradePrecheckVsanDiskRow {

    <#
        .SYNOPSIS
        Constructs a report row for a vSAN disk-group member disk, combining inventory and ESXCLI details.

        .DESCRIPTION
        Merges base disk group properties, PowerCLI vSAN disk inventory data, and granular ESXCLI disk
        attributes into a unified report object. Evaluates row-level failure reasons via
        Get-VcfUpgradePrecheckVsanDiskRowFailureReason to determine row Status ('Pass' or 'Fail') and Issue keys.

        .PARAMETER BaseRow
        Hashtable containing base disk group attributes (Host, DiskGroup, DiskGroupType, IsMounted).

        .PARAMETER Disk
        PowerCLI VsanDisk object, or $null if disk inventory is unavailable.

        .PARAMETER EsxCliDetail
        ESXCLI detail object for the disk, or $null if unavailable.

        .PARAMETER Fallback
        Hashtable containing cluster-level fallback settings (Deduplication, Compression, Encryption).

        .PARAMETER DeviceWhenUnknown
        Device identifier string to use when $Disk is $null.

        .OUTPUTS
        [PSCustomObject] A structured report row for the disk.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$BaseRow,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Disk,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$EsxCliDetail,
        [Parameter(Mandatory = $true)] [Hashtable]$Fallback,
        [Parameter(Mandatory = $false)] [String]$DeviceWhenUnknown = ''
    )

    $failureReasons = Get-VcfUpgradePrecheckVsanDiskRowFailureReason -IsMounted $BaseRow.IsMounted -EsxCliDetail $EsxCliDetail

    return [PSCustomObject]($BaseRow + @{
        Device                       = if ($Disk) { $Disk.CanonicalName } else { $DeviceWhenUnknown }
        DisplayName                  = if ($EsxCliDetail) { $EsxCliDetail.DisplayName } else { '' }
        Tier                         = if ($Disk) { if ($Disk.IsCacheDisk) { 'Cache' } else { 'Capacity' } } else { '' }
        IsSsd                        = if ($Disk) { $Disk.IsSsd } else { '' }
        CapacityGB                   = if ($Disk) { $Disk.CapacityGB } else { '' }
        DiskUuid                     = if ($Disk) { $Disk.Uuid } else { '' }
        Deduplication                = if ($EsxCliDetail) { $EsxCliDetail.Deduplication } else { $Fallback.Deduplication }
        Compression                  = if ($EsxCliDetail) { $EsxCliDetail.Compression } else { $Fallback.Compression }
        Encryption                   = if ($EsxCliDetail) { $EsxCliDetail.Encryption } else { $Fallback.Encryption }
        Checksum                     = if ($EsxCliDetail) { $EsxCliDetail.Checksum } else { $null }
        ChecksumOk                   = if ($EsxCliDetail) { $EsxCliDetail.ChecksumOk } else { $null }
        InCmmds                      = if ($EsxCliDetail) { $EsxCliDetail.InCmmds } else { $null }
        UsedByThisHost               = if ($EsxCliDetail) { $EsxCliDetail.UsedByThisHost } else { $null }
        EncryptionMetadataChecksumOk = if ($EsxCliDetail) { $EsxCliDetail.EncryptionMetadataChecksumOk } else { $null }
        Issue                        = $failureReasons -join '; '
        Status                       = if ($failureReasons.Count -gt 0) { 'Fail' } else { 'Pass' }
    })
}
function ConvertTo-VcfUpgradePrecheckVsanDiskGroupRow {

    <#
        .SYNOPSIS
        Expands a vSAN disk group into individual report rows for each member disk.

        .DESCRIPTION
        Retrieves member disk inventory for a vSAN disk group and constructs individual report rows
        enriched with ESXCLI disk details and cluster-level configuration fallbacks.

        If member disk inventory retrieval fails, generates a single placeholder row marked with
        an Unknown device identifier and Fail status, unless a known failure is already established.

        .PARAMETER DiskGroup
        The vSAN disk group object to expand.

        .PARAMETER ClusterConfig
        Cluster configuration object for fallback values, or $null if unavailable.

        .PARAMETER EsxCliEntries
        Array of ESXCLI storage list entries for the host, or $null if unavailable.

        .OUTPUTS
        [PSCustomObject] Object containing 'Rows' ([PSObject[]]) and 'DiskDetailFailed' ([Bool]).
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$DiskGroup,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$ClusterConfig,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$EsxCliEntries
    )

    $fallback = @{
        Deduplication = if ($ClusterConfig) { $ClusterConfig.SpaceEfficiencyEnabled } else { $null }
        Compression   = if ($ClusterConfig) { $ClusterConfig.SpaceCompressionEnabled } else { $null }
        Encryption    = if ($ClusterConfig) { $ClusterConfig.EncryptionEnabled } else { $null }
    }
    $baseRow = @{
        Host          = $DiskGroup.VMHost.Name
        DiskGroup     = $DiskGroup.Uuid
        DiskGroupType = $DiskGroup.DiskGroupType
        IsMounted     = [Bool]$DiskGroup.IsMounted
    }

    $diskDetailFailed = $false
    $disks = @()
    try {
        $disks = @(Get-VcfUpgradePrecheckVsanDiskInventory -VsanDiskGroup $DiskGroup)
    } catch {
        $diskDetailFailed = $true
    }

    if ($disks.Count -eq 0) {
        $deviceWhenUnknown = if ($diskDetailFailed) { 'Unknown' } else { '' }
        $row = ConvertTo-VcfUpgradePrecheckVsanDiskRow -BaseRow $baseRow -Disk $null -EsxCliDetail $null -Fallback $fallback -DeviceWhenUnknown $deviceWhenUnknown
        if ($diskDetailFailed -and $row.Status -ne 'Fail') {
            $row.Status = 'Fail'
            $row.Issue = 'DiskDetailsUnavailable'
        }
        return [PSCustomObject]@{ Rows = @($row); DiskDetailFailed = $diskDetailFailed }
    }

    $rows = @(foreach ($disk in $disks) {
        $esxcliDetail = $null
        $ambiguous = $false
        try {
            $esxcliDetail = ConvertTo-VcfUpgradePrecheckVsanDiskEsxCliDetail -EsxCliEntries $EsxCliEntries -CanonicalName $disk.CanonicalName
        } catch [System.Reflection.AmbiguousMatchException] {
            $ambiguous = $true
            $diskDetailFailed = $true
            Write-LogMessage -Type DEBUG -Message $_.Exception.Message
        }
        $row = ConvertTo-VcfUpgradePrecheckVsanDiskRow -BaseRow $baseRow -Disk $disk -EsxCliDetail $esxcliDetail -Fallback $fallback
        if ($ambiguous -and $row.Status -ne 'Fail') {
            $row.Status = 'Fail'
            $row.Issue = 'DiskDetailsUnavailable'
        }
        $row
    })

    return [PSCustomObject]@{ Rows = $rows; DiskDetailFailed = $diskDetailFailed }
}
function Get-VcfUpgradePrecheckVsanDiskFailureReasonCatalog {

    <#
        .SYNOPSIS
        Returns the catalog mapping vSAN disk failure reason keys to descriptive text and KB references.

        .DESCRIPTION
        Provides a centralized dictionary mapping failure reason keys (such as 'Unmounted', 'ChecksumFailed',
        'NotInCmmds') to user-friendly failure descriptions and relevant Knowledge Base article links.

        .OUTPUTS
        [OrderedDictionary] Catalog mapping failure reason keys to hashtables containing 'Text' and 'Kb' entries.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param ()

    return [Ordered]@{
        Unmounted                        = @{ Text = 'unmounted disk group(s)'; Kb = 'KB 413551 (https://knowledge.broadcom.com/external/article/413551/upgrade-precheck-failed-with-vsan-health.html)' }
        ChecksumFailed                   = @{ Text = 'disk(s) failing checksum verification'; Kb = 'KB 326850 (https://knowledge.broadcom.com/external/article/326850/vmware-vsan-disk-encounters-medium-error.html)' }
        EncryptionMetadataChecksumFailed = @{ Text = 'disk(s) failing encryption metadata checksum verification'; Kb = 'KB 326850 (https://knowledge.broadcom.com/external/article/326850/vmware-vsan-disk-encounters-medium-error.html)' }
        NotInCmmds                       = @{ Text = 'disk(s) missing from CMMDS (cluster directory service)'; Kb = 'KB 383362 (https://knowledge.broadcom.com/external/article/383362/vsan-skyline-health-reports-error-physi.html)' }
        NotUsedByThisHost                = @{ Text = 'disk(s) reporting as not in use by their host'; Kb = 'KB 390534 (https://knowledge.broadcom.com/external/article/390534/vsan-troubleshooting-disk-failure-issue.html)' }
    }
}
function ConvertTo-VcfUpgradePrecheckVsanDiskHostDetailDetailText {

    <#
        .SYNOPSIS
        Generates detailed failure explanation text for a vSAN disk report row.

        .DESCRIPTION
        Parses failure reason keys from a disk row's Issue field and maps them against
        Get-VcfUpgradePrecheckVsanDiskFailureReasonCatalog to produce detailed explanation text with KB references.

        .PARAMETER Row
        The structured disk report row to evaluate.

        .OUTPUTS
        [String] Formatted detail message describing the disk health state or specific failure reasons.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    if ($Row.Issue -eq 'DiskDetailsUnavailable') { return 'Disk details could not be retrieved; restore host connectivity and API access, then rerun the check.' }
    if ($Row.Status -ne 'Fail') {
        return 'Mounted and healthy.'
    }

    $catalog = Get-VcfUpgradePrecheckVsanDiskFailureReasonCatalog
    $reasonKeys = @($Row.Issue -split '; ' | Where-Object { $_ })
    $messages = @(foreach ($reasonKey in $reasonKeys) {
        if (-not $catalog.Contains($reasonKey)) { continue }
        $catalogEntry = $catalog[$reasonKey]
        "$($catalogEntry.Text -creplace '\(s\)', ''). See $($catalogEntry.Kb)."
    })

    return $messages -join ' '
}
function ConvertTo-VcfUpgradePrecheckVsanDiskHostDetail {

    <#
        .SYNOPSIS
        Transforms a disk report row into a HostDetails card representation for UI rendering.

        .DESCRIPTION
        Maps disk evaluation row attributes to a structured HostDetails object optimized for card-based
        display in precheck reports. Groups properties under the device identifier and includes detailed
        failure messaging.

        .PARAMETER Row
        The structured disk report row to transform.

        .OUTPUTS
        [PSCustomObject] A formatted HostDetails card object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $detail = [Ordered]@{
        HostName = $Row.Device
        Status   = $Row.Status
        Detail   = ConvertTo-VcfUpgradePrecheckVsanDiskHostDetailDetailText -Row $Row
        Host     = $Row.Host
        DiskGroup     = $Row.DiskGroup
        DiskGroupType = $Row.DiskGroupType
        IsMounted     = $Row.IsMounted
    }
    if ($Row.DisplayName -and $Row.DisplayName -ne $Row.Device) {
        $detail['DisplayName'] = $Row.DisplayName
    }
    $detail['Tier']                         = $Row.Tier
    $detail['IsSsd']                        = $Row.IsSsd
    $detail['CapacityGB']                   = $Row.CapacityGB
    $detail['DiskUuid']                     = $Row.DiskUuid
    $detail['Deduplication']                = $Row.Deduplication
    $detail['Compression']                  = $Row.Compression
    $detail['Encryption']                   = $Row.Encryption
    $detail['Checksum']                     = $Row.Checksum
    $detail['ChecksumOk']                   = $Row.ChecksumOk
    $detail['InCmmds']                      = $Row.InCmmds
    $detail['UsedByThisHost']               = $Row.UsedByThisHost
    $detail['EncryptionMetadataChecksumOk'] = $Row.EncryptionMetadataChecksumOk

    return [PSCustomObject]$detail
}
function Format-VcfUpgradePrecheckVsanDiskGroupCheckDetail {

    <#
        .SYNOPSIS
        Formats the overall summary detail message for the vSAN disk and disk group check.

        .DESCRIPTION
        Aggregates failure keys across all report rows and formats a comprehensive detail summary.
        Groups affected hosts by failure type and attaches specific Broadcom KB articles for remediation guidance.

        .PARAMETER Rows
        Expanded disk report rows; empty when collection produced no usable disk records.

        .PARAMETER DiskGroupCount
        Total number of vSAN disk groups evaluated.

        .PARAMETER StoragePoolHostCount
        Number of vSAN ESA hosts whose storage pool disks were evaluated.

        .OUTPUTS
        [String] Formatted summary detail message.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [Int]$DiskGroupCount,
        [Parameter(Mandatory = $false)] [Int]$StoragePoolHostCount = 0
    )

    $hasUnavailable = $false
    $hasFailure = $false
    $hostsByReason = @{}
    $reasonCatalog = Get-VcfUpgradePrecheckVsanDiskFailureReasonCatalog
    $reasonKeys = $reasonCatalog.Keys
    foreach ($row in $Rows) {
        if ($row.Issue -eq 'DiskDetailsUnavailable') {
            $hasUnavailable = $true
            continue
        }
        if ($row.Status -ne 'Fail') { continue }
        $hasFailure = $true
        $issues = $row.Issue -split '; '
        foreach ($reasonKey in $reasonKeys) {
            if ($issues -notcontains $reasonKey) { continue }
            if (-not $hostsByReason.ContainsKey($reasonKey)) {
                $hostsByReason[$reasonKey] = [System.Collections.Generic.List[Object]]::new()
            }
            $hostsByReason[$reasonKey].Add($row.Host)
        }
    }
    if (-not $hasFailure) {
        $scope = if ($StoragePoolHostCount -gt 0) { "$DiskGroupCount disk group(s) and $StoragePoolHostCount ESA host storage pool(s)" } else { "$DiskGroupCount disk group(s)" }
        if ($Rows.Count -eq 0 -or $hasUnavailable) {
            return "Disk-health assessment is incomplete for $scope."
        }
        return "Checked $scope; collected disk records report no detected faults."
    }

    $messages = @(foreach ($reasonKey in $reasonKeys) {
        $affectedHosts = $hostsByReason[$reasonKey]
        if ($null -eq $affectedHosts) { continue }
        $hostNames = ($affectedHosts | Select-Object -Unique) -join '; '
        $catalogEntry = $reasonCatalog[$reasonKey]
        "$($affectedHosts.Count) $($catalogEntry.Text) found on: $hostNames. See $($catalogEntry.Kb)."
    })

    return $messages -join ' '
}
function ConvertTo-VcfUpgradePrecheckVsanEsaHostRow {

    <#
        .SYNOPSIS
        Expands a vSAN ESA host's storage pool into one report row per member disk.

        .DESCRIPTION
        A vSAN ESA host has no disk groups, so its member disks come from the esxcli
        vsan.storagepool.list entries (Get-VcfUpgradePrecheckVsanStoragePoolListForHost). Each entry is
        converted to the same row shape as an OSA disk (ConvertTo-VcfUpgradePrecheckVsanDiskRow), with the
        storage pool in place of the disk group and "Is Mounted" / "Is Encrypted" read from the
        entry. ESA is single tier, so Tier is 'Single'.

        .PARAMETER VMHost
        The ESA host the entries belong to.

        .PARAMETER EsxCliEntries
        Array of esxcli vsan.storagepool.list entries for the host.

        .PARAMETER ClusterConfig
        Cluster configuration object for fallback values, or $null if unavailable.

        .OUTPUTS
        [PSObject[]] One report row per storage pool disk.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [Object[]]$EsxCliEntries,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$ClusterConfig
    )

    $fallback = @{
        Deduplication = $null
        Compression   = if ($ClusterConfig) { $ClusterConfig.SpaceCompressionEnabled } else { $null }
        Encryption    = if ($ClusterConfig) { $ClusterConfig.EncryptionEnabled } else { $null }
    }

    return @($EsxCliEntries | ForEach-Object {
        $baseRow = @{
            Host          = $VMHost.Name
            DiskGroup     = ''
            DiskGroupType = 'StoragePool'
            IsMounted     = $true
        }
        $device = 'Unknown'
        $detail = $null
        $ambiguous = $false
        try {
            $device = [String](Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'Device')
            $baseRow.DiskGroup = [String](Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'vSAN UUID')
            $detail = ConvertTo-VcfUpgradePrecheckVsanDiskEsxCliDetailFromEntry -Entry $_
            $detail.Encryption = Get-VcfUpgradePrecheckEsxCliPropertyValue -InputObject $_ -Name 'Is Encrypted'
            $baseRow.IsMounted = -not (Test-VcfUpgradePrecheckEsxCliValueIsFalse -Value $detail.IsMounted)
        } catch [Reflection.AmbiguousMatchException] {
            $ambiguous = $true
            $detail = $null
            Write-LogMessage -Type DEBUG -Message $_.Exception.Message
        }
        $row = ConvertTo-VcfUpgradePrecheckVsanDiskRow -BaseRow $baseRow -Disk $null -EsxCliDetail $detail -Fallback $fallback -DeviceWhenUnknown $device
        if ($ambiguous) {
            $row.Status = 'Fail'
            $row.Issue = 'DiskDetailsUnavailable'
            $row.IsMounted = $null
        }
        $row.Tier = 'Single'
        $row
    })
}
function Get-VcfUpgradePrecheckVsanDiskGroupVCenterInventory {

    <#
        .SYNOPSIS
        Reads the vCenter-level vSAN disk group inventory and cluster configuration, naming the call that failed.

        .DESCRIPTION
        Wraps Get-VcfUpgradePrecheckVsanDiskGroupInventory and Get-VcfUpgradePrecheckVsanClusterConfig in separate
        try/catch blocks so a vSAN API fault is logged and reported with the failing call's name instead
        of an anonymous exception message. Retains completed groups when host-scoped inventory is incomplete and logs confirmed unavailable hosts as a warning.

        .PARAMETER Server
        The connected vCenter FQDN.

        .OUTPUTS
        [PSCustomObject] with disk groups, cluster configurations, inventory gaps and failure details. FailedCall is
        $null when both calls succeed.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result = [PSCustomObject]@{ DiskGroups = @(); ClusterConfigs = @(); FailedCall = $null; FailureMessage = $null; FailureAction = ''; FailureStatus = 'Error'; UnassessedHostCount = 0; InventoryGaps = @() }
    try {
        $result.DiskGroups = @(Get-VcfUpgradePrecheckVsanDiskGroupInventory -Server $Server)
    } catch {
        if ($_.Exception.Data.Contains('VsanDiskGroups')) {
            $result.DiskGroups = @($_.Exception.Data['VsanDiskGroups'])
            $result.UnassessedHostCount = [Int]$_.Exception.Data['VsanUnassessedHostCount']
            $result.InventoryGaps = @($_.Exception.Data['VsanInventoryGaps'] | Where-Object { $null -ne $_ })
        } else { $result.FailedCall = 'Get-VsanDiskGroup' }
        $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $Server -Evidence 'vSAN disk group inventory'
        $onlyUnavailableHosts = $result.UnassessedHostCount -gt 0 -and $result.InventoryGaps.Count -eq $result.UnassessedHostCount -and
            @($result.InventoryGaps | Where-Object HostUnavailable -NE $true).Count -eq 0
        $logMessage = "Get-VsanDiskGroup failed on '$Server': $($failure.Detail)"
        if ($onlyUnavailableHosts) {
            $failure.Status = 'Warning'
            $logMessage = "vSAN disk-group inventory on '$Server' is incomplete. See ESX Host Connectivity."
        }
        $result.FailureStatus = $failure.Status
        $result.FailureMessage = $failure.Detail
        $result.FailureAction = $failure.Remediation
        $logType = if ($failure.Status -eq 'Warning') { 'WARNING' } else { 'ERROR' }
        Write-LogMessage -Type $logType -Message $logMessage
    }
    if ($result.FailedCall) { return $result }
    try {
        $result.ClusterConfigs = @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server)
    } catch {
        $result.FailedCall = 'Get-VsanClusterConfiguration'
        $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $Server -Evidence 'vSAN cluster configuration'
        $result.FailureStatus = $failure.Status
        $result.FailureMessage = $failure.Detail
        $result.FailureAction = $failure.Remediation
        $logType = if ($failure.Status -eq 'Warning') { 'WARNING' } else { 'ERROR' }
        Write-LogMessage -Type $logType -Message "vSAN Disk Group Mount Status: $($result.FailedCall) failed on `"$Server`": $($result.FailureMessage)"
    }

    return $result
}
function Get-VcfUpgradePrecheckVsanDiskInventoryKey {

    <#
        .SYNOPSIS
        Returns the vCenter inventory identity of a disk-check host or cluster.
        .DESCRIPTION
        Uses the managed object ID when available. Name-only inventory retains a separately tagged key.
        .PARAMETER InventoryObject
        PowerCLI host or cluster from one vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanDiskInventoryKey -InventoryObject $vmHost
        .NOTES
        Managed object IDs are scoped to the owning vCenter.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$InventoryObject
    )

    $id = [String]$InventoryObject.Id
    if (-not $id) { $id = [String]$InventoryObject.ExtensionData.MoRef.Value }
    if ($id) { return "id:$($id -creplace '^(?:HostSystem|ClusterComputeResource|ComputeResource)-', '')" }
    return "name:$($InventoryObject.Name)"
}
function Get-VcfUpgradePrecheckVsanEsaHostWorkItem {

    <#
        .SYNOPSIS
        Lists the vSAN ESA candidate hosts - hosts of vSAN-enabled clusters that own no disk groups.

        .DESCRIPTION
        Walks the hosts of each vSAN-enabled cluster and returns one work item per host that is not
        in OsaHostKeys, for Get-VcfUpgradePrecheckVsanHostDiskResult to read from its storage pool. A cluster
        whose hosts cannot be listed is recorded as an inventory gap.

        .PARAMETER ClusterConfigs
        vSAN cluster configurations for the vCenter.

        .PARAMETER OsaHostKeys
        Inventory keys of hosts that own disk groups and are evaluated by the OSA path.

        .OUTPUTS
        [PSCustomObject] with WorkItems, InventoryGaps and UnreadableClusterCount.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ClusterConfigs = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$OsaHostKeys = @()
    )

    $workItems = [Collections.Generic.List[Object]]::new()
    $osaKeys = [Collections.Generic.HashSet[String]]::new($OsaHostKeys, [StringComparer]::OrdinalIgnoreCase)
    $gaps = [Collections.Generic.List[Object]]::new()
    foreach ($config in @($ClusterConfigs | Where-Object { $_.VsanEnabled })) {
        try {
            $hosts = @(Get-VcfUpgradePrecheckVMHostInClusterInventory -Cluster $config.Cluster)
        } catch {
            $gaps.Add([PSCustomObject]@{ Target = $config.Cluster.Name; Inventory = 'Cluster hosts'; Detail = 'Could not list cluster hosts to assess their storage pools.' })
            continue
        }
        foreach ($vmHost in $hosts) {
            $key = Get-VcfUpgradePrecheckVsanDiskInventoryKey -InventoryObject $vmHost
            if ($osaKeys.Contains($key)) { continue }
            $workItems.Add([PSCustomObject]@{ Kind = 'Esa'; VMHost = $vmHost; ClusterConfig = $config; DiskGroups = @() })
        }
    }

    return [PSCustomObject]@{ WorkItems = $workItems.ToArray(); UnreadableClusterCount = $gaps.Count; InventoryGaps = $gaps.ToArray() }
}
function Get-VcfUpgradePrecheckVsanHostDiskResult {

    <#
        .SYNOPSIS
        Collects the disk report rows for one host: its OSA disk groups, or its ESA storage pool.

        .DESCRIPTION
        Runs every per-host vCenter/esxcli round trip of the vSAN disks and disk groups check, so
        Invoke-VcfUpgradePrecheckPerHostParallel can run hosts concurrently. An 'Osa' work item reads the host's
        vsan.storage.list, resolves its cluster, and expands each disk group. Query failures
        count as incomplete disk evidence. An 'Esa'
        work item reads vsan.storagepool.list; an unreadable storage pool is counted in
        UnreadableHostCount, and a host reporting no storage pool disks contributes no rows.

        .PARAMETER WorkItem
        Object with Kind ('Osa' or 'Esa'), VMHost, DiskGroups (Osa) and ClusterConfig (Esa).

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER ClusterConfigs
        vSAN cluster configurations for the vCenter, used to resolve an OSA host's cluster fallback values.

        .OUTPUTS
        [PSCustomObject] with disk rows, inventory gaps and collection counts.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ClusterConfigs = @()
    )

    $result = [PSCustomObject]@{ Rows = @(); DiskDetailFailures = 0; StoragePoolHostCount = 0; UnreadableHostCount = 0; InventoryGaps = @() }

    $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -VMHost $WorkItem.VMHost
    if ($unavailableReason) {
        $result.UnreadableHostCount = 1
        $source = if ($WorkItem.Kind -eq 'Esa') { 'Storage pool' } else { 'Disk group members' }
        $result.InventoryGaps = @([PSCustomObject]@{ Target = $WorkItem.VMHost.Name; Inventory = $source; Detail = $unavailableReason; HostUnavailable = $true })
        return $result
    }
    if ($WorkItem.Kind -eq 'Esa') {
        try {
            $entries = @(Get-VcfUpgradePrecheckVsanStoragePoolListForHost -VMHost $WorkItem.VMHost)
        } catch {
            $result.UnreadableHostCount = 1
            $result.InventoryGaps = @([PSCustomObject]@{ Target = $WorkItem.VMHost.Name; Inventory = 'Storage pool'; Detail = 'Could not read the storage pool with ESXCLI.' })
            return $result
        }
        if ($entries.Count -gt 0) {
            $result.StoragePoolHostCount = 1
            $result.Rows = @(ConvertTo-VcfUpgradePrecheckVsanEsaHostRow -VMHost $WorkItem.VMHost -EsxCliEntries $entries -ClusterConfig $WorkItem.ClusterConfig)
            if ('DiskDetailsUnavailable' -in $result.Rows.Issue) { $result.DiskDetailFailures++ }
        }
        return $result
    }

    $esxCliQueryFailed = $false
    $esxCliEntries = try { @(Get-VcfUpgradePrecheckVsanStorageListForHost -VMHost $WorkItem.VMHost) } catch { $esxCliQueryFailed = $true; $null }
    $cluster = Get-VcfUpgradePrecheckClusterForVMHost -VMHost $WorkItem.VMHost -Server $Server
    $clusterConfig = $null
    if ($cluster) {
        $clusterKey = Get-VcfUpgradePrecheckVsanDiskInventoryKey -InventoryObject $cluster
        $matchingConfigs = @($ClusterConfigs | Where-Object { $_.Cluster -and (Get-VcfUpgradePrecheckVsanDiskInventoryKey -InventoryObject $_.Cluster) -eq $clusterKey })
        if ($matchingConfigs.Count -eq 1) { $clusterConfig = $matchingConfigs[0] }
    }

    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($diskGroup in $WorkItem.DiskGroups) {
        $expanded = ConvertTo-VcfUpgradePrecheckVsanDiskGroupRow -DiskGroup $diskGroup -ClusterConfig $clusterConfig -EsxCliEntries $esxCliEntries
        if ($expanded.DiskDetailFailed -or $esxCliQueryFailed) { $result.DiskDetailFailures++ }
        if ($esxCliQueryFailed) {
            foreach ($row in $expanded.Rows) {
                if ($row.Status -ne 'Fail') { $row.Status = 'Fail'; $row.Issue = 'DiskDetailsUnavailable' }
            }
        }
        $rows.AddRange([Object[]]$expanded.Rows)
    }
    $result.Rows = $rows.ToArray()
    return $result
}
function Test-VcfVsanCheckDiskAndGroup {

    <#
        .SYNOPSIS
        Checks that every vSAN disk and disk group, across every vCenter attached to SDDC Manager, is mounted and healthy.

        .DESCRIPTION
        Queries vSAN disk groups and member disks across all vCenter appliances connected to SDDC Manager
        using Get-VcfUpgradePrecheckVsanDiskGroupInventory, Get-VcfUpgradePrecheckVsanDiskInventory, and ESXCLI storage commands.

        Evaluates disk group mount state and member disk health indicators:
        - Pass: All vSAN disk groups are mounted, and all member disks report healthy status across CMMDS,
          checksum, host usage, and encryption metadata checks.
        - Fail: One or more disk groups are unmounted, or individual member disks fail checksum, CMMDS membership,
          or host usage validations.
        - Warning: Only hosts confirmed unreachable by vCenter remain unassessed.
        - Fail: Other disk detail or ESA storage-pool collection is incomplete.
        - Skipped: No disk groups or storage-pool disks are present and collection completed.

        vSAN ESA hosts have no disk groups, so hosts in vSAN-enabled clusters that own none are evaluated
        from esxcli vsan.storagepool.list instead.

        Enriches results with ESXCLI disk storage attributes and constructs detailed HostDetails card
        objects for individual disk visualization in precheck reporting.

        Delegates per-vCenter execution and per-domain outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck,
        and per-host collection to Invoke-VcfUpgradePrecheckPerHostParallel.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER MaxConcurrentHosts
        Maximum number of hosts per vCenter collected concurrently. Defaults to 10 and is capped at 50,
        sharing the advanced setting that controls Test-VcfVsanHclCompliance. Each host's disk group,
        disk, and esxcli round trips are independent, so hosts run in parallel; see
        Invoke-VcfUpgradePrecheckPerHostParallel for the runspace and vCenter-session details. A value of 1
        collects sequentially in the caller's runspace, which is what Pester tests use since Mock
        cannot see into a separate -Parallel runspace.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $maxHosts = $MaxConcurrentHosts

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_check_disk_and_group' -Area vSAN -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $inventory = Get-VcfUpgradePrecheckVsanDiskGroupVCenterInventory -Server $VCenterFqdn
        if ($inventory.FailedCall) {
            return [PSCustomObject]@{ Status = $inventory.FailureStatus; Detail = "$($inventory.FailedCall) failed on `"$VCenterFqdn`": $($inventory.FailureMessage)"; Remediation = $inventory.FailureAction; Rows = @() }
        }
        $diskGroups = $inventory.DiskGroups
        $clusterConfigs = $inventory.ClusterConfigs
        $osaGroups = @($diskGroups | Group-Object -Property { Get-VcfUpgradePrecheckVsanDiskInventoryKey -InventoryObject $_.VMHost })
        $esaHosts = Get-VcfUpgradePrecheckVsanEsaHostWorkItem -ClusterConfigs $clusterConfigs -OsaHostKeys @($osaGroups.Name)
        $osaWorkItems = @($osaGroups | ForEach-Object {
            [PSCustomObject]@{ Kind = 'Osa'; VMHost = $_.Group[0].VMHost; ClusterConfig = $null; DiskGroups = @($_.Group) }
        })

        $workItems = @($osaWorkItems) + @($esaHosts.WorkItems)
        $hostResults = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $VCenterFqdn `
            -WorkItem $workItems -CommandName 'Get-VcfUpgradePrecheckVsanHostDiskResult' `
            -CommandParameters @{ Server = $VCenterFqdn; ClusterConfigs = $clusterConfigs } -MaxConcurrentHosts $maxHosts -ProgressUnit 'vSAN hosts')

        $rows = @(@($hostResults | ForEach-Object { $_.Rows }) | Sort-Object -Property Host, DiskGroup, Device)
        $diskDetailFailures = [Int](@($hostResults | ForEach-Object { $_.DiskDetailFailures }) | Measure-Object -Sum).Sum
        $storagePoolHostCount = [Int](@($hostResults | ForEach-Object { $_.StoragePoolHostCount }) | Measure-Object -Sum).Sum
        $unreadableCount = $inventory.UnassessedHostCount + $esaHosts.UnreadableClusterCount + [Int](@($hostResults | ForEach-Object { $_.UnreadableHostCount }) | Measure-Object -Sum).Sum
        $gaps = @($inventory.InventoryGaps + $esaHosts.InventoryGaps + @($hostResults | ForEach-Object { $_.InventoryGaps }) | Where-Object { $null -ne $_ })
        if ($hostResults.Count -ne $workItems.Count) { $unreadableCount += [Math]::Max(1, $workItems.Count - $hostResults.Count) }
        $onlyUnavailableHosts = $unreadableCount -gt 0 -and $gaps.Count -eq $unreadableCount -and
            @($gaps | Where-Object HostUnavailable -NE $true).Count -eq 0
        if ($diskGroups.Count -eq 0 -and $rows.Count -eq 0 -and $unreadableCount -eq 0 -and $diskDetailFailures -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No vSAN disk groups or ESA storage pools found on this vCenter.'; SkipReasonTag = 'no vSAN disk groups'; Rows = @() }
        }

        $verifiedFailures = @($rows | Where-Object { $_.Status -eq 'Fail' -and $_.Issue -ne 'DiskDetailsUnavailable' })
        $detail = ''
        if ($verifiedFailures.Count -gt 0 -or ($unreadableCount -eq 0 -and $diskDetailFailures -eq 0)) {
            $detail = Format-VcfUpgradePrecheckVsanDiskGroupCheckDetail -Rows $rows -DiskGroupCount $diskGroups.Count -StoragePoolHostCount $storagePoolHostCount
        }
        $messages = @($detail)
        if ($onlyUnavailableHosts) {
            $names = @($gaps.Target | Sort-Object -Unique) -join ', '
            $messages += "vSAN disk assessment is incomplete for $names. See ESX Host Connectivity, restore connectivity, and rerun this check."
        } elseif ($unreadableCount -gt 0) {
            if ($gaps.Count -lt $unreadableCount) {
                $gaps += [PSCustomObject]@{ Target = $VCenterFqdn; Inventory = 'vSAN disks'; Detail = 'Some inventory could not be verified. See the scan log for collection details.' }
            }
            $messages += 'vSAN disk assessment is incomplete. Review the affected inventory below, restore access, and rerun the check.'
        }
        if ($diskDetailFailures -gt 0) {
            $groupLabel = if ($diskDetailFailures -eq 1) { 'disk group' } else { 'disk groups' }
            $messages += "Disk health evidence is unavailable for $diskDetailFailures $groupLabel. Restore host and API access, then rerun the check. For disconnected hosts, see [KB 344682](https://knowledge.broadcom.com/external/article/344682)."
        }

        $status = 'Pass'
        if ('Fail' -in $rows.Status -or $diskDetailFailures -gt 0 -or ($unreadableCount -gt 0 -and -not $onlyUnavailableHosts)) { $status = 'Fail' }
        elseif ($onlyUnavailableHosts) { $status = 'Warning' }
        $hostDetails = @($rows | ForEach-Object { ConvertTo-VcfUpgradePrecheckVsanDiskHostDetail -Row $_ })
        return [PSCustomObject]@{ Status = $status; Detail = ($messages.Where({ $_ }) -join ' '); Rows = @($gaps | Sort-Object -Property Target, Inventory | Select-Object -Property Target, Inventory, Detail); HostDetails = $hostDetails; HostDetailsLabel = 'Disks' }
    }
}
