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
#region InteropDataContract

$Script:VcfUpgradePrecheckInteropDataContractCache = $null
$Script:VcfUpgradePrecheckInteropContractMaxProblems = 20
$Script:VcfUpgradePrecheckInteropContractVersionPattern = '^\d{4}\.\d{2}\.\d{2}-\d{6}$'
function Get-VcfUpgradePrecheckInteropDataContract {

    <#
        .SYNOPSIS
        Loads the interop data contract that describes the shape every interop dataset file must have.

        .DESCRIPTION
        Reads Data/InteropDataContract.json. The shipped contract is cached for the life of the process; a
        custom path is always read fresh so tests and build tooling can supply their own.

        .PARAMETER Path
        Optional path of a contract file. Defaults to the contract that ships with the module.

        .OUTPUTS
        [PSObject] the parsed contract, or $null when the file is missing or is not a valid contract.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [String]$Path
    )

    $useCache = [String]::IsNullOrWhiteSpace($Path)
    if ($useCache -and $Script:VcfUpgradePrecheckInteropDataContractCache) { return $Script:VcfUpgradePrecheckInteropDataContractCache }
    if ($useCache) {
        $Path = Join-Path -Path $PSScriptRoot -ChildPath (Join-Path -Path '..' -ChildPath (Join-Path -Path 'Data' -ChildPath 'InteropDataContract.json'))
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }

    try {
        $contract = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return $null
    }
    if ($contract.contractVersion -ne 1 -or -not $contract.datasets) { return $null }
    if ($useCache) { $Script:VcfUpgradePrecheckInteropDataContractCache = $contract }
    return $contract
}
function Test-VcfUpgradePrecheckInteropInteger {

    <#
        .SYNOPSIS
        Tests whether a parsed JSON value is a whole number.

        .DESCRIPTION
        ConvertFrom-Json returns whole numbers as Int32 or Int64 and fractions as Double, so a fraction or a
        numeric string is not accepted.

        .PARAMETER Value
        The parsed JSON value.

        .OUTPUTS
        [Boolean] $true for an Int32 or Int64.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $false)] $Value
    )

    return ($Value -is [Int32] -or $Value -is [Int64])
}
function Test-VcfUpgradePrecheckInteropReleaseEntry {

    <#
        .SYNOPSIS
        Returns the problems found in one release entry of an interop product matrix.

        .DESCRIPTION
        The compatibility verdict code casts status to an integer and treats only 1, 2 and 3 as meaningful, so
        any other status value is reported instead of being silently read as "could not confirm".

        .PARAMETER Release
        The parsed release entry.

        .PARAMETER Location
        Text that locates the entry in a problem message.

        .OUTPUTS
        [String[]] one message per problem; empty when the entry is valid.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Release,
        [Parameter(Mandatory = $true)] [String]$Location
    )

    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Release -isnot [PSCustomObject]) {
        $problems.Add("$Location is not an object.")
        return $problems.ToArray()
    }
    if ($Release.version -isnot [String] -or [String]::IsNullOrWhiteSpace($Release.version)) { $problems.Add("$Location has no version text.") }
    $idIsInteger = $Release.id -is [Int32] -or $Release.id -is [Int64]
    if (-not $idIsInteger) { $problems.Add("$Location has an id that is not a whole number.") }
    $gaIsInteger = $Release.gaDate -is [Int32] -or $Release.gaDate -is [Int64]
    if (-not $gaIsInteger -or $Release.gaDate -lt 0) { $problems.Add("$Location has a gaDate that is not a non-negative whole number.") }
    if ($null -ne $Release.status) {
        $statusIsInteger = $Release.status -is [Int32] -or $Release.status -is [Int64]
        if (-not $statusIsInteger -or $Release.status -lt 1 -or $Release.status -gt 3) {
            $problems.Add("$Location has a status of '$($Release.status)'; only null, 1, 2 and 3 are understood.")
        }
    }
    if ($null -ne $Release.footnotes -and $Release.footnotes -isnot [String]) { $problems.Add("$Location has footnotes that are not text.") }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropUpgradeProductEntry {

    <#
        .SYNOPSIS
        Returns the problems found in one upgrade-product row of an interop product matrix.

        .PARAMETER UpgradeProduct
        The parsed row.

        .PARAMETER Location
        Text that locates the row in a problem message.

        .OUTPUTS
        [String[]] one message per problem; empty when the row and all of its releases are valid.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $UpgradeProduct,
        [Parameter(Mandatory = $true)] [String]$Location
    )

    $problems = [System.Collections.Generic.List[String]]::new()
    if ($UpgradeProduct -isnot [PSCustomObject]) {
        $problems.Add("$Location is not an object.")
        return $problems.ToArray()
    }
    if ($UpgradeProduct.version -isnot [String] -or [String]::IsNullOrWhiteSpace($UpgradeProduct.version)) { $problems.Add("$Location has no version text.") }
    if (-not (Test-VcfUpgradePrecheckInteropInteger -Value $UpgradeProduct.id)) { $problems.Add("$Location has an id that is not a whole number.") }
    if (-not (Test-VcfUpgradePrecheckInteropInteger -Value $UpgradeProduct.gaDate)) { $problems.Add("$Location has a gaDate that is not a whole number.") }
    foreach ($flag in 'genGuided', 'techGuided') {
        if ($null -ne $UpgradeProduct.$flag -and $UpgradeProduct.$flag -isnot [Boolean]) { $problems.Add("$Location has a $flag value that is not true or false.") }
    }
    if ($UpgradeProduct.releases -isnot [System.Array]) {
        $problems.Add("$Location has no releases list.")
        return $problems.ToArray()
    }
    $releaseIndex = 0
    foreach ($release in $UpgradeProduct.releases) {
        $problems.AddRange([String[]]@(Test-VcfUpgradePrecheckInteropReleaseEntry -Release $release -Location "$Location release $releaseIndex"))
        $releaseIndex++
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropProductMatrix {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed product interop matrix file such as Esx.json.

        .PARAMETER Data
        The parsed file.

        .PARAMETER Rule
        The contract entry for the file: productId, minUpgradeProducts and uniqueUpgradeProductVersions.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data -isnot [PSCustomObject] -or $Data -is [Array]) { return [String[]]@('The file is not a JSON object.') }
    if ($Data.id -isnot [String] -or $Data.id -cne $Rule.productId) { $problems.Add("The product id is '$($Data.id)', expected '$($Rule.productId)'.") }
    if ($Data.name -isnot [String] -or [String]::IsNullOrWhiteSpace($Data.name)) { $problems.Add('The product name is missing.') }
    if ($Data.upgradeProducts -isnot [System.Array]) {
        $problems.Add('There is no upgradeProducts list.')
        return $problems.ToArray()
    }
    $rows = @($Data.upgradeProducts)
    if ($rows.Count -lt $Rule.minUpgradeProducts) { $problems.Add("upgradeProducts has $($rows.Count) rows; at least $($Rule.minUpgradeProducts) are required.") }
    $seenVersions = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $rowIndex = 0
    foreach ($row in $rows) {
        $problems.AddRange([String[]]@(Test-VcfUpgradePrecheckInteropUpgradeProductEntry -UpgradeProduct $row -Location "upgradeProducts[$rowIndex]"))
        if ($Rule.uniqueUpgradeProductVersions -and $row -is [PSCustomObject] -and $row.version -is [String] -and -not $seenVersions.Add($row.version)) {
            $problems.Add("upgradeProducts[$rowIndex] repeats the version '$($row.version)'.")
        }
        $rowIndex++
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropAliasMap {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed marketing-version alias file.

        .PARAMETER Data
        The parsed file: marketing name -> Version and ReleaseDate.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [PSCustomObject] -or $Data -is [Array]) { return [String[]]@('The file is not a JSON object.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    $entries = @($Data.PSObject.Properties)
    if ($entries.Count -lt $Rule.minEntries) { $problems.Add("The file has $($entries.Count) entries; at least $($Rule.minEntries) are required.") }
    $parsedDate = [DateTime]::MinValue
    foreach ($entry in $entries) {
        $value = $entry.Value
        if ($value -isnot [PSCustomObject]) {
            $problems.Add("'$($entry.Name)' is not an object.")
        } elseif ($value.Version -isnot [String] -or $value.Version -notmatch '^[0-9]+(\.[0-9]+){2,3}\z') {
            $problems.Add("'$($entry.Name)' has a Version that is not a dotted number.")
        } elseif ($null -ne $value.ReleaseDate -and $value.ReleaseDate -isnot [DateTime] -and ($value.ReleaseDate -isnot [String] -or -not [DateTime]::TryParseExact($value.ReleaseDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$parsedDate))) {
            $problems.Add("'$($entry.Name)' has a ReleaseDate that is neither empty nor yyyy-MM-dd.")
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropCpuSeriesList {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX CPU compatibility file.

        .PARAMETER Data
        The parsed file: an array of CPU series entries.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [Object[]]) { return [String[]]@('The file is not a JSON array.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data.Count -lt $Rule.minEntries) { $problems.Add("The file has $($Data.Count) entries; at least $($Rule.minEntries) are required.") }
    $index = 0
    foreach ($entry in $Data) {
        $index++
        if ($entry -isnot [PSCustomObject]) {
            $problems.Add("Entry $index is not an object.")
        } elseif ($entry.Series -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Series)) {
            $problems.Add("Entry $index has no Series name.")
        } elseif ($entry.Vendor -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Vendor)) {
            $problems.Add("'$($entry.Series)' has no Vendor.")
        } elseif ($entry.NumberPatterns -isnot [Object[]] -or $entry.NumberPatterns.Count -eq 0 -or @($entry.NumberPatterns | Where-Object { $_ -isnot [String] -or [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            $problems.Add("'$($entry.Series)' has NumberPatterns that are not a non-empty list of text.")
        } elseif ($entry.SupportedEsx -isnot [Object[]] -or $entry.SupportedEsx.Count -eq 0 -or @($entry.SupportedEsx | Where-Object { $_ -isnot [String] -or $_ -notmatch '^[0-9]+\.[0-9]+\z' }).Count -gt 0) {
            $problems.Add("'$($entry.Series)' has SupportedEsx that is not a non-empty list of major.minor versions.")
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropCpuDeprecationList {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX CPU deprecation file.

        .PARAMETER Data
        The parsed file: an array of CPU series deprecation entries.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [Object[]]) { return [String[]]@('The file is not a JSON array.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data.Count -lt $Rule.minEntries) { $problems.Add("The file has $($Data.Count) entries; at least $($Rule.minEntries) are required.") }
    $index = 0
    foreach ($entry in $Data) {
        $index++
        if ($entry -isnot [PSCustomObject]) {
            $problems.Add("Entry $index is not an object.")
        } elseif ($entry.Series -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Series)) {
            $problems.Add("Entry $index has no Series name.")
        } elseif ($entry.Vendor -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Vendor)) {
            $problems.Add("'$($entry.Series)' has no Vendor.")
        } elseif ($entry.Status -isnot [String] -or $entry.Status -cnotin @('Deprecated', 'Discontinued')) {
            $problems.Add("'$($entry.Series)' has a Status that is neither Deprecated nor Discontinued.")
        } elseif ($entry.NumberPatterns -isnot [Object[]] -or $entry.NumberPatterns.Count -eq 0 -or @($entry.NumberPatterns | Where-Object { $_ -isnot [String] -or [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            $problems.Add("'$($entry.Series)' has NumberPatterns that are not a non-empty list of text.")
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropEsxMemoryTierList {

    <#
        .SYNOPSIS
        Validates memory-tiering identities and every certification pair before installation.
        .DESCRIPTION
        Extends the IO contract with PCI identities, drive identity and qualification fields.
        .PARAMETER Data
        Parsed snapshot array.
        .PARAMETER Rule
        Dataset contract with its entry-count floor.
        .EXAMPLE
        Test-VcfUpgradePrecheckInteropEsxMemoryTierList -Data $entries -Rule $rule
        .OUTPUTS
        [String[]] validation problems.
        .NOTES
        Firmware and notes remain strings; vendor firmware ordering is not inferred.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    $baseProblems = @(Test-VcfUpgradePrecheckInteropEsxIoList -Data $Data -Rule $Rule)
    if ($baseProblems.Count -gt 0) { return $baseProblems }
    $problems = [System.Collections.Generic.List[String]]::new()
    $identityFields = @('Vid', 'Did', 'Svid', 'Ssid')
    $textFields = @('ProductId', 'Capacity', 'Restricted', 'RefreshSignature')
    foreach ($entry in $Data) {
        foreach ($field in $identityFields) {
            if ($entry.$field -isnot [String] -or $entry.$field -cnotmatch '^[0-9a-f]{4}\z') { $problems.Add("'$($entry.Uuid)' has invalid $field.") }
        }
        foreach ($field in $textFields) {
            if ($entry.$field -isnot [String]) { $problems.Add("'$($entry.Uuid)' has invalid $field.") }
        }
        foreach ($release in $entry.Releases.PSObject.Properties) {
            if ($release.Name -notmatch '^[0-9]+\.[0-9]+\z' -or $release.Value -isnot [Object[]] -or $release.Value.Count -eq 0) {
                $problems.Add("'$($entry.Uuid)' has invalid release rows.")
                continue
            }
            foreach ($row in $release.Value) {
                if ($row -isnot [PSCustomObject]) { $problems.Add("'$($entry.Uuid)' has a non-object certification row."); continue }
                foreach ($field in @('Driver', 'Version', 'MinimumFirmware', 'Notes', 'DriverType')) {
                    if ($row.$field -isnot [String]) { $problems.Add("'$($entry.Uuid)' has invalid row $field.") }
                }
                if ($row.Firmware -isnot [Object[]] -or @($row.Firmware | Where-Object { $_ -isnot [String] }).Count -gt 0) { $problems.Add("'$($entry.Uuid)' has invalid row Firmware.") }
            }
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropEsxIoList {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX IO device compatibility file.

        .PARAMETER Data
        The parsed file: an array of IO device entries.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [Object[]]) { return [String[]]@('The file is not a JSON array.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data.Count -lt $Rule.minEntries) { $problems.Add("The file has $($Data.Count) entries; at least $($Rule.minEntries) are required.") }
    $index = 0
    foreach ($entry in $Data) {
        $index++
        if ($entry -isnot [PSCustomObject]) {
            $problems.Add("Entry $index is not an object.")
        } elseif ($entry.Uuid -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Uuid)) {
            $problems.Add("Entry $index has no Uuid.")
        } elseif ($entry.Model -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Model)) {
            $problems.Add("'$($entry.Uuid)' has no Model.")
        } elseif ($entry.SupportedEsx -isnot [Object[]] -or $entry.SupportedEsx.Count -eq 0 -or $entry.SupportedEsx.Where({ $_ -isnot [String] -or $_ -notmatch '^[0-9]+\.[0-9]+\z' }, 'First').Count -gt 0) {
            $problems.Add("'$($entry.Uuid)' has SupportedEsx that is not a non-empty list of major.minor versions.")
        } elseif ($entry.Releases -isnot [PSCustomObject]) {
            $problems.Add("'$($entry.Uuid)' has Releases that is not an object.")
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropEsxServerList {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX server compatibility file.

        .PARAMETER Data
        The parsed file: an array of server model entries.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [Object[]]) { return [String[]]@('The file is not a JSON array.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data.Count -lt $Rule.minEntries) { $problems.Add("The file has $($Data.Count) entries; at least $($Rule.minEntries) are required.") }
    $index = 0
    foreach ($entry in $Data) {
        $index++
        if ($entry -isnot [PSCustomObject]) {
            $problems.Add("Entry $index is not an object.")
        } elseif ($entry.Uuid -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Uuid)) {
            $problems.Add("Entry $index has no Uuid.")
        } elseif ($entry.Vendor -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Vendor)) {
            $problems.Add("'$($entry.Uuid)' has no Vendor.")
        } elseif ($entry.Model -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Model)) {
            $problems.Add("'$($entry.Uuid)' has no Model.")
        } elseif ($entry.SupportedEsx -isnot [Object[]] -or $entry.SupportedEsx.Count -eq 0 -or $entry.SupportedEsx.Where({ $_ -isnot [String] -or $_ -notmatch '^[0-9]+\.[0-9]+\z' }, 'First').Count -gt 0) {
            $problems.Add("'$($entry.Uuid)' has SupportedEsx that is not a non-empty list of major.minor versions.")
        } elseif ($entry.CpuSeries -isnot [Object[]] -or $entry.CpuSeries.Where({ $_ -isnot [String] }, 'First').Count -gt 0) {
            $problems.Add("'$($entry.Uuid)' has CpuSeries that is not a list of text.")
        } elseif ($entry.Bios -isnot [Object[]] -or $entry.Bios.Where({ $_ -isnot [String] }, 'First').Count -gt 0) {
            $problems.Add("'$($entry.Uuid)' has Bios that is not a list of text.")
        }
        $biosByRelease = if ($null -ne $entry) { $entry.PSObject.Properties['BiosByRelease'] }
        if ($biosByRelease) {
            if ($biosByRelease.Value -isnot [PSCustomObject]) {
                $problems.Add("'$($entry.Uuid)' has BiosByRelease that is not an object.")
            } else {
                foreach ($listing in $biosByRelease.Value.PSObject.Properties) {
                    if ($listing.Name -notmatch '^[0-9]+\.[0-9]+(?: U[1-9][0-9]*)?\z' -or
                        $listing.Value -isnot [Object[]] -or $listing.Value.Where({ $_ -isnot [String] -or [String]::IsNullOrWhiteSpace($_) }, 'First').Count -gt 0) {
                        $problems.Add("'$($entry.Uuid)' has an invalid BiosByRelease listing for '$($listing.Name)'.")
                        break
                    }
                }
            }
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropVendorAliasMap {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX vendor alias file.

        .PARAMETER Data
        The parsed file: normalized host-reported vendor -> Compatibility Guide partner name.

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [PSCustomObject] -or $Data -is [Array]) { return [String[]]@('The file is not a JSON object.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    $entries = @($Data.PSObject.Properties)
    if ($entries.Count -lt $Rule.minEntries) { $problems.Add("The file has $($entries.Count) entries; at least $($Rule.minEntries) are required.") }
    foreach ($entry in $entries) {
        if ($entry.Value -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Value)) {
            $problems.Add("'$($entry.Name)' does not map to a partner name.")
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropSnapshotDate {

    <#
        .SYNOPSIS
        Returns the problems found in one parsed ESX hardware snapshot date file.

        .PARAMETER Data
        The parsed file: snapshot file name -> retrieval date (yyyy-MM-dd).

        .PARAMETER Rule
        The contract entry for the file: minEntries.

        .OUTPUTS
        [String[]] one message per problem, capped at the contract problem limit.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [PSCustomObject] -or $Data -is [Array]) { return [String[]]@('The file is not a JSON object.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    $entries = @($Data.PSObject.Properties)
    if ($entries.Count -lt $Rule.minEntries) { $problems.Add("The file has $($entries.Count) entries; at least $($Rule.minEntries) are required.") }
    $parsedDate = [DateTime]::MinValue
    foreach ($entry in $entries) {
        $isDate = $entry.Value -is [String] -and [DateTime]::TryParseExact($entry.Value, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$parsedDate)
        if (-not $isDate) { $problems.Add("'$($entry.Name)' is not a yyyy-MM-dd date.") }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropLifecycleSource {

    <#
        .SYNOPSIS
        Validates the provenance of one lifecycle record.
        .DESCRIPTION
        Requires an attachment matching the lifecycle status and a traceable worksheet location.
        .PARAMETER Source
        Parsed provenance object.
        .PARAMETER Status
        Lifecycle status used to select the documented attachment.
        .EXAMPLE
        Test-VcfUpgradePrecheckInteropLifecycleSource -Source $entry.Source -Status $entry.Status
        .OUTPUTS
        [String[]] validation problems.
        .NOTES
        Attachment IDs may change when Broadcom replaces a workbook.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Source,
        [Parameter(Mandatory = $false)] $Status
    )

    if ($Source -isnot [PSCustomObject]) { return [String[]]@('Lifecycle entry has invalid Source.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    $attachments = @{ Restricted = 'ESX_9.0-Restricted_Devices.xlsx'; EndOfLife = 'ESX_9.0_End_of_Life_Devices.xlsx' }
    if ($Source.ArticleUrl -isnot [String] -or $Source.ArticleUrl -cne 'https://knowledge.broadcom.com/external/article/391170/deprecated-devices-in-esxi-90-and-implic.html') { $problems.Add('Lifecycle Source has invalid ArticleUrl.') }
    if ($Status -isnot [String] -or -not $attachments.ContainsKey($Status) -or $Source.Attachment -isnot [String] -or $Source.Attachment -cne $attachments[$Status]) { $problems.Add('Lifecycle Source has invalid Attachment.') }
    $patterns = @{ AttachmentId = '^[0-9]+\z'; Sha256 = '^[0-9a-f]{64}\z' }
    foreach ($field in $patterns.Keys) {
        if ($Source.$field -isnot [String] -or $Source.$field -cnotmatch $patterns[$field]) { $problems.Add("Lifecycle Source has invalid $field.") }
    }
    $isRow = ($Source.Row -is [Int] -or $Source.Row -is [Int64]) -and $Source.Row -ge 1
    if ($Source.Sheet -isnot [String] -or [String]::IsNullOrWhiteSpace($Source.Sheet) -or $Source.Note -isnot [String] -or -not $isRow) { $problems.Add('Lifecycle Source has invalid Sheet, Row or Note.') }
    $parsedDate = [DateTime]::MinValue
    if ($Source.RetrievedDate -isnot [String] -or -not [DateTime]::TryParseExact($Source.RetrievedDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$parsedDate)) { $problems.Add('Lifecycle Source has invalid RetrievedDate.') }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropEsxIoLifecycleList {

    <#
        .SYNOPSIS
        Validates release-scoped device and driver lifecycle evidence.
        .DESCRIPTION
        Keeps PCI device identities distinct from explicitly removed or disabled driver rules.
        .PARAMETER Data
        Parsed lifecycle array.
        .PARAMETER Rule
        Contract entry with total and per-status floors.
        .EXAMPLE
        Test-VcfUpgradePrecheckInteropEsxIoLifecycleList -Data $entries -Rule $rule
        .OUTPUTS
        [String[]] validation problems.
        .NOTES
        ESX 9.0 evidence is not extended to later release families.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [Object[]]) { return [String[]]@('The file is not a JSON array.') }
    $problems = [System.Collections.Generic.List[String]]::new()
    if ($Data.Count -lt $Rule.minEntries) { $problems.Add("The file has $($Data.Count) entries; at least $($Rule.minEntries) are required.") }
    $counts = @{ Restricted = 0; EndOfLife = 0 }
    $seen = [System.Collections.Generic.HashSet[ValueTuple[String, String, Int64, String]]]::new()
    $textFields = @('Driver', 'Scope', 'Status', 'DriverDisposition', 'Vendor', 'Model', 'DeviceType', 'ProductId', 'Vid', 'Did', 'Svid', 'Ssid')
    $dispositions = @('Restricted', 'Removed', 'Disabled', 'DeviceNotClaimed', 'StillClaimsDevice', 'Unspecified')
    $identityFields = @('Vid', 'Did', 'Svid', 'Ssid')
    $statuses = @('Restricted', 'EndOfLife')
    $driverDispositions = @('Removed', 'Disabled')
    $scopes = @('Device', 'Driver')
    foreach ($entry in $Data) {
        if ($entry -isnot [PSCustomObject]) {
            $problems.Add('Lifecycle entry is not an object.')
        } else {
            if ($entry.Status -isnot [String] -or $entry.Status -cnotin $statuses) { $problems.Add('Lifecycle entry has invalid Status.') } else { $counts[$entry.Status]++ }
            foreach ($field in $textFields) {
                if ($entry.$field -isnot [String]) { $problems.Add("Lifecycle entry has invalid $field.") }
            }
            if ($entry.AffectedEsx -isnot [Object[]] -or $entry.AffectedEsx.Count -ne 1 -or $entry.AffectedEsx[0] -isnot [String] -or $entry.AffectedEsx[0] -cne '9.0') { $problems.Add('Lifecycle entry has invalid AffectedEsx; only documented ESX 9.0 scope is allowed.') }
            if ($entry.Driver -isnot [String] -or $entry.Driver -cnotmatch '^[a-z][a-z0-9_]*\z') { $problems.Add('Lifecycle entry has invalid Driver.') }
            $disposition = $entry.DriverDisposition
            if ($disposition -cnotin $dispositions -or (($entry.Status -ceq 'Restricted') -ne ($disposition -ceq 'Restricted'))) { $problems.Add('Lifecycle entry has invalid DriverDisposition.') }
            $complete = $true
            $empty = $true
            foreach ($field in $identityFields) {
                $value = $entry.$field
                if ($value -isnot [String] -or $value -cnotmatch '^[0-9a-f]{4}\z') { $complete = $false }
                if ($value -cne '') { $empty = $false }
            }
            if (-not $complete -and -not ($empty -and $disposition -cin $driverDispositions)) { $problems.Add('Lifecycle entry has invalid PCI identity.') }
            if ($entry.Scope -cnotin $scopes -or ($entry.Scope -ceq 'Driver' -and (-not $empty -or $disposition -cnotin $driverDispositions))) { $problems.Add('Lifecycle entry has invalid Scope.') }
            if ($entry.Scope -ceq 'Device' -and ($entry.Vendor -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Vendor) -or ([String]::IsNullOrWhiteSpace([String]$entry.Model) -and -not $complete))) { $problems.Add('Lifecycle device has no Vendor or Model.') }
            foreach ($problem in @(Test-VcfUpgradePrecheckInteropLifecycleSource -Source $entry.Source -Status $entry.Status)) { $problems.Add($problem) }
            $source = $entry.Source
            if ($source -is [PSCustomObject] -and $source.Attachment -is [String] -and $source.Sheet -is [String] -and ($source.Row -is [Int] -or $source.Row -is [Int64]) -and $entry.Scope -is [String]) {
                $key = [ValueTuple[String, String, Int64, String]]::new($source.Attachment, $source.Sheet, $source.Row, $entry.Scope)
                if (-not $seen.Add($key)) { $problems.Add('Lifecycle entry has duplicate source location.') }
            }
        }
        if ($problems.Count -ge $Script:VcfUpgradePrecheckInteropContractMaxProblems) { break }
    }
    foreach ($status in $Rule.minStatusEntries.PSObject.Properties) {
        if ($counts[$status.Name] -lt $status.Value) { $problems.Add("Lifecycle $($status.Name) has fewer than $($status.Value) entries.") }
    }
    return $problems.ToArray()
}
function Test-VcfUpgradePrecheckInteropVmwareToolsMatrix {

    <#
        .SYNOPSIS
        Checks VMware Tools compatibility verdicts for each target product and release.

        .DESCRIPTION
        Requires distinct release IDs, sufficient coverage for both target products, and published matrix status codes.

        .PARAMETER Data
        Parsed VMware Tools compatibility JSON.

        .PARAMETER Rule
        Coverage floors from the interop data contract.

        .EXAMPLE
        Test-VcfUpgradePrecheckInteropVmwareToolsMatrix -Data $data -Rule $rule

        .OUTPUTS
        [String[]] The first validation problem, if any.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] $Data,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    if ($Data -isnot [PSCustomObject] -or -not (Test-VcfUpgradePrecheckInteropInteger -Value $Data.toolsProductId) -or
        $Data.toolsProductId -ne 139 -or $Data.targets -isnot [PSCustomObject]) {
        return [String[]]@('Expected a VMware Tools matrix with toolsProductId 139 and a targets object.')
    }
    foreach ($target in $Rule.minTargetReleases.PSObject.Properties) {
        $releases = $Data.targets.PSObject.Properties[$target.Name].Value
        if ($releases -isnot [Array] -or $releases.Count -lt $target.Value) {
            return [String[]]@("$($target.Name) must contain at least $($target.Value) target releases.")
        }
        $targetIds = [System.Collections.Generic.HashSet[Int64]]::new()
        foreach ($release in $releases) {
            if ($release -isnot [PSCustomObject] -or -not (Test-VcfUpgradePrecheckInteropInteger -Value $release.id) -or
                $release.id -le 0 -or -not $targetIds.Add($release.id) -or $release.version -isnot [String] -or
                [String]::IsNullOrWhiteSpace($release.version)) {
                return [String[]]@("$($target.Name) contains an invalid or duplicate target release.")
            }
            if ($release.tools -isnot [Array] -or $release.tools.Count -lt $Rule.minToolsReleases) {
                return [String[]]@("$($target.Name) release $($release.id) must contain at least $($Rule.minToolsReleases) Tools releases.")
            }
            $toolsIds = [System.Collections.Generic.HashSet[Int64]]::new()
            foreach ($toolsRelease in $release.tools) {
                if ($toolsRelease -isnot [PSCustomObject] -or ($toolsRelease.id -isnot [Int32] -and $toolsRelease.id -isnot [Int64]) -or
                    $toolsRelease.id -le 0 -or -not $toolsIds.Add($toolsRelease.id) -or $toolsRelease.version -isnot [String] -or
                    [String]::IsNullOrWhiteSpace($toolsRelease.version) -or
                    ($toolsRelease.status -isnot [Int32] -and $toolsRelease.status -isnot [Int64]) -or
                    $toolsRelease.status -lt 1 -or $toolsRelease.status -gt 4 -or
                    -not $toolsRelease.PSObject.Properties['footnotes'] -or
                    ($null -ne $toolsRelease.footnotes -and $toolsRelease.footnotes -isnot [String])) {
                    return [String[]]@("$($target.Name) release $($release.id) contains an invalid or duplicate Tools release.")
                }
            }
        }
    }
    return [String[]]@()
}
function Test-VcfUpgradePrecheckInteropDatasetContent {

    <#
        .SYNOPSIS
        Checks the text of one interop dataset file against the interop data contract.

        .DESCRIPTION
        Parses the text and applies the rule the contract lists for that file. A file the contract does not
        list is reported, so a bundle cannot carry data this version of the app does not understand.

        .PARAMETER Text
        The raw file content.

        .PARAMETER Dataset
        Dataset directory name, for example 'Interoperability'.

        .PARAMETER FileName
        File name inside the dataset directory, for example 'Esx.json'.

        .PARAMETER Contract
        The parsed contract from Get-VcfUpgradePrecheckInteropDataContract.

        .OUTPUTS
        [String[]] one message per problem; empty when the file is acceptable.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Contract,
        [Parameter(Mandatory = $true)] [String]$Dataset,
        [Parameter(Mandatory = $true)] [String]$FileName,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    $datasetRules = $Contract.datasets.$Dataset
    $rule = if ($datasetRules) { $datasetRules.$FileName } else { $null }
    if (-not $rule) { return [String[]]@("$Dataset/$FileName is not described by the interop data contract.") }
    try {
        $data = $Text | ConvertFrom-Json -NoEnumerate -ErrorAction Stop
    } catch {
        return [String[]]@("$Dataset/$FileName is not valid JSON.")
    }

    $found = switch ($rule.kind) {
        'productMatrix' { Test-VcfUpgradePrecheckInteropProductMatrix -Data $data -Rule $rule }
        'vmwareToolsMatrix' { Test-VcfUpgradePrecheckInteropVmwareToolsMatrix -Data $data -Rule $rule }
        'aliasMap' { Test-VcfUpgradePrecheckInteropAliasMap -Data $data -Rule $rule }
        'cpuDeprecationList' { Test-VcfUpgradePrecheckInteropCpuDeprecationList -Data $data -Rule $rule }
        'cpuSeriesList' { Test-VcfUpgradePrecheckInteropCpuSeriesList -Data $data -Rule $rule }
        'esxMemoryTierList' { Test-VcfUpgradePrecheckInteropEsxMemoryTierList -Data $data -Rule $rule }
        'esxIoList' { Test-VcfUpgradePrecheckInteropEsxIoList -Data $data -Rule $rule }
        'esxIoLifecycleList' { Test-VcfUpgradePrecheckInteropEsxIoLifecycleList -Data $data -Rule $rule }
        'esxServerList' { Test-VcfUpgradePrecheckInteropEsxServerList -Data $data -Rule $rule }
        'snapshotDates' { Test-VcfUpgradePrecheckInteropSnapshotDate -Data $data -Rule $rule }
        'vendorAliasMap' { Test-VcfUpgradePrecheckInteropVendorAliasMap -Data $data -Rule $rule }
        'versionMarker' {
            if ($Script:VcfUpgradePrecheckInteropContractVersionPattern -and $data -is [PSCustomObject] -and $data.version -is [String] -and $data.version -match $Script:VcfUpgradePrecheckInteropContractVersionPattern) { @() } else { @('The version marker is not yyyy.MM.dd-HHmmss.') }
        }
        default { @("The contract kind '$($rule.kind)' is not supported.") }
    }
    return [String[]]@($found | ForEach-Object { "${Dataset}/${FileName}: $_" })
}
function Test-VcfUpgradePrecheckInteropBundleContent {

    <#
        .SYNOPSIS
        Checks a whole set of interop dataset files against the interop data contract.

        .DESCRIPTION
        Checks that required files are present and that every supplied file is listed in the contract and valid.
        Optional files allow readers to keep accepting prior bundles.

        .PARAMETER FileText
        Hashtable of 'datasets/<Dataset>/<File>' -> raw file content.

        .PARAMETER Contract
        The parsed contract from Get-VcfUpgradePrecheckInteropDataContract.

        .OUTPUTS
        [String[]] one message per problem; empty when the set is acceptable.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Contract,
        [Parameter(Mandatory = $true)] [Hashtable]$FileText
    )

    $problems = [System.Collections.Generic.List[String]]::new()
    $expectedPaths = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($dataset in $Contract.datasets.PSObject.Properties) {
        foreach ($file in $dataset.Value.PSObject.Properties) {
            $path = "datasets/$($dataset.Name)/$($file.Name)"
            [Void]$expectedPaths.Add($path)
            if (-not $FileText.ContainsKey($path)) {
                if ($file.Value.optional -ne $true) { $problems.Add("$path is required by the contract but is not in the bundle.") }
                continue
            }
            $problems.AddRange([String[]]@(Test-VcfUpgradePrecheckInteropDatasetContent -Text $FileText[$path] -Dataset $dataset.Name -FileName $file.Name -Contract $Contract))
        }
    }
    foreach ($path in $FileText.Keys) {
        if (-not $expectedPaths.Contains($path)) { $problems.Add("$path is not described by the interop data contract.") }
    }
    return $problems.ToArray()
}

#endregion
