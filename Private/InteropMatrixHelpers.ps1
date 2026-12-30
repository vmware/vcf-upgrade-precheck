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
#region InteropMatrixHelpers

$Script:VcfUpgradePrecheckInteropMatrixProductIds = @{
    'SDDC_MANAGER' = 851; 'VCENTER' = 2; 'ESX' = 1; 'NSX' = 912
    'VRA' = 114; 'VROPS' = 116; 'VRNI' = 285; 'VRO' = 13; 'VRSLCM' = 337; 'VRLI' = 88; 'VIDB' = 1956
    'SUPERVISOR' = 1378
}
$Script:VcfUpgradePrecheckMarketingVersionAliasCache = @{}
$Script:VcfUpgradePrecheckInteropBundleVersionPattern = '^\d{4}\.\d{2}\.\d{2}-\d{6}$'
$Script:VcfUpgradePrecheckSupportedInteropBundleSchemaVersion = 1
$Script:VcfUpgradePrecheckInstalledInteropContentCache = @{}
function Get-VcfUpgradePrecheckShippedInteropVersion {

    <#
        .SYNOPSIS
        Reads the version of the interop data that ships with the module.

        .DESCRIPTION
        Reads Data/Interoperability/BundleVersion.json, which Update-VcfInteropMatrixData.ps1 rewrites
        whenever the shipped snapshots change. A downloaded bundle is used only when its version is newer
        than this one, so a module upgrade is never shadowed by an older downloaded bundle.

        .OUTPUTS
        [String] the version in yyyy.MM.dd-HHmmss form, or $null when the marker is missing or invalid.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $markerPath = Join-Path -Path $PSScriptRoot -ChildPath (Join-Path -Path '..' -ChildPath (Join-Path -Path 'Data' -ChildPath (Join-Path -Path 'Interoperability' -ChildPath 'BundleVersion.json')))
    if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) { return $null }

    try {
        $marker = Get-Content -LiteralPath $markerPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not parse the shipped interop data version marker `"$markerPath`": $($_.Exception.Message)"
        return $null
    }
    if ($marker.version -is [String] -and $marker.version -match $Script:VcfUpgradePrecheckInteropBundleVersionPattern) { return $marker.version }
    return $null
}
function Get-VcfUpgradePrecheckInstalledInteropManifest {

    <#
        .SYNOPSIS
        Returns the manifest of the downloaded interop bundle when it is allowed to override the shipped data.

        .DESCRIPTION
        Reads Config/InteropData/current/manifest.json under $env:VcfUpgradePrecheckBaseDirectory. The bundle is
        returned only when its version is well formed and strictly newer than the shipped data, its
        schemaVersion is supported, and its minAppVersion does not exceed the running module version.
        Any failure returns $null so callers fall back to the shipped data.

        .OUTPUTS
        [PSObject] the bundle manifest, or $null when the shipped data must be used.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) { return $null }
    $currentDirectory = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath (Join-Path -Path 'Config' -ChildPath (Join-Path -Path 'InteropData' -ChildPath 'current'))
    $manifestPath = Join-Path -Path $currentDirectory -ChildPath 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return $null }

    try {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $minAppVersion = [Version]::Parse([String]$manifest.minAppVersion)
        $moduleVersion = $MyInvocation.MyCommand.Module.Version
    } catch {
        Write-LogMessage -Type WARNING -Message "Ignoring the downloaded interop data: its manifest could not be read: $($_.Exception.Message)"
        return $null
    }

    $problem = $null
    if ($manifest.version -isnot [String] -or $manifest.version -notmatch $Script:VcfUpgradePrecheckInteropBundleVersionPattern) {
        $problem = 'its version is not valid'
    } elseif (($manifest.schemaVersion -isnot [Int32] -and $manifest.schemaVersion -isnot [Int64]) -or $manifest.schemaVersion -gt $Script:VcfUpgradePrecheckSupportedInteropBundleSchemaVersion) {
        $problem = 'its schemaVersion is not supported by this VCF Upgrade PreCheck version'
    } elseif ($moduleVersion -and $minAppVersion -gt $moduleVersion) {
        $problem = "it requires VCF Upgrade PreCheck $minAppVersion or later"
    } else {
        $paths = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($entry in $manifest.files) {
            $path = [String]$entry.path
            if ([String]::IsNullOrWhiteSpace($path) -or -not $paths.Add($path)) {
                $problem = 'its manifest contains a missing or duplicate dataset path'
                break
            }
        }
    }
    if (-not $problem) {
        $shippedVersion = Get-VcfUpgradePrecheckShippedInteropVersion
        if ($shippedVersion -and [String]::CompareOrdinal($manifest.version, $shippedVersion) -le 0) { return $null }
        if (-not (Test-VcfUpgradePrecheckInstalledInteropContent -Manifest $manifest -ManifestPath $manifestPath)) { return $null }
    }
    if ($problem) {
        Write-LogMessage -Type WARNING -Message "Ignoring the downloaded interop data: $problem."
        return $null
    }
    return $manifest
}
function Test-VcfUpgradePrecheckInstalledInteropContent {

    <#
        .SYNOPSIS
        Confirms the downloaded interop bundle satisfies the local interop data contract.

        .DESCRIPTION
        Reads manifest-listed files recognized by the local contract and validates them with Test-VcfUpgradePrecheckInteropBundleContent.
        The result is cached per bundle version and manifest timestamp, so the files are parsed once rather than
        on every lookup. A bundle that fails is ignored in full and the shipped data is used instead.

        .PARAMETER Manifest
        The parsed manifest of the downloaded bundle.

        .PARAMETER ManifestPath
        Path of manifest.json; the dataset files are read relative to its directory.

        .OUTPUTS
        [Bool] $true when the bundle content is well formed.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Manifest,
        [Parameter(Mandatory = $true)] [String]$ManifestPath
    )

    $cacheKey = "$ManifestPath|$($Manifest.version)|$((Get-Item -LiteralPath $ManifestPath).LastWriteTimeUtc.Ticks)"
    if ($Script:VcfUpgradePrecheckInstalledInteropContentCache.ContainsKey($cacheKey)) { return $Script:VcfUpgradePrecheckInstalledInteropContentCache[$cacheKey] }

    $contract = Get-VcfUpgradePrecheckInteropDataContract
    $problems = @()
    if (-not $contract) {
        $problems = @('the interop data contract is not available')
    } else {
        $bundleDirectory = Split-Path -Path $ManifestPath -Parent
        $listedPaths = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($entry in @($Manifest.files)) { [Void]$listedPaths.Add([String]$entry.path) }

        $fileText = @{}
        foreach ($dataset in $contract.datasets.PSObject.Properties) {
            foreach ($file in $dataset.Value.PSObject.Properties) {
                $path = "datasets/$($dataset.Name)/$($file.Name)"
                if (-not $listedPaths.Contains($path)) { continue }
                $filePath = Join-Path -Path $bundleDirectory -ChildPath $path
                if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { continue }
                $fileText[$path] = Get-Content -LiteralPath $filePath -Raw -ErrorAction SilentlyContinue
            }
        }
        $problems = @(Test-VcfUpgradePrecheckInteropBundleContent -FileText $fileText -Contract $contract)
    }

    $isValid = $problems.Count -eq 0
    $Script:VcfUpgradePrecheckInstalledInteropContentCache[$cacheKey] = $isValid
    if (-not $isValid) {
        $shown = ($problems | Select-Object -First 3) -join ' '
        Write-LogMessage -Type WARNING -Message "Ignoring the downloaded interop data: it is not well formed ($($problems.Count) problem(s)). $shown Using the shipped data."
    }
    return $isValid
}
function Resolve-VcfUpgradePrecheckInteropDataPath {

    <#
        .SYNOPSIS
        Returns the path of one interop dataset file, preferring a verified downloaded bundle over the shipped copy.

        .DESCRIPTION
        The downloaded copy is used only when Get-VcfUpgradePrecheckInstalledInteropManifest accepts the bundle and the
        file is listed in its manifest with a matching size and SHA-256. Every other case returns the shipped
        file, so a missing, stale, corrupt or tampered download can never change a verdict.

        .PARAMETER Dataset
        Dataset directory name, for example 'Interoperability' or 'MarketingVersionAliases'.

        .PARAMETER FileName
        File name inside the dataset directory, for example 'Esx.json'.

        .OUTPUTS
        [String] path of the file to read. It is the shipped path even when that file does not exist.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]+$')] [String]$Dataset,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.json$')] [String]$FileName
    )

    $shippedPath = Join-Path -Path $PSScriptRoot -ChildPath (Join-Path -Path '..' -ChildPath (Join-Path -Path 'Data' -ChildPath (Join-Path -Path $Dataset -ChildPath $FileName)))
    $manifest = Get-VcfUpgradePrecheckInstalledInteropManifest
    if (-not $manifest) { return $shippedPath }

    $entryName = "datasets/$Dataset/$FileName"
    $entries = @($manifest.files | Where-Object { $_.path -ceq $entryName })
    if ($entries.Count -ne 1) { return $shippedPath }
    $entry = $entries[0]

    $contract = Get-VcfUpgradePrecheckInteropDataContract
    if (-not $contract) { return $shippedPath }
    $datasetRule = $contract.datasets.PSObject.Properties[$Dataset]
    if (-not $datasetRule -or $datasetRule.Name -cne $Dataset) { return $shippedPath }
    $fileRule = $datasetRule.Value.PSObject.Properties[$FileName]
    if (-not $fileRule -or $fileRule.Name -cne $FileName) { return $shippedPath }

    $installedPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath (Join-Path -Path 'Config' -ChildPath (Join-Path -Path 'InteropData' -ChildPath (Join-Path -Path 'current' -ChildPath (Join-Path -Path 'datasets' -ChildPath (Join-Path -Path $Dataset -ChildPath $FileName)))))
    if (-not (Test-Path -LiteralPath $installedPath -PathType Leaf)) { return $shippedPath }

    $hashMatches = (Get-Item -LiteralPath $installedPath).Length -eq $entry.size -and
        (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash -ieq [String]$entry.sha256
    if (-not $hashMatches) {
        Write-LogMessage -Type WARNING -Message "Ignoring the downloaded interop data file `"$entryName`": it does not match its manifest. Using the shipped copy."
        return $shippedPath
    }
    return $installedPath
}
function Get-VcfUpgradePrecheckInteropDataSnapshot {

    <#
        .SYNOPSIS
        Reads one verified interoperability dataset while its bundle is stable.

        .DESCRIPTION
        Holds the same workspace lock used to replace the current bundle through
        selection, hash verification, and the content read.

        .PARAMETER Dataset
        Interoperability dataset directory name.

        .PARAMETER FileName
        JSON file name inside the dataset.

        .OUTPUTS
        [PSCustomObject] with the source path and its raw JSON text, or null text for a missing file.

        .EXAMPLE
        Get-VcfUpgradePrecheckInteropDataSnapshot -Dataset Interoperability -FileName 'SddcManager.json'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]+$')] [String]$Dataset,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.json$')] [String]$FileName
    )

    $read = {
        $path = Resolve-VcfUpgradePrecheckInteropDataPath -Dataset $Dataset -FileName $FileName
        $content = $null
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $content = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
        }
        [PSCustomObject]@{ Path = $path; Content = $content }
    }
    $baseDirectory = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
    if ($baseDirectory -and [IO.Directory]::Exists($baseDirectory)) {
        $root = Join-Path -Path $baseDirectory -ChildPath 'Config/InteropData'
        Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path (Join-Path -Path $root -ChildPath 'current') -Action $read
        return
    }
    & $read
}
function Get-VcfUpgradePrecheckMarketingVersionAliasMap {

    <#
        .SYNOPSIS
        Loads and caches one component's marketing-version alias data
        (Data/MarketingVersionAliases/EsxMarketingVersionAliases.json / Data/MarketingVersionAliases/VcenterMarketingVersionAliases.json).

        .PARAMETER Component
        'ESX' or 'VCENTER'.

        .OUTPUTS
        [Hashtable] marketing name -> @{ Version; ReleaseDate }, or an empty hashtable if the
        file is missing or fails to parse.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('ESX', 'VCENTER')] [String]$Component
    )

    if (-not $Script:VcfUpgradePrecheckMarketingVersionAliasCache.ContainsKey($Component)) {
        $fileName = if ($Component -eq 'ESX') { 'EsxMarketingVersionAliases.json' } else { 'VcenterMarketingVersionAliases.json' }
        $map = @{}
        try {
            $snapshot = Get-VcfUpgradePrecheckInteropDataSnapshot -Dataset 'MarketingVersionAliases' -FileName $fileName
            if ($null -ne $snapshot.Content) {
                $map = $snapshot.Content | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse marketing version alias file `"$fileName`": $($_.Exception.Message)"
        }
        $Script:VcfUpgradePrecheckMarketingVersionAliasCache[$Component] = $map
    }

    return $Script:VcfUpgradePrecheckMarketingVersionAliasCache[$Component]
}
function Resolve-VcfUpgradePrecheckMarketingVersionAliasKeyFromBuild {

    <#
        .SYNOPSIS
        Resolves a live component's raw installed version string to its Broadcom Interop Matrix
        marketing release name (e.g. "8.0U3k"), so that name can be used as the Interop Matrix row
        key for a real compatibility-verdict lookup
        (Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict).

        .DESCRIPTION
        A live vCenter/ESX self-reports a raw build number (e.g. "8.0.3.00600-24853646"), never a
        marketing name - matches by extracting the trailing digit run (the real public build
        number, same extraction Test-VcfUpgradePrecheckBomVersionMatch relies on for the same
        reason: separators before the build number are inconsistent, e.g. a period instead of a
        hyphen on some components) and searching the shipped alias data
        (Get-VcfUpgradePrecheckMarketingVersionAliasMap's backing file) for the marketing entry whose
        canonical version ends in that same build number.

        .PARAMETER Component
        'ESX' or 'VCENTER'.

        .PARAMETER RawVersion
        The raw version string as reported live by the component.

        .OUTPUTS
        [String] the matching marketing name (e.g. "8.0U3k"), or $null if RawVersion has no
        trailing digit run, or no alias entry's build number matches it.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('ESX', 'VCENTER')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RawVersion
    )

    $build = [Regex]::Match($RawVersion, '(\d+)$').Value
    if ([String]::IsNullOrEmpty($build)) { return $null }

    foreach ($kvp in (Get-VcfUpgradePrecheckMarketingVersionAliasMap -Component $Component).GetEnumerator()) {
        $entryBuild = [Regex]::Match([String]$kvp.Value.Version, '(\d+)$').Value
        if ($entryBuild -and $entryBuild -eq $build) {
            return $kvp.Key
        }
    }
    return $null
}

$Script:VcfUpgradePrecheckInteropMatrixDataFileNames = @{
    851 = 'SddcManager'; 1 = 'Esx'; 2 = 'Vcenter'; 912 = 'Nsx'
    114 = 'Vra'; 116 = 'Vrops'; 285 = 'Vrni'; 13 = 'Vro'; 337 = 'Vrslcm'; 88 = 'Vrli'; 1956 = 'Vidb'
    1378 = 'Supervisor'
}
$Script:VcfUpgradePrecheckInteropMatrixDataCache = @{}
function Invoke-VcfUpgradePrecheckInteropMatrixUpgrade {

    <#
        .SYNOPSIS
        Loads one product's shipped Interop Matrix upgrade-path snapshot.

        .DESCRIPTION
        Reads <ProductName>.json from a verified downloaded bundle when one is newer than the shipped
        data, otherwise Data/Interoperability/<ProductName>.json - a snapshot of the same public JSON
        endpoint the https://interopmatrix.broadcom.com "Download CSV" button reads from
        (POST /external/upgrades), captured at release-prep time by
        InternalTools/Update-VcfInteropMatrixData.ps1 and shipped with the product. That live endpoint
        requires a static x-auth-key header embedded in the site's own public JavaScript bundle -
        not a secret, but a value Broadcom could rotate or remove without notice, so calling it
        live from every precheck run would make a shipped product silently depend on it. Reading
        a shipped snapshot instead means a key rotation only ever affects the next scheduled
        regeneration, never a customer's live run.

        Returns only same-product upgrade-path data (which versions of this one product exist,
        and which can upgrade directly from which) - it does not expose cross-product
        compatibility (e.g. "is vCenter version A compatible with NSX version B"); no such public
        endpoint exists on this API (interoptype values other than 'upgrade' and 'database'
        return HTTP 400, and every release's 'components' field is consistently empty).

        .PARAMETER ProductId
        The interop matrix product ID, e.g. 851 (SDDC Manager), 1 (ESX), 2 (vCenter Server),
        912 (VMware NSX).

        .OUTPUTS
        [PSObject] the shipped snapshot (.name, .upgradeProducts[]), or $null if the file is
        missing or fails to parse - callers treat that as "could not confirm," never as "not
        compatible."
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [Int]$ProductId
    )

    if (-not $Script:VcfUpgradePrecheckInteropMatrixDataCache.ContainsKey($ProductId)) {
        $data = $null
        $fileName = $Script:VcfUpgradePrecheckInteropMatrixDataFileNames[$ProductId]
        if (-not $fileName) {
            Write-LogMessage -Type WARNING -Message "No shipped Interop Matrix data file is mapped to product ID ${ProductId}"
        } else {
            try {
                $snapshot = Get-VcfUpgradePrecheckInteropDataSnapshot -Dataset 'Interoperability' -FileName "$fileName.json"
                if ($null -ne $snapshot.Content) {
                    $data = $snapshot.Content | ConvertFrom-Json -ErrorAction Stop
                } else {
                    Write-LogMessage -Type WARNING -Message "No shipped Interop Matrix data file for product ID ${ProductId}: `"$($snapshot.Path)`" not found"
                }
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse Interop Matrix data file `"$fileName.json`": $($_.Exception.Message)"
            }
        }
        $Script:VcfUpgradePrecheckInteropMatrixDataCache[$ProductId] = $data
    }

    return $Script:VcfUpgradePrecheckInteropMatrixDataCache[$ProductId]
}
function Test-VcfUpgradePrecheckInteropMatrixVersionPublished {

    <#
        .SYNOPSIS
        Confirms whether a version string is a real, published release of a product, per
        Broadcom's public Interop Matrix.

        .DESCRIPTION
        Used only as a fallback sanity check when a destination VCF release could not be resolved
        against SDDC Manager's own release catalog (Get-VcfUpgradePrecheckReleaseBom) - e.g. an
        air-gapped/offline SDDC Manager whose local catalog hasn't synced that release yet. This
        cannot validate compatibility (see Invoke-VcfUpgradePrecheckInteropMatrixUpgrade), only whether
        the requested version string corresponds to something Broadcom has actually shipped, so a
        typo'd or fictitious destination release doesn't silently fall through to
        minimum-version thresholds unnoticed.

        .PARAMETER ProductId
        The interop matrix product ID to check the version against.

        .PARAMETER Version
        The version string to look for, e.g. '9.1.0.0'.

        .OUTPUTS
        [Nullable[Boolean]] $true if the version was found, $false if the API responded but the
        version was not among any product/release version it returned, or $null if the API call
        itself failed (unknown, not a negative result).
    #>

    [CmdletBinding()]
    [OutputType([Nullable[Boolean]])]
    Param (
        [Parameter(Mandatory = $true)] [Int]$ProductId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Version
    )

    $response = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $ProductId
    if (-not $response -or -not $response.upgradeProducts) {
        return $null
    }

    $knownVersions = [System.Collections.Generic.HashSet[String]]::new()
    foreach ($upgradeProduct in @($response.upgradeProducts)) {
        [Void]$knownVersions.Add($upgradeProduct.version)
        foreach ($release in @($upgradeProduct.releases)) {
            [Void]$knownVersions.Add($release.version)
        }
    }

    return $knownVersions.Contains($Version)
}
function Resolve-VcfUpgradePrecheckInteropMatrixSourceProduct {

    <#
        .SYNOPSIS
        Resolves one component's shipped Interop Matrix snapshot to the top-level upgradeProducts
        entry matching an installed version, shared by
        Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict and
        Get-VcfUpgradePrecheckInteropMatrixFailureReason so the marketing-name-vs-parsed-version
        resolution rule (see Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict's .DESCRIPTION)
        lives in exactly one place.

        .DESCRIPTION
        Requires one matching source row, using marketing aliases for pre-9 vCenter/ESX and
        normalized numeric versions for other sources. Duplicate matches remain unresolved.

        .PARAMETER Component
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI',
        'VIDM', or 'VIDB'.

        .PARAMETER InstalledVersion
        The component's raw installed version string, as reported live.

        .OUTPUTS
        [PSObject] the matching upgradeProducts entry (carrying that release's own .genGuided /
        .techGuided / .releases[]), or $null if the snapshot is unreachable or the match is missing or ambiguous.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckInteropMatrixSourceProduct -Component NSX -InstalledVersion '9.0.0.0'

        .NOTES
        Missing or ambiguous pair evidence does not establish upgrade compatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InstalledVersion
    )

    $response = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $Script:VcfUpgradePrecheckInteropMatrixProductIds[$Component]
    if (-not $response -or -not $response.upgradeProducts) { return $null }

    $installedMajor = [Regex]::Match($InstalledVersion, '\d+')
    $useMarketingName = ($Component -in @('ESX', 'VCENTER')) -and $installedMajor.Success -and ([Int]$installedMajor.Value -lt 9)

    if ($useMarketingName) {
        $marketingKey = Resolve-VcfUpgradePrecheckMarketingVersionAliasKeyFromBuild -Component $Component -RawVersion $InstalledVersion
        if (-not $marketingKey) { return $null }
        $matchedEntries = @($response.upgradeProducts | Where-Object { $_.version -eq $marketingKey })
        if ($matchedEntries.Count -ne 1) { return $null }
        return $matchedEntries[0]
    }

    $installedParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $InstalledVersion
    if (-not $installedParsed) { return $null }
    $matchedEntries = @($response.upgradeProducts | Where-Object { (ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $_.version) -eq $installedParsed })
    if ($matchedEntries.Count -ne 1) { return $null }
    return $matchedEntries[0]
}
function Resolve-VcfUpgradePrecheckInteropMatrixReleaseEntry {

    <#
        .SYNOPSIS
        Resolves one unambiguous destination row with a recognized matrix status.

        .DESCRIPTION
        Rejects duplicate normalized versions and status values that would change meaning
        under integer coercion. Missing or malformed evidence returns no verdict.

        .PARAMETER SourceProduct
        Installed-version entry from the shipped upgrade matrix.

        .PARAMETER DestinationVersion
        Normalized destination version to match by parsed-version equality.

        .PARAMETER IncludeUnsupported
        Include explicit blank and status 4 cells that the upgrade matrix displays as unsupported.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckInteropMatrixReleaseEntry -SourceProduct $source -DestinationVersion ([Version]'9.1.0.300')

        .NOTES
        Retains the matrix status mapping used by compatibility and minimum-version callers.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [Version]$DestinationVersion,
        [Parameter(Mandatory = $false)] [Switch]$IncludeUnsupported,
        [Parameter(Mandatory = $true)] [PSObject]$SourceProduct
    )

    $matchedEntries = @($SourceProduct.releases | Where-Object { (ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $_.version) -eq $DestinationVersion })
    if ($matchedEntries.Count -ne 1) { return $null }
    $entry = $matchedEntries[0]
    $status = $entry.status
    if ($IncludeUnsupported -and $null -eq $status -and $entry.PSObject.Properties['status']) { return $entry }
    if ($status -isnot [Int] -and $status -isnot [Int64] -and $status -isnot [String]) { return $null }
    if ([String]$status -cmatch '^[123]$' -or ($IncludeUnsupported -and [String]$status -ceq '4')) { return $entry }
    return $null
}
function Test-VcfUpgradePrecheckInteropMatrixTwoStepPath {
    <#
        .SYNOPSIS
        Verifies both matrix pairs for a path through one intermediate release.
        .PARAMETER Component
        Aria product identifier in the Interop Matrix.
        .PARAMETER InstalledVersion
        Installed release to upgrade from.
        .PARAMETER IntermediateVersion
        Release to upgrade to before moving to the destination.
        .PARAMETER DestinationVersion
        Final release to upgrade or migrate to.
        .OUTPUTS
        [Bool] indicating whether the matrix supports both pairs.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VRA', 'VROPS', 'VRNI')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InstalledVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$IntermediateVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion
    )

    $firstStep = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $Component -InstalledVersion $InstalledVersion -DestinationVersion $IntermediateVersion
    if ($firstStep -ne 'Compatible') { return $false }

    $secondStep = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $Component -InstalledVersion $IntermediateVersion -DestinationVersion $DestinationVersion
    return $secondStep -eq 'Compatible'
}
function Get-VcfUpgradePrecheckInteropMatrixFailureReason {

    <#
        .SYNOPSIS
        Builds a human-readable reason a component's installed-to-destination upgrade pair is not
        ready to upgrade, per Broadcom's public Interop Matrix.

        .DESCRIPTION
        Distinguishes the two failure shapes the matrix actually reports for failure reason reporting:
        - An explicit release-date-based (or similar) incompatibility for this exact pair
          (status 2), with the published footnote when one exists. Aria product
          messages name the exact installed and target releases.
        - The installed release itself being past its own support window (its .genGuided /
          .techGuided flags), independent of any specific destination - returned as
          "Not Supported - Past End of General Support" or "...Technical Guidance".

        .PARAMETER Component
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI',
        'VIDM', or 'VIDB'.

        .PARAMETER InstalledVersion
        The component's raw installed version string, as reported live.

        .PARAMETER DestinationVersion
        The destination VCF release version, e.g. '9.1.0.0'.

        .PARAMETER UpgradeSteps
        Optional reference that receives verified Aria Operations upgrade instructions separately.

        .OUTPUTS
        [String] the failure reason, or $null if the pair could not be resolved in the shipped
        snapshot (unknown - callers should fall back to their own minimum-version message) or the
        pair is actually compatible.

        .EXAMPLE
        Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component NSX -DestinationVersion '9.1.0.0300' -InstalledVersion '9.0.0.0'

        .NOTES
        Missing or ambiguous pair evidence does not establish upgrade compatibility.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InstalledVersion,
        [Parameter(Mandatory = $false)] [Ref]$UpgradeSteps
    )

    $sourceProduct = Resolve-VcfUpgradePrecheckInteropMatrixSourceProduct -Component $Component -InstalledVersion $InstalledVersion
    if (-not $sourceProduct) { return $null }

    $destinationParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $DestinationVersion
    if (-not $destinationParsed) { return $null }
    $releaseEntry = Resolve-VcfUpgradePrecheckInteropMatrixReleaseEntry -SourceProduct $sourceProduct -DestinationVersion $destinationParsed

    if ($releaseEntry -and [Int]$releaseEntry.status -eq 2) {
        $footnote = $releaseEntry.footnotes
        if ($Component -in @('VRA', 'VROPS', 'VRNI', 'VRLI')) {
            $reason = "The direct upgrade from $InstalledVersion to $DestinationVersion is unsupported."
            if ($Component -eq 'VROPS') {
                $targetProduct = if ($destinationParsed.Major -ge 9) { 'VCF Operations' } else { 'Aria Operations' }
                $reason = "Aria Operations $InstalledVersion cannot upgrade directly to $targetProduct $DestinationVersion."
            }
            if ($Component -eq 'VRA' -and $InstalledVersion -match '^8\.' -and $destinationParsed.Major -eq 9 -and $destinationParsed.Minor -eq 1) {
                $reason = "Aria Automation $InstalledVersion cannot upgrade directly to VCF Automation $DestinationVersion."
            }
            if (-not [String]::IsNullOrWhiteSpace($footnote)) {
                return "$reason $($footnote.Trim())"
            }

            $minimumVersion = Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component $Component -DestinationVersion $DestinationVersion
            $installed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $InstalledVersion
            $minimum = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $minimumVersion
            if ($installed -and $minimum -and $installed -lt $minimum) {
                if ($Component -eq 'VROPS') {
                    if (Test-VcfUpgradePrecheckInteropMatrixTwoStepPath -Component $Component -InstalledVersion $InstalledVersion -IntermediateVersion $minimumVersion -DestinationVersion $DestinationVersion) {
                        $steps = "Upgrade to Aria Operations $minimumVersion first. Then upgrade to $targetProduct $DestinationVersion."
                        if ($null -ne $UpgradeSteps) {
                            $UpgradeSteps.Value = $steps
                            return $reason
                        }
                        return "$reason $steps"
                    }
                    return "$reason Check the Broadcom Product Interoperability Matrix for a path through Aria Operations $minimumVersion or a later supported release."
                }
                return "$reason Check the Broadcom Product Interoperability Matrix for an upgrade to $minimumVersion or a later supported release."
            }
            return "$reason Check the Broadcom Product Interoperability Matrix for a supported path."
        }
        if ([String]::IsNullOrWhiteSpace($footnote)) {
            $vcfRelease = "$($destinationParsed.Major).$($destinationParsed.Minor)"
            $minimumVersion = Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component $Component -DestinationVersion $DestinationVersion
            $upgradeTarget = if ($minimumVersion) { "at least version $minimumVersion" } else { 'at least the minimum direct upgrade version' }
            $footnote = "Installed version $InstalledVersion is incompatible with VCF $vcfRelease. Upgrade to $upgradeTarget or migrate your data to a new deployment."
        }
        return "Incompatible - $footnote"
    }
    if ($sourceProduct.genGuided -eq $false -and $sourceProduct.techGuided -eq $false) {
        return 'Not Supported - Past End of General Support'
    }
    if ($sourceProduct.genGuided -eq $false) {
        return 'Not Supported - Past End of Technical Guidance'
    }
    return $null
}
function Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict {

    <#
        .SYNOPSIS
        Looks up the real, specific upgrade-path compatibility verdict for one component between
        an installed version and a destination version, from Broadcom's public Interop Matrix -
        the primary data source for BOM compliance decisions.

        .DESCRIPTION
        A floor (>=) comparison only approximates compatibility and misses Broadcom's real
        upgrade-path exceptions - confirmed live: ESX "8.0U2f" to VCF ESX release 9.1.0.0100 is
        flagged Incompatible by the matrix (a release-date-based exception: 8.0U2f's own release
        date is later than 9.1.0.0100's) despite clearing any numeric floor. This function reads
        that matrix's own per-version-pair status field directly instead of approximating it.

        Resolution: for ESX/vCenter, InstalledVersion is first resolved to its Interop Matrix
        marketing-name row (Resolve-VcfUpgradePrecheckMarketingVersionAliasKeyFromBuild) since the matrix
        labels pre-VCF9 releases that way and no live API ever reports a marketing name. For
        NSX/SDDC Manager, and for any VCF9+ installed version (already in the matrix's own
        unified numeric format), InstalledVersion is matched by parsed-version equality instead -
        exact string matching would be brittle against formatting differences like a missing
        leading zero (e.g. "9.1.0.100" vs the matrix's own "9.1.0.0100").

        DestinationVersion is always matched by parsed-version equality against that row's
        releases[] entries, since a chosen destination is always a VCF9+ unified numeric release
        (the default destination-release floor is 9.0.0.0).

        .PARAMETER Component
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI',
        'VIDM', or 'VIDB'. The Aria Suite components (VRA/VROPS/VRNI/VRO/VRSLCM/VRLI/VIDM) always report a
        unified numeric build live, so - unlike ESX/VCENTER - they are matched by parsed-version
        equality, never a marketing-name lookup.

        .PARAMETER IncludeUnsupported
        Report unsupported matrix cells for a forward upgrade between resolved releases.

        .PARAMETER InstalledVersion
        The component's raw installed version string, as reported live.

        .PARAMETER DestinationVersion
        The destination VCF release version, e.g. '9.1.0.0'.

        .OUTPUTS
        [String] 'Compatible', 'Incompatible', or 'NotSupported' when the matrix has a real verdict for this exact
        pair; otherwise $null (unknown - could not resolve a row, the pair isn't listed, or the
        shipped snapshot couldn't be read), meaning the caller should fall back to a floor
        comparison only where that caller explicitly permits it. Exact-pair callers retain an
        unresolved verdict instead of treating $null as either a pass or a fail.

        .EXAMPLE
        Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component NSX -DestinationVersion '9.1.0.0300' -InstalledVersion '9.0.0.0'

        .NOTES
        Missing or ambiguous pair evidence does not establish upgrade compatibility.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion,
        [Parameter(Mandatory = $false)] [Switch]$IncludeUnsupported,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$InstalledVersion
    )

    $sourceProduct = Resolve-VcfUpgradePrecheckInteropMatrixSourceProduct -Component $Component -InstalledVersion $InstalledVersion
    if (-not $sourceProduct) { return $null }

    $destinationParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $DestinationVersion
    if (-not $destinationParsed) { return $null }
    $includeUnsupportedCells = $false
    if ($IncludeUnsupported) {
        $sourceParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $sourceProduct.version
        $includeUnsupportedCells = $null -ne $sourceParsed -and $sourceParsed -lt $destinationParsed
    }
    $releaseEntry = Resolve-VcfUpgradePrecheckInteropMatrixReleaseEntry -SourceProduct $sourceProduct -DestinationVersion $destinationParsed -IncludeUnsupported:$includeUnsupportedCells
    if (-not $releaseEntry) { return $null }
    if ($includeUnsupportedCells -and ($null -eq $releaseEntry.status -or $releaseEntry.status -eq 4)) { return 'NotSupported' }

    switch ([Int]$releaseEntry.status) {
        { $_ -in @(1, 3) } { return 'Compatible' }
        2 { return 'Incompatible' }
        default { return $null }
    }
}
function Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion {

    <#
        .SYNOPSIS
        Resolves one component's lowest installed version that Broadcom's public Interop Matrix
        marks Compatible for direct upgrade to a given destination version.

        .DESCRIPTION
        Callers use a minimum-version floor only as a fallback when
        Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict cannot resolve a real per-pair verdict for
        the component's own actual installed version. That floor must itself come from the same
        shipped snapshot (Invoke-VcfUpgradePrecheckInteropMatrixUpgrade), never a hardcoded literal - a
        literal silently drifts out of sync with the matrix (e.g. VROPS 8.18.0-8.18.5 are flagged
        Incompatible for VCF 9.1.1.0, with 8.18.6 the actual floor). Excludes ambiguous source
        identities using numeric version equality or the legacy ESX and vCenter marketing label,
        then returns the lowest source whose destination status is 1 or 3.

        .PARAMETER Component
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI',
        'VIDM', or 'VIDB'.

        .PARAMETER DestinationVersion
        The destination VCF release version, e.g. '9.1.1.0'.

        .OUTPUTS
        [String] the lowest compatible source version string, or $null if the shipped snapshot is
        unreachable, has no resolvable status for DestinationVersion on any source version, or
        DestinationVersion itself doesn't parse - callers should fall back to their own last-resort
        floor default, never treat $null as "any version is compatible."

        .EXAMPLE
        Get-VcfUpgradePrecheckInteropMatrixMinimumCompatibleVersion -Component NSX -DestinationVersion '9.1.0.0300'

        .NOTES
        Missing or ambiguous pair evidence does not establish upgrade compatibility.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DestinationVersion
    )

    $response = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $Script:VcfUpgradePrecheckInteropMatrixProductIds[$Component]
    if (-not $response -or -not $response.upgradeProducts) { return $null }

    $destinationParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $DestinationVersion
    if (-not $destinationParsed) { return $null }

    $sourceByIdentity = @{}
    $usesMarketingNames = $Component -in 'ESX', 'VCENTER'
    foreach ($upgradeProduct in @($response.upgradeProducts)) {
        $parsedSource = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $upgradeProduct.version
        if (-not $parsedSource) { continue }
        $rawVersion = [String]$upgradeProduct.version
        $identity = if ($usesMarketingNames -and $parsedSource.Major -lt 9) { $rawVersion } else { $parsedSource.ToString() }
        if ($sourceByIdentity.ContainsKey($identity)) { $sourceByIdentity[$identity] = $null }
        else { $sourceByIdentity[$identity] = [PSCustomObject]@{ Source = $upgradeProduct; Parsed = $parsedSource; Raw = $rawVersion } }
    }
    foreach ($candidate in ($sourceByIdentity.Values | Where-Object { $_ } | Sort-Object Parsed, Raw)) {
        $releaseEntry = Resolve-VcfUpgradePrecheckInteropMatrixReleaseEntry -SourceProduct $candidate.Source -DestinationVersion $destinationParsed
        if (-not $releaseEntry -or $null -eq $releaseEntry.status -or [Int]$releaseEntry.status -notin @(1, 3)) { continue }
        return $candidate.Raw
    }
    return $null
}
function Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily {

    <#
        .SYNOPSIS
        Resolves a destination release family (major.minor.patch, e.g. '9.1.0') - or the literal
        'latest' - to one component's own newest concrete published release within that family,
        per its shipped Interop Matrix snapshot.

        .DESCRIPTION
        The top-level "VCF destination release" selector lets a user pick a release family rather
        than a specific 4th-digit patch build, since two components in the same VCF release train
        can ship a different newest patch (e.g. NSX 9.1.0.0300 while vCenter is still at
        9.1.0.0100) - a single shared concrete version would either miss a component's real
        latest patch or invent one it never shipped. Resolving independently per component
        against its own shipped snapshot (Invoke-VcfUpgradePrecheckInteropMatrixUpgrade) instead
        returns each component's real newest release in that family.

        Every version string appearing anywhere in the snapshot (both top-level upgradeProducts
        entries and their nested releases[]) is a real published release of this component, so
        the candidate pool is the union of both.

        .PARAMETER Component
        'SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI',
        'VIDM', or 'VIDB'.

        .PARAMETER Family
        A major.minor.patch string (e.g. '9.1.0'), or 'latest' for this component's overall
        newest known release regardless of family.

        .OUTPUTS
        [String] the resolved concrete version string (e.g. '9.1.0.0300'), or $null if the
        snapshot is unreachable/unparsable, no release matches the requested family, or multiple
        distinct catalog versions tie for the newest release.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'ESX', 'NSX', 'VRA', 'VROPS', 'VRNI', 'VRO', 'VRSLCM', 'VRLI', 'VIDM', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Family
    )

    $response = Invoke-VcfUpgradePrecheckInteropMatrixUpgrade -ProductId $Script:VcfUpgradePrecheckInteropMatrixProductIds[$Component]
    if (-not $response -or -not $response.upgradeProducts) { return $null }

    $candidates = @($response.upgradeProducts | ForEach-Object { $_.version }) +
        @($response.upgradeProducts | ForEach-Object { $_.releases } | Where-Object { $_ } | ForEach-Object { $_.version })

    $parsedCandidates = @($candidates | Where-Object { $_ } | Select-Object -Unique | ForEach-Object {
        $parsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $_
        if ($parsed) { [PSCustomObject]@{ Raw = $_; Parsed = $parsed } }
    })
    if ($parsedCandidates.Count -eq 0) { return $null }

    if ($Family -ne 'latest') {
        $familyParsed = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $Family
        if (-not $familyParsed) { return $null }
        $parsedCandidates = @($parsedCandidates | Where-Object {
            $_.Parsed.Major -eq $familyParsed.Major -and $_.Parsed.Minor -eq $familyParsed.Minor -and $_.Parsed.Build -eq $familyParsed.Build
        })
    }
    if ($parsedCandidates.Count -eq 0) { return $null }
    $newest = ($parsedCandidates | Sort-Object -Property Parsed -Descending)[0].Parsed
    $matchesAtNewest = @($parsedCandidates | Where-Object Parsed -EQ $newest)
    if ($matchesAtNewest.Count -eq 1) { return $matchesAtNewest[0].Raw }
    return $null
}
function Get-VcfUpgradePrecheckSnapshotAgeText {

    <#
        .SYNOPSIS
        Formats the age of a data snapshot as whole days.

        .PARAMETER Published
        UTC time the snapshot was published or captured.

        .PARAMETER Now
        Reference time. Defaults to the current UTC time.

        .OUTPUTS
        [String] for example "7 days old"; "1 day old" in the singular. A future Published time reports "0 days old".
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Published,
        [Parameter(Mandatory = $false)] [DateTime]$Now = [DateTime]::UtcNow
    )

    $ageDays = [Math]::Max(0, [Int][Math]::Floor(($Now.ToUniversalTime() - $Published.ToUniversalTime()).TotalDays))
    return "$ageDays day$(if ($ageDays -ne 1) { 's' }) old"
}
function Format-VcfUpgradePrecheckSnapshotTime {

    <#
        .SYNOPSIS
        Formats a snapshot timestamp for check details.

        .DESCRIPTION
        Uses the scan host's local time and includes the UTC offset at the time of the snapshot.

        .PARAMETER Timestamp
        The snapshot timestamp in UTC.

        .OUTPUTS
        [String] The date, local time, and UTC offset.

        .EXAMPLE
        Format-VcfUpgradePrecheckSnapshotTime -Timestamp ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Timestamp
    )

    return $Timestamp.ToLocalTime().ToString("MMMM d, yyyy 'at' h:mm tt 'UTC'zzz", [System.Globalization.CultureInfo]::InvariantCulture)
}
function Get-VcfUpgradePrecheckInteropSnapshotSentence {

    <#
        .SYNOPSIS
        Describes the interop data in effect (Interoperability, MarketingVersionAliases and EsxCpu datasets) for a check's Detail text.

        .DESCRIPTION
        Reports the bundle version, whether it is the downloaded or the shipped bundle, the local retrieval time
        encoded in the UTC version (yyyy.MM.dd-HHmmss) and its age in whole days. Returns an empty string
        when no valid version is available.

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

    $manifest = Get-VcfUpgradePrecheckInstalledInteropManifest
    $version = if ($manifest) { [String]$manifest.version } else { Get-VcfUpgradePrecheckShippedInteropVersion }
    if ([String]::IsNullOrEmpty($version)) { return '' }

    $retrieved = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($version, 'yyyy.MM.dd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal, [Ref]$retrieved)) { return '' }

    $source = if ($manifest) { 'downloaded' } else { 'shipped' }
    return " Interop data snapshot: version $version ($source), retrieved $(Format-VcfUpgradePrecheckSnapshotTime -Timestamp $retrieved), $(Get-VcfUpgradePrecheckSnapshotAgeText -Published $retrieved -Now $Now)."
}
function Get-VcfUpgradePrecheckEsxHardwareSnapshotSentence {

    <#
        .SYNOPSIS
        Describes one ESX hardware compatibility snapshot (Data/EsxHardware) for a check's Detail text.

        .DESCRIPTION
        The retrieval date comes from Data/EsxHardware/EsxHardwareSnapshot.json, which the updaters refresh only when
        the data changes or on a full refresh. Reports that the date is unknown when the entry is missing.

        .PARAMETER FileName
        Snapshot file name. Defaults to the server compatibility snapshot.

        .PARAMETER Now
        Reference time for the age calculation. Defaults to the current UTC time.

        .OUTPUTS
        [String] A sentence starting with a leading space.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateSet('EsxServerCompatibility.json', 'EsxIoCompatibility.json', 'EsxMemoryTierCompatibility.json')] [String]$FileName = 'EsxServerCompatibility.json',
        [Parameter(Mandatory = $false)] [DateTime]$Now = [DateTime]::UtcNow
    )

    $label = switch ($FileName) {
        'EsxIoCompatibility.json' { 'ESX IO device compatibility' }
        'EsxMemoryTierCompatibility.json' { 'ESX memory-tiering compatibility' }
        default { 'ESX server compatibility' }
    }
    $retrieved = Get-VcfUpgradePrecheckEsxHardwareSnapshotDate -FileName $FileName
    if ($null -eq $retrieved) { return " $label snapshot: retrieval date unknown." }
    return " $label snapshot: retrieved $($retrieved.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) UTC, $(Get-VcfUpgradePrecheckSnapshotAgeText -Published $retrieved -Now $Now)."
}
$Script:VcfUpgradePrecheckDataSnapshotSourceByCheckId = @{
    vsan_hcl_compliance                 = @('VsanHcl')
    esx_hardware_detail                 = @('Interop')
    esx_server_compatibility            = @('Interop')
    esx_io_device_compatibility         = @('EsxIoHardware', 'EsxMemoryTierHardware')
    sddc_component_upgrade_path         = @('Interop')
    vcenter_supervisor_upgrade_path     = @('Interop')
    ops_upgrade_path                    = @('Interop')
    vcf_management_appliance_upgrade_path = @('Interop')
    aria_ops_lifecycle_status           = @('Interop')
    aria_ops_for_logs_lifecycle_status  = @('Interop')
    aria_ops_for_networks_lifecycle_status = @('Interop')
    aria_automation_lifecycle_status    = @('Interop')
    vidm_lifecycle_status               = @('Interop')
}
function Get-VcfUpgradePrecheckDataSnapshotSentence {

    <#
        .SYNOPSIS
        Returns the data snapshot version, retrieval date and age sentences for a check that relies on bundled JSON data.

        .DESCRIPTION
        Looks the check up in $Script:VcfUpgradePrecheckDataSnapshotSourceByCheckId and concatenates the sentence
        of each data source it reads. A check with no entry returns an empty string. New-VcfUpgradePrecheckResult
        appends the result to the Detail of every Pass, Warning and Fail result.

        .PARAMETER CheckId
        The check identifier.

        .OUTPUTS
        [String] Sentences each starting with a leading space, or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId
    )

    $sentence = ''
    foreach ($source in @($Script:VcfUpgradePrecheckDataSnapshotSourceByCheckId[$CheckId])) {
        $sentence += switch ($source) {
            'VsanHcl' { Get-VcfUpgradePrecheckVsanHclSnapshotSentence }
            'EsxMemoryTierHardware' { Get-VcfUpgradePrecheckEsxHardwareSnapshotSentence -FileName 'EsxMemoryTierCompatibility.json' }
            'EsxIoHardware' { Get-VcfUpgradePrecheckEsxHardwareSnapshotSentence -FileName 'EsxIoCompatibility.json' }
            'Interop' { Get-VcfUpgradePrecheckInteropSnapshotSentence }
        }
    }
    return $sentence
}
#endregion
