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
#region Catalog
$Script:VcfUpgradePrecheckReplacementCheckIds = @{
    aria_ops_for_networks_fleet_certificate_san = 'aria_ops_for_networks_certificate_expiration'
}
function Test-VcfUpgradePrecheckStrictJson {

    <#
        .SYNOPSIS
        Throws unless a file contains strictly valid JSON.

        .DESCRIPTION
        PowerShell's own ConvertFrom-Json is lenient about a trailing comma before a closing
        `}`/`]` - it silently accepts what is not actually valid JSON. Data/CheckCatalog.json is
        also read by Tools/Start-VcfUpgradePrecheckServer.py via Python's
        strict json.load, so a trailing comma that ConvertFrom-Json waves through still breaks
        the running server's /api/checks endpoint with a 500 - confirmed live (2026-08-04): the
        PowerShell engine ran every check normally while the file had a trailing comma, because
        nothing on the PowerShell side ever parsed it strictly. Uses
        System.Text.Json.JsonDocument's default (strict) parsing options - part of the PowerShell
        7 runtime already, no Add-Type needed - to catch that class of bug before ConvertFrom-Json
        ever runs.

        .PARAMETER Path
        Path to the JSON file to validate.

        .OUTPUTS
        None. Throws [System.InvalidOperationException] when the file is not strictly valid JSON.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $content = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    $jsonDocument = $null
    try {
        $jsonDocument = [System.Text.Json.JsonDocument]::Parse($content)
    } catch {
        throw [System.InvalidOperationException]::new("`"$Path`" is not strictly valid JSON (e.g. a trailing comma) - this can silently pass PowerShell's own ConvertFrom-Json while still breaking Python's json.load reading the same file: $($_.Exception.Message)")
    } finally {
        if ($jsonDocument) { $jsonDocument.Dispose() }
    }
}
function Get-VcfUpgradePrecheckCatalog {

    <#
        .SYNOPSIS
        Loads and caches Data/CheckCatalog.json.

        .DESCRIPTION
        The file is an envelope of schemaVersion and checks. The module accepts schemaVersion from
        CHECK_CATALOG_MIN_SCHEMA_VERSION through CHECK_CATALOG_SCHEMA_VERSION; a missing or
        out-of-range version is rejected so a stale copy in the runtime data directory fails loudly
        instead of silently lacking newer fields. Adding an optional entry field does not need a
        bump; raise CHECK_CATALOG_SCHEMA_VERSION (and the Python constant) when a change would
        make an older reader misinterpret the file, and raise the minimum only when support for
        an older layout is dropped.

        The catalog is the single source of truth mapping a check ID to its
        implementing function, product area, blocking flag, and required connections.
        Discovery is deliberately explicit (this catalog) rather
        than reflection over Get-Command -Name 'Test-Vcf*', so check ordering is deterministic
        and metadata that reflection can't carry (Blocking, RequiresConnections) has a home.

        .PARAMETER Path
        Path to CheckCatalog.json. Defaults to $env:VcfUpgradePrecheckBaseDirectory\Data\CheckCatalog.json,
        falling back to the module's bundled copy if the environment variable is unset (useful
        for tests that haven't called Initialize-VcfUpgradePrecheck).

        .PARAMETER Force
        Bypasses the in-memory cache and reloads from disk.

        .OUTPUTS
        [Hashtable] keyed by check id.

        .EXAMPLE
        $catalog = Get-VcfUpgradePrecheckCatalog
        $catalog['sddc_lock_table'].Function
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = '',
        [Parameter(Mandatory = $false)] [Switch]$Force
    )

    if ($Script:VcfUpgradePrecheckCatalogCache -and -not $Force) {
        return $Script:VcfUpgradePrecheckCatalogCache
    }

    $resolvedPath = $Path
    if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
        if (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            $candidate = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'Data/CheckCatalog.json'
            if (Test-Path -LiteralPath $candidate) { $resolvedPath = $candidate }
        }
        if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
            $moduleRoot = Split-Path -Parent $PSScriptRoot
            $resolvedPath = Join-Path -Path $moduleRoot -ChildPath 'Data/CheckCatalog.json'
        }
    }

    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
        throw [System.InvalidOperationException]::new("Check catalog not found at `"$resolvedPath`".")
    }

    Test-VcfUpgradePrecheckStrictJson -Path $resolvedPath

    try {
        $raw = Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -AsHashtable -ErrorAction Stop
    } catch {
        # ConvertFrom-Json's own error (e.g. "unexpected character... line 1, position 25") never
        # names the file it was parsing - unhelpful when this same catalog is also read by
        # Tools/Start-VcfUpgradePrecheckServer.py, so a syntax typo could otherwise be diagnosed from
        # either side without knowing which file to actually go fix.
        throw [System.InvalidOperationException]::new("`"$resolvedPath`" is not valid JSON: $($_.Exception.Message)")
    }
    $minVersion = $Script:CHECK_CATALOG_MIN_SCHEMA_VERSION
    $maxVersion = $Script:CHECK_CATALOG_SCHEMA_VERSION
    $foundVersion = if ($raw.ContainsKey('schemaVersion')) { $raw['schemaVersion'] } else { $null }
    $isSupportedVersion = $foundVersion -is [ValueType] -and $foundVersion -ge $minVersion -and $foundVersion -le $maxVersion
    if (-not $isSupportedVersion -or -not $raw.ContainsKey('checks')) {
        $requiredVersions = if ($minVersion -eq $maxVersion) { "$maxVersion" } else { "$minVersion through $maxVersion" }
        $foundLabel = if ($null -eq $foundVersion) { 'none' } else { $foundVersion }
        throw [System.InvalidOperationException]::new("Check catalog `"$resolvedPath`" has schema version $foundLabel but this module requires version $requiredVersions. Re-run Initialize-VcfUpgradePrecheck -RefreshData to replace the stale data directory copy.")
    }
    $Script:VcfUpgradePrecheckCatalogCache = $raw['checks']
    return $raw['checks']
}
function Resolve-VcfUpgradePrecheckCheckList {

    <#
        .SYNOPSIS
        Resolves an ordered list of checks to run from the catalog.

        .DESCRIPTION
        Cross-references Get-VcfUpgradePrecheckCatalog to build a de-duplicated, ordered dispatch list.
        When CheckId is empty, every non-disabled check in the catalog is returned (in catalog
        order) - the "full run" path. A catalog entry with "disabled": true is treated as absent
        from the catalog - it is skipped from the default run and rejected if explicitly
        requested by id, so a misbehaving check can be turned off without deleting it.

        .PARAMETER CheckId
        One or more explicit check IDs to run. Empty (default) runs every check in the catalog.

        .OUTPUTS
        [PSCustomObject[]] each with Id, Function, Area, DisplayName, Blocking,
        RequiresConnections, RequiresSddcManagerRootCredential, SupportedEnvironmentTypes
        (empty = every environment type), RequiresEndpoints (empty = no endpoint requirement).

        .EXAMPLE
        Resolve-VcfUpgradePrecheckCheckList -CheckId 'sddc_lock_table', 'sddc_manifest_target_release'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [String[]]$CheckId = @()
    )

    $catalog = Get-VcfUpgradePrecheckCatalog
    $orderedIds = @()
    if ($CheckId.Count -gt 0) {
        $seenIds = [System.Collections.Generic.HashSet[String]]::new()
        foreach ($id in $CheckId) {
            if ($Script:VcfUpgradePrecheckReplacementCheckIds.ContainsKey($id)) {
                $id = $Script:VcfUpgradePrecheckReplacementCheckIds[$id]
            }
            if ($seenIds.Add($id)) {
                $orderedIds += $id
            }
        }
    } else {
        $orderedIds = @($catalog.Keys | Where-Object { -not [bool]$catalog[$_].disabled })
    }

    $resolved = [System.Collections.Generic.List[PSObject]]::new()
    foreach ($id in $orderedIds) {
        if (-not $catalog.ContainsKey($id)) {
            throw [System.InvalidOperationException]::new("Check id `"$id`" is not present in the check catalog.")
        }
        $entry = $catalog[$id]
        if ([bool]$entry.disabled) {
            throw [System.InvalidOperationException]::new("Check id `"$id`" is not present in the check catalog.")
        }
        $resolved.Add([PSCustomObject]@{
            Id                                 = $id
            Function                           = $entry.function
            Area                               = $entry.area
            DisplayName                        = $entry.displayName
            Blocking                           = [bool]$entry.blocking
            RequiresConnections                = @($entry.requiresConnections)
            RequiresSddcManagerRootCredential   = [bool]$entry.requiresSddcManagerRootCredential
            RequiresVcenterRootCredential       = [bool]$entry.requiresVcenterRootCredential
            SupportedEnvironmentTypes          = @($entry.supportedEnvironmentTypes | Where-Object { $_ })
            RequiresEndpoints                  = @($entry.requiresEndpoints | Where-Object { $_ })
        })
    }

    return $resolved.ToArray()
}
function Get-VcfUpgradePrecheckNotApplicability {

    <#
        .SYNOPSIS
        Classifies why a check cannot run for the active environment type, or returns $null when it can.

        .DESCRIPTION
        Applies the catalog's declarative applicability fields. A check whose
        SupportedEnvironmentTypes is non-empty runs only for those environment types, and a
        check whose RequiresEndpoints is non-empty runs only when every listed endpoint role
        is available. In vSphere mode, NSX checks require a configured NSX Manager before
        catalog applicability is evaluated. Kind is 'mode' when the environment type rules the check out (including
        a missing sddc_manager role, which only an SDDC Manager-less environment type lacks) and
        'endpoint' when an optional endpoint the environment type supports was not supplied.

        .PARAMETER Check
        A check object from Resolve-VcfUpgradePrecheckCheckList.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere', 'VCF9').

        .PARAMETER AvailableEndpointRole
        Endpoint roles the environment carries (e.g. 'vcf_ops', 'sddc_manager').

        .OUTPUTS
        [PSCustomObject] with Kind ('mode' or 'endpoint') and Reason, or $null when the check applies.

        .EXAMPLE
        Get-VcfUpgradePrecheckNotApplicability -Check $check -EnvironmentType 'vSphere'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Check,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$AvailableEndpointRole = @()
    )

    if ($EnvironmentType -eq 'vSphere' -and $Check.Area -eq 'NSX' -and 'nsx_manager' -notin $AvailableEndpointRole) {
        return [PSCustomObject]@{ Kind = 'endpoint'; Reason = 'No NSX Manager configured' }
    }

    $supportedTypes = @($Check.SupportedEnvironmentTypes | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    if ($supportedTypes.Count -gt 0 -and $EnvironmentType -notin $supportedTypes) {
        return [PSCustomObject]@{ Kind = 'mode'; Reason = "Not applicable for $EnvironmentType environments" }
    }

    $missingRoles = @(@($Check.RequiresEndpoints | Where-Object { -not [String]::IsNullOrWhiteSpace($_) }) | Where-Object { $_ -notin $AvailableEndpointRole })
    if ($missingRoles.Count -gt 0) {
        $kind = if ('sddc_manager' -in $missingRoles) { 'mode' } else { 'endpoint' }
        return [PSCustomObject]@{ Kind = $kind; Reason = "Requires an endpoint this environment does not have: $($missingRoles -join ', ')" }
    }

    return $null
}
function Get-VcfUpgradePrecheckNotApplicableReason {

    <#
        .SYNOPSIS
        Returns why a check cannot run for the active environment type, or $null when it can.

        .DESCRIPTION
        Thin wrapper over Get-VcfUpgradePrecheckNotApplicability that returns only the human-readable
        reason. Checks never inspect the environment type themselves; the orchestrator calls
        this once per check and reports a non-null result as Skipped.

        .PARAMETER Check
        A check object from Resolve-VcfUpgradePrecheckCheckList.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere', 'VCF9').

        .PARAMETER AvailableEndpointRole
        Endpoint roles the environment carries (e.g. 'vcf_ops', 'sddc_manager').

        .OUTPUTS
        [String] the Skipped reason, or $null when the check applies.

        .EXAMPLE
        Get-VcfUpgradePrecheckNotApplicableReason -Check $check -EnvironmentType 'vSphere'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Check,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$AvailableEndpointRole = @()
    )

    $applicability = Get-VcfUpgradePrecheckNotApplicability -Check $Check -EnvironmentType $EnvironmentType -AvailableEndpointRole $AvailableEndpointRole
    if ($applicability) {
        return $applicability.Reason
    }

    return $null
}
function Get-VcfUpgradePrecheckAvailableEndpointRole {

    <#
        .SYNOPSIS
        Lists the endpoint roles the run context carries.

        .PARAMETER Context
        The run context from New-VcfUpgradePrecheckContext.

        .OUTPUTS
        [String[]] role keys (e.g. 'sddc_manager', 'nsx_manager').
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $roles = [System.Collections.Generic.List[String]]::new()
    if (-not [String]::IsNullOrWhiteSpace($Context.SddcManagerFqdn)) { $roles.Add('sddc_manager') }
    if (-not [String]::IsNullOrWhiteSpace($Context.NsxManagerFqdn)) { $roles.Add('nsx_manager') }
    return $roles.ToArray()
}
function Get-VcfUpgradePrecheckRemediation {

    <#
        .SYNOPSIS
        Returns a catalog check's remediation text for the active environment type.

        .DESCRIPTION
        Uses the entry's remediationByEnvironment value for the environment type when present,
        otherwise the entry's remediation. An empty EnvironmentType (a context that carries no
        Mode) always yields the entry's remediation.

        .PARAMETER CatalogEntry
        A check entry from Get-VcfUpgradePrecheckCatalog. $null (a check id absent from the catalog) yields an
        empty string.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere', 'VCF9').

        .OUTPUTS
        [String] the remediation text.

        .EXAMPLE
        Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [System.Collections.IDictionary]$CatalogEntry,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [AllowNull()] [String]$EnvironmentType
    )

    if ($null -eq $CatalogEntry) {
        return ''
    }

    $byEnvironment = $CatalogEntry['remediationByEnvironment']
    if ($byEnvironment -and -not [String]::IsNullOrEmpty($EnvironmentType) -and $byEnvironment.Contains($EnvironmentType)) {
        return [String]$byEnvironment[$EnvironmentType]
    }
    return [String]$CatalogEntry['remediation']
}
function Get-VcfUpgradePrecheckValidationCriteria {

    <#
        .SYNOPSIS
        Returns a catalog check's validation criteria for the active environment type.

        .DESCRIPTION
        Uses the entry's validationCriteriaByEnvironment value for the environment type when present,
        otherwise the entry's validationCriteria. An empty EnvironmentType always yields the entry's
        validationCriteria.

        .PARAMETER CatalogEntry
        A check entry from Get-VcfUpgradePrecheckCatalog. $null yields an empty string.

        .PARAMETER EnvironmentType
        The active environment type (e.g. 'VCF5', 'vSphere', 'VCF9').

        .OUTPUTS
        [String] the validation criteria text.

        .EXAMPLE
        Get-VcfUpgradePrecheckValidationCriteria -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Criteria names the catalog field and is the intended noun.')]
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [System.Collections.IDictionary]$CatalogEntry,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [AllowNull()] [String]$EnvironmentType
    )

    if ($null -eq $CatalogEntry) {
        return ''
    }

    $byEnvironment = $CatalogEntry['validationCriteriaByEnvironment']
    if ($byEnvironment -and -not [String]::IsNullOrEmpty($EnvironmentType) -and $byEnvironment.Contains($EnvironmentType)) {
        return [String]$byEnvironment[$EnvironmentType]
    }
    return [String]$CatalogEntry['validationCriteria']
}
function Get-VcfUpgradePrecheckIssueCheckId {

    <#
        .SYNOPSIS
        Selects check IDs with warnings, failures, or errors in a saved findings report.

        .DESCRIPTION
        Includes Warning, Fail, and Error. A check with multiple results is selected
        when any result has a warning, failure, or error. IDs are deduplicated and restricted to
        the current catalog and optional user selection. Missing or malformed findings cause a typed exception.

        .PARAMETER CheckId
        Optional check selection to intersect with the previous results. Empty selects all catalog IDs.

        .PARAMETER Path
        Path to the previous findings JSON report.

        .OUTPUTS
        [String[]] selected IDs, or an empty collection when no checks qualify.

        .EXAMPLE
        Get-VcfUpgradePrecheckIssueCheckId -Path './Findings/latest.json'

        .NOTES
        Selection operates on check IDs, so each selected check evaluates its full current scope.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [String[]]$CheckId = @(),
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $report = Get-VcfUpgradePrecheckPublishedReport -Path $Path
    if ($null -eq $report -or $report.results -isnot [Array]) {
        throw [System.IO.InvalidDataException]::new('The previous findings report must contain a results array.')
    }
    $catalog = Get-VcfUpgradePrecheckCatalog
    $retryIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $selectedIds = @(foreach ($id in $CheckId) {
        if ($Script:VcfUpgradePrecheckReplacementCheckIds.ContainsKey($id)) {
            $Script:VcfUpgradePrecheckReplacementCheckIds[$id]
        } else {
            $id
        }
    })
    $knownStatuses = @('Pass', 'Warning', 'Fail', 'Error', 'Skipped')
    $retryStatuses = @('Warning', 'Fail', 'Error')
    foreach ($result in $report.results) {
        if ([String]::IsNullOrWhiteSpace($result.CheckId) -or $result.Status -notin $knownStatuses) {
            throw [System.IO.InvalidDataException]::new('The previous findings report contains an invalid check ID or status.')
        }
        $id = $result.CheckId
        if ($Script:VcfUpgradePrecheckReplacementCheckIds.ContainsKey($id)) {
            $id = $Script:VcfUpgradePrecheckReplacementCheckIds[$id]
        }
        if ($result.Status -in $retryStatuses -and $catalog.ContainsKey($id) -and ($selectedIds.Count -eq 0 -or $id -in $selectedIds)) {
            $null = $retryIds.Add($id)
        }
    }
    return @($retryIds | Sort-Object)
}

#endregion Catalog
