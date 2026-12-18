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
#region Environments
#
# Multi-environment support: environments.json holds an array of named targets
# (Id/Name/EnvironmentType/SddcManagerFqdn/SddcManagerUser/EnableRootCredentialChecks/CreatedAt/UpdatedAt) so the
# browser UI can manage more than one target without re-typing the FQDN/username every time. Per
# Get-VcfUpgradePrecheckSetting's existing rule (Private/Settings.ps1) and requirements, a password
# is NEVER part of this file - Save-VcfUpgradePrecheckEnvironment hard-fails (not just warns) if any
# environment object (including nested Integrations/Endpoints entries) carries a password-shaped
# key, since this file is reachable from the browser's Add/Edit form and not just from a
# hand-edited config.
#
# Which endpoint roles an environment type carries, and whether the type is supported yet, comes
# from Data/EnvironmentTypes.json (Get-VcfUpgradePrecheckEnvironmentType). A type with a flatEndpointRole
# (VCF5: sddc_manager) keeps that role in SddcManagerFqdn/SddcManagerUser; every other type uses
# Endpoints, an object keyed by role whose values are Fqdn/Username objects (arrays for list
# roles). Read an endpoint with Get-VcfUpgradePrecheckEnvironmentEndpoint instead of the raw fields.
#
# Integrations is an optional array of components attached to the environment that SDDC Manager
# has zero knowledge of (e.g. a standalone Aria Operations, Aria Automation, or Aria Operations for
# Logs instance deployed outside SDDC Manager/VRSLCM). Each entry: Type ('AriaOperations',
# 'AriaAutomation', 'AriaOpsForLogs', 'AriaOpsForNetworks', or 'Vidm' today), SharedCredentials (bool), Username (used by every
# endpoint when SharedCredentials is true), and Endpoints (array of Name/Fqdn, plus its own
# Username when SharedCredentials is false). An Endpoint also carries VmNames (array of strings) -
# the guestOS VM name(s) backing this appliance, entered explicitly by the user as a comma-
# delimited list in the UI. A single Aria component is not always one VM, and its VM name(s)
# cannot be assumed to match the FQDN shortname, so this is never derived. See
# Get-VcfUpgradePrecheckEnvironmentAriaOpsEndpoint
# (Private/AriaOpsHelpers.ps1) / Get-VcfUpgradePrecheckEnvironmentAriaAutomationEndpoint
# (Private/AriaAutomationHelpers.ps1) / Get-VcfUpgradePrecheckEnvironmentAriaOpsForLogsEndpoint
# (Private/AriaOpsForLogsHelpers.ps1) for how a check resolves this into connectable targets.
# Passwords are never stored here either way - always resolved at run time (session-only
# prompt/launcher param), keyed by whichever username applies.
#
# GuestOS checks against an Aria component's own vCenter (which is frequently not one of the
# vCenters SDDC Manager manages) add: EnableGuestOsChecks (bool, default false),
# AriaVCenterSharedAcrossEndpoints (bool - when true, one AriaVCenterFqdn/AriaVCenterUsername pair
# on the Integration applies to every Endpoint; when false, each Endpoint carries its own
# VCenterFqdn/VCenterUsername). This vCenter is resolved and connected exactly like any
# SDDC-Manager-managed vCenter - see Get-VcfUpgradePrecheckAllVCenterFqdn (Private/Connections.ps1), which
# merges Aria-supplied vCenter FQDNs into the same case-insensitive-deduped list so a vCenter
# shared between SDDC Manager and one or more Aria components is only checked once. The Aria
# vCenter user's password and the Aria appliance's own guestOS root password are two distinct
# session-only credentials - see Get-VcfUpgradePrecheckVCenterCredentialForFqdn.
#
# CRUD for the browser UI itself lives in Start-VcfUpgradePrecheckServer.py (plain JSON list edits, no
# subprocess needed) - the functions here exist so Invoke-VcfUpgradePrecheck/CLI users get the same
# capability from the module directly, both sides agreeing on the same file/schema.

function Find-VcfUpgradePrecheckPasswordLikePropertyName {

    <#
        .SYNOPSIS
        Recursively searches an object (including nested Integrations/Endpoints arrays) for a
        password-shaped property name.

        .DESCRIPTION
        Shared by Get-VcfUpgradePrecheckEnvironment (read-time warning) and Save-VcfUpgradePrecheckEnvironment
        (write-time hard failure) so both scan the same way. A flat, top-level-only scan would
        miss a password entered on a nested Integrations[].Endpoints[] object, which is reachable
        from the browser's Add/Edit form exactly like every other field on an environment.

        .PARAMETER InputObject
        The object (or array) to scan.

        .OUTPUTS
        [String] the first matching property name found, or $null if none.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$InputObject
    )

    if ($null -eq $InputObject) {
        return $null
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            if ("$key" -match '(?i)password') {
                return "$key"
            }
            $found = Find-VcfUpgradePrecheckPasswordLikePropertyName -InputObject $InputObject[$key]
            if ($found) {
                return $found
            }
        }
        return $null
    }

    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [String]) {
        foreach ($item in $InputObject) {
            $found = Find-VcfUpgradePrecheckPasswordLikePropertyName -InputObject $item
            if ($found) {
                return $found
            }
        }
        return $null
    }

    if ($InputObject.PSObject -and $InputObject.PSObject.Properties) {
        # Only NoteProperty members are followed - the kind ConvertFrom-Json/PSCustomObject
        # literals produce for actual data fields. Adapted .NET properties (e.g. DateTime.Date,
        # which itself returns a DateTime) are excluded on purpose: recursing into those causes
        # infinite recursion (DateTime.Date.Date.Date...), confirmed live when CreatedAt/UpdatedAt
        # round-tripped through ConvertFrom-Json as [DateTime] rather than [String].
        foreach ($property in $InputObject.PSObject.Properties) {
            if ($property.MemberType -ne 'NoteProperty') {
                continue
            }
            if ($property.Name -match '(?i)password') {
                return $property.Name
            }
            $found = Find-VcfUpgradePrecheckPasswordLikePropertyName -InputObject $property.Value
            if ($found) {
                return $found
            }
        }
    }

    return $null
}
$Script:VcfUpgradePrecheckWorkspaceFileTransactions = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
function Invoke-VcfUpgradePrecheckWorkspaceFileTransaction {

    <#
        .SYNOPSIS
        Runs an operation under the workspace file's shared lock.
        .PARAMETER Path
        Resolved workspace file or directory path. The lock is a sibling with the .lock suffix.
        .PARAMETER Action
        Operation that reads or replaces the protected data.
        .PARAMETER TimeoutMilliseconds
        Maximum time to wait for a contended lock.
        .OUTPUTS
        [Object] The operation's output, if any.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [ScriptBlock]$Action,
        [Parameter(Mandatory = $true)] [String]$Path,
        [Parameter(Mandatory = $false)] [ValidateRange(1, [Int]::MaxValue)] [Int]$TimeoutMilliseconds = 15000
    )

    $lockPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$Path.lock")
    if ($Script:VcfUpgradePrecheckWorkspaceFileTransactions.Contains($lockPath)) {
        & $Action
        return
    }
    $parent = [IO.Path]::GetDirectoryName($lockPath)
    if (-not [IO.Directory]::Exists($parent)) {
        $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $parent -Force
    }
    $sharing = [IO.FileShare]::None
    if ($IsWindows) { $sharing = [IO.FileShare]::ReadWrite }
    $stream = $null
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            try {
                $stream = [IO.FileStream]::new($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, $sharing)
                if ($IsWindows) { $stream.Lock(0, 1) }
                break
            } catch [IO.IOException] {
                if ($stream) { $stream.Dispose(); $stream = $null }
                $remainingMilliseconds = $TimeoutMilliseconds - $timer.ElapsedMilliseconds
                if ($remainingMilliseconds -le 0) { throw [TimeoutException]::new("Timed out waiting to access workspace data at '$Path'.", $_.Exception) }
                Start-Sleep -Milliseconds ([Math]::Min(50, $remainingMilliseconds))
            }
        }
        $null = $Script:VcfUpgradePrecheckWorkspaceFileTransactions.Add($lockPath)
        try { & $Action }
        finally { $null = $Script:VcfUpgradePrecheckWorkspaceFileTransactions.Remove($lockPath) }
    } finally {
        if ($stream) { $stream.Dispose() }
    }
}
function Get-VcfUpgradePrecheckEnvironment {

    <#
        .SYNOPSIS
        Loads the list of saved environments from environments.json.

        .DESCRIPTION
        Returns an empty array if environments.json does not exist and there is nothing to
        migrate. If environments.json does not exist yet but settings.json (Get-VcfUpgradePrecheckSetting)
        has SddcManagerFqdn/SddcManagerUser, synthesizes a single environment from it and persists
        that migration immediately, so an existing single-environment user's setup is not lost.

        .PARAMETER Path
        Path to environments.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .PARAMETER SettingsPath
        Path to settings.json, used only for the one-time migration described above. When
        omitted, resolved the same way Get-VcfUpgradePrecheckSetting resolves it by default.

        .OUTPUTS
        [Object[]] of environment PSCustomObjects (Id, Name, SddcManagerFqdn, SddcManagerUser,
        EnableRootCredentialChecks, CreatedAt, UpdatedAt, plus Endpoints for a type that declares
        its roles there), or an empty array.

        .EXAMPLE
        $environments = Get-VcfUpgradePrecheckEnvironment
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SettingsPath = ''
    )

    $resolvedPath = Resolve-VcfUpgradePrecheckEnvironmentsPath -Path $Path

    Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path $resolvedPath -Action {
        if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
            $settings = $null
            try {
                $settings = Get-VcfUpgradePrecheckSetting -Path $SettingsPath
            } catch {
                if ($_.Exception.Message -notmatch 'missing required key') {
                    Write-LogMessage -Type WARNING -Message "Could not read settings.json while checking for an environments migration: $($_.Exception.Message)"
                }
            }

            if (-not $settings -or [String]::IsNullOrWhiteSpace($settings.SddcManagerFqdn) -or [String]::IsNullOrWhiteSpace($settings.SddcManagerUser)) {
                return @()
            }

            $migratedAt = (Get-Date).ToUniversalTime().ToString('o')
            $migrated = @([PSCustomObject]@{
                Id                         = New-VcfUpgradePrecheckEnvironmentId
                Name                       = $settings.SddcManagerFqdn
                SddcManagerFqdn            = $settings.SddcManagerFqdn
                SddcManagerUser            = $settings.SddcManagerUser
                EnableRootCredentialChecks = $false
                CreatedAt                  = $migratedAt
                UpdatedAt                  = $migratedAt
            })

            Write-LogMessage -Type INFO -Message "Migrated settings.json's single SDDC Manager target into environments.json as `"$($migrated[0].Name)`"."
            Save-VcfUpgradePrecheckEnvironment -Environments $migrated -Path $resolvedPath
            return $migrated
        }

        try {
            $raw = @(Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop)
        } catch {
            throw [System.InvalidOperationException]::new("Failed to parse environments file `"$resolvedPath`": $($_.Exception.Message)")
        }

        $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($environment in $raw) {
            if ($environment.Id -and -not $ids.Add([String]$environment.Id)) {
                throw [IO.InvalidDataException]::new("Multiple saved environments use ID '$($environment.Id)'.")
            }
            $passwordLikeProperties = @($environment.PSObject.Properties.Name | Where-Object { $_ -match '(?i)password' })
            foreach ($passwordLikeProperty in $passwordLikeProperties) {
                Write-LogMessage -Type WARNING -Message "environments.json at `"$resolvedPath`" contains a `"$passwordLikeProperty`" field on environment `"$($environment.Name)`". This value will be ignored - VcfUpgradePrecheck never reads a password from disk."
                $environment.PSObject.Properties.Remove($passwordLikeProperty)
            }

            $nestedPasswordLikeProperty = Find-VcfUpgradePrecheckPasswordLikePropertyName -InputObject $environment.Integrations
            if ($nestedPasswordLikeProperty) {
                Write-LogMessage -Type WARNING -Message "environments.json at `"$resolvedPath`" contains a `"$nestedPasswordLikeProperty`" field nested under Integrations on environment `"$($environment.Name)`". This value will be ignored - VcfUpgradePrecheck never reads a password from disk. Remove it by re-saving the environment via the UI."
            }
        }

        return $raw
    }
}
function Save-VcfUpgradePrecheckEnvironment {

    <#
        .SYNOPSIS
        Persists the full list of environments to environments.json.

        .DESCRIPTION
        Writes atomically (temp file in the same directory, then Move-Item -Force) so a reader
        never observes a partially-written file. Hard-fails if any environment object carries a
        password-shaped property name - this is a write-time guardrail (not just the read-time
        warning Get-VcfUpgradePrecheckEnvironment/Get-VcfUpgradePrecheckSetting give), because this path is
        reachable from the browser's Add/Edit form, not only from a hand-edited config file.

        .PARAMETER Environments
        The full array of environment objects to write (not a delta - callers read, mutate, and
        pass back the complete list).

        .PARAMETER Path
        Path to environments.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .OUTPUTS
        None.

        .EXAMPLE
        Save-VcfUpgradePrecheckEnvironment -Environments $environments
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Environments,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    foreach ($environment in $Environments) {
        $passwordLikeProperty = Find-VcfUpgradePrecheckPasswordLikePropertyName -InputObject $environment
        if ($passwordLikeProperty) {
            throw [System.InvalidOperationException]::new("Environment `"$($environment.Name)`" carries a `"$passwordLikeProperty`" field (top-level or nested under Integrations). environments.json may never contain a password - resolve it interactively or via the launcher's session-only credential fields instead.")
        }
    }

    $resolvedPath = Resolve-VcfUpgradePrecheckEnvironmentsPath -Path $Path
    Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path $resolvedPath -Action {
        $parentDirectory = Split-Path -Path $resolvedPath -Parent
        $json = $null
        foreach ($depth in @(5, 3, 2)) {
            try {
                $json = ConvertTo-Json -InputObject $Environments -Depth $depth -ErrorAction Stop
                break
            }
            catch {
                if ($depth -eq 2) {
                    throw [System.InvalidOperationException]::new($_.Exception.Message, $_.Exception)
                }
            }
        }
        $tempPath = Join-Path -Path $parentDirectory -ChildPath "environments.$([Guid]::NewGuid().ToString('N')).tmp"
        try {
            Set-Content -LiteralPath $tempPath -Value $json -ErrorAction Stop
            Move-Item -LiteralPath $tempPath -Destination $resolvedPath -Force -ErrorAction Stop
        } finally {
            if (Test-Path -LiteralPath $tempPath) {
                Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
function New-VcfUpgradePrecheckEnvironmentId {

    <#
        .SYNOPSIS
        Generates a short, unique environment id.

        .DESCRIPTION
        Matches the run-id length convention used server-side
        (Tools/Start-VcfUpgradePrecheckServer.py's uuid.uuid4().hex[:12]).

        .OUTPUTS
        [String] a 12-character lowercase hex id.

        .EXAMPLE
        $id = New-VcfUpgradePrecheckEnvironmentId
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    return [Guid]::NewGuid().ToString('N').Substring(0, 12)
}
function Get-VcfUpgradePrecheckEnvironmentType {

    <#
        .SYNOPSIS
        Loads the environment type definitions from Data/EnvironmentTypes.json.

        .DESCRIPTION
        The file is an envelope of schemaVersion and types; a missing or different schemaVersion
        is rejected so a stale copy in the runtime data directory fails loudly. Each type has a
        label, a supported flag, an optional flatEndpointRole (the role kept in the legacy flat
        SddcManagerFqdn/SddcManagerUser fields), and endpoints (role name to required/list).

        .PARAMETER Path
        Path to EnvironmentTypes.json. Defaults to $env:VcfUpgradePrecheckBaseDirectory\Data\EnvironmentTypes.json,
        falling back to the module's bundled copy.

        .OUTPUTS
        [Hashtable] keyed by environment type.

        .EXAMPLE
        $types = Get-VcfUpgradePrecheckEnvironmentType
        $types['VCF9'].endpoints.Keys
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = $Path
    if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
        if (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            $candidate = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'Data/EnvironmentTypes.json'
            if (Test-Path -LiteralPath $candidate) { $resolvedPath = $candidate }
        }
        if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
            $resolvedPath = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'Data/EnvironmentTypes.json'
        }
    }

    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
        throw [System.InvalidOperationException]::new("Environment types file not found at `"$resolvedPath`". Re-run Initialize-VcfUpgradePrecheck -RefreshData.")
    }

    Test-VcfUpgradePrecheckStrictJson -Path $resolvedPath

    try {
        $raw = Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -AsHashtable -ErrorAction Stop
    } catch {
        throw [System.InvalidOperationException]::new("`"$resolvedPath`" is not valid JSON: $($_.Exception.Message)")
    }
    if (-not $raw.ContainsKey('schemaVersion') -or $raw['schemaVersion'] -ne $Script:ENVIRONMENT_TYPES_SCHEMA_VERSION -or -not $raw.ContainsKey('types')) {
        $foundVersion = if ($raw.ContainsKey('schemaVersion')) { $raw['schemaVersion'] } else { 'none' }
        throw [System.InvalidOperationException]::new("Environment types file `"$resolvedPath`" has schema version $foundVersion but this module requires version $($Script:ENVIRONMENT_TYPES_SCHEMA_VERSION). Re-run Initialize-VcfUpgradePrecheck -RefreshData to replace the stale data directory copy.")
    }
    return $raw['types']
}
function Get-VcfUpgradePrecheckEnvironmentEndpoint {

    <#
        .SYNOPSIS
        Returns the Fqdn/Username endpoint(s) an environment declares for a role.

        .DESCRIPTION
        For the environment type's flatEndpointRole this reads the legacy flat
        SddcManagerFqdn/SddcManagerUser fields; for every other role it reads
        Endpoints.<role>. A role declared as a list always returns an array. A role the
        environment does not declare returns $null (or an empty array for a list role).

        .PARAMETER Environment
        The environment object.

        .PARAMETER Role
        The endpoint role name (a key under the type's endpoints in EnvironmentTypes.json).

        .PARAMETER EnvironmentTypes
        Type definitions from Get-VcfUpgradePrecheckEnvironmentType. Loaded when omitted.

        .OUTPUTS
        [PSObject] with Fqdn and Username, an array of them for a list role, or $null.

        .EXAMPLE
        $vcenter = Get-VcfUpgradePrecheckEnvironmentEndpoint -Environment $environment -Role 'vcenter'
    #>

    [CmdletBinding()]
    [OutputType([PSObject], [Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Environment,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Role,
        [Parameter(Mandatory = $false)] [AllowNull()] [Hashtable]$EnvironmentTypes
    )

    if (-not $EnvironmentTypes) {
        $EnvironmentTypes = Get-VcfUpgradePrecheckEnvironmentType
    }
    $environmentType = if ([String]::IsNullOrWhiteSpace($Environment.EnvironmentType)) { 'VCF5' } else { $Environment.EnvironmentType }
    $typeDefinition = $EnvironmentTypes[$environmentType]
    if (-not $typeDefinition -or -not $typeDefinition.endpoints.ContainsKey($Role)) {
        throw [System.InvalidOperationException]::new("Environment type `"$environmentType`" has no endpoint role `"$Role`".")
    }
    $isList = [Bool]$typeDefinition.endpoints[$Role].list

    $endpoint = $null
    if ($typeDefinition.flatEndpointRole -eq $Role) {
        if (-not [String]::IsNullOrWhiteSpace($Environment.SddcManagerFqdn)) {
            $endpoint = [PSCustomObject]@{ Fqdn = $Environment.SddcManagerFqdn; Username = $Environment.SddcManagerUser }
        }
    } elseif ($Environment.Endpoints -and $Environment.Endpoints.PSObject.Properties.Name -contains $Role) {
        $endpoint = $Environment.Endpoints.$Role
    }

    if ($isList) {
        return , @(@($endpoint) | Where-Object { $_ })
    }
    return $endpoint
}
function Get-VcfUpgradePrecheckEnvironmentEndpointError {

    <#
        .SYNOPSIS
        Returns the validation errors for an environment's per-type endpoint fields.

        .DESCRIPTION
        A type with flatEndpointRole keeps that role in the flat SddcManagerFqdn/SddcManagerUser
        fields and rejects Endpoints; every other type carries its roles in Endpoints and rejects
        the flat fields. Unknown roles, missing required roles, and empty Fqdn/Username are errors. SsoDomains
        (an array of domain names) is accepted only on a role whose definition sets ssoDomains.

        .PARAMETER Environment
        The environment object.

        .PARAMETER EnvironmentType
        The environment's type key.

        .PARAMETER TypeDefinition
        The type's definition from Get-VcfUpgradePrecheckEnvironmentType.

        .OUTPUTS
        [String[]] error messages, empty when valid.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Environment,
        [Parameter(Mandatory = $true)] [String]$EnvironmentType,
        [Parameter(Mandatory = $true)] [Hashtable]$TypeDefinition
    )

    $errors = [System.Collections.Generic.List[String]]::new()
    $roles = $TypeDefinition.endpoints
    $endpointsObject = $Environment.Endpoints
    $declaredRoles = @()
    if ($endpointsObject) {
        $declaredRoles = @($endpointsObject.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' } | ForEach-Object { $_.Name })
    }

    if ($TypeDefinition.flatEndpointRole) {
        if ($declaredRoles.Count -gt 0) {
            $errors.Add("Endpoints is not accepted for EnvironmentType `"$EnvironmentType`"; use SddcManagerFqdn and SddcManagerUser.")
        }
        foreach ($field in @('SddcManagerFqdn', 'SddcManagerUser')) {
            if ([String]::IsNullOrWhiteSpace($Environment.$field)) {
                $errors.Add("$field must not be empty.")
            }
        }
        return $errors.ToArray()
    }

    foreach ($field in @('SddcManagerFqdn', 'SddcManagerUser')) {
        if (-not [String]::IsNullOrWhiteSpace($Environment.$field)) {
            $errors.Add("$field is not accepted for EnvironmentType `"$EnvironmentType`"; use Endpoints.")
        }
    }
    foreach ($declaredRole in $declaredRoles) {
        if (-not $roles.ContainsKey($declaredRole)) {
            $errors.Add("Endpoints has unknown role `"$declaredRole`" for EnvironmentType `"$EnvironmentType`".")
        }
    }
    foreach ($role in $roles.Keys) {
        $entries = @()
        if ($declaredRoles -contains $role) {
            $entries = @($endpointsObject.$role | Where-Object { $null -ne $_ })
        }
        if ($entries.Count -eq 0) {
            if ($roles[$role].required) {
                $errors.Add("Endpoints.$role is required.")
            }
            continue
        }
        if (-not $roles[$role].list -and $entries.Count -gt 1) {
            $errors.Add("Endpoints.$role must be a single object, not a list.")
        }
        foreach ($entry in $entries) {
            foreach ($field in @('Fqdn', 'Username')) {
                if ([String]::IsNullOrWhiteSpace($entry.$field)) {
                    $errors.Add("Endpoints.$role $field must not be empty.")
                } elseif ($entry.$field.StartsWith('-') -or $entry.$field.StartsWith('/')) {
                    $errors.Add("Endpoints.$role $field must not start with '-' or '/'.")
                }
            }
            $hasSsoDomains = $entry.PSObject.Properties.Name -contains 'SsoDomains'
            if (-not $roles[$role].ssoDomains) {
                if ($hasSsoDomains) {
                    $errors.Add("Endpoints.$role does not accept SsoDomains.")
                }
                continue
            }
            if ($hasSsoDomains) {
                foreach ($domain in @($entry.SsoDomains)) {
                    if ($domain -isnot [String] -or [String]::IsNullOrWhiteSpace($domain)) {
                        $errors.Add("Endpoints.$role SsoDomains must contain only non-empty domain names.")
                        break
                    }
                    if ($domain.StartsWith('-') -or $domain.StartsWith('/')) {
                        $errors.Add("Endpoints.$role SsoDomains must not start with '-' or '/'.")
                        break
                    }
                }
            }
        }
    }
    return $errors.ToArray()
}
function Test-VcfUpgradePrecheckEnvironmentIsValid {

    <#
        .SYNOPSIS
        Validates an environment's required fields.

        .DESCRIPTION
        Shared by Add-VcfUpgradePrecheckEnvironment and Set-VcfUpgradePrecheckEnvironment so both paths apply
        the same rules: Name must be non-empty and the per-type endpoint fields must satisfy
        Data/EnvironmentTypes.json (see Get-VcfUpgradePrecheckEnvironmentEndpointError). A known type that is
        not yet supported has its endpoints validated first, then fails the supported gate.

        .PARAMETER Environment
        The environment object to validate.

        .OUTPUTS
        [PSObject] with IsValid (bool) and Errors (string[]).

        .EXAMPLE
        $validation = Test-VcfUpgradePrecheckEnvironmentIsValid -Environment $environment
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Environment
    )

    $errors = [System.Collections.Generic.List[String]]::new()

    if ([String]::IsNullOrWhiteSpace($Environment.Name)) {
        $errors.Add('Name must not be empty.')
    }
    $environmentType = $Environment.EnvironmentType
    if ([String]::IsNullOrWhiteSpace($environmentType)) {
        $environmentType = 'VCF5'
    }
    $environmentTypes = Get-VcfUpgradePrecheckEnvironmentType
    $typeDefinition = $environmentTypes[$environmentType]
    if (-not $typeDefinition) {
        $errors.Add("EnvironmentType `"$environmentType`" is not yet supported.")
    } else {
        foreach ($endpointError in (Get-VcfUpgradePrecheckEnvironmentEndpointError -Environment $Environment -EnvironmentType $environmentType -TypeDefinition $typeDefinition)) {
            $errors.Add($endpointError)
        }
    }

    foreach ($integration in @($Environment.Integrations)) {
        if (-not $integration) {
            continue
        }
        if ([String]::IsNullOrWhiteSpace($integration.Type)) {
            $errors.Add('Each integration must have a Type.')
        }
        if ($integration.SharedCredentials -and [String]::IsNullOrWhiteSpace($integration.Username)) {
            $errors.Add("Integration `"$($integration.Type)`" has SharedCredentials enabled but no Username.")
        }
        $endpoints = @($integration.Endpoints)
        if ($endpoints.Count -eq 0) {
            $errors.Add("Integration `"$($integration.Type)`" must have at least one endpoint.")
        }
        foreach ($endpoint in $endpoints) {
            if ([String]::IsNullOrWhiteSpace($endpoint.Name)) {
                $errors.Add("Integration `"$($integration.Type)`" has an endpoint with no Name.")
            }
            if ([String]::IsNullOrWhiteSpace($endpoint.Fqdn)) {
                $errors.Add("Integration `"$($integration.Type)`" endpoint `"$($endpoint.Name)`" has no Fqdn.")
            }
            if (-not $integration.SharedCredentials -and [String]::IsNullOrWhiteSpace($endpoint.Username)) {
                $errors.Add("Integration `"$($integration.Type)`" endpoint `"$($endpoint.Name)`" has no Username (SharedCredentials is disabled, so each endpoint needs its own).")
            }
        }
    }

    if ($typeDefinition -and -not $typeDefinition.supported) {
        $errors.Add("EnvironmentType `"$environmentType`" is not yet supported.")
    }

    return [PSCustomObject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = $errors.ToArray()
    }
}
function Add-VcfUpgradePrecheckEnvironment {

    <#
        .SYNOPSIS
        Creates and persists a new saved environment.

        .PARAMETER Name
        Friendly display name.

        .PARAMETER EnvironmentType
        Connection mode for this environment, a key of Data/EnvironmentTypes.json. Only 'VCF5'
        (SDDC-Manager-brokered) is currently supported.

        .PARAMETER SddcManagerFqdn
        SDDC Manager FQDN. Required for a VCF5 environment; rejected for other types.

        .PARAMETER SddcManagerUser
        SDDC Manager username. Required for a VCF5 environment; rejected for other types.

        .PARAMETER Endpoints
        Per-role endpoints for a type without a flat endpoint role: an object keyed by role, each
        value an object with Fqdn and Username (an array of them for a list role).

        .PARAMETER EnableRootCredentialChecks
        Whether checks that require the SDDC Manager appliance root credential (VMware Tools
        guest operations) should be offered/run for this environment.

        .PARAMETER Path
        Path to environments.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .OUTPUTS
        [PSObject] the newly created environment.

        .EXAMPLE
        Add-VcfUpgradePrecheckEnvironment -Name 'Production East' -SddcManagerFqdn 'sddc.example.com' -SddcManagerUser 'administrator@vsphere.local'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$EnvironmentType = 'VCF5',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Endpoints,
        [Parameter(Mandatory = $false)] [Bool]$EnableRootCredentialChecks = $false,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Integrations = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = Resolve-VcfUpgradePrecheckEnvironmentsPath -Path $Path
    Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path $resolvedPath -Action {
        $environments = [System.Collections.Generic.List[Object]]::new()
        # @(...) wraps the call before assignment - Get-VcfUpgradePrecheckEnvironment returning an empty
        # array is otherwise unrolled to $null by PowerShell's pipeline output semantics, which would
        # make AddRange($null) throw ([Object[]]$null stays $null, it does not coerce to an empty
        # array the way @($null-returning-call) does).
        $environments.AddRange(@(Get-VcfUpgradePrecheckEnvironment -Path $resolvedPath -SettingsPath (Resolve-VcfUpgradePrecheckSettingsPathSibling -EnvironmentsPath $resolvedPath)))

        $now = (Get-Date).ToUniversalTime().ToString('o')
        $fields = [Ordered]@{
            Id              = New-VcfUpgradePrecheckEnvironmentId
            Name            = $Name
            EnvironmentType = $EnvironmentType
        }
        if (-not [String]::IsNullOrWhiteSpace($SddcManagerFqdn) -or -not [String]::IsNullOrWhiteSpace($SddcManagerUser)) {
            $fields['SddcManagerFqdn'] = $SddcManagerFqdn
            $fields['SddcManagerUser'] = $SddcManagerUser
        }
        if ($Endpoints) {
            $fields['Endpoints'] = if ($Endpoints -is [System.Collections.IDictionary]) { [PSCustomObject]$Endpoints } else { $Endpoints }
        }
        $fields['EnableRootCredentialChecks'] = $EnableRootCredentialChecks
        $fields['Integrations'] = @($Integrations)
        $fields['CreatedAt'] = $now
        $fields['UpdatedAt'] = $now
        $newEnvironment = [PSCustomObject]$fields

        $validation = Test-VcfUpgradePrecheckEnvironmentIsValid -Environment $newEnvironment
        if (-not $validation.IsValid) {
            throw [System.InvalidOperationException]::new("Cannot add environment: $($validation.Errors -join ' ')")
        }

        $environments.Add($newEnvironment)
        Save-VcfUpgradePrecheckEnvironment -Environments $environments.ToArray() -Path $resolvedPath
        return $newEnvironment
    }
}
function Set-VcfUpgradePrecheckEnvironment {

    <#
        .SYNOPSIS
        Updates and persists an existing saved environment's fields.

        .DESCRIPTION
        Only fields actually supplied by the caller are changed - $PSBoundParameters is checked
        rather than defaulting every parameter, so a partial update (e.g. renaming only) does not
        clobber the other fields with empty defaults.

        .PARAMETER Id
        Id of the environment to update.

        .PARAMETER Name
        New friendly display name.

        .PARAMETER EnvironmentType
        New connection mode, a key of Data/EnvironmentTypes.json. Only 'VCF5' is currently supported.

        .PARAMETER SddcManagerFqdn
        New SDDC Manager FQDN.

        .PARAMETER SddcManagerUser
        New SDDC Manager username.

        .PARAMETER Endpoints
        New per-role endpoints (replaces the existing Endpoints); see Add-VcfUpgradePrecheckEnvironment.

        .PARAMETER EnableRootCredentialChecks
        New root-credential-checks setting.

        .PARAMETER Path
        Path to environments.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .OUTPUTS
        [PSObject] the updated environment.

        .EXAMPLE
        Set-VcfUpgradePrecheckEnvironment -Id 'a1b2c3d4e5f6' -Name 'Production East (renamed)'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Id,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Name = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentType = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Endpoints,
        [Parameter(Mandatory = $false)] [Bool]$EnableRootCredentialChecks,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Integrations,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = Resolve-VcfUpgradePrecheckEnvironmentsPath -Path $Path
    $updates = $PSBoundParameters
    Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path $resolvedPath -Action {
        $environments = @(Get-VcfUpgradePrecheckEnvironment -Path $resolvedPath -SettingsPath (Resolve-VcfUpgradePrecheckSettingsPathSibling -EnvironmentsPath $resolvedPath))
        $matchesById = @($environments | Where-Object { $_.Id -eq $Id })
        if ($matchesById.Count -ne 1) {
            throw [System.InvalidOperationException]::new("No environment found with id `"$Id`".")
        }
        $existing = $matchesById[0]

        if ($updates.ContainsKey('Name')) { $existing.Name = $Name }
        if ($updates.ContainsKey('EnvironmentType')) {
            if ($existing.PSObject.Properties.Name -contains 'EnvironmentType') {
                $existing.EnvironmentType = $EnvironmentType
            } else {
                $existing | Add-Member -MemberType NoteProperty -Name EnvironmentType -Value $EnvironmentType
            }
        }
        foreach ($flatField in @('SddcManagerFqdn', 'SddcManagerUser')) {
            if ($updates.ContainsKey($flatField)) {
                $existing | Add-Member -MemberType NoteProperty -Name $flatField -Value $updates[$flatField] -Force
            }
        }
        if ($updates.ContainsKey('Endpoints')) {
            $endpointsValue = if ($Endpoints -is [System.Collections.IDictionary]) { [PSCustomObject]$Endpoints } else { $Endpoints }
            $existing | Add-Member -MemberType NoteProperty -Name Endpoints -Value $endpointsValue -Force
        }
        if ($updates.ContainsKey('EnableRootCredentialChecks')) { $existing.EnableRootCredentialChecks = $EnableRootCredentialChecks }
        if ($updates.ContainsKey('Integrations')) {
            if ($existing.PSObject.Properties.Name -contains 'Integrations') {
                $existing.Integrations = @($Integrations)
            } else {
                $existing | Add-Member -MemberType NoteProperty -Name Integrations -Value @($Integrations)
            }
        }
        $existing.UpdatedAt = (Get-Date).ToUniversalTime().ToString('o')

        $validation = Test-VcfUpgradePrecheckEnvironmentIsValid -Environment $existing
        if (-not $validation.IsValid) {
            throw [System.InvalidOperationException]::new("Cannot update environment: $($validation.Errors -join ' ')")
        }

        Save-VcfUpgradePrecheckEnvironment -Environments $environments -Path $resolvedPath
        return $existing
    }
}
function Remove-VcfUpgradePrecheckEnvironment {

    <#
        .SYNOPSIS
        Removes and persists the removal of a saved environment.

        .PARAMETER Id
        Id of the environment to remove.

        .PARAMETER Path
        Path to environments.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .OUTPUTS
        None.

        .EXAMPLE
        Remove-VcfUpgradePrecheckEnvironment -Id 'a1b2c3d4e5f6'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Id,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = Resolve-VcfUpgradePrecheckEnvironmentsPath -Path $Path
    Invoke-VcfUpgradePrecheckWorkspaceFileTransaction -Path $resolvedPath -Action {
        $environments = @(Get-VcfUpgradePrecheckEnvironment -Path $resolvedPath -SettingsPath (Resolve-VcfUpgradePrecheckSettingsPathSibling -EnvironmentsPath $resolvedPath))
        $remaining = @($environments | Where-Object { $_.Id -ne $Id })
        if ($remaining.Count -eq $environments.Count) {
            throw [System.InvalidOperationException]::new("No environment found with id `"$Id`".")
        }

        Save-VcfUpgradePrecheckEnvironment -Environments $remaining -Path $resolvedPath
    }
}
function Resolve-VcfUpgradePrecheckEnvironmentsPath {

    <#
        .SYNOPSIS
        Resolves the effective environments.json path.

        .DESCRIPTION
        Internal helper shared by every function in this file - not exported (absent from
        VcfUpgradePrecheck.psd1's FunctionsToExport), matching how path-resolution logic elsewhere
        in this module is inlined per-function rather than sharing an unexported helper; separated
        here only because five functions in this file all need the identical resolution.

        .PARAMETER Path
        Explicit override. When empty, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\environments.json.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    if ([String]::IsNullOrWhiteSpace($Path)) {
        if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            throw [System.InvalidOperationException]::new('No environments.json path was provided and $env:VcfUpgradePrecheckBaseDirectory is not set.')
        }
        $Path = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath (Join-Path -Path $Script:CHECK_CONFIG_DIR_NAME -ChildPath $Script:CHECK_ENVIRONMENTS_FILE_NAME)
    }

    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}
function Resolve-VcfUpgradePrecheckSettingsPathSibling {

    <#
        .SYNOPSIS
        Resolves the settings.json path that lives alongside a given (already-resolved)
        environments.json path.

        .DESCRIPTION
        Add-/Set-/Remove-VcfUpgradePrecheckEnvironment must pass this to Get-VcfUpgradePrecheckEnvironment's
        -SettingsPath explicitly rather than letting it default - Get-VcfUpgradePrecheckSetting's own
        default falls back to $env:VcfUpgradePrecheckBaseDirectory, which is only correct when
        -EnvironmentsPath also came from that same env var. Calling
        Add-VcfUpgradePrecheckEnvironment with an explicit -Path elsewhere (e.g. a test's own tempdir, or
        any caller not using the default base directory) still silently migrated the ambient
        default settings.json's SddcManagerFqdn/User into the explicitly-targeted environments
        file, mixing two unrelated targets. Deriving the sibling path from the resolved
        environments path instead keeps both files scoped to the same base directory in every
        case, matching Get-VcfUpgradePrecheckSetting' own default when neither override is given.

        .PARAMETER EnvironmentsPath
        The already-resolved (non-empty) environments.json path.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EnvironmentsPath
    )

    return Join-Path -Path (Split-Path -Path $EnvironmentsPath -Parent) -ChildPath $Script:CHECK_SETTINGS_FILE_NAME
}

#endregion Environments
