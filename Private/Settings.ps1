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
#region Settings

$script:nsxPowerCliRequirements = $null

function Resolve-VcfUpgradePrecheckAllowInsecureTls {

    <#
        .SYNOPSIS
        Resolves whether this run should accept untrusted/self-signed TLS certificates.

        .DESCRIPTION
        VcfUpgradePrecheck has no setting of its own for this - the decision is derived from PowerCLI's own
        InvalidCertificateAction setting, so every connector (Connect-VIServer,
        Connect-VcfOpsServer, and the hand-written REST helpers for Aria Automation/VRSLCM/NSX
        Manager) makes the same choice an operator already made once via
        `Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction Ignore` (lab,
        self-signed certificates) or the default `Fail`/`Warn` (production).

        Reads scopes in PowerCLI's own documented precedence order - Session (highest), then
        User, then AllUsers (lowest) - and uses the first scope with an explicit
        InvalidCertificateAction, logging which scope supplied it. This matters because Session
        is per-process/in-memory only and never persisted to disk, so it is frequently unset in
        a launcher subprocess even when an operator's interactive shell reports it set.

        When $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS is set ('true'/'false'), that value is used
        directly instead of re-reading PowerCLI configuration. Start-VcfUpgradePrecheckServer (Tools.ps1)
        sets it once, in the operator's own interactive session, and the Python server pins it
        for every check run for the rest of its process lifetime - each run otherwise launches a
        fresh "pwsh -NoProfile -NonInteractive" subprocess that does not reliably see the same
        InvalidCertificateAction value that session reports.

        Logs the resolved value unconditionally as ADVISORY, not only when insecure TLS is allowed,
        since that is the most common source of "a check accepted/rejected an untrusted cert
        unexpectedly". Never throws - a failed read defaults to $false (secure).

        .OUTPUTS
        [Bool] $true when untrusted/self-signed certificates should be accepted this run.

        .EXAMPLE
        $allowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Tls is an acronym, not a plural.')]
    [CmdletBinding()]
    [OutputType([Bool])]
    Param ()

    if ($env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'true' -or $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'false') {
        $allowInsecureTls = $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'true'
        Write-LogMessage -Type ADVISORY -Message "TLS certificate validation is $(if ($allowInsecureTls) { 'off' } else { 'on' }) (VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS). Self-signed certificates will be $(if ($allowInsecureTls) { 'accepted' } else { 'rejected' })."
        return $allowInsecureTls
    }

    $allowInsecureTls = $false
    try {
        $resolvedScope = $null
        $invalidCertificateAction = $null
        foreach ($scope in @('Session', 'User', 'AllUsers')) {
            $scopeAction = (Get-PowerCLIConfiguration -Scope $scope -ErrorAction Stop).InvalidCertificateAction
            if (-not [String]::IsNullOrWhiteSpace($scopeAction) -and $scopeAction -ne 'Unset') {
                $resolvedScope = $scope
                $invalidCertificateAction = $scopeAction
                break
            }
        }

        $allowInsecureTls = $invalidCertificateAction -eq 'Ignore'
        $tlsState = if ($allowInsecureTls) { 'off' } else { 'on' }
        $certOutcome = if ($allowInsecureTls) { 'accepted' } else { 'rejected' }
        $tlsSource = if ($null -eq $resolvedScope) { 'PowerCLI not set' } else { "PowerCLI $invalidCertificateAction, $resolvedScope scope" }
        Write-LogMessage -Type ADVISORY -Message "TLS certificate validation is $tlsState ($tlsSource). Self-signed certificates will be $certOutcome."
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read PowerCLI's InvalidCertificateAction (defaulting to secure - untrusted certificates will NOT be accepted this run): $($_.Exception.Message)"
    }

    return $allowInsecureTls
}
function Get-VcfUpgradePrecheckSetting {

    <#
        .SYNOPSIS
        Loads and validates settings.json.

        .DESCRIPTION
        settings.json may only carry SddcManagerFqdn and SddcManagerUser - per requirements,
        the password is never persisted to disk and is always resolved separately (see
        Get-VcfUpgradePrecheckCredential). Returns $null if Path does not exist so callers can fall
        back entirely to interactive/explicit-parameter input.

        Whether untrusted/self-signed certificates are accepted is not a settings.json key at
        all - it is derived from PowerCLI's own InvalidCertificateAction setting (see
        Invoke-VcfUpgradePrecheck in Orchestrator.ps1), so it is intentionally absent from this function's
        output.

        .PARAMETER Path
        Path to settings.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\settings.json.

        .OUTPUTS
        [PSCustomObject] with SddcManagerFqdn/SddcManagerUser, or $null if no settings file
        exists.

        .EXAMPLE
        $settings = Get-VcfUpgradePrecheckSetting -Path '~/VcfUpgradePrecheck/Config/settings.json'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = $Path
    if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
        if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            return $null
        }
        $resolvedPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath (Join-Path -Path $Script:CHECK_CONFIG_DIR_NAME -ChildPath $Script:CHECK_SETTINGS_FILE_NAME)
    }

    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
        Write-LogMessage -Type DEBUG -Message "No settings file found at `"$resolvedPath`" - will rely on explicit parameters or interactive prompts."
        return $null
    }

    try {
        $raw = Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop
    } catch {
        throw [System.InvalidOperationException]::new("Failed to parse settings file `"$resolvedPath`": $($_.Exception.Message)")
    }

    if ('SddcManagerPassword' -in $raw.PSObject.Properties.Name) {
        Write-LogMessage -Type WARNING -Message "settings.json at `"$resolvedPath`" contains an SddcManagerPassword field. This value will be ignored - VcfUpgradePrecheck never reads a password from disk."
    }

    $missingKeys = @('SddcManagerFqdn', 'SddcManagerUser') | Where-Object { [String]::IsNullOrWhiteSpace($raw.$_) }
    if ($missingKeys.Count -gt 0) {
        throw [System.InvalidOperationException]::new("Settings file `"$resolvedPath`" is missing required key(s): $($missingKeys -join ', ')")
    }

    return [PSCustomObject]@{
        SddcManagerFqdn = $raw.SddcManagerFqdn
        SddcManagerUser = $raw.SddcManagerUser
    }
}
function Get-VcfUpgradePrecheckThemePreference {

    <#
        .SYNOPSIS
        Resolves the browser's saved dark/light theme preference from settings.json.

        .DESCRIPTION
        Tools/vcf-upgrade-precheck-ui.html persists the user's theme toggle to settings.json's Theme key via
        /api/settings so the browser report reopens in the same theme. Export-VcfUpgradePrecheckReportHtml
        reads it back through this function so the static Findings-folder report matches - without
        it, the static report always renders in the CSS default (light) regardless of what the user
        last chose. Falls back to 'light' (the CSS default) whenever settings.json is missing,
        unreadable, or has no recognised Theme value, so a bad read degrades to the existing
        behaviour rather than throwing.

        .PARAMETER Path
        Path to settings.json. When omitted, resolved from
        $env:VcfUpgradePrecheckBaseDirectory\Config\settings.json.

        .OUTPUTS
        [String] either 'light' or 'dark'.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = $Path
    if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
        if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            return 'light'
        }
        $resolvedPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath (Join-Path -Path $Script:CHECK_CONFIG_DIR_NAME -ChildPath $Script:CHECK_SETTINGS_FILE_NAME)
    }

    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
        return 'light'
    }

    try {
        $raw = Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "Failed to read theme preference from `"$resolvedPath`": $($_.Exception.Message). Defaulting to light."
        return 'light'
    }

    if ($raw.Theme -eq 'dark') {
        return 'dark'
    }
    return 'light'
}
function Get-VcfUpgradePrecheckCredential {

    <#
        .SYNOPSIS
        Resolves the SDDC Manager FQDN, username, and password to connect with.

        .DESCRIPTION
        Precedence for Fqdn/User: explicit parameter > settings.json > interactive Read-Host.
        The Password is NEVER read from or written to settings.json - if not passed explicitly
        as a SecureString, the operator is always prompted via Read-Host -AsSecureString.

        .PARAMETER Settings
        Result of Get-VcfUpgradePrecheckSetting, or $null.

        .PARAMETER SddcManagerFqdn
        Explicit FQDN override.

        .PARAMETER SddcManagerUser
        Explicit username override.

        .PARAMETER SddcManagerPassword
        Explicit SecureString override. When omitted, the operator is prompted.

        .OUTPUTS
        [PSCustomObject] with Fqdn, User, Password (SecureString).

        .EXAMPLE
        $cred = Get-VcfUpgradePrecheckCredential -Settings $settings
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Settings = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$SddcManagerPassword = $null
    )

    $fqdn = $SddcManagerFqdn
    if ([String]::IsNullOrWhiteSpace($fqdn)) { $fqdn = $Settings.SddcManagerFqdn }
    while ([String]::IsNullOrWhiteSpace($fqdn)) {
        $fqdn = Read-Host -Prompt 'Enter the SDDC Manager FQDN'
    }

    $user = $SddcManagerUser
    if ([String]::IsNullOrWhiteSpace($user)) { $user = $Settings.SddcManagerUser }
    while ([String]::IsNullOrWhiteSpace($user)) {
        $user = Read-Host -Prompt 'Enter the SDDC Manager username'
    }

    $password = $SddcManagerPassword
    if ($null -eq $password) {
        $password = Read-Host -Prompt "Enter the password for $user@$fqdn" -AsSecureString
    }
    if ($password.Length -eq 0) {
        throw [System.InvalidOperationException]::new('SDDC Manager password must not be empty.')
    }

    return [PSCustomObject]@{
        Fqdn     = $fqdn
        User     = $user
        Password = $password
    }
}
function Get-VcfUpgradePrecheckPersistedVIServerMode {

    <#
        .SYNOPSIS
        Returns the PowerCLI DefaultVIServerMode a freshly launched PowerShell process will use.

        .DESCRIPTION
        Every scan runs in a new "pwsh -NoProfile -NonInteractive" process that never sees a
        Session-scope change made in the operator's interactive shell. Only the persisted User and
        AllUsers scopes carry over, with User taking precedence. Reading those scopes reports what
        the scan process will actually use.

        .OUTPUTS
        [String] 'Multiple', 'Single', or 'Unset' when neither scope overrides the default.

        .EXAMPLE
        Get-VcfUpgradePrecheckPersistedVIServerMode
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    foreach ($scope in 'User', 'AllUsers') {
        $scopeMode = [String](Get-PowerCLIConfiguration -Scope $scope -ErrorAction Stop).DefaultVIServerMode
        if (-not [String]::IsNullOrWhiteSpace($scopeMode) -and $scopeMode -ne 'Unset') {
            return $scopeMode
        }
    }
    return 'Unset'
}
function Assert-VcfUpgradePrecheckPowerCliCommand {
    <#
        .SYNOPSIS
        Verifies that a required PowerCLI command can be resolved.
        .DESCRIPTION
        Allows normal command autoloading and reports a local SDK installation problem
        before a missing command can be mistaken for an endpoint authentication failure.
        .PARAMETER CommandName
        Required SDK command name.
        .PARAMETER ModuleName
        SDK module that supplies the command.
        .EXAMPLE
        Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Connect-VcfOpsServer' -ModuleName 'VMware.Sdk.Vcf.Ops'
        .NOTES
        Throws InvalidOperationException when the command is unavailable. Does not connect to an endpoint.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CommandName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ModuleName
    )

    if (-not (Get-Command -Name $CommandName -ErrorAction SilentlyContinue)) {
        throw [System.InvalidOperationException]::new("Required PowerCLI command '$CommandName' is unavailable. The '$ModuleName' SDK module is missing, cannot load, or conflicts with another installed version. This is a local PowerCLI dependency problem. In a fresh PowerShell 7 window, run: Import-Module -Name $ModuleName -ErrorAction Stop. Repair the VCF.PowerCLI installation using a consistent module set, remove conflicting VMware 13.3 modules, then restart VCF Upgrade PreCheck and its PowerShell processes.")
    }
}
function Assert-VcfUpgradePrecheckNsxPowerCli {
    <#
        .SYNOPSIS
        Verifies the NSX Policy SDK loaded in the current PowerShell session.
        .DESCRIPTION
        Reads the NSX SDK versions pinned by the highest discoverable VCF.PowerCLI
        bundle once per module session and checks the loaded SDK before sign-in.
        .EXAMPLE
        Assert-VcfUpgradePrecheckNsxPowerCli
    #>

    [CmdletBinding()]
    Param ()

    $policyModule = 'VMware.Sdk.Nsx.Policy'
    $initializeModule = 'VMware.Sdk.Nsx.Policy.Initialize'
    $guidance = 'Repair the VCF PowerCLI installation and restart VCF Upgrade PreCheck in a fresh PowerShell 7 session.'
    if (-not $script:nsxPowerCliRequirements) {
        try {
            $bundle = Get-Module -ListAvailable -Name 'VCF.PowerCLI' -ErrorAction Stop |
                Sort-Object -Property Version -Descending | Select-Object -First 1
            if (-not $bundle) {
                throw [System.InvalidOperationException]::new('VCF.PowerCLI was not found on the PowerShell module search path.')
            }
            $manifest = Import-PowerShellDataFile -LiteralPath $bundle.Path -ErrorAction Stop
            $versions = @{}
            foreach ($dependency in $manifest.RequiredModules) {
                if ($dependency -is [System.Collections.IDictionary] -and
                    ($dependency.ModuleName -like "$policyModule*" -or $dependency.ModuleName -eq 'VMware.OpenAPI') -and
                    $dependency.RequiredVersion) {
                    $versions[$dependency.ModuleName] = [Version]$dependency.RequiredVersion
                }
            }
            if (-not ($versions.ContainsKey($policyModule) -and $versions.ContainsKey($initializeModule))) {
                throw [System.InvalidOperationException]::new("The VCF.PowerCLI manifest at '$($bundle.Path)' does not pin versions for both NSX Policy SDK modules.")
            }
            $script:nsxPowerCliRequirements = @{ BundleVersion = $bundle.Version; Versions = $versions }
        } catch {
            throw [System.InvalidOperationException]::new("NSX PowerCLI dependency validation failed. $($_.Exception.Message) $guidance", $_.Exception)
        }
    }

    $expected = $script:nsxPowerCliRequirements
    $loadFailure = $null
    try {
        if (-not (Get-Module -Name $policyModule)) {
            Import-Module -Name $policyModule -ErrorAction Stop
        }
        $connectCommand = Get-Command -Name 'Connect-NsxServer' -ErrorAction Stop
    } catch {
        $loadFailure = $_.Exception
    }

    $mismatches = @(foreach ($module in Get-Module -All -Name "$policyModule*", 'VMware.OpenAPI') {
        $requiredVersion = $expected.Versions[$module.Name]
        if ($requiredVersion -and $module.Version -ne $requiredVersion) {
            "$($module.Name) expected $requiredVersion, loaded $($module.Version) from '$($module.Path)'."
        }
    })
    if ($mismatches.Count -gt 0) {
        $details = ($mismatches | Sort-Object -Unique) -join ' '
        throw [System.InvalidOperationException]::new("NSX PowerCLI dependency validation failed for VCF.PowerCLI $($expected.BundleVersion). $details $guidance", $loadFailure)
    }
    if ($loadFailure) {
        throw [System.InvalidOperationException]::new("NSX PowerCLI dependency validation failed. VCF.PowerCLI $($expected.BundleVersion) requires $policyModule $($expected.Versions[$policyModule]). $($loadFailure.Message) $guidance", $loadFailure)
    }
    $initializeVersion = $expected.Versions[$initializeModule]
    if ($connectCommand.ModuleName -ne $initializeModule -or $connectCommand.Version -ne $initializeVersion) {
        $commandPath = ''
        if ($connectCommand.Module) { $commandPath = $connectCommand.Module.Path }
        throw [System.InvalidOperationException]::new("NSX PowerCLI dependency validation failed. VCF.PowerCLI $($expected.BundleVersion) requires Connect-NsxServer from $initializeModule $initializeVersion. PowerShell resolved source '$($connectCommand.Source)', version '$($connectCommand.Version)', path '$commandPath'. $guidance")
    }
}
function Test-VcfUpgradePrecheckDependency {

    <#
        .SYNOPSIS
        Checks that VcfUpgradePrecheck's prerequisites are present before initializing.

        .DESCRIPTION
        Collects every unmet requirement before returning, rather than failing fast on the first miss, so
        a user sees the full remediation list in one pass. PowerShell version, a loadable VCF PowerCLI
        Core module, and PowerCLI's persisted DefaultVIServerMode are hard requirements (checks cannot run
        without them - VCF Upgrade PreCheck connects to more than one vCenter Server in the same session).
        Python 3.13 or later is also a hard requirement: a missing, outdated, or unreadable
        interpreter makes IsSatisfied false. Discoverable VMware 13.3 modules also block
        initialization because their SDK assemblies conflict with VCF PowerCLI 9.

        .OUTPUTS
        [PSObject] with IsSatisfied (bool, considers only hard requirements) and Findings
        (string[], one message per unmet requirement).

        .EXAMPLE
        $deps = Test-VcfUpgradePrecheckDependency
        if (-not $deps.IsSatisfied) { $deps.Findings | ForEach-Object { Write-LogMessage -Type WARNING -Message $_ } }
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    $findings = [System.Collections.Generic.List[String]]::new()
    $hardRequirementsMet = $true
    $minimumPowerShellVersion = [Version]'7.4'
    $minimumPythonVersion = [Version]'3.13'

    if ($PSVersionTable.PSVersion -lt $minimumPowerShellVersion) {
        $findings.Add("PowerShell $minimumPowerShellVersion or later is required (found $($PSVersionTable.PSVersion)). Install a current PowerShell release from https://github.com/PowerShell/PowerShell.")
        $hardRequirementsMet = $false
    }

    $vcfPowerCli = Get-Module -ListAvailable -Name 'VCF.PowerCLI' -ErrorAction SilentlyContinue | Sort-Object -Property Version -Descending | Select-Object -First 1
    if (-not $vcfPowerCli) {
        $findings.Add('VCF.PowerCLI 9.0 or newer is required and was not found. Follow https://developer.broadcom.com/powercli/installation-guide to install it, including offline installation.')
        $hardRequirementsMet = $false
    }

    $conflictingModules = @(Get-Module -ListAvailable -All -Name 'VMware.*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Version.Major -eq 13 -and $_.Version.Minor -eq 3 } |
        Sort-Object -Property Name, Version, Path -Unique)
    if ($conflictingModules.Count -gt 0) {
        $hardRequirementsMet = $false
    }

    if ($vcfPowerCli -and $conflictingModules.Count -eq 0) {
        try {
            $powerCliOperation = 'load VMware.VimAutomation.Core'
            Import-Module -Name 'VMware.VimAutomation.Core' -ErrorAction Stop
            $powerCliOperation = 'read the persisted PowerCLI configuration'
            $viServerMode = Get-VcfUpgradePrecheckPersistedVIServerMode
            if ($viServerMode -ne 'Multiple') {
                $findings.Add("PowerCLI DefaultVIServerMode is `"$viServerMode`" at User/AllUsers scope, not `"Multiple`" (required to connect to more than one vCenter Server; scans run in separate PowerShell processes that ignore Session-scope changes). Run: Set-PowerCLIConfiguration -DefaultVIServerMode Multiple -Scope User")
                $hardRequirementsMet = $false
            }
        } catch {
            $findings.Add("VCF.PowerCLI $($vcfPowerCli.Version) was found, but VCF Upgrade PreCheck could not $powerCliOperation. $($_.Exception.Message) Use a fresh PowerShell 7 window to verify the installation with Import-Module -Name VMware.VimAutomation.Core -ErrorAction Stop. For installation repair, see https://developer.broadcom.com/powercli/installation-guide.")
            $hardRequirementsMet = $false
        }
    }

    $pythonPath = $null
    try {
        $pythonPath = Find-VcfUpgradePrecheckPythonInterpreter
    } catch {
        $findings.Add("Python $minimumPythonVersion or later is required and was not found. Install it from https://www.python.org/downloads/ and add its installation directory to PATH, or configure PowerCLI PythonPath (see Installing Python in Docs/README.html).")
        $hardRequirementsMet = $false
    }
    if ($pythonPath) {
        try {
            $versionOutput = & $pythonPath '--version' 2>&1
            if ($versionOutput -match '(\d+)\.(\d+)\.(\d+)') {
                $foundVersion = [Version]"$($Matches[1]).$($Matches[2]).$($Matches[3])"
                if ($foundVersion -lt $minimumPythonVersion) {
                    $findings.Add("Python $minimumPythonVersion or later is required (found $foundVersion). Install a current release from https://www.python.org/downloads/ (see Installing Python in Docs/README.html).")
                    $hardRequirementsMet = $false
                }
            } else {
                $findings.Add("Could not determine the Python version at `"$pythonPath`": --version did not return a recognizable version.")
                $hardRequirementsMet = $false
            }
        } catch {
            $findings.Add("Could not determine the Python version at `"$pythonPath`": $($_.Exception.Message)")
            $hardRequirementsMet = $false
        }
    }

    if ($conflictingModules.Count -gt 0) {
        $backupScript = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'Tools/Recovery/Backup-VcfPowerCliConflict.ps1'
        $quotedBackupScript = $backupScript -replace "['\u2018\u2019\u201A\u201B]", '$0$0'
        $moduleLabel = 'module copies'
        if ($conflictingModules.Count -eq 1) { $moduleLabel = 'module copy' }
        $findings.Add((@(
            "Found $($conflictingModules.Count) conflicting VMware PowerCLI 13.3 $moduleLabel."
            $conflictingModules | ForEach-Object { "  $($_.Path)" }
            'Close VCF Upgrade PreCheck and all PowerCLI sessions. Open a fresh PowerShell 7 window with pwsh -NoProfile. On Windows, use Run as administrator for system-wide modules.'
            'Run the command below, review the backup summary, and type BACKUP to move the folders. Add -Details to see each path.'
            "  & '$quotedBackupScript'"
        ) -join [Environment]::NewLine))
    }

    return [PSCustomObject]@{
        IsSatisfied = $hardRequirementsMet
        Findings    = $findings.ToArray()
    }
}
function Test-VcfUpgradePrecheckModuleUpdate {

    <#
        .SYNOPSIS
        Checks whether a newer VcfUpgradePrecheck version is published on the PowerShell Gallery.

        .DESCRIPTION
        Queries the PowerShell Gallery (NuGet v2 OData query against
        https://www.powershellgallery.com/api/v2/FindPackagesById()). This is explicitly
        provisional: the project's actual plan is a private depot for distributing this module,
        not the public PowerShell Gallery (VcfUpgradePrecheck may never be published there at all) - so
        this check fails silently (returns UpdateAvailable=$false, Error populated) on any
        network/parse failure rather than treating "can't reach the Gallery" as noteworthy in an
        air-gapped lab environment, which is the expected common case, not an error condition
        worth alarming the user about. Never called automatically - opt-in only.

        .OUTPUTS
        [PSObject] with CurrentVersion, LatestVersion, UpdateAvailable, GalleryUrl, Error.

        .EXAMPLE
        Test-VcfUpgradePrecheckModuleUpdate
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    $currentVersion = $Script:VcfUpgradePrecheckVersion
    $galleryUrl = 'https://www.powershellgallery.com/packages/VcfUpgradePrecheck'

    try {
        $apiUrl = "https://www.powershellgallery.com/api/v2/FindPackagesById()?id='VcfUpgradePrecheck'&`$orderby=Version%20desc&`$top=1"
        [Xml]$response = Invoke-RestMethod -Uri $apiUrl -Method Get -ErrorAction Stop
        $versionNode = $response.feed.entry.properties.Version
        if (-not $versionNode) {
            return [PSCustomObject]@{ CurrentVersion = $currentVersion; LatestVersion = $null; UpdateAvailable = $false; GalleryUrl = $galleryUrl; Error = 'VcfUpgradePrecheck is not published on the PowerShell Gallery (expected - this project plans to use a private depot instead).' }
        }

        $latestVersion = [Version]$versionNode
        $updateAvailable = $latestVersion -gt [Version]$currentVersion

        return [PSCustomObject]@{
            CurrentVersion  = $currentVersion
            LatestVersion   = $versionNode
            UpdateAvailable = $updateAvailable
            GalleryUrl      = $galleryUrl
            Error           = $null
        }
    } catch {
        return [PSCustomObject]@{ CurrentVersion = $currentVersion; LatestVersion = $null; UpdateAvailable = $false; GalleryUrl = $galleryUrl; Error = $_.Exception.Message }
    }
}
function Test-VcfUpgradePrecheckOwnerOnlyAcl {

    <#
        .SYNOPSIS
        Checks Windows access rules against the expected owner-only rule.

        .PARAMETER Access
        The file or directory access control list.

        .PARAMETER Rule
        The expected access rule for the current user.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [Security.AccessControl.FileSystemSecurity]$Access,
        [Parameter(Mandatory = $true)] [Security.AccessControl.FileSystemAccessRule]$Rule
    )

    $rules = @($Access.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    return ($Access.AreAccessRulesProtected -and $rules.Count -eq 1 -and
        $rules[0].IdentityReference.Value -eq $Rule.IdentityReference.Value -and
        $rules[0].AccessControlType -eq $Rule.AccessControlType -and
        $rules[0].FileSystemRights -eq $Rule.FileSystemRights -and
        $rules[0].InheritanceFlags -eq $Rule.InheritanceFlags -and
        $rules[0].PropagationFlags -eq $Rule.PropagationFlags -and -not $rules[0].IsInherited)
}
function Set-VcfUpgradePrecheckUnreadableWindowsAcl {

    <#
        .SYNOPSIS
        Replaces the DACL of a workspace path that allows changes but denies reading security information.
        .DESCRIPTION
        Writes the protected security descriptor directly to the validated filesystem handle using WRITE_DAC.
        .PARAMETER Access
        The replacement protected DACL, including the current user's access rule.
        .PARAMETER Path
        Full path of the existing file or directory.
        .EXAMPLE
        Set-VcfUpgradePrecheckUnreadableWindowsAcl -Access $acl -Path $item.FullName
        .NOTES
        The write applies to the opened item. The directory's inheritable ACEs apply to newly created children.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [Security.AccessControl.FileSystemSecurity]$Access,
        [Parameter(Mandatory)] [String]$Path
    )

    if (-not ('VcfUpgradePrecheck.Runtime.WorkspaceAcl' -as [Type])) {
        $gate = [String]::Intern('VcfUpgradePrecheck.Runtime.WorkspaceAcl')
        [Threading.Monitor]::Enter($gate)
        try {
            if (-not ('VcfUpgradePrecheck.Runtime.WorkspaceAcl' -as [Type])) {
                Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VcfUpgradePrecheck.Runtime {
    public static class WorkspaceAcl {
        private const uint WriteDac = 0x00040000;
        private const uint ReadAttributes = 0x00000080;
        private const uint OpenExisting = 3;
        private const uint BackupSemantics = 0x02000000;
        private const uint OpenReparsePoint = 0x00200000;
        private const int FileAttributeTagInfo = 9;
        private const uint DaclInformation = 0x00000004;

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTagInfo {
            public FileAttributes Attributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out AttributeTagInfo info, uint size);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtSetSecurityObject(SafeFileHandle file, uint securityInfo, byte[] descriptor);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int RtlNtStatusToDosError(int status);

        public static void ReplaceDacl(string path, byte[] descriptor) {
            using (var file = CreateFileW(path, WriteDac | ReadAttributes, FileShare.ReadWrite,
                IntPtr.Zero, OpenExisting, BackupSemantics | OpenReparsePoint, IntPtr.Zero)) {
                if (file.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, out var info,
                    (uint)Marshal.SizeOf<AttributeTagInfo>()))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Workspace path must not be a symbolic link or reparse point: " + path);
                int status = NtSetSecurityObject(file, DaclInformation, descriptor);
                if (status < 0)
                    throw new Win32Exception(RtlNtStatusToDosError(status));
            }
        }
    }
}
'@
            }
        } finally {
            [Threading.Monitor]::Exit($gate)
        }
    }

    [VcfUpgradePrecheck.Runtime.WorkspaceAcl]::ReplaceDacl($Path, $Access.GetSecurityDescriptorBinaryForm())
}
function Set-VcfUpgradePrecheckOwnerOnlyAccess {

    <#
        .SYNOPSIS
        Restricts an existing file or directory to the current user.
        .DESCRIPTION
        Repairs Windows access rules or Unix mode bits as needed and removes macOS ACL grants.
        Rejects reparse points and symbolic links. Permission failures terminate the caller.
        .PARAMETER Path
        Existing workspace files or directories to protect.
        .EXAMPLE
        Import-Module -Name VcfUpgradePrecheck
        & (Get-Module -Name VcfUpgradePrecheck) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path (Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Config') }
        .NOTES
        Windows ownership and auditing are preserved; only discretionary access rules are written.
        Unix owner execute permission is preserved on executable files.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$Path
    )

    if ($IsWindows) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $accessSection = [Security.AccessControl.AccessControlSections]::Access
        $fileRule = [Security.AccessControl.FileSystemAccessRule]::new($identity,
            [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)
        $directoryRule = [Security.AccessControl.FileSystemAccessRule]::new($identity,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    }
    $batchSize = 128
    for ($offset = 0; $offset -lt $Path.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize - 1, $Path.Count - 1)
        $items = @(Get-Item -LiteralPath $Path[$offset..$last] -Force -ErrorAction Stop)
        foreach ($item in $items) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw [IO.IOException]::new("Workspace path must not be a symbolic link or reparse point: $($item.FullName)")
            }
        }
        if ($IsMacOS) {
            $aclPaths = @($items.FullName)
            & chmod -N @aclPaths 2>$null
            if ($LASTEXITCODE -ne 0) { throw [IO.IOException]::new("Could not remove workspace ACLs: $($aclPaths -join ', ')") }
        }
        foreach ($item in $items) {
            if (-not $IsWindows) {
                $mode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite
                $currentMode = [IO.File]::GetUnixFileMode($item.FullName)
                if ($item.PSIsContainer -or ($currentMode -band [IO.UnixFileMode]::UserExecute)) {
                    $mode = $mode -bor [IO.UnixFileMode]::UserExecute
                }
                if ($currentMode -eq $mode) { continue }
                [IO.File]::SetUnixFileMode($item.FullName, $mode)
                if ([IO.File]::GetUnixFileMode($item.FullName) -ne $mode) {
                    throw [IO.IOException]::new("Could not verify owner-only permissions: $($item.FullName)")
                }
                continue
            }
            $rule = $fileRule
            if ($item.PSIsContainer) {
                $rule = $directoryRule
            }
            try {
                $actual = [IO.FileSystemAclExtensions]::GetAccessControl($item, $accessSection)
            } catch [UnauthorizedAccessException] {
                $actual = $null
            }
            if ($actual -and (Test-VcfUpgradePrecheckOwnerOnlyAcl -Access $actual -Rule $rule)) { continue }

            if ($item.PSIsContainer) {
                $acl = [Security.AccessControl.DirectorySecurity]::new()
            } else {
                $acl = [Security.AccessControl.FileSecurity]::new()
            }
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule($rule)
            if ($null -eq $actual) {
                Set-VcfUpgradePrecheckUnreadableWindowsAcl -Access $acl -Path $item.FullName
            } else {
                [IO.FileSystemAclExtensions]::SetAccessControl($item, $acl)
            }
            $actual = [IO.FileSystemAclExtensions]::GetAccessControl($item, $accessSection)
            if (-not (Test-VcfUpgradePrecheckOwnerOnlyAcl -Access $actual -Rule $rule)) {
                throw [IO.IOException]::new("Could not verify owner-only ACL: $($item.FullName)")
            }
        }
    }
}
function New-VcfUpgradePrecheckOwnerOnlyDirectory {

    <#
        .SYNOPSIS
        Creates a directory restricted to the current user on both Windows and non-Windows platforms.

        .DESCRIPTION
        Creates or repairs directory permissions, including existing paths. Uses mode 0700 on
        Unix and a protected current-user-only ACL on Windows. Permission failures terminate
        setup so initialization cannot proceed with an unprotected workspace.

        .PARAMETER Path
        Full path of the directory to create.

        .PARAMETER Force
        Suppresses the error when the directory already exists and creates any missing
        intermediate parent directories, matching New-Item -Force semantics.

        .OUTPUTS
        [System.IO.DirectoryInfo]

        .EXAMPLE
        $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $findingsDir -Force
    #>

    [CmdletBinding()]
    [OutputType([System.IO.DirectoryInfo])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter(Mandatory = $false)] [Switch]$Force
    )

    $alreadyExists = Test-Path -LiteralPath $Path
    if ($alreadyExists) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $Path }
    $directoryInfo = New-Item -ItemType Directory -Path $Path -Force:$Force.IsPresent -ErrorAction Stop
    if (-not $alreadyExists) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $directoryInfo.FullName }

    return $directoryInfo
}
function Resolve-VcfUpgradePrecheckBaseDirectory {

    <#
        .SYNOPSIS
        Resolves the VcfUpgradePrecheck base directory interactively.

        .DESCRIPTION
        Handles three cases in order:
          1. $env:VcfUpgradePrecheckBaseDirectory is set and the path does not exist - clears the stale
             session value and falls through to the prompt.
          2. $env:VcfUpgradePrecheckBaseDirectory is set and is a valid directory - offers the operator
             the choice to keep it or pick a different one.
          3. No env var set - prompts with the default path as the proposed value.

        Returns the operator-chosen (or defaulted) absolute path, or $null when the session is
        non-interactive (Read-Host throws) or when the chosen path falls outside $HOME.

        .PARAMETER DefaultBaseDirectory
        Default directory path shown to the operator at the prompt.

        .OUTPUTS
        [String] Absolute resolved base directory path, or $null on failure.

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are
        intentional interactive console output. Use Write-LogMessage for diagnostic logging.

        .EXAMPLE
        $baseDir = Resolve-VcfUpgradePrecheckBaseDirectory -DefaultBaseDirectory "$HOME/VcfUpgradePrecheck"
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DefaultBaseDirectory
    )

    $envRaw = $env:VcfUpgradePrecheckBaseDirectory

    if (-not [String]::IsNullOrWhiteSpace($envRaw)) {
        $trimmed = $envRaw.Trim()

        if (-not (Test-Path -LiteralPath $trimmed)) {
            Write-Host ''
            Write-Host "  Note: `$env:VcfUpgradePrecheckBaseDirectory pointed at a path that does not exist:" -ForegroundColor Yellow
            Write-Host "    $trimmed" -ForegroundColor White
            $env:VcfUpgradePrecheckBaseDirectory = $null
            Write-Host '  Stale value cleared from session. Choose a folder below.' -ForegroundColor Green
        } elseif (Test-Path -LiteralPath $trimmed -PathType Container) {
            Write-Host "  Detected: `$env:VcfUpgradePrecheckBaseDirectory is set to $trimmed" -ForegroundColor Green
            try {
                $response = Read-Host '  Keep this directory or set a different one? [(K)eep / (C)hange, default: K]'
            } catch {
                Write-LogMessage -Type ERROR -Message "Initialize-VcfUpgradePrecheck requires an interactive session to change the base directory. $($_.Exception.Message)"
                return $null
            }
            if ($response.Trim() -inotmatch '^c(hange)?$') {
                # K, Enter, or anything other than C -> keep the existing directory.
                return (Resolve-Path -LiteralPath $trimmed -ErrorAction Stop).Path
            }
            # C -> fall through to the path prompt so the operator can choose a new directory.
        }
    }

    Write-Host "  Default base directory: $DefaultBaseDirectory" -ForegroundColor White
    Write-Host ''
    try {
        $inputValue = Read-Host 'Press Enter to use the default, or type a full directory path'
    } catch {
        Write-LogMessage -Type ERROR -Message "Initialize-VcfUpgradePrecheck requires an interactive session. $($_.Exception.Message)"
        return $null
    }

    $chosen = if ([String]::IsNullOrWhiteSpace($inputValue)) { $DefaultBaseDirectory } else { $inputValue.Trim() }

    if (-not [System.IO.Path]::IsPathRooted($chosen)) {
        $chosen = Join-Path -Path $HOME -ChildPath $chosen
    }
    $chosen = [System.IO.Path]::GetFullPath($chosen)

    $homeFull = [System.IO.Path]::GetFullPath($HOME)
    $separator = [System.IO.Path]::DirectorySeparatorChar
    if (-not $chosen.StartsWith($homeFull + $separator, [StringComparison]::OrdinalIgnoreCase) -and $chosen -ine $homeFull) {
        Write-LogMessage -Type ERROR -Message "BaseDirectory must be within the home directory. Chosen: `"$chosen`"."
        return $null
    }

    return $chosen
}
function Resolve-VcfUpgradePrecheckActiveBaseDirectory {

    <#
        .SYNOPSIS
        Resolves the current session's VcfUpgradePrecheck base directory, offering to run
        Initialize-VcfUpgradePrecheck on the operator's behalf if none is configured.

        .DESCRIPTION
        Server-lifecycle entry points (Start-VcfUpgradePrecheckServer, Invoke-VcfUpgradePrecheck) need
        $env:VcfUpgradePrecheckBaseDirectory to be a valid directory before they can do anything useful.
        Rather than throwing a raw exception - which surfaces a PowerShell stack trace for what is
        really a one-time setup step - this offers to run Initialize-VcfUpgradePrecheck right there in an
        interactive session, and falls back to a plain, actionable log message otherwise.

        .OUTPUTS
        [String] The resolved base directory path, or $null if none is configured and the
        operator declined setup (or the session is non-interactive).

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are
        intentional interactive console output. Use Write-LogMessage for diagnostic logging.

        .EXAMPLE
        $baseDirectory = Resolve-VcfUpgradePrecheckActiveBaseDirectory
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $existing = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
    if (-not [String]::IsNullOrWhiteSpace($existing) -and (Test-Path -LiteralPath $existing -PathType Container)) {
        return $existing
    }

    Write-Host ''
    Write-Host '  VcfUpgradePrecheck has not been set up in this session yet.' -ForegroundColor Yellow
    try {
        $response = Read-Host '  Run initial setup now (Initialize-VcfUpgradePrecheck)? [(Y)es / (N)o, default: Y]'
    } catch {
        Write-LogMessage -Type ERROR -Message "VcfUpgradePrecheck has not been set up. Run Initialize-VcfUpgradePrecheck first, or pass -BaseDirectory/-OutputPath explicitly. $($_.Exception.Message)"
        return $null
    }

    if ($response.Trim() -imatch '^n(o)?$') {
        Write-LogMessage -Type WARNING -Message 'Setup skipped. Run Initialize-VcfUpgradePrecheck when you are ready.'
        return $null
    }

    return Initialize-VcfUpgradePrecheck
}
function Set-VcfUpgradePrecheckUserEnvironmentVariable {

    <#
        .SYNOPSIS
        Writes a per-user environment variable to the Windows registry without broadcasting a change notification.

        .DESCRIPTION
        [System.Environment]::SetEnvironmentVariable with the User target sends WM_SETTINGCHANGE to
        every top-level window and blocks indefinitely when any window is unresponsive, which froze
        Start-VcfUpgradePrecheckServer. Writing HKCU\Environment directly avoids the broadcast; processes
        started afterwards from a fresh logon session read the value. The write is skipped when the
        stored value already matches.

        .PARAMETER Name
        Environment variable name.

        .PARAMETER Value
        Value to store as a plain string.

        .OUTPUTS
        [String] The value stored in the registry after the write.

        .EXAMPLE
        Set-VcfUpgradePrecheckUserEnvironmentVariable -Name 'VcfUpgradePrecheckBaseDirectory' -Value 'C:\Users\me\VcfUpgradePrecheck'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Value
    )

    $environmentKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $stored = $environmentKey.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($stored -ne $Value) {
            $environmentKey.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String)
            $stored = $environmentKey.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        return [String]$stored
    } finally {
        $environmentKey.Dispose()
    }
}
function Invoke-VcfUpgradePrecheckPersistBaseDirectory {

    <#
        .SYNOPSIS
        Persists $env:VcfUpgradePrecheckBaseDirectory for the current session and future sessions.

        .DESCRIPTION
        Sets the environment variable for the current session. On Windows, also writes it to the
        user environment registry (without a change broadcast) so new
        logon sessions inherit it. On all platforms, writes or updates
        the assignment in $PROFILE, replacing any stale prior value via regex rather than blindly
        appending - ensuring clean configuration over time.

        .PARAMETER ResolvedBaseDirectory
        Fully resolved absolute path to persist.

        .PARAMETER ProfilePath
        Overrides $PROFILE - exists solely so tests can redirect profile writes to a temp file
        instead of the real one. Defaults to $PROFILE when omitted.

        .OUTPUTS
        None. Mutates $env:VcfUpgradePrecheckBaseDirectory, the Windows user environment (Windows only),
        and $PROFILE (or -ProfilePath).
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ResolvedBaseDirectory,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ProfilePath = ''
    )

    $resolvedProfilePath = $ProfilePath
    if ([String]::IsNullOrWhiteSpace($resolvedProfilePath)) {
        $resolvedProfilePath = $PROFILE
    }

    $env:VcfUpgradePrecheckBaseDirectory = $ResolvedBaseDirectory

    if ($IsWindows) {
        try {
            Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $ResolvedBaseDirectory -Message 'BEGIN user environment registry write'
            $verifyValue = Set-VcfUpgradePrecheckUserEnvironmentVariable -Name $Script:VCF_UPGRADE_PRECHECK_ENV_VAR -Value $ResolvedBaseDirectory
            Write-VcfUpgradePrecheckStartupBreadcrumb -BaseDirectory $ResolvedBaseDirectory -Message 'END user environment registry write'
            if ($verifyValue -ne $ResolvedBaseDirectory) {
                Write-LogMessage -Type WARNING -Message "VcfUpgradePrecheckBaseDirectory registry write appeared to succeed but read-back returned `"$verifyValue`"."
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not persist VcfUpgradePrecheckBaseDirectory to the user environment: $($_.Exception.Message)"
        }
    }

    $profileLine = "`$env:$($Script:VCF_UPGRADE_PRECHECK_ENV_VAR) = `"$ResolvedBaseDirectory`""
    try {
        $profileDir = Split-Path -Path $resolvedProfilePath -Parent
        if (-not (Test-Path -LiteralPath $profileDir)) {
            $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $profileDir -Force
        }
        if (-not (Test-Path -LiteralPath $resolvedProfilePath)) {
            $null = New-Item -ItemType File -Path $resolvedProfilePath -Force
        }

        $existingContent = Get-Content -LiteralPath $resolvedProfilePath -Raw -ErrorAction SilentlyContinue
        if ($null -eq $existingContent) { $existingContent = '' }

        if ($existingContent -notmatch [Regex]::Escape($profileLine)) {
            $stalePattern = "(?m)^\`$env:$($Script:VCF_UPGRADE_PRECHECK_ENV_VAR)\s*=\s*[`"'][^`"']*[`"']\r?\n?"
            $cleanedContent = $existingContent -replace $stalePattern, ''
            Set-Content -LiteralPath $resolvedProfilePath -Value ($cleanedContent.TrimEnd() + "`n$profileLine") -Encoding UTF8 -NoNewline
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not update `$PROFILE (`"$resolvedProfilePath`"): $($_.Exception.Message)"
    }
}
function Remove-VcfUpgradePrecheckStaleToolFile {

    <#
        .SYNOPSIS
        Deletes runtime script files under the user Tools directory that the module no longer ships.

        .DESCRIPTION
        Initialize-VcfUpgradePrecheck -RefreshTools only overwrites files named in $Script:CHECK_TOOL_FILE_NAMES, so a
        script or Python module removed from a later release would otherwise stay in the user Tools directory
        and could still be launched or imported. Only .ps1, .py, .js, and .html files are considered; other
        files and __pycache__ directories are left alone.

        .PARAMETER ToolsTarget
        The user Tools directory (for example "$HOME/VcfUpgradePrecheck/Tools").

        .PARAMETER ShippedFile
        Relative paths of the files the module ships, using / separators.

        .OUTPUTS
        None.

        .EXAMPLE
        Remove-VcfUpgradePrecheckStaleToolFile -ToolsTarget "$HOME/VcfUpgradePrecheck/Tools" -ShippedFile $Script:CHECK_TOOL_FILE_NAMES
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ToolsTarget,
        [Parameter(Mandatory = $true)] [String[]]$ShippedFile
    )

    if (-not (Test-Path -LiteralPath $ToolsTarget -PathType Container)) {
        return
    }
    $shipped = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($relativeShipped in $ShippedFile) {
        $null = $shipped.Add($relativeShipped.Replace('\', '/'))
    }
    $scriptExtensions = @('.ps1', '.py', '.js', '.html')
    foreach ($file in @(Get-ChildItem -LiteralPath $ToolsTarget -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        $relativePath = [IO.Path]::GetRelativePath($ToolsTarget, $file.FullName).Replace('\', '/')
        if ($file.Extension -notin $scriptExtensions -or $relativePath -like '*__pycache__*' -or $shipped.Contains($relativePath)) {
            continue
        }
        try {
            Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
            Write-LogMessage -Type INFO -Message "Removed tool file `"$relativePath`" that this version of VcfUpgradePrecheck no longer ships."
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not remove stale tool file `"$($file.FullName)`": $($_.Exception.Message)"
        }
    }
}
function Update-VcfUpgradePrecheckWorkspace {

    <#
        .SYNOPSIS
        Stages bundled workspace files and enforces owner-only access.

        .PARAMETER BaseDirectory
        Resolved workspace directory.

        .PARAMETER RefreshData
        Overwrites bundled data and documentation.

        .PARAMETER RefreshTools
        Overwrites bundled tools and removes obsolete tool files.

        .PARAMETER ServerStartup
        Protects the findings directories and active run locks used during restart.
        The Python server verifies the full findings tree before accepting requests.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$BaseDirectory,
        [Parameter(Mandatory = $false)] [Switch]$RefreshData,
        [Parameter(Mandatory = $false)] [Switch]$RefreshTools,
        [Parameter(Mandatory = $false)] [Switch]$ServerStartup
    )

    $moduleRoot = Split-Path -Parent $PSScriptRoot

    $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $BaseDirectory -Force

    $subDirs = @($Script:CHECK_CONFIG_DIR_NAME, $Script:CHECK_DATA_DIR_NAME, $Script:CHECK_DOCS_DIR_NAME, $Script:CHECK_FINDINGS_DIR_NAME, $Script:CHECK_LOGS_DIR_NAME, $Script:CHECK_RUN_DIR_NAME, $Script:CHECK_TOOLS_DIR_NAME, 'LogBundleMappings', 'Extensions')
    foreach ($subDir in $subDirs) {
        $target = Join-Path -Path $BaseDirectory -ChildPath $subDir
        $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $target -Force
        if ($ServerStartup -and $subDir -eq $Script:CHECK_FINDINGS_DIR_NAME) {
            $environments = @(Get-ChildItem -LiteralPath $target -Directory -Force -ErrorAction Stop)
            if ($environments.Count -gt 0) {
                Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $environments.FullName
                $runLocks = @(Get-ChildItem -LiteralPath $environments.FullName -Filter '.active-run.json' -Force -ErrorAction Stop)
                if ($runLocks.Count -gt 0) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $runLocks.FullName }
            }
            continue
        }
        $entries = @(Get-ChildItem -LiteralPath $target -Recurse -Force -ErrorAction Stop)
        if ($entries.Count -gt 0) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $entries.FullName }
    }

    $dataSource = Join-Path -Path $moduleRoot -ChildPath $Script:CHECK_DATA_DIR_NAME
    $dataTarget = Join-Path -Path $BaseDirectory -ChildPath $Script:CHECK_DATA_DIR_NAME
    if ((Test-Path -LiteralPath $dataSource) -and ($RefreshData -or -not (Test-Path -LiteralPath (Join-Path -Path $dataTarget -ChildPath 'CheckCatalog.json')) -or -not (Test-Path -LiteralPath (Join-Path -Path $dataTarget -ChildPath 'EnvironmentTypes.json')))) {
        Copy-Item -Path (Join-Path -Path $dataSource -ChildPath '*') -Destination $dataTarget -Recurse -Force
        Write-LogMessage -Type DEBUG -Message "Copied check catalog data to `"$dataTarget`"."
    }

    $docsSource = Join-Path -Path $moduleRoot -ChildPath $Script:CHECK_DOCS_SOURCE_DIR_NAME
    $docsTarget = Join-Path -Path $BaseDirectory -ChildPath $Script:CHECK_DOCS_DIR_NAME
    foreach ($docName in @('README.html', 'CheckReference.html', 'PartnerCheckAuthoring.html', 'PartnerCheckExamples.html')) {
        $docSource = Join-Path -Path $docsSource -ChildPath $docName
        $docTarget = Join-Path -Path $docsTarget -ChildPath $docName
        if ((Test-Path -LiteralPath $docSource) -and ($RefreshData -or -not (Test-Path -LiteralPath $docTarget))) {
            Copy-Item -LiteralPath $docSource -Destination $docsTarget -Force
            Write-LogMessage -Type DEBUG -Message "Copied documentation to `"$docsTarget`"."
        }
    }

    $configSource = Join-Path -Path $moduleRoot -ChildPath $Script:CHECK_CONFIG_DIR_NAME
    $configTarget = Join-Path -Path $BaseDirectory -ChildPath $Script:CHECK_CONFIG_DIR_NAME
    $settingsExample = Join-Path -Path $configSource -ChildPath 'settings.example.json'
    if (Test-Path -LiteralPath $settingsExample) {
        Copy-Item -Path $settingsExample -Destination $configTarget -Force
    }

    $toolsSource = Join-Path -Path $moduleRoot -ChildPath $Script:CHECK_TOOLS_DIR_NAME
    $toolsTarget = Join-Path -Path $BaseDirectory -ChildPath $Script:CHECK_TOOLS_DIR_NAME
    $preparedToolDirectories = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $null = $preparedToolDirectories.Add($toolsTarget)
    foreach ($toolFile in $Script:CHECK_TOOL_FILE_NAMES) {
        $source = Join-Path -Path $toolsSource -ChildPath $toolFile
        $target = Join-Path -Path $toolsTarget -ChildPath $toolFile
        if ((Test-Path -LiteralPath $source) -and ($RefreshTools -or -not (Test-Path -LiteralPath $target))) {
            $targetDir = Split-Path -Path $target -Parent
            if ($preparedToolDirectories.Add($targetDir)) {
                $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $targetDir -Force
            }
            Copy-Item -Path $source -Destination $target -Force
            Write-LogMessage -Type DEBUG -Message "Copied tool file `"$toolFile`" to `"$toolsTarget`"."
        }
    }

    if ($RefreshTools) {
        Remove-VcfUpgradePrecheckStaleToolFile -ToolsTarget $toolsTarget -ShippedFile $Script:CHECK_TOOL_FILE_NAMES
    }
}
function Initialize-VcfUpgradePrecheck {

    <#
        .SYNOPSIS
        Sets up the user working directory for VcfUpgradePrecheck on first use.

        .DESCRIPTION
        Copies the module's bundled Data/, PublicDocs/ (installed as Docs/), Config/, and Tools/ files into a user working
        directory (default ~/VcfUpgradePrecheck) and persists the base directory to
        $env:VcfUpgradePrecheckBaseDirectory for the current session, the Windows user environment (on
        Windows), and $PROFILE (for future sessions on any platform). The module tree itself
        stays read-only/versioned; the user copy is where settings.json, findings, logs, and
        server state files actually live.

        Repairs existing workspace permissions on every run, including partial refreshes.
        Permission failures terminate initialization before the workspace is persisted.

        When -BaseDirectory is omitted (and this isn't a -RefreshTools/-RefreshData-only run),
        prompts interactively via Resolve-VcfUpgradePrecheckBaseDirectory instead of silently defaulting
        - offering to keep an already-configured directory, change it, or pick one from scratch.
        Pass -BaseDirectory explicitly to skip the prompt entirely (e.g. from a script or test).

        .PARAMETER BaseDirectory
        Target working directory. When omitted, resolved interactively (default proposed:
        "$HOME/VcfUpgradePrecheck") unless -RefreshTools/-RefreshData is specified and
        $env:VcfUpgradePrecheckBaseDirectory already points at a valid directory, in which case that
        existing directory is used directly.

        .PARAMETER RefreshTools
        When specified, overwrites Tools/ in the working directory with the module's bundled
        copy even if the working directory already exists (use after a module upgrade). Implies
        partial-refresh mode: skips the dependency check and the interactive directory prompt -
        unless $env:VcfUpgradePrecheckBaseDirectory is not set or no longer exists, in which case it
        falls back to full interactive setup instead of failing.

        .PARAMETER RefreshData
        When specified, overwrites Data/ and Docs/ in the working directory with the module's
        bundled copy.
        Implies partial-refresh mode: skips the dependency check and the interactive directory prompt -
        unless $env:VcfUpgradePrecheckBaseDirectory is not set or no longer exists, in which case it
        falls back to full interactive setup instead of failing.

        .PARAMETER SkipDependencyCheck
        Skip Test-VcfUpgradePrecheckDependency. Intended for -RefreshTools/-RefreshData-only re-runs
        where the environment was already validated on first init.

        .OUTPUTS
        [String] The resolved base directory path, or $null if requirements were not met or no
        base directory could be resolved (already logged via Write-LogMessage -Type ERROR).

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are
        intentional interactive console output. Use Write-LogMessage for diagnostic logging.

        .EXAMPLE
        Initialize-VcfUpgradePrecheck

        .EXAMPLE
        Initialize-VcfUpgradePrecheck -BaseDirectory ~/VcfUpgradePrecheckLab -SkipDependencyCheck

        .EXAMPLE
        Initialize-VcfUpgradePrecheck -RefreshTools -RefreshData
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$BaseDirectory = '',
        [Parameter(Mandatory = $false)] [Switch]$RefreshTools,
        [Parameter(Mandatory = $false)] [Switch]$RefreshData,
        [Parameter(Mandatory = $false)] [Switch]$SkipDependencyCheck
    )

    $isPartialRefresh = $RefreshTools.IsPresent -or $RefreshData.IsPresent

    if (-not $SkipDependencyCheck.IsPresent -and -not $isPartialRefresh) {
        $dependencies = Test-VcfUpgradePrecheckDependency
        foreach ($finding in $dependencies.Findings) {
            Write-LogMessage -Type WARNING -Message $finding
        }
        if (-not $dependencies.IsSatisfied) {
            Write-LogMessage -Type ERROR -Message 'VCF Upgrade PreCheck setup is blocked. Complete the prerequisite steps above, then rerun Initialize-VcfUpgradePrecheck in a fresh PowerShell 7 window.'
            return $null
        }
    }

    $resolvedBase = $BaseDirectory
    if ([String]::IsNullOrWhiteSpace($resolvedBase)) {
        $existingBase = ([String]$env:VcfUpgradePrecheckBaseDirectory).Trim()
        $existingBaseIsValid = (-not [String]::IsNullOrWhiteSpace($existingBase)) -and (Test-Path -LiteralPath $existingBase -PathType Container)

        if ($isPartialRefresh -and $existingBaseIsValid) {
            $resolvedBase = $existingBase
        } else {
            if ($isPartialRefresh) {
                Write-LogMessage -Type WARNING -Message '$env:VcfUpgradePrecheckBaseDirectory is not set or does not exist - running full setup instead of a partial refresh.'
            }
            $defaultBase = Join-Path -Path $HOME -ChildPath $Script:VCF_UPGRADE_PRECHECK_DEFAULT_DIR
            $resolvedBase = Resolve-VcfUpgradePrecheckBaseDirectory -DefaultBaseDirectory $defaultBase
            if ([String]::IsNullOrWhiteSpace($resolvedBase)) {
                return $null
            }
        }
    }

    Update-VcfUpgradePrecheckWorkspace -BaseDirectory $resolvedBase -RefreshData:$RefreshData -RefreshTools:$RefreshTools
    Invoke-VcfUpgradePrecheckPersistBaseDirectory -ResolvedBaseDirectory $resolvedBase

    Write-LogMessage -Type DEBUG -Message "VcfUpgradePrecheck initialized at `"$resolvedBase`"."
    return $resolvedBase
}

#endregion Settings
