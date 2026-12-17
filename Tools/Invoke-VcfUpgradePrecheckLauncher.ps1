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
<#
    .SYNOPSIS
    Command-line entry point for executing the VcfUpgradePrecheck module.

    .DESCRIPTION
    Accepts execution parameters via command-line arguments and reads SDDC Manager
    credential secrets from stdin for server launches or from the direct-launch environment (`VCF_UPGRADE_PRECHECK_SDDC_PASSWORD`
    and `VCF_UPGRADE_PRECHECK_ROOT_PASSWORD`). For `-EnvironmentType vSphere` it reads
    `VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD` (SSO) and `VCF_UPGRADE_PRECHECK_ROOT_PASSWORD` (vCenter root).
    Optional NSX Manager and Import destination passwords use `VCF_UPGRADE_PRECHECK_NSX_PASSWORD` and
    `VCF_UPGRADE_PRECHECK_SDDC_PASSWORD`, respectively.

    Converts plaintext credentials to SecureString objects, executes prechecks via `Invoke-VcfUpgradePrecheck`,
    and releases credential references upon completion.

    Exit codes:
    - 0: The scan completed with no blocking failures.
    - 1: The scan completed with one or more blocking failures.
    - 2: Startup failed or the scan ended early due to an unhandled exception.

    .PARAMETER EnvironmentType
    'VCF5' (default) or 'vSphere'. Forwarded to `Invoke-VcfUpgradePrecheck`.

    .PARAMETER SddcManagerFqdn
    Fully qualified domain name of the SDDC Manager appliance. Required for VCF5. For a saved vSphere
    Import environment, optionally identifies the destination for the placement check.

    .PARAMETER SddcManagerUser
    Username for SDDC Manager authentication. Required for VCF5. For a vSphere Import destination,
    supply the username and the SDDC Manager password together.

    .PARAMETER VCenterFqdn
    vSphere only. FQDN of the vCenter to check. Forwarded to `Invoke-VcfUpgradePrecheck`.

    .PARAMETER VCenterUser
    vSphere only. vCenter SSO user name. Forwarded to `Invoke-VcfUpgradePrecheck`.

    .PARAMETER SsoDomain
    vSphere only. Optional comma-separated SSO domain names to query for password expiry.

    .PARAMETER NsxManagerFqdn
    vSphere only. Optional NSX Manager FQDN. Forwarded to `Invoke-VcfUpgradePrecheck`.

    .PARAMETER NsxManagerUser
    vSphere only. NSX Manager user name, required with NsxManagerFqdn.

    .PARAMETER CheckId
    Comma-separated string of check IDs to execute. Defined as a single string to ensure consistent
    command-line argument binding across subprocess invocations. Required unless SkipAllChecks is set.

    .PARAMETER Domain
    Optional comma-separated string of VCF workload domain names to scope execution.

    .PARAMETER RunId
    Optional unique execution run identifier. Forwarded to `Invoke-VcfUpgradePrecheck`.

    .PARAMETER EnvironmentName
    Optional human-readable environment name used for report generation.

    .PARAMETER OutputPath
    Directory path where precheck report artifacts are written. Defaults to `$env:VcfUpgradePrecheckBaseDirectory\Findings`.

    .PARAMETER ConnectivityTimeoutSeconds
    Timeout duration in seconds for REST and network connectivity checks. Defaults to 30 seconds.

    .PARAMETER VcfDestinationRelease
    Target VCF release version, release family (e.g., '9.1.0'), or 'latest'.

    .PARAMETER HealthSummaryMaxPollAttempts
    Forwarded to Invoke-VcfUpgradePrecheck's own -HealthSummaryMaxPollAttempts. 0 (default) leaves the
    'SDDC Manager Health Summary' check on its own built-in poll budget.

    .PARAMETER PreUpgradeCheckSetMaxPollAttempts
    Forwarded to Invoke-VcfUpgradePrecheck's own -PreUpgradeCheckSetMaxPollAttempts. 0 (default) leaves
    the 'SDDC Manager Pre-Upgrade Check-Set Assessment' check on its own built-in poll budget.

    .PARAMETER SkipAllChecks
    Forwarded to Invoke-VcfUpgradePrecheck's own -SkipAllChecks. Skips every validation check for this
    run - no check runs and no results are produced.

    .PARAMETER VsanHclMaxConcurrentHosts
    Forwarded to Invoke-VcfUpgradePrecheck's own -VsanHclMaxConcurrentHosts. 0 (default) leaves the
    'vSAN HCL Compliance', 'ESX Hardware Summary' and 'vSAN Disk Group Mount Status' checks on
    their own built-in concurrency default - all three scan the same ESX host inventory and
    share this override.

    .PARAMETER PasswordWarningThresholdDays
    Forwarded to Invoke-VcfUpgradePrecheck's own -PasswordWarningThresholdDays. 0 (default) leaves every
    password expiration check on its own built-in default of 30 days.

    .PARAMETER CertificateWarningThresholdDays
    Forwarded to Invoke-VcfUpgradePrecheck's own -CertificateWarningThresholdDays; minimum 31, maximum 365. 0 leaves every
    certificate expiration check on its own built-in default of 45 days.

    .PARAMETER LicenseWarningThresholdDays
    Forwarded to Invoke-VcfUpgradePrecheck's own -LicenseWarningThresholdDays; minimum 90, maximum 365. 0 leaves every
    license expiration check on its own built-in default of 90 days.

    .PARAMETER DatastoreFreeThresholdPercent
    Minimum free percentage for non-vSAN datastores (default 10).

    .PARAMETER VsanDatastoreFreeThresholdPercent
    Minimum free percentage for vSAN datastores (default 20).
    .PARAMETER VmfsMinimumVersion
    Minimum VMFS major version. Specify 6 to require VMFS6. The default is 5.

    .PARAMETER MemoryWarningThresholdPercent
    Forwarded to Invoke-VcfUpgradePrecheck's own -MemoryWarningThresholdPercent. 0 (default) leaves the
    'ESX Host Memory Utilization' check on its own built-in warning default of 80 percent.

    .PARAMETER MemoryCriticalThresholdPercent
    Forwarded to Invoke-VcfUpgradePrecheck's own -MemoryCriticalThresholdPercent. 0 (default) leaves the
    'ESX Host Memory Utilization' check on its own built-in critical default of 95 percent.

    .PARAMETER SnapshotSizeWarningGb
    Largest single-snapshot warning limit in GB (default 5).

    .PARAMETER SnapshotSizeCriticalGb
    Largest single-snapshot critical limit in GB (default 50).

    .PARAMETER SnapshotCountWarning
    Per-VM snapshot count warning limit (default 3).

    .PARAMETER SnapshotCountCritical
    Per-VM snapshot count critical limit (default 10).

    .PARAMETER SnapshotAgeWarningHours
    Oldest snapshot age warning limit in hours (default 72).

    .PARAMETER SnapshotAgeCriticalHours
    Oldest snapshot age critical limit in hours (default 168).

    .PARAMETER VmwareToolsMinimumVersionsJson
    Shared VMware Tools minimum versions as a JSON object keyed by major release family.

    .PARAMETER VmHardwareMinimumVersion
    Minimum virtual hardware version. Zero uses the bundled ESX 9.1 baseline.
    .PARAMETER WarnOnE1000Adapters
    Include E1000 and E1000e adapters in the VM network adapter performance review.

    .PARAMETER AriaOpsAlertLookbackDays
    Forwarded to Invoke-VcfUpgradePrecheck's own -AriaOpsAlertLookbackDays. 0 (default) leaves the
    'Aria Operations Open Alerts' and 'NSX Manager Open Alarms' checks on their built-in 30-day window.

    .NOTES
    Serves as the launcher contract between external execution callers and the VcfUpgradePrecheck module.

    .EXAMPLE
    pwsh -NoProfile -NonInteractive -File Invoke-VcfUpgradePrecheckLauncher.ps1 -SddcManagerFqdn sddc.example.com -SddcManagerUser administrator@vsphere.local -CheckId "sddc_manifest_target_release,sddc_check_failed_task"
#>

[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)] [ValidateSet('VCF5', 'vSphere')] [String]$EnvironmentType = 'VCF5',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerUser = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterFqdn = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterUser = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SsoDomain = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerFqdn = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerUser = '',
    [Parameter()] [AllowEmptyString()] [String]$CheckId = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Domain = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$RunId = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$OutputPath = '',
    [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 30,
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VcfDestinationRelease = '',
    [Parameter(Mandatory = $false)] [Int]$HealthSummaryMaxPollAttempts = 0,
    [Parameter(Mandatory = $false)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 0,
    [Parameter(Mandatory = $false)] [Switch]$SkipAllChecks,
    [Parameter(Mandatory = $false)] [Int]$VsanHclMaxConcurrentHosts = 0,
    [Parameter(Mandatory = $false)] [Int]$PasswordWarningThresholdDays = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
    [Parameter()] [ValidateRange(5, 6)] [Int]$VmfsMinimumVersion = 5,
    [Parameter(Mandatory = $false)] [Int]$MemoryWarningThresholdPercent = 0,
    [Parameter(Mandatory = $false)] [Int]$MemoryCriticalThresholdPercent = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$AriaOpsAlertLookbackDays = 0,
    [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmHardwareMinimumVersion = 0,
    [Parameter()] [ValidateNotNullOrEmpty()] [String]$VmwareToolsMinimumVersionsJson = '{}',
    [Parameter()] [Switch]$WarnOnE1000Adapters
)

if ($env:VCF_UPGRADE_PRECHECK_MEMORY_JOB_GATE) {
    $gate = [Console]::ReadLine()
    if ($gate -cne $env:VCF_UPGRADE_PRECHECK_MEMORY_JOB_GATE -or $gate -cne $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
        throw [InvalidOperationException]::new('The scan memory containment gate was not released by its supervisor.')
    }
    $env:VCF_UPGRADE_PRECHECK_MEMORY_JOB_GATE = $null
}

# Suppress PSStyle ANSI escape codes so captured output remains plain text.
if ($null -ne $PSStyle) { $PSStyle.OutputRendering = 'PlainText' }

try {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1')
    $browserLaunch = $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN -ceq '1'
    $launcherSecrets = Read-VcfUpgradePrecheckLauncherCredentialInput -Name @(
        'VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON',
        'VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON',
        'VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON',
        'VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON',
        'VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON',
        'VCF_UPGRADE_PRECHECK_NSX_PASSWORD',
        'VCF_UPGRADE_PRECHECK_ROOT_PASSWORD',
        'VCF_UPGRADE_PRECHECK_SDDC_PASSWORD',
        'VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD',
        'VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON'
    )

    $checkIds = @($CheckId -split ',' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($checkIds.Count -eq 0 -and -not $SkipAllChecks.IsPresent) {
        throw [ArgumentException]::new('At least one check ID is required.')
    }

    $isVSphereRun = $EnvironmentType -eq 'vSphere'
    $requiredLauncherValues = if ($isVSphereRun) {
        [Ordered]@{ '-VCenterFqdn' = $VCenterFqdn; '-VCenterUser' = $VCenterUser }
    } else {
        [Ordered]@{ '-SddcManagerFqdn' = $SddcManagerFqdn; '-SddcManagerUser' = $SddcManagerUser }
    }
    foreach ($requiredName in $requiredLauncherValues.Keys) {
        if ([String]::IsNullOrWhiteSpace($requiredLauncherValues[$requiredName])) {
            throw [ArgumentException]::new("$requiredName is required for -EnvironmentType $EnvironmentType.")
        }
    }

    $domains = @($Domain -split ',' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory) -and [String]::IsNullOrWhiteSpace($OutputPath)) {
        throw [InvalidOperationException]::new('VcfUpgradePrecheckBaseDirectory is not set and -OutputPath was not provided. Run Initialize-VcfUpgradePrecheck first.')
    }

    $envModulePsd1 = ([String]$env:VCF_UPGRADE_PRECHECK_MODULE_PSD1).Trim()
    if (-not [String]::IsNullOrWhiteSpace($envModulePsd1) -and (Test-Path -LiteralPath $envModulePsd1 -PathType Leaf)) {
        $modulePath = $envModulePsd1
    } else {
        $modulePath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'VcfUpgradePrecheck.psd1'
    }
    Import-Module -Name $modulePath -Force -ErrorAction Stop
    Initialize-VcfUpgradePrecheckLauncherCertificatePolicy -BrowserLaunch:$browserLaunch

    if ($RunId -and -not $SkipAllChecks.IsPresent -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_RENDER -ceq $RunId) {
        & (Get-Module -Name VcfUpgradePrecheck) {
            Param ($OutputPath, $RunId)
            Export-VcfUpgradePrecheckCompletedDomainReport -OutputPath $OutputPath -RunId $RunId
        } $OutputPath $RunId
        exit 0
    }
    $viServerMode = & (Get-Module -Name 'VcfUpgradePrecheck') { Get-VcfUpgradePrecheckPersistedVIServerMode }
    if ($viServerMode -ne 'Multiple') {
        throw [InvalidOperationException]::new("PowerCLI DefaultVIServerMode is `"$viServerMode`" at User/AllUsers scope. Scans require Multiple at one of those scopes. Run Set-PowerCLIConfiguration -Scope User -DefaultVIServerMode Multiple.")
    }

    $primaryPasswordVariable = if ($isVSphereRun) { 'VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD' } else { 'VCF_UPGRADE_PRECHECK_SDDC_PASSWORD' }
    $sddcPasswordPlainText = $launcherSecrets[$primaryPasswordVariable]
    if ([String]::IsNullOrEmpty($sddcPasswordPlainText)) {
        throw [ArgumentException]::new("$primaryPasswordVariable credential input is missing.")
    }
} catch {
    Write-Output "VCF_UPGRADE_PRECHECK_FAILURE_REASON: $EnvironmentType scan could not start. $($_.Exception.Message -replace '\s+', ' ')"
    exit 2
}

$sddcPassword = $null
$rootPassword = $null
$ariaOpsEndpointCredentials = @()
$ariaAutomationEndpointCredentials = @()
$ariaOpsForNetworksEndpointCredentials = @()
$vidmEndpointCredentials = @()
$ariaVCenterCredentials = @()
try {
    $sddcPassword = ConvertTo-SecureString -String $sddcPasswordPlainText -AsPlainText -Force

    $rootPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_ROOT_PASSWORD']
    if (-not [String]::IsNullOrEmpty($rootPasswordPlainText)) {
        $rootPassword = ConvertTo-SecureString -String $rootPasswordPlainText -AsPlainText -Force
    }

    # Standalone Aria Operations endpoint passwords (Environment.Integrations), collected
    # session-only by the browser - see Tools/Start-VcfUpgradePrecheckServer.py's _resolve_aria_ops_credentials.
    $ariaOpsCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($ariaOpsCredentialsJson)) {
        try {
            $ariaOpsEndpointCredentials = @(ConvertFrom-Json -InputObject $ariaOpsCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{ Fqdn = $_.Fqdn; Password = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force) }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON: $($_.Exception.Message)"
            $ariaOpsEndpointCredentials = @()
        }
    }

    # Standalone Aria Automation endpoint passwords (Environment.Integrations), collected
    # session-only by the browser - see Tools/Start-VcfUpgradePrecheckServer.py's _resolve_aria_automation_credentials.
    $ariaAutomationCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($ariaAutomationCredentialsJson)) {
        try {
            $ariaAutomationEndpointCredentials = @(ConvertFrom-Json -InputObject $ariaAutomationCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{ Fqdn = $_.Fqdn; Password = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force) }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON: $($_.Exception.Message)"
            $ariaAutomationEndpointCredentials = @()
        }
    }

    # Standalone Aria Operations for Logs endpoint passwords (Environment.Integrations), collected
    # session-only by the browser - see Tools/Start-VcfUpgradePrecheckServer.py's _resolve_aria_ops_for_logs_credentials.
    $ariaOpsForLogsCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($ariaOpsForLogsCredentialsJson)) {
        try {
            $ariaOpsForLogsEndpointCredentials = @(ConvertFrom-Json -InputObject $ariaOpsForLogsCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{ Fqdn = $_.Fqdn; Password = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force) }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON: $($_.Exception.Message)"
            $ariaOpsForLogsEndpointCredentials = @()
        }
    }

    # Standalone Aria Operations for Networks endpoint passwords (Environment.Integrations), collected
    # session-only by the browser - see Tools/Start-VcfUpgradePrecheckServer.py's _resolve_aria_ops_for_networks_credentials.
    $ariaOpsForNetworksCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($ariaOpsForNetworksCredentialsJson)) {
        try {
            $ariaOpsForNetworksEndpointCredentials = @(ConvertFrom-Json -InputObject $ariaOpsForNetworksCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{ Fqdn = $_.Fqdn; Password = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force) }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON: $($_.Exception.Message)"
            $ariaOpsForNetworksEndpointCredentials = @()
        }
    }

    $vidmCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($vidmCredentialsJson)) {
        try {
            $vidmEndpointCredentials = @(ConvertFrom-Json -InputObject $vidmCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{ Fqdn = $_.Fqdn; Password = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force) }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON: $($_.Exception.Message)"
            $vidmEndpointCredentials = @()
        }
    }

    # Aria-component-vCenter SSO/root guestOS passwords (Environment.Integrations), collected
    # session-only by the browser - see Tools/Start-VcfUpgradePrecheckServer.py's _resolve_aria_vcenter_credentials.
    $ariaVCenterCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON']
    if (-not [String]::IsNullOrEmpty($ariaVCenterCredentialsJson)) {
        try {
            $ariaVCenterCredentials = @(ConvertFrom-Json -InputObject $ariaVCenterCredentialsJson -ErrorAction Stop | ForEach-Object {
                [PSCustomObject]@{
                    Fqdn           = $_.Fqdn
                    Username       = $_.Username
                    Password       = (ConvertTo-SecureString -String $_.Password -AsPlainText -Force)
                    CredentialType = $_.CredentialType
                    VmNames        = @($_.VmNames | Where-Object { $_ })
                    PerApplianceShell = $_.PerApplianceShell -eq $true
                }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON: $($_.Exception.Message)"
            $ariaVCenterCredentials = @()
        }
    }

    $invokeParams = @{
        CheckId                    = $checkIds
        ConnectivityTimeoutSeconds = $ConnectivityTimeoutSeconds
    }
    if ($isVSphereRun) {
        $invokeParams['EnvironmentType'] = 'vSphere'
        $invokeParams['VCenterFqdn'] = $VCenterFqdn
        $invokeParams['VCenterUser'] = $VCenterUser
        $invokeParams['VCenterPassword'] = $sddcPassword
        $importPassword = $launcherSecrets['VCF_UPGRADE_PRECHECK_SDDC_PASSWORD']
        if ($SddcManagerFqdn -and $SddcManagerUser -and $importPassword) {
            $invokeParams['SddcManagerFqdn'] = $SddcManagerFqdn
            $invokeParams['SddcManagerUser'] = $SddcManagerUser
            $invokeParams['SddcManagerPassword'] = ConvertTo-SecureString -String $importPassword -AsPlainText -Force
            $importPassword = $null
        }
        if ($rootPassword) {
            $invokeParams['VCenterRootPassword'] = $rootPassword
        }
        $ssoDomains = @($SsoDomain -split ',' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
        if ($ssoDomains.Count -gt 0) {
            $invokeParams['SsoDomain'] = $ssoDomains
        }
        if (-not [String]::IsNullOrWhiteSpace($NsxManagerFqdn)) {
            $nsxPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_NSX_PASSWORD']
            if (-not [String]::IsNullOrEmpty($nsxPasswordPlainText)) {
                $invokeParams['NsxManagerPassword'] = ConvertTo-SecureString -String $nsxPasswordPlainText -AsPlainText -Force
            }
            $invokeParams['NsxManagerFqdn'] = $NsxManagerFqdn
            $invokeParams['NsxManagerUser'] = $NsxManagerUser
        }
    } else {
        $invokeParams['SddcManagerFqdn'] = $SddcManagerFqdn
        $invokeParams['SddcManagerUser'] = $SddcManagerUser
        $invokeParams['SddcManagerPassword'] = $sddcPassword
        if ($rootPassword) {
            $invokeParams['SddcManagerRootPassword'] = $rootPassword
        }
    }
    if ($domains.Count -gt 0) {
        $invokeParams['Domain'] = $domains
    }
    if (-not [String]::IsNullOrWhiteSpace($OutputPath)) {
        $invokeParams['OutputPath'] = $OutputPath
    }
    if (-not [String]::IsNullOrWhiteSpace($RunId)) {
        $invokeParams['RunId'] = $RunId
    }
    if (-not [String]::IsNullOrWhiteSpace($EnvironmentName)) {
        $invokeParams['EnvironmentName'] = $EnvironmentName
    }
    if (-not [String]::IsNullOrWhiteSpace($VcfDestinationRelease)) {
        $invokeParams['VcfDestinationRelease'] = $VcfDestinationRelease
    }
    if ($HealthSummaryMaxPollAttempts -gt 0) {
        $invokeParams['HealthSummaryMaxPollAttempts'] = $HealthSummaryMaxPollAttempts
    }
    if ($PreUpgradeCheckSetMaxPollAttempts -gt 0) {
        $invokeParams['PreUpgradeCheckSetMaxPollAttempts'] = $PreUpgradeCheckSetMaxPollAttempts
    }
    if ($SkipAllChecks.IsPresent) {
        $invokeParams['SkipAllChecks'] = $true
    }
    if ($VsanHclMaxConcurrentHosts -gt 0) {
        $invokeParams['VsanHclMaxConcurrentHosts'] = $VsanHclMaxConcurrentHosts
    }
    if ($PasswordWarningThresholdDays -gt 0) {
        $invokeParams['PasswordWarningThresholdDays'] = $PasswordWarningThresholdDays
    }
    if ($CertificateWarningThresholdDays -gt 0) {
        $invokeParams['CertificateWarningThresholdDays'] = $CertificateWarningThresholdDays
    }
    if ($LicenseWarningThresholdDays -gt 0) {
        $invokeParams['LicenseWarningThresholdDays'] = $LicenseWarningThresholdDays
    }
    $invokeParams['DatastoreFreeThresholdPercent'] = $DatastoreFreeThresholdPercent
    $invokeParams['VsanDatastoreFreeThresholdPercent'] = $VsanDatastoreFreeThresholdPercent
    $invokeParams['VmfsMinimumVersion'] = $VmfsMinimumVersion
    if ($MemoryWarningThresholdPercent -gt 0) {
        $invokeParams['MemoryWarningThresholdPercent'] = $MemoryWarningThresholdPercent
    }
    if ($MemoryCriticalThresholdPercent -gt 0) {
        $invokeParams['MemoryCriticalThresholdPercent'] = $MemoryCriticalThresholdPercent
    }
    $invokeParams['SnapshotSizeWarningGb'] = $SnapshotSizeWarningGb
    $invokeParams['SnapshotSizeCriticalGb'] = $SnapshotSizeCriticalGb
    $invokeParams['SnapshotCountWarning'] = $SnapshotCountWarning
    $invokeParams['SnapshotCountCritical'] = $SnapshotCountCritical
    $invokeParams['SnapshotAgeWarningHours'] = $SnapshotAgeWarningHours
    $invokeParams['SnapshotAgeCriticalHours'] = $SnapshotAgeCriticalHours
    $invokeParams['VmHardwareMinimumVersion'] = $VmHardwareMinimumVersion
    $invokeParams['VmwareToolsMinimumVersions'] = ConvertFrom-Json -InputObject $VmwareToolsMinimumVersionsJson -ErrorAction Stop
    $invokeParams['WarnOnE1000Adapters'] = $WarnOnE1000Adapters.IsPresent
    if ($AriaOpsAlertLookbackDays -gt 0) {
        $invokeParams['AriaOpsAlertLookbackDays'] = $AriaOpsAlertLookbackDays
    }
    if ($ariaOpsEndpointCredentials.Count -gt 0) {
        $invokeParams['AriaOpsEndpointCredentials'] = $ariaOpsEndpointCredentials
    }
    if ($ariaAutomationEndpointCredentials.Count -gt 0) {
        $invokeParams['AriaAutomationEndpointCredentials'] = $ariaAutomationEndpointCredentials
    }
    if ($ariaOpsForLogsEndpointCredentials.Count -gt 0) {
        $invokeParams['AriaOpsForLogsEndpointCredentials'] = $ariaOpsForLogsEndpointCredentials
    }
    if ($ariaOpsForNetworksEndpointCredentials.Count -gt 0) {
        $invokeParams['AriaOpsForNetworksEndpointCredentials'] = $ariaOpsForNetworksEndpointCredentials
    }
    if ($vidmEndpointCredentials.Count -gt 0) {
        $invokeParams['VidmEndpointCredentials'] = $vidmEndpointCredentials
    }
    if ($ariaVCenterCredentials.Count -gt 0) {
        $invokeParams['AriaVCenterCredentials'] = $ariaVCenterCredentials
    }

    if ($RunId -and -not $SkipAllChecks.IsPresent -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_DISCOVERY -ceq $RunId) {
        $integrationVCenters = @((@($ariaOpsEndpointCredentials) + @($ariaAutomationEndpointCredentials) + @($ariaOpsForLogsEndpointCredentials) + @($ariaOpsForNetworksEndpointCredentials) + @($vidmEndpointCredentials)) | ForEach-Object { $_.VCenterFqdn } | Where-Object { $_ } | Sort-Object -Unique)
        $manager = [PSCustomObject]@{ Fqdn=$SddcManagerFqdn; Username=$SddcManagerUser; Password=$sddcPassword; Domains=$domains; IntegrationVCenters=$integrationVCenters }
        & (Get-Module -Name VcfUpgradePrecheck) {
            Param ($Manager, $OutputPath, $RunId)
            Publish-VcfUpgradePrecheckDomainExecutionPlan -Manager @($Manager) -OutputPath $OutputPath -RunId $RunId -AllowInsecureTls:(Resolve-VcfUpgradePrecheckAllowInsecureTls)
        } $manager $OutputPath $RunId
        exit 0
    }

    $results = Invoke-VcfUpgradePrecheck @invokeParams

    $hasBlockingFailure = @($results | Where-Object { $_.Blocking -and $_.Status -in @('Fail', 'Error') }).Count -gt 0
    exit ([Int]$hasBlockingFailure)
} catch {
    # Log terminating execution errors and exit with code 2.
    Write-LogMessage -Type ERROR -Message "Run terminated unexpectedly: $($_.Exception.Message)"
    Write-Host "VCF_UPGRADE_PRECHECK_FAILURE_REASON: $($_.Exception.Message -replace '\s+', ' ')"
    exit 2
} finally {
    $launcherSecrets.Clear()
    $sddcPasswordPlainText = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_NSX_PASSWORD = $null
    Remove-Variable -Name nsxPasswordPlainText, sddcPasswordPlainText, rootPasswordPlainText, sddcPassword, rootPassword, ariaOpsCredentialsJson, ariaOpsEndpointCredentials, ariaAutomationCredentialsJson, ariaAutomationEndpointCredentials, ariaOpsForLogsCredentialsJson, ariaOpsForLogsEndpointCredentials, ariaOpsForNetworksCredentialsJson, ariaOpsForNetworksEndpointCredentials, ariaVCenterCredentialsJson, ariaVCenterCredentials -ErrorAction SilentlyContinue
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}
