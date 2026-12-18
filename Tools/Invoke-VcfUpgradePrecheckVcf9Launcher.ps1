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
    Runs VCF 9-compatible SDDC Manager checks from a session-only credential payload.
    .DESCRIPTION
    Reads credentials from stdin for server launches or VCF_UPGRADE_PRECHECK_VCF9_RUN_JSON for direct launches.
    Writes one report for all saved SDDC Manager instances.
    .PARAMETER LicenseWarningThresholdDays
    License expiration warning window of 90 to 365 days; 0 keeps the check default.
    .PARAMETER AriaOpsAlertLookbackDays
    Alert start-time window of 1 to 365 days; 0 keeps the default of 30.
    .PARAMETER CertificateWarningThresholdDays
    Certificate expiration warning window of 31 to 365 days; 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.
    .PARAMETER PreUpgradeCheckSetMaxPollAttempts
    Maximum status polls per domain assessment; default 40.
    .PARAMETER MemoryCriticalThresholdPercent
    Optional critical host memory utilization percentage; zero preserves the default.
    .PARAMETER MemoryWarningThresholdPercent
    Optional warning host memory utilization percentage; zero preserves the default.
    .PARAMETER VcfDestinationRelease
    Destination release or family used by target-specific hardware checks.
    .PARAMETER DisableGuestOsChecks
    Skips checks requiring appliance GuestOS credentials without fetching credentials or running guest commands.
    .PARAMETER SkipAllChecks
    Initializes the launcher and writes an empty report without running validation checks.
    .PARAMETER DatastoreFreeThresholdPercent
    Minimum non-vSAN datastore free percentage; default10.
    .PARAMETER VsanDatastoreFreeThresholdPercent
    Minimum vSAN datastore free percentage; default20.
    .PARAMETER VmfsMinimumVersion
    Minimum VMFS major version. Specify 6 to require VMFS6. The default is 5.
    .PARAMETER VmwareToolsMinimumVersionsJson
    Shared VMware Tools minimum versions as a JSON object keyed by major release family.

    .PARAMETER VmHardwareMinimumVersion
    Minimum virtual hardware version. Zero uses the bundled ESX 9.1 baseline.
    .PARAMETER WarnOnE1000Adapters
    Include E1000 and E1000e adapters in the VM network adapter performance review.
    .PARAMETER VsanHclMaxConcurrentHosts
    Host concurrency forwarded to infrastructure checks.
    .OUTPUTS
    Exit code 0 for a completed run, 1 for per-instance errors, and 2 for startup failure.
        .PARAMETER SnapshotSizeWarningGb
        Saved snapshot SizeWarningGb threshold.
        .PARAMETER SnapshotSizeCriticalGb
        Saved snapshot SizeCriticalGb threshold.
        .PARAMETER SnapshotCountWarning
        Saved snapshot CountWarning threshold.
        .PARAMETER SnapshotCountCritical
        Saved snapshot CountCritical threshold.
        .PARAMETER SnapshotAgeWarningHours
        Saved snapshot AgeWarningHours threshold.
        .PARAMETER SnapshotAgeCriticalHours
        Saved snapshot AgeCriticalHours threshold.
#>
[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$AriaOpsAlertLookbackDays = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
    [Parameter()] [AllowEmptyString()] [String]$CheckId = '',
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
    [Parameter(Mandatory = $false)] [Switch]$DisableGuestOsChecks,
    [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
    [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$HealthSummaryMaxPollAttempts = 24,
    [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$LicenseCriticalPercent = 95,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$LicenseWarningPercent = 85,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryCriticalThresholdPercent = 0,
    [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryWarningThresholdPercent = 0,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 40,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
    [Parameter()] [Switch]$SkipAllChecks,
    [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
    [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
    [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
    [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
    [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
    [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
    [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
    [Parameter()] [ValidateRange(5, 6)] [Int]$VmfsMinimumVersion = 5,
    [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$VsanHclMaxConcurrentHosts = 10,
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

if ($null -ne $PSStyle) { $PSStyle.OutputRendering = 'PlainText' }
$release = 'VCF 9'
$failureDetail = 'Launcher credential input is missing or invalid.'
try {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1')
    $browserLaunch = $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN -ceq '1'
    $runJson = (Read-VcfUpgradePrecheckLauncherCredentialInput -Name 'VCF_UPGRADE_PRECHECK_VCF9_RUN_JSON')['VCF_UPGRADE_PRECHECK_VCF9_RUN_JSON']
    if ([String]::IsNullOrWhiteSpace($runJson)) {
        throw [System.ArgumentException]::new($failureDetail)
    }
    $runPayload = ConvertFrom-Json -InputObject $runJson -ErrorAction Stop
    $runJson = $null
    $environmentType = 'VCF9'
    if ($runPayload.environmentType) { $environmentType = [String]$runPayload.environmentType }
    $release = if ($environmentType -eq 'VCF9.1') { 'VCF 9.1' } else { 'VCF 9.0' }
    $fleetPlanId = [Guid]::Empty
    if ($runPayload.fleetPlanId) { $fleetPlanId = [Guid]$runPayload.fleetPlanId }
    $managers = @($runPayload.sddcManagers)
    if ($managers.Count -eq 0) {
        $failureDetail = 'No SDDC Managers were provided.'
        throw [System.ArgumentException]::new($failureDetail)
    }
    $secureManagers = foreach ($manager in $managers) {
        if ([String]::IsNullOrWhiteSpace([String]$manager.password)) {
            $failureDetail = 'SDDC Manager credentials are incomplete.'
            throw [System.ArgumentException]::new($failureDetail)
        }
        $rootCredential = $null
        if ($null -ne $manager.PSObject.Properties['rootPassword'] -and
            -not [String]::IsNullOrEmpty([String]$manager.rootPassword)) {
            $rootCredential = [PSCredential]::new('root', (ConvertTo-SecureString -String ([String]$manager.rootPassword) -AsPlainText -Force))
        }
        [PSCustomObject]@{
            Fqdn = [String]$manager.fqdn
            Username = [String]$manager.username
            InstanceName = [String]$manager.instanceName
            Password = ConvertTo-SecureString -String ([String]$manager.password) -AsPlainText -Force
            RootCredential = $rootCredential
            Domains = @($manager.domains | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) } | ForEach-Object { [String]$_ })
        }
    }
    $fleetManager = $null
    if ($null -ne $runPayload.fleetManager) {
        if ([String]::IsNullOrWhiteSpace([String]$runPayload.fleetManager.fqdn) -or
            [String]::IsNullOrWhiteSpace([String]$runPayload.fleetManager.password)) {
            $failureDetail = 'Fleet credentials are incomplete.'
            throw [System.ArgumentException]::new($failureDetail)
        }
        $fleetManager = [PSCustomObject]@{
            Fqdn = [String]$runPayload.fleetManager.fqdn
            Username = [String]$runPayload.fleetManager.username
            Password = ConvertTo-SecureString -String ([String]$runPayload.fleetManager.password) -AsPlainText -Force
        }
    }
    $operations = $null
    if ($null -ne $runPayload.operations) {
        if ([String]::IsNullOrWhiteSpace([String]$runPayload.operations.fqdn) -or
            [String]::IsNullOrWhiteSpace([String]$runPayload.operations.username) -or
            [String]::IsNullOrWhiteSpace([String]$runPayload.operations.password)) {
            $failureDetail = 'VCF Operations credentials are incomplete.'
            throw [System.ArgumentException]::new($failureDetail)
        }
        $operations = [PSCustomObject]@{
            Fqdn = [String]$runPayload.operations.fqdn
            Username = [String]$runPayload.operations.username
            Password = ConvertTo-SecureString -String ([String]$runPayload.operations.password) -AsPlainText -Force
        }
    }
    $automation = $null
    if ($null -ne $runPayload.automation) {
        if ([String]::IsNullOrWhiteSpace([String]$runPayload.automation.fqdn) -or
            [String]::IsNullOrWhiteSpace([String]$runPayload.automation.username) -or
            [String]::IsNullOrWhiteSpace([String]$runPayload.automation.password)) {
            $failureDetail = 'VCF Automation provider credentials are incomplete.'
            throw [ArgumentException]::new($failureDetail)
        }
        $automation = [PSCustomObject]@{
            Fqdn = [String]$runPayload.automation.fqdn
            Username = [String]$runPayload.automation.username
            Password = ConvertTo-SecureString -String ([String]$runPayload.automation.password) -AsPlainText -Force
        }
    }
    $networks = @(foreach ($endpoint in $runPayload.networks) {
            if ([Uri]::CheckHostName([String]$endpoint.fqdn) -eq [UriHostNameType]::Unknown -or
                [String]::IsNullOrWhiteSpace([String]$endpoint.username) -or [String]::IsNullOrEmpty([String]$endpoint.password)) {
                $failureDetail = 'VCF Operations for Networks credentials are incomplete.'
                throw [ArgumentException]::new($failureDetail)
            }
            [PSCustomObject]@{
                Fqdn = [String]$endpoint.fqdn; Username = [String]$endpoint.username
                Password = ConvertTo-SecureString -String ([String]$endpoint.password) -AsPlainText -Force
            }
        })
    $managementEndpoint=@($runPayload.managementEndpoints | Where-Object { $null -ne $_ } | ForEach-Object { [PSCustomObject]@{Type=[String]$_.type;Fqdn=[String]$_.fqdn} })
    $managers = $null
    $runPayload = $null
    $modulePath = $env:VCF_UPGRADE_PRECHECK_MODULE_PSD1
    if ([String]::IsNullOrWhiteSpace($modulePath)) {
        $modulePath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'VcfUpgradePrecheck.psd1'
    }
    try {
        Import-Module -Name $modulePath -Force -ErrorAction Stop
        Initialize-VcfUpgradePrecheckLauncherCertificatePolicy -BrowserLaunch:$browserLaunch
    } catch {
        $failureDetail = $_.Exception.Message
        throw
    }
    $checkIds = @($CheckId -split ',' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($SkipAllChecks) {
        $failureDetail = 'Could not write the report with validation checks disabled.'
        & (Get-Module -Name VcfUpgradePrecheck) {
            Param ($OutputPath, $RunId, $EnvironmentName, $EnvironmentType)
            $ErrorActionPreference = 'Stop'
            $now = Get-Date
            $report = ConvertTo-VcfUpgradePrecheckReportJson -RunId $RunId -EnvironmentName $EnvironmentName `
                -EnvironmentType $EnvironmentType -Results @() -StartedAt $now -CompletedAt $now
            $reportPath = Write-VcfUpgradePrecheckReport -Report $report -OutputPath $OutputPath -EnvironmentName $EnvironmentName
            $null = Publish-VcfUpgradePrecheckFinalReportFile -Report $report -ReportPath $reportPath -RunId $RunId
        } $OutputPath $RunId $EnvironmentName $environmentType
        Write-Output "$release scan completed with validation checks disabled."
        exit 0
    }
    if ($checkIds.Count -eq 0) {
        $failureDetail = 'At least one check ID is required.'
        throw [System.ArgumentException]::new($failureDetail)
    }
    $failureDetail = 'The scan could not complete. Check the engine log for details.'
    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_RENDER -ceq $RunId) {
        & (Get-Module -Name VcfUpgradePrecheck) {
            Param ($OutputPath, $RunId)
            Export-VcfUpgradePrecheckCompletedDomainReport -OutputPath $OutputPath -RunId $RunId
        } $OutputPath $RunId
        exit 0
    }
    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_DISCOVERY -ceq $RunId) {
        & (Get-Module -Name VcfUpgradePrecheck) {
            Param ($Manager, $OutputPath, $RunId)
            Publish-VcfUpgradePrecheckDomainExecutionPlan -Manager $Manager -OutputPath $OutputPath -RunId $RunId -AllowInsecureTls:(Resolve-VcfUpgradePrecheckAllowInsecureTls)
        } $secureManagers $OutputPath $RunId
        exit 0
    }

    $results = @(Invoke-VcfUpgradePrecheckVcf9Check -CheckId $checkIds -EnvironmentType $environmentType -FleetPlanId $fleetPlanId -SddcManager $secureManagers -FleetManager $fleetManager `
        -Operations $operations -Automation $automation -Networks $networks -ManagementEndpoint $managementEndpoint `
        -AriaOpsAlertLookbackDays $AriaOpsAlertLookbackDays `
        -VmwareToolsMinimumVersions (ConvertFrom-Json -InputObject $VmwareToolsMinimumVersionsJson -ErrorAction Stop) `
        -SnapshotSizeWarningGb $SnapshotSizeWarningGb `
        -SnapshotSizeCriticalGb $SnapshotSizeCriticalGb `
        -SnapshotCountWarning $SnapshotCountWarning `
        -SnapshotCountCritical $SnapshotCountCritical `
        -SnapshotAgeWarningHours $SnapshotAgeWarningHours `
        -SnapshotAgeCriticalHours $SnapshotAgeCriticalHours `
        -RunId $RunId -OutputPath $OutputPath -EnvironmentName $EnvironmentName `
        -LicenseWarningPercent $LicenseWarningPercent -LicenseCriticalPercent $LicenseCriticalPercent `
        -LicenseWarningThresholdDays $LicenseWarningThresholdDays `
        -HealthSummaryMaxPollAttempts $HealthSummaryMaxPollAttempts -PreUpgradeCheckSetMaxPollAttempts $PreUpgradeCheckSetMaxPollAttempts `
        -VmHardwareMinimumVersion $VmHardwareMinimumVersion -WarnOnE1000Adapters:$WarnOnE1000Adapters -VsanHclMaxConcurrentHosts $VsanHclMaxConcurrentHosts -VcfDestinationRelease $VcfDestinationRelease `
        -MemoryWarningThresholdPercent $MemoryWarningThresholdPercent -MemoryCriticalThresholdPercent $MemoryCriticalThresholdPercent `
        -DatastoreFreeThresholdPercent $DatastoreFreeThresholdPercent -VsanDatastoreFreeThresholdPercent $VsanDatastoreFreeThresholdPercent -VmfsMinimumVersion $VmfsMinimumVersion `
        -DisableGuestOsChecks:$DisableGuestOsChecks `
        -CertificateWarningThresholdDays $CertificateWarningThresholdDays `
        -AllowInsecureTls:($env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'true'))
    Write-Output "$release scan completed: $($results.Count) result(s)."
    if (@($results | Where-Object { $_.Status -eq 'Error' }).Count -gt 0) { exit 1 }
    exit 0
} catch {
    Write-Output "VCF_UPGRADE_PRECHECK_FAILURE_REASON: $release scan failed. $($failureDetail -replace '\s+', ' ')"
    exit 2
} finally {
    $env:VCF_UPGRADE_PRECHECK_VCF9_RUN_JSON = $null
    $runJson = $null
    $runPayload = $null
    $managers = $null
    $manager = $null
    $rootCredential = $null
    $secureManagers = $null
    $fleetManager = $null
    $operations = $null
    $automation = $null
    $networks = $null
    $managementEndpoint = $null
}
