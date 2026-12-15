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
    Command-line entry point for validating the credentials of a directly connected vCenter.

    .DESCRIPTION
    Verifies the vCenter SSO login, the vCenter appliance root password and, when an NSX Manager is
    supplied, the NSX Manager login. Reads passwords from stdin for server launches or from the direct-launch environment
    `VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD`, `VCF_UPGRADE_PRECHECK_ROOT_PASSWORD` and `VCF_UPGRADE_PRECHECK_NSX_PASSWORD`.

    Also verifies the Aria component logins and appliance root passwords supplied in
    `VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON`, `VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON`,
    `VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON`, `VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON`,
    `VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON` and `VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON`.

    Outputs one JSON object to stdout:
    - `success`: Boolean indicating whether every verification was accepted.
    - `error`: Error message string if validation could not run.
    - `phases`: Array of `{ name, status, error }` entries, one per verification.
    - `domains`: Always an empty array; vSphere environments have no workload domains.

    Mid-run phase status is written to `validate-credentials-progress.json` under the base directory
    so the browser can update its checklist while the check is still running.

    .PARAMETER VCenterFqdn
    Fully qualified domain name of the vCenter.

    .PARAMETER VCenterUser
    vCenter SSO user name.

    .PARAMETER NsxManagerFqdn
    Optional NSX Manager FQDN. Requires NsxManagerUser and VCF_UPGRADE_PRECHECK_NSX_PASSWORD.

    .PARAMETER NsxManagerUser
    NSX Manager user name.

    .PARAMETER ImportSddcManagerFqdn
    Optional destination SDDC Manager FQDN for vSphere Import. Requires ImportSddcManagerUser and VCF_UPGRADE_PRECHECK_SDDC_PASSWORD.

    .PARAMETER ImportSddcManagerUser
    Destination SDDC Manager user name.

    .PARAMETER ConnectivityTimeoutSeconds
    Maximum time to wait for each destination or Aria TCP reachability check.

    .NOTES
    Acts as the entry point contract for vSphere credential validation execution.

    .EXAMPLE
    pwsh -NoProfile -NonInteractive -File Invoke-VcfUpgradePrecheckValidateVSphereCredentials.ps1 -VCenterFqdn vc01.example.com -VCenterUser administrator@vsphere.local
#>

[CmdletBinding()]
Param (
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterUser,
    [Parameter(Mandatory = $false)] [String]$NsxManagerFqdn = '',
    [Parameter(Mandatory = $false)] [String]$NsxManagerUser = '',
    [Parameter(Mandatory = $false)] [String]$ImportSddcManagerFqdn = '',
    [Parameter(Mandatory = $false)] [String]$ImportSddcManagerUser = '',
    [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$ConnectivityTimeoutSeconds = 15
)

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

if ($null -ne $PSStyle) { $PSStyle.OutputRendering = 'PlainText' }

$envModulePsd1 = ([String]$env:VCF_UPGRADE_PRECHECK_MODULE_PSD1).Trim()
if (-not [String]::IsNullOrWhiteSpace($envModulePsd1) -and (Test-Path -LiteralPath $envModulePsd1 -PathType Leaf)) {
    $modulePath = $envModulePsd1
} else {
    $modulePath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'VcfUpgradePrecheck.psd1'
}
try {
    Import-Module -Name $modulePath -Force -ErrorAction Stop
    Initialize-VcfUpgradePrecheckLauncherCertificatePolicy -BrowserLaunch:$browserLaunch
} catch {
    @{ success = $false; error = "Could not initialize VcfUpgradePrecheck from `"$modulePath`": $($_.Exception.Message)" } | ConvertTo-Json -Compress
    exit 1
}

$credentialOutputDirectory = ([String]$env:VCF_UPGRADE_PRECHECK_CREDENTIAL_OUTPUT_DIRECTORY).Trim()
try {
    Initialize-VcfUpgradePrecheckLogging -LogDirectory $credentialOutputDirectory | Out-Null
} catch {
    # Logging initialization is best-effort when base directory environment variables are unconfigured.
    Write-Verbose "File logging unavailable: $($_.Exception.Message)"
}

$vcenterPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD']
$rootPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_ROOT_PASSWORD']
$nsxPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_NSX_PASSWORD']
if ([String]::IsNullOrEmpty($vcenterPasswordPlainText) -or [String]::IsNullOrEmpty($rootPasswordPlainText)) {
    Write-LogMessage -Type ERROR -Message 'Credential check aborted: VCF_UPGRADE_PRECHECK_VCENTER_PASSWORD and VCF_UPGRADE_PRECHECK_ROOT_PASSWORD credential inputs are required.'
    @{ success = $false; error = 'The vCenter and root passwords are required.' } | ConvertTo-Json -Compress
    exit 1
}

$credentialProgressPath = $null
if ($credentialOutputDirectory) {
    $credentialProgressPath = Join-Path -Path $credentialOutputDirectory -ChildPath 'validate-credentials-progress.json'
} elseif (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
    $credentialProgressPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'validate-credentials-progress.json'
}
$progressPhases = [System.Collections.Generic.List[Object]]::new()
$writeProgress = {
    Param ([String]$Name, [String]$Status, [String]$ErrorMessage)
    $existingPhase = $progressPhases | Where-Object { $_.name -eq $Name } | Select-Object -First 1
    if ($existingPhase) {
        $existingPhase.status = $Status
        $existingPhase.error = $ErrorMessage
    } else {
        $progressPhases.Add(@{ name = $Name; status = $Status; error = $ErrorMessage })
    }
    if (-not $credentialProgressPath) { return }
    # Best-effort mid-run status for the browser UI to poll; the final stdout JSON stays authoritative.
    try {
        Set-Content -LiteralPath $credentialProgressPath -Value (@{ phases = $progressPhases.ToArray(); attemptId = [String]$env:VCF_UPGRADE_PRECHECK_CREDENTIAL_ATTEMPT_ID } | ConvertTo-Json -Depth 4 -Compress) -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not write credential check progress file: $($_.Exception.Message)"
    }
}

try {
    $validationParams = @{
        VCenterFqdn         = $VCenterFqdn
        VCenterUser         = $VCenterUser
        VCenterPassword     = (ConvertTo-SecureString -String $vcenterPasswordPlainText -AsPlainText -Force)
        VCenterRootPassword = (ConvertTo-SecureString -String $rootPasswordPlainText -AsPlainText -Force)
        OnPhase             = $writeProgress
    }
    if (-not [String]::IsNullOrWhiteSpace($NsxManagerFqdn) -and -not [String]::IsNullOrEmpty($nsxPasswordPlainText)) {
        $validationParams['NsxManagerFqdn'] = $NsxManagerFqdn
        $validationParams['NsxManagerUser'] = $NsxManagerUser
        $validationParams['NsxManagerPassword'] = ConvertTo-SecureString -String $nsxPasswordPlainText -AsPlainText -Force
    }
    if ($ImportSddcManagerFqdn -or $ImportSddcManagerUser) {
        if (-not $ImportSddcManagerFqdn -or -not $ImportSddcManagerUser -or -not $launcherSecrets['VCF_UPGRADE_PRECHECK_SDDC_PASSWORD']) {
            throw [System.ArgumentException]::new('Enter the destination SDDC Manager FQDN, username, and password together.')
        }
        $validationParams['ImportSddcManagerFqdn'] = $ImportSddcManagerFqdn
        $validationParams['ImportSddcManagerCredential'] = [PSCredential]::new($ImportSddcManagerUser,
            (ConvertTo-SecureString -String $launcherSecrets['VCF_UPGRADE_PRECHECK_SDDC_PASSWORD'] -AsPlainText -Force))
    }
    $validationParams['AriaEndpointCredentials'] = @{
        AriaOperations     = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON')
        AriaAutomation     = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON')
        AriaOpsForLogs     = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON')
        AriaOpsForNetworks = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON')
        Vidm               = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON')
    }
    $validationParams['AriaVCenterCredentialEntries'] = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON'] -SourceName 'VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON')
    $validationParams['AriaGuestOsEndpointEntries'] = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $env:VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON -SourceName 'VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON')
    $validationParams['ConnectivityTimeoutSeconds'] = $ConnectivityTimeoutSeconds
    Write-LogMessage -Type INFO -Message "Checking credentials for vCenter `"$VCenterFqdn`" as `"$VCenterUser`"."
    $outcome = Invoke-VcfUpgradePrecheckVSphereCredentialValidation @validationParams
    @{
        success = $outcome.Success
        error   = $outcome.Error
        phases  = @($outcome.Phases)
        domains = @()
    } | ConvertTo-Json -Depth 4 -Compress
    exit ([Int](-not $outcome.Success))
} catch {
    Write-LogMessage -Type ERROR -Message "Credential validation failed: $($_.Exception.Message)"
    @{ success = $false; error = $_.Exception.Message; phases = @($progressPhases); domains = @() } | ConvertTo-Json -Depth 4 -Compress
    exit 1
} finally {
    $launcherSecrets.Clear()
    $vcenterPasswordPlainText = $null
    $rootPasswordPlainText = $null
    $nsxPasswordPlainText = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON = $null
    Remove-Variable -Name vcenterPasswordPlainText, rootPasswordPlainText, nsxPasswordPlainText, validationParams -ErrorAction SilentlyContinue
}
