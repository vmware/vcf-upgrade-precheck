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
    Command-line entry point for validating SDDC Manager and appliance root credentials.

    .DESCRIPTION
    Connects to SDDC Manager to validate provided API credentials and discover deployed workload domains.
    Verifies the stored SSO credential for every discovered management and workload domain vCenter.
    Reads SDDC Manager and root passwords from stdin for server launches or from the direct-launch environment (`VCF_UPGRADE_PRECHECK_SDDC_PASSWORD`
    and `VCF_UPGRADE_PRECHECK_ROOT_PASSWORD`).

    When `VCF_UPGRADE_PRECHECK_ROOT_PASSWORD` is supplied, additionally verifies SDDC Manager appliance root credentials
    via `Test-VcfUpgradePrecheckSddcManagerRootCredential` by executing guest operations commands against the SDDC Manager VM.

    When `VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON` is supplied (a JSON array of `{Name, Fqdn, Username, Password}`),
    additionally verifies reachability and authentication for each standalone Aria Operations endpoint declared
    on the environment via `Connect-VcfUpgradePrecheckAriaOpsEndpoint`. `VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON` does the
    same for standalone Aria Automation endpoints via `Connect-VcfUpgradePrecheckAriaAutomationEndpoint`, and
    `VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON` does the same for standalone Aria Operations for Logs endpoints via
    `Connect-VcfUpgradePrecheckAriaOpsForLogsEndpoint`, and `VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON` does the same for
    standalone Aria Operations for Networks endpoints via `Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint`. All four run
    their endpoints concurrently via `ForEach-Object -Parallel`.

    When both `VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON` (per-Aria-vCenter `{Fqdn, Username, Password, CredentialType}`
    entries, `CredentialType` one of `vCenterUser`/`vCenterRoot`) and `VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON`
    (per-Aria-vCenter `{VCenterFqdn, VmNames}` entries) are supplied, additionally runs an upfront guestOS root
    credential validation against every configured Aria appliance node - in parallel across all nodes on a given
    vCenter - instead of leaving that to the lazy, first-check-wins path in `Get-VcfUpgradePrecheckAriaVCenterRootCredential`.

    Outputs a structured JSON payload to stdout detailing validation status, execution phases, and discovered domains:
    - `success`: Boolean indicating overall credential validation success.
    - `error`: Error message string if validation failed at the top level.
    - `phases`: Array of validation phase results (Network Reachability, SDDC Manager Authentication, vCenter SSO Stored Credential per vCenter,
      Aria Suite Lifecycle Connectivity (with appliance FQDN), Aria Operations/Aria Automation Network Reachability/
      Authentication per endpoint, ESX Host Reachability for SDDC Manager, VMware Tools Status, SDDC Manager Root Authentication).
    - `domains`: Array of discovered VCF domain names, domain types, vCenter FQDNs, and NSX Manager VIP FQDNs.

    Writes audit log entries using `Write-LogMessage` throughout the validation process.

    .PARAMETER SddcManagerFqdn
    Fully qualified domain name of the SDDC Manager appliance.

    .PARAMETER SddcManagerUser
    Username for SDDC Manager authentication.

    .PARAMETER ConnectivityTimeoutSeconds
    Maximum duration in seconds to wait for TCP reachability checks. Defaults to 30 seconds.

    .PARAMETER VCenterDomain
    Workload domain names whose stored vCenter credentials should be verified. Discovery returns all domains.

    .PARAMETER IncludeManagementVCenter
    Also verifies the management domain vCenter when required by the selected checks.

    .PARAMETER ManagementVCenterOnly
    Limits stored vCenter authentication to the management domain.

    .PARAMETER SkipStoredVCenterCheck
    Skips stored vCenter authentication when the selected checks do not require it.

    .PARAMETER SkipLifecycleCheck
    Skips Aria Suite Lifecycle reachability when the selected checks do not require it.

    .NOTES
    Acts as the entry point contract for credential validation execution.

    .EXAMPLE
    pwsh -NoProfile -NonInteractive -File Invoke-VcfUpgradePrecheckValidateCredentials.ps1 -SddcManagerFqdn sddc.example.com -SddcManagerUser administrator@vsphere.local
#>

[CmdletBinding()]
Param (
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$SddcManagerFqdn,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$SddcManagerUser,
    [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 30,
    [Parameter(Mandatory = $false)] [String[]]$VCenterDomain = @(),
    [Parameter(Mandatory = $false)] [Switch]$IncludeManagementVCenter,
    [Parameter(Mandatory = $false)] [Switch]$ManagementVCenterOnly,
    [Parameter(Mandatory = $false)] [Switch]$SkipStoredVCenterCheck,
    [Parameter(Mandatory = $false)] [Switch]$SkipLifecycleCheck
)

. (Join-Path -Path $PSScriptRoot -ChildPath 'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1')
$browserLaunch = $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN -ceq '1'
$launcherSecrets = Read-VcfUpgradePrecheckLauncherCredentialInput -Name @(
    'VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON',
    'VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON',
    'VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON',
    'VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON',
    'VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON',
    'VCF_UPGRADE_PRECHECK_ROOT_PASSWORD',
    'VCF_UPGRADE_PRECHECK_SDDC_PASSWORD',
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
    Write-Verbose "Logging initialization skipped: $($_.Exception.Message)"
}

$sddcPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_SDDC_PASSWORD']
if ([String]::IsNullOrEmpty($sddcPasswordPlainText)) {
    Write-LogMessage -Type ERROR -Message 'Credential check aborted: VCF_UPGRADE_PRECHECK_SDDC_PASSWORD credential input is missing.'
    @{ success = $false; error = 'VCF_UPGRADE_PRECHECK_SDDC_PASSWORD credential input is missing.' } | ConvertTo-Json -Compress
    exit 1
}

$credentialProgressPath = $null
if ($credentialOutputDirectory) {
    $credentialProgressPath = Join-Path -Path $credentialOutputDirectory -ChildPath 'validate-credentials-progress.json'
} elseif (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
    $credentialProgressPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'validate-credentials-progress.json'
}

function Write-CredentialCheckProgress {

    <#
    .SYNOPSIS
    Writes credential check progress for the browser.
    .DESCRIPTION
    Saves the current phases so the browser can poll for updates during validation.
    .PARAMETER Phases
    Current credential check phases.
    .EXAMPLE
    Write-CredentialCheckProgress -Phases @(@{ name = 'SDDC Manager Authentication'; status = 'pass' })
    .NOTES
    The final JSON response remains authoritative if a progress write fails.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [ValidateNotNull()] [Object[]]$Phases
    )

    # Best-effort mid-run status for the browser UI to poll; the final stdout JSON stays authoritative.
    if (-not $credentialProgressPath) { return }
    try {
        Set-Content -LiteralPath $credentialProgressPath -Value (@{ phases = $Phases; attemptId = [String]$env:VCF_UPGRADE_PRECHECK_CREDENTIAL_ATTEMPT_ID } | ConvertTo-Json -Depth 4 -Compress) -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not write credential check progress file: $($_.Exception.Message)"
    }
}
function Set-CredentialCheckPhase {

    <#
    .SYNOPSIS
    Records a credential check phase and publishes progress.
    .DESCRIPTION
    Updates phases by name so a later result can replace an earlier one.
    .PARAMETER Detail
    Optional text describing the result.
    .PARAMETER ErrorMessage
    Optional explanation of a failed check.
    .PARAMETER Name
    Label identifying the phase.
    .PARAMETER Status
    Current status of the phase.
    .EXAMPLE
    Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'pass'
    .NOTES
    The phase list also supplies the final JSON response.
    #>

    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Mutates an in-memory phase list local to this script''s own run, not external system state - no destructive action for -WhatIf/-Confirm to gate.')]
    Param (
        [Parameter(Mandatory = $false)] [String]$Detail,
        [Parameter(Mandatory = $false)] [String]$ErrorMessage,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Status
    )

    # Updates a phase already in $script:phases in place (e.g. a callback's early "pass" later
    # confirmed or overridden by the caller's own final determination) rather than appending a
    # second entry for the same name - keeps $script:phases the single source of truth so every
    # progress write and the final stdout JSON agree on one entry per phase name.
    $phase = $script:phases | Where-Object { $_.name -eq $Name } | Select-Object -First 1
    if ($null -eq $phase) {
        $phase = @{ name = $Name }
        $script:phases += $phase
    }
    $phase.status = $Status
    $phase.error = $ErrorMessage
    if ($Detail) {
        $phase.detail = $Detail
    } else {
        $phase.Remove('detail')
    }
    Write-CredentialCheckProgress -Phases $script:phases
}

$sddcPassword = $null
$rootPassword = $null
$Context = $null
$phases = @()
$domains = @()
Write-CredentialCheckProgress -Phases $phases

try {
    $sddcPassword = ConvertTo-SecureString -String $sddcPasswordPlainText -AsPlainText -Force
    $Context = New-VcfUpgradePrecheckContext
    $Context.AllowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls

    try {
        Connect-VcfUpgradePrecheckSddcManager -Context $Context -Fqdn $SddcManagerFqdn -User $SddcManagerUser -Password $sddcPassword `
            -IgnoreInvalidCertificate:$Context.AllowInsecureTls -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds `
            -OnReachable { Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'pass' }
        Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'pass'
        Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'pass'
        Write-LogMessage -Type INFO -Message "Authentication successful: SDDC Manager `"$SddcManagerFqdn`" as `"$SddcManagerUser`"."

        try {
            $sddcManagerVersion = Get-VcfUpgradePrecheckVcfVersion -Context $Context
            Write-LogMessage -Type INFO -Message "SDDC Manager `"$SddcManagerFqdn`" version: $sddcManagerVersion."
            $versionSupportMessage = Get-VcfUpgradePrecheckSddcVersionSupportMessage -Fqdn $SddcManagerFqdn -Version $sddcManagerVersion
            if ($versionSupportMessage) {
                Write-LogMessage -Type ERROR -Message $versionSupportMessage
                Set-CredentialCheckPhase -Name 'SDDC Manager Version' -Status 'fail' -ErrorMessage $versionSupportMessage
                @{
                    success = $false
                    error   = $null
                    phases  = $phases
                } | ConvertTo-Json -Depth 5 -Compress
                exit 1
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not retrieve SDDC Manager version for `"$SddcManagerFqdn`": $($_.Exception.Message)"
        }

        try {
            $nsxManagerFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
            Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $nsxManagerFqdn
            try {
                $nsxManagerVersion = Get-VcfUpgradePrecheckNsxManagerVersion -Context $Context -Server $nsxManagerFqdn
                Write-LogMessage -Type INFO -Message "NSX Manager `"$nsxManagerFqdn`" version: $nsxManagerVersion."
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not retrieve NSX Manager version for `"$nsxManagerFqdn`": $($_.Exception.Message)"
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "NSX Manager credential check skipped: $($_.Exception.Message)"
        }

        # Populate VCF domain inventory for UI selection filters.
        try {
            $domains = @((Invoke-VcfGetDomains -ErrorAction Stop).Elements | ForEach-Object {
                @{
                    name = [String]$_.Name
                    type = [String]$_.Type
                    vcenters = @($_.VCenters | Where-Object { $_.Fqdn } | ForEach-Object { [String]$_.Fqdn })
                    nsxManager = [String]$_.NsxtCluster.VipFqdn
                }
            })
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not retrieve VCF domains for `"$SddcManagerFqdn`": $($_.Exception.Message)"
        }

        if (-not $SkipStoredVCenterCheck) {
            $credentialDomains = $domains
            if ($ManagementVCenterOnly) {
                $credentialDomains = @($domains | Where-Object { $_.type -eq 'MANAGEMENT' })
            } elseif ($VCenterDomain.Count -gt 0) {
                $credentialDomains = @($domains | Where-Object {
                    $_.name -in $VCenterDomain -or ($IncludeManagementVCenter -and $_.type -eq 'MANAGEMENT')
                })
            }
            $vcenterFqdns = @($credentialDomains | ForEach-Object { $_.vcenters } |
                Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
            if ($vcenterFqdns.Count -eq 0) {
                Set-CredentialCheckPhase -Name "Stored vCenter Credentials ($SddcManagerFqdn)" -Status 'fail' -ErrorMessage 'Could not discover vCenters for stored SSO credential verification. Check the SDDC Manager domain inventory, then rerun.'
            }
            foreach ($vcenterFqdn in $vcenterFqdns) {
                $storedPhase = Invoke-VcfUpgradePrecheckVCenterStoredCredentialProbe -Context $Context -Fqdn $vcenterFqdn
                Set-CredentialCheckPhase -Name $storedPhase.name -Status $storedPhase.status -ErrorMessage $storedPhase.error
            }
        }

        $vrslcmConnection = $null
        if (-not $SkipLifecycleCheck) {
            try {
                $vrslcmConnection = Get-VcfUpgradePrecheckVrslcmConnection -Context $Context
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not resolve Aria Suite Lifecycle connection details: $($_.Exception.Message)"
            }
        }
        if ($vrslcmConnection) {
            $vrslcmPhaseName = "Aria Suite Lifecycle Connectivity ($($vrslcmConnection.Fqdn))"
            Write-LogMessage -Type INFO -NoNewline -Message "Checking network reachability to Aria Suite Lifecycle `"$($vrslcmConnection.Fqdn)`":443 (up to $ConnectivityTimeoutSeconds second(s))..."
            if (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $vrslcmConnection.Fqdn -Port 443 -TimeoutSeconds $ConnectivityTimeoutSeconds) {
                Write-LogMessage -Type INFO -Continuation -Message 'reachable.'
                $phases += @{ name = $vrslcmPhaseName; status = 'pass'; error = $null }
            } else {
                Write-LogMessage -Type WARNING -Continuation -Message 'not reachable.'
                $phases += @{
                    name   = $vrslcmPhaseName
                    status = 'fail'
                    error  = "Aria Suite Lifecycle (`"$($vrslcmConnection.Fqdn)`") is not reachable on port 443. Check VPN/network connectivity, firewall rules, and DNS resolution. Aria Suite checks will fail or time out until this is resolved."
                }
            }
            Write-CredentialCheckProgress -Phases $phases
        }

        # Validate reachability and authentication for each standalone Aria Operations endpoint
        # (Environment.Integrations) that the browser supplied a session-only password for.
        # Every endpoint is independent of the others, so all of them are probed concurrently
        # (mirroring Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe's ForEach-Object -Parallel
        # pattern) instead of one at a time - otherwise an environment with several Aria
        # Operations nodes pays their combined connect/auth latency serially.
        $ariaOpsCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON']
        if (-not [String]::IsNullOrEmpty($ariaOpsCredentialsJson)) {
            try {
                $ariaOpsCredentialEntries = @(ConvertFrom-Json -InputObject $ariaOpsCredentialsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON: $($_.Exception.Message)"
                $ariaOpsCredentialEntries = @()
            }

            $ariaOpsProbeResults = @($ariaOpsCredentialEntries | ForEach-Object -ThrottleLimit 5 -Parallel {
                Import-Module -Name $using:modulePath -Force -ErrorAction SilentlyContinue
                $entry = $_
                $probe = [Ordered]@{ Fqdn = $entry.Fqdn; Username = $entry.Username; Success = $false; Version = $null; VersionError = $null; ErrorMessage = $null }
                try {
                    $securePassword = ConvertTo-SecureString -String $entry.Password -AsPlainText -Force
                    $credential = [PSCredential]::new($entry.Username, $securePassword)
                    $connection = Connect-VcfUpgradePrecheckAriaOpsEndpoint -Context $using:Context -Fqdn $entry.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $using:ConnectivityTimeoutSeconds
                    $probe.Success = $true
                    try { $probe.Version = Get-VcfUpgradePrecheckAriaOpsVersion -Connection $connection } catch { $probe.VersionError = $_.Exception.Message }
                } catch {
                    $probe.ErrorMessage = $_.Exception.Message
                }
                [PSCustomObject]$probe
            })

            foreach ($ariaOpsResult in $ariaOpsProbeResults) {
                $ariaOpsLabel = $ariaOpsResult.Fqdn
                if ($ariaOpsResult.Success) {
                    Write-LogMessage -Type INFO -Message "Authentication successful: Aria Operations `"$ariaOpsLabel`" as `"$($ariaOpsResult.Username)`"."
                    if ($ariaOpsResult.Version) {
                        Write-LogMessage -Type INFO -Message "Aria Operations `"$ariaOpsLabel`" version: $($ariaOpsResult.Version)."
                    } elseif ($ariaOpsResult.VersionError) {
                        Write-LogMessage -Type WARNING -Message "Could not retrieve Aria Operations version for `"$ariaOpsLabel`": $($ariaOpsResult.VersionError)"
                    }
                    $phases += @{ name = "Aria Operations Network Reachability ($ariaOpsLabel)"; status = 'pass'; error = $null }
                    $phases += @{ name = "Aria Operations Authentication ($ariaOpsLabel)"; status = 'pass'; error = $null }
                } else {
                    Write-LogMessage -Type WARNING -Message "Authentication failed: Aria Operations `"$ariaOpsLabel`" - $($ariaOpsResult.ErrorMessage)"

                    if ($ariaOpsResult.ErrorMessage -match 'Could not reach.*on port \d+') {
                        $phases += @{ name = "Aria Operations Network Reachability ($ariaOpsLabel)"; status = 'fail'; error = "Aria Operations (`"$ariaOpsLabel`") is not reachable on port 443. Check VPN/network connectivity, firewall rules, and DNS resolution." }
                    } else {
                        $phases += @{ name = "Aria Operations Network Reachability ($ariaOpsLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Operations Authentication ($ariaOpsLabel)"; status = 'fail'; error = "Invalid username or password for Aria Operations (`"$ariaOpsLabel`"). Verify the credential entered for this endpoint." }
                    }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name ariaOpsCredentialsJson, ariaOpsCredentialEntries, ariaOpsProbeResults -ErrorAction SilentlyContinue
        }

        # Validate reachability and authentication for each standalone Aria Automation endpoint
        # (Environment.Integrations) that the browser supplied a session-only password for, all
        # probed concurrently for the same reason as the Aria Operations block above.
        $ariaAutomationCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON']
        if (-not [String]::IsNullOrEmpty($ariaAutomationCredentialsJson)) {
            try {
                $ariaAutomationCredentialEntries = @(ConvertFrom-Json -InputObject $ariaAutomationCredentialsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON: $($_.Exception.Message)"
                $ariaAutomationCredentialEntries = @()
            }

            $ariaAutomationProbeResults = @($ariaAutomationCredentialEntries | ForEach-Object -ThrottleLimit 5 -Parallel {
                Import-Module -Name $using:modulePath -Force -ErrorAction SilentlyContinue
                $entry = $_
                $probe = [Ordered]@{ Fqdn = $entry.Fqdn; Username = $entry.Username; Success = $false; Version = $null; VersionError = $null; ErrorMessage = $null }
                try {
                    $securePassword = ConvertTo-SecureString -String $entry.Password -AsPlainText -Force
                    $credential = [PSCredential]::new($entry.Username, $securePassword)
                    $connection = Connect-VcfUpgradePrecheckAriaAutomationEndpoint -Context $using:Context -Fqdn $entry.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $using:ConnectivityTimeoutSeconds
                    $probe.Success = $true
                    try { $probe.Version = Get-VcfUpgradePrecheckAriaAutomationVersion -CredentialInfo $connection } catch { $probe.VersionError = $_.Exception.Message }
                } catch {
                    $probe.ErrorMessage = $_.Exception.Message
                }
                [PSCustomObject]$probe
            })

            foreach ($ariaAutomationResult in $ariaAutomationProbeResults) {
                $ariaAutomationLabel = $ariaAutomationResult.Fqdn
                if ($ariaAutomationResult.Success) {
                    Write-LogMessage -Type INFO -Message "Authentication successful: Aria Automation `"$ariaAutomationLabel`" as `"$($ariaAutomationResult.Username)`"."
                    if ($ariaAutomationResult.Version) {
                        Write-LogMessage -Type INFO -Message "Aria Automation `"$ariaAutomationLabel`" version: $($ariaAutomationResult.Version)."
                    } elseif ($ariaAutomationResult.VersionError) {
                        Write-LogMessage -Type WARNING -Message "Could not retrieve Aria Automation version for `"$ariaAutomationLabel`": $($ariaAutomationResult.VersionError)"
                    }
                    $phases += @{ name = "Aria Automation Network Reachability ($ariaAutomationLabel)"; status = 'pass'; error = $null }
                    $phases += @{ name = "Aria Automation Authentication ($ariaAutomationLabel)"; status = 'pass'; error = $null }
                } else {
                    if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $ariaAutomationResult.ErrorMessage) -eq 'ServiceUnavailable') {
                        Write-LogMessage -Type WARNING -Message $ariaAutomationResult.ErrorMessage
                        $phases += @{ name = "Aria Automation Network Reachability ($ariaAutomationLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Automation Authentication ($ariaAutomationLabel)"; status = 'fail'; error = $ariaAutomationResult.ErrorMessage }
                    } elseif ($ariaAutomationResult.ErrorMessage -match 'Could not reach.*on port \d+') {
                        $phases += @{ name = "Aria Automation Network Reachability ($ariaAutomationLabel)"; status = 'fail'; error = "Aria Automation (`"$ariaAutomationLabel`") is not reachable on port 443. Check VPN/network connectivity, firewall rules, and DNS resolution." }
                    } elseif ($ariaAutomationResult.ErrorMessage -match '^Failed to connect to Aria Automation ') {
                        Write-LogMessage -Type WARNING -Message $ariaAutomationResult.ErrorMessage
                        $phases += @{ name = "Aria Automation Network Reachability ($ariaAutomationLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Automation Authentication ($ariaAutomationLabel)"; status = 'fail'; error = "Could not connect to Aria Automation at $ariaAutomationLabel. Check network connectivity and the engine log." }
                    } else {
                        Write-LogMessage -Type WARNING -Message "Authentication failed: Aria Automation `"$ariaAutomationLabel`" - $($ariaAutomationResult.ErrorMessage)"
                        $phases += @{ name = "Aria Automation Network Reachability ($ariaAutomationLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Automation Authentication ($ariaAutomationLabel)"; status = 'fail'; error = "Invalid username or password for Aria Automation (`"$ariaAutomationLabel`"). Verify the credential entered for this endpoint." }
                    }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name ariaAutomationCredentialsJson, ariaAutomationCredentialEntries, ariaAutomationProbeResults -ErrorAction SilentlyContinue
        }

        # Validate reachability and authentication for each standalone Aria Operations for Logs
        # endpoint (Environment.Integrations) that the browser supplied a session-only password
        # for, all probed concurrently for the same reason as the two blocks above.
        $ariaOpsForLogsCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON']
        if (-not [String]::IsNullOrEmpty($ariaOpsForLogsCredentialsJson)) {
            try {
                $ariaOpsForLogsCredentialEntries = @(ConvertFrom-Json -InputObject $ariaOpsForLogsCredentialsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON: $($_.Exception.Message)"
                $ariaOpsForLogsCredentialEntries = @()
            }

            $ariaOpsForLogsProbeResults = @($ariaOpsForLogsCredentialEntries | ForEach-Object -ThrottleLimit 5 -Parallel {
                Import-Module -Name $using:modulePath -Force -ErrorAction SilentlyContinue
                $entry = $_
                $probe = [Ordered]@{ Fqdn = $entry.Fqdn; Username = $entry.Username; Success = $false; Version = $null; VersionError = $null; ErrorMessage = $null }
                try {
                    $securePassword = ConvertTo-SecureString -String $entry.Password -AsPlainText -Force
                    $credential = [PSCredential]::new($entry.Username, $securePassword)
                    $session = Connect-VcfUpgradePrecheckAriaOpsForLogsEndpoint -Context $using:Context -Fqdn $entry.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $using:ConnectivityTimeoutSeconds
                    $probe.Success = $true
                    try { $probe.Version = Get-VcfUpgradePrecheckAriaOpsForLogsVersion -Session $session } catch { $probe.VersionError = $_.Exception.Message }
                } catch {
                    $probe.ErrorMessage = $_.Exception.Message
                }
                [PSCustomObject]$probe
            })

            foreach ($ariaOpsForLogsResult in $ariaOpsForLogsProbeResults) {
                $ariaOpsForLogsLabel = $ariaOpsForLogsResult.Fqdn
                if ($ariaOpsForLogsResult.Success) {
                    Write-LogMessage -Type INFO -Message "Authentication successful: Aria Operations for Logs `"$ariaOpsForLogsLabel`" as `"$($ariaOpsForLogsResult.Username)`"."
                    if ($ariaOpsForLogsResult.Version) {
                        Write-LogMessage -Type INFO -Message "Aria Operations for Logs `"$ariaOpsForLogsLabel`" version: $($ariaOpsForLogsResult.Version)."
                    } elseif ($ariaOpsForLogsResult.VersionError) {
                        Write-LogMessage -Type WARNING -Message "Could not retrieve Aria Operations for Logs version for `"$ariaOpsForLogsLabel`": $($ariaOpsForLogsResult.VersionError)"
                    }
                    $phases += @{ name = "Aria Operations for Logs Network Reachability ($ariaOpsForLogsLabel)"; status = 'pass'; error = $null }
                    $phases += @{ name = "Aria Operations for Logs Authentication ($ariaOpsForLogsLabel)"; status = 'pass'; error = $null }
                } else {
                    Write-LogMessage -Type WARNING -Message "Authentication failed: Aria Operations for Logs `"$ariaOpsForLogsLabel`" - $($ariaOpsForLogsResult.ErrorMessage)"

                    if ($ariaOpsForLogsResult.ErrorMessage -match 'Could not reach.*on port \d+') {
                        $phases += @{ name = "Aria Operations for Logs Network Reachability ($ariaOpsForLogsLabel)"; status = 'fail'; error = "Aria Operations for Logs (`"$ariaOpsForLogsLabel`") is not reachable on port 9543. Check VPN/network connectivity, firewall rules, and DNS resolution." }
                    } else {
                        $phases += @{ name = "Aria Operations for Logs Network Reachability ($ariaOpsForLogsLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Operations for Logs Authentication ($ariaOpsForLogsLabel)"; status = 'fail'; error = "Invalid username or password for Aria Operations for Logs (`"$ariaOpsForLogsLabel`"). Verify the credential entered for this endpoint." }
                    }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name ariaOpsForLogsCredentialsJson, ariaOpsForLogsCredentialEntries, ariaOpsForLogsProbeResults -ErrorAction SilentlyContinue
        }

        # Validate reachability and authentication for each standalone Aria Operations for Networks
        # endpoint (Environment.Integrations) that the browser supplied a session-only password
        # for, all probed concurrently for the same reason as the two blocks above.
        $ariaOpsForNetworksCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON']
        if (-not [String]::IsNullOrEmpty($ariaOpsForNetworksCredentialsJson)) {
            try {
                $ariaOpsForNetworksCredentialEntries = @(ConvertFrom-Json -InputObject $ariaOpsForNetworksCredentialsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON: $($_.Exception.Message)"
                $ariaOpsForNetworksCredentialEntries = @()
            }

            $ariaOpsForNetworksProbeResults = @($ariaOpsForNetworksCredentialEntries | ForEach-Object -ThrottleLimit 5 -Parallel {
                Import-Module -Name $using:modulePath -Force -ErrorAction SilentlyContinue
                $entry = $_
                $probe = [Ordered]@{ Fqdn = $entry.Fqdn; Username = $entry.Username; Success = $false; Version = $null; VersionError = $null; ErrorMessage = $null }
                try {
                    $securePassword = ConvertTo-SecureString -String $entry.Password -AsPlainText -Force
                    $credential = [PSCredential]::new($entry.Username, $securePassword)
                    $session = Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Context $using:Context -Fqdn $entry.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $using:ConnectivityTimeoutSeconds
                    $probe.Success = $true
                    try { $probe.Version = Get-VcfUpgradePrecheckAriaOpsForNetworksVersion -Session $session } catch { $probe.VersionError = $_.Exception.Message }
                } catch {
                    $probe.ErrorMessage = $_.Exception.Message
                }
                [PSCustomObject]$probe
            })

            foreach ($ariaOpsForNetworksResult in $ariaOpsForNetworksProbeResults) {
                $ariaOpsForNetworksLabel = $ariaOpsForNetworksResult.Fqdn
                if ($ariaOpsForNetworksResult.Success) {
                    Write-LogMessage -Type INFO -Message "Authentication successful: Aria Operations for Networks `"$ariaOpsForNetworksLabel`" as `"$($ariaOpsForNetworksResult.Username)`"."
                    if ($ariaOpsForNetworksResult.Version) {
                        Write-LogMessage -Type INFO -Message "Aria Operations for Networks `"$ariaOpsForNetworksLabel`" API version: $($ariaOpsForNetworksResult.Version)."
                    } elseif ($ariaOpsForNetworksResult.VersionError) {
                        Write-LogMessage -Type WARNING -Message "Could not retrieve Aria Operations for Networks version for `"$ariaOpsForNetworksLabel`": $($ariaOpsForNetworksResult.VersionError)"
                    }
                    $phases += @{ name = "Aria Operations for Networks Network Reachability ($ariaOpsForNetworksLabel)"; status = 'pass'; error = $null }
                    $phases += @{ name = "Aria Operations for Networks Authentication ($ariaOpsForNetworksLabel)"; status = 'pass'; error = $null }
                } else {
                    Write-LogMessage -Type WARNING -Message "Authentication failed: Aria Operations for Networks `"$ariaOpsForNetworksLabel`" - $($ariaOpsForNetworksResult.ErrorMessage)"

                    if ($ariaOpsForNetworksResult.ErrorMessage -match 'Could not reach.*on port \d+') {
                        $phases += @{ name = "Aria Operations for Networks Network Reachability ($ariaOpsForNetworksLabel)"; status = 'fail'; error = "Aria Operations for Networks (`"$ariaOpsForNetworksLabel`") is not reachable on port 443. Check VPN/network connectivity, firewall rules, and DNS resolution." }
                    } else {
                        $phases += @{ name = "Aria Operations for Networks Network Reachability ($ariaOpsForNetworksLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "Aria Operations for Networks Authentication ($ariaOpsForNetworksLabel)"; status = 'fail'; error = "Invalid username or password for Aria Operations for Networks (`"$ariaOpsForNetworksLabel`"). Verify the credential entered for this endpoint." }
                    }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name ariaOpsForNetworksCredentialsJson, ariaOpsForNetworksCredentialEntries, ariaOpsForNetworksProbeResults -ErrorAction SilentlyContinue
        }

        $vidmCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON']
        if (-not [String]::IsNullOrEmpty($vidmCredentialsJson)) {
            try {
                $vidmCredentialEntries = @(ConvertFrom-Json -InputObject $vidmCredentialsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON: $($_.Exception.Message)"
                $vidmCredentialEntries = @()
            }

            foreach ($vidmEntry in $vidmCredentialEntries) {
                $vidmLabel = $vidmEntry.Fqdn
                $vidmProbe = Invoke-VcfUpgradePrecheckAriaEndpointProbe -Context $Context -EndpointType Vidm -Entry $vidmEntry -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
                if ($vidmProbe.Success) {
                    Write-LogMessage -Type INFO -Message "Authentication successful: VMware Identity Manager (vIDM) `"$vidmLabel`" as `"$($vidmProbe.Username)`"."
                    $phases += @{ name = "VMware Identity Manager (vIDM) Network Reachability ($vidmLabel)"; status = 'pass'; error = $null }
                    $phases += @{ name = "VMware Identity Manager (vIDM) Authentication ($vidmLabel)"; status = 'pass'; error = $null }
                } else {
                    Write-LogMessage -Type WARNING -Message "Authentication failed: VMware Identity Manager (vIDM) `"$vidmLabel`" - $($vidmProbe.ErrorMessage)"
                    if ($vidmProbe.ErrorMessage -match 'Could not reach.*on port \d+') {
                        $phases += @{ name = "VMware Identity Manager (vIDM) Network Reachability ($vidmLabel)"; status = 'fail'; error = "VMware Identity Manager (vIDM) (`"$vidmLabel`") is not reachable on port 443 or 8443. Confirm that your VPN, firewall, and load balancer allow both ports and that the FQDN resolves." }
                    } else {
                        $phases += @{ name = "VMware Identity Manager (vIDM) Network Reachability ($vidmLabel)"; status = 'pass'; error = $null }
                        $phases += @{ name = "VMware Identity Manager (vIDM) Authentication ($vidmLabel)"; status = 'fail'; error = "Invalid username or password for VMware Identity Manager (vIDM) (`"$vidmLabel`"). Verify the credential entered for this endpoint." }
                    }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name vidmCredentialsJson, vidmCredentialEntries -ErrorAction SilentlyContinue
        }

        # Upfront Aria appliance guestOS root credential validation: probes every configured Aria
        # Operations/Automation/Operations for Logs VM name against its shared Aria vCenter,
        # instead of leaving this to the lazy, first-guestOS-check-wins path in
        # Get-VcfUpgradePrecheckAriaVCenterRootCredential (Private/Connections.ps1), which the SDDC Manager
        # credential log line has no visibility into. VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON
        # supplies the vCenter SSO login (CredentialType vCenterUser) and guestOS root password
        # (CredentialType vCenterRoot) per Aria vCenter FQDN; VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON
        # supplies the {VCenterFqdn, VmNames} pairs those credentials are probed against. Every
        # node, across every Aria vCenter, is probed concurrently via
        # Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe's own ForEach-Object -Parallel.
        $ariaVCenterCredentialsJson = $launcherSecrets['VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON']
        $ariaGuestOsEndpointsJson = $env:VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON
        if (-not [String]::IsNullOrEmpty($ariaVCenterCredentialsJson) -and -not [String]::IsNullOrEmpty($ariaGuestOsEndpointsJson)) {
            try {
                $ariaVCenterCredentialEntries = @(ConvertFrom-Json -InputObject $ariaVCenterCredentialsJson -ErrorAction Stop)
                $ariaGuestOsEndpointEntries = @(ConvertFrom-Json -InputObject $ariaGuestOsEndpointsJson -ErrorAction Stop)
            } catch {
                Write-LogMessage -Type WARNING -Message "Could not parse Aria vCenter guestOS root credential configuration: $($_.Exception.Message)"
                $ariaVCenterCredentialEntries = @()
                $ariaGuestOsEndpointEntries = @()
            }

            if (@($ariaGuestOsEndpointEntries | Where-Object { $_.VCenterFqdn -eq '@management-vcenter' }).Count -gt 0) {
                $managementVCenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
                foreach ($entry in $ariaGuestOsEndpointEntries) {
                    if ($entry.VCenterFqdn -eq '@management-vcenter') { $entry.VCenterFqdn = $managementVCenterFqdn }
                }
                foreach ($entry in $ariaVCenterCredentialEntries) {
                    if ($entry.Fqdn -eq '@management-vcenter') { $entry.Fqdn = $managementVCenterFqdn }
                }
            }

            $ariaVCenterFqdns = @($ariaGuestOsEndpointEntries | ForEach-Object { ([String]$_.VCenterFqdn).TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
            foreach ($ariaVCenterFqdn in $ariaVCenterFqdns) {
                $ariaServerEntries = @($ariaVCenterCredentialEntries | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -eq $ariaVCenterFqdn })
                $ariaVCenterUserEntries = @($ariaServerEntries | Where-Object CredentialType -eq 'vCenterUser')
                $ariaVCenterRootEntries = @($ariaServerEntries | Where-Object CredentialType -eq 'vCenterRoot')
                $ariaInventory = @($ariaGuestOsEndpointEntries | Where-Object { ([String]$_.VCenterFqdn).TrimEnd('.') -eq $ariaVCenterFqdn })
                $ariaScopeError = Get-VcfUpgradePrecheckAriaCredentialScopeError -Inventory $ariaInventory -VCenterFqdn $ariaVCenterFqdn -UserEntry $ariaVCenterUserEntries -RootEntry $ariaVCenterRootEntries
                if ($ariaScopeError) {
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'fail'; error = $ariaScopeError }
                    Write-CredentialCheckProgress -Phases $phases
                    continue
                }
                $ariaVCenterUserEntry = $ariaVCenterUserEntries[0]
                $ariaVmNames = @($ariaInventory | ForEach-Object { $_.VmNames } | Where-Object { $_ })
                $ariaComponentByVmName = Get-VcfUpgradePrecheckAriaComponentByVmName -GuestOsEndpointEntries $ariaInventory
                $explicitProxyInventory = $true -in $ariaInventory.ExplicitProxyInventory
                if ($explicitProxyInventory -and ($ariaVmNames | Group-Object | Where-Object Count -gt 1)) {
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'fail'
                        error = "An appliance VM name is listed more than once on vCenter `"$ariaVCenterFqdn`" after resolving the management vCenter. Check its VM assignments." }
                    Write-CredentialCheckProgress -Phases $phases
                    continue
                }
                $ariaVmNames = @($ariaVmNames | Select-Object -Unique)

                if ((-not $ariaVCenterUserEntry -and $ariaVCenterFqdn -ine ([String]$Context.ManagementVCenterFqdn).TrimEnd('.')) -or $ariaVCenterRootEntries.Count -eq 0 -or $ariaVmNames.Count -eq 0) {
                    Write-LogMessage -Type DEBUG -Message "Skipping upfront Aria appliance root credential validation for vCenter `"$ariaVCenterFqdn`" - vCenter login, root password, or VM name(s) not supplied."
                    continue
                }

                try {
                    if ($ariaVCenterUserEntry) {
                        $ariaVCenterSecurePassword = ConvertTo-SecureString -String $ariaVCenterUserEntry.Password -AsPlainText -Force
                        $ariaVCenterCredential = [PSCredential]::new($ariaVCenterUserEntry.Username, $ariaVCenterSecurePassword)
                        $Context.AriaVCenterEndpointCredentials[$ariaVCenterFqdn.ToLowerInvariant()] = $ariaVCenterCredential
                    }
                    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $ariaVCenterFqdn -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds `
                        -AriaVCenterUsername $ariaVCenterUserEntry.Username -ReauthenticateAriaVCenter:$explicitProxyInventory
                } catch {
                    Write-LogMessage -Type WARNING -Message "Could not connect to Aria vCenter `"$ariaVCenterFqdn`" for root credential validation: $($_.Exception.Message)"
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'fail'
                        error = "Could not connect to vCenter `"$ariaVCenterFqdn`" to check $($ariaVmNames -join ', '). $($_.Exception.Message)" }
                    Write-CredentialCheckProgress -Phases $phases
                    continue
                }

                Write-LogMessage -Type INFO -Message "Probing root credential on $($ariaVmNames.Count) Aria appliance node(s) via vCenter `"$ariaVCenterFqdn`" (parallelism 5, up to 30 second(s) per node)..."
                try {
                    $ariaRootProbeResults = @()
                    $ariaRootTotalCount = 0
                    foreach ($ariaVCenterRootEntry in $ariaVCenterRootEntries) {
                        $ariaRootTotalCount += @($ariaVCenterRootEntry.VmNames | Where-Object { $_ } | Sort-Object -Unique).Count
                    }
                    foreach ($ariaVCenterRootEntry in $ariaVCenterRootEntries) {
                        $ariaRootScopedVmNames = @($ariaVCenterRootEntry.VmNames | Where-Object { $_ } | Sort-Object -Unique)
                        if ($ariaRootScopedVmNames.Count -eq 0) {
                            Write-LogMessage -Type DEBUG -Message "Skipping Aria appliance root credential entry for vCenter `"$ariaVCenterFqdn`" - it names no appliance VM(s), so it is not probed against unrelated nodes."
                            continue
                        }
                        $ariaGuestUsername = if ($ariaVCenterRootEntry.Username) { $ariaVCenterRootEntry.Username } else { 'root' }
                        $ariaRootCredential = [PSCredential]::new($ariaGuestUsername, (ConvertTo-SecureString -String $ariaVCenterRootEntry.Password -AsPlainText -Force))
                        $ariaRootCompletedBeforeBatch = $ariaRootProbeResults.Count
                        $ariaRootProbeResults += @(Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe -VmNames $ariaRootScopedVmNames -VCenterFqdn $ariaVCenterFqdn -Credential $ariaRootCredential -OnResult {
                            Param ($ProbeResult, $Completed, $Total)
                            $completedCount = $ariaRootCompletedBeforeBatch + $Completed
                            if ($ProbeResult.Success) {
                                Write-LogMessage -Type INFO -Message "Authentication successful: $(Get-VcfUpgradePrecheckAriaApplianceLabel -VmName $ProbeResult.VmName -ComponentByVmName $ariaComponentByVmName) as `"$($ProbeResult.UserName)`" via vCenter `"$ariaVCenterFqdn`" ($completedCount/$ariaRootTotalCount complete)."
                            } else {
                                $probeErrorText = $ProbeResult.ErrorMessage
                                if ($ProbeResult.ErrorCategory -eq 'TlsConnectionFailed') { $probeErrorText = Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage -Detail $ProbeResult.ErrorMessage }
                                Write-LogMessage -Type WARNING -Message "GuestOS credential check failed for $(Get-VcfUpgradePrecheckAriaApplianceLabel -VmName $ProbeResult.VmName -ComponentByVmName $ariaComponentByVmName) via `"$ariaVCenterFqdn`" (account `"$($ProbeResult.UserName)`") - [$($ProbeResult.ErrorCategory)] $probeErrorText ($completedCount/$ariaRootTotalCount complete)."
                            }
                        })
                    }
                } catch {
                    Write-LogMessage -Type WARNING -Message "Aria appliance root credential probe failed for vCenter `"$ariaVCenterFqdn`": $($_.Exception.Message)"
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'fail'; error = "Could not probe appliance node(s) via `"$ariaVCenterFqdn`". Check the live log for the probe error." }
                    Write-CredentialCheckProgress -Phases $phases
                    continue
                }

                if ($ariaRootProbeResults.Count -eq 0) {
                    Write-LogMessage -Type DEBUG -Message "No Aria appliance VM(s) were scoped to a root credential for vCenter `"$ariaVCenterFqdn`" - skipping validation."
                    continue
                }

                $ariaRootFailures = @($ariaRootProbeResults | Where-Object { -not $_.Success })
                if ($ariaRootFailures.Count -eq 0) {
                    Write-LogMessage -Type INFO -Message "Aria appliance root credential validation completed for vCenter `"$ariaVCenterFqdn`". Success=True"
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'pass'; error = $null }
                } else {
                    Write-LogMessage -Type WARNING -Message "Aria appliance root credential validation completed for vCenter `"$ariaVCenterFqdn`". Success=False"
                    $failureMessage = (@($ariaRootFailures | ForEach-Object { Get-VcfUpgradePrecheckAriaGuestOsProbeFailureMessage -ProbeResult $_ -VCenterFqdn $ariaVCenterFqdn -ComponentByVmName $ariaComponentByVmName -ProbeResults $ariaRootProbeResults -RootEntries $ariaVCenterRootEntries }) -join ' ')
                    Write-LogMessage -Type WARNING -Message $failureMessage
                    $phases += @{ name = "Aria Appliance Root Credential ($ariaVCenterFqdn)"; status = 'fail'; error = $failureMessage }
                }
                Write-CredentialCheckProgress -Phases $phases
            }
            Remove-Variable -Name ariaVCenterCredentialsJson, ariaGuestOsEndpointsJson, ariaVCenterCredentialEntries, ariaGuestOsEndpointEntries -ErrorAction SilentlyContinue
        }
    } catch {
        $errorMsg = $_.Exception.Message
        Write-LogMessage -Type ERROR -Message "SDDC Manager credential check failed for `"$SddcManagerFqdn`" as `"$SddcManagerUser`". $errorMsg"

        if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $errorMsg) -eq 'ServiceUnavailable') {
            Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'pass'
            Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'fail' -ErrorMessage $errorMsg
        } elseif ($_.Exception.Data['VcfSddcManagerTlsFailure']) {
            Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'fail' -ErrorMessage $errorMsg
        } elseif ($errorMsg -match 'Could not reach.*on port \d+') {
            Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'fail' -ErrorMessage 'SDDC Manager is not reachable on port 443. Check VPN/network connectivity, firewall rules, and DNS resolution.'
        } elseif ($errorMsg -match '(?i)UNAUTHORIZED|not authorized|invalid credentials|incorrect.*password|authentication failed|401') {
            Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'pass'
            Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'fail' -ErrorMessage 'Invalid username or password. Verify your SDDC Manager credentials.'
        } else {
            Set-CredentialCheckPhase -Name 'Network Reachability' -Status 'pass'
            Set-CredentialCheckPhase -Name 'SDDC Manager Authentication' -Status 'fail' -ErrorMessage 'Check your network connectivity and SDDC Manager credentials.'
        }

        @{
            success = $false
            error   = $null
            phases  = $phases
        } | ConvertTo-Json -Depth 5 -Compress
        exit 1
    }

    $rootPasswordPlainText = $launcherSecrets['VCF_UPGRADE_PRECHECK_ROOT_PASSWORD']
    if (-not [String]::IsNullOrEmpty($rootPasswordPlainText)) {
        $rootPassword = ConvertTo-SecureString -String $rootPasswordPlainText -AsPlainText -Force
        $rootCredential = [PSCredential]::new('root', $rootPassword)

        Write-LogMessage -Type INFO -Message "Validating SDDC Manager root account on `"$SddcManagerFqdn`" through VMware Tools..."
        Write-LogMessage -Type INFO -Message "Resolving management domain vCenter and connecting..."

        $toolsError = $null
        try {
            $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
            $failedStoredPhase = $phases | Where-Object { $_.name -eq "vCenter SSO Stored Credential ($vcenterFqdn)" -and $_.status -eq 'fail' } | Select-Object -First 1
            if ($failedStoredPhase) {
                $toolsError = 'The management vCenter login could not be verified. Resolve its stored SSO credential check before retrying.'
                Write-LogMessage -Type WARNING -Message $failedStoredPhase.error
            } else {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
                Write-LogMessage -Type DEBUG -Message "Connected to management vCenter `"$vcenterFqdn`"."

                $vcenterVersion = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $vcenterFqdn
                if ($vcenterVersion) {
                    Write-LogMessage -Type INFO -Message "vCenter `"$vcenterFqdn`" version: $vcenterVersion."
                }
            }
        } catch {
            Write-LogMessage -Type ERROR -Message "Failed to resolve/connect to management vCenter: $($_.Exception.Message)"
            $toolsError = 'Could not connect to the management vCenter. Verify SDDC Manager connection and management domain configuration.'
        }
        if ($toolsError) {
            Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'fail' -ErrorMessage $toolsError
            @{
                success = $false
                error   = $null
                phases  = $phases
                domains = $domains
            } | ConvertTo-Json -Depth 5 -Compress
            exit 1
        }

        $vmName = ($SddcManagerFqdn -split '\.')[0]
        $esxHostCheck = Test-VcfUpgradePrecheckEsxHostConnectivity -Context $Context -VcenterFqdn $vcenterFqdn -VmName $vmName -Fqdn $SddcManagerFqdn -TimeoutSeconds $ConnectivityTimeoutSeconds

        if ($esxHostCheck.Hostname) {
            $esxPhaseName = "ESX Host Reachability for SDDC Manager ($($esxHostCheck.Hostname))"
            if (-not $esxHostCheck.Success) {
                Write-LogMessage -Type WARNING -Message "ESX host connectivity check failed: $($esxHostCheck.Error)"
                Set-CredentialCheckPhase -Name $esxPhaseName -Status 'fail' -ErrorMessage $esxHostCheck.Error
                Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'fail' -ErrorMessage 'Could not verify ESX host connectivity. Resolve ESX host issues before retrying.'
                @{
                    success = $false
                    error   = $null
                    phases  = $phases
                    domains = $domains
                } | ConvertTo-Json -Depth 5 -Compress
                exit 1
            }
            Write-LogMessage -Type INFO -Message "ESX host `"$($esxHostCheck.Hostname)`" is reachable on TCP port 443."
            $esxDetail = 'VCF Upgrade PreCheck connected on TCP port 443 for VMware Tools guest operations.'
            Set-CredentialCheckPhase -Name $esxPhaseName -Status 'pass' -Detail $esxDetail
        }

        # OnToolsRunning fires as soon as VMware Tools is confirmed running on the appliance,
        # before the guest command that verifies the root credential itself is attempted - lets
        # the UI flip "VMware Tools Status" to pass without waiting on root authentication too.
        $rootCheck = Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context -RootCredential $rootCredential `
            -OnToolsRunning { Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'pass' }

        if ($rootCheck.Success) {
            Write-LogMessage -Type INFO -Message "Authentication successful: SDDC Manager root account on `"$SddcManagerFqdn`"."
            Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'pass'
            Set-CredentialCheckPhase -Name 'SDDC Manager Root Authentication' -Status 'pass'
        } else {
            Write-LogMessage -Type WARNING -Message "Authentication failed: SDDC Manager root account on `"$SddcManagerFqdn`": $($rootCheck.ErrorMessage)"

            if ($rootCheck.ErrorMessage -match 'The SSL connection could not be established') {
                Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'fail' -ErrorMessage (Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage -Detail $rootCheck.ErrorMessage -ApplianceLabel "SDDC Manager ($vmName)")
            } elseif ($rootCheck.ErrorMessage -match 'Failed to authenticate with the guest operating system') {
                Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'pass'
                Set-CredentialCheckPhase -Name 'SDDC Manager Root Authentication' -Status 'fail' -ErrorMessage 'Invalid root password. Verify the SDDC Manager appliance root password.'
            } elseif ($rootCheck.ErrorMessage -match 'VMware Tools is not running' -or $rootCheck.ErrorCategory -eq 'ToolsNotRunning') {
                Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'fail' -ErrorMessage 'VMware Tools is not running on the SDDC Manager appliance.'
            } else {
                Set-CredentialCheckPhase -Name 'VMware Tools Status' -Status 'fail' -ErrorMessage $rootCheck.ErrorMessage
            }

            @{
                success = $false
                error   = $null
                phases  = $phases
                domains = $domains
            } | ConvertTo-Json -Depth 5 -Compress
            exit 1
        }
    }

    $hasFailedPhase = @($phases | Where-Object { $_.status -eq 'fail' }).Count -gt 0
    @{
        success = -not $hasFailedPhase
        error   = $null
        phases  = $phases
        domains = $domains
    } | ConvertTo-Json -Depth 5 -Compress
    if ($hasFailedPhase) { exit 1 }
    exit 0
} catch {
    Write-LogMessage -Type ERROR -Message "Credential validation failed: $($_.Exception.Message)"
    if ($phases.Count -eq 0) {
        $phases = @(
            @{ name = 'Network Reachability'; status = 'fail'; error = 'Unexpected error during network check.' }
        )
    }
    @{
        success = $false
        error   = $null
        phases  = $phases
        domains = $domains
    } | ConvertTo-Json -Depth 5 -Compress
    exit 1
} finally {
    $launcherSecrets.Clear()
    $sddcPasswordPlainText = $null
    $rootPasswordPlainText = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAAUTOMATION_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORLOGS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAOPSFORNETWORKS_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_VIDM_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIAVCENTER_CREDENTIALS_JSON = $null
    $env:VCF_UPGRADE_PRECHECK_ARIA_GUESTOS_ENDPOINTS_JSON = $null
    if ($Context) { Disconnect-VcfUpgradePrecheckAll -Context $Context }
    Remove-Variable -Name sddcPasswordPlainText, rootPasswordPlainText, sddcPassword, rootPassword -ErrorAction SilentlyContinue
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}
