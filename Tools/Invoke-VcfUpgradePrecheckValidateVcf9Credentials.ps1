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
    Validates session-only credentials for every configured VCF 9.0 or 9.1 connection.
    .DESCRIPTION
    Reads a JSON array of credentials from stdin for server launches or
    VCF_UPGRADE_PRECHECK_VCF9_CREDENTIALS_JSON for direct launches. Connects to Operations, Fleet Manager, and each
    SDDC Manager, and configured VCF Automation provider independently. Emits connection results without credentials or SDK errors.
    .OUTPUTS
    JSON object with success, phases, error, and domains.
    .EXAMPLE
    pwsh -NoProfile -NonInteractive -File Invoke-VcfUpgradePrecheckValidateVcf9Credentials.ps1
#>
[CmdletBinding()]
Param (
    [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9'
)

if ($null -ne $PSStyle) { $PSStyle.OutputRendering = 'PlainText' }
$modulePath = $env:VCF_UPGRADE_PRECHECK_MODULE_PSD1
if ([String]::IsNullOrWhiteSpace($modulePath)) {
    $modulePath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'VcfUpgradePrecheck.psd1'
}
. (Join-Path -Path $PSScriptRoot -ChildPath 'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1')
$browserLaunch = $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN -ceq '1'
$credentialJson = (Read-VcfUpgradePrecheckLauncherCredentialInput -Name 'VCF_UPGRADE_PRECHECK_VCF9_CREDENTIALS_JSON')['VCF_UPGRADE_PRECHECK_VCF9_CREDENTIALS_JSON']
$phases = [System.Collections.Generic.List[Object]]::new()
$allowInsecureTls = $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'true'
$release = 'VCF 9.0'
$fleetName = 'VCF Fleet Manager'
if ($EnvironmentType -eq 'VCF9.1') {
    $release = 'VCF 9.1'
    $fleetName = 'Management VSP'
}
$credentialOutputDirectory = ([String]$env:VCF_UPGRADE_PRECHECK_CREDENTIAL_OUTPUT_DIRECTORY).Trim()
$credentialProgressPath = $null
if ($credentialOutputDirectory) {
    $credentialProgressPath = Join-Path -Path $credentialOutputDirectory -ChildPath 'validate-credentials-progress.json'
} elseif (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
    $credentialProgressPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'validate-credentials-progress.json'
}
try {
    Import-Module -Name $modulePath -Force -ErrorAction Stop
    Initialize-VcfUpgradePrecheckLauncherCertificatePolicy -BrowserLaunch:$browserLaunch
    try {
        Initialize-VcfUpgradePrecheckLogging -LogDirectory $credentialOutputDirectory | Out-Null
    } catch {
        Write-Verbose "Logging initialization skipped: $($_.Exception.Message)"
    }
    if ([String]::IsNullOrWhiteSpace($credentialJson)) {
        throw [System.ArgumentException]::new("$release connection credentials are missing.")
    }
    $credentials = @(ConvertFrom-Json -InputObject $credentialJson -ErrorAction Stop)
    $credentialJson = $null
    $probeResults = [System.Collections.Generic.List[Object]]::new()
    $discoveredDomains = [System.Collections.Generic.List[Object]]::new()
    foreach ($entry in $credentials) {
        $sddcContext = $null
        $managerInventory = [System.Collections.Generic.List[Object]]::new()
        try {
            $role = [String]$entry.role
            $fqdn = [String]$entry.fqdn
            $username = [String]$entry.username
            $connectionEvidence = @{}
            $name = switch ($role) {
                'vcf_ops' { 'VCF Operations' }
                'fleet_management' { $fleetName }
                'sddc_manager' { 'SDDC Manager' }
                'vcf_automation' { 'VCF Automation' }
                'vcf_ops_for_networks' { 'VCF Operations for Networks' }
                default { throw [System.ArgumentException]::new('Unsupported VCF 9.0 connection role.') }
            }
            if ($role -eq 'sddc_manager') {
                $sddcContext = New-VcfUpgradePrecheckContext
                $sddcContext.AllowInsecureTls = $allowInsecureTls
            }
            Write-LogMessage -Type INFO -Message "Connecting to $name `"$fqdn`" as `"$username`"..."
            try {
                $password = ConvertTo-SecureString -String ([String]$entry.password) -AsPlainText -Force
                $connect = switch ($role) {
                    'vcf_ops' {
                        {
                            $credential = [PSCredential]::new($username, $password)
                            $opsConnection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $fqdn -Credential $credential -AllowInsecureTls:$allowInsecureTls
                            try { Disconnect-VcfUpgradePrecheckVcfOperations -Connection $opsConnection } catch { Write-Verbose "Operations disconnect skipped: $($_.Exception.Message)" }
                        }
                    }
                    'fleet_management' {
                        {
                            if ($EnvironmentType -eq 'VCF9.1') {
                                $null = Invoke-VcfUpgradePrecheckVcf9FleetDiscovery -Fqdn $fqdn -Username $username -Password $password -EnvironmentType VCF9.1 -AllowInsecureTls:$allowInsecureTls
                            } else {
                                $null = Connect-VcfUpgradePrecheckFleetManager -Fqdn $fqdn -Password $password -AllowInsecureTls:$allowInsecureTls
                            }
                        }
                    }
                    'vcf_automation' {
                        {
                            $credential = [PSCredential]::new($username, $password)
                            $automationConnection = Connect-VcfUpgradePrecheckVcfAutomation -Fqdn $fqdn -Credential $credential -AllowInsecureTls:$allowInsecureTls
                            Disconnect-VcfUpgradePrecheckVcfAutomation -Connection $automationConnection
                        }
                    }
                    'vcf_ops_for_networks' {
                        {
                            $context = New-VcfUpgradePrecheckContext
                            $context.AllowInsecureTls = $allowInsecureTls
                            $credential = [PSCredential]::new($username, $password)
                            $session = Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Context $context -Fqdn $fqdn -Credential $credential
                            try {
                                try {
                                    $null = Get-VcfUpgradePrecheckNetworksManagementEvidence -Credential $credential -Session $session
                                } catch {
                                    $connectionEvidence.ManagementFailure = 'Networks API sign-in succeeded, but per-service health was unavailable. Verify that this account can sign in to the Networks UI and read Infrastructure and Support.'
                                    throw [InvalidOperationException]::new($connectionEvidence.ManagementFailure)
                                }
                                $versions = @()
                                try {
                                    $inventory = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $session -Path '/api/ni/infra/expanded-nodes'
                                    $versions = @($inventory.results | Where-Object {
                                            $_.node_type -eq 'PLATFORM_VM' -and $_.version -is [String] -and $_.version -match '\A\d+(?:\.\d+){1,4}(?:-\d+)?\z'
                                        } | Select-Object -ExpandProperty version -Unique)
                                } catch {
                                    Write-LogMessage -Type DEBUG -FileOnly -Message "Could not read the Networks platform version at $fqdn."
                                }
                                if ($versions.Count -gt 0) {
                                    $versionDetail = "Platform version: $($versions -join ', ')"
                                } else {
                                    $versionDetail = 'Platform version unavailable.'
                                    try {
                                        $apiVersion = Get-VcfUpgradePrecheckAriaOpsForNetworksVersion -Session $session
                                        if ($apiVersion -is [String] -and $apiVersion -match '\A\d+(?:\.\d+){1,4}\z') {
                                            $versionDetail = "Platform version unavailable. API version: $apiVersion."
                                        }
                                    } catch {
                                        Write-LogMessage -Type DEBUG -FileOnly -Message "Could not read the Networks API version at $fqdn."
                                    }
                                }
                                Write-LogMessage -Type INFO -FileOnly -Message "$name ($fqdn). $versionDetail"
                            } finally {
                                Disconnect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Session $session
                            }
                        }
                    }
                    default {
                        {
                            Connect-VcfUpgradePrecheckSddcManager -Context $sddcContext -Fqdn $fqdn -User $username -Password $password -IgnoreInvalidCertificate:$allowInsecureTls
                            try {
                                foreach ($domain in @((Invoke-VcfGetDomains -ErrorAction Stop).Elements)) {
                                    $managerInventory.Add($domain)
                                    $discoveredDomains.Add([PSCustomObject]@{
                                        name = [String]$domain.Name
                                        type = [String]$domain.Type
                                        vcenters = @($domain.VCenters | Where-Object { $_.Fqdn } | ForEach-Object { [String]$_.Fqdn })
                                        nsxManager = [String]$domain.NsxtCluster.VipFqdn
                                        sddcManagerFqdn = $fqdn
                                    })
                                }
                            } catch {
                                Write-LogMessage -Type WARNING -Message "Could not retrieve VCF domains for `"$fqdn`": $($_.Exception.Message)"
                            }
                        }
                    }
                }
                $result = Invoke-VcfUpgradePrecheckEndpointCredentialProbe -Name $name -Fqdn $fqdn -Connect $connect
            } finally {
                $password = $null
            }
            $probeResults.Add($result)
            $rootPhase = $null
            $rootPassword = [String]$entry.rootPassword
            if ($role -eq 'sddc_manager' -and $result.Status -eq 'success' -and -not [String]::IsNullOrEmpty($rootPassword)) {
                Write-LogMessage -Type INFO -Message "Validating SDDC Manager root account on `"$fqdn`" through VMware Tools..."
                $rootProbe = Invoke-VcfUpgradePrecheckVcf9RootCredentialProbe -Fqdn $fqdn -Username $username -Password (ConvertTo-SecureString -String ([String]$entry.password) -AsPlainText -Force) `
                    -RootPassword (ConvertTo-SecureString -String $rootPassword -AsPlainText -Force) -AllowInsecureTls:$allowInsecureTls -Context $sddcContext
                $rootPassword = $null
                $rootStatus = 'fail'
                $rootLogType = 'WARNING'
                if ($rootProbe.Success) { $rootStatus = 'pass'; $rootLogType = 'INFO' }
                Write-LogMessage -Type $rootLogType -Message "$(if ($rootProbe.Success) { 'Authentication successful' } else { 'Authentication failed' }): SDDC Manager root account on `"$fqdn`"."
                $rootPhase = [PSCustomObject]@{ name = "SDDC Manager Root ($fqdn)"; status = $rootStatus; error = $rootProbe.Message }
            }
            $logType = 'WARNING'
            if ($result.Status -eq 'success') { $logType = 'INFO' }
            Write-LogMessage -Type $logType -Message (Format-VcfUpgradePrecheckCredentialProbeMessage -Result $result -Username $username)
            if ($result.Status -eq 'success') {
                $phases.Add([PSCustomObject]@{ name = "$name ($fqdn)"; status = 'pass'; error = $null })
            } else {
                $failure = $connectionEvidence.ManagementFailure
                if (-not $failure) {
                    $failure = Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name $name -Fqdn $fqdn -Detail $result.Detail
                }
                $phases.Add([PSCustomObject]@{
                    name = "$name ($fqdn)"
                    status = 'fail'
                    error = $failure
                })
            }
            if ($null -ne $rootPhase) { $phases.Add($rootPhase) }
            $storedScope = $entry.storedCredentialScope
            if ($role -eq 'sddc_manager' -and $result.Status -eq 'success' -and ($null -eq $storedScope -or $storedScope.vcenter -or $storedScope.nsx)) {
                $storedParameters = @{}
                if ($null -ne $storedScope) {
                    $storedParameters = @{
                        Domain                  = [String[]]$storedScope.domains
                        DomainInventory         = $managerInventory.ToArray()
                        IncludeAllDomainNsx     = [Bool]$storedScope.nsxAllDomains
                        IncludeManagementVCenter = [Bool]$storedScope.includeManagement
                        ManagementVCenterOnly   = [Bool]$storedScope.managementVCenterOnly
                        SkipNsx                 = -not $storedScope.nsx
                        SkipVCenter             = -not $storedScope.vcenter
                    }
                }
                Write-LogMessage -Type INFO -Message "Verifying the component credentials stored in SDDC Manager `"$fqdn`"..."
                $storedPhases = @(Invoke-VcfUpgradePrecheckVcf9StoredCredentialProbe -Fqdn $fqdn -Username $username `
                    -Password (ConvertTo-SecureString -String ([String]$entry.password) -AsPlainText -Force) -AllowInsecureTls:$allowInsecureTls -Context $sddcContext @storedParameters)
                foreach ($storedPhase in $storedPhases) {
                    $storedLogType = 'WARNING'
                    if ($storedPhase.status -eq 'pass') { $storedLogType = 'INFO' }
                    Write-LogMessage -Type $storedLogType -Message "Stored credential check for $($storedPhase.name): $($storedPhase.status)."
                    $phases.Add($storedPhase)
                }
            }
            if ($credentialProgressPath) {
                try {
                    @{ phases = $phases.ToArray(); attemptId = [String]$env:VCF_UPGRADE_PRECHECK_CREDENTIAL_ATTEMPT_ID } |
                        ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $credentialProgressPath -ErrorAction Stop
                } catch { Write-Verbose "Credential progress write skipped: $($_.Exception.Message)" }
            }
        } finally {
            if ($null -ne $sddcContext) { Disconnect-VcfUpgradePrecheckAll -Context $sddcContext }
        }
    }
    Write-LogMessage -Type INFO -Message (Get-VcfUpgradePrecheckCredentialProbeSummary -Result $probeResults.ToArray())
    $failed = @($phases | Where-Object { $_.status -eq 'fail' })
    $errorMessage = $null
    if ($failed.Count) { $errorMessage = "One or more $release connections could not be verified." }
    @{ success = $failed.Count -eq 0; phases = $phases.ToArray(); error = $errorMessage; domains = $discoveredDomains.ToArray() } |
        ConvertTo-Json -Depth 5 -Compress
} catch {
    @{ success = $false; phases = $phases.ToArray(); error = "$release credential validation could not start."; domains = @() } |
        ConvertTo-Json -Depth 5 -Compress
    exit 1
} finally {
    $env:VCF_UPGRADE_PRECHECK_VCF9_CREDENTIALS_JSON = $null
}
