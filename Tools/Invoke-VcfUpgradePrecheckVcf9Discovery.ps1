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
#region Vcf9DiscoveryEntryPoint

<#
    .SYNOPSIS
    Runs one VCF 9 discovery stage for the local UI server.
    .PARAMETER Stage
    Operations or Fleet.
    .PARAMETER EnvironmentType
    VCF9 for VCF 9.0 or VCF9.1 for VCF 9.1.
    .PARAMETER Fqdn
    Target appliance FQDN.
    .PARAMETER Username
    VCF Operations or management VSP username. Fleet Manager 9.0 always uses admin@local.
    .OUTPUTS
    A single JSON object with success and result or error.
#>
[CmdletBinding()]
Param (
    [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
    [Parameter(Mandatory = $true)] [ValidateSet('Operations', 'Fleet')] [String]$Stage,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
    [Parameter(Mandatory = $false)] [String]$Username = ''
)

if ($null -ne $PSStyle) { $PSStyle.OutputRendering = 'PlainText' }
$modulePath = $env:VCF_UPGRADE_PRECHECK_MODULE_PSD1
if ([String]::IsNullOrWhiteSpace($modulePath)) {
    $modulePath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'VcfUpgradePrecheck.psd1'
}
try {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1')
    $secret = (Read-VcfUpgradePrecheckLauncherCredentialInput -Name 'VCF_UPGRADE_PRECHECK_DISCOVERY_PASSWORD')['VCF_UPGRADE_PRECHECK_DISCOVERY_PASSWORD']
    if ([String]::IsNullOrEmpty($secret)) {
        throw [System.ArgumentException]::new('A discovery password is required.')
    }
    $password = ConvertTo-SecureString -String $secret -AsPlainText -Force
    $secret = $null
    Import-Module -Name $modulePath -Force -ErrorAction Stop
    $allowInsecureTls = $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS -eq 'true'
    if ($Stage -eq 'Operations') {
        $credential = [PSCredential]::new($Username, $password)
        $result = Invoke-VcfUpgradePrecheckVcf9OperationsDiscovery -Fqdn $Fqdn -Credential $credential -EnvironmentType $EnvironmentType -AllowInsecureTls:$allowInsecureTls
    } else {
        $fleetParameters = @{ Fqdn = $Fqdn; Password = $password; EnvironmentType = $EnvironmentType; AllowInsecureTls = $allowInsecureTls }
        if ($Username) { $fleetParameters.Username = $Username }
        $result = Invoke-VcfUpgradePrecheckVcf9FleetDiscovery @fleetParameters
    }
    @{ success = $true; result = $result } | ConvertTo-Json -Depth 12 -Compress
} catch {
    @{ success = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
} finally {
    $env:VCF_UPGRADE_PRECHECK_DISCOVERY_PASSWORD = $null
}
#endregion Vcf9DiscoveryEntryPoint
