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
#region Fleet Manager depot configuration

function Test-VcfFleetManagerDepotConfiguration {

    <#
        .SYNOPSIS
        Checks VCF Fleet Manager 9.0 depot configuration.
        .DESCRIPTION
        Reads the public, read-only depot-configuration endpoint. At least one configuration
        must be enabled. The endpoint reports configuration, not live network connectivity.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for Fleet Manager depot configuration.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfFleetManagerDepotConfiguration -Connection $connection
        .NOTES
        Only depot type and enabled state are included in report rows. Credentials returned by
        the API are never copied to a result.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $startedAt = Get-Date
    $target = [String]$Connection.Fqdn
    $resultArgs = @{
        CheckId = 'fleet_depot'; TargetComponent = $target; TargetType = 'VCF Fleet Manager'
        Component = 'VCF Fleet Manager'; EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    try {
        $response = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/lcops/api/depot-configuration'
        $configurations = @($response | Where-Object { $null -ne $_ })
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence 'Fleet Manager depot configuration'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read Fleet Manager depot configuration. Check its connection and credentials.'
    }
    if ($configurations.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -CompletedAt (Get-Date) `
            -Detail 'Fleet Manager returned no depot configurations.'
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $enabledCount = 0
    foreach ($configuration in $configurations) {
        if ($null -eq $configuration -or $configuration.isEnabled -isnot [Bool]) {
            return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
                -Exception 'Fleet Manager returned a depot configuration without an enabled state.'
        }
        $type = [String]$configuration.depotType
        if ([String]::IsNullOrWhiteSpace($type)) { $type = 'Not reported' }
        if ($configuration.isEnabled) { $enabledCount++ }
        $rows.Add([PSCustomObject]@{ DepotType = $type; Enabled = [Bool]$configuration.isEnabled })
    }
    if ($enabledCount -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Detail 'Fleet Manager has no enabled depot configuration.'
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail "Fleet Manager has $enabledCount enabled depot configuration(s)."
}

#endregion Fleet Manager depot configuration
