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
#region Fleet Manager failed and duplicate components

function Test-VcfFleetManagerComponentHealth {

    <#
        .SYNOPSIS
        Reports failed and duplicate components in VCF Fleet Manager.
        .DESCRIPTION
        Reads the Fleet Manager environments and request history. Each failed or duplicate component
        is listed with its name, component ID and the time of its last state change.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfFleetManagerComponentHealth -Connection $connection
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $startedAt = Get-Date
    $resultArgs = @{
        CheckId = 'fleet_component_health'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Fleet Manager'; Component = 'VCF Fleet Manager'
        EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    try {
        $findings = @(Get-VcfUpgradePrecheckFleetComponentFinding -Connection $Connection)
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence 'Fleet Manager component state'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read Fleet Manager component state. Check its connection and credentials.'
    }
    if ($findings.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -CompletedAt (Get-Date) `
            -Detail 'Fleet Manager reports no failed or duplicate components.'
    }
    $names = @($findings | ForEach-Object { $_.Component } | Sort-Object -Unique) -join ', '
    return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $findings -CompletedAt (Get-Date) `
        -Detail "$($findings.Count) failed or duplicate Fleet Manager component(s): $names."
}

#endregion Fleet Manager failed and duplicate components
