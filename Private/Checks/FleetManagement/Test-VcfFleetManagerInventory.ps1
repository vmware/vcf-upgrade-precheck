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
#region Fleet Manager inventory

function Test-VcfFleetManagerInventory {

    <#
        .SYNOPSIS
        Reports the VCF Fleet Manager 9.0 managed-component inventory.
        .DESCRIPTION
        Reads the public Fleet Manager environments API through the existing discovery helper.
        The result is an inventory snapshot and does not assert component health or compatibility.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck inventory result.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfFleetManagerInventory -Connection $connection
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $startedAt = Get-Date
    $resultArgs = @{
        CheckId = 'fleet_inventory'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Fleet Manager'; Component = 'VCF Fleet Manager'
        EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    try {
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence 'Fleet Manager component inventory'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read Fleet Manager component inventory. Check its connection and credentials.'
    }
    if ($null -eq $inventory -or $null -eq $inventory.Products) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Fleet Manager returned no usable component inventory.'
    }
    $rows = @($inventory.Products | Sort-Object -Property Name, Fqdn | ForEach-Object {
        [PSCustomObject]@{
            Component = [String]$_.Name
            Version = [String]$_.Version
            Fqdn = [String]$_.Fqdn
        }
    })
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Rows $rows -CompletedAt (Get-Date) `
        -Detail "Fleet Manager reported $($rows.Count) managed component(s). This inventory does not assess health."
}

#endregion Fleet Manager inventory
