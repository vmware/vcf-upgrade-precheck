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
#region Fleet import readiness
function Test-VcfFleetManagerImportReadiness {

    <#
        .SYNOPSIS
        Identifies VCF 9.0 components expected in Fleet Lifecycle after the upgrade.
        .DESCRIPTION
        Reports missing and repeated import identities and affected Logs builds.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .PARAMETER VcfDestinationRelease
        Selected VCF release or latest.
        .EXAMPLE
        Test-VcfFleetManagerImportReadiness -Connection $connection -VcfDestinationRelease '9.1.0'
        .OUTPUTS
        [PSCustomObject] Fleet import inventory findings.
        .NOTES
        Component registration takes place in VCF Management Services during the transition.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'fleet_manager_import_readiness'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Fleet Manager'; Component = 'VCF Fleet Manager'
        EnvironmentType = 'VCF9'; StartedAt = Get-Date
    }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family 'latest'
    }
    if ($destination -notmatch '^9\.1(?:\.|$)') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF 9.1 target required'
    }
    if ([String]$Connection.Version -notmatch '^9\.0(?:\.|$)') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Detail 'Could not verify the Fleet Manager 9.0 release.'
    }
    try {
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Detail 'Could not read the Fleet Manager component inventory.'
    }

    $types = @{ vrops = 'OPS'; vra = 'VCFA'; vrni = 'OPS_NETWORKS'; vrli = 'OPS_LOGS'; vidb = 'VIDB' }
    $products = @($inventory.Products | Where-Object { $types.ContainsKey([String]$_.Id) })
    $identityCounts = @{}
    foreach ($product in $products) {
        $key = "$($product.Id)/$(([String]$product.Fqdn).TrimEnd('.'))"
        $identityCounts[$key] = 1 + [Int]$identityCounts[$key]
    }
    $logsFixedRelease = [Version]'9.0.2.200'
    $rows = @(foreach ($product in $products) {
        $fqdn = ([String]$product.Fqdn).TrimEnd('.')
        $state = 'Pending import'
        $finding = 'Confirm registration in Fleet Lifecycle after deployment.'
        if ([String]::IsNullOrWhiteSpace($fqdn) -or $identityCounts["$($product.Id)/$fqdn"] -gt 1) {
            $state = 'Fail'
            $finding = 'Correct the missing or repeated component identity in Fleet Manager.'
        } elseif ($product.Id -eq 'vrli' -and $product.Version -match '^(?<release>9\.0\.\d+(?:\.\d+)?)(?:-\d+)?$' -and [Version]$Matches.release -lt $logsFixedRelease) {
            $state = 'Warning'
            $finding = 'Check Logs for primary-node restarts. Confirm a supported fixed build for the selected upgrade path.'
        }
        [PSCustomObject]@{
            Component = $product.Name; ComponentType = $types[$product.Id]; Fqdn = $fqdn
            SourceVersion = $product.Version; Status = $state; Finding = $finding
        }
    })
    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'No managed components found'
    }
    $status = 'Warning'
    if ($rows.Status -contains 'Fail') { $status = 'Fail' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -CompletedAt (Get-Date) -Detail 'Use this inventory to verify component registration after VCF Management Services deploys.'
}
#endregion Fleet import readiness
