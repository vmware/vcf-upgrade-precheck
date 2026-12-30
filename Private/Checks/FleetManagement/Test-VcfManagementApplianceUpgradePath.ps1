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
#region Management appliance upgrade paths
function Get-VcfUpgradePrecheckManagementApplianceUpgradeRow {
    <#
        .SYNOPSIS
        Resolves one Fleet appliance's direct upgrade path.
        .DESCRIPTION
        Uses the product's own shipped matrix and preserves unverified pairs as failures.
        .PARAMETER Component
        Same-product matrix identifier.
        .PARAMETER Product
        Normalized Fleet inventory record.
        .PARAMETER VcfDestinationRelease
        Exact target release, release family, or latest.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagementApplianceUpgradeRow -Component VRA -Product $product -VcfDestinationRelease '9.1.0'
        .NOTES
        Performs no remote requests. A failed lookup does not suppress other appliance rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VRA', 'VRLI', 'VRNI', 'VIDB')] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Product,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease
    )

    $fqdn = [String]$Product.Fqdn
    if (-not $fqdn) { $fqdn = [String]$Product.Address }
    $row = [PSCustomObject]@{
        Component = Get-VcfUpgradePrecheckFleetProductDisplayName -ProductId $Product.Id
        Fqdn = $fqdn; InstalledVersion = [String]$Product.Version
        DestinationVersion = ''; Status = 'Fail'
        Notes = 'This source and target pair could not be confirmed. Review the current Broadcom Product Interoperability Matrix before proceeding.'
    }
    try {
        $destination = $VcfDestinationRelease
        if ($destination -eq 'latest' -or $destination -match '^\d+\.\d+\.\d+$') {
            $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component $Component -Family $VcfDestinationRelease
        }
        if ([String]::IsNullOrWhiteSpace($destination)) {
            $row.Notes = 'No target release could be resolved from the shipped product matrix.'
            return $row
        }
        $row.DestinationVersion = $destination
        $verdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component $Component -InstalledVersion $Product.Version -DestinationVersion $destination
        if ($verdict -eq 'Compatible') {
            $row.Status = 'Pass'
            $row.Notes = 'The shipped matrix confirms this direct upgrade path.'
        } elseif ($verdict -eq 'Incompatible') {
            $row.Notes = Get-VcfUpgradePrecheckInteropMatrixFailureReason -Component $Component -InstalledVersion $Product.Version -DestinationVersion $destination
            if ([String]::IsNullOrWhiteSpace($row.Notes)) { $row.Notes = 'The shipped matrix marks this direct upgrade path incompatible.' }
        }
    } catch {
        $row.Notes = 'Could not verify this appliance release and target path. Check its Fleet inventory and the shipped product matrix, then rerun.'
    }
    return $row
}
function Test-VcfManagementApplianceUpgradePath {
    <#
        .SYNOPSIS
        Checks Fleet-managed appliance upgrade paths for VCF 9.
        .DESCRIPTION
        Reads Fleet inventory once and validates Automation, Operations for Networks, Operations
        for Logs, and Identity Broker against their own shipped upgrade matrices. Unconfirmed
        paths fail. Products absent from a complete inventory require no upgrade assessment.
        .PARAMETER Connection
        Existing authenticated Fleet Manager connection.
        .PARAMETER VcfDestinationRelease
        Exact target release, release family, or latest, resolved independently per product.
        .OUTPUTS
        [PSCustomObject] One finding with a row for each installed supported appliance.
        .EXAMPLE
        Test-VcfManagementApplianceUpgradePath -Connection $connection -VcfDestinationRelease '9.1.0'
        .NOTES
        Validates direct release paths; cross-product interoperability requires separate validation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidatePattern('^(?:latest|\d+\.\d+\.\d+(?:\.\d+)?)$')] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'vcf_management_appliance_upgrade_path'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Fleet Manager'; Component = 'VCF Management Appliances'
        EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection
        if ($null -eq $inventory -or $inventory.Products -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('Fleet Manager returned no usable appliance inventory.')
        }
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read complete Fleet Manager appliance versions. Check its connection and credentials, then rerun.'
    }
    $components = @{ vra = 'VRA'; vrni = 'VRNI'; vrli = 'VRLI'; vidb = 'VIDB' }
    $products = @($inventory.Products | Where-Object { $components.ContainsKey([String]$_.Id) })
    if ($products.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -CompletedAt (Get-Date) `
            -SkipReasonTag 'No managed appliances' `
            -Detail 'Fleet Manager reports no Automation, Operations for Networks, Operations for Logs, or Identity Broker appliances to assess.'
    }
    $rows = @(foreach ($product in $products) {
        Get-VcfUpgradePrecheckManagementApplianceUpgradeRow -Component $components[[String]$product.Id] -Product $product -VcfDestinationRelease $VcfDestinationRelease
    })
    $failedCount = @($rows | Where-Object Status -eq 'Fail').Count
    $status = 'Pass'
    if ($failedCount -gt 0) { $status = 'Fail' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -CompletedAt (Get-Date) `
        -Detail "$failedCount of $($rows.Count) installed appliance upgrade paths are incompatible or unconfirmed. Review each resolved product target; cross-product interoperability requires separate validation."
}
#endregion Management appliance upgrade paths
