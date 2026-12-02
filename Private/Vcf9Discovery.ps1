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
#region Vcf9Discovery
# Operations and Fleet discovery remain separate so each stage requests only its own password.

function Invoke-VcfUpgradePrecheckVcf9OperationsDiscovery {
    <#
        .SYNOPSIS
        Discovers Fleet Manager and every SDDC Manager through VCF Operations 9.0.
        .DESCRIPTION
        Connects with the Operations SDK, verifies its 9.0 release, enumerates VCF adapters,
        and reads the 9.0 CASA Fleet endpoint. Each distinct SDDC Manager is returned as a
        separate endpoint record. Fleet discovery failure is a warning so a manual FQDN can be
        supplied later; an Operations or SDDC discovery failure stops this stage.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Credential
        Session-only VCF Operations credential.
        .PARAMETER Fqdn
        VCF Operations FQDN.
        .OUTPUTS
        [PSCustomObject] with OperationsFqdn, OpsVersion, FleetManagement,
        SddcManagers, and Warnings.
        .EXAMPLE
        $credential = [PSCredential]::new('admin', (Read-Host -Prompt 'Operations password' -AsSecureString))
        $result = Invoke-VcfUpgradePrecheckVcf9OperationsDiscovery -Fqdn 'ops.example.com' -Credential $credential
        .NOTES
        The returned object contains no password, token, or SDK connection.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Fqdn -Credential $Credential -AllowInsecureTls:$AllowInsecureTls.IsPresent
    try {
        $version = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $connection
        if ($version -match '(?<![\d.])9\.1(?:\.\d+)*(?!\d)') {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' reported '$version'; VCF Operations 9.1.x is not supported.")
        }
        if ($version -notmatch '(?<![\d.])9\.0(?:\.\d+)*(?!\d)') {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' reported '$version'; this discovery stage supports 9.0.")
        }
        $sddcManagers = @(Get-VcfUpgradePrecheckVcfOperationsSddcManager -Connection $connection)
        if ($sddcManagers.Count -eq 0) {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' has no registered SDDC Manager endpoints.")
        }

        $warnings = [System.Collections.Generic.List[String]]::new()
        $fleetManagement = $null
        try {
            $fleetFqdn = Get-VcfUpgradePrecheckFleetManagerEndpoint -Fqdn $Fqdn -Credential $Credential -AllowInsecureTls:$AllowInsecureTls.IsPresent
            if (-not [String]::IsNullOrWhiteSpace($fleetFqdn)) {
                $fleetManagement = [PSCustomObject]@{ Fqdn = $fleetFqdn; Username = 'admin@local'; Source = 'OperationsCasa' }
            } else {
                $warnings.Add('VCF Operations did not advertise a Fleet Manager endpoint; provide its FQDN manually.')
            }
        } catch {
            $warnings.Add("Fleet Manager discovery from VCF Operations failed: $($_.Exception.Message)")
        }

        return [PSCustomObject]@{
            OperationsFqdn  = $Fqdn
            OpsVersion      = $version
            SddcManagers    = $sddcManagers
            FleetManagement = $fleetManagement
            Warnings        = $warnings.ToArray()
        }
    } finally {
        try {
            Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not disconnect VCF Operations '$Fqdn' after discovery: $($_.Exception.Message)"
        }
    }
}
function Invoke-VcfUpgradePrecheckVcf9FleetDiscovery {
    <#
        .SYNOPSIS
        Discovers managed appliances through VCF Fleet Manager 9.0.
        .DESCRIPTION
        Authenticates with the fixed admin@local username and a session-only password. Returns
        normalized products and a distinct endpoint record for every other product with an FQDN.
        The existing Operations and Fleet endpoints are not repeated in ManagementEndpoints.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Fqdn
        Fleet Manager FQDN discovered through Operations or supplied manually.
        .PARAMETER Password
        Session-only Fleet Manager password.
        .OUTPUTS
        [PSCustomObject] with FleetManagement, Products, ManagementEndpoints, and AutomationFqdn.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $result = Invoke-VcfUpgradePrecheckVcf9FleetDiscovery -Fqdn 'fleet.example.com' -Password $password
        .NOTES
        The returned object contains no password, token, or REST authorization header.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [SecureString]$Password
    )

    $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn $Fqdn -Password $Password -AllowInsecureTls:$AllowInsecureTls.IsPresent
    $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $connection
    $endpoints = [System.Collections.Generic.List[PSObject]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($product in @($inventory.Products)) {
        if ($product.Id -in @('vrops', 'vrslcm') -or [String]::IsNullOrWhiteSpace($product.Fqdn)) { continue }
        $productFqdn = ([String]$product.Fqdn).Trim().TrimEnd('.')
        if (-not $seen.Add($productFqdn)) { continue }
        $role = ''
        if ($product.Id -ieq 'vra') { $role = 'vcf_automation' }
        $endpoints.Add([PSCustomObject]@{
            ProductId = $product.Id
            Name      = $product.Name
            Role      = $role
            Fqdn      = $productFqdn
        })
    }
    return [PSCustomObject]@{
        FleetManagement    = [PSCustomObject]@{ Fqdn = $Fqdn; Username = 'admin@local'; Version = $inventory.Version }
        Products           = @($inventory.Products)
        ManagementEndpoints = $endpoints.ToArray()
        AutomationFqdn     = $inventory.AutomationFqdn
        Warnings           = @()
    }
}
#endregion Vcf9Discovery
