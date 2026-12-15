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

function Get-VcfUpgradePrecheckManagementVspEndpoint {
    <#
        .SYNOPSIS
        Finds the management VSP FQDN registered with VCF Operations 9.1.
        .DESCRIPTION
        Reads VSP component inventory using the existing Operations session. Returns the
        unique Fleet FQDN when several registrations refer to the same management VSP.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .OUTPUTS
        [String] Management VSP FQDN when the inventory identifies one unique host.
        .EXAMPLE
        $vsp = Get-VcfUpgradePrecheckManagementVspEndpoint -Connection $connection
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-vRealizeOps-API-use-unsupported'] = 'true'
    $uri = [Uri]::new([Uri]$Connection.ServiceUri, '/suite-api/internal/components?componentType=VSP')
    $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -MaximumRedirection 0 `
        -TimeoutSec 30 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
    $fqdn = $null
    foreach ($component in $response.components) {
        $candidate = ([String]$component.properties.fleetFqdn).Trim().TrimEnd('.')
        if ($candidate -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' -or
            $candidate.Contains('..') -or [Uri]::CheckHostName($candidate) -ne [UriHostNameType]::Dns) { continue }
        if ($fqdn -and $fqdn -ine $candidate) { return $null }
        if (-not $fqdn) { $fqdn = $candidate }
    }
    return $fqdn
}
function Invoke-VcfUpgradePrecheckVcf9OperationsDiscovery {
    <#
        .SYNOPSIS
        Discovers SDDC Managers through VCF Operations.
        .DESCRIPTION
        Connects with the Operations SDK, verifies the selected release, and enumerates VCF adapters.
        For VCF 9.0 it also reads the Fleet Manager endpoint from CASA. For VCF 9.1 it reads
        the management VSP endpoint from the Operations component inventory.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Credential
        Session-only VCF Operations credential.
        .PARAMETER EnvironmentType
        VCF9 for 9.0.x or VCF9.1 for 9.1.x.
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
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Fqdn -Credential $Credential -AllowInsecureTls:$AllowInsecureTls.IsPresent
    try {
        $version = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $connection
        $release = '9.0'
        if ($EnvironmentType -eq 'VCF9.1') { $release = '9.1' }
        if ($EnvironmentType -eq 'VCF9' -and $version -match '(?<![\d.])9\.1(?:\.\d+)*(?!\d)') {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' reported '$version'; VCF Operations 9.1.x is not supported.")
        }
        if ($version -notmatch "(?<![\d.])$([Regex]::Escape($release))(?:\.\d+)*(?!\d)") {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' reported '$version'; this discovery stage supports $release.")
        }
        $sddcManagers = @(Get-VcfUpgradePrecheckVcfOperationsSddcManager -Connection $connection)
        if ($sddcManagers.Count -eq 0) {
            throw [System.InvalidOperationException]::new("VCF Operations '$Fqdn' has no registered SDDC Manager endpoints.")
        }

        $warnings = [System.Collections.Generic.List[String]]::new()
        $fleetManagement = $null
        if ($EnvironmentType -eq 'VCF9') {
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
        } else {
            try {
                $vspFqdn = Get-VcfUpgradePrecheckManagementVspEndpoint -Connection $connection -AllowInsecureTls:$AllowInsecureTls
                if ($vspFqdn) {
                    $fleetManagement = [PSCustomObject]@{ Fqdn = $vspFqdn; Username = 'admin@vsp.local'; Source = 'OperationsVspInventory' }
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message "VCF Operations management VSP lookup failed with $($_.Exception.GetType().Name)."
            }
            if (-not $fleetManagement) {
                $warnings.Add('VCF Operations did not identify a management VSP. Check its inventory, then try again.')
            }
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
function Get-VcfUpgradePrecheckFleet91DiscoveryInventory {
    <#
        .SYNOPSIS
        Collects registered Fleet Lifecycle components from the VCF 9.1 management VSP endpoint.
        .DESCRIPTION
        Signs in to VSP and reads the paged component inventory. Normalizes product identities
        for the environment editor and retains the Fleet Lifecycle component ID and type.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Credential
        Session-only VSP credential. Bare usernames use vsp.local.
        .PARAMETER Fqdn
        Management VSP FQDN.
        .OUTPUTS
        [PSCustomObject] with Fleet connection metadata and normalized products.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91DiscoveryInventory -Fqdn 'vsp.example.com' -Credential $credential
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $connection = Connect-VcfUpgradePrecheckFleet91 -Fqdn $Fqdn -Credential $Credential -AllowInsecureTls:$AllowInsecureTls
    $origin = $connection.Origin
    $username = $connection.Username
    $token = $connection.Token
    try {
        $components = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $origin -Token $token -AllowInsecureTls:$AllowInsecureTls)
    } finally {
        $token.Dispose()
    }

    $aliases = @{ OPS = 'vrops'; VCFA = 'vra'; OPS_LOGS = 'vrli'; OPS_NETWORKS = 'vrni'; VCF_FLEET_LCM = 'vrslcm' }
    $products = [Collections.Generic.List[PSObject]]::new()
    $automationFqdn = ''
    $version = ''
    foreach ($component in $components) {
        $componentType = ([String]$component.componentType).Trim()
        if (-not $componentType) { throw [IO.InvalidDataException]::new('Fleet Lifecycle returned a component without a type.') }
        $productId = $componentType.ToLowerInvariant()
        if ($aliases.ContainsKey($componentType)) { $productId = $aliases[$componentType] }
        $name = ([String]$component.componentTypeDescription).Trim()
        if (-not $name) { $name = Get-VcfUpgradePrecheckFleetProductDisplayName -ProductId $productId }
        $hostname = ([String]$component.fqdn).Trim().TrimEnd('.')
        $productFqdn = ''
        $address = ''
        switch ([Uri]::CheckHostName($hostname)) {
            Dns { $productFqdn = $hostname }
            { $_ -in @('IPv4', 'IPv6') } { $address = $hostname }
        }
        if ($productId -eq 'vra' -and -not $automationFqdn) { $automationFqdn = $productFqdn }
        if ($productId -eq 'vrslcm' -and -not $version) { $version = [String]$component.version }
        $products.Add([PSCustomObject]@{
            Id = $productId; Name = $name; Fqdn = $productFqdn; Address = $address; Version = [String]$component.version
            ComponentId = [String]$component.id; ComponentType = $componentType
        })
    }
    return [PSCustomObject]@{ Username = $username; Version = $version; Products = $products.ToArray(); AutomationFqdn = $automationFqdn }
}
function Invoke-VcfUpgradePrecheckVcf9FleetDiscovery {
    <#
        .SYNOPSIS
        Discovers managed appliances through Fleet Manager 9.0 or Fleet Lifecycle 9.1.
        .DESCRIPTION
        Authenticates with a session-only password. Returns
        normalized products and endpoint identities, including Networks appliances reported by IP.
        The existing Operations and Fleet endpoints are not repeated in ManagementEndpoints.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER EnvironmentType
        VCF9 for Fleet Manager or VCF9.1 for Fleet Lifecycle on management VSP.
        .PARAMETER Fqdn
        Fleet Manager or management VSP FQDN.
        .PARAMETER Password
        Session-only Fleet password.
        .PARAMETER Username
        VSP username for VCF 9.1. VCF 9.0 always uses admin@local.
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
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$Username = 'admin@vsp.local'
    )

    $fleetUsername = 'admin@local'
    if ($EnvironmentType -eq 'VCF9.1') {
        $credential = [PSCredential]::new($Username, $Password)
        $inventory = Get-VcfUpgradePrecheckFleet91DiscoveryInventory -Fqdn $Fqdn -Credential $credential -AllowInsecureTls:$AllowInsecureTls
        $fleetUsername = $inventory.Username
    } else {
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn $Fqdn -Password $Password -AllowInsecureTls:$AllowInsecureTls
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $connection
    }
    $endpoints = [System.Collections.Generic.List[PSObject]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($product in @($inventory.Products)) {
        $productFqdn = ([String]$product.Fqdn).Trim().TrimEnd('.')
        if ($product.Id -ieq 'vrni' -and $product.EnvironmentStatus -and $product.EnvironmentStatus -ine 'COMPLETED') { continue }
        if ($product.Id -ieq 'vrni' -and -not $productFqdn) { $productFqdn = [String]$product.Address }
        if ($product.Id -in @('vrops', 'vrslcm') -or -not $productFqdn -or
            ($EnvironmentType -eq 'VCF9.1' -and $productFqdn -ieq $Fqdn) -or -not $seen.Add($productFqdn)) { continue }
        $role = ''
        if ($product.Id -ieq 'vra') { $role = 'vcf_automation' }
        elseif ($product.Id -ieq 'vrni') { $role = 'vcf_ops_for_networks' }
        $endpoints.Add([PSCustomObject]@{
            ProductId = $product.Id
            Name      = $product.Name
            Role      = $role
            Fqdn      = $productFqdn
        })
    }
    return [PSCustomObject]@{
        FleetManagement    = [PSCustomObject]@{ Fqdn = $Fqdn; Username = $fleetUsername; Version = $inventory.Version }
        Products           = @($inventory.Products)
        ManagementEndpoints = $endpoints.ToArray()
        AutomationFqdn     = $inventory.AutomationFqdn
        Warnings           = @()
    }
}
#endregion Vcf9Discovery
