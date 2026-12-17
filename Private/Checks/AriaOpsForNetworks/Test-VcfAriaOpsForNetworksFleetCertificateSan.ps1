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
#region Networks Fleet Registration Certificates
function Get-VcfUpgradePrecheckNetworksHostEntry {
    <#
        .SYNOPSIS
        Looks up a Networks node IP address in DNS with a five-second wait limit.
        .PARAMETER Address
        IP address reported by the appliance inventory.
        .OUTPUTS
        [System.Net.IPHostEntry] The resolved name and addresses.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksHostEntry -Address ([IPAddress]'192.0.2.10')
    #>

    [CmdletBinding()]
    [OutputType([System.Net.IPHostEntry])]
    Param (
        [Parameter(Mandatory = $true)] [IPAddress]$Address
    )

    return [System.Net.Dns]::GetHostEntryAsync($Address).WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult()
}
function Get-VcfUpgradePrecheckNetworksHostAddress {
    <#
        .SYNOPSIS
        Resolves the configured platform FQDN to its IP addresses.
        .DESCRIPTION
        Uses the scan workstation's DNS resolver.
        .PARAMETER Fqdn
        Configured platform appliance FQDN.
        .OUTPUTS
        [IPAddress[]] Addresses returned by the resolver.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksHostAddress -Fqdn 'platform.example.com'
        .NOTES
        The lookup has a five-second wait limit.
    #>

    [CmdletBinding()]
    [OutputType([IPAddress[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    return [System.Net.Dns]::GetHostAddressesAsync($Fqdn).WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult()
}
function Get-VcfUpgradePrecheckNetworksConfiguredPlatformNode {
    <#
        .SYNOPSIS
        Supplies the platform certificate target when the API lists only collectors.
        .DESCRIPTION
        Uses DNS for the explicitly configured platform appliance in a single-platform
        deployment. Rejects ambiguous addresses and any address reported for a collector.
        .PARAMETER Collectors
        Validated collector records returned by the inventory API.
        .PARAMETER Fqdn
        Platform appliance FQDN from Setup.
        .PARAMETER VmName
        Platform VM name from Setup, used to identify the row.
        .OUTPUTS
        [PSCustomObject] Platform identity for certificate validation.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksConfiguredPlatformNode -Collectors @(@{ ip_address = '192.0.2.11' }) -Fqdn 'platform.example.com' -VmName 'platform'
        .NOTES
        Each DNS address family must identify at most one address for the appliance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Collectors,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $name = $Fqdn.TrimEnd('.')
    if ([Uri]::CheckHostName($name) -ne [UriHostNameType]::Dns -or -not $name.Contains('.') -or $name.Contains('_')) {
        throw [System.IO.InvalidDataException]::new('Enter a fully qualified platform appliance hostname in Networks Setup.')
    }
    try {
        $addresses = @(Get-VcfUpgradePrecheckNetworksHostAddress -Fqdn $name | Select-Object -Unique)
    } catch {
        throw [System.IO.InvalidDataException]::new("Could not resolve the configured Networks platform '$name' from the scan workstation.", $_.Exception)
    }
    $ipv4 = @($addresses | Where-Object AddressFamily -eq InterNetwork)
    $ipv6 = @($addresses | Where-Object AddressFamily -eq InterNetworkV6)
    if ($addresses.Count -eq 0 -or $ipv4.Count -gt 1 -or $ipv6.Count -gt 1 -or
        @($addresses | Where-Object { [IPAddress]::IsLoopback($_) -or $_ -in @([IPAddress]::Any, [IPAddress]::IPv6Any) }).Count -gt 0) {
        throw [System.IO.InvalidDataException]::new("DNS must return at most one usable IPv4 and one usable IPv6 address for the configured Networks platform '$name', with at least one address.")
    }
    foreach ($collector in $Collectors) {
        if (($collector.ip_address -as [IPAddress]) -in $addresses -or ($collector.ipv6_address -as [IPAddress]) -in $addresses) {
            throw [System.IO.InvalidDataException]::new("The configured Networks platform '$name' resolves to an address reported for collector '$($collector.node_id)'.")
        }
    }
    return [PSCustomObject]@{
        node_id      = $VmName
        node_type    = 'PLATFORM_VM'
        name         = $name
        ip_address   = [String]($ipv4 -join '')
        ipv6_address = [String]($ipv6 -join '')
    }
}
function Get-VcfUpgradePrecheckNetworksNodeFqdn {
    <#
        .SYNOPSIS
        Resolves the DNS name of one inventoried Networks appliance.
        .DESCRIPTION
        Uses a qualified inventory hostname or verifies reverse DNS against the node address.
        .PARAMETER Node
        Inventory record for the node.
        .PARAMETER Address
        IP address reported by the appliance inventory.
        .OUTPUTS
        [String] The node FQDN or an empty string if it cannot be verified.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksNodeFqdn -Node $node -Address ([IPAddress]'192.0.2.10')
        .NOTES
        A reverse DNS lookup has a five-second wait limit.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [IPAddress]$Address,
        [Parameter(Mandatory = $true)] [PSObject]$Node
    )

    $name = ([String]$Node.name).Trim().TrimEnd('.')
    if ([Uri]::CheckHostName($name) -eq [UriHostNameType]::Dns -and $name.Contains('.') -and -not $name.Contains('_')) {
        return $name
    }
    $entry = Get-VcfUpgradePrecheckNetworksHostEntry -Address $Address
    $name = $entry.HostName.TrimEnd('.')
    if ($Address -in $entry.AddressList -and [Uri]::CheckHostName($name) -eq [UriHostNameType]::Dns -and
        $name.Contains('.') -and -not $name.Contains('_')) {
        return $name
    }
    return ''
}
function Get-VcfUpgradePrecheckNetworksCollectorGuestCertificate {
    <#
        .SYNOPSIS
        Reads the installed nginx certificate from a configured Networks collector VM.
        .DESCRIPTION
        Matches the inventory hostname to an explicitly configured collector VM and uses
        vCenter guest operations to read the public certificate.
        .PARAMETER Address
        The collector address reported by inventory.
        .PARAMETER Context
        Current VCF Upgrade PreCheck context.
        .PARAMETER Endpoint
        Networks endpoint with guest operations configured.
        .PARAMETER Fqdn
        Verified DNS name of the collector.
        .OUTPUTS
        [System.Security.Cryptography.X509Certificates.X509Certificate2] Installed leaf certificate.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksCollectorGuestCertificate -Address ([IPAddress]'192.0.2.11') -Context $context -Endpoint $endpoint -Fqdn 'collector.example.com'
        .NOTES
        The collector's HTTPS listener depends on its webhook configuration.
    #>

    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param (
        [Parameter(Mandatory = $true)] [IPAddress]$Address,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $shortName = ($Fqdn -split '\.', 2)[0]
    $matchingNames = @($Fqdn, $shortName)
    $defaultGroup = [PSCustomObject]@{ VCenterFqdn = $Endpoint.VCenterFqdn; VmNames = $Endpoint.VmNamesCollectorAppliances }
    $collectorTargets = @(foreach ($group in @($defaultGroup) + @($Endpoint.ProxyVCenterGroups)) {
        foreach ($name in @($group.VmNames | Where-Object { $_ -in $matchingNames } | Select-Object -Unique)) {
            [PSCustomObject]@{ VmName = $name; Group = $group }
        }
    })
    if ($collectorTargets.Count -eq 0 -or ($collectorTargets | Group-Object { $_.Group.VCenterFqdn } | Where-Object Count -gt 1)) {
        throw [System.InvalidOperationException]::new("Configure one collector VM name matching '$Fqdn' or '$shortName' per vCenter for guest certificate verification.")
    }
    if ($collectorTargets.Count -gt 1) {
        $collectorTargets = @(foreach ($match in $collectorTargets) {
            $group = $match.Group
            try {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $group.VCenterFqdn -AriaVCenterUsername $group.VCenterUsername
                $vms = @(Get-VcfUpgradePrecheckVM -Server $group.VCenterFqdn -VmName $match.VmName)
                if ($vms.Count -eq 1 -and $Address.ToString() -in $vms[0].Guest.IPAddress) { $match }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Cannot verify collector VM `"$($match.VmName)`" on vCenter `"$($group.VCenterFqdn)`": $($_.Exception.Message)"
            }
        })
        if ($collectorTargets.Count -ne 1) {
            throw [System.InvalidOperationException]::new("Cannot verify which vCenter hosts collector '$Fqdn' at $Address. Check the VM assignments and VMware Tools addresses.")
        }
    }
    $vmName = $collectorTargets[0].VmName
    $hostingGroup = $collectorTargets[0].Group
    $server = $hostingGroup.VCenterFqdn
    $vCenterKey = $server.TrimEnd('.').ToLowerInvariant()
    $vmKey = "$vCenterKey|$($vmName.ToLowerInvariant())"
    $sharedCredential = Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $server -Username support
    if (-not $Context.AriaVmRootCredentials.ContainsKey($vmKey) -and -not $sharedCredential) {
        throw [System.InvalidOperationException]::new("Supply the shell credential for collector VM '$vmName' to verify its installed certificate.")
    }
    $credential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $server -VmName $vmName -Username support
    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server -AriaVCenterUsername $hostingGroup.VCenterUsername
    $result = Invoke-VcfApplianceCommand -Credential $credential -Server $server -VmName $vmName `
        -ScriptText 'hostname -I && sudo openssl x509 -in /etc/nginx/ssl/vnera.com.crt -outform PEM'
    if (-not $result.Success) {
        throw [System.InvalidOperationException]::new("Could not read the installed nginx certificate on collector VM `"$vmName`": $($result.ErrorMessage)")
    }
    $addressLine, $pem = ([String]$result.ScriptOutput).Trim() -split '\r?\n', 2
    $guestAddresses = @(
        foreach ($value in $addressLine -split '\s+') {
            $guestAddress = $null
            if ([IPAddress]::TryParse($value, [Ref]$guestAddress)) { $guestAddress }
        }
    )
    if ($Address -notin $guestAddresses) {
        throw [System.InvalidOperationException]::new("Collector VM '$vmName' did not report the inventory address $Address.")
    }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($pem)
}
function Get-VcfUpgradePrecheckNetworksNodeSanResult {
    <#
        .SYNOPSIS
        Validates the SAN extension of a Networks node's TLS certificate.
        .DESCRIPTION
        Checks for literal DNS and IP SAN entries on the individual node certificate.
        .PARAMETER Context
        Current VCF Upgrade PreCheck context.
        .PARAMETER Endpoint
        Networks endpoint, when configured for guest certificate collection.
        .PARAMETER Node
        Platform or collector inventory record.
        .OUTPUTS
        [PSCustomObject] Certificate evidence and verdict for one node.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksNodeSanResult -Context $context -Node $node
        .NOTES
        The TLS leaf is inspected without sending application credentials.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [PSObject]$Node
    )

    $addresses = @(
        foreach ($value in @($Node.ip_address, $Node.ipv6_address)) {
            $address = $null
            if ([IPAddress]::TryParse([String]$value, [Ref]$address) -and
                $address -notin @([IPAddress]::Any, [IPAddress]::IPv6Any)) { $address }
        }
    )
    $row = [PSCustomObject]@{
        Node = $Node.node_id; Role = $Node.node_type; Fqdn = ''; IPAddresses = $addresses -join ', '
        Status = 'Fail'; Detail = 'No node IP address was reported.'; HttpsDetail = ''
    }
    if ($addresses.Count -eq 0) { return $row }

    $leaf = $null
    try {
        $row.Fqdn = Get-VcfUpgradePrecheckNetworksNodeFqdn -Address $addresses[0] -Node $Node
        if (-not $row.Fqdn) {
            $row.Detail = 'Could not verify the node FQDN from inventory or DNS.'
            return $row
        }
        if ($row.Role -eq 'PROXY_VM') {
            $row.Node = $row.Fqdn
        }
        try {
            $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $addresses[0].ToString()
        } catch {
            if ($row.Role -ne 'PROXY_VM') { throw }
            $row.HttpsDetail = $_.Exception.Message
            $transportError = $_.Exception.GetBaseException()
            if ($transportError -is [TimeoutException] -or
                ($transportError -is [Net.Sockets.SocketException] -and $transportError.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused)) {
                $row.Status = 'Not assessed'
                $row.HttpsDetail = 'Collector HTTPS is unavailable. TCP 443 is disabled by default. [Broadcom KB 459579](https://knowledge.broadcom.com/external/article/459579).'
                $row.Detail = ''
                return $row
            }
            if (-not $Endpoint.VCenterFqdn) {
                $row.Detail = 'Configure collector guest access to verify the installed certificate.'
                return $row
            }
            try {
                $leaf = Get-VcfUpgradePrecheckNetworksCollectorGuestCertificate -Address $addresses[0] -Context $Context -Endpoint $Endpoint -Fqdn $row.Fqdn
            } catch {
                $row.Detail = "Could not verify the installed certificate. $($_.Exception.Message)"
                return $row
            }
        }
        $extension = $leaf.Extensions['2.5.29.17']
        if (-not $extension) {
            $row.Detail = 'The certificate has no SANs.'
            return $row
        }
        $san = [System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($extension.RawData, $extension.Critical)
        $dnsNames = @($san.EnumerateDnsNames() | ForEach-Object { $_.TrimEnd('.') })
        $ipAddresses = @($san.EnumerateIPAddresses())
        $missing = @(
            if ($row.Fqdn -notin $dnsNames) { "DNS SAN $($row.Fqdn)" }
            foreach ($address in $addresses) {
                if ($address -notin $ipAddresses) { "IP SAN $address" }
            }
        )
        if ($missing.Count -eq 0) {
            $row.Status = 'Pass'
            $row.Detail = 'The node FQDN and IP addresses are present in the SAN extension.'
        } else {
            $row.Detail = "Missing $($missing -join ', ')."
        }
    } catch {
        $row.Detail = "Could not verify certificate SANs: $($_.Exception.Message)"
    } finally {
        if ($leaf) { $leaf.Dispose() }
    }
    return $row
}
function Get-VcfAriaOpsForNetworksFleetCertificateAssessment {

    <#
        .SYNOPSIS
        Checks the DNS and IP SANs needed to register a Networks endpoint in VCF 9.1 Fleet Lifecycle.
        .DESCRIPTION
        Uses the configured platform and DNS if the API lists only collectors. A collector
        with a timed-out or refused HTTPS connection remains unassessed. Other collector
        HTTPS errors can fall back to the installed certificate through guest operations.
        .OUTPUTS
        [PSCustomObject] Assessment status, detail, and per-node SAN evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowNull()] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [PSObject]$Target
    )

    $result = [PSCustomObject]@{
        Status = 'Fail'; Detail = ''; Exception = $null; Rows = @()
        Inventory = [PSCustomObject]@{ Response = $null; ReadError = $null }
    }
    if ($Target.ConnectError) {
        $result.Exception = $Target.ConnectError
        return $result
    }

    try {
        $result.Inventory.Response = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Target.Session -Method GET -Path '/api/ni/infra/expanded-nodes'
    } catch {
        $result.Inventory.ReadError = $_.Exception.Message
        $result.Exception = $result.Inventory.ReadError
        return $result
    }

    try {
        $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $Target.Session -InventoryResponse $result.Inventory.Response -AllowMissingPlatform)
        if ('PLATFORM_VM' -notin $nodes.node_type) {
            $platformVmNames = @($Endpoint.VmNamesPlatformAppliances | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
            if ($platformVmNames.Count -ne 1) {
                throw [System.IO.InvalidDataException]::new('The Networks API returned only collectors. The configured platform FQDN can supply the platform certificate target only when Networks Setup lists exactly one platform VM.')
            }
            $platform = Get-VcfUpgradePrecheckNetworksConfiguredPlatformNode -Collectors $nodes -Fqdn $Target.Fqdn -VmName $platformVmNames[0]
            $nodes = @($platform) + $nodes
        }
    } catch {
        $result.Exception = $_.Exception.Message
        return $result
    }

    $result.Rows = @(foreach ($node in $nodes) { Get-VcfUpgradePrecheckNetworksNodeSanResult -Context $Context -Endpoint $Endpoint -Node $node })
    $failed = @($result.Rows | Where-Object Status -eq 'Fail').Count
    if ($failed -gt 0) {
        $result.Detail = "Could not confirm the DNS and IP SANs required for Fleet registration on $failed of $($result.Rows.Count) nodes."
    } elseif ('Not assessed' -in $result.Rows.Status) {
        $result.Status = 'Warning'
        $result.Detail = 'Collector SANs remain unassessed where HTTPS is unavailable.'
    } else {
        $result.Status = 'Pass'
        $result.Detail = 'All nodes have the DNS and IP SANs required for Fleet registration.'
    }
    return $result
}
function Test-VcfAriaOpsForNetworksFleetCertificateSan {

    <#
        .SYNOPSIS
        Runs the combined Networks certificate check through the previous Fleet certificate command.
        .OUTPUTS
        [PSCustomObject[]] One certificate result per Networks endpoint.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    return Test-VcfAriaOpsForNetworksCertificateExpiration -Context $Context -DisplayName $DisplayName -VcfDestinationRelease $VcfDestinationRelease
}
#endregion
