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
#region Management Services IPv4 deployment plan
function ConvertTo-VcfUpgradePrecheckIpv4Number {

    <#
        .SYNOPSIS
        Converts a canonical IPv4 address to an unsigned number.
        .PARAMETER Address
        IPv4 address in dotted decimal form.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckIpv4Number -Address '192.0.2.34'
    #>

    [CmdletBinding()]
    [OutputType([UInt64])]
    Param ([Parameter(Mandatory)] [AllowEmptyString()] [String]$Address)

    $ip = $null
    if (-not [IPAddress]::TryParse($Address, [Ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $Address) {
        throw [ArgumentException]::new("Enter a valid IPv4 address in dotted decimal form: '$Address'.")
    }
    return [UInt64][Convert]::ToUInt32([Convert]::ToHexString($ip.GetAddressBytes()), 16)
}
function Get-VcfUpgradePrecheckIpv4CidrBoundary {

    <#
        .SYNOPSIS
        Returns the inclusive address bounds of an IPv4 network.
        .PARAMETER Cidr
        Canonical IPv4 network prefix.
        .EXAMPLE
        Get-VcfUpgradePrecheckIpv4CidrBoundary -Cidr '192.0.2.0/24'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory)] [AllowEmptyString()] [String]$Cidr)

    $network = [Net.IPNetwork]::new([IPAddress]::Any, 0)
    if (-not [Net.IPNetwork]::TryParse($Cidr, [Ref]$network) -or
        $network.BaseAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $network.ToString() -cne $Cidr) {
        throw [ArgumentException]::new("Enter a canonical IPv4 network prefix: '$Cidr'.")
    }
    $first = ConvertTo-VcfUpgradePrecheckIpv4Number -Address $network.BaseAddress.ToString()
    return [PSCustomObject]@{ Start = $first; End = $first + (([UInt64]1 -shl (32 - $network.PrefixLength)) - 1) }
}
function Get-VcfUpgradePrecheckIpv4PoolDefinition {

    <#
        .SYNOPSIS
        Normalizes Installer IPv4 pool forms without expanding a CIDR or range.
        .PARAMETER Pool
        IPv4 pool fields from the deployment plan.
        .EXAMPLE
        Get-VcfUpgradePrecheckIpv4PoolDefinition -Pool @{ cidr = '192.0.2.32/27' }
        .NOTES
        CIDR pools reserve their network and broadcast addresses.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory)] [Collections.IDictionary]$Pool)

    $forms = @('addresses', 'ipRange', 'cidr' | Where-Object { $null -ne $Pool[$_] })
    if ($forms.Count -ne 1) { throw [ArgumentException]::new('Set exactly one IPv4 pool field: addresses, ipRange, or cidr.') }
    $addresses = [Collections.Generic.HashSet[UInt64]]::new()
    $excluded = [Collections.Generic.HashSet[UInt64]]::new()
    $start = [UInt64]::MaxValue
    $end = [UInt64]0
    switch ($forms[0]) {
        'addresses' {
            if ($Pool.addresses -isnot [Collections.IList] -or $Pool.addresses.Count -eq 0 -or @($Pool.excludedAddresses).Where({ $null -ne $_ }).Count) {
                throw [ArgumentException]::new('Supply a nonempty IPv4 address list. Apply exclusions by removing addresses from the list.')
            }
            foreach ($address in $Pool.addresses) {
                $number = ConvertTo-VcfUpgradePrecheckIpv4Number -Address ([String]$address)
                if (-not $addresses.Add($number)) { throw [ArgumentException]::new("Remove the duplicate pool address '$address'.") }
                $start = [Math]::Min($start, $number)
                $end = [Math]::Max($end, $number)
            }
        }
        'ipRange' {
            $start = ConvertTo-VcfUpgradePrecheckIpv4Number -Address ([String]$Pool.ipRange.startIpAddress)
            $end = ConvertTo-VcfUpgradePrecheckIpv4Number -Address ([String]$Pool.ipRange.endIpAddress)
            if ($start -gt $end) { throw [ArgumentException]::new('The IPv4 range start must come before or equal its end.') }
        }
        'cidr' {
            $bounds = Get-VcfUpgradePrecheckIpv4CidrBoundary -Cidr ([String]$Pool.cidr)
            $start = $bounds.Start
            $end = $bounds.End
            $null = $excluded.Add($start)
            $null = $excluded.Add($end)
        }
    }
    if ($null -ne $Pool.excludedAddresses -and $Pool.excludedAddresses -isnot [Collections.IList]) {
        throw [ArgumentException]::new('Supply excludedAddresses as a list of IPv4 addresses.')
    }
    foreach ($address in $Pool.excludedAddresses) {
        $number = ConvertTo-VcfUpgradePrecheckIpv4Number -Address ([String]$address)
        if ($number -lt $start -or $number -gt $end) { throw [ArgumentException]::new("Remove the exclusion '$address'. It falls outside the planned pool.") }
        $null = $excluded.Add($number)
    }
    $capacity = $end - $start + 1 - $excluded.Count
    if ($addresses.Count -gt 0) { $capacity = $addresses.Count }
    return [PSCustomObject]@{ Start = $start; End = $end; Addresses = $addresses; Excluded = $excluded; Capacity = $capacity }
}
function Test-VcfManagementServicesIpv4Pool {

    <#
        .SYNOPSIS
        Validates a planned VCF 9.1 Management Services IPv4 pool before deployment.
        .PARAMETER ComponentAddress
        Resolved IPv4 addresses keyed by role. Supply Runtime, Fleet, Instance, IdentityBroker, and LicenseServer.
        .PARAMETER Gateway
        The selected management network gateway, if available.
        .PARAMETER ManagementSubnet
        The existing management network or the custom network selected in the plan.
        .PARAMETER Pool
        IPv4 pool fields only. Supply addresses, ipRange, or cidr, plus any exclusions.
        .PARAMETER RequiredAddresses
        Required usable addresses for the selected deployment. Defaults to 12. Use 30 for a full deployment.
        .EXAMPLE
        Test-VcfManagementServicesIpv4Pool -ManagementSubnet '192.0.2.0/24' -Pool @{ cidr = '192.0.2.32/27' } -Gateway '192.0.2.1' -ComponentAddress @{ Runtime = '192.0.2.10'; Fleet = '192.0.2.11'; Instance = '192.0.2.12'; IdentityBroker = '192.0.2.13'; LicenseServer = '192.0.2.14' }
        .NOTES
        Reads plan inputs locally. Native validation remains necessary for occupancy and deployment-wide requirements.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Collections.IDictionary]$ComponentAddress = @{},
        [Parameter()] [AllowEmptyString()] [String]$Gateway = '',
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$ManagementSubnet,
        [Parameter(Mandatory)] [Collections.IDictionary]$Pool,
        [Parameter()] [ValidateRange(12, 30)] [Int]$RequiredAddresses = 12
    )

    $result = @{
        CheckId = 'management_services_ipv4_pool'; DisplayName = 'Management Services IPv4 Pool'
        Area = 'VCF Management Services'; EnvironmentType = 'VCF9.1'; StartedAt = Get-Date; TargetComponent = 'Deployment plan'
        Remediation = 'Correct the management network, pool, or component addresses. Run the native deployment validation before deploying. [Choose the Management Services IPv4 pool (KB 440223)](https://knowledge.broadcom.com/external/article/440223)'
    }
    $rows = [Collections.Generic.List[Object]]::new()
    try {
        $subnet = Get-VcfUpgradePrecheckIpv4CidrBoundary -Cidr $ManagementSubnet
        $definition = Get-VcfUpgradePrecheckIpv4PoolDefinition -Pool $Pool
        if ($definition.Start -lt $subnet.Start -or $definition.End -gt $subnet.End) {
            $rows.Add([PSCustomObject]@{ Item = 'Pool subnet'; Status = 'Fail'; Finding = "The pool extends outside $ManagementSubnet. Move the pool into the selected management network." })
        }
        if (($definition.Start -eq $subnet.Start -and -not $definition.Excluded.Contains($subnet.Start)) -or
            ($definition.End -eq $subnet.End -and -not $definition.Excluded.Contains($subnet.End))) {
            $rows.Add([PSCustomObject]@{ Item = 'Reserved subnet addresses'; Status = 'Fail'; Finding = 'Remove or exclude the network and broadcast addresses of the management subnet from the pool.' })
        }
        $seen = [Collections.Generic.HashSet[UInt64]]::new()
        $reserved = [Ordered]@{}
        if ($Gateway) { $reserved['Management gateway'] = $Gateway }
        foreach ($name in ($ComponentAddress.Keys | Sort-Object)) { $reserved["Component $name"] = $ComponentAddress[$name] }
        foreach ($name in $reserved.Keys) {
            $address = [String]$reserved[$name]
            $number = ConvertTo-VcfUpgradePrecheckIpv4Number -Address $address
            $inPool = $definition.Addresses.Contains($number) -or ($definition.Addresses.Count -eq 0 -and
                $number -ge $definition.Start -and $number -le $definition.End -and -not $definition.Excluded.Contains($number))
            if ($number -le $subnet.Start -or $number -ge $subnet.End) {
                $rows.Add([PSCustomObject]@{ Item = $name; Status = 'Fail'; Finding = "$address is outside the usable management subnet. Assign an address inside $ManagementSubnet." })
            } elseif (-not $seen.Add($number)) {
                $rows.Add([PSCustomObject]@{ Item = $name; Status = 'Fail'; Finding = "$address is already assigned in the supplied plan. Assign a unique address." })
            } elseif ($inPool) {
                $rows.Add([PSCustomObject]@{ Item = $name; Status = 'Fail'; Finding = "$address overlaps the Runtime pool. Choose an address outside the pool or exclude it from allocation." })
            }
        }
        if ($definition.Capacity -lt $RequiredAddresses) {
            $rows.Add([PSCustomObject]@{ Item = 'Pool capacity'; Status = 'Fail'; Finding = "The pool has $($definition.Capacity) usable addresses. Supply at least $RequiredAddresses." })
        } elseif ($definition.Capacity -gt 30) {
            $rows.Add([PSCustomObject]@{ Item = 'Pool capacity'; Status = 'Fail'; Finding = "The pool has $($definition.Capacity) usable addresses. Reduce it to 30 or fewer." })
        } else {
            $rows.Add([PSCustomObject]@{ Item = 'Pool capacity'; Status = 'Pass'; Finding = "The pool has $($definition.Capacity) usable addresses. The plan requires $RequiredAddresses." })
        }
        $missing = @('Runtime', 'Fleet', 'Instance', 'IdentityBroker', 'LicenseServer' | Where-Object { $_ -notin $ComponentAddress.Keys })
        if (!$Gateway) { $missing += 'Management gateway' }
        if ($missing.Count) {
            $rows.Add([PSCustomObject]@{ Item = 'Gateway and component addresses'; Status = 'Warning'; Finding = "Supply these addresses to finish checking overlap: $($missing -join ', ')." })
        }
    } catch [ArgumentException] {
        $rows.Add([PSCustomObject]@{ Item = 'Plan input'; Status = 'Fail'; Finding = $_.Exception.Message })
    }
    $status = 'Pass'
    $detail = 'The supplied pool fits the management subnet and meets the requested capacity.'
    if ('Fail' -in $rows.Status) { $status = 'Fail'; $detail = 'Correct the reported IPv4 pool findings before deployment.' }
    elseif ('Warning' -in $rows.Status) { $status = 'Warning'; $detail = 'Review the reported IPv4 pool findings before deployment.' }
    return New-VcfUpgradePrecheckResult @result -Status $status -Detail $detail -Rows $rows.ToArray() -CompletedAt (Get-Date)
}
#endregion
