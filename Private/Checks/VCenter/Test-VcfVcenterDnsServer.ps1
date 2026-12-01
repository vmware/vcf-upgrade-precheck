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
#region vCenter appliance DNS server configuration and reachability
function Get-VcfUpgradePrecheckVcenterDnsServerConfig {

    <#
        .SYNOPSIS
        Reads the DNS servers currently used by a vCenter appliance.

        .DESCRIPTION
        Calls the vSphere appliance DNS configuration API through the connected PowerCLI server.

        .PARAMETER Server
        FQDN of the connected vCenter.

        .OUTPUTS
        [PSObject] The appliance DNS server configuration.

        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterDnsServerConfig -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    return Invoke-GetNetworkingDnsServers -Server $Server -ErrorAction Stop
}
function Test-VcfUpgradePrecheckVcenterDnsServer {

    <#
        .SYNOPSIS
        Tests one DNS server from a connected vCenter appliance.

        .DESCRIPTION
        Sends a single configured server to the vSphere appliance DNS server test API.

        .PARAMETER DnsServer
        DNS server address to test.

        .PARAMETER Server
        FQDN of the connected vCenter.

        .OUTPUTS
        [PSObject] The appliance test status and diagnostic messages.

        .EXAMPLE
        Test-VcfUpgradePrecheckVcenterDnsServer -DnsServer '192.0.2.53' -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DnsServer,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $request = Initialize-ApplianceNetworkingDnsServersTestRequest -Servers @($DnsServer)
    return Invoke-TestDnsServers -ApplianceNetworkingDnsServersTestRequest $request -Server $Server -Confirm:$false -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVcenterDnsServerResult {

    <#
        .SYNOPSIS
        Evaluates the configured DNS servers on one vCenter appliance.

        .DESCRIPTION
        Reads configured DNS servers and runs the appliance reachability test separately for each.
        Returns scalar report rows with one row per configured server.

        .PARAMETER VCenterFqdn
        FQDN of the connected vCenter.

        .OUTPUTS
        [PSCustomObject] Check status, detail, and per-server rows.

        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterDnsServerResult -VCenterFqdn 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn
    )

    $configuration = Get-VcfUpgradePrecheckVcenterDnsServerConfig -Server $VCenterFqdn
    if ($null -eq $configuration) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'vCenter returned no DNS configuration.'; Rows = @() }
    }
    $dnsServers = @($configuration.Servers | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($dnsServers.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = "vCenter reports no configured DNS servers (mode: $($configuration.Mode))."; Rows = @() }
    }

    $rows = foreach ($dnsServer in $dnsServers) {
        try {
            $test = Test-VcfUpgradePrecheckVcenterDnsServer -DnsServer $dnsServer -Server $VCenterFqdn
            $apiStatus = if ($null -ne $test) { [String]$test.Status } else { '' }
            $messages = @($test.Messages | Where-Object { -not [String]::IsNullOrWhiteSpace($_.Message) } | ForEach-Object { [String]$_.Message })
            $status = switch ($apiStatus.ToLowerInvariant()) {
                'green' { 'Pass' }
                'orange' { 'Warning' }
                'red' { 'Fail' }
                default { 'Fail' }
            }
            $failureReasons = if ($status -eq 'Pass') { 'N/A' } elseif ($messages.Count -gt 0) { $messages -join '; ' } else { "vCenter DNS test returned '$apiStatus'." }
        } catch {
            $status = 'Fail'
            $failureReasons = $_.Exception.Message
        }
        [PSCustomObject]@{
            'DNS Server'   = $dnsServer
            Mode           = [String]$configuration.Mode
            Status         = $status
            FailureReasons = $failureReasons
        }
    }

    $counts = @{}
    foreach ($status in @('Pass', 'Warning', 'Fail')) {
        $counts[$status] = @($rows | Where-Object Status -eq $status).Count
    }
    $overallStatus = @('Fail', 'Warning', 'Pass') | Where-Object { $counts[$_] -gt 0 } | Select-Object -First 1
    $detail = "Tested $($dnsServers.Count) configured DNS server(s) from vCenter ($($configuration.Mode)): $($counts.Pass) reachable, $($counts.Warning) partial, $($counts.Fail) failed."
    return [PSCustomObject]@{ Status = $overallStatus; Detail = $detail; Rows = @($rows) }
}
function Test-VcfVcenterDnsServer {

    <#
        .SYNOPSIS
        Checks each configured DNS server from every vCenter appliance.

        .DESCRIPTION
        Reuses the existing vCenter connections and checks each appliance's configured DNS
        servers separately, preserving the API's per-server diagnostic messages.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional result display name.

        .OUTPUTS
        [PSObject[]] Per-vCenter results.

        .EXAMPLE
        Test-VcfVcenterDnsServer -Context (New-VcfUpgradePrecheckContext)
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_dns_server' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckVcenterDnsServerResult -VCenterFqdn $VCenterFqdn
    }
}
#endregion vCenter appliance DNS server configuration and reachability
