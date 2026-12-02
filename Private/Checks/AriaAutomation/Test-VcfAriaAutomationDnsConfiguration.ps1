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
#region AriaAutomation
function Test-VcfUpgradePrecheckAriaAutomationNodeDnsConfiguration {

    <#
        .SYNOPSIS
        Runs and reports `vracli network dns status --local` for a single Aria Automation
        appliance node.

        .DESCRIPTION
        Helper for Test-VcfAriaAutomationDnsConfiguration. Runs
        `vracli network dns status --local` on the named VM via Invoke-VcfApplianceCommand
        (guest operations through vCenter, not a direct SSH session) and parses the DNS server
        list from its plain-text output (there is no JSON option for this vracli subcommand).
        Requires one complete local record and validates the IP address syntax.
        An empty server list returns Warning. Malformed entries return Fail and the
        result lists any valid addresses.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS root credential to authenticate the guest operation.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaAutomationNodeDnsConfiguration -Credential $credential -VCenterFqdn 'vc.example.com' -VmName 'automation-node'
        .NOTES
        Reads the local settings without sending DNS queries.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Warning'/'Fail'), Detail, and
        DnsServers (String[]) properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $dnsCommand = 'vracli network dns status --local'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $dnsCommand

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            HostName   = $VmName
            Status     = 'Fail'
            Detail     = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
            DnsServers = @()
        }
    }

    $output = [String]$commandResult.ScriptOutput
    $records = [Regex]::Matches($output, '(?m)^[\t ]*DNS configuration for node[^\r\n]*')
    $dnsMatch = [Regex]::Match($output, "(?m)^[\t ]*DNS configuration for node[\t ]+\S+:[\t ]*'([^'\r\n]*)'[\t ]*\r?$")
    if ($records.Count -ne 1 -or -not $dnsMatch.Success) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = "`"$dnsCommand`" on `"$VmName`" returned output that could not be parsed as one complete local DNS configuration."; DnsServers = @() }
    }
    $configured = $dnsMatch.Groups[1].Value
    if ([String]::IsNullOrWhiteSpace($configured)) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Warning'; Detail = 'No DNS servers are configured for this node.'; DnsServers = @() }
    }
    $dnsServers = [Collections.Generic.List[String]]::new()
    $hasInvalidEvidence = $false
    foreach ($entry in ($configured -split ',')) {
        $server = $entry.Trim()
        $address = $null
        $isValid = -not [String]::IsNullOrWhiteSpace($server) -and [Net.IPAddress]::TryParse($server, [Ref]$address)
        if ($isValid -and $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
            $isValid = $address.ToString() -ceq $server
        }
        if ($isValid -and -not $server.StartsWith('[') -and -not $server.EndsWith(']')) { $dnsServers.Add($server) }
        else { $hasInvalidEvidence = $true }
    }
    $nodeStatus = 'Pass'
    $scopeDetail = 'This check validates the configured addresses without sending DNS queries.'
    $detail = "The node lists $($dnsServers -join ', ') in its DNS settings. $scopeDetail"
    if ($hasInvalidEvidence) {
        $nodeStatus = 'Fail'
        $detail = "The DNS settings contain malformed address entries. The results list any valid IP addresses. $scopeDetail"
    }
    return [PSCustomObject]@{ HostName = $VmName; Status = $nodeStatus; Detail = $detail; DnsServers = $dnsServers.ToArray() }
}
function Test-VcfAriaAutomationDnsConfiguration {

    <#
        .SYNOPSIS
        Reports `vracli network dns status --local` for every Aria Automation node.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs
        Test-VcfUpgradePrecheckAriaAutomationNodeDnsConfiguration against every VM name configured on the
        endpoint (Private/Environments.ps1's VmNames field). Reports per-node sub-progress via
        Write-VcfUpgradePrecheckSubProgress as each node is checked.

        This is primarily an informational report of the configured DNS servers per node, not a
        pass/fail evaluation of the servers themselves.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned unparsable
          output, ambiguous local records or malformed address entries.
        - Warning: A node reports zero configured DNS servers.
        - Pass: Every node reports at least one configured DNS server.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationDnsConfiguration -Context $context
        .NOTES
        VCF 5/vSphere only; target runtime DNS applicability remains under review for VCF 9.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance with guestOS
        checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_dns_configuration'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy source-appliance DNS configuration does not establish VCF 9.0 target runtime DNS readiness.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $severityByStatus = @{ Fail = 3; Warning = 2; Pass = 1 }

    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance DNS checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaAutomationEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $endpoint = $prepared.Endpoint
        $rootCredential = $prepared.Credential

        $nodeNames = @($endpoint.VmNames)
        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $rootCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaAutomationNodeDnsConfiguration' `
            -NodeNames $nodeNames)

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked DNS configuration on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
