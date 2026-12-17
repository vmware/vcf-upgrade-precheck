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
#
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
# =============================================================================
#region AriaOpsForLogs
function Resolve-VcfUpgradePrecheckLogsNodeDnsName {

    <#
        .SYNOPSIS
        Resolves a Logs node's IP address using the scan host's DNS resolver.
        .PARAMETER Address
        The IP address reported for the node.
        .OUTPUTS
        [String] The resolved hostname. The lookup can fail or time out.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckLogsNodeDnsName -Address ([IPAddress]'192.0.2.10')
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [IPAddress]$Address
    )

    $entry = [System.Net.Dns]::GetHostEntryAsync($Address).WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult()
    return $entry.HostName
}
function Resolve-VcfUpgradePrecheckLogsNodeAddress {

    <#
        .SYNOPSIS
        Returns a hostname for a node address when DNS can resolve it.
        .PARAMETER Address
        The configured hostname or IP address.
        .PARAMETER DnsNames
        The check's cache of attempted lookups by IP address.
        .OUTPUTS
        [String] The hostname, original address, or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Address,
        [Parameter(Mandatory = $true)] [Hashtable]$DnsNames
    )

    $ipAddress = $null
    if (-not [IPAddress]::TryParse($Address, [Ref]$ipAddress)) { return $Address }
    $key = $ipAddress.ToString()
    if (-not $DnsNames.ContainsKey($key)) {
        $DnsNames[$key] = $key
        try {
            $dnsName = Resolve-VcfUpgradePrecheckLogsNodeDnsName -Address $ipAddress
            if ($dnsName) { $DnsNames[$key] = $dnsName }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not resolve the Logs node address ${key} through DNS: $($_.Exception.Message)"
        }
    }
    return $DnsNames[$key]
}
function Get-VcfUpgradePrecheckLogsConfiguredNodeAddress {

    <#
        .SYNOPSIS
        Resolves requested UUID-to-address mappings from Logs cluster configuration.
        .DESCRIPTION
        Uses existing guest access for a configured primary or worker VM. Broadcom KB
        405746 documents the distributed daemon entries in the highest numbered configuration.
        Only node IDs and host values leave the guest. Continues while requested IDs remain
        unresolved and leaves conflicting observations unverified.
        .PARAMETER Context
        The active scan context.
        .PARAMETER Fqdn
        The Logs endpoint for the cluster.
        .PARAMETER NodeId
        Unresolved cluster node IDs that need address evidence.
        .OUTPUTS
        [Hashtable] Configured addresses keyed by node UUID.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Guid[]]$NodeId
    )

    if ($NodeId.Count -eq 0) { return @{} }
    $requestedIds = [Collections.Generic.HashSet[Guid]]::new($NodeId)
    $endpoints = @($Context.AriaOpsForLogsEndpoints | Where-Object Fqdn -EQ $Fqdn)
    if ($endpoints.Count -ne 1 -or -not $endpoints[0].VCenterFqdn) { return @{} }
    $endpoint = $endpoints[0]
    $vCenter = $endpoint.VCenterFqdn
    $vCenterKey = $vCenter.TrimEnd('.').ToLowerInvariant()
    $vmNames = @($endpoint.VmNamesPrimaryWorkerNodes | Where-Object { $_ } | Select-Object -Unique)
    $preferredVm = ($Fqdn -split '\.', 2)[0]
    if ($preferredVm -in $vmNames) { $vmNames = @($preferredVm) + @($vmNames | Where-Object { $_ -ne $preferredVm }) }

    $scriptText = @'
python3 - <<'PY'
import json
from pathlib import Path
import xml.etree.ElementTree as xml

directory = Path("/storage/core/loginsight/config")
configs = []
for path in directory.glob("loginsight-config.xml#*"):
    revision = path.name.rsplit("#", 1)[-1]
    if revision.isascii() and revision.isdecimal() and path.is_file():
        configs.append((int(revision), path))
nodes = []
if configs:
    root = xml.parse(max(configs)[1]).getroot()
    nodes = [{"id": daemon.get("token"), "address": daemon.get("host")}
             for daemon in root.findall("./distributed/daemon")]
print(json.dumps(nodes))
PY
'@
    $sharedCredential = Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $vCenterKey -Username root
    $connected = $false
    $addresses = @{}
    $ambiguous = [Collections.Generic.HashSet[Guid]]::new()
    foreach ($vmName in $vmNames) {
        $vmKey = "$vCenterKey|$($vmName.ToLowerInvariant())"
        $credential = $Context.AriaVmRootCredentials[$vmKey]
        if (-not $credential -and -not $Context.AriaRequiredVmRootCredentials[$vmKey]) {
            $credential = $sharedCredential
        }
        if (-not $credential -or $credential.UserName -ne 'root') { continue }

        if (-not $connected) {
            try {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vCenter -Quiet
                $connected = $true
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not connect to $vCenter to read configured Logs cluster node addresses."
                return @{}
            }
        }
        try {
            $result = Invoke-VcfApplianceCommand -Context $Context -VmName $vmName -Server $vCenter -Credential $credential -ScriptText $scriptText
            if (-not $result.Success) { continue }
            $records = ConvertFrom-Json -InputObject $result.ScriptOutput -ErrorAction Stop
            $seen = [Collections.Generic.HashSet[Guid]]::new()
            foreach ($record in $records) {
                $id = [Guid]::Empty
                if (-not [Guid]::TryParse([String]$record.id, [Ref]$id) -or -not $requestedIds.Contains($id)) { continue }
                $address = ([String]$record.address).Trim()
                if ([Uri]::CheckHostName($address) -eq [UriHostNameType]::Unknown) { continue }
                if (-not $seen.Add($id) -or ($addresses.ContainsKey($id) -and $addresses[$id] -ine $address)) {
                    $addresses.Remove($id)
                    $null = $ambiguous.Add($id)
                } elseif (-not $ambiguous.Contains($id)) {
                    $addresses[$id] = $address
                }
            }
            if ($addresses.Count + $ambiguous.Count -eq $requestedIds.Count) { break }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read configured Logs cluster node addresses from $vmName."
        }
    }
    return $addresses
}
function Test-VcfAriaOpsForLogsClusterNodeHealth {

    <#
        .SYNOPSIS
        Checks the membership and connectivity state of Aria Operations for Logs cluster nodes.
        .DESCRIPTION
        Reads the source appliance's cluster node inventory with one REST request per endpoint.
        Disconnected, pending, nonmember, and maintenance nodes warn. Missing or unrecognized
        membership data reports an error.
        Displays the reported hostname when available and uses reverse DNS for IP-only records.
        When guest access is available, uses cluster configuration to match UUIDs for unresolved nodes.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.
        .PARAMETER DisplayName
        Optional friendly display name for the check result.
        .EXAMPLE
        Test-VcfAriaOpsForLogsClusterNodeHealth -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        The appliance's membership state describes the source cluster at collection time.
        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per configured Logs endpoint.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $resultParameters = @{
        CheckId = 'aria_ops_for_logs_cluster_node_health'
        Component = 'Aria Operations for Logs'
        DisplayName = $DisplayName
        StartedAt = Get-Date
    }
    $targets = @(Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Skipped -SkipReasonTag 'Aria Logs not deployed' -CompletedAt (Get-Date)
    }

    $knownStates = @('connected', 'disconnected', 'maintenance', 'membership_pending', 'non_member')
    $dnsNames = @{}
    foreach ($target in $targets) {
        $resultParameters.TargetComponent = $target.Fqdn
        if ($targets.Count -gt 1) { $resultParameters.DisplayName = "$DisplayName ($($target.Name))" }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Warning -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -Detail 'Could not connect to Logs to verify the cluster nodes.' -CompletedAt (Get-Date)
            continue
        }

        try {
            $response = Invoke-VcfUpgradePrecheckAriaOpsForLogsApi -Session $target.Session -Method GET -Path '/api/v2/cluster/nodes'
        } catch {
            New-VcfUpgradePrecheckResult @resultParameters -Status Error -Remediation "Verify that the scan account can read the cluster node inventory on $($target.Fqdn), then rerun the check." `
                -Exception $_.Exception.Message -CompletedAt (Get-Date)
            continue
        }

        if ($response.nodes -isnot [Collections.IList] -or $response.nodes.Count -eq 0) {
            $status = if ($response.nodes -is [Collections.IList]) { 'Warning' } else { 'Error' }
            New-VcfUpgradePrecheckResult @resultParameters -Status $status -Remediation "Verify that the scan account can read the cluster node inventory on $($target.Fqdn), then rerun the check." `
                -Detail 'The appliance returned no cluster node inventory.' -CompletedAt (Get-Date)
            continue
        }

        $seenIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        $incompleteCount = 0
        $unhealthyCount = 0
        $rows = foreach ($node in $response.nodes) {
            $id = ''
            $state = ''
            $action = ''
            if ($node.id -is [String]) { $id = $node.id }
            if ($node.status -is [String]) { $state = $node.status }
            if ([String]::IsNullOrWhiteSpace($id) -or -not $seenIds.Add($id) -or $state -notin $knownStates) {
                $incompleteCount++
                $action = 'Open Management > Cluster. Verify this member has a unique identity and a reported connection state, then rerun the check.'
            } elseif ($state -ne 'connected') {
                $unhealthyCount++
                $action = 'Open Management > Cluster. Finish any maintenance for this member and troubleshoot its connection until it reconnects. Rerun the check.'
            }
            $reportedAddress = ([String]$node.ip).Trim()
            $nodeName = ([String]$node.hostname).Trim()
            if (-not $nodeName) { $nodeName = $reportedAddress }
            $nodeName = Resolve-VcfUpgradePrecheckLogsNodeAddress -Address $nodeName -DnsNames $dnsNames
            [PSCustomObject]@{ Node = $nodeName; IpAddress = $reportedAddress; Version = [String]$node.version; Status = $state; Id = $id; Action = $action }
        }

        $unresolved = @($rows | Where-Object { -not $_.Node -or [Uri]::CheckHostName($_.Node) -in @('IPv4', 'IPv6') })
        if ($unresolved.Count -gt 0) {
            $unresolvedIds = @(foreach ($row in $unresolved) {
                $uuid = [Guid]::Empty
                if ([Guid]::TryParse($row.Id, [Ref]$uuid)) { $uuid }
            })
            $configured = Get-VcfUpgradePrecheckLogsConfiguredNodeAddress -Context $Context -Fqdn $target.Fqdn -NodeId $unresolvedIds
            foreach ($row in $unresolved) {
                $uuid = [Guid]::Empty
                if ([Guid]::TryParse($row.Id, [Ref]$uuid) -and $configured.ContainsKey($uuid)) {
                    $address = $configured[$uuid]
                    $addressType = [Uri]::CheckHostName($address)
                    if ($addressType -eq [UriHostNameType]::Dns -or -not $row.IpAddress) {
                        $row.Node = Resolve-VcfUpgradePrecheckLogsNodeAddress -Address $address -DnsNames $dnsNames
                    }
                    if (-not $row.IpAddress -and $addressType -in @('IPv4', 'IPv6')) { $row.IpAddress = $address }
                }
                if (-not $row.Node) { $row.Node = 'Unknown node' }
            }
        }
        foreach ($row in $rows) {
            if ($row.Node -ne 'Unknown node') { $row.Id = '' }
        }

        $status = 'Pass'
        $detail = "All $($response.nodes.Count) reported cluster nodes are connected."
        if ($incompleteCount -gt 0) {
            $status = 'Error'
            $detail = "$incompleteCount cluster node record(s) have missing or duplicated identity or unrecognized status. $unhealthyCount other node(s) report a state other than connected."
            if ($unhealthyCount -eq 0) {
                New-VcfUpgradePrecheckResult @resultParameters -Status $status -Detail $detail -Rows @($rows) -CompletedAt (Get-Date) `
                    -Remediation "Verify the flagged cluster members under Management > Cluster on $($target.Fqdn), then rerun the check."
                continue
            }
        } elseif ($unhealthyCount -gt 0) {
            $status = 'Warning'
            $detail = "$unhealthyCount of $($response.nodes.Count) cluster nodes report a state other than connected."
        }
        New-VcfUpgradePrecheckResult @resultParameters -Status $status -Detail $detail -Rows @($rows) -CompletedAt (Get-Date)
    }
}
#endregion
