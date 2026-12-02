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
#region NSX host registration coverage
function Get-VcfUpgradePrecheckNsxHostRegistrationRow {
    <#
        .SYNOPSIS
        Compares policy host registrations with complete owning-manager host names.
        .DESCRIPTION
        Buffers rows before resolving duplicate identities. Proven absence fails; malformed or
        ambiguous records error. Uses all manager hosts, including other shared NSX domains.
        .PARAMETER ManagerHost
        Complete owning SDDC Manager host inventory.
        .PARAMETER TransportNode
        Complete policy HostTransportNode inventory from one owning NSX instance.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxHostRegistrationRow -ManagerHost $hosts -TransportNode $nodes
        .NOTES
        Matches names case-insensitively with trailing-dot normalization; never guesses DNS aliases.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$ManagerHost,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$TransportNode
    )

    $registered = [Collections.Generic.Dictionary[String,String]]::new([StringComparer]::OrdinalIgnoreCase)
    $managerIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($record in $ManagerHost) {
        if ($null -eq $record -or $record.Fqdn -isnot [String] -or [String]::IsNullOrWhiteSpace($record.Fqdn) -or
            $record.Fqdn -cne $record.Fqdn.Trim() -or $record.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($record.Id) -or
            $record.Id -cne $record.Id.Trim() -or -not $managerIds.Add($record.Id)) { throw [IO.InvalidDataException]::new('Complete manager host identity is unavailable.') }
        $name = $record.Fqdn.TrimEnd('.')
        if ([String]::IsNullOrWhiteSpace($name) -or -not $registered.TryAdd($name, $record.Id)) { throw [IO.InvalidDataException]::new('Manager host names are missing or ambiguous.') }
    }
    $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $names = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $duplicateIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $duplicateNames = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($node in @($TransportNode)) {
        $id = ''; $name = ''
        if ($null -ne $node -and $node.id -is [String]) { $id = $node.id }
        if ($null -ne $node -and $node.node_deployment_info.fqdn -is [String]) { $name = $node.node_deployment_info.fqdn.TrimEnd('.') }
        if ($id -and -not $ids.Add($id)) { [Void]$duplicateIds.Add($id) }
        if ($name -and -not $names.Add($name)) { [Void]$duplicateNames.Add($name) }
        $status = 'Fail'; $registration = 'Unavailable'
        if ($null -ne $node -and $node.resource_type -is [String] -and $node.resource_type -ceq 'HostTransportNode' -and
            -not [String]::IsNullOrWhiteSpace($id) -and $id -ceq $id.Trim() -and
            -not [String]::IsNullOrWhiteSpace($name) -and $name -ceq $name.Trim()) {
            if ($registered.ContainsKey($name)) {
                $status = 'Pass'; $registration = 'Registered'
            } else {
                $status = 'Fail'; $registration = 'Not registered'
            }
        }
        $rows.Add([PSCustomObject]@{ Host = $name; TransportNodeId = $id; Registration = $registration; Status = $status })
    }
    foreach ($row in $rows) {
        if ($duplicateIds.Contains($row.TransportNodeId) -or $duplicateNames.Contains($row.Host)) {
            $row.Status = 'Fail'; $row.Registration = 'Unavailable'
        }
    }
    return $rows.ToArray()
}
function Test-VcfNsxtHostRegistrationCoverage {
    <#
        .SYNOPSIS
        Checks all NSX policy host names against their owning VCF9 manager inventory.
        .DESCRIPTION
        Validates the NSX VIP is declared by the owning manager, then reuses complete manager
        host paging and NSX cursor paging. Includes shared domains without vCenter filtering.
        .PARAMETER Context
        Authenticated single-manager context and its selected NSX target.
        .PARAMETER DisplayName
        Optional result title.
        .EXAMPLE
        Test-VcfNsxtHostRegistrationCoverage -Context $context
        .NOTES
        No import, synchronization, registration, configuration or upgrade task is invoked.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $checkId = 'nsxt_host_registration_coverage'
    if ($Context.Mode -ne 'VCF9') { return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Detail 'This policy host-registration adaptation applies to VCF 9.0.' -SkipReasonTag 'VCF9 host registration' -DisplayName $DisplayName }
    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId $checkId -DisplayName $DisplayName -Body {
        Param ($Context, $NsxFqdn)

        try {
            $owners = @($Context.SddcManagerConnection)
            if ($owners.Count -ne 1 -or $null -eq $owners[0]) { throw [ArgumentException]::new('One owning manager connection is required.') }
            $domains = Invoke-VcfGetDomains -Server $owners -ErrorAction Stop
            Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domains -AllowEmpty
            $nsxName = $NsxFqdn.TrimEnd('.')
            $matching = @($domains.Elements | Where-Object { $_.NsxtCluster.VipFqdn -is [String] -and $_.NsxtCluster.VipFqdn.TrimEnd('.') -ieq $nsxName })
            if ($matching.Count -eq 0) { throw [IO.InvalidDataException]::new('NSX VIP has no verified owning manager domain.') }
            $domainIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
            foreach ($domain in $matching) {
                if ($domain.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Id) -or -not $domainIds.Add($domain.Id)) { throw [IO.InvalidDataException]::new('Owning domain identities are missing or ambiguous.') }
            }
            $hosts = @(Get-VcfUpgradePrecheckSddcHostInventory -Connection $owners[0] -MaximumPages 20)
            $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $NsxFqdn -Path '/policy/api/v1/infra/sites/default/enforcement-points/default/host-transport-nodes')
            $rows = @(Get-VcfUpgradePrecheckNsxHostRegistrationRow -ManagerHost $hosts -TransportNode $nodes)
        } catch {
            return [PSCustomObject]@{ Status = 'Fail'; Rows = @(); Detail = 'Complete owned manager/NSX host inventory could not be verified. Restore API access and resolve incomplete or conflicting identities, then rerun.' }
        }
        if ($rows.Count -eq 0) { return [PSCustomObject]@{ Status = 'Skipped'; Rows = @(); Detail = 'No policy host transport nodes were reported by this NSX instance.'; SkipReasonTag = 'No NSX host transport nodes' } }
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        return [PSCustomObject]@{ Status = $status; Rows = $rows; Detail = "Compared $($rows.Count) policy host registration(s) with the owning manager across shared domains. This does not certify target-bundle prechecks or host readiness." }
    }
}
#endregion
