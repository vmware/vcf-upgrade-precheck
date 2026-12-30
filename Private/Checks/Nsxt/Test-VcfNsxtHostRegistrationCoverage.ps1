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
function Add-VcfUpgradePrecheckNsxSharedHostState {
    <#
        .SYNOPSIS
        Adds current NSX deployment state to verified shared-domain host registrations.
        .PARAMETER ManagerHost
        Complete host inventory from the owning SDDC Manager.
        .PARAMETER Row
        Existing registration findings to enrich by exact transport node ID.
        .PARAMETER State
        Complete state inventory from the same NSX endpoint.
        .EXAMPLE
        Add-VcfUpgradePrecheckNsxSharedHostState -ManagerHost $hosts -Row $rows -State $states
        .NOTES
        Current deployment state cannot establish readiness for a selected upgrade stage.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$ManagerHost,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$State
    )

    $stateById = [Collections.Generic.Dictionary[String,PSObject]]::new([StringComparer]::Ordinal)
    foreach ($entry in $State) {
        if ($entry.transport_node_id -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.transport_node_id) -or
            -not $stateById.TryAdd($entry.transport_node_id, $entry)) {
            throw [IO.InvalidDataException]::new('NSX transport node state has incomplete or repeated identities.')
        }
    }
    $domainByHost = @{}
    foreach ($serverHost in $ManagerHost) { $domainByHost[$serverHost.Fqdn.TrimEnd('.')] = [String]$serverHost.Domain.Id }
    foreach ($registrationRow in $Row) {
        if ($registrationRow.Registration -ne 'Registered') { continue }
        $entry = $null
        $deployment = 'Unverified'
        if ($stateById.TryGetValue($registrationRow.TransportNodeId, [Ref]$entry)) {
            $value = $entry.node_deployment_state
            if ($value -isnot [String]) { $value = $value.state }
            if ($value -is [String] -and $value -in 'pending', 'in_progress', 'success', 'failed', 'error', 'partial_success', 'in_sync') { $deployment = $value }
        }
        $registrationRow | Add-Member -NotePropertyMembers @{
            DomainId = $domainByHost[$registrationRow.Host]; NsxDeploymentState = $deployment
        }
        if ($deployment -in 'failed', 'error', 'Unverified') { $registrationRow.Status = 'Warning' }
    }
}
function Get-VcfUpgradePrecheckNsxSharedEligibilityRow {
    <#
        .SYNOPSIS
        Matches blocked NSX dataplane eligibility to domains on the selected NSX instance.
        .PARAMETER Domains
        Verified domains sharing the selected NSX VIP.
        .PARAMETER Upgradable
        Native eligibility records from the owning SDDC Manager.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxSharedEligibilityRow -Domains $domains -Upgradable $page.Elements
        .NOTES
        The native eligibility code identifies the affected domain. It does not identify which individual host caused the block.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Domains,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Upgradable
    )

    $domainNames = @{}
    foreach ($domain in $Domains) { $domainNames[[String]$domain.Id] = [String]$domain.Name }
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $Upgradable) {
        $domainId = [String]$row.Resource.ResourceId
        $bundleId = [Guid]::Empty
        if ($row.Status -cne 'BLOCKED' -or $row.Resource.Type -cne 'DOMAIN' -or -not $domainNames.ContainsKey($domainId) -or
            -not [Guid]::TryParse([String]$row.BundleId, [Ref]$bundleId) -or $bundleId -eq [Guid]::Empty) { continue }
        $errors = @($row.Errors.ErrorCode)
        $eligibility = ''
        $status = 'Warning'
        if ('LCM_NSXT_HOST_NOT_UPGRADED_IN_SHARED_DOMAIN' -cin $errors) {
            $status = 'Fail'
            $eligibility = 'Blocked'
        } elseif ('LCM_NSXT_HOST_UPGRADE_STATUS_UNAVAILABLE_AS_CLUSTER_UNAUDITED' -cin $errors) {
            $eligibility = 'Unverified'
        }
        if ($eligibility -and $seen.Add("$domainId/$bundleId/$eligibility")) {
            [PSCustomObject]@{
                Host = ''; TransportNodeId = ''; Registration = ''; Status = $status
                DomainId = $domainId; NsxDeploymentState = ''; Domain = $domainNames[$domainId]; DataplaneEligibility = $eligibility; BundleId = $bundleId.ToString('D'); HostInstallState = ''
            }
        }
    }
}
function Get-VcfUpgradePrecheckNsxSharedEligibilityOutcome {
    <#
        .SYNOPSIS
        Correlates current shared NSX dataplane eligibility with fabric host installation state.
        .DESCRIPTION
        Reads SDDC Manager eligibility once across the selected VIPs. Uses one bounded fabric
        status traversal per blocked VIP and matches the returned transport node identities.
        .PARAMETER Context
        Current NSX session and manager scope.
        .PARAMETER Domains
        Verified domains sharing the selected VIP.
        .PARAMETER Request
        Request parameters for the owning SDDC Manager.
        .PARAMETER Row
        Existing host registration evidence.
        .PARAMETER Scope
        Shared read state for the current check invocation.
        .PARAMETER Server
        Verified NSX VIP.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxSharedEligibilityOutcome -Context $context -Domains $domains -Request $request -Row $rows -Scope $scope -Server $vip
        .NOTES
        Installation state and bundle eligibility are independent native observations.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Object[]]$Domains,
        [Parameter(Mandatory = $true)] [Hashtable]$Request,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Row,
        [Parameter(Mandatory = $true)] [Hashtable]$Scope,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    if (-not $Scope.EligibilityRead) {
        $Scope.EligibilityRead = $true
        try {
            $page = Invoke-VcfGetUpgradables @Request
            Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
            $Scope.Eligibility = @($page.Elements)
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read shared NSX upgrade eligibility ($($_.Exception.GetType().Name))."
        }
    }
    if (-not $Scope.Eligibility) {
        return [PSCustomObject]@{ Rows = $Row; Status = 'Warning'; Detail = 'SDDC Manager returned no verified shared NSX dataplane eligibility. Review the active upgrade plan.'; Remediation = '' }
    }
    $eligibility = @(Get-VcfUpgradePrecheckNsxSharedEligibilityRow -Domains $Domains -Upgradable $Scope.Eligibility)
    if ($eligibility.Count -eq 0) {
        return [PSCustomObject]@{ Rows = $Row; Status = 'Pass'; Detail = ''; Remediation = '' }
    }
    $blocked = @($eligibility | Where-Object Status -EQ 'Fail')
    $names = @{}
    foreach ($domain in $Domains) { $names[[String]$domain.Id] = [String]$domain.Name }
    $eligibleHostRows = @($Row | Where-Object { $_.Registration -eq 'Registered' -and $names.ContainsKey([String]$_.DomainId) })
    $installByNode = [Collections.Generic.Dictionary[String,String]]::new([StringComparer]::Ordinal)
    if ($blocked.Count -gt 0 -and $eligibleHostRows.Count -gt 0) {
        try {
            $fabric = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path '/api/v1/transport-zones/transport-node-status?node_type=HostNode' -IdentityProperty node_uuid -MaximumPages 20)
            foreach ($entry in $fabric) {
                $installStatus = $entry.node_status.host_node_deployment_status
                if ($entry.node_type -ceq 'HostNode' -and $installStatus -is [String] -and $installStatus) {
                    $installByNode[$entry.node_uuid] = $installStatus
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not verify NSX fabric host installation state ($($_.Exception.GetType().Name))."
        }
    }
    foreach ($hostRow in $Row) {
        if (-not $hostRow.PSObject.Properties['DomainId']) { $hostRow | Add-Member -NotePropertyMembers @{ DomainId = ''; NsxDeploymentState = '' } }
        $installState = ''
        if ($hostRow.Registration -eq 'Registered' -and $names.ContainsKey([String]$hostRow.DomainId) -and $blocked.Count -gt 0) {
            if (-not $installByNode.TryGetValue($hostRow.TransportNodeId, [Ref]$installState)) { $installState = 'Unverified' }
            if ($installState -ceq 'INSTALL_FAILED') { $hostRow.Status = 'Warning' }
        }
        $hostRow | Add-Member -NotePropertyMembers @{ Domain = $names[[String]$hostRow.DomainId]; DataplaneEligibility = ''; BundleId = ''; HostInstallState = $installState }
    }
    $outcome = [PSCustomObject]@{ Rows = $Row + $eligibility; Status = 'Warning'; Detail = ''; Remediation = '' }
    if ($blocked.Count -gt 0) {
        $outcome.Status = 'Fail'
        $affected = ($blocked.Domain | Select-Object -Unique) -join ', '
        $outcome.Detail = "SDDC Manager reports blocked shared NSX dataplane eligibility for $affected. Review the listed bundles against your plan."
        $outcome.Remediation = 'In VCF Operations, review vCenter and ESX upgrade completion across the domains sharing this NSX instance. Add any unfinished components to the plan. [Review the VCF 9.1 upgrade sequence (KB 440630)](https://knowledge.broadcom.com/external/article/440630)'
        if ('INSTALL_FAILED' -cin $Row.HostInstallState) {
            $outcome.Detail += ' NSX also reports host installation failures.'
            $outcome.Remediation += ' If vCenter and ESX have already upgraded, open System > Fabric in NSX Manager and resolve the listed host installation failures before retrying finalization. [Resolve failed NSX installations (KB 455606)](https://knowledge.broadcom.com/external/article/455606/vcf-upgrade-fails-with-not-all-vcenters.html)'
        }
        if ($eligibleHostRows.Count -eq 0 -or 'Unverified' -in $eligibleHostRows.HostInstallState) {
            $outcome.Detail += ' Could not verify the NSX Fabric installation status for all shared hosts.'
        }
    }
    if ('Warning' -in $eligibility.Status) {
        $outcome.Detail = "$($outcome.Detail) SDDC Manager could not verify host upgrade status for one or more shared domains.".Trim()
        $outcome.Remediation = "$($outcome.Remediation) Verify that SDDC Manager can reach the NSX Upgrade Coordinator. Rerun the NSX upgrade checks for the listed domains.".Trim()
    }
    return $outcome
}
function Test-VcfNsxtHostRegistrationCoverage {
    <#
        .SYNOPSIS
        Checks all NSX policy host names against their owning VCF9 manager inventory.
        .DESCRIPTION
        Validates the NSX VIP is declared by the owning manager, then reuses complete manager
        host paging and NSX cursor paging. Includes shared domains without vCenter filtering.
        For shared NSX, reports current host deployment state. VCF 9.1 also reads native dataplane eligibility.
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
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $checkId = 'nsxt_host_registration_coverage'
    if ($Context.Mode -ne 'VCF9') { return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Detail 'This check applies to VCF 9.0 and 9.1.' -SkipReasonTag 'VCF 9 required' -DisplayName $DisplayName }
    $isVcf91 = $Context.VcfVersion -match '^9\.1(?:\.|$)'
    $baseArgs = @{ CheckId = $checkId; DisplayName = $DisplayName; TargetComponent = [String]$Context.SddcManagerFqdn }
    try {
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        $domains = Invoke-VcfGetDomains @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domains -AllowEmpty
        $targets = @($null)
        if ($isVcf91 -and $Context.SelectedDomains -and -not $Context.NsxManagerFqdn) {
            $selected = @($domains.Elements | Where-Object Name -In $Context.SelectedDomains)
            $targets = @($selected | ForEach-Object {
                    $vip = ([String]$_.NsxtCluster.VipFqdn).TrimEnd('.')
                    if ([Uri]::CheckHostName($vip) -ne [UriHostNameType]::Dns) { throw [IO.InvalidDataException]::new('A selected domain has no verified NSX VIP.') }
                    $vip
                } | Sort-Object -Unique)
            $requestedCount = @($Context.SelectedDomains | Sort-Object -Unique).Count
            if ($selected.Count -ne $requestedCount -or @($selected.Name | Sort-Object -Unique).Count -ne $requestedCount) {
                throw [IO.InvalidDataException]::new('Could not verify the selected domains.')
            }
        }
    } catch {
        return New-VcfUpgradePrecheckResult @baseArgs -Status Fail -Detail 'Could not verify the owning SDDC Manager domain inventory. Check API access and selected domains, then rerun.'
    }
    $scope = @{ Hosts = $null; HostsRead = $false; Eligibility = $null; EligibilityRead = $false }
    $body = {
        Param ($Context, $NsxFqdn)

        try {
            $nsxName = $NsxFqdn.TrimEnd('.')
            $matching = @($domains.Elements | Where-Object { $_.NsxtCluster.VipFqdn -is [String] -and $_.NsxtCluster.VipFqdn.TrimEnd('.') -ieq $nsxName })
            if ($matching.Count -eq 0) { throw [IO.InvalidDataException]::new('NSX VIP has no verified owning manager domain.') }
            $domainIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
            foreach ($domain in $matching) {
                if ($domain.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($domain.Id) -or -not $domainIds.Add($domain.Id)) { throw [IO.InvalidDataException]::new('Owning domain identities are missing or ambiguous.') }
            }
            if (-not $scope.HostsRead) {
                $scope.HostsRead = $true
                $scope.Hosts = @(Get-VcfUpgradePrecheckSddcHostInventory -Connection $request.Server[0] -MaximumPages 20)
            }
            if ($null -eq $scope.Hosts) { throw [IO.InvalidDataException]::new('Owning manager host inventory is unavailable.') }
            $hosts = $scope.Hosts
            $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $NsxFqdn -Path '/policy/api/v1/infra/sites/default/enforcement-points/default/host-transport-nodes')
            $rows = @(Get-VcfUpgradePrecheckNsxHostRegistrationRow -ManagerHost $hosts -TransportNode $nodes)
        } catch {
            return [PSCustomObject]@{ Status = 'Fail'; Rows = @(); Detail = 'Complete owned manager/NSX host inventory could not be verified. Restore API access and resolve incomplete or conflicting identities, then rerun.' }
        }
        if ($rows.Count -eq 0 -and (-not $isVcf91 -or $matching.Count -lt 2)) {
            return [PSCustomObject]@{ Status = 'Skipped'; Rows = @(); Detail = 'No policy host transport nodes were reported by this NSX instance.'; SkipReasonTag = 'No NSX host transport nodes' }
        }
        $status = 'Pass'
        $detail = "Compared $($rows.Count) policy host registrations with the owning manager. Verify the selected stage in the native NSX upgrade results."
        $remediation = ''
        if ($matching.Count -gt 1 -and 'Registered' -in $rows.Registration) {
            try {
                $statePath = '/policy/api/v1/infra/sites/default/enforcement-points/default/host-transport-nodes/state'
                $states = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $NsxFqdn -Path $statePath -MaximumPages 20)
                Add-VcfUpgradePrecheckNsxSharedHostState -ManagerHost $hosts -Row $rows -State $states
                if ('failed' -in $rows.NsxDeploymentState -or 'error' -in $rows.NsxDeploymentState) {
                    $detail = "$detail NSX reports a deployment failure for one or more registered hosts."
                    $remediation = 'In NSX Manager, review the reported hosts under System > Fabric. Resolve the deployment error before retrying the shared dataplane stage. If Fabric shows Install Failed and the upgrade lists unmet dependent domains, review the KB. [Resolve a shared NSX dataplane failure (KB 455606)](https://knowledge.broadcom.com/external/article/455606/vcf-upgrade-fails-with-not-all-vcenters.html)'
                }
                if ('Unverified' -in $rows.NsxDeploymentState) { $detail = "$detail Some host deployment states could not be verified." }
                if ('Warning' -in $rows.Status) { $status = 'Warning' }
            } catch {
                $status = 'Warning'
                $detail = "$detail Could not verify shared NSX host deployment state. Review the hosts under System > Fabric."
            }
        }
        if ($isVcf91 -and $matching.Count -gt 1) {
            $eligibility = Get-VcfUpgradePrecheckNsxSharedEligibilityOutcome -Context $Context -Domains $matching -Request $request -Row $rows -Scope $scope -Server $NsxFqdn
            $rows = $eligibility.Rows
            if ($eligibility.Status -ne 'Pass') { $status = $eligibility.Status }
            $detail = "$detail $($eligibility.Detail)".Trim()
            $remediation = "$($eligibility.Remediation) $remediation".Trim()
        }
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        if ($rows.Count -eq 0 -and $status -eq 'Pass') {
            return [PSCustomObject]@{ Status = 'Skipped'; Rows = @(); Detail = 'No policy host transport nodes were reported by this NSX instance.'; SkipReasonTag = 'No NSX host transport nodes' }
        }
        if ($remediation) {
            return [PSCustomObject]@{ Status = $status; Rows = $rows; Detail = $detail; Remediation = $remediation }
        }
        return [PSCustomObject]@{ Status = $status; Rows = $rows; Detail = $detail }
    }
    foreach ($target in $targets) {
        $result = Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId $checkId -DisplayName $DisplayName -TargetFqdn ([String]$target) -Body $body
        if ($target) {
            $selectedDomain = $selected | Where-Object { ([String]$_.NsxtCluster.VipFqdn).TrimEnd('.') -ieq $target } | Select-Object -First 1
            $result.Domain = $selectedDomain.Name
            $result.DomainType = $selectedDomain.Type
        }
        $result
    }
}
#endregion
