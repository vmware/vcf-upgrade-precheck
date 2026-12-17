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
function Add-VcfUpgradePrecheckSnapshotEndpoint {
    <#
        .SYNOPSIS
        Registers one authoritative appliance identity and its aliases.
        .DESCRIPTION
        Uses exact qualified endpoint or literal address evidence and retains incomplete coverage.
        .PARAMETER VCenterFqdn
        Optional hosting vCenter from authoritative product-node inventory.
        .PARAMETER State
        Run-local coverage state.
        .PARAMETER Key
        Stable endpoint identity.
        .PARAMETER Type
        Product label.
        .PARAMETER Address
        Qualified names or literal addresses from authoritative inventory.
        .OUTPUTS
        [Void] Result of the documented operation.
        .EXAMPLE
        Add-VcfUpgradePrecheckSnapshotEndpoint -State $state
    #>
    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]] $Address,
        [Parameter(Mandatory = $true)] [String] $Key,
        [Parameter(Mandatory = $true)] [PSObject] $State,
        [Parameter(Mandatory = $true)] [String] $Type,
        [Parameter()] [String]$VCenterFqdn = ''
    )
    $addresses=@(@(foreach($value in $Address) {
        if ($null -eq $value -or [String]::IsNullOrWhiteSpace([String]$value)) { continue }
        $name=([String]$value).TrimEnd('.').ToLowerInvariant()
        $ip=$null
        if ([Net.IPAddress]::TryParse($name,[Ref]$ip)) { $ip.ToString() }
        elseif ([Uri]::CheckHostName($name) -eq [UriHostNameType]::Dns -and $name.Contains('.')) { $name }
        else { throw [FormatException]::new('Snapshot appliance identity requires qualified names or literal IP addresses.') }
    }) | Select-Object -Unique)
    if ($addresses.Count -eq 0) { throw [FormatException]::new('Snapshot appliance identity has no usable address.') }
    if ($State.Endpoints.ContainsKey($Key)) {
        if ($State.Endpoints[$Key].Type -cne $Type -or $State.Endpoints[$Key].VCenterFqdn -ine $VCenterFqdn -or $addresses.Count -ne $State.Endpoints[$Key].Addresses.Count -or @($addresses | Where-Object {$_ -notin $State.Endpoints[$Key].Addresses}).Count) { throw [FormatException]::new('Snapshot appliance identity changed during collection.') }
        return
    }
    $State.Endpoints[$Key]=[PSCustomObject]@{Type=$Type;VCenterFqdn=$VCenterFqdn;Addresses=$addresses;Matches=[Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase);VmNames=@{};FleetEvidence=$null;ExcludedVcenters=[Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)}
}
function Add-VcfUpgradePrecheckSnapshotFleetInventory {
    <#
        .SYNOPSIS
        Registers every Fleet-managed appliance node except Operations and Fleet Manager.
        .DESCRIPTION
        Reads the Fleet environments, then records each node's literal IP or qualified name and
        hosting vCenter. Operations nodes come from CASA and Fleet Manager from its saved
        identity, so neither is registered here. A product whose nodes cannot be identified
        adds a coverage problem while the remaining products are still registered.
        Retains only Fleet identifiers, deployment state, hosting scope and node addresses.
        Failed deployments remain in coverage because they can leave real appliance VMs.
        .PARAMETER State
        Shared run-local coverage state.
        .PARAMETER FleetManager
        Saved Fleet identity and session-only password.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception.
        .OUTPUTS
        [Void] Adds verified node identities to the shared state.
        .EXAMPLE
        Add-VcfUpgradePrecheckSnapshotFleetInventory -State $state -FleetManager $fleet
    #>
    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$FleetManager,
        [Parameter(Mandatory = $true)] [PSObject]$State
    )
    if ($null -eq $FleetManager -or $FleetManager.Password -isnot [SecureString]) { throw [ArgumentException]::new('Fleet credentials are required to resolve Fleet-managed appliance nodes.') }
    $connection=Connect-VcfUpgradePrecheckFleetManager -Fqdn $FleetManager.Fqdn -Password $FleetManager.Password -AllowInsecureTls:$AllowInsecureTls
    $environments=@(Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $connection -Path '/lcm/lcops/api/v2/environments')
    $labels=@{vra='VCF Automation';vrli='VCF Operations for Logs';vrni='VCF Operations for Networks';vidb='Identity Broker'}
    foreach($environment in $environments) { foreach($product in @($environment.products)) {
        $productId=([String]$product.id).Trim().ToLowerInvariant()
        if ($productId -in @('vrops','vrslcm')) { continue }
        $type=$labels[$productId]
        if (-not $type) { $type="Fleet product '$productId'" }
        try {
            if ([String]::IsNullOrWhiteSpace($productId) -or @($product.nodes).Count -eq 0) { throw [FormatException]::new('Fleet product has no registered nodes.') }
            $environmentId = [String]$environment.environmentId
            $componentId = [String]$product.vmid
            $deploymentState = [String]$product.syncedEnvironmentStatus
            $environmentState = [String]$environment.environmentStatus
            foreach($node in $product.nodes) {
                $hostVcenter=[String]$node.properties.vCenterHost
                if ([Uri]::CheckHostName($hostVcenter) -ne [UriHostNameType]::Dns -or -not $hostVcenter.Contains('.')) { $hostVcenter='' }
                $addresses=@($node.properties.ip,$node.properties.fqdn)
                $hostname=[String]$node.properties.hostName
                if ($hostname.Contains('.') -and [Uri]::CheckHostName($hostname) -eq [UriHostNameType]::Dns) { $addresses+=@($hostname) }
                $nodeId=[String]$node.vmid
                if ([String]::IsNullOrWhiteSpace($nodeId)) { $nodeId=[String]$node.properties.ip }
                $key = "Fleet/$($environment.environmentId)/$productId/$nodeId"
                Add-VcfUpgradePrecheckSnapshotEndpoint -State $State -Key $key -Type $type -Address $addresses -VCenterFqdn $hostVcenter
                $State.Endpoints[$key].FleetEvidence = [PSCustomObject]@{
                    EnvironmentId = $environmentId
                    ComponentId = $componentId
                    NodeId = [String]$node.vmid
                    DeploymentState = $deploymentState
                    EnvironmentState = $environmentState
                    HostingVcenter = [String]$node.properties.vCenterHost
                }
            }
        } catch { $State.Problems.Add("Complete $type node identity could not be collected from Fleet Manager.") }
    } }
}
function New-VcfUpgradePrecheckSnapshotIdentityState {
    <#
        .SYNOPSIS
        Creates shared management-appliance snapshot coverage for a VCF 9 run.
        .DESCRIPTION
        Uses exact qualified endpoint or literal address evidence and retains incomplete coverage.
        .PARAMETER Endpoint
        Saved management endpoints with Type and Fqdn properties.
        .PARAMETER FleetManager
        Saved Fleet identity with session-only credentials for Fleet-managed node inventory.
        .PARAMETER Operations
        Saved Operations identity with session-only credentials.
        .PARAMETER AllowInsecureTls
        Explicit lab certificate exception.
        .OUTPUTS
        [PSCustomObject] Result of the documented operation.
        .EXAMPLE
        New-VcfUpgradePrecheckSnapshotIdentityState -Endpoint $endpoint
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch] $AllowInsecureTls,
        [Parameter()] [AllowEmptyCollection()] [Object[]] $Endpoint,
        [Parameter()] [AllowNull()] [PSObject]$FleetManager,
        [Parameter()] [AllowNull()] [PSObject] $Operations
    )
    $state=[PSCustomObject]@{Endpoints=@{};Problems=[Collections.Generic.List[String]]::new();PreparedManagers=[Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)}
    foreach($savedEndpoint in $Endpoint) {
        try {
            if ($savedEndpoint.Type -cnotin @('VCF Fleet Manager','VCF Automation','VCF Operations')) { throw [FormatException]::new('Unsupported saved snapshot endpoint role.') }
            if ($savedEndpoint.Type -ceq 'VCF Operations') {
                if ($null -eq $Operations -or $savedEndpoint.Fqdn.TrimEnd('.') -ine $Operations.Fqdn.TrimEnd('.')) { throw [FormatException]::new('Saved Operations endpoint identity conflicts with the scan connection.') }
                continue
            }
            if ($savedEndpoint.Type -ceq 'VCF Automation') { continue }
            Add-VcfUpgradePrecheckSnapshotEndpoint -State $state -Key "$($savedEndpoint.Type)/$($savedEndpoint.Fqdn)" -Type $savedEndpoint.Type -Address @($savedEndpoint.Fqdn)
        } catch { $state.Problems.Add('A saved management endpoint identity could not be verified.') }
    }
    if (@($Endpoint | Where-Object { $_.Type -ceq 'VCF Fleet Manager' }).Count -ne 1) { $state.Problems.Add('One saved Fleet Manager identity is required for snapshot coverage.') }
    if (@($Endpoint | Where-Object { $_.Type -ceq 'VCF Operations' }).Count -gt 1) { $state.Problems.Add('Saved Operations endpoint identity is duplicated.') }
    if ($null -ne $FleetManager) {
        try { Add-VcfUpgradePrecheckSnapshotFleetInventory -State $state -FleetManager $FleetManager -AllowInsecureTls:$AllowInsecureTls }
        catch { $state.Problems.Add('Complete Fleet Manager appliance inventory could not be collected for snapshot coverage.') }
    }
    try {
        if ($null -eq $Operations -or $Operations.Password -isnot [SecureString]) { throw [ArgumentException]::new('Operations identity is required.') }
        $credential=[PSCredential]::new($Operations.Username,$Operations.Password)
        $inventory=@(Invoke-VcfUpgradePrecheckOperationsCasaGet -Credential $credential -Fqdn $Operations.Fqdn -Path '/casa/deployment/cluster/current' -AllowInsecureTls:$AllowInsecureTls)
        $nodes=@(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)
        foreach($node in $nodes) { Add-VcfUpgradePrecheckSnapshotEndpoint -State $state -Key "Operations/$($node.slice_uuid)" -Type 'VCF Operations' -Address @($node.slice_address) }
    } catch { $state.Problems.Add('Complete Operations node identity could not be collected for snapshot coverage.') }
    return $state
}
function Add-VcfUpgradePrecheckSnapshotManagerInventory {
    <#
        .SYNOPSIS
        Registers the owning manager, vCenters and every domain NSX Manager node.
        .DESCRIPTION
        Uses exact qualified endpoint or literal address evidence and retains incomplete coverage.
        .PARAMETER Context
        One owning manager context.
        .PARAMETER State
        Run-local shared coverage state.
        .OUTPUTS
        [Void] Result of the documented operation.
        .EXAMPLE
        Add-VcfUpgradePrecheckSnapshotManagerInventory -Context $context
    #>
    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject] $Context,
        [Parameter(Mandatory = $true)] [PSObject] $State
    )
    if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) { throw [InvalidOperationException]::new('Snapshot inventory requires one owning manager connection.') }
    $server=@($Context.SddcManagerConnection)
    $sources=@(
        @{Type='SDDC Manager';Page=(Invoke-VcfGetSddcManagers -Server $server -ErrorAction Stop)},
        @{Type='vCenter';Page=(Invoke-VcfGetVcenters -Server $server -ErrorAction Stop)},
        @{Type='Domain';Page=(Invoke-VcfGetDomains -Server $server -ErrorAction Stop)}
    )
    foreach($source in $sources) {
        $page=$source.Page
        if ($null -eq $page.Elements -or @($page.Elements).Count -eq 0 -or ($null -ne $page.PageMetadata.TotalElements -and $page.PageMetadata.TotalElements -ne @($page.Elements).Count) -or $page.PageMetadata.TotalPages -gt 1) { throw [FormatException]::new('Snapshot manager inventory is empty or incomplete.') }
    }
    $managers=@($sources[0].Page.Elements | Where-Object { $_.Fqdn.TrimEnd('.') -ieq $Context.SddcManagerFqdn.TrimEnd('.') })
    if ($managers.Count -ne 1) { throw [FormatException]::new('The owning manager snapshot identity is missing or ambiguous.') }
    foreach($source in $sources[0..1]) {
        $items=@($source.Page.Elements)
        if ($source.Type -eq 'SDDC Manager') { $items=$managers }
        foreach($item in $items) { Add-VcfUpgradePrecheckSnapshotEndpoint -State $State -Key "$($source.Type)/$($item.Fqdn)" -Type $source.Type -Address @($item.Fqdn,$item.IpAddress) }
    }
    $clusters=@($sources[2].Page.Elements | ForEach-Object { $_.NsxtCluster.VipFqdn } | Select-Object -Unique)
    foreach($cluster in $clusters) {
        try {
            if ([String]::IsNullOrWhiteSpace($cluster)) { throw [FormatException]::new('Domain NSX identity is missing.') }
            $nodes=@(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $cluster -ErrorAction Stop | Where-Object NodeType -EQ 'Manager')
            if ($nodes.Count -eq 0) { throw [FormatException]::new('NSX Manager node inventory is empty.') }
            foreach($node in $nodes) {
                if ([String]::IsNullOrWhiteSpace($node.Id)) { throw [FormatException]::new('NSX Manager node identity is missing.') }
                Add-VcfUpgradePrecheckSnapshotEndpoint -State $State -Key "NSX/$cluster/$($node.Id)" -Type 'NSX Manager' -Address @($node.Fqdn,$node.IpAddress,$node.ApiListenIpAddress,$node.ApplianceConnectionIpAddress)
            }
        } catch { $State.Problems.Add('Complete domain NSX Manager identity could not be collected.') }
    }
}
function Initialize-VcfUpgradePrecheckSnapshotManagerIdentity {
    <#
        .SYNOPSIS
        Collects every owning manager identity before any snapshot VM scan begins.
        .DESCRIPTION
        Establishes cross-manager management hosting dependencies once per run. Failed identity
        collection remains a coverage error while other managers and snapshot findings continue.
        .PARAMETER State
        Shared run-local identity state.
        .PARAMETER Manager
        Saved owning manager identities and session-only credentials.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for this run.
        .OUTPUTS
        [Void] Updates the shared state in place.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckSnapshotManagerIdentity -State $state -Manager $managers
    #>
    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Object[]]$Manager,
        [Parameter(Mandatory = $true)] [PSObject]$State
    )
    foreach($identity in $Manager) {
        $context=New-VcfUpgradePrecheckContext
        $context.Mode='VCF9'
        $context.AllowInsecureTls=$AllowInsecureTls.IsPresent
        try {
            Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $identity.Fqdn -User $identity.Username -Password $identity.Password -IgnoreInvalidCertificate:$AllowInsecureTls
            Add-VcfUpgradePrecheckSnapshotManagerInventory -Context $context -State $State
            $null=$State.PreparedManagers.Add($identity.Fqdn)
        } catch { $State.Problems.Add('An owning manager identity inventory could not be prepared for snapshot coverage.') }
        finally { Disconnect-VcfUpgradePrecheckAll -Context $context }
    }
}
function Get-VcfUpgradePrecheckSnapshotVmType {
    <#
        .SYNOPSIS
        Matches exact guest identities and records unique VM ownership across vCenters.
        .DESCRIPTION
        Uses exact qualified endpoint or literal address evidence and retains incomplete coverage.
        .PARAMETER State
        Run-local coverage state.
        .PARAMETER VM
        Inventory belonging to this vCenter.
        .PARAMETER Server
        Owning vCenter address.
        .OUTPUTS
        [Hashtable] Result of the documented operation.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotVmType -State $state
    #>
    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [String] $Server,
        [Parameter(Mandatory = $true)] [PSObject] $State,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]] $VM
    )
    $types=@{}
    foreach($item in $VM) {
        if ([String]::IsNullOrWhiteSpace($item.Id)) { $State.Problems.Add('VM inventory contains a missing stable identity.');continue }
        $guest=$item.ExtensionData.Guest
        $addresses=@($guest.HostName,$guest.IpAddress,$item.ExtensionData.Summary.Guest.HostName,$item.ExtensionData.Summary.Guest.IpAddress)+@($guest.Net | ForEach-Object { $_.IpAddress })
        $normalized=@(foreach($address in $addresses) {
            if ([String]::IsNullOrWhiteSpace([String]$address)) { continue }
            $ip=$null
            if ([Net.IPAddress]::TryParse([String]$address,[Ref]$ip)) { $ip.ToString() }
            else { ([String]$address).TrimEnd('.').ToLowerInvariant() }
        })
        $matched = @(foreach ($endpoint in $State.Endpoints.Values) {
            if (@($endpoint.Addresses | Where-Object { $_ -in $normalized }).Count -eq 0) { continue }
            if ($endpoint.VCenterFqdn -and $endpoint.VCenterFqdn.TrimEnd('.') -ine $Server.TrimEnd('.')) {
                $null = $endpoint.ExcludedVcenters.Add($Server)
                continue
            }
            $endpoint
        })
        if ($matched.Count -eq 0) { continue }
        if ($types.ContainsKey($item.Id)) { $State.Problems.Add('VM inventory contains duplicate stable identities.');continue }
        $types[$item.Id]=(@($matched.Type | Select-Object -Unique) -join ' / ')
        foreach($endpoint in $matched) { $null=$endpoint.Matches.Add("$Server|$($item.Id)");$endpoint.VmNames["$Server|$($item.Id)"]=[String]$item.Name }
    }
    return $types
}
function Get-VcfUpgradePrecheckSnapshotUnmatchedDetail {
    <#
        .SYNOPSIS
        Explains an unmatched appliance using collected Fleet and vCenter evidence.
        .DESCRIPTION
        Distinguishes completed hosting inventory from unverified scope and identifies exact
        guest identity candidates excluded by Fleet hosting metadata. Failed deployments remain warnings.
        .PARAMETER Endpoint
        Registered appliance identity with optional Fleet evidence.
        .PARAMETER State
        Run-local coverage state with successfully scanned vCenters.
        .OUTPUTS
        [String] Diagnostic detail for an unmatched endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotUnmatchedDetail -Endpoint $endpoint -State $state
        .NOTES
        Deployment failures suggest stale or incomplete inventory; they do not prove VM absence.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [PSObject]$State
    )

    $parts = [Collections.Generic.List[String]]::new()
    $parts.Add('API-discovered appliance has no matching VM in the scanned vCenters. Snapshot state is unverified; no snapshot threshold breach has been established.')
    $fleet = $Endpoint.FleetEvidence
    if ($null -ne $fleet) {
        $labels = [Ordered]@{ EnvironmentId = 'environment ID'; ComponentId = 'component ID'; NodeId = 'node ID'; DeploymentState = 'deployment state'; EnvironmentState = 'environment state' }
        foreach ($field in $labels.Keys) {
            $value = [String]$fleet.$field
            if ([String]::IsNullOrWhiteSpace($value)) { $value = 'Not reported' }
            $parts.Add("Fleet $($labels[$field]): $value.")
        }
        if ($fleet.DeploymentState -match 'FAIL|ERROR' -or $fleet.EnvironmentState -match 'FAIL|ERROR') {
            $parts.Add('Possible stale or incomplete deployment; a failed deployment can still leave a real VM.')
        }
    }
    if ($Endpoint.VCenterFqdn) {
        $parts.Add("Declared hosting vCenter: $($Endpoint.VCenterFqdn).")
        if ($null -ne $State.ScannedVcenters -and $State.ScannedVcenters.Contains($Endpoint.VCenterFqdn.TrimEnd('.'))) {
            $parts.Add('Hosting vCenter inventory scan completed.')
        } else {
            $parts.Add('Hosting vCenter inventory scan did not complete or was outside the selected scope.')
        }
    } elseif ($null -ne $fleet -and -not [String]::IsNullOrWhiteSpace($fleet.HostingVcenter)) {
        $parts.Add("Declared hosting vCenter: $($fleet.HostingVcenter); no qualified hosting scope could be applied.")
    } else {
        $parts.Add('Hosting vCenter not reported; no hosting restriction applied.')
    }
    if ($Endpoint.ExcludedVcenters.Count -gt 0) {
        $excluded = @($Endpoint.ExcludedVcenters | Sort-Object) -join ', '
        $parts.Add("Exact guest identity candidates were excluded by the declared hosting vCenter restriction in: $excluded.")
    }
    return $parts -join ' '
}
function Get-VcfUpgradePrecheckSnapshotCoverageResult {
    <#
        .SYNOPSIS
        Reports management identity gaps without discarding verified snapshot findings.
        .DESCRIPTION
        Unmatched API-discovered endpoints warn because their snapshot state is unverified.
        Ambiguous ownership and inventory collection failures retain failure precedence.
        .PARAMETER State
        Shared identity state after every selected manager has run.
        .OUTPUTS
        [PSCustomObject] Result of the documented operation.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotCoverageResult -State $state
        .NOTES
        Snapshot thresholds are evaluated separately for verified VM owners.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject] $State
    )

    $rows=@(foreach($key in @($State.Endpoints.Keys | Sort-Object)) {
        $endpoint=$State.Endpoints[$key]
        if ($endpoint.Matches.Count -eq 0) {
            [PSCustomObject]@{
                Type = $endpoint.Type
                Endpoint = $endpoint.Addresses -join ', '
                Matches = 0
                Status = 'Warning'
                Detail = Get-VcfUpgradePrecheckSnapshotUnmatchedDetail -Endpoint $endpoint -State $State
            }
        } elseif ($endpoint.Matches.Count -gt 1) {
            [PSCustomObject]@{Type=$endpoint.Type;Endpoint=$endpoint.Addresses -join ', ';Matches=$endpoint.Matches.Count;Status='Fail';Detail='Several owning VMs match this appliance across the scanned vCenters.'}
        }
    })
    $domainTypes=@('SDDC Manager','vCenter','NSX Manager')
    $resolvedRows=@(foreach($key in @($State.Endpoints.Keys | Sort-Object)) {
        $endpoint=$State.Endpoints[$key]
        if ($endpoint.Matches.Count -ne 1 -or $endpoint.Type -cin $domainTypes) { continue }
        $incomplete = $false
        if ($State.IncompleteVcenters) {
            $incomplete = -not $endpoint.VCenterFqdn -or $State.IncompleteVcenters.Contains($endpoint.VCenterFqdn.TrimEnd('.'))
        }
        $observed = $endpoint.VmNames[@($endpoint.Matches)[0]]
        $row = [PSCustomObject]@{ Type = $endpoint.Type; Endpoint = $endpoint.Addresses -join ', '; Matches = 1; Status = 'Pass'; Detail = "Owning VM: $observed" }
        if ($incomplete) {
            $row.Status = 'Warning'
            $row.Detail = "Observed VM $observed. Incomplete inventory prevented verification of unique appliance ownership."
        }
        $row
    })
    $owners=@{}
    foreach($endpoint in $State.Endpoints.Values) {
        foreach($match in $endpoint.Matches) {
            if (-not $owners.ContainsKey($match)) { $owners[$match]=0 }
            $owners[$match]++
        }
    }
    $rows+=@(foreach($owner in $owners.Keys) {
        if ($owners[$owner] -gt 1) { [PSCustomObject]@{Type='Identity coverage';Endpoint=$owner;Matches=$owners[$owner];Status='Fail';Detail='Several appliance identities resolve to the same VM.'} }
    })
    $rows+=@(foreach($problem in @($State.Problems | Select-Object -Unique)) { [PSCustomObject]@{Type='Identity coverage';Endpoint='';Matches=0;Status='Fail';Detail=$problem} })
    $status='Pass'
    if (@($rows | Where-Object Status -EQ 'Fail').Count -gt 0 -or $State.Endpoints.Count -eq 0) { $status='Fail' }
    elseif ($rows.Count -gt 0) { $status='Warning' }
    return New-VcfUpgradePrecheckResult -CheckId 'vcenter_snapshot_size' -Area vCenter -Status $status -Blocking:$false `
        -Component 'Fleet Appliances' -Rows @($rows + $resolvedRows) `
        -Detail "Assessed snapshot identity coverage for $($State.Endpoints.Count) appliance endpoint(s); $($rows.Count) unresolved finding(s). Snapshot thresholds are evaluated in the per-vCenter results." `
        -ValidationCriteria 'API-discovered appliance identities should resolve to one owning VM across the scanned vCenters. An unmatched endpoint warns; ambiguous ownership or incomplete inventory collection fails. This result does not evaluate snapshot thresholds.' `
        -Remediation 'Review the API-discovered appliance inventory, hosting vCenter scope, and VM guest FQDN/IP evidence for unresolved endpoints. Resolve collection or ownership conflicts and rerun. Snapshot state remains unverified for unmatched appliances; use the per-vCenter findings for snapshot remediation.'
}
function Add-VcfUpgradePrecheckSnapshotIdentityClaim {
    <#
        .SYNOPSIS
        Registers an appliance type for an address or short hostname.
        .DESCRIPTION
        A second appliance claim marks the key ambiguous, even when both appliances have the same type.
        .PARAMETER Lookup
        Address or short-name table for one management inventory.
        .PARAMETER Key
        Address or short hostname reported for one appliance.
        .PARAMETER Type
        Management appliance type.
        .EXAMPLE
        Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $addresses -Key '192.0.2.10' -Type 'vCenter'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [Hashtable]$Lookup,
        [Parameter(Mandatory)] [String]$Key,
        [Parameter(Mandatory)] [String]$Type
    )

    if ($Lookup.ContainsKey($Key)) { $Lookup[$Key] = $null }
    else { $Lookup[$Key] = $Type }
}
function Add-VcfUpgradePrecheckNsxManagerNodeToLookup {

    <#
        .SYNOPSIS
        Adds the NSX Manager cluster nodes to the management-appliance lookups.

        .DESCRIPTION
        Resolves the NSX Manager cluster VIP (Context.NsxManagerFqdn in vSphere Mode, otherwise
        the management domain's VIP from SDDC Manager) and registers each Manager node's IP
        address and short hostname as 'NSX Manager' via Get-VcfUpgradePrecheckNsxNode. Edge nodes are not
        registered. A failure to read the nodes is logged as a WARNING and leaves the lookups
        unchanged so the remaining appliances are still checked.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER IpTypes
        Hashtable mapping an IP address to the appliance type label; updated in place.

        .PARAMETER HostnameTypes
        Hashtable mapping a short hostname to the appliance type label; updated in place.

        .EXAMPLE
        Add-VcfUpgradePrecheckNsxManagerNodeToLookup -Context $Context -IpTypes $ipTypes -HostnameTypes $hostnameTypes
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$HostnameTypes,
        [Parameter(Mandatory = $true)] [Hashtable]$IpTypes
    )

    if ($Context.Mode -eq 'vSphere' -and [String]::IsNullOrWhiteSpace($Context.NsxManagerFqdn)) {
        return
    }

    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
        $managerNodes = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $nsxFqdn -ErrorAction Stop |
            Where-Object { $_.NodeType -eq 'Manager' })
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read NSX Manager nodes; their snapshots will not be checked: $($_.Exception.Message)"
        return
    }

    foreach ($node in $managerNodes) {
        if (-not [String]::IsNullOrWhiteSpace($node.IpAddress)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $IpTypes -Key $node.IpAddress -Type 'NSX Manager'
        }
        $labels = @($node.Fqdn, $node.Name) | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { ($_.Trim() -split '\.')[0] } | Where-Object { $_ } | Sort-Object -Unique
        foreach ($name in $labels) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $HostnameTypes -Key $name -Type 'NSX Manager'
        }
    }
}
function Get-VcfUpgradePrecheckManagementApplianceLookup {

    <#
        .SYNOPSIS
        Builds the IP and short-hostname lookups that identify management-appliance VMs.

        .DESCRIPTION
        In vSphere Mode the management appliances are the directly connected vCenters, taken
        from Context.AllVCenterFqdns (hostname plus DNS-resolved IPv4 address). Otherwise the
        lookups cover SDDC Manager and vCenter appliances reported by SDDC Manager, plus Aria
        Suite Lifecycle Manager when it is registered. NSX Manager cluster nodes are added in
        both modes when the NSX Manager can be reached (Add-VcfUpgradePrecheckNsxManagerNodeToLookup).

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .OUTPUTS
        [PSCustomObject] with IpTypes and HostnameTypes hashtables mapping an IP address or short
        hostname to the appliance type label. A null value records conflicting claims.

        .EXAMPLE
        $lookup = Get-VcfUpgradePrecheckManagementApplianceLookup -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $ipTypes = @{}
    $hostnameTypes = @{}

    Add-VcfUpgradePrecheckNsxManagerNodeToLookup -Context $Context -IpTypes $ipTypes -HostnameTypes $hostnameTypes

    if ($Context.Mode -eq 'vSphere') {
        foreach ($vcenterFqdn in @($Context.AllVCenterFqdns | Where-Object { $_ } | Sort-Object -Unique)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $hostnameTypes -Key ($vcenterFqdn -split '\.')[0] -Type 'vCenter'
            try {
                foreach ($ip in @(Get-VcfApplianceHostAddress -Fqdn $vcenterFqdn | Sort-Object -Unique)) {
                    Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $ipTypes -Key $ip -Type 'vCenter'
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not resolve vCenter FQDN '$vcenterFqdn' to an IP address: $($_.Exception.Message)"
            }
        }
        return [PSCustomObject]@{ IpTypes = $ipTypes; HostnameTypes = $hostnameTypes }
    }

    $managerPage = Invoke-VcfGetSddcManagers -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $managerPage
    foreach ($sddcManager in $managerPage.Elements) {
        if (-not $sddcManager.Fqdn -and -not $sddcManager.IpAddress) {
            throw [IO.InvalidDataException]::new('Snapshot inventory contains an SDDC Manager without an appliance identity.')
        }
        if (-not [String]::IsNullOrWhiteSpace($sddcManager.IpAddress)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $ipTypes -Key $sddcManager.IpAddress -Type 'SDDC Manager'
        }
        if (-not [String]::IsNullOrWhiteSpace($sddcManager.Fqdn)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $hostnameTypes -Key ($sddcManager.Fqdn -split '\.')[0] -Type 'SDDC Manager'
        }
    }
    $vcenterPage = Invoke-VcfGetVcenters -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $vcenterPage
    foreach ($vcenter in $vcenterPage.Elements) {
        if (-not $vcenter.Fqdn -and -not $vcenter.IpAddress) {
            throw [IO.InvalidDataException]::new('Snapshot inventory contains a vCenter without an appliance identity.')
        }
        if (-not [String]::IsNullOrWhiteSpace($vcenter.IpAddress)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $ipTypes -Key $vcenter.IpAddress -Type 'vCenter'
        }
        if (-not [String]::IsNullOrWhiteSpace($vcenter.Fqdn)) {
            Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $hostnameTypes -Key ($vcenter.Fqdn -split '\.')[0] -Type 'vCenter'
        }
    }

    $vrslcmConnection = Get-VcfUpgradePrecheckVrslcmConnection -Context $Context
    if ($vrslcmConnection -and -not [String]::IsNullOrWhiteSpace($vrslcmConnection.Fqdn)) {
        try {
            foreach ($ip in @(Get-VcfApplianceHostAddress -Fqdn $vrslcmConnection.Fqdn | Sort-Object -Unique)) {
                Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $ipTypes -Key $ip -Type 'VRSLCM'
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not resolve VRSLCM FQDN '$($vrslcmConnection.Fqdn)' to an IP address: $($_.Exception.Message)"
        }
        Add-VcfUpgradePrecheckSnapshotIdentityClaim -Lookup $hostnameTypes -Key ($vrslcmConnection.Fqdn -split '\.')[0] -Type 'VRSLCM'
    }

    return [PSCustomObject]@{ IpTypes = $ipTypes; HostnameTypes = $hostnameTypes }
}
function Get-VcfUpgradePrecheckAriaVmTypesForVCenter {

    <#
        .SYNOPSIS
        Maps configured Aria VM names hosted by one vCenter to their product types.

        .DESCRIPTION
        Uses the VM names and hosting vCenter declared on Aria integration endpoints.
        Each VM name is kept separately so clustered appliances produce separate rows.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VCenterFqdn
        The vCenter whose VM inventory is being checked.

        .OUTPUTS
        [Hashtable] mapping VM names to Aria product labels.

        .EXAMPLE
        $types = Get-VcfUpgradePrecheckAriaVmTypesForVCenter -Context $Context -VCenterFqdn 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn
    )

    $vmTypes = @{}
    $endpointGroups = @(
        @{ Endpoints = $Context.AriaOpsEndpoints; Type = 'Aria Operations' },
        @{ Endpoints = $Context.AriaAutomationEndpoints; Type = 'Aria Automation' },
        @{ Endpoints = $Context.AriaOpsForLogsEndpoints; Type = 'Aria Operations for Logs' },
        @{ Endpoints = $Context.AriaOpsForNetworksEndpoints; Type = 'Aria Operations for Networks' }
    )

    foreach ($group in $endpointGroups) {
        foreach ($endpoint in @($group.Endpoints)) {
            if (-not $endpoint) { continue }
            foreach ($inventory in Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $endpoint) {
                if ($inventory.VCenterFqdn -ne $VCenterFqdn) { continue }
                foreach ($vmName in $inventory.VmNames) {
                    if ([String]::IsNullOrWhiteSpace($vmName)) { continue }
                    if (-not $vmTypes.ContainsKey($vmName)) { $vmTypes[$vmName] = $group.Type }
                    elseif ($vmTypes[$vmName] -ne $group.Type) { $vmTypes[$vmName] = $null }
                }
            }
        }
    }

    return $vmTypes
}
function Get-VcfUpgradePrecheckSnapshotVmResult {

    <#
        .SYNOPSIS
        Evaluates the snapshot size, count, and age for one management VM.

        .DESCRIPTION
        Returns the VM's report row and its highest verified threshold status.
        Missing or invalid size/time evidence reports Fail unless a critical limit is proven.
        Displays ages through 72 hours in hours and older ages in days.

        .PARAMETER VM
        VM from the current vCenter inventory.

        .PARAMETER Type
        Management appliance type label.

        .PARAMETER Snapshots
        Snapshots belonging to the VM.

        .PARAMETER Thresholds
        Warning and critical thresholds for size, count, and age.

        .PARAMETER CheckedAt
        Time used to calculate snapshot age.

        .OUTPUTS
        [PSCustomObject] with Status and Row properties.

        .EXAMPLE
        $result = Get-VcfUpgradePrecheckSnapshotVmResult -VM $vm -Type 'vCenter' -Snapshots @() -Thresholds $thresholds -CheckedAt (Get-Date)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$CheckedAt,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Snapshots,
        [Parameter(Mandatory = $true)] [Hashtable]$Thresholds,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Type,
        [Parameter(Mandatory = $true)] [PSObject]$VM
    )

    $count = $Snapshots.Count
    $totalGb = 'N/A'
    $oldestAge = 'N/A'
    $maxSizeGb = 0
    $maxAgeHours = 0
    $unknown = $false
    $sizes = [System.Collections.Generic.List[Double]]::new()
    $dates = [System.Collections.Generic.List[DateTime]]::new()
    $numericStyle = [Globalization.NumberStyles]::Float
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $now = $CheckedAt.ToUniversalTime()
    foreach ($snapshot in $Snapshots) {
        $size = [Double]0
        if ($snapshot.SizeGB -isnot [Bool] -and [Double]::TryParse([String]$snapshot.SizeGB, $numericStyle, $culture, [Ref]$size) -and
            [Double]::IsFinite($size) -and $size -ge 0) { $sizes.Add($size) }
        else { $unknown = $true }
        $created = [DateTime]::MinValue
        $parsed = [DateTimeOffset]::MinValue
        if ($snapshot.Created -is [DateTime]) { $created = $snapshot.Created.ToUniversalTime() }
        elseif ([DateTimeOffset]::TryParse([String]$snapshot.Created, $culture, [Globalization.DateTimeStyles]::AssumeUniversal, [Ref]$parsed)) {
            $created = $parsed.UtcDateTime
        }
        if ($created -eq [DateTime]::MinValue -or $created -gt $now) { $unknown = $true }
        else { $dates.Add($created) }
    }
    if ($sizes.Count -gt 0) {
        $maxSizeGb = ($sizes | Measure-Object -Maximum).Maximum
        $totalGb = [Math]::Round(($sizes | Measure-Object -Sum).Sum, 1)
    }
    if ($dates.Count -gt 0) {
        $oldestCreated = ($dates | Measure-Object -Minimum).Minimum
        $age = $now - $oldestCreated
        $maxAgeHours = $age.TotalHours
        $oldestAge = if ($maxAgeHours -gt 72) {
            "$($age.TotalDays.ToString('0.#', $culture)) days"
        } else {
            $hoursText = $maxAgeHours.ToString('0.#', $culture)
            $unit = if ($hoursText -eq '1') { 'hour' } else { 'hours' }
            "$hoursText $unit"
        }
    }

    $status = 'Pass'
    if ($unknown -or $maxSizeGb -gt $Thresholds.SizeCriticalGb -or $count -ge $Thresholds.CountCritical -or $maxAgeHours -ge $Thresholds.AgeCriticalHours) {
        $status = 'Fail'
    } elseif ($maxSizeGb -gt $Thresholds.SizeWarningGb -or $count -ge $Thresholds.CountWarning -or $maxAgeHours -ge $Thresholds.AgeWarningHours) {
        $status = 'Warning'
    }

    $row = [PSCustomObject]@{
        Type = $Type
        VM = [String]$VM.Name
        Snapshots = $count
        'Total (GB)' = $totalGb
        'Age (Oldest)' = $oldestAge
        Status = $status
        Detail = if ($unknown) { 'Snapshot size or creation-time evidence is incomplete or invalid; displayed values cover verified samples only.' } else { '' }
    }
    return [PSCustomObject]@{ Status = $status; Row = $row }
}
function New-VcfUpgradePrecheckSnapshotOwnerIndex {

    <#
        .SYNOPSIS
        Groups snapshots by stable VM identity and detects unverifiable owners.
        .DESCRIPTION
        Preserves ordinal identity matching and source snapshot order. An owner absent from the
        full VM inventory remains incomplete coverage, including snapshots outside management VMs.
        Pipeline input avoids buffering the complete snapshot inventory.
        .PARAMETER KnownVmIds
        Optional complete identity set from paged discovery, avoiding retained full VM objects.
        .PARAMETER RetainVM
        Optional VM subset whose snapshots are retained. Ownership is verified for every snapshot.
        .PARAMETER VM
        Complete fresh VM inventory for the selected vCenter.
        .PARAMETER Snapshot
        Complete snapshot inventory used to verify ownership coverage.
        .OUTPUTS
        [PSCustomObject] Snapshot lists by VM ID and an incomplete-ownership flag.
        .EXAMPLE
        New-VcfUpgradePrecheckSnapshotOwnerIndex -VM $vms -Snapshot $snapshots
        .NOTES
        Retains original snapshot objects and does not cache changing snapshot or guest state.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [ValidateNotNull()] [System.Collections.Generic.HashSet[String]]$KnownVmIds,
        [Parameter()] [AllowEmptyCollection()] [ValidateNotNull()] [Object[]]$RetainVM,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] [AllowEmptyCollection()] [Object[]]$Snapshot,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VM
    )

    begin {
        $byVmId = [System.Collections.Generic.Dictionary[String, Object]]::new([StringComparer]::Ordinal)
        $hasUnmappedOwners = $false
        if (-not $PSBoundParameters.ContainsKey('KnownVmIds')) {
            $KnownVmIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
            foreach ($item in $VM) {
                if (-not [String]::IsNullOrWhiteSpace([String]$item.Id)) { $null = $KnownVmIds.Add([String]$item.Id) }
            }
        }
        $retainSubset = $PSBoundParameters.ContainsKey('RetainVM')
        $retainedVmIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($item in $RetainVM) {
            if (-not [String]::IsNullOrWhiteSpace([String]$item.Id)) { $null = $retainedVmIds.Add([String]$item.Id) }
        }
    }
    process {
        foreach ($item in $Snapshot) {
            $ownerId = [String]$item.VM.Id
            if ([String]::IsNullOrWhiteSpace($ownerId) -or -not $KnownVmIds.Contains($ownerId)) {
                $hasUnmappedOwners = $true
                continue
            }
            if ($retainSubset -and -not $retainedVmIds.Contains($ownerId)) { continue }
            if (-not $byVmId.ContainsKey($ownerId)) { $byVmId[$ownerId] = [System.Collections.Generic.List[Object]]::new() }
            $byVmId[$ownerId].Add($item)
        }
    }
    end {
        return [PSCustomObject]@{ ByVmId = $byVmId; HasUnmappedOwners = $hasUnmappedOwners }
    }
}
function Get-VcfUpgradePrecheckSnapshotVcenterOutcome {
    <#
        .SYNOPSIS
        Evaluates management VM snapshot evidence in one selected vCenter.
        .DESCRIPTION
        Uses exact qualified endpoint or literal address evidence and retains incomplete coverage.
        .PARAMETER Context
        Owning run context.
        .PARAMETER VCenterFqdn
        Selected vCenter.
        .PARAMETER Lookup
        Legacy appliance lookups.
        .PARAMETER IdentityState
        VCF 9 shared identity state.
        .PARAMETER Thresholds
        All six snapshot thresholds.
        .OUTPUTS
        [PSCustomObject] Result of the documented operation.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotVcenterOutcome -Context $context -VCenterFqdn $server -Thresholds $thresholds -Lookup $lookup -IdentityState $identityState
        .NOTES
        Paged identity discovery retains only appliances and stable IDs. Snapshot size reads target appliances only.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject] $Context,
        [Parameter()] [AllowNull()] [PSObject] $IdentityState,
        [Parameter()] [AllowNull()] [PSObject] $Lookup,
        [Parameter(Mandatory = $true)] [Hashtable] $Thresholds,
        [Parameter(Mandatory = $true)] [String] $VCenterFqdn
    )

    $inventory = Get-VcfUpgradePrecheckSnapshotManagementInventory -Context $Context -IdentityState $IdentityState -Lookup $Lookup -Server $VCenterFqdn
    $managementVms = @($inventory.VM)
    $managementVmTypes = $inventory.Types

    $inventoryIssue = ''
    if ($inventory.Coverage.PageError) {
        $inventoryIssue = "VM inventory was incomplete after a page request failed. $($inventory.Coverage.PageError)"
    } elseif ($inventory.Coverage.PartialRecords) {
        $inventoryIssue = "Could not verify management VM coverage because $($inventory.Coverage.PartialRecords) VM record(s) had unreadable identity properties."
    }
    if ($inventory.Coverage.UnverifiedNames) {
        $inventoryIssue = "$inventoryIssue Could not verify a unique inventory match for these management VM names: $($inventory.Coverage.UnverifiedNames -join ', ').".Trim()
    }
    if ($inventory.Coverage.UnverifiedAddresses) {
        $inventoryIssue = "$inventoryIssue Could not verify a unique appliance identity for these management IP addresses: $($inventory.Coverage.UnverifiedAddresses -join ', ').".Trim()
    }
    if ($managementVms.Count -eq 0) {
        if ($inventoryIssue) { return [PSCustomObject]@{ Status = 'Error'; Detail = $inventoryIssue; Rows = @() } }
        return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No management-appliance VMs were identified in this vCenter inventory - nothing to check.'; SkipReasonTag = 'no management appliance VMs'; Rows = @() }
    }

    $managementVmIds = @($managementVms.Id | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) })
    $ownerIndex = Get-VcfUpgradePrecheckVMSnapshotInventory -Server $VCenterFqdn -VMId $managementVmIds |
        New-VcfUpgradePrecheckSnapshotOwnerIndex -VM $managementVms -KnownVmIds $inventory.KnownVmIds -RetainVM $managementVms
    $unmappedOwners = $ownerIndex.HasUnmappedOwners
    $vcenterStatus = 'Pass'
    $checkedAt = Get-Date
    $rows = foreach ($vm in $managementVms) {
        $vmSnapshots = @()
        if (-not [String]::IsNullOrWhiteSpace([String]$vm.Id) -and $ownerIndex.ByVmId.ContainsKey([String]$vm.Id)) {
            $vmSnapshots = $ownerIndex.ByVmId[[String]$vm.Id].ToArray()
        }
        $vmResult = Get-VcfUpgradePrecheckSnapshotVmResult -VM $vm -Type $managementVmTypes[[String]$vm.Id] -Snapshots $vmSnapshots -Thresholds $Thresholds -CheckedAt $checkedAt
        if (($unmappedOwners -or [String]::IsNullOrWhiteSpace([String]$vm.Id)) -and $vmResult.Status -ne 'Fail') {
            $vmResult.Status = 'Fail'
            $vmResult.Row.Status = 'Fail'
            $vmResult.Row.Detail = 'Stable VM identity or snapshot owner identity is missing. Snapshot association could not be verified.'
        }
        if ($vmResult.Status -eq 'Fail') {
            $vcenterStatus = 'Fail'
        } elseif ($vmResult.Status -eq 'Warning') {
            if ($vcenterStatus -ne 'Fail') { $vcenterStatus = 'Warning' }
        }
        $vmResult.Row
    }

    $rows = @($rows | Sort-Object -Property Type, VM)
    if (-not ($rows | Where-Object -Property Detail | Select-Object -First 1)) {
        foreach ($row in $rows) { $row.PSObject.Properties.Remove('Detail') }
    }

    $detail = "Checked $($managementVms.Count) management-appliance VM(s). Warning/critical limits: largest snapshot >$($Thresholds.SizeWarningGb)/>$($Thresholds.SizeCriticalGb) GB; count at least $($Thresholds.CountWarning)/$($Thresholds.CountCritical); oldest age at least $($Thresholds.AgeWarningHours)/$($Thresholds.AgeCriticalHours) hours."

    if ($inventoryIssue) {
        $detail = "$detail $inventoryIssue Findings for identified VMs are shown."
        if ($vcenterStatus -ne 'Fail' -or $inventory.Coverage.PageError) { $vcenterStatus = 'Error' }
    }
    return [PSCustomObject]@{ Status = $vcenterStatus; Detail = $detail; Rows = @($rows) }
}
function Test-VcfVcenterSnapshotSize {

    <#
        .SYNOPSIS
        Flags large or stale snapshots on VCF management-appliance VMs.

        .DESCRIPTION
        Pages through minimal VM identity properties across every vCenter in the run.
        Reads snapshot sizes only for identified management appliances.

        Identifies core management-appliance VMs (SDDC Manager, vCenter, NSX Manager nodes, and VRSLCM)
        by matching VM guest IP addresses and hostnames against infrastructure component endpoints
        (Get-VcfUpgradePrecheckManagementApplianceLookup). Configured Aria VMs are matched by name in their
        hosting vCenter. In vSphere Mode the connected vCenters and, when supplied, the NSX Manager nodes are matched.

        VCF 9 uses bound manager inventories and shared Operations/Fleet/Automation identity
        coverage. Exact guest FQDNs and literal IPs establish ownership; short names do not.
        Coverage errors remain visible alongside verified per-vCenter snapshot findings.

        Evaluates the largest snapshot, snapshot count, and oldest snapshot age for each VM.
        Any critical threshold causes Fail; otherwise any warning threshold causes Warning.
        Size uses greater-than thresholds; count and age use at-least thresholds.
        Snapshots join by exact VM ID within the selected vCenter. Missing ownership, size,
        or creation-time evidence reports Fail; proven critical thresholds retain Fail.

        Populates a structured Rows table with size, count, oldest age, and status per VM.
        Delegates per-vCenter execution and outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER IdentityState
        Shared VCF 9 management identity coverage from the environment runner.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER SizeWarningGb
        Warning threshold for the largest snapshot size in GB (default 5).

        .PARAMETER SizeCriticalGb
        Critical threshold for the largest snapshot size in GB (default 50).

        .PARAMETER CountWarning
        Warning threshold for snapshot count per VM (default 3).

        .PARAMETER CountCritical
        Critical threshold for snapshot count per VM (default 10).

        .PARAMETER AgeWarningHours
        Warning threshold for oldest snapshot age in hours (default 72).

        .PARAMETER AgeCriticalHours
        Critical threshold for oldest snapshot age in hours (default 168).

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$AgeCriticalHours = 168,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$AgeWarningHours = 72,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$CountCritical = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$CountWarning = 3,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [AllowNull()] [PSObject]$IdentityState = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SizeCriticalGb = 50,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SizeWarningGb = 5
    )

    if ($SizeWarningGb -ge $SizeCriticalGb -or $CountWarning -ge $CountCritical -or $AgeWarningHours -ge $AgeCriticalHours) {
        throw [System.ArgumentException]::new('Each snapshot warning threshold must be lower than its critical threshold.')
    }

    $snapshotThresholds = @{
        SizeWarningGb = $SizeWarningGb; SizeCriticalGb = $SizeCriticalGb
        CountWarning = $CountWarning; CountCritical = $CountCritical
        AgeWarningHours = $AgeWarningHours; AgeCriticalHours = $AgeCriticalHours
    }

    $startedAt = Get-Date
    $checkId = 'vcenter_snapshot_size'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode

    try {
        $managementLookup=$null
        $ownState=$false
        if ($Context.Mode -eq 'VCF9') {
            if ($null -eq $IdentityState) { $IdentityState=New-VcfUpgradePrecheckSnapshotIdentityState;$ownState=$true }
            try { if (-not $IdentityState.PreparedManagers.Contains($Context.SddcManagerFqdn)) { Add-VcfUpgradePrecheckSnapshotManagerInventory -Context $Context -State $IdentityState } }
            catch { $IdentityState.Problems.Add('Complete owning-manager appliance inventory could not be collected.') }
        } else { $managementLookup = Get-VcfUpgradePrecheckManagementApplianceLookup -Context $Context }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -Remediation $remediation `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $results=@(Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_snapshot_size' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckSnapshotVcenterOutcome -Context $Context -VCenterFqdn $VCenterFqdn -Lookup $managementLookup -IdentityState $IdentityState -Thresholds $snapshotThresholds
    })
    if ($ownState) { $results+=@(Get-VcfUpgradePrecheckSnapshotCoverageResult -State $IdentityState) }
    return $results
}
