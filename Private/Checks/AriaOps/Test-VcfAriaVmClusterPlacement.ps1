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
#region AriaVmClusterPlacement
function Get-VcfUpgradePrecheckAriaPlacementTarget {

    <#
        .SYNOPSIS
        Gets configured Aria VM names and their inventory endpoints.
        .DESCRIPTION
        Reads only the four specified appliance tiers from configured integration endpoints.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .OUTPUTS
        [Object[]] with Component, VmName, and VCenterFqdn properties.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaPlacementTarget -Context $context
        .NOTES
        Collector, cloud proxy, and log forwarder tiers are outside this check.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $groups = @(
        @{ Endpoints = $Context.AriaOpsForNetworksEndpoints; Property = 'VmNamesPlatformAppliances'; Component = 'Aria Operations for Networks' },
        @{ Endpoints = $Context.AriaOpsForLogsEndpoints; Property = 'VmNamesPrimaryWorkerNodes'; Component = 'Aria Operations for Logs' },
        @{ Endpoints = $Context.AriaAutomationEndpoints; Property = 'VmNamesApplicationNodes'; Component = 'Aria Automation' },
        @{ Endpoints = $Context.AriaOpsEndpoints; Property = 'VmNamesClusterNodes'; Component = 'Aria Operations' }
    )
    $targets = [System.Collections.Generic.List[Object]]::new()
    foreach ($group in $groups) {
        foreach ($endpoint in @($group.Endpoints)) {
            if (-not $endpoint) { continue }
            if ($endpoint.PSObject.Properties.Name -notcontains $group.Property) { continue }
            $names = @($endpoint.PSObject.Properties[$group.Property].Value)
            foreach ($entry in $names) {
                foreach ($name in @([String]$entry -split ',')) {
                    $vmName = $name.Trim()
                    if ($vmName) {
                        $targets.Add([PSCustomObject]@{ Component = $group.Component; VmName = $vmName; VCenterFqdn = ([String]$endpoint.VCenterFqdn).Trim().TrimEnd('.') })
                    }
                }
            }
        }
    }
    return @($targets | Sort-Object -Property Component, VmName, VCenterFqdn -Unique)
}
function Get-VcfUpgradePrecheckAriaPlacementInventory {

    <#
        .SYNOPSIS
        Reads VM placement inventory for one vCenter.
        .DESCRIPTION
        Streams VM host references and retains matching candidates before reading host parents and
        cluster names. A failed read is recorded so the caller can assess other vCenters.
        .PARAMETER Context
        The VcfUpgradePrecheck context.
        .PARAMETER ManagementVmName
        Management vCenter FQDN, when this inventory also supplies the reference VM.
        .PARAMETER Server
        The vCenter to query.
        .PARAMETER VmName
        Exact names of Aria appliance VMs to retain.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaPlacementInventory -Context $context -Server 'vc.example.com' -VmName 'aria01'
        .OUTPUTS
        [PSCustomObject] Inventory and lookup tables, or an inventory error.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$ManagementVmName = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [String[]]$VmName
    )

    $names = [Collections.Generic.HashSet[String]]::new($VmName, [StringComparer]::OrdinalIgnoreCase)
    if ($ManagementVmName) {
        $null = $names.Add($ManagementVmName)
        $null = $names.Add(($ManagementVmName -split '\.')[0])
    }
    try {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Server -ErrorAction Stop
        $vms = [Collections.Generic.List[Object]]::new()
        $coverage = @{ Name = $false; ManagementGuestName = $false }
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -IncludeRuntimeHost -Coverage $coverage | ForEach-Object {
            if ('name' -in $_.MissingPaths) { $coverage.Name = $true }
            if ('guest.hostName' -in $_.MissingPaths) { $coverage.ManagementGuestName = $true }
            if ($names.Contains($_.Name) -or ($ManagementVmName -and $_.Guest.HostName -ieq $ManagementVmName)) {
                $candidate = $_
                $vms.Add($candidate)
            }
        }
        $hosts = @{}
        foreach ($vmHost in @(Get-View -Server $Server -ViewType HostSystem -Property Parent -ErrorAction Stop)) {
            $hosts[$vmHost.MoRef.Value] = $vmHost.Parent
        }
        $clusters = @{}
        foreach ($cluster in @(Get-View -Server $Server -ViewType ClusterComputeResource -Property Name -ErrorAction Stop)) {
            $clusters[$cluster.MoRef.Value] = $cluster.Name
        }
        $inventoryError = if ($coverage.PageError) { "VM inventory in $Server was incomplete after a page request failed. $($coverage.PageError)" } else { '' }
        return [PSCustomObject]@{ VMs = $vms.ToArray(); Hosts = $hosts; Clusters = $clusters; Coverage = $coverage; Error = $inventoryError }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read Aria VM placement inventory from $($Server): $($_.Exception.Message)"
        return [PSCustomObject]@{ VMs = @(); Error = "Could not read inventory from $Server. Verify the connection and inventory permissions." }
    }
}
function Get-VcfUpgradePrecheckAriaVmPlacementEvidence {

    <#
        .SYNOPSIS
        Resolves an exact VM name across the management and configured hosting vCenters.
        .DESCRIPTION
        Requires one match across the readable inventory scope. Retains an observed vCenter
        and cluster when another inventory is unavailable, with an error for incomplete evidence.
        .PARAMETER Inventory
        Inventory keyed by vCenter FQDN.
        .PARAMETER ManagementVCenter
        Accepts the vCenter VM short name or exact guest FQDN in its own inventory.
        .PARAMETER Server
        vCenters to search for this VM.
        .PARAMETER VmName
        Exact inventory name.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaVmPlacementEvidence -Inventory $inventory -Server 'vc.example.com' -VmName 'aria01'
        .OUTPUTS
        [PSCustomObject] The observed vCenter and cluster, with any evidence error.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Inventory,
        [Parameter()] [Switch]$ManagementVCenter,
        [Parameter(Mandatory = $true)] [String[]]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $evidence = [PSCustomObject]@{ VCenter = 'Unknown'; Cluster = 'Unknown'; ClusterId = ''; Error = '' }
    $inventoryErrors = @($Server | ForEach-Object { $Inventory[$_].Error } | Where-Object { $_ })
    foreach ($fqdn in $Server) {
        $coverage = $Inventory[$fqdn].Coverage
        if ($coverage.Name -or ($ManagementVCenter -and $coverage.ManagementGuestName)) {
            $inventoryErrors += "Could not verify a unique match for '$VmName' because VM identity properties were unreadable in $fqdn."
        }
    }
    $shortName = ($VmName -split '\.')[0]
    $matchingVMs = @(foreach ($fqdn in $Server) {
        foreach ($vm in $Inventory[$fqdn].VMs) {
            if ($vm.Name -ieq $VmName -or ($ManagementVCenter -and ($vm.Name -ieq $shortName -or $vm.Guest.HostName -ieq $VmName))) {
                [PSCustomObject]@{ VCenter = $fqdn; VM = $vm }
            }
        }
    })
    if ($matchingVMs.Count -gt 1) {
        $evidence.Error = "Multiple VMs match '$VmName' in the searched inventory. Verify the VM identity and configured hosting vCenter."
        return $evidence
    }
    if ($matchingVMs.Count -eq 0) {
        $evidence.Error = if ($inventoryErrors) { $inventoryErrors -join ' ' } else { "VM '$VmName' could not be found in $($Server -join ', '). Verify the VM name and hosting vCenter." }
        return $evidence
    }

    $evidence.VCenter = $matchingVMs[0].VCenter
    $vmInventory = $Inventory[$evidence.VCenter]
    $hostId = $matchingVMs[0].VM.Runtime.Host.Value
    $parent = if ($hostId) { $vmInventory.Hosts[$hostId] }
    if ($parent.Type -ceq 'ComputeResource') {
        $evidence.Cluster = 'Standalone host'
    } elseif ($parent.Type -ceq 'ClusterComputeResource' -and $parent.Value -and $vmInventory.Clusters[$parent.Value]) {
        $evidence.Cluster = $vmInventory.Clusters[$parent.Value]
        $evidence.ClusterId = $parent.Value
    }
    if (-not $evidence.ClusterId -and $evidence.Cluster -ne 'Standalone host') {
        $inventoryErrors += "Could not verify the cluster for '$VmName' in $($evidence.VCenter). Verify host and cluster inventory access."
    }
    $evidence.Error = $inventoryErrors -join ' '
    return $evidence
}
function Test-VcfAriaVmClusterPlacement {

    <#
        .SYNOPSIS
        Reports configured Aria appliance placement and applicable workflow requirements.
        .DESCRIPTION
        Checks Operations cluster nodes, Automation application nodes, Logs primary and worker
        nodes, and Networks platform appliances in VCF 5.2 and vSphere environments.
        Each VM must share the vCenter and cluster hosting the management vCenter VM.
        .PARAMETER Context
        The current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional result title.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination release for migration guidance.
        .EXAMPLE
        Test-VcfAriaVmClusterPlacement -Context $context -VcfDestinationRelease '9.1.1'
        .NOTES
        Configured VM names provide partial Automation source evidence. Run the native
        prechecks to verify discovered source nodes and target placement.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck.Result with one row per configured VM and inventory scope.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultParameters = @{ CheckId = 'aria_vm_cluster_placement'; DisplayName = $DisplayName; StartedAt = (Get-Date) }
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Skipped -Detail 'Existing VCF 9 environments use the applicable Fleet migration workflow.' -SkipReasonTag 'legacy Aria placement scope' -CompletedAt (Get-Date)
    }
    $targets = @(Get-VcfUpgradePrecheckAriaPlacementTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Skipped -Detail 'No applicable Aria appliance VMs are configured.' -SkipReasonTag 'no applicable Aria VMs' -CompletedAt (Get-Date)
    }

    try {
        $managementVCenter = (Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context).Trim().TrimEnd('.')
    } catch {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Error -Detail 'Could not resolve the management vCenter.' -Exception $_.Exception.Message -CompletedAt (Get-Date)
    }

    $family = ''
    try {
        $family = Resolve-VcfUpgradePrecheckManifestTargetFamily -VcfDestinationRelease $VcfDestinationRelease -ErrorAction Stop
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not resolve the target release for Aria migration guidance: $($_.Exception.Message)"
    }
    $is91 = $family -like '9.1.*'
    $inventory = @{}
    $inventory[$managementVCenter] = Get-VcfUpgradePrecheckAriaPlacementInventory -Context $Context -Server $managementVCenter -VmName $targets.VmName -ManagementVmName $managementVCenter
    $alternateTargets = @($targets | Where-Object { $_.VCenterFqdn -and $_.VCenterFqdn -ine $managementVCenter } | Group-Object -Property VCenterFqdn)
    foreach ($group in $alternateTargets) {
        $inventory[$group.Name] = Get-VcfUpgradePrecheckAriaPlacementInventory -Context $Context -Server $group.Name -VmName $group.Group.VmName
    }

    $reference = Get-VcfUpgradePrecheckAriaVmPlacementEvidence -Inventory $inventory -Server $managementVCenter -VmName $managementVCenter -ManagementVCenter
    $referenceError = $reference.Error
    if (-not $referenceError -and -not $reference.ClusterId) {
        $referenceError = "The management vCenter VM in $managementVCenter is outside a cluster."
    }

    $rows = @(foreach ($target in $targets) {
        $searchServers = @(@($managementVCenter, $target.VCenterFqdn) | Where-Object { $_ } | Sort-Object -Unique)
        $placement = Get-VcfUpgradePrecheckAriaVmPlacementEvidence -Inventory $inventory -Server $searchServers -VmName $target.VmName
        $status = 'Pass'
        $action = ''
        if ($placement.Error -or $referenceError) {
            $status = 'Error'
            $action = (@($placement.Error, $referenceError) | Where-Object { $_ } | Select-Object -Unique) -join ' '
        } elseif ($placement.VCenter -ine $managementVCenter -or $placement.ClusterId -cne $reference.ClusterId) {
            $status = 'Fail'
            $action = "Plan to move this VM to cluster $($reference.Cluster) in $managementVCenter."
        }

        [PSCustomObject]@{
            Component = $target.Component; VM = $target.VmName; VCenter = $placement.VCenter; Cluster = $placement.Cluster
            'Target vCenter' = $managementVCenter; 'Target Cluster' = $reference.Cluster
            Status = $status; Action = $action
        }
    })

    $status = 'Pass'
    if ('Fail' -in $rows.Status) { $status = 'Fail' }
    elseif ('Error' -in $rows.Status) { $status = 'Error' }
    $result = New-VcfUpgradePrecheckResult @resultParameters -Status $status -TargetComponent $managementVCenter -Rows $rows -CompletedAt (Get-Date) -Detail "Compared $($rows.Count) configured Aria VM placement(s) with the management vCenter VM's cluster."
    if ($is91) {
        $components = $targets.Component
        $result.Information = (@(
            $result.Information
            if ('Aria Automation' -in $components) {
                'For VCF 9.1, run the native Automation upgrade prechecks. They verify source node placement by IP and check requirements such as datastore compatibility, networking, and source health.'
            }
            if ('Aria Operations for Logs' -in $components) { 'For Logs transfers, see the Logs Migration Path check.' }
            if ('Aria Operations' -in $components) { 'Operations imports into Fleet Lifecycle require placement in the management vCenter.' }
            'See the [VCF 9.1 component migration workflows](https://knowledge.broadcom.com/external/article/440630).'
        ) -join "`n").Trim()
    }
    return $result
}
#endregion
