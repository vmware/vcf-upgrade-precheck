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
#region VCF 9.1 component and depot readiness
function Test-VcfFleet91ComponentHealth {

    <#
        .SYNOPSIS
        Finds conflicting singleton registrations in VCF 9.1.
        .DESCRIPTION
        Counts registered components within their Fleet or SDDC Lifecycle scope.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .PARAMETER Instance
        Verified SDDC Lifecycle registrations.
        .EXAMPLE
        Test-VcfFleet91ComponentHealth -Connection $connection -Instance $instances
        .NOTES
        Component nodes and collectors are part of their parent registration.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject], [Object[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance
    )

    $singletons = 'VCFA', 'VIDB'
    $managedTypes = $singletons + @('OPS', 'OPS_LOGS', 'OPS_NETWORKS')
    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection |
        Where-Object { $_.componentType -cin $managedTypes })
    $owners = @($Instance.id)
    $registered = @(foreach ($component in $components) {
        $owner = $null
        if ($component.scope -ceq 'FLEET') {
            $owner = 'Fleet'
        } elseif ($component.scope -ceq 'INSTANCE' -and $component.sddcLcmId -and $component.sddcLcmId -in $owners) {
            $owner = $component.sddcLcmId
        }
        if (-not $owner) {
            [PSCustomObject]@{ Scope = ''; Component = $component.componentType; Fqdn = $component.fqdn; Status = 'Warning'
                Finding = 'Fleet Lifecycle did not identify the owner of this registration.' }
            continue
        }
        [PSCustomObject]@{ Scope = $owner; Component = $component.componentType; Fqdn = $component.fqdn; Status = 'Pass'; Finding = '' }
    })
    foreach ($group in ($registered | Where-Object { $_.Scope -and $_.Component -cin $singletons } | Group-Object -Property Scope, Component)) {
        foreach ($row in $group.Group) {
            $row.Finding = 'Fleet Lifecycle reports one registration in this scope.'
            if ($group.Count -gt 1) {
                $row.Status = 'Warning'
                $row.Finding = 'Fleet Lifecycle reports multiple registrations in this scope. Verify whether a migration is in progress. Review the cleanup procedure only after you identify a stale registration. [Review Fleet component cleanup (KB 441333)](https://knowledge.broadcom.com/external/article/441333)'
                if ($row.Component -ceq 'VCFA') {
                    $row.Finding += ' If the saved Automation inventory-sync task reports an existing source instance, contact Broadcom Support. [Recover Automation inventory sync (KB 458154)](https://knowledge.broadcom.com/external/article/458154)'
                }
            }
        }
    }
    foreach ($group in ($registered | Where-Object { $_.Scope -and $_.Fqdn -and $_.Component -cnotin $singletons } |
        Group-Object -Property Scope, Component, { $_.Fqdn.TrimEnd('.') } | Where-Object Count -gt 1)) {
        foreach ($row in $group.Group) {
            $row.Status = 'Warning'
            $row.Finding = 'Fleet Lifecycle reports the same endpoint on multiple registrations in this scope. Verify which registration is current before cleanup. [Review Fleet component cleanup (KB 441333)](https://knowledge.broadcom.com/external/article/441333)'
        }
    }
    foreach ($row in ($registered | Where-Object { $_.Status -eq 'Pass' -and -not $_.Finding })) {
        if ($row.Fqdn) { $row.Finding = 'Fleet Lifecycle reports one registration for this endpoint in its scope.' }
        else {
            $row.Status = 'Warning'
            $row.Finding = 'Fleet Lifecycle did not report an endpoint for this registration.'
        }
    }
    if ($registered.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Pass'; Finding = 'Fleet Lifecycle returned no managed application registrations to compare.' }
    }
    return $registered
}
function Get-VcfUpgradePrecheckFleet91DepotCleanupFinding {
    <#
        .SYNOPSIS
        Describes the system-task cleanup step in a verified depot refresh.
        .PARAMETER Task
        Native task detail from the owning Fleet Lifecycle instance.
        .PARAMETER TaskId
        Verified identifier of the selected refresh.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91DepotCleanupFinding -Task $task -TaskId $task.id
        .NOTES
        A pending step alone does not establish the missing-payload failure.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Task,
        [Parameter(Mandatory)] [String]$TaskId
    )

    $title = 'System generated task cleanup'
    $cleanup = @($Task.subTasks | Where-Object {
            $_.description.defaultMessage -ceq $title -or $_.description.localizedMessage -ceq $title
        })
    if ($cleanup.Count -ne 1 -or $cleanup[0].status -cnotin 'PENDING', 'RUNNING', 'IN_PROGRESS', 'FAILED') { return }
    $child = $cleanup[0]
    if ($child.parentTaskId -and $child.parentTaskId -ine $TaskId) { return }
    $state = [String]$child.status
    $elapsed = ''
    $start = [DateTimeOffset]::MinValue
    $end = [DateTimeOffset]::UtcNow
    $validEnd = $true
    if ($state -eq 'FAILED') { $validEnd = [DateTimeOffset]::TryParse([String]$child.endTime, [Ref]$end) }
    if ($validEnd -and [DateTimeOffset]::TryParse([String]$child.startTime, [Ref]$start) -and $start -le $end -and $end -le [DateTimeOffset]::UtcNow) {
        $minutes = [Math]::Floor(($end - $start).TotalMinutes)
        if ($minutes -gt 0) { $elapsed = " Elapsed time is $minutes min." }
    }
    $finding = "Fleet refresh task $TaskId reports $state for System generated task cleanup.$elapsed Review this step in Build > Lifecycle > Tasks."
    foreach ($message in @($child.messages | Where-Object level -CEQ 'ERROR')) {
        if (@($message.message.defaultMessage, $message.message.localizedMessage) -cmatch '\bUnable to download payload from external storage path\b') {
            return "$finding The cleanup could not read a workflow payload. Share the task ID with Broadcom Support before retrying. [Open a Broadcom Support case and reference KB 458639](https://knowledge.broadcom.com/external/article/142884)"
        }
    }
    return $finding
}
function Get-VcfUpgradePrecheckFleet91DepotSyncFinding {

    <#
        .SYNOPSIS
        Reads the latest verified Fleet Software Depot refresh task.
        .DESCRIPTION
        Limits the query to a recent native refresh task and reports its result separately from depot registration.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91DepotSyncFinding -Connection $connection
        .NOTES
        A Fleet refresh can cover more than one registered depot.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory)] [PSObject]$Connection)

    $title = 'Refresh Software depot metadata and sync upgrade plans'
    $encodedTitle = [Uri]::EscapeDataString($title)
    $since = [Uri]::EscapeDataString([DateTimeOffset]::UtcNow.AddDays(-7).ToString('o'))
    $row = [PSCustomObject]@{
        Check = 'Fleet metadata sync'; Configuration = 'Unverified'; Reachability = 'Unverified'
        Trust = 'Unverified'; Sync = 'Unverified'; Status = 'Warning'
        Finding = 'No verified Software Depot refresh task was found in the past seven days. Review the sync state in Software Depot.'
    }
    try {
        $tasks = @(Get-VcfUpgradePrecheckFleet91Page -Connection $Connection -ListProperty elements -Path "/fleet-lcm/v1/tasks?description=$encodedTitle&updateTimeGt=$since&includeSystemTasks=true")
        $candidates = [Collections.Generic.List[PSCustomObject]]::new()
        foreach ($task in $tasks) {
            if ($task.parentTaskId -or ($task.description.defaultMessage -ine $title -and $task.description.localizedMessage -ine $title)) { continue }
            $updated = [DateTimeOffset]::MinValue
            $id = [Guid]::Empty
            if (-not [DateTimeOffset]::TryParse([String]$task.updateTime, [Ref]$updated) -or
                -not [Guid]::TryParse([String]$task.id, [Ref]$id) -or $id -eq [Guid]::Empty) { return $row }
            $candidates.Add([PSCustomObject]@{ Id = $id.ToString('D'); Updated = $updated; Status = $task.status })
        }
        if ($candidates.Count -eq 0) { return $row }
        $recent = $candidates | Sort-Object -Property Updated -Descending | Select-Object -First 1
        if (@($candidates | Where-Object Updated -eq $recent.Updated).Count -ne 1) { return $row }
        $row.Sync = $recent.Status
        if ($recent.Status -eq 'SUCCEEDED') {
            $row.Status = 'Pass'
            $row.Finding = 'Fleet Lifecycle reports a successful metadata refresh. Review Software Depot for current connection and trust status.'
        } elseif ($recent.Status -in 'FAILED', 'RUNNING', 'IN_PROGRESS') {
            $task = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "/fleet-lcm/v1/tasks/$($recent.Id)"
            $row.Finding = 'The latest Fleet metadata refresh has no verified success. Open the task in Build > Lifecycle > Tasks.'
            if ($task.id -ne $recent.Id -or $task.status -ne $recent.Status) { return $row }
            $cleanup = Get-VcfUpgradePrecheckFleet91DepotCleanupFinding -Task $task -TaskId $recent.Id
            if ($cleanup) { $row.Finding = $cleanup; return $row }
            if ($recent.Status -ne 'FAILED') { return $row }
            $row.Finding = 'The latest Fleet metadata refresh failed. Open the task in Build > Lifecycle > Tasks and verify the configured depot.'
            $messages = @($task) + @($task.subTasks | Where-Object status -eq 'FAILED')
            $errors = @($messages.messages | Where-Object level -eq 'ERROR' | ForEach-Object { $_.message.defaultMessage })
            if ($errors -match '(?i)CertificateExpiredException|certificate (?:has |is )?expired') {
                $row.Trust = 'Expired certificate reported'
                $row.Finding = 'The refresh reports an expired certificate. Verify the HTTPS offline depot certificate, replace it if expired, and update Runtime trust. [Restore offline depot TLS (KB 467067)](https://knowledge.broadcom.com/external/article/467067)'
            } elseif ($errors -match '(?i)PKIX path building failed|unable to get local issuer certificate') {
                $row.Trust = 'Chain validation failed'
                $row.Finding = 'The refresh reports a certificate chain validation failure. If an inspection proxy is in use, verify its CA in the depot service trust store. [Configure Software Depot proxy trust (KB 442978)](https://knowledge.broadcom.com/external/article/442978)'
            } elseif ($errors -match '(?i)UnknownHostException|ConnectException|connection timed out') {
                $row.Reachability = 'Connection failed'
                $row.Finding = 'The refresh reports a connection failure. Verify the required URLs from the Runtime network. [Restore online depot connectivity (KB 443216)](https://knowledge.broadcom.com/external/article/443216)'
            }
        } else {
            $row.Finding = 'The latest Fleet metadata refresh has no verified success. Review the task in Build > Lifecycle > Tasks.'
        }
    } catch {
        $row.Finding = 'Could not verify metadata refresh history. Check Fleet Lifecycle API access and review the task in VCF Operations.'
    }
    return $row
}
function Test-VcfFleet91DepotConfiguration {

    <#
        .SYNOPSIS
        Reports registered Software Depot service health and Fleet refresh evidence.
        .DESCRIPTION
        Uses native Fleet Lifecycle reads. Service status and metadata refresh describe separate observations.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .EXAMPLE
        Test-VcfFleet91DepotConfiguration -Connection $connection
        .NOTES
        The registration does not expose the upstream depot account settings.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory)] [PSObject]$Connection)

    $depots = @()
    $inventoryVerified = $false
    try {
        $depots = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection | Where-Object componentType -CEQ 'VCF_FLEET_DEPOT')
        $inventoryVerified = $true
    } catch {
        [PSCustomObject]@{ Check = 'Software Depot service'; Configuration = 'Unverified'; Status = 'Warning'; Finding = 'Could not read the Software Depot registrations. Verify Fleet Lifecycle inventory access.' }
    }
    if ($inventoryVerified -and $depots.Count -eq 0) {
        [PSCustomObject]@{ Check = 'Software Depot service'; Status = 'Warning'; Finding = 'Fleet Lifecycle returned no Software Depot registration.' }
    }
    foreach ($depot in $depots) {
        $id = [Guid]::Empty
        $row = [PSCustomObject]@{
            Check = 'Software Depot service'; Depot = $depot.fqdn; Configuration = 'Service registered'
            Reachability = 'Unverified'; Trust = 'Unverified'; Sync = 'See Fleet metadata sync'; Status = 'Warning'
            Finding = 'Verify the upstream configuration and connection status in Software Depot.'
        }
        if ([Guid]::TryParse([String]$depot.id, [Ref]$id) -and $id -ne [Guid]::Empty) {
            try {
                $health = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "/fleet-lcm/v1/components/$id/status"
                if ($health.id -eq $id.ToString('D') -and $health.status -in @('Running', 'NotRunning')) {
                    $row.Check = "Software Depot service ($($health.status))"
                }
            } catch {
                Write-LogMessage -Type DEBUG -Message 'Could not verify registered Software Depot service status.'
            }
        }
        $row
    }
    Get-VcfUpgradePrecheckFleet91DepotSyncFinding -Connection $Connection
}
#endregion
#region VCF 9.1 Runtime placement
function Get-VcfUpgradePrecheckFleet91PlacementFinding {

    <#
        .SYNOPSIS
        Checks configured Runtime object identities in the owning vCenter.
        .DESCRIPTION
        Reads all typed references in one request. A display name does not establish object identity.
        .PARAMETER Placement
        Runtime placement returned by Fleet Lifecycle.
        .PARAMETER Runtime
        Registered Runtime hostname.
        .PARAMETER Server
        Verified owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PlacementFinding -Placement $placement -Runtime 'runtime.example.com' -Server 'vc.example.com'
        .NOTES
        A permission error or incomplete response leaves placement unverified.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Placement,
        [Parameter(Mandatory)] [String]$Runtime,
        [Parameter(Mandatory)] [String]$Server
    )

    $objects = [Ordered]@{
        Cluster = @('ClusterComputeResource', 'domain-c')
        Datastore = @('Datastore', 'datastore-')
        ResourcePool = @('ResourcePool', 'resgroup-')
        Network = @('DistributedVirtualPortgroup', 'dvportgroup-')
    }
    $ids = @{}
    foreach ($field in $objects.Keys) {
        $type, $prefix = $objects[$field]
        $reference = [String]$Placement.$field
        if ($field -eq 'Network' -and $reference -cmatch '^(?:Network[-:])?network-[0-9]+$') { $type, $prefix = 'Network', 'network-' }
        if ($reference -cmatch "^(?:${type}[-:])?(?<Value>${prefix}[0-9]+)$") {
            $ids["$type-$($Matches.Value)"] = $field
        }
    }
    $views = @()
    $missing = ''
    try {
        if ($ids.Count -gt 0) { $views = @(Get-View -Id @($ids.Keys) -Property Name -Server $Server -ErrorAction Stop) }
    } catch {
        $text = $_.Exception.Message
        if ($text -match '\b(?:ManagedObjectNotFound|has already been deleted|has not been completely created)\b') {
            $confirmed = @($ids.Keys | Where-Object {
                $nativeReference = [Regex]::Escape(($_ -replace '^([A-Za-z]+)-', '$1:'))
                $text -match "(?<![\w-])$nativeReference(?![\w-])"
            })
            if ($confirmed.Count -eq 1) { $missing = $confirmed[0] }
        }
    }
    foreach ($field in $objects.Keys) {
        $id = @($ids.Keys | Where-Object { $ids[$_] -eq $field }) | Select-Object -First 1
        $status = 'Warning'
        $finding = 'Could not verify the configured object in the owning vCenter.'
        if ($id -and $id -ceq $missing) {
            $status = 'Fail'
            $finding = switch ($field) {
                'Datastore' { 'The configured datastore no longer resolves. Verify and repair the Runtime datastore reference. [KB 450221](https://knowledge.broadcom.com/external/article/450221)' }
                'ResourcePool' { 'The configured resource pool no longer resolves. Verify and repair the Runtime resource-pool reference. [KB 453436](https://knowledge.broadcom.com/external/article/453436)' }
                default { 'The configured vSphere object no longer resolves. Verify and repair the Runtime placement reference. [KB 452124](https://knowledge.broadcom.com/external/article/452124)' }
            }
        } elseif ($id -and @($views | Where-Object { "$($_.MoRef.Type)-$($_.MoRef.Value)" -ceq $id }).Count -eq 1) {
            $status = 'Pass'
            $finding = 'The configured object resolves in the owning vCenter.'
        }
        [PSCustomObject]@{ Component = 'Runtime placement'; Fqdn = $Runtime; VCenter = $Server
            Check = $field; Reference = $id; Status = $status; Finding = $finding }
    }
}
function Get-VcfUpgradePrecheckFleet91PlanPlacement {

    <#
        .SYNOPSIS
        Checks Runtime placement for selected Fleet plan components and their Runtime dependencies.
        .DESCRIPTION
        Matches registered Runtime and SDDC Lifecycle identities before reading the owning vCenter.
        .PARAMETER Component
        Selected Fleet plan components.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .PARAMETER SddcManager
        Scan credentials keyed by the selected SDDC Managers.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PlanPlacement -Component $components -Connection $connection -SddcManager $managers
        .NOTES
        Configuration and inventory are read without updating the plan or starting a native precheck.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [Object[]]$Component,
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$SddcManager
    )

    $ids = @($Component | Where-Object type -CEQ 'VSP' | ForEach-Object id)
    $ids += @($Component.dependsOn)
    $ids = @($ids | Where-Object { $_ -match '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' } | Sort-Object -Unique)
    if ($ids.Count -eq 0) { return }
    try {
        $runtimes = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection |
            Where-Object { $_.componentType -ceq 'VSP' -and $_.id -in $ids })
        if ($runtimes.Count -eq 0) { return }
        $instances = @(Get-VcfUpgradePrecheckFleet91Registration -Connection $Connection)
    } catch {
        return [PSCustomObject]@{ Component = 'Runtime placement'; Status = 'Warning'; Finding = 'Could not verify the registered Runtime or owning vCenter.' }
    }

    $contexts = @{}
    try {
        foreach ($runtime in $runtimes) {
            $warning = [PSCustomObject]@{ Component = 'Runtime placement'; Fqdn = $runtime.fqdn; Status = 'Warning'; Finding = 'Could not verify the Runtime placement and owning vCenter.' }
            $instance = @($instances | Where-Object { $_.id -eq $runtime.sddcLcmId -and $runtime.id -in $_.vspClusters.id })
            $id = [Guid]::Empty
            if ($instance.Count -ne 1 -or -not [Guid]::TryParse([String]$runtime.id, [Ref]$id) -or $id -eq [Guid]::Empty) { $warning; continue }
            $owner = ([String]$instance[0].sddcGroupFqdn).TrimEnd('.')
            $server = ([String]$instance[0].vcenter.fqdn).TrimEnd('.')
            $managers = @($SddcManager | Where-Object { $owner -and ([String]$_.Fqdn).TrimEnd('.') -ieq $owner })
            if ($managers.Count -ne 1 -or [Uri]::CheckHostName($server) -eq 'Unknown') { $warning; continue }
            try {
                $config = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "/fleet-lcm/v1/components/$id/config"
                if (-not $config.placement -or ([String]$config.placement.vcenter.fqdn).TrimEnd('.') -ine $server) { $warning; continue }
                if (-not $contexts.ContainsKey($owner)) {
                    $context = New-VcfUpgradePrecheckContext
                    $context.Mode = 'VCF9'
                    $context.AllowInsecureTls = [Bool]$Connection.AllowInsecureTls
                    $contexts[$owner] = @{ Context = $context; Connected = $false }
                    $manager = $managers[0]
                    Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $manager.Fqdn -User $manager.Username -Password $manager.Password -IgnoreInvalidCertificate:$context.AllowInsecureTls
                    $contexts[$owner].Connected = $true
                }
                if (-not $contexts[$owner].Connected) { $warning; continue }
                $context = $contexts[$owner].Context
                Connect-VcfUpgradePrecheckVCenter -Context $context -Fqdn $server -Quiet
                Get-VcfUpgradePrecheckFleet91PlacementFinding -Placement $config.placement -Runtime $runtime.fqdn -Server $server
            } catch { $warning }
        }
    } finally {
        foreach ($entry in $contexts.Values) { Disconnect-VcfUpgradePrecheckAll -Context $entry.Context }
    }
}
#endregion
#region VCF 9.1 native import findings
function Get-VcfUpgradePrecheckFleet91ImportFailure {

    <#
        .SYNOPSIS
        Describes evidence from an exact failed import task.
        .DESCRIPTION
        Separates authentication rejection, certificate validation, and missing inventory reported by the task.
        .PARAMETER Message
        Error messages from failed native import steps.
        .PARAMETER Service
        Service that owns the selected task.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91ImportFailure -Message @('HTTP 401 Unauthorized') -Service sddc-lcm
        .NOTES
        The result does not expose raw task messages or infer which dependency failed from a generic timeout.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$Message,
        [Parameter(Mandatory)] [ValidateSet('fleet-lcm', 'sddc-lcm')] [String]$Service
    )

    $findings = @(
        if ($Message -match '(?i)\b(?:401 Unauthorized|InvalidLogin|invalid credentials)\b') {
            'The native import task reports rejected credentials. Verify the account for the affected component.'
        }
        if ($Message -match '(?i)\b(?:CertificateExpiredException|SSLPeerUnverifiedException|PKIX path building failed|certificate_unknown\(46\)|No subject alternative names? matching)') {
            'The native import task reports certificate validation failure. Verify the certificate and trust from the importing service.'
        }
        if ($Message -match '(?i)\b(?:missing vCenter host|vCenter host(?:name)? (?:is missing|not found)|component IP(?: address)? is missing)\b') {
            'The native import task reports missing endpoint inventory. Verify the vCenter hostname and component addresses before retrying.'
        }
    )
    if ($findings.Count -eq 0) { return 'The saved import task does not identify the cause. Review the failed step in VCF Operations.' }
    $origin = if ($Service -eq 'sddc-lcm') { 'SDDC Lifecycle' } else { 'Fleet Lifecycle' }
    return "Task origin is $origin. $($findings -join ' ') [Resolve failed imports (KB 441858)](https://knowledge.broadcom.com/external/article/441858)"
}
#endregion
