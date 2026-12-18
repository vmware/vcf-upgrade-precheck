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
#region VCF 9.1 Fleet Lifecycle evidence
function Get-VcfUpgradePrecheckFleet91PlanComponent {

    <#
        .SYNOPSIS
        Reads a complete Fleet Lifecycle component inventory.
        .DESCRIPTION
        Uses the documented component pagination. Stops on incomplete or inconsistent pages.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Origin
        HTTPS Fleet Lifecycle origin.
        .PARAMETER PlanId
        Optional Fleet Lifecycle upgrade plan ID. Omit to read registered components.
        .PARAMETER Token
        Fleet Lifecycle bearer token.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PlanComponent -Origin 'https://fleet.example.com' -PlanId $planId -Token $token
        .OUTPUTS
        [PSObject[]] Plan components.
        .NOTES
        Plan and registered component lists use different response fields.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Uri]$Origin,
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    $components = [Collections.Generic.List[PSObject]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $pageSize = 100
    $maxPages = 50
    $total = $null
    for ($page = 1; $page -le $maxPages; $page++) {
        $path = "/fleet-lcm/v1/components?pageNumber=$page&pageSize=$pageSize"
        if ($PlanId -ne [Guid]::Empty) {
            $path = "/fleet-lcm/v1/upgrade-plans/$($PlanId.ToString('D'))?componentsPageNumber=$page&componentsPageSize=$pageSize"
        }
        $response = Invoke-RestMethod -Uri ([Uri]::new($Origin, $path)) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        $elements = $response.components
        $metadata = $response.pageMetadata
        if ($PlanId -ne [Guid]::Empty) {
            if ($response.id -isnot [String] -or $response.id -ne $PlanId.ToString('D')) {
                throw [IO.InvalidDataException]::new('Fleet Lifecycle returned a different upgrade plan.')
            }
            $elements = $response.components.elements
            $metadata = $response.components.pageMetadata
        }
        if ($elements -isnot [Collections.IList] -or
            ($metadata.pageNumber -isnot [Int] -and $metadata.pageNumber -isnot [Long]) -or
            $metadata.pageNumber -ne $page -or ($metadata.totalElements -isnot [Int] -and $metadata.totalElements -isnot [Long]) -or
            $metadata.totalElements -lt 0 -or $metadata.totalElements -gt $pageSize * $maxPages) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned invalid component pagination.')
        }
        if ($null -eq $total) { $total = $metadata.totalElements }
        if ($metadata.totalElements -ne $total -or $elements.Count -gt $pageSize) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle component pagination changed during collection.')
        }
        foreach ($component in $elements) {
            if ($component.id -isnot [String] -or [String]::IsNullOrWhiteSpace($component.id) -or -not $seen.Add($component.id)) {
                throw [IO.InvalidDataException]::new('Fleet Lifecycle returned missing or repeated component IDs.')
            }
            $components.Add($component)
        }
        if ($components.Count -eq $total) { return $components.ToArray() }
        if ($components.Count -gt $total -or $elements.Count -eq 0) { break }
    }
    throw [IO.InvalidDataException]::new('Fleet Lifecycle returned an incomplete component list.')
}
function Get-VcfUpgradePrecheckFleet91NativeFinding {

    <#
        .SYNOPSIS
        Reads a component precheck referenced by the selected upgrade plan.
        .DESCRIPTION
        Reports native failures and warnings for the selected plan. Missing results stay unverified.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Component
        Component record from the selected plan.
        .PARAMETER Origin
        HTTPS Fleet Lifecycle origin.
        .PARAMETER Service
        Owning native Fleet or SDDC Lifecycle API.
        .PARAMETER Token
        Lifecycle bearer token.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin 'https://fleet.example.com' -Token $token
        .OUTPUTS
        [PSCustomObject] Component precheck evidence.
        .NOTES
        The report includes the native finding IDs and omits raw workflow inputs.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Component,
        [Parameter(Mandatory = $true)] [Uri]$Origin,
        [Parameter()] [ValidateSet('fleet-lcm', 'sddc-lcm')] [String]$Service = 'fleet-lcm',
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    $row = [PSCustomObject]@{
        Component = [String]$Component.type; Fqdn = [String]$Component.fqdn
        SourceVersion = [String]$Component.version; TargetVersion = [String]$Component.targetVersion
        TaskId = ''; NativeState = 'Unverified'; Status = 'Warning'; Finding = 'Run the precheck for this component in the selected plan.'
    }
    if ($Component.status -eq 'INELIGIBLE') {
        $row.Status = 'Fail'
        $row.Finding = 'Fleet Lifecycle marks the component ineligible. Review the plan before upgrading.'
        return $row
    }
    if ($Component.status -eq 'ON_TARGET') {
        $row.NativeState = 'On target'
        $row.Finding = 'The plan reports that this component is on target.'
        $row.Status = 'Pass'
        return $row
    }
    $taskId = [Guid]::Empty
    if (-not [Guid]::TryParse([String]$Component.precheck.taskId, [Ref]$taskId)) {
        if ($Component.type -eq 'OPS_LOGS' -and $Component.version -match '^9\.0\.') {
            $row.Finding = 'Review the inline Log Management validation during deployment. See KB 442588.'
        }
        return $row
    }

    $row.TaskId = $taskId.ToString('D')
    try {
        $task = Invoke-RestMethod -Uri ([Uri]::new($Origin, "/$Service/v1/tasks/$($row.TaskId)")) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        if ($task.id -ne $row.TaskId -or $task.status -notin @('PENDING', 'SCHEDULED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELED') -or
            ($Component.precheck.status -and $task.status -ne $Component.precheck.status) -or
            ($Service -eq 'sddc-lcm' -and $task.type -ne 'PRECHECK') -or
            ($Component.type -eq 'Fleet import' -and $task.type -ne 'IMPORT' -and $task.name -notmatch '(?i)^import(?:_|$)')) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned a different precheck task or state.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Origin.Host -Evidence "saved precheck task $($row.TaskId)"
        if ($outage) {
            $row.Status = $outage.Status
            $row.Finding = "$($outage.Detail) $($outage.Remediation)"
        } else {
            $row.Status = 'Error'
            $row.Finding = 'Could not verify the saved precheck task. Refresh the selected plan and retry.'
        }
        return $row
    }
    $row.NativeState = $task.status
    $nativeTasks = [Collections.Generic.Queue[PSObject]]::new()
    $nativeTasks.Enqueue($task)
    $nativeChecks = [Collections.Generic.List[PSObject]]::new()
    $messageIds = [Collections.Generic.List[String]]::new()
    $maxNativeTasks = 5000
    $visited = 0
    $hasFailedTask = $false
    while ($nativeTasks.Count -gt 0 -and $visited -lt $maxNativeTasks) {
        $current = $nativeTasks.Dequeue()
        $visited++
        if ($current.status -eq 'FAILED') { $hasFailedTask = $true }
        foreach ($child in @($current.subTasks | Where-Object { $_ })) { $nativeTasks.Enqueue($child) }
        foreach ($check in @($current.result.precheckGroups | ForEach-Object { $_.prechecks } | Where-Object { $_ })) { $nativeChecks.Add($check) }
        foreach ($message in @($current.messages | Where-Object level -in @('WARN', 'WARNING', 'ERROR'))) {
            if ($message.message.id) { $messageIds.Add([String]$message.message.id) }
        }
    }
    $checks = $nativeChecks.ToArray()
    $issues = @($checks | ForEach-Object { $_.issue } | Where-Object { $_ })
    $ids = @((@($issues.id) + $messageIds.ToArray()) | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,160}$' } | Select-Object -Unique -First 15)
    if ($hasFailedTask -or $checks.status -contains 'FAILED' -or $issues.type -contains 'ERROR') { $row.Status = 'Fail' }
    elseif ($task.status -eq 'SUCCEEDED' -and ($checks.Count -gt 0 -or $Component.type -eq 'Fleet import') -and $issues.Count -eq 0 -and $messageIds.Count -eq 0 -and $nativeTasks.Count -eq 0 -and @($checks | Where-Object status -ne 'SUCCEEDED').Count -eq 0) { $row.Status = 'Pass' }
    $row.Finding = 'Open the saved task to review component findings and remediation.'
    if ($nativeTasks.Count -gt 0) {
        $row.Finding = 'The saved task contains more results than this check can verify. Open the task for the full report.'
    }
    if ($ids.Count -gt 0) { $row.Finding = $ids -join ', ' }
    if ($Component.type -eq 'OPS_NETWORKS' -and $row.Status -eq 'Fail') {
        if ($ids -contains 'JournalNodeSyncCheckTask' -or $ids -contains 'HBaseHdfsHealthCheckTask') {
            $row.Finding += '. Review HBase, HDFS, and JournalNode health on the affected platform nodes. Verify the cluster is healthy before rerunning the native precheck.'
        }
        if ($ids -contains 'BootPartitionSizeCheckTask') {
            $row.Finding += '. Verify /boot capacity on the affected node and contact Broadcom Support if the legacy boot partition is undersized (KB 372215).'
        }
        if ($ids -contains 'DiskCheckTask' -or $ids -contains 'DiskUtilizationCheckTask') {
            $row.Finding += '. Identify the full or undersized guest filesystem in the saved result. Review appliance storage and verify free space on the affected node (KB 464295).'
        }
        if ($ids -contains 'system.health.status.check') {
            $row.Finding += '. Review Settings > Infrastructure and Support. If a 9.1 XL platform reports insufficient storage, verify its disk capacity (KB 454602).'
        }
    }
    return $row
}
function Invoke-VcfUpgradePrecheckFleet91Evidence {

    <#
        .SYNOPSIS
        Reviews existing VCF 9.1 Fleet Lifecycle component registrations and prechecks.
        .DESCRIPTION
        Compares saved VCF 9.0 import identities with the Fleet inventory and reads results for an exact upgrade plan.
        Reports 9.1.2 patch order when the plan selects a 9.1.2 destination for a 9.1.0.x or 9.1.1.x component.
        Applies the resolved PowerCLI TLS policy to all evidence requests.
        .PARAMETER ExpectedComponent
        Rows from the VCF Fleet Manager Import Readiness check in the same fleet. New rows include the import endpoint.
        .PARAMETER FleetUri
        HTTPS origin for the VCF 9.1 lifecycle service.
        .PARAMETER ImportTaskId
        Optional exact Fleet Lifecycle import task ID.
        .PARAMETER PlanId
        Optional Fleet Lifecycle upgrade plan ID.
        .PARAMETER SddcTaskId
        Exact saved SDDC Lifecycle precheck task ID. Use the SDDC Lifecycle origin for this mode.
        .PARAMETER Token
        Fleet Lifecycle bearer token with read access.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckFleet91Evidence -FleetUri 'https://fleet.example.com' -PlanId $planId -Token $token
        .OUTPUTS
        [PSCustomObject] One row per expected import or planned component and applicable plan guidance.
        .NOTES
        The command reads saved results. The plan must already exist and prechecks must run in Fleet Lifecycle.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [PSObject[]]$ExpectedComponent = @(),
        [Parameter(Mandatory = $true)] [Uri]$FleetUri,
        [Parameter()] [Guid]$ImportTaskId = [Guid]::Empty,
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter()] [Guid]$SddcTaskId = [Guid]::Empty,
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    if (-not $FleetUri.IsAbsoluteUri -or $FleetUri.Scheme -ne 'https' -or $FleetUri.UserInfo -or
        $FleetUri.AbsolutePath -ne '/' -or $FleetUri.Query -or $FleetUri.Fragment) {
        throw [ArgumentException]::new('Enter the HTTPS Fleet Lifecycle origin without a path, query, or credentials.')
    }
    $hasFleetSelection = $ExpectedComponent.Count -gt 0 -or $PlanId -ne [Guid]::Empty -or $ImportTaskId -ne [Guid]::Empty
    if ($SddcTaskId -ne [Guid]::Empty -and $hasFleetSelection) {
        throw [ArgumentException]::new('Run the SDDC task review separately from Fleet plan and registration reviews.')
    }
    if ($SddcTaskId -eq [Guid]::Empty -and -not $hasFleetSelection) {
        throw [ArgumentException]::new('Supply a lifecycle task ID, an upgrade plan ID, or expected Fleet component rows.')
    }

    $allowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls
    if ($SddcTaskId -ne [Guid]::Empty) {
        $component = [PSCustomObject]@{ type = 'SDDC Lifecycle'; precheck = @{ taskId = $SddcTaskId } }
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Service 'sddc-lcm' -Token $Token -AllowInsecureTls:$allowInsecureTls
        return
    }
    if ($ImportTaskId -ne [Guid]::Empty) {
        $component = [PSCustomObject]@{ type = 'Fleet import'; precheck = @{ taskId = $ImportTaskId } }
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Token $Token -AllowInsecureTls:$allowInsecureTls
    }
    if ($ExpectedComponent.Count -gt 0) {
        $inventory = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $FleetUri -Token $Token -AllowInsecureTls:$allowInsecureTls)
        $expectedKeys = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($expected in $ExpectedComponent) {
            $fqdn = ([String]$expected.Fqdn).TrimEnd('.')
            $importEndpoint = ([String]$expected.ImportEndpoint).TrimEnd('.')
            if (-not $importEndpoint) { $importEndpoint = $fqdn }
            $type = [String]$expected.ComponentType
            $address = $null
            if ([Net.IPAddress]::TryParse($importEndpoint, [Ref]$address)) { $importEndpoint = $address.ToString() }
            if ($type -notin @('OPS', 'VCFA', 'OPS_NETWORKS', 'OPS_LOGS', 'VIDB') -or
                [Uri]::CheckHostName($importEndpoint) -eq 'Unknown' -or -not $expectedKeys.Add("$type/$importEndpoint")) {
                throw [ArgumentException]::new('Each expected component needs a unique Fleet component type and import endpoint.')
            }
            $registered = @($inventory | Where-Object {
                if ($_.componentType -ne $type) { return $false }
                if (([String]$_.fqdn).TrimEnd('.') -ieq $importEndpoint) { return $true }
                if (-not $expected.ImportEndpoint) { return $false }
                foreach ($node in @($_.nodes)) {
                    if (([String]$node.fqdn).TrimEnd('.') -ieq $importEndpoint) { return $true }
                    $nodeAddress = $null
                    if ($address -and [Net.IPAddress]::TryParse([String]$node.ipAddress, [Ref]$nodeAddress) -and $address.Equals($nodeAddress)) { return $true }
                }
                return $false
            })
            $status = 'Pass'
            $finding = 'Registered in Fleet Lifecycle.'
            if ($registered.Count -ne 1) {
                $status = 'Fail'
                $finding = 'Fleet Lifecycle reports a missing or repeated registration. Review the component import task. See KB 441858.'
            }
            if ($registered.Count -eq 1 -and $type -eq 'OPS_NETWORKS') {
                $versions = @($registered[0].nodes | ForEach-Object { $_.version } | Where-Object { $_ } | Sort-Object -Unique)
                if ($versions.Count -gt 1) {
                    $status = 'Fail'
                    $finding = 'Networks platform or collector builds differ. See KB 450312.'
                } elseif ($versions.Count -eq 0 -or @($registered[0].nodes | Where-Object { -not $_.version }).Count -gt 0) {
                    $status = 'Warning'
                    $finding = 'Could not verify all Networks node builds from Fleet Lifecycle.'
                }
            }
            if ($registered.Count -eq 1 -and $type -eq 'OPS_LOGS') {
                $componentId = [Guid]::Empty
                try {
                    if (-not [Guid]::TryParse([String]$registered[0].id, [Ref]$componentId)) {
                        throw [IO.InvalidDataException]::new('Fleet Lifecycle did not return a Logs component ID.')
                    }
                    $path = "/fleet-lcm/v1/components/$($componentId.ToString('D'))/status"
                    $health = Invoke-RestMethod -Uri ([Uri]::new($FleetUri, $path)) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 `
                        -SkipCertificateCheck:$allowInsecureTls -TimeoutSec 30 -ErrorAction Stop
                    if ($health.id -ne $componentId.ToString('D') -or $health.status -notin @('Unknown', 'NotRunning', 'Running')) {
                        throw [IO.InvalidDataException]::new('Fleet Lifecycle did not return the expected Logs status.')
                    }
                    if ($health.status -ne 'Running') {
                        $status = 'Warning'
                        $finding = 'Fleet Lifecycle cannot confirm that Logs is running. Restore Logs before Networks inventory sync. See KB 452169.'
                    }
                } catch {
                    $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $FleetUri.Host -Evidence "Logs health for $fqdn"
                    if ($outage) {
                        $status = $outage.Status
                        $finding = "$($outage.Detail) $($outage.Remediation)"
                    } else {
                        $status = 'Error'
                        $finding = 'Could not verify Logs health from Fleet Lifecycle. See KB 452169.'
                    }
                }
            }
            [PSCustomObject]@{ Component = $type; Fqdn = $fqdn; ImportEndpoint = $importEndpoint; Status = $status; Finding = $finding }
        }
    }
    if ($PlanId -ne [Guid]::Empty) {
        $components = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $FleetUri -PlanId $PlanId -Token $Token -AllowInsecureTls:$allowInsecureTls)
        $selected = @($components | Where-Object { $_.targetVersion -match '^9\.1(?:\.|$)' })
        if ($selected.Count -eq 0) {
            [PSCustomObject]@{ Component = 'Fleet Lifecycle'; Status = 'Warning'; Finding = 'The selected plan reports no component targets in the 9.1 release family.' }
        }
        foreach ($component in $selected) {
            Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Token $Token -AllowInsecureTls:$allowInsecureTls
        }
        $patchSource = $selected | Where-Object {
            $_.targetVersion -match '^9\.1\.2(?:\.\d+)?$' -and $_.version -match '^9\.1\.[01](?:\.\d+)?(?:-\d+)?$'
        } | Sort-Object -Property version | Select-Object -First 1
        if ($patchSource) {
            [PSCustomObject]@{
                Component = 'VCF 9.1.2 patch order'; Fqdn = ''
                SourceVersion = [String]$patchSource.version; TargetVersion = [String]$patchSource.targetVersion
                TaskId = ''; NativeState = 'Planning guidance'; Status = 'Warning'
                Finding = Get-VcfUpgradePrecheckVcf912PatchOrderGuidance -SourceVersion $patchSource.version
            }
        }
    }
}
function Get-VcfUpgradePrecheckSddcSavedPrecheck {

    <#
        .SYNOPSIS
        Reads an earlier SDDC Manager's saved component upgrade precheck.
        .DESCRIPTION
        Reads the exact precheck task for the selected upgrade on the owning SDDC Manager.
        .PARAMETER Connection
        Existing PowerCLI SDDC Manager server connection.
        .PARAMETER PrecheckId
        ID of the saved precheck for the selected upgrade.
        .PARAMETER UpgradeId
        ID of the selected component upgrade.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcSavedPrecheck -Connection $connection -PrecheckId $precheckId -UpgradeId $upgradeId
        .OUTPUTS
        [PSCustomObject] One row for the task and each subtask.
        .NOTES
        Use this endpoint on earlier SDDC Manager releases that expose the saved upgrade task.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$PrecheckId,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$UpgradeId
    )

    try {
        $response = @(Invoke-VcfGetUpgradePrecheckByID -Server $Connection -UpgradeId $UpgradeId -PrecheckId $PrecheckId -ErrorAction Stop)
        if ($response.Count -ne 1 -or $response[0].Id -ne $PrecheckId -or -not $response[0].Status) {
            throw [IO.InvalidDataException]::new('SDDC Manager did not return the selected precheck.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target ([String]$Connection.Name) -Evidence "saved SDDC Manager precheck $PrecheckId"
        if ($outage) {
            return [PSCustomObject]@{ UpgradeId = $UpgradeId; TaskId = $PrecheckId; Status = $outage.Status; Finding = "$($outage.Detail) $($outage.Remediation)" }
        }
        return [PSCustomObject]@{ UpgradeId = $UpgradeId; TaskId = $PrecheckId; Status = 'Error'; Finding = 'Could not read the saved precheck from the owning SDDC Manager.' }
    }
    $manifestEvidence = ''
    $manifestSignature = 'VCF Release 9\.1\.2\.0\.25936686 not found in LCM Manifest'
    foreach ($item in @($response[0]) + @($response[0].SubTasks | Where-Object { $_ })) {
        $status = switch -Regex ([String]$item.Status) {
            '^(FAILED|TIMED[ _]OUT)$' { 'Fail'; break }
            '^SUCCESSFUL$' { 'Pass'; break }
            default { 'Warning' }
        }
        $codes = @($item.Errors.ErrorCode | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,160}$' } | Select-Object -Unique -First 15)
        $finding = ''
        if ($status -eq 'Fail' -and ($item.Errors.Message -cmatch $manifestSignature)) {
            if (-not $manifestEvidence) { $manifestEvidence = Get-VcfUpgradePrecheckSddc912ManifestEvidence -Connection $Connection }
            $finding = switch ($manifestEvidence) {
                'Release key and component build present' { 'The saved precheck looked up the component build as a VCF release key. Confirm the supported upgrade workflow with Broadcom Support.' }
                'Top-level VCF release missing' { 'Refresh the active manifest and verify that it lists VCF 9.1.2.0 before retrying.' }
                default { 'Verify the VCF release and SDDC Manager build in the active manifest before retrying.' }
            }
            $finding += ' [Troubleshoot the SDDC Manager compatibility precheck (KB 464005)](https://knowledge.broadcom.com/external/article/464005).'
        }
        [PSCustomObject]@{
            UpgradeId = $UpgradeId; TaskId = $PrecheckId; Check = Protect-VcfUpgradePrecheckLogMessage -Message ([String]$item.Name)
            NativeState = [String]$item.Status; Status = $status; DiagnosticCode = $codes -join ', '; Finding = $finding
        }
    }
}
#endregion VCF 9.1 Fleet Lifecycle evidence
