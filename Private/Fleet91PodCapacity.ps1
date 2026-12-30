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
#region Fleet 9.1 Pod Capacity
function Get-VcfUpgradePrecheckFleet91PodCapacityEvidence {

    <#
        .SYNOPSIS
        Reads pod capacity and support-bundle jobs on a verified control-plane guest.
        .PARAMETER Automation
        Uses the default Kubernetes context on the standalone Automation guest.
        .PARAMETER Credential
        Session-only guest credential.
        .PARAMETER Node
        Registered control-plane nodes.
        .PARAMETER Server
        Connected vCenter hosting the nodes.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PodCapacityEvidence -Credential $credential -Node $nodes -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Collections.IDictionary])]
    Param (
        [Parameter()] [Switch]$Automation,
        [Parameter(Mandatory)] [PSCredential]$Credential,
        [Parameter(Mandatory)] [Object[]]$Node,
        [Parameter(Mandatory)] [String]$Server
    )

    $selected = Get-VcfUpgradePrecheckFleet91ControlPlaneVm -Node $Node -Server $Server
    if (!$selected) { return }

    $command = @'
set -euo pipefail
kube_read() {
    timeout 20 sudo -n -i kubectl --kubeconfig=/etc/kubernetes/admin.conf --request-timeout=15s get "$@" -o json
}
nodes=$(kube_read nodes | jq -ce '.items | select(type == "array") | map({name:.metadata.name, limit:.status.allocatable.pods})')
pods=$(kube_read pods --all-namespaces | jq -ce '
    .items | select(type == "array") |
    {
      scheduled: ([.[] | select(.spec.nodeName and (.status.phase != "Succeeded" and .status.phase != "Failed"))] |
        group_by(.spec.nodeName) | map({name:.[0].spec.nodeName,count:length})),
      pending: ([.[] | select(.status.phase == "Pending" and (.spec.nodeName | not)) |
        select(.status.reason == "OutOfPods" or any(.status.conditions[]?; .type == "PodScheduled" and .status == "False" and
          .reason == "Unschedulable" and ((.message // "") | test("\\bToo many pods\\b"))))] | length)
    }')
jobs=null
if workloads=$(kube_read cronjobs,jobs --all-namespaces 2>/dev/null | jq -ce '
    .items | select(type == "array") |
    [.[] | select(.kind == "CronJob" and .metadata.uid and .metadata.name == "support-bundle-cluster-info-dump" and
      (.metadata.namespace == "vmsp-platform" or .metadata.namespace == "prelude")) |
      {uid:.metadata.uid, namespace:.metadata.namespace}] as $owners |
    [.[] | select(.kind == "Job") | . as $job |
      select(any($owners[]; .namespace == $job.metadata.namespace and
        (.uid as $uid | any($job.metadata.ownerReferences[]?; .kind == "CronJob" and .controller == true and .uid == $uid)))) |
      select(all(.status.conditions[]?; .status != "True" or (.type != "Complete" and .type != "Failed"))) |
      {owner:([.metadata.ownerReferences[] | select(.kind == "CronJob" and .controller == true) | .uid][0]),
        started:(try ((.status.startTime // .metadata.creationTimestamp) | fromdateiso8601) catch null)}]'); then
    jobs=$workloads
fi
jq -nc --argjson nodes "$nodes" --argjson pods "$pods" --argjson jobs "$jobs" '{nodes:$nodes, jobs:$jobs} + $pods'
'@
    if ($Automation) { $command = $command.Replace('--kubeconfig=/etc/kubernetes/admin.conf ', '') }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($command.Replace("`r`n", "`n")))
    $scriptText = "set +x; set -o pipefail; printf '%s' '$encoded' | base64 -d | bash"
    $result = Invoke-VcfUpgradePrecheckVMScript -Credential $Credential -ResolvedVm $selected.Vm -VmName $selected.Name -Server $Server -ScriptText $scriptText -ToolsWaitSecs 10
    if ($result.ExitCode -ne 0 -or $result.ScriptOutput -isnot [String] -or !$result.ScriptOutput -or $result.ScriptOutput.Length -gt 65536) { return }
    $data = ConvertFrom-Json -InputObject $result.ScriptOutput.Trim() -AsHashtable -Depth 6 -ErrorAction Stop
    if ($data -is [Collections.IDictionary]) { return $data }
}
function Get-VcfUpgradePrecheckFleet91PodCapacityFinding {

    <#
        .SYNOPSIS
        Reports current scheduling failures and corroborated support-bundle backlog.
        .PARAMETER Evidence
        Projected Kubernetes node, pod, and job data.
        .PARAMETER Version
        Installed component version from Fleet Lifecycle.
        .PARAMETER Fqdn
        Registered cluster name.
        .PARAMETER Now
        Time used to calculate the age of active jobs.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PodCapacityFinding -Evidence $data -Version '9.1.0.0' -Fqdn 'runtime.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [Collections.IDictionary]$Evidence,
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$Version,
        [Parameter(Mandatory)] [String]$Fqdn,
        [Parameter()] [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )

    $timeLimit = $Now.AddHours(-1).ToUnixTimeSeconds()
    $scheduled = @{}
    $full = [Collections.Generic.List[String]]::new()
    $complete = $Evidence.scheduled -is [Array] -and $Evidence.nodes -is [Array] -and $Evidence.nodes.Count -gt 0
    foreach ($item in $Evidence.scheduled) {
        if (!$item.name -or $item.count -isnot [ValueType] -or $item.count -lt 1 -or $scheduled.ContainsKey($item.name)) {
            $complete = $false
            continue
        }
        $scheduled[$item.name] = $item.count
    }
    $nodeNames = [Collections.Generic.HashSet[String]]::new()
    foreach ($node in $Evidence.nodes) {
        $limit = 0
        if (!$node.name -or -not $nodeNames.Add($node.name) -or -not [Int]::TryParse([String]$node.limit, [Ref]$limit) -or $limit -lt 1) {
            $complete = $false
            continue
        }
        $count = [Int]$scheduled[$node.name]
        if ($count -ge $limit) { $full.Add("$($node.name) ($count/$limit)") }
    }
    foreach ($nodeName in $scheduled.Keys) { if (!$nodeNames.Contains($nodeName)) { $complete = $false } }
    $pending = 0
    if (-not [Int]::TryParse([String]$Evidence.pending, [Ref]$pending) -or $pending -lt 0) { $complete = $false }
    if ($pending -gt 0) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Fail'; Finding = "Kubernetes reports a pod limit for $pending pending pod(s). Review node pod limits and workload placement before upgrading." }
    }
    if ($complete -and $full.Count) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Warning'; Finding = "Nodes at or above their pod limits: $($full -join ', '). Free pod slots or add capacity before upgrading." }
    }
    if (!$complete) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Warning'; Finding = 'Could not verify all node pod limits. Check Kubernetes access and rerun the check.' }
    }

    $jobReadComplete = $Evidence.jobs -is [Array]
    $overdue = @{}
    if ($Version -match '^9\.1\.0\.0(?:[.-][0-9]{6,})?$') {
        foreach ($job in $Evidence.jobs) {
            $started = 0L
            if (!$job.owner -or -not [Long]::TryParse([String]$job.started, [Ref]$started) -or $started -le 0) { $jobReadComplete = $false; continue }
            if ($started -lt $timeLimit) { $overdue[$job.owner]++ }
        }
    }
    $backlog = ($overdue.Values | Where-Object { $_ -ge 2 } | Measure-Object -Sum).Sum
    if ($backlog) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Warning'; Finding = "$backlog unfinished support-bundle-cluster-info-dump jobs have been unfinished for over an hour. Follow KB 450243 for the workaround and fixed releases."; Kb = 'https://knowledge.broadcom.com/external/article/450243' }
    }
    if (!$jobReadComplete) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Warning'; Finding = 'Could not verify support-bundle jobs. Check Kubernetes access and rerun the check.' }
    }
    if ($complete -and $jobReadComplete -and !$pending -and !$full.Count -and !$backlog) {
        [PSCustomObject]@{ Cluster = $Fqdn; Status = 'Pass'; Finding = "Checked $($nodeNames.Count) Kubernetes node(s). No node is at its pod limit and no pending pods report a pod limit." }
    }
}
function Get-VcfUpgradePrecheckFleet91PodCapacityTarget {

    <#
        .SYNOPSIS
        Maps Runtime and Automation Kubernetes clusters to their registered owners.
        .PARAMETER Component
        Fleet Lifecycle component inventory.
        .PARAMETER Instance
        SDDC Lifecycle registrations.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PodCapacityTarget -Component $components -Instance $instances
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Component,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance
    )

    $requested = [Collections.Generic.List[Object]]::new()
    foreach ($registration in $Instance) {
        foreach ($runtime in @($registration.vspClusters | Where-Object type -eq 'MANAGEMENT')) {
            $records = @($Component | Where-Object { $_.componentType -eq 'VSP' -and $runtime.id -and $_.id -eq $runtime.id -and $_.sddcLcmId -eq $registration.id })
            $requested.Add([PSCustomObject]@{ Fqdn = $runtime.fqdn; Record = $records; Owner = $registration; Server = $registration.vcenter.fqdn })
        }
    }
    $clusterIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($runtime in $requested) {
        if ($runtime.Record.Count -eq 1) { $null = $clusterIds.Add("$($runtime.Record[0].sddcLcmId)/$($runtime.Record[0].id)") }
    }
    foreach ($automation in @($Component | Where-Object componentType -eq 'VCFA')) {
        $records = @($automation)
        $fqdn = $automation.fqdn
        if ($automation.deploymentType -eq 'VSP' -or $automation.vspCluster.id) {
            $clusterId = "$($automation.sddcLcmId)/$($automation.vspCluster.id)"
            if ($clusterIds.Contains($clusterId)) { continue }
            $records = @($Component | Where-Object {
                $_.componentType -eq 'VSP' -and $automation.vspCluster.id -and $_.id -eq $automation.vspCluster.id -and $_.sddcLcmId -eq $automation.sddcLcmId
            })
            if ($records.Count -eq 1) {
                $fqdn = $records[0].fqdn
                $null = $clusterIds.Add($clusterId)
            }
        }
        $owners = @($Instance | Where-Object { $automation.sddcLcmId -and $_.id -eq $automation.sddcLcmId })
        $requested.Add([PSCustomObject]@{ Fqdn = $fqdn; Record = $records; Owner = $owners; Server = $records.vcenter.fqdn | Select-Object -First 1 })
    }
    foreach ($group in @($requested | Group-Object -Property { ([String]$_.Fqdn).TrimEnd('.') })) {
        $target = $group.Group[0]
        $fqdn = $group.Name
        $server = ([String]$target.Server).TrimEnd('.')
        $entry = [PSCustomObject]@{ Fqdn = $fqdn; Record = $null; Server = $server; Owner = ''; Nodes = @() }
        if ($fqdn -and $server -and $group.Count -eq 1 -and @($target.Owner).Count -eq 1 -and $target.Record.Count -eq 1) {
            $record = $target.Record[0]
            $owner = @($target.Owner)[0]
            if (!$record.vcenter.fqdn -or ([String]$record.vcenter.fqdn).TrimEnd('.') -eq $server) {
                $entry.Record = $record
                $entry.Owner = ([String]$owner.sddcGroupFqdn).TrimEnd('.')
                $entry.Nodes = @($record.nodes | Where-Object {
                    $_.nodeType -in @('control-plane', 'control_plane') -and $_.name -and ($_.ipAddress -or $_.fqdn) -and
                    (!$_.sddcLcmId -or $_.sddcLcmId -eq $owner.id)
                } | Sort-Object -Property name)
            }
        }
        $entry
    }
}
function Test-VcfFleet91PodCapacity {

    <#
        .SYNOPSIS
        Checks node pod limits and support-bundle job backlog in registered clusters.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .PARAMETER Instance
        Registered SDDC Lifecycle instances.
        .PARAMETER RuntimeGuestCredentialByFqdn
        Session-only guest credentials keyed by registered Kubernetes cluster FQDN.
        .PARAMETER SddcManager
        Selected SDDC Manager identities and credentials.
        .EXAMPLE
        Test-VcfFleet91PodCapacity -Connection $connection -Instance $instances -SddcManager $managers -RuntimeGuestCredentialByFqdn $credentials
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [Hashtable]$RuntimeGuestCredentialByFqdn = @{},
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @()
    )

    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection)
    $targets = @(Get-VcfUpgradePrecheckFleet91PodCapacityTarget -Component $components -Instance $Instance)
    if (!$targets.Count) {
        return [PSCustomObject]@{ Cluster = ''; Status = 'Warning'; Finding = 'Fleet Lifecycle returned no registered Runtime or Automation clusters.' }
    }
    $contexts = @{}
    try {
        foreach ($target in $targets) {
            $row = [PSCustomObject]@{ Cluster = $target.Fqdn; Status = 'Warning'; Finding = 'Verify the cluster registration, owning SDDC Manager, vCenter, and control-plane nodes in Fleet Lifecycle.' }
            $owner = $target.Owner
            $managers = @($SddcManager | Where-Object { $owner -and ([String]$_.Fqdn).TrimEnd('.') -eq $owner })
            if ($managers.Count -ne 1 -or !$target.Nodes.Count) { $row; continue }
            $credential = $RuntimeGuestCredentialByFqdn[$target.Fqdn]
            if ($credential -isnot [PSCredential]) {
                $row.Finding = 'Supply the control-plane guest credential in RuntimeGuestCredentialByFqdn to check pod capacity.'
                $row
                continue
            }
            $row.Finding = 'Could not read pod capacity. Verify VMware Tools, the guest credential, and Kubernetes read permissions.'
            try {
                if (!$contexts.ContainsKey($owner)) {
                    $context = New-VcfUpgradePrecheckContext
                    $context.Mode = 'VCF9'
                    $context.AllowInsecureTls = [Bool]$Connection.AllowInsecureTls
                    $contexts[$owner] = @{ Context = $context; IsConnected = $false }
                    $manager = $managers[0]
                    Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $manager.Fqdn -User $manager.Username -Password $manager.Password -IgnoreInvalidCertificate:$context.AllowInsecureTls
                    $contexts[$owner].IsConnected = $true
                }
                if (!$contexts[$owner].IsConnected) { $row; continue }
                Connect-VcfUpgradePrecheckVCenter -Context $contexts[$owner].Context -Fqdn $target.Server -Quiet
                $evidence = Get-VcfUpgradePrecheckFleet91PodCapacityEvidence -Credential $credential -Node $target.Nodes -Server $target.Server -Automation:($target.Record.componentType -eq 'VCFA')
                if ($null -eq $evidence) { $row; continue }
                Get-VcfUpgradePrecheckFleet91PodCapacityFinding -Evidence $evidence -Version ([String]$target.Record.version) -Fqdn $target.Fqdn
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not verify Kubernetes pod capacity ($($_.Exception.GetType().Name))."
                $row
            }
        }
    } finally {
        foreach ($entry in $contexts.Values) { Disconnect-VcfUpgradePrecheckAll -Context $entry.Context }
    }
}
#endregion
