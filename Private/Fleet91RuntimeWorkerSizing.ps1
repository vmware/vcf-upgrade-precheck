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
#region Services Runtime worker sizing
function Get-VcfUpgradePrecheckFleet91ControlPlaneVm {

    <#
        .SYNOPSIS
        Identifies a registered control-plane VM before sending guest credentials.
        .PARAMETER Node
        Registered node candidates in selection order.
        .PARAMETER Server
        Connected vCenter hosting the nodes.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91ControlPlaneVm -Node $nodes -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [Object[]]$Node,
        [Parameter(Mandatory)] [String]$Server
    )

    foreach ($candidate in $Node) {
        try {
            $vms = @(Get-VcfUpgradePrecheckVM -VmName $candidate.name -Server $Server)
        } catch {
            if ($_.FullyQualifiedErrorId -match '^Core_OutputHelper_WriteNotFoundError(?:,|$)') { continue }
            throw
        }
        if ($vms.Count -ne 1 -or $vms[0].ExtensionData.Config.Template -ne $false) { continue }
        $guest = $vms[0].ExtensionData.Guest
        if ($guest.ToolsRunningStatus -ne 'guestToolsRunning') { continue }
        $registeredIp = $null
        if ([Net.IPAddress]::TryParse([String]$candidate.ipAddress, [Ref]$registeredIp)) {
            $addresses = @($guest.IpAddress) + @($guest.Net.IpAddress)
            if ($registeredIp.IPAddressToString -notin $addresses) { continue }
        } elseif ($candidate.fqdn -notmatch '^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?$' -or $candidate.fqdn.TrimEnd('.') -ne ([String]$guest.HostName).TrimEnd('.')) {
            continue
        }
        return [PSCustomObject]@{ Vm = $vms[0]; Name = $candidate.name }
    }
}
function Get-VcfUpgradePrecheckRuntimeTemplateConnectivity {
    <#
        .SYNOPSIS
        Checks TCP 443 from a verified Runtime control-plane guest to its eligible ESX hosts.
        .PARAMETER Cluster
        Configured Runtime cluster reference from verified Fleet placement.
        .PARAMETER Credential
        Runtime control-plane guest credential.
        .PARAMETER Node
        Registered control-plane node candidates.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckRuntimeTemplateConnectivity -Cluster 'domain-c8' -Credential $credential -Node $nodes -Server 'vc.example.com'
        .NOTES
        Uses one cluster view, one batched host view, and stops guest batches on a collection failure.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$Cluster,
        [Parameter(Mandatory)] [PSCredential]$Credential,
        [Parameter(Mandatory)] [Object[]]$Node,
        [Parameter(Mandatory)] [String]$Server
    )

    $unverified = 'Could not verify the Runtime control-plane guest and the ESX hosts in its configured cluster.'
    $row = [PSCustomObject]@{ ControlPlane = ''; ESXHost = ''; Status = 'Warning'; Finding = $unverified }
    if ($Cluster -cnotmatch '^(?:ClusterComputeResource[-:])?(?<Id>domain-c[0-9]+)$') { return $row }
    $clusterId = $Matches.Id
    $selected = Get-VcfUpgradePrecheckFleet91ControlPlaneVm -Node $Node -Server $Server
    if (-not $selected) { return $row }
    $row.ControlPlane = $selected.Name
    $view = @(Get-View -Id "ClusterComputeResource-$clusterId" -Property Host -Server $Server -ErrorAction Stop)
    if ($view.Count -ne 1 -or $view[0].MoRef.Type -cne 'ClusterComputeResource' -or $view[0].MoRef.Value -cne $clusterId) { return $row }
    $references = @($view[0].Host)
    $sourceHost = $selected.Vm.ExtensionData.Runtime.Host
    $hostIds = @($references | ForEach-Object Value | Sort-Object -Unique)
    if ($references.Count -ne $hostIds.Count -or $sourceHost.Type -cne 'HostSystem' -or $sourceHost.Value -cnotin $hostIds -or
        @($references | Where-Object { $_.Type -cne 'HostSystem' -or $_.Value -cnotmatch '^host-[0-9]+$' }).Count) { return $row }
    $hosts = @(Get-View -Id @($hostIds | ForEach-Object { "HostSystem-$_" }) -Property Name, Runtime.ConnectionState, Runtime.InMaintenanceMode -Server $Server -ErrorAction Stop)
    $returned = @($hosts | ForEach-Object { $_.MoRef.Value } | Sort-Object -Unique)
    if ($hosts.Count -ne $hostIds.Count -or $returned.Count -ne $hostIds.Count -or
        @($hosts | Where-Object { $_.MoRef.Type -cne 'HostSystem' -or $_.MoRef.Value -cnotin $hostIds }).Count) { return $row }

    $targets = @($hosts | Where-Object {
            $_.Runtime.ConnectionState -eq 'connected' -and $_.Runtime.InMaintenanceMode -eq $false -and
            $_.Name -is [String] -and $_.Name -match '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.?$'
        } | ForEach-Object { $_.Name.TrimEnd('.') } | Sort-Object -Unique)
    if ($targets.Count -lt $hosts.Count) {
        [PSCustomObject]@{ ControlPlane = $selected.Name; ESXHost = ''; Status = 'Warning'; Finding = 'Some cluster hosts are unavailable for the staging test. Verify their DNS names and staging eligibility.' }
    }
    $batchSize = 8
    $action = '[Open a Broadcom Support case and reference KB 453406](https://knowledge.broadcom.com/external/article/142884)'
    for ($offset = 0; $offset -lt $targets.Count; $offset += $batchSize) {
        $batch = @($targets[$offset..([Math]::Min($offset + $batchSize, $targets.Count) - 1)])
        $list = $batch -join ' '
        $guestScript = @"
command -v timeout >/dev/null && command -v bash >/dev/null || exit 2
for host in $list; do
    timeout 3 bash -c 'exec 3<>"/dev/tcp/`$1/443"' bash "`$host" 2>/dev/null
    printf '%s\t%s\n' "`$host" "`$?"
done
"@
        try {
            $response = Invoke-VcfUpgradePrecheckVMScript -Credential $Credential -ResolvedVm $selected.Vm -VmName $selected.Name -Server $Server -ScriptText $guestScript -ToolsWaitSecs 10
            $lines = @(([String]$response.ScriptOutput).Trim() -split '\r?\n')
            if ($response.ExitCode -ne 0 -or $lines.Count -ne $batch.Count) { throw [IO.InvalidDataException]::new('Runtime guest did not return results for the batch.') }
            $observed = @{}
            foreach ($line in $lines) {
                if ($line -cnotmatch '^(?<Host>[a-zA-Z0-9.-]+)\t(?<Code>0|1|124)$' -or
                    $Matches.Host -cnotin $batch -or $observed.ContainsKey($Matches.Host)) {
                    throw [IO.InvalidDataException]::new('Runtime guest returned an invalid host result.')
                }
                $observed[$Matches.Host] = $Matches.Code
            }
            foreach ($target in $batch) {
                $status = 'Pass'
                $finding = 'The Runtime control-plane guest reached TCP port 443.'
                if ($observed[$target] -ne '0') {
                    $status = 'Warning'
                    $finding = "The Runtime control-plane guest could not connect to TCP port 443. Verify DNS and the network path from this node to the listed ESX host. $action"
                }
                [PSCustomObject]@{ ControlPlane = $selected.Name; ESXHost = $target; Status = $status; Finding = $finding }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read Runtime connectivity evidence ($($_.Exception.GetType().Name))."
            return [PSCustomObject]@{ ControlPlane = $selected.Name; ESXHost = ''; Status = 'Warning'; Finding = 'Could not finish the ESX connectivity test from the verified guest. Check VMware Tools and guest access, then rerun.' }
        }
    }
}
function Get-VcfUpgradePrecheckRuntimeWorkerSizingEvidence {

    <#
        .SYNOPSIS
        Reads the worker preset and presize marker on a verified Runtime control-plane VM.
        .DESCRIPTION
        Projects only the fields used by the KB 466798 diagnostic. The three Kubernetes reads
        address different resource kinds and stop at the first failure.
        .PARAMETER Credential
        Session-only credential for the control-plane guest.
        .PARAMETER Node
        Registered control-plane candidates in selection order.
        .PARAMETER Server
        Connected vCenter hosting the Runtime.
        .OUTPUTS
        [System.Collections.IDictionary] Sizing evidence, or no output when identity or evidence is unavailable.
        .EXAMPLE
        Get-VcfUpgradePrecheckRuntimeWorkerSizingEvidence -Credential $credential -Node @($node) -Server 'vc.example.com'
        .NOTES
        Guest operations require VMware Tools and local read access to the Runtime Kubernetes API.
        Exact VM lookups preserve per-node identity checks when an earlier candidate is unavailable.
        Only the selected VM receives credentials.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    Param (
        [Parameter(Mandatory)] [PSCredential]$Credential,
        [Parameter(Mandatory)] [Object[]]$Node,
        [Parameter(Mandatory)] [String]$Server
    )

    $selected = Get-VcfUpgradePrecheckFleet91ControlPlaneVm -Node $Node -Server $Server
    if (!$selected) { return }

    $command = @'
set -euo pipefail
clusters=$(timeout 20 sudo -n -i kubectl --kubeconfig=/etc/kubernetes/admin.conf --request-timeout=15s get kubernetescluster -n vmsp-platform -o json)
cluster=$(jq -e '.items | select(length == 1) | .[0] | {workerType:.spec.workers[0].machineType,markerPresent:((.metadata.annotations // {}) | has("vmsp.vmware.com/worker-presize")),marker:(.metadata.annotations["vmsp.vmware.com/worker-presize"] | if type == "string" then (try fromjson catch null) else null end | if type == "object" then {cpus,memory} else null end)}' <<< "$clusters")
deployment=$(timeout 20 sudo -n -i kubectl --kubeconfig=/etc/kubernetes/admin.conf --request-timeout=15s get packagedeployment vmsp-platform -n vmsp-platform -o json)
worker=$(jq -e '.spec.values.cluster.worker | select(type == "object") | {deploymentSize:.size,deploymentType:.machineType}' <<< "$deployment")
machine=$(timeout 20 sudo -n -i kubectl --kubeconfig=/etc/kubernetes/admin.conf --request-timeout=15s get machinetype management.large -n vmsp-platform -o json)
large=$(jq -e '.spec | select(type == "object") | {largeCpus:.cpus,largeMemory:.memory}' <<< "$machine")
jq -nc --argjson cluster "$cluster" --argjson worker "$worker" --argjson large "$large" '$cluster + $worker + $large'
'@
    $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($command.Replace("`r`n", "`n")))
    $scriptText = "set +x; set -o pipefail; printf '%s' '$encodedCommand' | base64 -d | bash"
    try {
        $result = Invoke-VcfUpgradePrecheckVMScript -Credential $Credential -ResolvedVm $selected.Vm -VmName $selected.Name -Server $Server -ScriptText $scriptText -ToolsWaitSecs 10
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        if ((Get-VcfApplianceErrorCategory -ErrorMessage $detail.Message) -eq 'GuestAuthenticationFailed' -or
            $detail.ExceptionTypes -match '\bInvalidGuestLogin\b') {
            throw [Security.Authentication.AuthenticationException]::new('The Runtime control-plane guest rejected the supplied credential.')
        }
        throw
    }
    if ($result.ExitCode -ne 0 -or $result.ScriptOutput -isnot [String] -or !$result.ScriptOutput -or $result.ScriptOutput.Length -gt 4096) { return }
    $data = ConvertFrom-Json -InputObject $result.ScriptOutput.Trim() -AsHashtable -Depth 6 -ErrorAction Stop
    if ($data -is [System.Collections.IDictionary]) { return $data }
}
function Get-VcfUpgradePrecheckRuntimeWorkerSizingState {

    <#
        .SYNOPSIS
        Classifies Runtime worker sizing using the read-only predicates from KB 466798.
        .DESCRIPTION
        Confirms damaged sizing or leftover annotations only from complete evidence, and
        separates those states from an intentional 9.1.0 migration.
        .PARAMETER Evidence
        Projected KubernetesCluster, PackageDeployment and management.large properties.
        .OUTPUTS
        [String] Diagnostic state.
        .EXAMPLE
        Get-VcfUpgradePrecheckRuntimeWorkerSizingState -Evidence $evidence
        .NOTES
        Worker VM capacity alone cannot establish this diagnosis.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [System.Collections.IDictionary]$Evidence
    )

    if ($Evidence.markerPresent -isnot [Bool] -or ($Evidence.largeCpus -isnot [Int64] -and $Evidence.largeCpus -isnot [Int]) -or
        $Evidence.largeCpus -le 0 -or $Evidence.largeMemory -isnot [String] -or $Evidence.largeMemory -notmatch '^\d+Gi$' -or
        [String]$Evidence.workerType -notmatch '^management\.[a-z][a-z0-9_.-]*$' -or
        [String]$Evidence.deploymentType -notmatch '^management\.[a-z][a-z0-9_.-]*$' -or
        [String]$Evidence.deploymentSize -notmatch '^[a-z][a-z0-9_.-]*$') { return 'Unknown' }

    $isLarge16 = $Evidence.largeCpus -eq 16 -and $Evidence.largeMemory -ceq '32Gi'
    $workerSettingsAgree = $Evidence.workerType -ceq $Evidence.deploymentType
    if ($Evidence.workerType -cin @('management.medium', 'management.large')) {
        $workerSettingsAgree = $workerSettingsAgree -and $Evidence.workerType -ceq "management.$($Evidence.deploymentSize)"
    }
    if (!$Evidence.markerPresent) {
        if (!$workerSettingsAgree) { return 'Conflicting worker settings' }
        if ($Evidence.workerType -ceq 'management.large' -and $isLarge16) { return 'At risk on 9.1.2 GA' }
        return 'No sizing drift detected'
    }
    if ($Evidence.marker -isnot [System.Collections.IDictionary] -or ($Evidence.marker.cpus -isnot [Int64] -and $Evidence.marker.cpus -isnot [Int])) {
        return 'Unknown'
    }
    if ($Evidence.marker.cpus -eq 12 -and $Evidence.marker.memory -ceq '24Gi') {
        if (!$workerSettingsAgree) { return 'Conflicting worker settings' }
        if ($Evidence.workerType -ceq 'management.medium') { return 'Migrated from 9.1.0' }
        return 'Migrated and resized'
    }
    if ($Evidence.marker.cpus -ne 16 -or $Evidence.marker.memory -cne '32Gi' -or !$isLarge16 -or
        $Evidence.workerType -cnotin @('management.medium', 'management.large')) { return 'Unknown' }
    if ($Evidence.workerType -ceq 'management.large' -and $Evidence.deploymentType -ceq 'management.large' -and $Evidence.deploymentSize -ceq 'large') {
        return 'Leftover annotation'
    }
    return 'Damaged sizing'
}
function Test-VcfFleet91RuntimeWorkerSizing {

    <#
        .SYNOPSIS
        Assesses worker sizing on registered VCF Services Runtime clusters.
        .DESCRIPTION
        Matches each Runtime to its owning instance and uses one registered control-plane
        node to collect the Kubernetes evidence. Missing access produces an unverified result.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .PARAMETER Instance
        Registered SDDC Lifecycle instances.
        .PARAMETER RuntimeGuestCredentialByFqdn
        Session-only control-plane credentials keyed by registered Runtime FQDN.
        .PARAMETER SddcManager
        Selected manager identities and session credentials.
        .PARAMETER TemplateConnectivity
        Checks template staging connectivity from the same verified Runtime scope.
        .OUTPUTS
        [PSCustomObject[]] Per-Runtime worker sizing findings.
        .EXAMPLE
        Test-VcfFleet91RuntimeWorkerSizing -Connection $connection -Instance $instances -SddcManager $managers
        .NOTES
        A finding describes current sizing and conditional risk on 9.1.2 GA, independently of the selected patch plan.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [Hashtable]$RuntimeGuestCredentialByFqdn = @{},
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @(),
        [Parameter()] [Switch]$TemplateConnectivity
    )

    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection | Where-Object componentType -eq 'VSP')
    $contexts = @{}
    $rows = [Collections.Generic.List[Object]]::new()
    $workspace = @(
        foreach ($registration in $Instance) {
            foreach ($runtime in @($registration.vspClusters | Where-Object type -eq 'MANAGEMENT')) {
                [PSCustomObject]@{ Runtime = $runtime; Registration = $registration }
            }
        }
    )
    if (!$workspace.Count) {
        return [PSCustomObject]@{ Runtime = ''; State = 'Unverified'; Status = 'Warning'; Finding = 'Fleet Lifecycle returned no registered management Runtime.' }
    }
    try {
        foreach ($group in @($workspace | Group-Object -Property { ([String]$_.Runtime.fqdn).TrimEnd('.') })) {
            $runtime = $group.Group[0].Runtime
            $registration = $group.Group[0].Registration
            $fqdn = $group.Name
            $row = [PSCustomObject]@{
                Runtime = $fqdn; WorkerType = ''; PackageWorkerType = ''; PackageWorkerSize = ''
                State = 'Unverified'; Status = 'Warning'; Finding = 'Fleet Lifecycle did not identify a unique Runtime and owning vCenter.'
            }
            if ($TemplateConnectivity) {
                $row = [PSCustomObject]@{ Runtime = $fqdn; ControlPlane = ''; ESXHost = ''; Status = 'Warning'; Finding = $row.Finding }
            }
            $rows.Add($row)
            $records = @($components | Where-Object { $runtime.id -and $_.id -eq $runtime.id -and $_.sddcLcmId -eq $registration.id })
            $server = ([String]$registration.vcenter.fqdn).TrimEnd('.')
            if (!$fqdn -or !$server -or $records.Count -ne 1 -or $group.Count -ne 1) { continue }
            if ($records[0].vcenter.fqdn -and ([String]$records[0].vcenter.fqdn).TrimEnd('.') -ne $server) { continue }

            $credential = $RuntimeGuestCredentialByFqdn[$fqdn]
            $row.Finding = 'Supply the Runtime control-plane guest credential in RuntimeGuestCredentialByFqdn.'
            if ($credential -isnot [PSCredential]) { continue }

            $owner = ([String]$registration.sddcGroupFqdn).TrimEnd('.')
            $managers = @($SddcManager | Where-Object { $owner -and ([String]$_.Fqdn).TrimEnd('.') -eq $owner })
            $nodes = @($records[0].nodes | Where-Object { $_.nodeType -eq 'control-plane' -and $_.name -and ($_.ipAddress -or $_.fqdn) } | Sort-Object -Property name)
            $row.Finding = 'Could not identify the owning SDDC Manager or a registered control-plane node.'
            if ($managers.Count -ne 1 -or !$nodes.Count) { continue }

            $row.Finding = 'Could not read worker sizing from the verified control-plane guest. Check VMware Tools, guest access, and Kubernetes read permissions.'
            if ($TemplateConnectivity) { $row.Finding = 'Could not connect to the owning vCenter or verify the Runtime guest. Check vCenter access and VMware Tools.' }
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
                if (!$contexts[$owner].IsConnected) { continue }
                $context = $contexts[$owner].Context
                Connect-VcfUpgradePrecheckVCenter -Context $context -Fqdn $server -Quiet
                if ($TemplateConnectivity) {
                    $row.Finding = 'Could not verify the configured Runtime cluster or its owning vCenter.'
                    $runtimeId = [Guid]::Empty
                    if (-not [Guid]::TryParse([String]$runtime.id, [Ref]$runtimeId) -or $runtimeId -eq [Guid]::Empty) { continue }
                    $config = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "/fleet-lcm/v1/components/$runtimeId/config"
                    if (([String]$config.placement.vcenter.fqdn).TrimEnd('.') -ine $server -or -not $config.placement.cluster) { continue }
                    $connectivity = @(Get-VcfUpgradePrecheckRuntimeTemplateConnectivity -Cluster $config.placement.cluster -Credential $credential -Node $nodes -Server $server)
                    if ($connectivity.Count -eq 0) { continue }
                    $rows.RemoveAt($rows.Count - 1)
                    foreach ($checkRow in $connectivity) {
                        $rows.Add([PSCustomObject]@{ Runtime = $fqdn; ControlPlane = $checkRow.ControlPlane; ESXHost = $checkRow.ESXHost; Status = $checkRow.Status; Finding = $checkRow.Finding })
                    }
                    continue
                }
                $evidence = Get-VcfUpgradePrecheckRuntimeWorkerSizingEvidence -Credential $credential -Node $nodes -Server $server
                if ($null -eq $evidence) { continue }
                $row.State = Get-VcfUpgradePrecheckRuntimeWorkerSizingState -Evidence $evidence
                if ($row.State -ne 'Unknown') {
                    $row.WorkerType = $evidence.workerType
                    $row.PackageWorkerType = $evidence.deploymentType
                    $row.PackageWorkerSize = $evidence.deploymentSize
                }
                switch ($row.State) {
                    'Damaged sizing' { $row.Status = 'Fail'; $row.Finding = 'Confirmed worker sizing drift. Follow KB 466798 with Broadcom Support before the next Runtime upgrade.' }
                    'Leftover annotation' { $row.Finding = 'Both worker settings are large, but the 16 vCPU / 32 GiB annotation remains. Review KB 466798 before upgrading.' }
                    'At risk on 9.1.2 GA' { $row.Finding = 'Worker settings are currently undamaged. An upgrade to 9.1.2 GA can reintroduce sizing drift. Review KB 466798 before that upgrade.' }
                    'Migrated and resized' { $row.Finding = 'These workers were resized after migration from 9.1.0. An upgrade to 9.1.2 GA can revert the resize.' }
                    'Conflicting worker settings' { $row.Finding = 'Worker sizing is unverified because the KubernetesCluster and PackageDeployment disagree. Rerun after the Runtime finishes applying its configuration.' }
                    'Migrated from 9.1.0' { $row.Status = 'Pass'; $row.Finding = 'Worker sizing matches the intentional 9.1.0 migration.' }
                    'No sizing drift detected' { $row.Status = 'Pass'; $row.Finding = 'The Runtime does not show the worker sizing condition documented in KB 466798.' }
                    default { $row.Finding = 'Worker sizing evidence is incomplete or does not match a documented state. Review KB 466798 with Broadcom Support.' }
                }
            } catch [Security.Authentication.AuthenticationException] {
                $row.Finding = 'The Runtime control-plane guest rejected the supplied credential. Verify the Runtime guest credential, then rerun the check.'
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not verify Runtime guest evidence ($($_.Exception.GetType().Name))."
            }
        }
    } finally {
        foreach ($entry in $contexts.Values) { Disconnect-VcfUpgradePrecheckAll -Context $entry.Context }
    }
    return $rows.ToArray()
}
function Test-VcfFleet91RuntimeTemplateConnectivity {
    <#
        .SYNOPSIS
        Checks the Runtime-to-ESX TCP connection used for template staging.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .PARAMETER Instance
        Registered SDDC Lifecycle instances.
        .PARAMETER RuntimeGuestCredentialByFqdn
        Session-only control-plane credentials keyed by registered Runtime FQDN.
        .PARAMETER SddcManager
        Selected manager identities and session credentials.
        .EXAMPLE
        Test-VcfFleet91RuntimeTemplateConnectivity -Connection $connection -Instance $instances -SddcManager $managers
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [Hashtable]$RuntimeGuestCredentialByFqdn = @{},
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @()
    )

    Test-VcfFleet91RuntimeWorkerSizing @PSBoundParameters -TemplateConnectivity
}
#endregion
