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
#region VCF Automation cluster health evidence
function Get-VcfUpgradePrecheckAutomationPrimaryVip {
    <#
        .SYNOPSIS
        Resolves the explicitly recorded Automation primary VIP.
        .DESCRIPTION
        Deduplicates primaryVip properties from Fleet cluster VIP and node metadata. Does not
        substitute an application load balancer or a node address for the platform primary VIP.
        .PARAMETER Product
        Raw Automation product from Fleet inventory.
        .OUTPUTS
        [String] Primary VIP host or empty string when unavailable or ambiguous.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationPrimaryVip -Product $product
        .NOTES
        Resolution performs no network requests.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Product
    )

    $hosts = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($node in @($Product.clusterVIP.clusterVips) + @($Product.nodes)) {
        if ($null -eq $node -or $null -eq $node.properties.primaryVip) { continue }
        if ($node.properties.primaryVip -isnot [String]) { return '' }
        $hostName = $node.properties.primaryVip.Trim().TrimEnd('.')
        $kind = [Uri]::CheckHostName($hostName)
        if ($kind -eq [UriHostNameType]::Unknown -or ($kind -eq [UriHostNameType]::Dns -and -not $hostName.Contains('.'))) { return '' }
        $null = $hosts.Add($hostName)
    }
    if ($hosts.Count -ne 1) { return '' }
    return @($hosts)[0]
}
function Get-VcfUpgradePrecheckAutomationHealthGuidance {
    <#
        .SYNOPSIS
        Interprets a synthetic check and supplies Broadcom remediation guidance.
        .DESCRIPTION
        Maps known check families and renamed identifiers to a readable subject, interpretation,
        and operator action. Unknown checks remain visible with generic investigation guidance.
        .PARAMETER Name
        Native synthetic check identifier.
        .OUTPUTS
        [PSCustomObject] Subject, Meaning and Action strings.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationHealthGuidance -Name 'platform-storage-capacity-prom'
        .NOTES
        Guidance follows Broadcom KB 389510; actions are advice only and are never executed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    $recovery = 'Check for maintenance or node replacement. Rerun after it completes; if failure persists for about 60 minutes, contact Broadcom Support with a support bundle.'
    $subject = 'Unrecognized health check'
    $meaning = 'The platform reports that this check is failing; its specific condition requires investigation.'
    $action = 'Review the native check identifier and error with Broadcom Support; do not infer a specific root cause.'
    switch -Regex ($Name) {
        'snapshot' {
            $subject = 'Cluster VM snapshots'
            $meaning = 'Snapshots or snapshot inventory problems can prevent persistent volumes from detaching during node rotation.'
            $action = 'Review cluster node snapshots in vCenter and resolve them through your approved snapshot process. If an error names a deleted VM, have Broadcom Support verify stale VM references.'
            break
        }
        'node-disk|node.*disk.*utilization' {
            $subject = 'Node disk capacity'
            $meaning = 'A node disk utilization check is failing; the documented threshold is 90%.'
            $action = 'Review node disk usage. Use the Fleet lifecycle workflow to increase local node storage if needed; resizing replaces nodes in sequence. Do not delete platform data manually.'
            break
        }
        'storage-capacity' {
            $subject = 'Persistent volume capacity'
            $meaning = 'A persistent volume capacity check is failing; the documented threshold is 90%.'
            $action = 'Identify the affected volume and use Storage Resize in Fleet Management for the affected product.'
            break
        }
        'opsmgmt-dns' {
            $subject = 'Fleet Manager DNS'
            $meaning = 'The cluster cannot verify DNS resolution of Fleet Manager.'
            $action = 'Verify Fleet Manager DNS records and the cluster DNS servers. Use Update DNS Configuration in Fleet Management if changes are required.'
            break
        }
        'vc-serviceaccount|virtualcenter-serviceaccount|vcenter.*serviceaccount' {
            $subject = 'vCenter service account'
            $meaning = 'The cluster cannot verify its service account connection to vCenter.'
            $action = 'Verify the vCenter connection and account state; follow KB 389510 Appendix 6 to reset cluster vCenter credentials through Fleet lifecycle management.'
            break
        }
        'sftp' {
            $subject = 'SFTP backup connectivity'
            $meaning = 'The configured SFTP connection or scheduled backup destination check is failing.'
            $action = 'Check SFTP reachability from the cluster, repository free space, and credentials configured in Fleet Management. Review /var/log/vrlcm for backup errors.'
            break
        }
        'vcfa.*health.*reporter|vcfa.*services' {
            $subject = 'Automation service readiness'
            $meaning = 'Automation services are not all verified ready to serve requests.'
            $action = $recovery
            break
        }
        'vidb.*ready|vidb.*synthetic' {
            $subject = 'Identity Broker readiness'
            $meaning = 'Identity Broker services are not all verified ready to serve requests.'
            $action = $recovery
            break
        }
        'package|packages|core-pds' {
            $subject = 'Platform package deployment'
            $meaning = 'A platform or application package is not verified successfully deployed.'
            $action = "$recovery Review package deployment status and the Synchronize Package guidance in KB 389510 Appendix 1."
            break
        }
        'control-plane|machines|kubeadmcontrolplane' {
            $subject = 'Control plane and cluster nodes'
            $meaning = 'Cluster node or control plane readiness is not verified.'
            $action = "$recovery Check vCenter service account health and that the required VM template remains available."
            break
        }
        'daemonsets|deployments|statefulsets|etcd|api-server|kube-api|coredns|platform-dns|networking' {
            $subject = 'Core platform services'
            $meaning = 'Required Kubernetes, DNS, networking, or workload services are not verified ready.'
            $action = "$recovery Review platform package deployment health."
            break
        }
    }
    return [PSCustomObject]@{ Subject = $subject; Meaning = $meaning; Action = $action }
}
function Get-VcfUpgradePrecheckAutomationHealthIdentity {
    <#
        .SYNOPSIS
        Names a health check from its native labels.
        .DESCRIPTION
        Preserves missing component metadata and uses the native identifier when no name is reported.
        .PARAMETER Evidence
        Native health check value.
        .PARAMETER Name
        Native check identifier.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationHealthIdentity -Name 'platform-etcd-core' -Evidence $evidence
        .NOTES
        Readable names do not establish component membership.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Object]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    $component = 'Not reported'
    $checkName = $Name
    $labels = $null
    if ($Evidence -is [PSCustomObject] -or $Evidence -is [Collections.IDictionary]) { $labels = $Evidence.labels }
    if ($labels -is [PSCustomObject] -or $labels -is [Collections.IDictionary]) {
        if ($labels.component -is [String] -and -not [String]::IsNullOrWhiteSpace($labels.component)) {
            $component = $labels.component.Trim()
            switch -Exact ($component) { 'core' { $component = 'Platform' }; 'vcfa' { $component = 'VCF Automation' } }
        }
        if ($labels.name -is [String] -and -not [String]::IsNullOrWhiteSpace($labels.name)) { $checkName = $labels.name.Trim() }
    }
    $names = @{
        'platform-api-server' = 'API server'; 'platform-control-plane' = 'Control plane'
        'platform-control-plane-nodes' = 'Control plane nodes'; 'platform-daemonsets' = 'DaemonSets'
        'platform-deployments' = 'Deployments'; 'platform-dns' = 'DNS'; 'platform-etcd' = 'etcd'
        'platform-machines' = 'Machines'; 'platform-networking-daemonsets' = 'Networking DaemonSets'
        'platform-networking-deployments' = 'Networking deployments'; 'platform-node-disk-utilization' = 'Node disk utilization'
        'platform-opsmgmt' = 'Fleet Manager DNS'; 'platform-package' = 'Platform package'
        'platform-snapshots' = 'VM snapshots'; 'platform-statefulsets' = 'StatefulSets'
        'platform-storage-capacity' = 'Persistent volume capacity'; 'platform-vc-serviceaccount' = 'vCenter service account'
        'vcfa-fqdn-prelude-default' = 'Default FQDN'; 'vcfa-services-prelude-health-reporter' = 'Service health reporter'
        'vcfa-services-prelude-package' = 'Service package'; 'vksm-services-prelude-deployments' = 'VKSM service deployments'
        'vksm-services-prelude-pods' = 'VKSM service pods'
    }
    if ($names.ContainsKey($checkName)) { $checkName = $names[$checkName] }
    return [PSCustomObject]@{ Component = $component; CheckName = $checkName }
}
function ConvertTo-VcfUpgradePrecheckAutomationHealthRow {
    <#
        .SYNOPSIS
        Projects one native health check into scalar report columns.
        .DESCRIPTION
        Requires a Boolean ok value and never renders nested service JSON. A previous error does
        not override a currently healthy state. Timestamps describe observation time, not a new poll.
        .PARAMETER Evidence
        Native check value, including malformed values for explicit Unknown findings.
        .PARAMETER Name
        Native check identifier.
        .OUTPUTS
        [PSCustomObject] Readable report row.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAutomationHealthRow -Name 'platform-etcd-core' -Evidence $evidence
        .NOTES
        Optional error text is bounded and whitespace-normalized. Timing does not establish freshness.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Object]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    $guide = Get-VcfUpgradePrecheckAutomationHealthGuidance -Name $Name
    $identity = Get-VcfUpgradePrecheckAutomationHealthIdentity -Name $Name -Evidence $Evidence
    $state = 'Unknown'
    $finding = 'No valid Boolean health state was reported.'
    $action = 'Rerun the check. If evidence remains incomplete, contact Broadcom Support with a support bundle.'
    $isObject = $Evidence -is [PSCustomObject] -or $Evidence -is [Collections.IDictionary]
    if ($isObject -and $Evidence.ok -is [Bool]) {
        if ($Evidence.ok) {
            $state = 'Pass'; $finding = ''; $action = ''
        } else {
            $state = 'Fail'; $finding = $guide.Meaning; $action = $guide.Action
            if ($Name -in @('platform-vc-serviceaccount-http', 'platform-vmsp-platform-platform-vc-serviceaccount-http') -and
                $Evidence.lastError -is [String] -and $Evidence.lastError -match 'Unexpected status code:\s*401\s+expected:\s*200|\b401 Unauthorized\b') {
                $action = 'Verify the vCenter account and certificate identity. Follow the Automation procedure on the affected cluster. Rerun the native precheck. [Repair the vCenter service account (KB 448804)](https://knowledge.broadcom.com/external/article/448804)'
            }
            if ($Evidence.lastError -is [String] -and -not [String]::IsNullOrWhiteSpace($Evidence.lastError)) {
                $errorText = [Regex]::Replace($Evidence.lastError, '\s+', ' ').Trim()
                if ($errorText -notmatch '^[\{\[]') {
                    if ($errorText.Length -gt 300) { $errorText = "$($errorText.Substring(0, 300))…" }
                    $finding = "$finding Reported error: $errorText"
                }
            }
        }
    }
    $observed = 'Unknown'
    $since = ''
    if ($state -ne 'Pass') { $since = 'Unknown' }
    foreach ($field in @('timestamp', 'lastTransitionTime')) {
        $parsed = [DateTimeOffset]::MinValue
        $hasTimestamp = $false
        if ($isObject -and ($Evidence.$field -is [DateTime] -or $Evidence.$field -is [DateTimeOffset])) {
            $parsed = [DateTimeOffset]$Evidence.$field; $hasTimestamp = $true
        } elseif ($isObject -and $Evidence.$field -is [String]) {
            $hasTimestamp = [DateTimeOffset]::TryParse($Evidence.$field, [Ref]$parsed)
        }
        if ($hasTimestamp) {
            $formatted = $parsed.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'")
            if ($field -eq 'timestamp') { $observed = $formatted }
            elseif ($state -eq 'Fail') { $since = $formatted }
        }
    }
    return [PSCustomObject]@{ Component = $identity.Component; CheckName = $identity.CheckName; Check = $Name; Status = $state; Finding = $finding; Action = $action; LastChecked = $observed; FailingSince = $since }
}
function ConvertTo-VcfUpgradePrecheckHtmlAutomationHealthRow {
    <#
        .SYNOPSIS
        Compacts Automation health evidence for report tables.
        .DESCRIPTION
        Places native identifiers and failure guidance inside the check disclosure. Other schemas pass through unchanged.
        .PARAMETER Row
        Report row to present.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlAutomationHealthRow -Row $healthRow
        .NOTES
        Matches the live and downloaded report projection.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Row
    )

    if ($null -eq $Row -or -not $Row.PSObject.Properties['CheckName'] -or -not $Row.PSObject.Properties['FailingSince']) { return $Row }
    $groups = [Collections.Generic.List[Object]]::new()
    $groups.Add([PSCustomObject]@{ label = 'Native check identifier'; items = @($Row.Check) })
    if ($Row.Status -ne 'Pass') {
        foreach ($field in @('Finding', 'Action')) {
            if ($Row.$field) { $groups.Add([PSCustomObject]@{ label = $field; items = @($Row.$field) }) }
        }
        if ($Row.Status -eq 'Fail') { $groups.Add([PSCustomObject]@{ label = 'Failing since'; items = @($Row.FailingSince) }) }
    }
    return [PSCustomObject][Ordered]@{
        Component = $Row.Component
        Check = [PSCustomObject]@{ kind = 'details'; open = ($Row.Status -ne 'Pass'); summary = $Row.CheckName; groups = @($groups.ToArray()) }
        'Last checked' = $Row.LastChecked
        Status = $Row.Status
    }
}
#endregion VCF Automation cluster health evidence
