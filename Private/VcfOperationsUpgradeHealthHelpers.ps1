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
#region Operations upgrade health evidence
function Get-VcfUpgradePrecheckAriaOpsReadinessTarget {
    <#
        .SYNOPSIS
        Resolves configured Aria Operations targets for CASA and GuestOS checks.
        .PARAMETER Context
        The current scan context.
        .OUTPUTS
        [Object[]] Configured appliance targets with their session credentials.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaOpsReadinessTarget -Context $context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    foreach ($endpoint in @($Context.AriaOpsEndpoints | Where-Object { $_ })) {
        $credential = $Context.AriaOpsEndpointCredentials[$endpoint.Fqdn]
        $connectError = $null
        if (-not $credential) { $connectError = 'Aria Operations credential is unavailable.' }
        $credentialInfo = [PSCustomObject]@{ Fqdn = $endpoint.Fqdn; Credential = $credential; AllowInsecureTls = $Context.AllowInsecureTls }
        [PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; CredentialInfo = $credentialInfo; ConnectError = $connectError }
    }
}
function Get-VcfUpgradePrecheckOperationsPakReadinessRow {
    <#
        .SYNOPSIS
        Asks the Operations appliance if it can install an upgrade package.
        .PARAMETER CasaParameter
        Connection parameters for CASA.
        .OUTPUTS
        [PSCustomObject] The package installation readiness finding.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPakReadinessRow -CasaParameter $query
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$CasaParameter
    )

    $path = '/casa/status/cluster/consistent_state/operations/PAK_INSTALL'
    $status = 'Warning'
    $state = 'Could not verify whether the cluster can install an upgrade package. Check access to the admin interface and review Software Update.'
    $response = $null
    try {
        $response = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path $path
    } catch {
        if ([Int]$_.Exception.Response.StatusCode -eq 500 -and $_.ErrorDetails.Message) {
            try { $response = ConvertFrom-Json -InputObject $_.ErrorDetails.Message -ErrorAction Stop } catch {
                Write-LogMessage -Type DEBUG -Message 'CASA returned an unreadable package readiness response.'
            }
        }
    }

    $operation = $null
    if ($response.operations -is [PSCustomObject]) {
        $operation = $response.operations.PSObject.Properties['PAK_INSTALL']
    }
    if ($response.is_in_consistent_state -is [Bool] -and $operation) {
        $errorKey = [String]$operation.Value.error_message_key
        if ($response.is_in_consistent_state -and $null -eq $operation.Value) {
            $status = 'Pass'
            $state = 'The cluster can start package installation.'
        } elseif (-not $response.is_in_consistent_state -and $errorKey -match '^upgrade[.]verification[.][a-z_]+$') {
            $status = 'Fail'
            $state = switch ($errorKey) {
                'upgrade.verification.ha_in_transition_state' { 'Wait for the high availability transition to finish.' }
                'upgrade.verification.cluster_initializing' { 'Wait for cluster initialization to finish.' }
                'upgrade.verification.cluster_installation_in_progress' { 'Wait for cluster installation to finish.' }
                'upgrade.verification.cluster_online_inconsistent_state' { 'Wait for the cluster to finish going online or offline.' }
                'upgrade.verification.cluster_removing_node' { 'Wait for node removal to finish.' }
                'upgrade.verification.pak_installation_active' { 'Wait for the active package installation to finish.' }
                'upgrade.verification.pak_uninstall_active' { 'Wait for the active package uninstall to finish.' }
                'upgrade.verification.slices_not_in_consistent_states' { 'Bring all nodes to the same online or offline state.' }
                default { 'Review the cluster and Software Update status in the admin interface.' }
            }
            $state = "CASA rejected package installation. $state"
        }
    }
    return [PSCustomObject]@{ Node = 'Cluster'; Check = 'Package installation readiness'; State = $state; Status = $status }
}
function Get-VcfUpgradePrecheckOperationsCloudProxyHealthRow {
    <#
        .SYNOPSIS
        Reads Cloud Proxy upgrade activity reported by the cluster.
        .PARAMETER CasaParameter
        Connection parameters for CASA.
        .OUTPUTS
        [Object[]] Cloud Proxy upgrade activity findings.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsCloudProxyHealthRow -CasaParameter $query
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$CasaParameter
    )

    try {
        $response = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path '/casa/saas/v1/cloudproxies'
        $proxies = $response.cloudproxies
        if ($proxies -isnot [PSCustomObject]) {
            throw [IO.InvalidDataException]::new('CASA returned no Cloud Proxy inventory.')
        }
    } catch {
        return [PSCustomObject]@{ Node = 'Cluster'; Check = 'Cloud Proxy upgrade activity'; State = 'Could not verify Cloud Proxy upgrade activity.'; Status = 'Warning' }
    }
    foreach ($entry in $proxies.PSObject.Properties) {
        $proxy = $entry.Value
        if ($proxy.role -eq 'REMOTE_COLLECTOR') { continue }
        $label = if ($proxy.hostname) { [String]$proxy.hostname } elseif ($proxy.name) { [String]$proxy.name } else { $entry.Name }
        $upgrade = $proxy.upgrade_status
        if ($upgrade.certificate_renew_status -eq 'RUNNING' -and -not $upgrade.certificate_renew_end_time) {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy certificate renewal'; State = 'Renewal is running. If it stalls, verify the status on the proxy before retrying the upgrade.'; Status = 'Warning' }
        } elseif ($upgrade.status -eq 'OUT_OF_SUPPORT') {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy compatibility'; State = 'CASA reports this proxy as out of support. Deploy a supported proxy and move collection to prevent Fleet registration failures.'; Status = 'Warning' }
        } elseif ($upgrade.download_status -eq 'FAIL_NO_SPACE_FOR_PAK_DOWNLOAD') {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy package download'; State = 'The proxy reported insufficient download space. Check its filesystems before retrying.'; Status = 'Warning' }
        } elseif ($upgrade.status -eq 'FAIL') {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy upgrade activity'; State = 'The reported proxy upgrade failed. Review its upgrade status and logs.'; Status = 'Warning' }
        } elseif ($upgrade.status -eq 'RUNNING') {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy upgrade activity'; State = 'An upgrade is running. Wait for it to finish and verify collection before retrying.'; Status = 'Warning' }
        } elseif ($upgrade.status -notin @('NONE', 'SUCCESS')) {
            [PSCustomObject]@{ Node = $label; Check = 'Cloud Proxy upgrade activity'; State = 'CASA returned no upgrade status. Check upgrade activity on the proxy.'; Status = 'Warning' }
        }
    }
}
function Get-VcfUpgradePrecheckOperationsClusterActivityRow {
    <#
        .SYNOPSIS
        Reads HA synchronization and cluster rebalance status.
        .PARAMETER CasaParameter
        Connection parameters for the configured CASA endpoint.
        .OUTPUTS
        [Object[]] Readiness evidence for each cluster activity.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsClusterActivityRow -CasaParameter $query
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$CasaParameter
    )

    $paths = [ordered]@{ 'Cluster rebalance' = '/casa/status/rebalance/cluster'; 'HA synchronization' = '/casa/status/sync/cluster' }
    foreach ($check in $paths.Keys) {
        try {
            if ($check -eq 'HA synchronization') {
                $ha = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path '/casa/config/cluster/ha'
                if ($ha.ha_state -eq 'DISABLED') {
                    [PSCustomObject]@{ Node = 'Cluster'; Check = $check; State = 'HA disabled'; Status = 'Pass' }
                    continue
                }
                if ($ha.ha_state -ne 'ENABLED') { throw [IO.InvalidDataException]::new('HA state was not verified.') }
                $active = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path $paths[$check]).Count -gt 0
            } else {
                $rebalance = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path $paths[$check]
                if ($null -eq $rebalance -or $rebalance -isnot [PSCustomObject]) { throw [IO.InvalidDataException]::new('Rebalance status was not returned.') }
                $active = $null -ne $rebalance.percent_complete -or -not [String]::IsNullOrWhiteSpace($rebalance.status_description)
            }
            $status = if ($active) { 'Warning' } else { 'Pass' }
            $state = if ($active) { 'In progress' } else { 'No activity reported by CASA' }
            [PSCustomObject]@{ Node = 'Cluster'; Check = $check; State = $state; Status = $status }
        } catch {
            [PSCustomObject]@{ Node = 'Cluster'; Check = $check; State = 'Unverified'; Status = 'Warning' }
        }
    }
}
function Get-VcfUpgradePrecheckOperationsNodeNetworkRow {
    <#
        .SYNOPSIS
        Compares cluster NTP configurations and reads node reachability from the primary.
        .PARAMETER CasaParameter
        Connection parameters for the configured CASA endpoint.
        .PARAMETER Node
        Validated CASA deployment inventory.
        .OUTPUTS
        [Object[]] Per-node readiness evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsNodeNetworkRow -CasaParameter $query -Node $inventory
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$CasaParameter,
        [Parameter(Mandatory = $true)] [Object[]]$Node
    )

    $ntp = @()
    try { $ntp = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path '/casa/sysadmin/nodes/ntp') } catch {
        Write-LogMessage -Type DEBUG -Message 'Could not retrieve Operations NTP configuration from CASA.'
    }
    $primary = [System.Collections.Generic.List[String]]::new()
    $eligible = [System.Collections.Generic.List[String]]::new()
    foreach ($nodeInfo in $Node) {
        $address = $nodeInfo.slice_address
        try {
            $roleStatus = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path "/casa/deployment/slice/role/status/$($nodeInfo.slice_uuid)"
            $roles = @(Get-VcfUpgradePrecheckOperationsEnabledRoleName -RoleStatus $roleStatus)
            if ('ADMIN' -in $roles -and 'REPLICA' -notin $roles) { $primary.Add($address) }
            if ('ONE_WAY_REMOTE_COLLECTOR' -notin $roles) { $eligible.Add($address) }
        } catch {
            [PSCustomObject]@{ Node = $address; Check = 'NTP configuration'; State = 'Node role unverified'; Status = 'Warning' }
        }
    }
    $reference = @()
    $orderedAddresses = @($ntp | ForEach-Object { $_.nodeAddress } | Where-Object { $_ -in $eligible } | Select-Object -Unique)
    $orderedAddresses += @($eligible | Where-Object { $_ -notin $orderedAddresses })
    foreach ($address in $orderedAddresses) {
        try {
            $config = @($ntp | Where-Object { $_.nodeAddress -eq $address })
            if ($config.Count -ne 1) { throw [IO.InvalidDataException]::new('NTP configuration was not uniquely identified.') }
            $timeServers = $config[0].ntpConfigDocument.time_servers
            if ($null -eq $timeServers) { throw [IO.InvalidDataException]::new('NTP server data was not returned.') }
            $servers = @($timeServers |
                ForEach-Object { $_.address } | Where-Object { $_ -is [String] -and -not [String]::IsNullOrWhiteSpace($_) })
            $status = 'Pass'
            $state = $servers -join ', '
            if ($servers.Count -eq 0) {
                $status = 'Warning'
                $state = 'No NTP servers configured'
            } elseif ($reference.Count -eq 0) {
                $reference = $servers
            } elseif (@($servers | Where-Object { $_ -in $reference }).Count -eq 0) {
                $status = 'Warning'
                $state = "No server in common with the reference node ($($reference -join ', ')). Reported: $state"
            }
            [PSCustomObject]@{ Node = $address; Check = 'NTP configuration'; State = $state; Status = $status }
        } catch {
            [PSCustomObject]@{ Node = $address; Check = 'NTP configuration'; State = 'Unverified'; Status = 'Warning' }
        }
    }
    if ($primary.Count -ne 1) {
        [PSCustomObject]@{ Node = 'Cluster'; Check = 'CASA from primary'; State = 'Primary node could not be uniquely identified'; Status = 'Fail' }
        return
    }
    try {
        $peerStatus = @(Invoke-VcfUpgradePrecheckOperationsCasaGet -Credential $CasaParameter.Credential `
            -AllowInsecureTls:$CasaParameter.AllowInsecureTls -Fqdn $primary[0] -Path '/casa/sysadmin/cluster/status/list')
    } catch {
        [PSCustomObject]@{ Node = $primary[0]; Check = 'CASA from primary'; State = 'Cluster node status could not be read'; Status = 'Fail' }
        return
    }
    foreach ($nodeInfo in $Node) {
        $address = $nodeInfo.slice_address
        $matching = @($peerStatus | Where-Object { $_.slice_address -eq $address })
        $status = 'Fail'
        $state = 'No unique response from primary'
        if ($matching.Count -eq 1) {
            $code = [String]$matching[0].http_code
            if ($code -eq '200') {
                $status = 'Pass'
                $state = 'Reachable'
            } else {
                $state = "CASA response code: $code"
            }
        }
        [PSCustomObject]@{ Node = $address; Check = 'CASA from primary'; State = $state; Status = $status }
        if ($status -eq 'Pass') {
            $analytics = switch ($matching[0].document.slice_state) {
                'WAITING_FOR_ANALYTICS' { 'Waiting for analytics' }
                'READY_TO_START' { 'Analytics ready to start' }
                'STARTING' { 'Analytics starting' }
                'UNKNOWN' { 'Analytics state unknown' }
            }
            if ($analytics) {
                [PSCustomObject]@{ Node = $address; Check = 'Analytics startup'; State = "$analytics. Check the node again after startup and investigate if the state persists."; Status = 'Warning' }
            }
        }
    }
}
function Invoke-VcfUpgradePrecheckOperationsServiceHealthRequest {
    <#
        .SYNOPSIS
        Reads the Operations node service endpoint and returns its HTTP status and body.
        .DESCRIPTION
        Preserves the HTTP status because an unhealthy node can return service evidence with HTTP 503.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER NodeAddress
        Address from the validated Operations node inventory.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOperationsServiceHealthRequest -NodeAddress 'ops.example.com'
        .NOTES
        Uses a bounded read and disallows redirects.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [String]$NodeAddress
    )

    $uri = [UriBuilder]::new('https', $NodeAddress, 443, '/suite-api/api/deployment/node/services/info').Uri
    $statusCode = $null
    $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 30 -MaximumRedirection 0 `
        -SkipCertificateCheck:$AllowInsecureTls.IsPresent -SkipHttpErrorCheck -StatusCodeVariable statusCode -ErrorAction Stop
    return [PSCustomObject]@{ StatusCode = $statusCode; Body = $response }
}
function Get-VcfUpgradePrecheckOperationsNodeServiceEvidence {
    <#
        .SYNOPSIS
        Reads public service-health evidence from each verified Operations node.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER Node
        Validated CASA deployment inventory.
        .OUTPUTS
        [Object[]] Service evidence with node, service name, and health.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsNodeServiceEvidence -Node $nodes
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Object[]]$Node
    )

    foreach ($nodeInfo in $Node) {
        $address = $nodeInfo.slice_address
        try {
            $response = Invoke-VcfUpgradePrecheckOperationsServiceHealthRequest -NodeAddress $address -AllowInsecureTls:$AllowInsecureTls.IsPresent
            $httpStatus = $response.StatusCode
            if ($null -ne $httpStatus -and $httpStatus -notin @(200, 503)) {
                throw [IO.InvalidDataException]::new('Service health request failed.')
            }
            $body = $response.Body
            if ($body -is [Xml]) {
                $body = $body.services
            }
            $services = @($body.Service | Where-Object { $null -ne $_ })
            if ($services.Count -eq 0) { throw [IO.InvalidDataException]::new('No service health was returned.') }
            if ($httpStatus -eq 503 -and @($services | Where-Object { $_.Health -ne 'OK' }).Count -eq 0) {
                throw [IO.InvalidDataException]::new('Unhealthy response did not identify an affected service.')
            }
            foreach ($service in $services) {
                [PSCustomObject]@{ Node = $address; Name = $service.Name; Health = $service.Health }
            }
        } catch {
            [PSCustomObject]@{ Node = $address; Name = 'Service inventory'; Health = '' }
        }
    }
}
function Format-VcfUpgradePrecheckOperationsSelfMonitoringAlertState {
    <#
        .SYNOPSIS
        Formats the alert count and available evidence for the readiness row.
        .PARAMETER Alert
        Alert records from the first page of the self-monitoring query.
        .PARAMETER TotalCount
        Total active alerts reported by Operations.
        .OUTPUTS
        [Object] State text or an expandable state cell.
        .EXAMPLE
        Format-VcfUpgradePrecheckOperationsSelfMonitoringAlertState -Alert $alerts -TotalCount 3
    #>

    [CmdletBinding()]
    [OutputType([String], [PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Alert,
        [Parameter(Mandatory = $true)] [Int]$TotalCount
    )

    $summary = "$TotalCount active (warning above 1)"
    if ($TotalCount -eq 0) { return $summary }
    if ($Alert.Count -eq 0) { return "$summary. Alert details unavailable. Review active self-monitoring alerts in Operations." }

    $items = @(foreach ($entry in $Alert) {
        $name = $entry.alertDefinitionName
        if (-not $name) { $name = $entry.statKey }
        if (-not $name) { $name = 'Unnamed alert' }
        $started = 'Start time unavailable'
        if ($null -ne $entry.startTimeUTC) {
            try {
                $started = 'Started ' + (ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $entry.startTimeUTC)
            } catch {
                $started = 'Start time unavailable'
            }
        }
        @(
            $name
            if ($entry.alertLevel) { $entry.alertLevel }
            $started
            if ($entry.resourceId) { "Resource ID $($entry.resourceId)" }
            if (-not $entry.alertDefinitionName -and $entry.alertId) { "Alert ID $($entry.alertId)" }
        ) -join ', '
    })
    return [PSCustomObject]@{
        kind = 'details'
        summary = $summary
        groups = @([PSCustomObject]@{ label = "Active self-monitoring alerts ($($items.Count) of $TotalCount shown)"; items = $items })
    }
}
function Get-VcfUpgradePrecheckOperationsPackageHealthRow {
    <#
        .SYNOPSIS
        Reads native self-monitoring alerts and 9.1 package sizing evidence.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER CasaParameter
        Connection parameters for the configured CASA endpoint.
        .PARAMETER Connection
        Operations SDK session.
        .PARAMETER CredentialInfo
        Optional Aria Operations REST credential.
        .PARAMETER IncludeSizing
        Evaluates the analytics resource-count rule for the 9.1 package.
        .PARAMETER Node
        Validated CASA inventory used to label analytics nodes.
        .OUTPUTS
        [Object[]] Cluster self-monitoring and per-node sizing rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPackageHealthRow -CasaParameter $query -Connection $connection -IncludeSizing
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Hashtable]$CasaParameter,
        [Parameter(Mandatory = $false)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [PSObject]$CredentialInfo,
        [Parameter(Mandatory = $false)] [Switch]$IncludeSizing,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$Node = @()
    )

    try {
        if ($CredentialInfo) {
            $serviceUri = [Uri]::new("https://$($CredentialInfo.Fqdn)")
            $token = Get-VcfUpgradePrecheckAriaOpsApiToken -CredentialInfo $CredentialInfo
            $headers = @{ Authorization = "vRealizeOpsToken $token"; Accept = 'application/json' }
        } else {
            $serviceUri = [Uri]$Connection.ServiceUri
            $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
        }
        $alertPageSize = 10
        $alertUri = [Uri]::new($serviceUri, "/suite-api/api/alerts/query?page=0&pageSize=$alertPageSize")
        $query = '{"resource-query":{"adapterKind":["vCenter Operations Adapter"]},"activeOnly":true}'
        $alerts = Invoke-RestMethod -Uri $alertUri -Method Post -Body $query -ContentType 'application/json' -Headers $headers `
            -MaximumRedirection 0 -TimeoutSec 30 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
        $count = 0
        if (-not [Int]::TryParse([String]$alerts.pageInfo.totalCount, [Ref]$count) -or $count -lt 0) {
            throw [IO.InvalidDataException]::new('The alert query did not report a valid total count.')
        }
        $alertLimit = [Math]::Min($count, $alertPageSize)
        $alertPage = @($alerts.alerts | Where-Object { $null -ne $_ } | Select-Object -First $alertLimit)
        $state = Format-VcfUpgradePrecheckOperationsSelfMonitoringAlertState -Alert $alertPage -TotalCount $count
        $status = if ($count -gt 1) { 'Warning' } else { 'Pass' }
        [PSCustomObject]@{ Node = 'Cluster'; Check = 'Self-monitoring alerts'; State = $state; Status = $status }
    } catch {
        [PSCustomObject]@{ Node = 'Cluster'; Check = 'Self-monitoring alerts'; State = 'Unverified'; Status = 'Warning' }
    }

    if ($IncludeSizing) {
        try {
            $capacityUri = [Uri]::new($serviceUri, '/suite-api/internal/casa/clusters/info/')
            $headers['X-Ops-API-use-unsupported'] = 'true'
            $sizing = Invoke-RestMethod -Uri $capacityUri -Method Get -Headers $headers -MaximumRedirection 0 `
                -TimeoutSec 30 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
            $analytics = @($sizing.lduinfos | ForEach-Object { $_.analyticsInfos } | Where-Object { $null -ne $_ })
            if ($analytics.Count -eq 0) { throw [IO.InvalidDataException]::new('No analytics resource counts were returned.') }
            $seen = [Collections.Generic.HashSet[Guid]]::new()
            foreach ($entry in $analytics) {
                $id = [Guid]::Empty
                if (-not [Guid]::TryParse([String]$entry.instanceId, [Ref]$id) -or $id -eq [Guid]::Empty -or -not $seen.Add($id)) {
                    throw [IO.InvalidDataException]::new('Analytics node inventory contains a missing or repeated identity.')
                }
            }
            $ha = Invoke-VcfUpgradePrecheckOperationsCasaGet @CasaParameter -Path '/casa/config/cluster/ha'
            if ($ha.ha_state -notin @('ENABLED', 'DISABLED') -or ($ha.ha_state -eq 'ENABLED' -and $analytics.Count -lt 2)) {
                throw [IO.InvalidDataException]::new('Analytics node count and HA state could not be verified.')
            }
            $limit = 100000
            if ($analytics.Count -gt 1) {
                $limit = if ($ha.ha_state -eq 'ENABLED') { 44000 } else { 88000 }
            }
            $addressById = @{}
            foreach ($inventoryNode in $Node) {
                $id = [Guid]$inventoryNode.slice_uuid
                if ($addressById.ContainsKey($id) -and $addressById[$id] -ne $inventoryNode.slice_address) { $addressById[$id] = '' }
                else { $addressById[$id] = $inventoryNode.slice_address }
            }
            foreach ($entry in $analytics) {
                $id = [Guid]$entry.instanceId
                $count = 0
                if (-not [Int]::TryParse([String]$entry.localResourceCount, [Ref]$count) -or $count -lt 0) {
                    [PSCustomObject]@{ Node = 'Analytics node'; Check = 'Analytics resource count'; State = 'Unverified'; Status = 'Warning' }
                    continue
                }
                $status = if ($count -gt $limit) { 'Warning' } else { 'Pass' }
                $label = if ($addressById[$id]) { $addressById[$id] } else { $id.ToString() }
                [PSCustomObject]@{ Node = $label; Check = 'Analytics resource count'; State = "$count resources; limit $limit"; Status = $status }
            }
        } catch {
            [PSCustomObject]@{ Node = 'Cluster'; Check = 'Analytics resource count'; State = 'Unverified'; Status = 'Warning' }
        }
    }
}
#endregion
