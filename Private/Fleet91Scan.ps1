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
#region VCF 9.1 runtime and patch checks
function Connect-VcfUpgradePrecheckFleet91 {

    <#
        .SYNOPSIS
        Opens a session with the management VSP.
        .OUTPUTS
        [PSCustomObject] with an HTTPS origin, username, and caller-owned token.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'VSP returns a bearer token as JSON text.')]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    if ($Fqdn -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' -or $Fqdn.Contains('..')) {
        throw [ArgumentException]::new('Enter a valid management VSP FQDN.')
    }
    $origin = [Uri]::new("https://$Fqdn/")
    $username = $Credential.UserName.Trim()
    if (-not $username.Contains('@')) { $username += '@vsp.local' }
    $form = @{ grant_type = 'password'; username = $username; password = $Credential.GetNetworkCredential().Password }
    try {
        $session = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "Management VSP login at $Fqdn" -Request {
            Invoke-RestMethod -Uri ([Uri]::new($origin, '/api/v1/identity/token')) -Method Post -Body $form `
                -ContentType 'application/x-www-form-urlencoded' -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        }
    } finally {
        $form.Clear()
    }
    if ($session.access_token -isnot [String] -or [String]::IsNullOrWhiteSpace($session.access_token)) {
        throw [Security.Authentication.AuthenticationException]::new('Fleet Lifecycle authentication failed to return a bearer token.')
    }
    $token = ConvertTo-SecureString -String $session.access_token -AsPlainText -Force
    $session = $null
    return [PSCustomObject]@{
        Origin = $origin; Username = $username; Token = $token; AllowInsecureTls = $AllowInsecureTls.IsPresent
        RegisteredComponents = @{}
    }
}
function Invoke-VcfUpgradePrecheckFleet91Get {

    <#
        .SYNOPSIS
        Reads a Fleet Lifecycle resource on the authenticated management VSP.
        .OUTPUTS
        [PSCustomObject] JSON response.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidatePattern('^/fleet-lcm/v1/[^#]+$')] [String]$Path,
        [Parameter()] [ValidateRange(1, 315)] [Int]$TimeoutSeconds = 30
    )

    $resourcePath = $Path.Split('?', 2)[0]
    return Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "Fleet Lifecycle GET $resourcePath on $($Connection.Origin.Host)" -ReadOnly -Request {
        Invoke-RestMethod -Uri ([Uri]::new($Connection.Origin, $Path)) -Method Get -Authentication Bearer -Token $Connection.Token `
            -MaximumRedirection 0 -SkipCertificateCheck:$Connection.AllowInsecureTls -ConnectionTimeoutSeconds $TimeoutSeconds -ErrorAction Stop
    }
}
function Get-VcfUpgradePrecheckFleet91Page {

    <#
        .SYNOPSIS
        Collects a complete Fleet Lifecycle list using its reported page totals.
        .OUTPUTS
        [Object[]] Records in API order.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateSet('sddcLcms', 'backups', 'components', 'elements')] [String]$ListProperty,
        [Parameter(Mandatory = $true)] [String]$Path
    )

    $pageSize = 100
    $pageLimit = 50
    $timeoutSeconds = if ($ListProperty -eq 'backups') { 315 } else { 30 }
    $separator = '?'
    if ($Path.Contains('?')) { $separator = '&' }
    $total = $null
    $totalPages = $null
    $items = [Collections.Generic.List[Object]]::new()
    for ($page = 1; $page -le $pageLimit; $page++) {
        $response = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "${Path}${separator}pageNumber=$page&pageSize=$pageSize" -TimeoutSeconds $timeoutSeconds
        $metadata = $response.pageMetadata
        $records = $response.$ListProperty
        if ($records -isnot [Object[]] -or ($metadata.pageNumber -isnot [Int] -and $metadata.pageNumber -isnot [Long]) -or
            $metadata.pageNumber -ne $page -or ($metadata.totalElements -isnot [Int] -and $metadata.totalElements -isnot [Long]) -or
            ($metadata.totalPages -isnot [Int] -and $metadata.totalPages -isnot [Long]) -or
            $metadata.totalElements -lt 0 -or $metadata.totalElements -gt ($pageSize * $pageLimit) -or $metadata.totalPages -gt $pageLimit -or
            $metadata.totalPages -lt 0 -or $records.Count -gt $pageSize -or $records -contains $null) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned incomplete page evidence.')
        }
        if ($page -eq 1) {
            $total = $metadata.totalElements
            $totalPages = $metadata.totalPages
        }
        if ($metadata.totalElements -ne $total -or $metadata.totalPages -ne $totalPages -or ($records.Count -eq 0 -and $total -gt 0)) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle list changed during collection.')
        }
        $items.AddRange($records)
        if ($items.Count -gt $total -or ($page -lt $totalPages -and $items.Count -eq $total) -or
            ($total -gt 0 -and $totalPages -eq 0)) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle list is incomplete.')
        }
        if ($page -ge $totalPages) { break }
    }
    if ($items.Count -ne $total) { throw [IO.InvalidDataException]::new('Fleet Lifecycle list is incomplete.') }
    return $items.ToArray()
}
function Get-VcfUpgradePrecheckFleet91Registration {

    <#
        .SYNOPSIS
        Reads SDDC Lifecycle registrations and verifies their instance identities.
        .OUTPUTS
        [Object[]] Registered SDDC Lifecycle instances.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $instances = @(Get-VcfUpgradePrecheckFleet91Page -Connection $Connection -ListProperty sddcLcms -Path '/fleet-lcm/v1/sddc-lcms')
    $seen = [Collections.Generic.HashSet[Guid]]::new()
    foreach ($instance in $instances) {
        $id = [Guid]::Empty
        if (-not [Guid]::TryParse([String]$instance.id, [Ref]$id) -or $id -eq [Guid]::Empty -or -not $seen.Add($id)) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned an invalid or duplicate instance identity.')
        }
    }
    return $instances
}
function Get-VcfUpgradePrecheckFleet91RegisteredComponent {

    <#
        .SYNOPSIS
        Reads the registered component inventory once per Fleet Lifecycle session.
        .DESCRIPTION
        Shares the completed inventory and preserves a failed read for checks using the same session.
        .PARAMETER Connection
        Authenticated management VSP session.
        .OUTPUTS
        [Object[]] Registered Fleet Lifecycle components.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $connection
        .NOTES
        Saved upgrade plans have their own component inventory.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection
    )

    $cache = $Connection.RegisteredComponents
    if ($cache.Unavailable) { throw $cache.Unavailable }
    if ($cache.Failed) { throw [IO.InvalidDataException]::new('Fleet Lifecycle component inventory could not be verified.') }
    if ($null -ne $cache.Items) { return $cache.Items }
    try {
        $components = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $Connection.Origin -Token $Connection.Token -AllowInsecureTls:$Connection.AllowInsecureTls)
        if ($null -ne $cache) { $cache.Items = $components }
        return $components
    } catch {
        if ($null -ne $cache) {
            $cache.Failed = $true
            if (Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail (Get-VcfExceptionDetail -ErrorRecord $_)) {
                $cache.Unavailable = $_
            }
        }
        throw
    }
}
function Get-VcfUpgradePrecheckFleet91NodeHealth {

    <#
        .SYNOPSIS
        Evaluates fresh Operations samples for a registered runtime node.
        .OUTPUTS
        [PSCustomObject] Node status and actionable finding.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$MetricKey,
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$Now,
        [Parameter()] [AllowNull()] [PSObject]$ResourceStats
    )

    $row = [PSCustomObject]@{ Target = $Name; Check = 'Runtime node health'; Status = 'Pass'; Finding = 'Current metrics show no active node health conditions.' }
    $findings = [Collections.Generic.List[String]]::new()
    $minimumTime = $Now.AddMinutes(-15).ToUnixTimeMilliseconds()
    $pressureMinutes = @{ 'status|disk_pressure' = 15; 'status|memory_pressure' = 60 }
    $metricLabels = @{
        'status|disk_pressure' = 'Disk pressure'; 'status|memory_pressure' = 'Memory pressure'
        'status|kubelet_not_ready' = 'Kubelet readiness'; 'status|kernel_deadlock' = 'Kernel deadlock'
    }
    $maximumSampleGap = [TimeSpan]::FromMinutes(10).TotalMilliseconds
    $maximumTime = $Now.AddMinutes(1).ToUnixTimeMilliseconds()
    foreach ($key in $MetricKey) {
        $label = $metricLabels[$key] ?? $key
        $stats = @($ResourceStats.StatList.Stat | Where-Object { $_.StatKey.Key -ceq $key })
        if ($stats.Count -ne 1) {
            $findings.Add("$label is unverified.")
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            continue
        }
        $stat = $stats[0]
        $values = @($stat.Values)
        if ($null -eq $stat.Values -or $values.Count -eq 0) { $values = @($stat.Data) }
        $timestamps = @($stat.Timestamps)
        $timestamp = 0L
        if ($values.Count -eq 0 -or $values.Count -ne $timestamps.Count -or
            -not [Long]::TryParse([String]$timestamps[-1], [Ref]$timestamp) -or
            $timestamp -lt $minimumTime -or $timestamp -gt $maximumTime -or
            [String]$values[-1] -notin @('Yes', 'No', '1', '0')) {
            $findings.Add("$label is unverified. Check the latest metric in VCF Operations.")
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            continue
        }
        if ([String]$values[-1] -in @('Yes', '1')) {
            if ($key -in @('status|kubelet_not_ready', 'status|kernel_deadlock')) {
                $row.Status = 'Fail'
                $finding = if ($key -eq 'status|kubelet_not_ready') { 'The kubelet is not ready.' } else { 'The node reports a kernel deadlock.' }
                $findings.Add($finding)
                continue
            }
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            $oldestActive = $timestamp
            for ($index = $values.Count - 2; $index -ge 0; $index--) {
                $previous = 0L
                if ([String]$values[$index] -notin @('Yes', '1') -or
                    -not [Long]::TryParse([String]$timestamps[$index], [Ref]$previous) -or
                    $previous -le 0 -or $previous -ge $oldestActive -or $oldestActive - $previous -gt $maximumSampleGap) { break }
                $oldestActive = $previous
            }
            $duration = [TimeSpan]::FromMilliseconds($timestamp - $oldestActive)
            if ($pressureMinutes.ContainsKey($key) -and $duration.TotalMinutes -ge $pressureMinutes[$key]) {
                $findings.Add("$label has persisted for at least $($pressureMinutes[$key]) minutes.")
            } else {
                $findings.Add("$label is active. Check the metric history in VCF Operations.")
            }
        }
    }
    if ($findings.Count -gt 0) { $row.Finding = $findings -join ' ' }
    return $row
}
function Get-VcfUpgradePrecheckFleet91NodeTelemetry {

    <#
        .SYNOPSIS
        Collects Operations telemetry by exact VSP node UUID.
        .OUTPUTS
        [Object[]] Node health results.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Object[]]$Node,
        [Parameter(Mandatory = $true)] [PSObject]$Operations
    )

    $credential = [PSCredential]::new([String]$Operations.Username, $Operations.Password)
    $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Operations.Fqdn -Credential $credential -AllowInsecureTls:$AllowInsecureTls
    try {
        $reader = {
            Param ($Page, $Size, $Server)
            Invoke-VcfOpsGetResources -Server $Server -AdapterKind 'VMSP' -ResourceKind 'vmsp-platform-node' -Page $Page -PageSize $Size -ErrorAction Stop
        }
        $resources = @(Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -PageArguments @($connection) -ItemsProperty ResourceList -IdentityProperty Identifier -PageSize 100 -MaxPages 50)
        $resourcesByNode = @{}
        foreach ($resource in $resources) {
            $keys = @($resource.ResourceKey.ResourceIdentifiers | Where-Object { $_.IdentifierType.Name -ceq 'nodeUUID' })
            if ($keys.Count -ne 1 -or -not $keys[0].Value) { continue }
            $nodeId = [String]$keys[0].Value
            if ($resourcesByNode.ContainsKey($nodeId)) {
                $resourcesByNode[$nodeId] = $null
                continue
            }
            $id = [Guid]::Empty
            if ([Guid]::TryParse([String]$resource.Identifier, [Ref]$id)) { $resourcesByNode[$nodeId] = $id }
        }
        $metrics = @('status|disk_pressure', 'status|memory_pressure', 'status|kubelet_not_ready', 'status|kernel_deadlock')
        $resourceIds = @($Node | ForEach-Object { $resourcesByNode[[String]$_.id] } | Where-Object { $_ } | Select-Object -Unique)
        $statsByResource = @{}
        $batchSize = 50
        for ($offset = 0; $offset -lt $resourceIds.Count; $offset += $batchSize) {
            $last = [Math]::Min($offset + $batchSize, $resourceIds.Count) - 1
            $stats = Invoke-VcfOpsGetLatestStatsOfResources -Server $connection -ResourceId $resourceIds[$offset..$last] -StatKey $metrics -MaxSamples 20 -ErrorAction Stop
            foreach ($entry in @($stats.Values | Where-Object { $_.ResourceId })) {
                $key = [String]$entry.ResourceId
                if ($statsByResource.ContainsKey($key)) {
                    $statsByResource[$key] = $null
                } else {
                    $statsByResource[$key] = $entry
                }
            }
        }
        $now = [DateTimeOffset]::UtcNow
        foreach ($currentNode in $Node) {
            $name = [String]$currentNode.fqdn
            if (-not $name) { $name = [String]$currentNode.name }
            if (-not $name) { $name = [String]$currentNode.id }
            if (-not $name) { $name = 'Unidentified runtime node' }
            $resourceId = [String]$resourcesByNode[[String]$currentNode.id]
            $result = Get-VcfUpgradePrecheckFleet91NodeHealth -Name $name -Now $now -MetricKey $metrics -ResourceStats $statsByResource[$resourceId]
            $result | Add-Member -NotePropertyName Runtime -NotePropertyValue ([String]$currentNode.Runtime) -PassThru
        }
    } finally {
        Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection
    }
}
function Get-VcfUpgradePrecheckFleet91LifecycleCertificateFinding {

    <#
        .SYNOPSIS
        Reports certificate expiration identified by a Lifecycle consumer.
        .DESCRIPTION
        Requires a Lifecycle backend endpoint and explicit certificate expiration in the native error.
        .PARAMETER Failure
        Error from the Lifecycle request.
        .PARAMETER Target
        The Lifecycle endpoint the scan requested.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91LifecycleCertificateFinding -Failure $failure -Target 'fleet.example.com'
        .NOTES
        Reverse proxy TLS errors alone do not identify an expired backend certificate.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [Management.Automation.ErrorRecord]$Failure,
        [Parameter(Mandatory)] [String]$Target
    )

    foreach ($message in @($Failure.ErrorDetails.Message, $Failure.Exception.Message)) {
        if ($message -notmatch '\b(?:CertificateExpiredException|certificate (?:has |is )?expired)\b' -or
            $message -notmatch 'https://[a-z0-9.\-]+:(?<Port>9133|9134)/(?<Service>fleet-lcm|sddc-lcm)/v1/') { continue }
        $backend = switch ("$($Matches.Port)/$($Matches.Service)") {
            '9133/fleet-lcm' { 'Fleet Lifecycle' }
            '9134/sddc-lcm' { 'SDDC Lifecycle' }
        }
        $authorities = @([Regex]::Matches($message, '(?i)https://[a-z0-9.\-]+(?::[0-9]+)?') |
            ForEach-Object Value | Sort-Object -Unique)
        if (-not $backend -or $authorities.Count -ne 1) { continue }
        return [PSCustomObject]@{
            Target = $Target; Check = 'Lifecycle backend certificate'; Status = 'Fail'
            Finding = "$backend reported an expired certificate on its internal connection. Check the certificate served by the backend. On affected builds, follow the temporary restart procedure and plan the upgrade to a fixed release. [Restore Lifecycle certificate health (KB 448618)](https://knowledge.broadcom.com/external/article/448618)"
        }
    }
}
function Get-VcfUpgradePrecheckFleet91RuntimeAccountHealth {

    <#
        .SYNOPSIS
        Reports vCenter service-account health from the Runtime platform.
        .DESCRIPTION
        Requires one current native synthetic result for the registered Runtime endpoint.
        .PARAMETER AllowInsecureTls
        Applies the scan's explicitly selected certificate exception.
        .PARAMETER RuntimeFqdn
        Runtime address verified by Fleet Lifecycle registration and component inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91RuntimeAccountHealth -RuntimeFqdn 'runtime.example.com'
        .NOTES
        Older observations cannot establish current account health.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$RuntimeFqdn
    )

    $row = [PSCustomObject]@{
        Target = $RuntimeFqdn; Check = 'Runtime vCenter service account'; Status = 'Warning'; LastChecked = ''
        Finding = 'Could not verify the Runtime vCenter service account. In VCF Operations, review the Runtime platform health check and rerun the scan.'
    }
    try {
        $response = Get-VcfUpgradePrecheckAutomationHealthResponse -HostName $RuntimeFqdn -AllowInsecureTls:$AllowInsecureTls
    } catch {
        return $row
    }
    $observations = @($response.Checks.Values)
    $healthyCount = @($observations | Where-Object { $_.ok -is [Bool] -and $_.ok }).Count
    $unhealthyCount = @($observations | Where-Object { $_.ok -is [Bool] -and -not $_.ok }).Count
    $consistent = ($healthyCount + $unhealthyCount -eq $observations.Count) -and (
        ($response.StatusCode -eq 200 -and $healthyCount -eq $observations.Count) -or
        ($response.StatusCode -eq 218 -and $healthyCount -gt 0 -and $unhealthyCount -gt 0) -or
        ($response.StatusCode -eq 503 -and $unhealthyCount -eq $observations.Count))
    if (-not $consistent) { return $row }

    $names = @('platform-vc-serviceaccount-http', 'platform-vmsp-platform-platform-vc-serviceaccount-http')
    $matchedNames = @($names | Where-Object { $response.Checks.Contains($_) })
    if ($matchedNames.Count -ne 1) { return $row }
    $evidence = $response.Checks[$matchedNames[0]]
    if ($evidence.ok -isnot [Bool]) { return $row }
    $observed = [DateTimeOffset]::MinValue
    if ($evidence.timestamp -is [DateTime] -or $evidence.timestamp -is [DateTimeOffset]) {
        $observed = [DateTimeOffset]$evidence.timestamp
    } elseif ($evidence.timestamp -is [String]) {
        $null = [DateTimeOffset]::TryParse($evidence.timestamp, [Ref]$observed)
    }
    $now = [DateTimeOffset]::UtcNow
    if ($observed -gt $now -or $observed -lt $now.AddHours(-1)) { return $row }
    $row.LastChecked = $observed.UtcDateTime.ToString('u')
    if ($evidence.ok -and $response.StatusCode -in 200, 218) {
        $row.Status = 'Pass'
        $row.Finding = 'The latest Runtime platform check verified vCenter service-account access.'
    } elseif (-not $evidence.ok -and $response.StatusCode -in 218, 503 -and $evidence.lastError -is [String] -and
        $evidence.lastError -match 'Unexpected status code:\s*401\s+expected:\s*200|\b401 Unauthorized\b') {
        $row.Status = 'Fail'
        $row.Finding = 'The Runtime platform check reports that vCenter rejected the Runtime service account. Verify the account and certificate identity. Follow the Runtime procedure, then rerun the native health check. [Repair the Runtime vCenter service account (KB 448804)](https://knowledge.broadcom.com/external/article/448804)'
    }
    return $row
}
function Test-VcfFleet91RuntimeHealth {

    <#
        .SYNOPSIS
        Checks Lifecycle availability and the registered management runtime inventory.
        .OUTPUTS
        [PSCustomObject] with scoped health observations.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [AllowEmptyCollection()] [String[]]$ExpectedManagerFqdn = @(),
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [AllowNull()] [PSObject]$Operations
    )

    $fleetHealth = $null
    $healthOutage = $null
    $rows = [Collections.Generic.List[Object]]::new()
    try { $fleetHealth = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path '/fleet-lcm/v1/health' } catch {
        $certificateFinding = Get-VcfUpgradePrecheckFleet91LifecycleCertificateFinding -Failure $_ -Target $Connection.Origin.Host
        if ($certificateFinding) { $rows.Add($certificateFinding) }
        $healthOutage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Origin.Host -Evidence 'Fleet Lifecycle service health'
        if (-not $healthOutage) { Write-LogMessage -Type DEBUG -Message 'Could not read Fleet Lifecycle service health.' }
    }
    try {
        $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection)
    } catch {
        if ($rows.Count -eq 0) { throw }
        $rows.Add([PSCustomObject]@{ Target = $Connection.Origin.Host; Check = 'Runtime nodes'; Status = 'Warning'; Finding = 'Could not read the registered Runtime components. Restore Lifecycle access, then rerun the check.' })
        return $rows.ToArray()
    }
    $runtimeById = @{}
    foreach ($component in $components) {
        if ($component.componentType -eq 'VSP') { $runtimeById[[String]$component.id] = $component }
    }
    $registeredNodes = [Collections.Generic.List[Object]]::new()
    $probedRuntime = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $fleetState = 'Error'
    if ($healthOutage) { $fleetState = $healthOutage.Status }
    if ($fleetHealth.up -is [Bool]) {
        $fleetState = if ($fleetHealth.up) { 'Pass' } else { 'Fail' }
    }
    $fleetFinding = switch ($fleetState) {
        'Pass' { 'Fleet Lifecycle reports healthy.' }
        'Fail' { 'Fleet Lifecycle reports that the service is down.' }
        'Warning' { "$($healthOutage.Detail) $($healthOutage.Remediation)" }
        default { 'Fleet Lifecycle returned no usable health status.' }
    }
    $rows.Add([PSCustomObject]@{ Target = $Connection.Origin.Host; Check = 'Fleet Lifecycle'; Status = $fleetState; Finding = $fleetFinding })
    if ($Instance.Count -eq 0) {
        $rows.Add([PSCustomObject]@{ Target = $Connection.Origin.Host; Check = 'Runtime registration'; Status = 'Fail'; Finding = 'No SDDC Lifecycle instances are registered.' })
    }
    $registeredManagers = @($Instance.sddcGroupFqdn | Where-Object { $_ } | ForEach-Object { ([String]$_).TrimEnd('.') })
    foreach ($managerFqdn in $ExpectedManagerFqdn) {
        if ($managerFqdn.TrimEnd('.') -notin $registeredManagers) {
            $rows.Add([PSCustomObject]@{ Target = $managerFqdn; Check = 'Runtime registration'; Status = 'Fail'; Finding = 'No SDDC Lifecycle registration identifies this SDDC Manager.' })
        }
    }
    foreach ($registration in $Instance) {
        $status = switch ($registration.status) {
            'HEALTHY' { 'Pass' }
            'OFFLINE' { 'Fail' }
            default { 'Error' }
        }
        $target = [String]$registration.fqdn
        if ([Uri]::CheckHostName($target) -eq [UriHostNameType]::Dns) {
            try {
                $uri = [Uri]::new("https://$target/sddc-lcm/v1/health")
                $health = Invoke-RestMethod -Uri $uri -Method Get -MaximumRedirection 0 `
                    -SkipCertificateCheck:$Connection.AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
                if ($health.up -isnot [Bool] -and $status -ne 'Fail') { $status = 'Warning' }
                elseif (-not $health.up) { $status = 'Fail' }
            } catch {
                $certificateFinding = Get-VcfUpgradePrecheckFleet91LifecycleCertificateFinding -Failure $_ -Target $target
                if ($certificateFinding) { $rows.Add($certificateFinding) }
                if ($status -ne 'Fail') {
                    $status = if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) { 'Warning' } else { 'Error' }
                }
            }
        } else {
            $status = 'Error'
        }
        $finding = switch ($status) {
            'Pass' { 'Fleet Lifecycle and the SDDC Lifecycle endpoint report healthy.' }
            'Fail' { 'Fleet Lifecycle or the SDDC Lifecycle endpoint reports that the service is down.' }
            default { 'Could not confirm SDDC Lifecycle health. Check the service connection and registration.' }
        }
        $rows.Add([PSCustomObject]@{ Target = $target; Check = 'SDDC Lifecycle'; Status = $status; Finding = $finding })
        $runtimes = @($registration.vspClusters | Where-Object type -eq 'MANAGEMENT')
        if ($runtimes.Count -eq 0) {
            $rows.Add([PSCustomObject]@{ Target = $target; Check = 'Runtime registration'; Status = 'Fail'; Finding = 'No management VSP is registered for this instance.' })
        }
        foreach ($runtime in $runtimes) {
            $record = $runtimeById[[String]$runtime.id]
            $runtimeFqdn = ([String]$runtime.fqdn).TrimEnd('.')
            if ([Uri]::CheckHostName($runtimeFqdn) -eq [UriHostNameType]::Dns -and
                $runtimeFqdn -ieq ([String]$record.fqdn).TrimEnd('.') -and $probedRuntime.Add($runtimeFqdn)) {
                $rows.Add((Get-VcfUpgradePrecheckFleet91RuntimeAccountHealth -RuntimeFqdn $runtimeFqdn -AllowInsecureTls:$Connection.AllowInsecureTls))
            }
            $nodes = @($record.nodes | Where-Object { $_ })
            $nodeStatus = if ($nodes.Count -gt 0) { 'Pass' } else { 'Error' }
            $finding = 'Management runtime node inventory is unavailable.'
            if ($nodes.Count -gt 0) {
                foreach ($node in $nodes) {
                    $registeredNodes.Add([PSCustomObject]@{ Id = [String]$node.id; Fqdn = [String]$node.fqdn; Name = [String]$node.name; Runtime = [String]$runtime.fqdn })
                }
                $finding = "$($nodes.Count) nodes registered."
            }
            $rows.Add([PSCustomObject]@{ Target = [String]$runtime.fqdn; Check = 'Runtime nodes'; Status = $nodeStatus; Finding = $finding })
        }
    }
    if ($registeredNodes.Count -gt 0) {
        try {
            if ($null -eq $Operations) { throw [InvalidOperationException]::new('Operations credentials are unavailable.') }
            $rows.AddRange(@(Get-VcfUpgradePrecheckFleet91NodeTelemetry -Node $registeredNodes.ToArray() -Operations $Operations -AllowInsecureTls:$Connection.AllowInsecureTls))
        } catch {
            $rows.Add([PSCustomObject]@{ Target = $Connection.Origin.Host; Check = 'Runtime node health'; Status = 'Warning'; Finding = 'Could not read node health metrics. Check the VCF Management Service Node metrics in VCF Operations.' })
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckFleet91BackupConfiguration {

    <#
        .SYNOPSIS
        Formats the instance backup schedule, destination, and component scope.
        .DESCRIPTION
        Uses Fleet Lifecycle's backup component filter so fleet services on other runtimes remain in scope.
        .PARAMETER Connection
        Authenticated management VSP session.
        .PARAMETER Registration
        SDDC Lifecycle registration with backup settings.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91BackupConfiguration -Connection $connection -Registration $registration
        .NOTES
        The component list describes the configured backup scope for the instance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [PSObject]$Registration
    )

    $backupConfig = $Registration.backupConfig
    $full = $backupConfig.fullSchedule
    $incremental = $backupConfig.incrementalSchedule
    $fullText = 'Unavailable'
    if ($full.enabled -is [Bool]) {
        $fullText = 'Off'
        if ($full.enabled) {
            $fullText = 'On (schedule unavailable)'
            $week = 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'
            $days = @($week | Where-Object { $_ -in $full.schedule.days })
            $startTime = $full.schedule.startTime
            if ($days.Count -gt 0 -and $startTime -is [String] -and $startTime -match '\A(?<time>(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?)(?<offset>Z|[+-]\d{2}:\d{2})?\z') {
                $time = $Matches.time
                $offset = $Matches.offset
                if ($offset -eq 'Z') { $time = "$time (UTC)" }
                elseif ($offset) { $time = "$time (UTC$offset)" }
                $frequency = if ($days.Count -eq $week.Count) { 'Daily' } else { $days -join ', ' }
                $fullText = "$frequency at $time"
            }
        }
    }
    $incrementalText = 'Unavailable'
    if ($incremental.enabled -is [Bool]) {
        $incrementalText = 'Off'
        if ($incremental.enabled) {
            $interval = $incremental.interval
            $incrementalText = 'On (interval unavailable)'
            if ($interval -eq 1) { $incrementalText = 'Every minute' }
            elseif (($interval -is [Int] -or $interval -is [Long]) -and $interval -gt 1) { $incrementalText = "Every $interval minutes" }
        }
    } elseif ($null -eq $incremental -and $null -ne $full) {
        $incrementalText = 'Off'
    }

    $sftp = $backupConfig.storage.sftp
    $server = if ($sftp.host) { [String]$sftp.host } else { 'Unavailable' }
    if ($sftp.host -and $sftp.port) { $server = "$server (port $($sftp.port))" }
    $directory = if ($sftp.directory) { [String]$sftp.directory } else { 'Unavailable' }
    $instanceId = [Uri]::EscapeDataString([String]$Registration.id)
    try {
        $components = @(Get-VcfUpgradePrecheckFleet91Page -Connection $Connection -ListProperty components -Path "/fleet-lcm/v1/components?sddcLcmId=$instanceId&backupAllowed=true")
        $items = @(foreach ($component in $components) {
            $name = if ($component.componentTypeDescription) { $component.componentTypeDescription } else { $component.componentType }
            if (-not $name) { $name = 'Unknown component' }
            $fqdn = if ($component.fqdn) { $component.fqdn } else { 'FQDN unavailable' }
            "$name ($fqdn)"
        })
        if ($items.Count -eq 0) { $items = @('Fleet Lifecycle returned no backup components.') }
    } catch {
        Write-LogMessage -Type DEBUG -FileOnly -Message "Could not read Fleet Lifecycle backup components for instance $instanceId."
        $items = @('Could not read backup components from Fleet Lifecycle.')
    }
    return [PSCustomObject]@{
        kind = 'details'; inline = $true; summary = ''
        preview = @(
            [PSCustomObject]@{ label = 'Full backup'; text = $fullText }
            [PSCustomObject]@{ label = 'Incremental backup'; text = $incrementalText }
            [PSCustomObject]@{ label = 'SFTP server'; text = $server }
            [PSCustomObject]@{ label = 'Backup directory'; text = $directory }
        )
        groups = @([PSCustomObject]@{ label = 'Backup components and FQDNs'; items = $items })
    }
}
function Get-VcfUpgradePrecheckFleet91RestorePointQueryFinding {

    <#
        .SYNOPSIS
        Reports a failed restore point query and logs its diagnostics.
        .DESCRIPTION
        Gives timeout guidance and includes Fleet Lifecycle correlation fields in the log when present.
        .PARAMETER ErrorRecord
        Failure from the restore point request.
        .PARAMETER Target
        Management runtime FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91RestorePointQueryFinding -ErrorRecord $requestError -Target 'runtime.example.com'
        .NOTES
        Logs only recognized correlation fields from the response body.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Management.Automation.ErrorRecord]$ErrorRecord,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Target
    )

    $detail = Get-VcfExceptionDetail -ErrorRecord $ErrorRecord
    $finding = 'Could not read recent restore points from Fleet Lifecycle.'
    if ($ErrorRecord.CategoryInfo.Category -eq 'OperationTimeout' -or $detail.ExceptionTypes -match '\bSystem\.TimeoutException\b' -or
        $detail.HttpStatusCode -eq 504) {
        $finding = 'The Fleet Lifecycle restore point request timed out. Check whether restore points load in VCF Operations and verify the SFTP backup destination.'
    } elseif ($null -ne $detail.HttpStatusCode) {
        $finding = "Fleet Lifecycle returned HTTP $($detail.HttpStatusCode) when listing restore points."
    }
    $diagnostic = "Fleet Lifecycle restore point query for ${Target}: HTTP status=$($detail.HttpStatusCode), $($detail.ExceptionTypes): $($detail.Message)"
    if ($detail.ResponseBody) {
        try {
            $response = ConvertFrom-Json -InputObject $detail.ResponseBody -AsHashtable -NoEnumerate -ErrorAction Stop
        } catch { $response = $null }
        if ($response -is [Collections.IDictionary]) {
            foreach ($field in 'code', 'referenceId') {
                $value = $response[$field]
                if ($value -is [String] -and $value -cmatch '\A[A-Za-z0-9_.:-]{1,128}\z') {
                    $diagnostic = "$diagnostic, $field=$value"
                }
            }
        }
    }
    Write-LogMessage -Type DEBUG -FileOnly -Message $diagnostic
    return $finding
}
function Test-VcfFleet91RuntimeBackup {

    <#
        .SYNOPSIS
        Checks for recent restore points for each management VSP and reports the instance backup configuration.
        .DESCRIPTION
        Evaluates restore point freshness and whether a backup schedule is enabled.
        .PARAMETER Connection
        Authenticated management VSP session.
        .PARAMETER Instance
        SDDC Lifecycle registrations to assess.
        .PARAMETER MaximumAgeHours
        Maximum acceptable restore point age in hours.
        .EXAMPLE
        Test-VcfFleet91RuntimeBackup -Connection $connection -Instance $registrations
        .OUTPUTS
        [Object[]] Instance- and runtime-scoped backup findings.
        .NOTES
        Restore point timestamps are in UTC.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [ValidateRange(1, 720)] [Int]$MaximumAgeHours = 48
    )

    if ($Instance.Count -eq 0) {
        return [PSCustomObject]@{ Target = $Connection.Origin.Host; Status = 'Warning'; Finding = 'No SDDC Lifecycle registrations are available for backup verification.' }
    }
    $now = [DateTimeOffset]::UtcNow
    $earliest = $now.AddHours(-$MaximumAgeHours)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $utcStyle = [Globalization.DateTimeStyles]::AssumeUniversal
    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection)
    foreach ($registration in $Instance) {
        $runtimes = @($registration.vspClusters | Where-Object type -eq 'MANAGEMENT')
        $configuration = Get-VcfUpgradePrecheckFleet91BackupConfiguration -Connection $Connection -Registration $registration
        $sftpHost = [String]$registration.backupConfig.storage.sftp.host
        if ($sftpHost -cmatch '[A-Z]' -and $sftpHost.TrimEnd('.') -match '\.' -and
            [Uri]::CheckHostName($sftpHost) -eq [UriHostNameType]::Dns) {
            $lowercaseHost = $sftpHost.ToLowerInvariant()
            [PSCustomObject]@{
                Target = [String]$registration.fqdn; Status = 'Warning'; ScheduleEnabled = $null; LatestRestorePoint = $null
                'Backup configuration' = $configuration
                Finding = "The SFTP hostname $sftpHost contains uppercase letters. Open Build > Lifecycle > VCF Management > Backup & Restore. Remove the destination and add it again as $lowercaseHost. Verify a successful backup before retrying the upgrade. [Configure the backup hostname (KB 453300)](https://knowledge.broadcom.com/external/article/453300)"
            }
        }
        if ($runtimes.Count -eq 0) {
            [PSCustomObject]@{
                Target = [String]$registration.fqdn; Finding = 'No management runtime is available for backup verification.'
                'Backup configuration' = $configuration; ScheduleEnabled = $null; LatestRestorePoint = $null; Status = 'Error'
            }
            continue
        }
        $backupPath = "/fleet-lcm/v1/sddc-lcms/$($registration.id)/backups"
        $fullSchedule = $registration.backupConfig.fullSchedule.enabled
        $incrementalSchedule = $registration.backupConfig.incrementalSchedule.enabled
        $isScheduleEnabled = $null
        if (($fullSchedule -is [Bool] -and $fullSchedule) -or ($incrementalSchedule -is [Bool] -and $incrementalSchedule)) {
            $isScheduleEnabled = $true
        } elseif ($fullSchedule -is [Bool] -and $incrementalSchedule -is [Bool]) {
            $isScheduleEnabled = $false
        }
        foreach ($runtime in $runtimes) {
            $target = [String]$runtime.fqdn
            $row = [PSCustomObject]@{
                Target = $target; Finding = ''; 'Backup configuration' = $configuration
                ScheduleEnabled = $isScheduleEnabled; LatestRestorePoint = $null; Status = 'Error'
            }
            $records = @($components | Where-Object { $_.componentType -eq 'VSP' -and $_.id -eq $runtime.id -and $_.sddcLcmId -eq $registration.id })
            if ($records.Count -ne 1) {
                $row.Finding = 'The registered runtime could not be matched to a Fleet Lifecycle component.'
                $row
                continue
            }
            $componentId = [String]$records[0].id
            $path = "${backupPath}?componentId=$([Uri]::EscapeDataString($componentId))"
            try {
                $backups = @(Get-VcfUpgradePrecheckFleet91Page -Connection $Connection -ListProperty backups -Path $path)
            } catch {
                $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Origin.Host -Evidence "Fleet Lifecycle restore points for $target"
                if ($outage) {
                    $row.Status = $outage.Status
                    $row.Finding = "$($outage.Detail) $($outage.Remediation)"
                } else {
                    $row.Finding = Get-VcfUpgradePrecheckFleet91RestorePointQueryFinding -ErrorRecord $_ -Target $target
                }
                $row
                continue
            }
            $isMalformed = $false
            $latest = [DateTimeOffset]::MinValue
            foreach ($point in @($backups | Where-Object componentId -eq $componentId | ForEach-Object { $_.points })) {
                $time = [DateTimeOffset]::MinValue
                if (-not [DateTimeOffset]::TryParseExact([String]$point, "yyyy-MM-ddTHH-mm-ss'Z'", $culture, $utcStyle, [Ref]$time) -or $time -gt $now) {
                    $isMalformed = $true
                } elseif ($time -gt $latest) {
                    $latest = $time
                }
            }
            $status = 'Fail'
            $finding = "Fleet Lifecycle reports no runtime restore point within $MaximumAgeHours hours."
            if ($latest -ge $earliest) {
                $status = 'Pass'
                $finding = 'Fleet Lifecycle reports a recent restore point.'
            } elseif ($isMalformed) {
                $status = 'Error'
                $finding = 'Fleet Lifecycle returned an invalid restore point timestamp.'
            }
            if ($status -eq 'Pass' -and $isScheduleEnabled -ne $true) {
                $status = 'Warning'
                $finding = 'A recent restore point exists. Confirm that the instance has an enabled backup schedule.'
            }
            $row.Status = $status
            $row.Finding = $finding
            if ($latest -ne [DateTimeOffset]::MinValue) { $row.LatestRestorePoint = $latest.ToString('o') }
            $row
        }
    }
}
function Get-VcfUpgradePrecheckFleet91AutomationOrderFinding {
    <#
        .SYNOPSIS
        Flags plans that do not establish the Automation upgrade order required by KB 455559.
        .PARAMETER Component
        Complete component inventory for the selected Fleet plan.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91AutomationOrderFinding -Component $components
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Component
    )

    $baseRelease = '\A9\.1\.1(?:\.0)?(?:[.-]\d{7,10})?\z'
    $affectedSource = '\A9\.1\.0(?:\.\d+)?(?:[.-]\d{7,10})?\z'
    $automation = @($Component | Where-Object {
        $_.type -eq 'VCFA' -and $_.version -match $affectedSource -and $_.targetVersion -match $baseRelease -and $_.status -ne 'ON_TARGET'
    })
    if ($automation.Count -eq 0) { return }

    foreach ($migrator in $Component) {
        if ($migrator.type -ne 'VCD_MIGRATOR' -or $migrator.targetVersion -notmatch $baseRelease -or $migrator.status -eq 'ON_TARGET') { continue }
        if ($automation.Count -eq 1 -and $automation[0].id -and $automation[0].id -in @($migrator.dependsOn)) { continue }
        [PSCustomObject]@{
            Component = 'Migration service engine'; Fqdn = [String]$migrator.fqdn; SourceVersion = [String]$migrator.version
            TargetVersion = [String]$migrator.targetVersion; Status = 'Warning'
            Finding = 'The plan leaves the VCF Automation upgrade order unverified. Upgrade VCF Automation on its own. Wait for the upgrade to finish before upgrading the Migration service engine. See KB 455559.'
        }
    }
}
function Test-VcfFleet91PatchReadiness {

    <#
        .SYNOPSIS
        Reads selected patch-plan eligibility, upgrade order, bundles, and saved native findings.
        .PARAMETER SddcManager
        Selected SDDC Manager credentials for the Runtime placement check.
        .OUTPUTS
        [Object[]] Plan findings.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @()
    )

    if ($PlanId -eq [Guid]::Empty) {
        return [PSCustomObject]@{ Component = 'Fleet Lifecycle'; Status = 'Warning'; Finding = 'Patch readiness is unverified. Enter the Fleet Lifecycle patch plan ID when you start the scan.' }
    }
    $components = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $Connection.Origin -Token $Connection.Token -PlanId $PlanId -AllowInsecureTls:$Connection.AllowInsecureTls)
    $patchComponents = @($components | Where-Object { $_.version -match '^9\.1\.' -and $_.targetVersion -match '^9\.1\.' })
    if ($patchComponents.Count -eq 0) {
        return [PSCustomObject]@{ Component = 'Fleet Lifecycle'; Status = 'Warning'; Finding = 'The selected plan lists no components with verified source and target versions in the 9.1 release family.' }
    }
    Get-VcfUpgradePrecheckFleet91AutomationOrderFinding -Component $components
    Get-VcfUpgradePrecheckFleet91PlanPlacement -Component $patchComponents -Connection $Connection -SddcManager $SddcManager
    foreach ($component in $patchComponents) {
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $Connection.Origin -Token $Connection.Token -AllowInsecureTls:$Connection.AllowInsecureTls
        Get-VcfUpgradePrecheckFleet91SavedUpgradeBackup -Component $component -Connection $Connection
    }
    if ($patchComponents.Count -lt $components.Count) {
        [PSCustomObject]@{ Component = 'Fleet Lifecycle'; Status = 'Warning'; Finding = 'Some components in this plan do not have verified 9.1 source and target versions.' }
    }
    try {
        $bundles = @(Get-VcfUpgradePrecheckFleet91Page -Connection $Connection -ListProperty elements -Path "/fleet-lcm/v1/upgrade-plans/$PlanId/bundles")
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Origin.Host -Evidence 'Fleet Lifecycle patch bundle requirements'
        if ($outage) {
            [PSCustomObject]@{ Component = 'Fleet depot'; Status = $outage.Status; Finding = "$($outage.Detail) $($outage.Remediation)" }
        } else {
            [PSCustomObject]@{ Component = 'Fleet depot'; Status = 'Error'; Finding = 'Could not verify bundle requirements for the selected plan.' }
        }
        return
    }
    $bundleCount = 0
    foreach ($depot in $bundles) {
        foreach ($bundle in @($depot.components | Where-Object { $_ })) {
            $bundleCount++
            $status = if ($bundle.status -in @('NOT_REQUIRED', 'ALREADY_UPGRADED')) { 'Pass' } else { 'Warning' }
            [PSCustomObject]@{ Component = [String]$bundle.componentType; TargetVersion = [String]$bundle.version; Status = $status; Finding = "Fleet depot $($depot.fdsFqdn) reports bundle state '$($bundle.status)'." }
        }
    }
    if ($bundleCount -eq 0 -and @($patchComponents | Where-Object status -ne 'ON_TARGET').Count -gt 0) {
        [PSCustomObject]@{ Component = 'Fleet depot'; Status = 'Warning'; Finding = 'Bundle availability is unverified for the selected plan.' }
    }
}
function Invoke-VcfUpgradePrecheckFleet91Scan {

    <#
        .SYNOPSIS
        Runs selected Fleet Lifecycle checks with one management VSP session.
        .PARAMETER DisableGuestOsChecks
        Suppresses guest commands for Runtime worker sizing and Kubernetes pod capacity.
        .PARAMETER RuntimeGuestCredentialByFqdn
        Session-only control-plane guest credentials keyed by registered Runtime or standalone Automation FQDN.
        .OUTPUTS
        [Object[]] Finalized scan results.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter()] [Switch]$DisableGuestOsChecks,
        [Parameter()] [AllowEmptyCollection()] [String[]]$ExpectedManagerFqdn = @(),
        [Parameter(Mandatory = $true)] [PSObject]$FleetManager,
        [Parameter()] [AllowNull()] [PSObject]$Operations,
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter()] [Hashtable]$RuntimeGuestCredentialByFqdn = @{},
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @()
    )

    $connection = $null
    $connectionFailure = "Could not connect to Management VSP $($FleetManager.Fqdn). Check the management runtime connection."
    $connectionUnavailable = $false
    $registrations = @()
    $registrationFailure = $null
    $target = [String]$FleetManager.Fqdn
    try {
        try {
            $credential = [PSCredential]::new([String]$FleetManager.Username, $FleetManager.Password)
            $connection = Connect-VcfUpgradePrecheckFleet91 -Fqdn $target -Credential $credential -AllowInsecureTls:$AllowInsecureTls
            if ($Check.Id | Where-Object { $_ -in @('fleet91_runtime_health', 'fleet91_runtime_backup', 'fleet91_runtime_worker_sizing', 'fleet91_runtime_template_connectivity', 'fleet91_pod_capacity', 'fleet91_networks_xl_storage', 'fleet_component_health') }) {
                try { $registrations = @(Get-VcfUpgradePrecheckFleet91Registration -Connection $connection) }
                catch { $registrationFailure = $_ }
            }
        } catch {
            $connectionUnavailable = Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_
            if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_) -eq 'ServiceUnavailable') {
                $connectionFailure = "The Management VSP service at $target is unavailable. Check service health, then retry."
            }
            Write-LogMessage -Type WARNING -Message $connectionFailure
        }
        foreach ($descriptor in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $descriptor
            $result = @{
                CheckId = $descriptor.Id; DisplayName = $descriptor.DisplayName; TargetComponent = $target
                TargetType = 'Management VSP'; Component = 'VCF Management Services'; EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
            }
            if ($descriptor.Id -eq 'vcf_automation_cluster_health') { $result.Component = 'VCF Automation' }
            if ($descriptor.Id -in @('fleet91_runtime_worker_sizing', 'fleet91_runtime_template_connectivity', 'fleet91_pod_capacity') -and $DisableGuestOsChecks) {
                New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'GuestOS checks disabled' `
                    -Detail "$($descriptor.DisplayName) requires access to a control-plane guest." -CompletedAt (Get-Date)
                Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.Id
                continue
            }
            if ($null -eq $connection) {
                if ($connectionUnavailable) {
                    New-VcfUpgradePrecheckResult @result -Status Warning -Detail $connectionFailure `
                        -Remediation 'Restore access to the Management VSP, then rerun the check.' -CompletedAt (Get-Date)
                } else {
                    New-VcfUpgradePrecheckResult @result -Status Error -Exception $connectionFailure -CompletedAt (Get-Date)
                }
                Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.Id
                continue
            }
            try {
                if ($descriptor.Id -eq 'vcf_automation_cluster_health') {
                    $finding = @(Invoke-VcfUpgradePrecheckFleet91AutomationHealth -Connection $connection)
                } else {
                    if ($descriptor.Id -notin @('fleet91_patch_readiness', 'fleet_depot') -and $registrationFailure) { throw $registrationFailure }
                    $rows = @(switch ($descriptor.Id) {
                        'fleet_component_health' { Test-VcfFleet91ComponentHealth -Connection $connection -Instance $registrations }
                        'fleet_depot' { Test-VcfFleet91DepotConfiguration -Connection $connection }
                        'fleet91_runtime_health' { Test-VcfFleet91RuntimeHealth -Connection $connection -ExpectedManagerFqdn $ExpectedManagerFqdn -Instance $registrations -Operations $Operations }
                        'fleet91_runtime_backup' { Test-VcfFleet91RuntimeBackup -Connection $connection -Instance $registrations }
                        'fleet91_runtime_worker_sizing' { Test-VcfFleet91RuntimeWorkerSizing -Connection $connection -Instance $registrations -SddcManager $SddcManager -RuntimeGuestCredentialByFqdn $RuntimeGuestCredentialByFqdn }
                        'fleet91_runtime_template_connectivity' { Test-VcfFleet91RuntimeTemplateConnectivity -Connection $connection -Instance $registrations -SddcManager $SddcManager -RuntimeGuestCredentialByFqdn $RuntimeGuestCredentialByFqdn }
                        'fleet91_pod_capacity' { Test-VcfFleet91PodCapacity -Connection $connection -Instance $registrations -SddcManager $SddcManager -RuntimeGuestCredentialByFqdn $RuntimeGuestCredentialByFqdn }
                        'fleet91_patch_readiness' { Test-VcfFleet91PatchReadiness -Connection $connection -PlanId $PlanId -SddcManager $SddcManager }
                        'fleet91_networks_xl_storage' { Test-VcfFleet91NetworksXlStorage -Connection $connection -Instance $registrations -SddcManager $SddcManager }
                    })
                    if ($rows.Count -eq 1 -and $rows[0].Status -eq 'Skipped') {
                        $finding = New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'No 9.1 XL Platform nodes' -Detail $rows[0].Finding -CompletedAt (Get-Date)
                    } else {
                        $status = 'Pass'
                        if ($rows.Status -contains 'Fail') { $status = 'Fail' }
                        elseif ($rows.Count -eq 0 -or $rows.Status -contains 'Error') { $status = 'Error' }
                        elseif ($rows.Status -contains 'Warning') { $status = 'Warning' }
                        $blockingEvidence = @{}
                        if ($descriptor.Id -eq 'fleet91_patch_readiness') {
                            $blockedSteps = @($rows | Where-Object Status -eq 'Fail' | ForEach-Object { $_.BlockedUpgradeSteps } | Where-Object { $_ } | Select-Object -Unique)
                            if ($blockedSteps.Count -gt 0) {
                                $blockingEvidence = @{ Blocking = $true; BlockedUpgradeSteps = $blockedSteps }
                                $rows = @($rows | Select-Object -Property * -ExcludeProperty BlockedUpgradeSteps)
                            }
                        }
                        if ($descriptor.Id -eq 'fleet91_pod_capacity' -and $rows.Kb -contains 'https://knowledge.broadcom.com/external/article/450243') {
                            $result.Remediation = 'Upgrade to VCF 9.1 Express Patch 2 or later. Take a backup before using the workaround. [Resolve pod capacity exhaustion (KB 450243)](https://knowledge.broadcom.com/external/article/450243)'
                            $rows = @($rows | Select-Object -Property * -ExcludeProperty Kb)
                        }
                        $finding = New-VcfUpgradePrecheckResult @result @blockingEvidence -Status $status -Rows $rows -CompletedAt (Get-Date)
                    }
                }
            } catch {
                $certificateFinding = $null
                if ($descriptor.Id -eq 'fleet91_runtime_health') {
                    $certificateFinding = Get-VcfUpgradePrecheckFleet91LifecycleCertificateFinding -Failure $_ -Target $target
                }
                $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence $descriptor.DisplayName
                if ($certificateFinding) {
                    $finding = New-VcfUpgradePrecheckResult @result -Status Fail -Rows @($certificateFinding) -CompletedAt (Get-Date)
                } elseif ($outage) {
                    $finding = New-VcfUpgradePrecheckResult @result @outage -CompletedAt (Get-Date)
                } else {
                    $finding = New-VcfUpgradePrecheckResult @result -Status Error -Exception 'Could not read Fleet Lifecycle data. Check the management runtime connection and open Build > Lifecycle in VCF Operations.' -CompletedAt (Get-Date)
                }
            }
            $finding
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.Id
        }
    } finally {
        if ($null -ne $connection) { $connection.Token.Dispose() }
    }
}
#endregion VCF 9.1 runtime and patch checks
