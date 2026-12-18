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
#region Operations queries and collection evidence
function Get-VcfUpgradePrecheckOperationsRequestHeader {

    <#
        .SYNOPSIS
        Builds Operations authentication headers from an existing SDK session.
        .DESCRIPTION
        Validates the session token and returns fresh headers for each request.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .OUTPUTS
        [Hashtable] Authorization and JSON accept headers.
        .EXAMPLE
        $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $connection
        .NOTES
        Unsupported API acknowledgement must be added explicitly by an authorized internal API caller.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    if ([String]::IsNullOrWhiteSpace([String]$Connection.SessionSecret)) {
        throw [System.InvalidOperationException]::new('VCF Operations session token is unavailable.')
    }
    return @{ Authorization = "OpsToken $($Connection.SessionSecret)"; Accept = 'application/json' }
}
function ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp {

    <#
        .SYNOPSIS
        Formats an optional Operations epoch-millisecond timestamp in UTC.
        .DESCRIPTION
        Reports absent values explicitly and rejects invalid reported timestamps.
        .PARAMETER Timestamp
        Epoch milliseconds returned by Operations.
        .OUTPUTS
        [String] UTC timestamp or Not reported.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp 1730000000000
        .NOTES
        Formatting does not impose an age threshold.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Timestamp = $null
    )

    if ($null -eq $Timestamp) { return 'Not reported' }
    if ([Int64]$Timestamp -le 0) { throw [System.FormatException]::new('Invalid Operations timestamp.') }
    return [DateTimeOffset]::FromUnixTimeMilliseconds([Int64]$Timestamp).UtcDateTime.ToString('u')
}
function Get-VcfUpgradePrecheckOperationsPagedItem {

    <#
        .SYNOPSIS
        Collects a complete Operations API collection without repeated identities.
        .DESCRIPTION
        Uses page metadata to detect truncation independently of the SDK or REST page reader.
        .PARAMETER PageReader
        Script block accepting page, page size, then PageArguments.
        .PARAMETER PageArguments
        Explicit request context forwarded to the page reader.
        .PARAMETER ItemsProperty
        Response property containing the page's records.
        .PARAMETER IdentityProperty
        Record property containing its unique identifier.
        .PARAMETER PageSize
        Requested records per page.
        .PARAMETER MaxPages
        Maximum page requests before reporting incomplete inventory.
        .PARAMETER Coverage
        Optional mutable state for callers that can report findings from validated pages.
        Complete is true only after validating the entire collection. RemoteFailure marks a recognized access failure.
        .OUTPUTS
        [Object[]] Complete collection, or records from validated pages when Coverage is supplied.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -ItemsProperty '_Alerts' -IdentityProperty 'AlertId'
        .NOTES
        Callers retain their own API authentication and record semantics.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ScriptBlock]$PageReader,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$PageArguments = @(),
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ItemsProperty,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$IdentityProperty,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$PageSize = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 10000)] [Int]$MaxPages = 1000,
        [Parameter()] [Hashtable]$Coverage
    )

    $records = [System.Collections.Generic.List[Object]]::new()
    $expectedTotal = $null
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $Coverage) {
        $Coverage.Complete = $false
        $Coverage.RemoteFailure = $false
    }
    try {
        for ($page = 0; $page -lt $MaxPages; $page++) {
            $response = & $PageReader $page $PageSize @PageArguments
            if ($null -eq $response.PageInfo -or $null -eq $response.PageInfo.TotalCount) {
                throw [System.InvalidOperationException]::new('Operations omitted collection pagination metadata.')
            }
            $reportedTotal = [Double]$response.PageInfo.TotalCount
            if ($response.PageInfo.TotalCount -is [Bool] -or [Double]::IsNaN($reportedTotal) -or
                [Double]::IsInfinity($reportedTotal) -or $reportedTotal -lt 0 -or $reportedTotal -ne [Math]::Truncate($reportedTotal)) {
                throw [System.InvalidOperationException]::new('Operations returned invalid collection pagination metadata.')
            }
            $total = [Int64]$response.PageInfo.TotalCount
            if ($null -ne $expectedTotal -and $total -ne $expectedTotal) {
                throw [System.InvalidOperationException]::new('Operations collection total changed during pagination.')
            }
            $expectedTotal = $total
            $pageRecords = $response.$ItemsProperty
            $items = @($pageRecords)
            if ($null -eq $pageRecords -or $items -contains $null -or $items.Count -gt $PageSize) {
                throw [System.InvalidOperationException]::new('Operations returned a missing, oversized or null-containing collection page.')
            }
            foreach ($item in $items) {
                $identifier = $item.$IdentityProperty
                if ($identifier -is [Guid] -and $identifier -ne [Guid]::Empty) { $identifier = $identifier.ToString('D') }
                if ($identifier -isnot [String] -or [String]::IsNullOrWhiteSpace($identifier) -or -not $seen.Add($identifier)) {
                    throw [System.InvalidOperationException]::new('Operations returned missing or repeated collection identities.')
                }
            }
            if ($records.Count + $items.Count -gt $total) { throw [System.InvalidOperationException]::new('Operations returned more records than its declared total.') }
            $records.AddRange($items)
            if ($records.Count -eq $total) {
                if ($null -ne $Coverage) { $Coverage.Complete = $true }
                return $records.ToArray()
            }
            if ($items.Count -eq 0) {
                throw [System.InvalidOperationException]::new('Operations pagination stopped before all records were returned.')
            }
        }
        throw [System.InvalidOperationException]::new('Operations collection exceeded the pagination limit.')
    } catch {
        if ($null -eq $Coverage) { throw }
        $Coverage.RemoteFailure = Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_
        return $records.ToArray()
    }
}
function Invoke-VcfUpgradePrecheckOperationsPublicGet {

    <#
        .SYNOPSIS
        Reads a public Operations endpoint with the current SDK session.
        .DESCRIPTION
        Applies one URI, authentication, timeout, and certificate policy to public REST reads.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER Path
        Public path beginning with /api/.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER TimeoutSeconds
        Maximum duration of one public REST read. Default 30.
        .OUTPUTS
        [PSObject] Public API response.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOperationsPublicGet -Connection $connection -Path '/api/collectors'
        .NOTES
        Internal endpoints require their separately authorized caller.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidatePattern('^/api/')] [String]$Path,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$TimeoutSeconds = 30,
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls
    )

    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $uri = [Uri]::new([Uri]$Connection.ServiceUri, "/suite-api$Path")
    return Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -TimeoutSec $TimeoutSeconds `
        -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
}
function Get-VcfUpgradePrecheckOperationsAdapterInstance {

    <#
        .SYNOPSIS
        Reads all configured Operations adapter instances through the public SDK API.
        .DESCRIPTION
        Uses one scoped connection and optionally filters to one adapter kind.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER AdapterKindKey
        Optional exact adapter-kind filter, such as VcfAdapter for manager discovery.
        .OUTPUTS
        [PSObject] AdapterInstancesInfoDto response.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsAdapterInstance -Connection $connection
        .NOTES
        Returned credential metadata is not report data and must be projected before reporting.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$AdapterKindKey = ''
    )

    $queryArgs = @{ Server = $Connection; ErrorAction = 'Stop' }
    if (-not [String]::IsNullOrWhiteSpace($AdapterKindKey)) { $queryArgs.AdapterKindKey = $AdapterKindKey }
    return Invoke-VcfOpsEnumerateAdapterInstances @queryArgs
}
function Get-VcfUpgradePrecheckOperationsCollector {

    <#
        .SYNOPSIS
        Retrieves registered Operations collectors through the public SDK API.
        .DESCRIPTION
        Shares one explicitly scoped API boundary between Aria and VCF Operations checks.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .OUTPUTS
        [PSObject] Collector inventory response.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsCollector -Connection $connection
        .NOTES
        The API returns all collectors when no host filter is supplied.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    return Invoke-VcfOpsGetCollectors -Server $Connection -ErrorAction Stop
}
function Get-VcfUpgradePrecheckOperationsCriticalAlert {

    <#
        .SYNOPSIS
        Retrieves all active Critical and Immediate alerts from Operations.
        .DESCRIPTION
        Pages through the public alert query using one SDK connection. Callers requesting partial
        coverage can report verified alerts from validated pages.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER PageSize
        Requested alerts per page. Default 1000.
        .PARAMETER LookbackDays
        Restricts the query to alerts whose start time is within this many days of now. 0 (default) applies no start-time filter.
        .PARAMETER Coverage
        Optional state for callers that report alerts from validated pages after a collection failure.
        .OUTPUTS
        [PSCustomObject] Collected _Alerts and the number of records collected.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsCriticalAlert -Connection $connection -LookbackDays 30
        .NOTES
        The scope is all monitored resources in this Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$PageSize = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$LookbackDays = 0,
        [Parameter()] [Hashtable]$Coverage
    )

    $queryParameter = @{ ActiveOnly = $true; AlertCriticality = @('CRITICAL', 'IMMEDIATE') }
    if ($LookbackDays -gt 0) {
        $startTime = [DateTimeOffset]::UtcNow.AddDays(-$LookbackDays).ToUnixTimeMilliseconds()
        $queryParameter.StartTimeRange = Initialize-VcfOpsTimeRange -StartTime ([UInt64]$startTime)
    }
    $query = Initialize-VcfOpsAlertQuery @queryParameter
    $reader = {
        Param ($Page, $Size, $Server, $Query)
        Invoke-VcfOpsQueryAlert -Server $Server -AlertQuery $Query -Page $Page -PageSize $Size -ErrorAction Stop
    }
    $alerts = @(Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -PageArguments @($Connection, $query) `
        -ItemsProperty '_Alerts' -IdentityProperty 'AlertId' -PageSize $PageSize -Coverage $Coverage)
    return [PSCustomObject]@{ _Alerts = $alerts; PageInfo = [PSCustomObject]@{ TotalCount = $alerts.Count } }
}
function Get-VcfUpgradePrecheckOperationsResource {

    <#
        .SYNOPSIS
        Resolves an Operations resource through the public resource API.
        .DESCRIPTION
        Uses the existing SDK session for a bounded REST GET and explicit certificate policy.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER ResourceId
        Resource UUID returned by Operations.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .OUTPUTS
        [PSObject] Public resource response.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsResource -Connection $connection -ResourceId $resourceId
        .NOTES
        No unsupported API acknowledgement is sent.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [Guid]$ResourceId,
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls
    )

    return Invoke-VcfUpgradePrecheckOperationsPublicGet -Connection $Connection -Path "/api/resources/$($ResourceId.ToString())" `
        -AllowInsecureTls:$AllowInsecureTls
}
function Get-VcfUpgradePrecheckOperationsAdapterResource {

    <#
        .SYNOPSIS
        Reads every resource page associated with one Operations adapter.
        .DESCRIPTION
        Uses the public adapter resource API with the current session and shared pagination validation.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER AdapterId
        Adapter UUID from inventory.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .OUTPUTS
        [PSCustomObject] Complete ResourceList response.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsAdapterResource -Connection $connection -AdapterId $adapterId
        .NOTES
        Resource states can include entries for other adapters and must be matched by exact ID.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [Guid]$AdapterId,
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls
    )

    $reader = {
        Param ($Page, $Size, $Server, $Id, $Tls)
        Invoke-VcfUpgradePrecheckOperationsPublicGet -Connection $Server `
            -Path "/api/adapters/$($Id.ToString())/resources?page=$Page&pageSize=$Size" -AllowInsecureTls:$Tls
    }
    $resources = @(Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -PageArguments @($Connection, $AdapterId, $AllowInsecureTls) `
        -ItemsProperty 'ResourceList' -IdentityProperty 'Identifier')
    return [PSCustomObject]@{ ResourceList = $resources; PageInfo = [PSCustomObject]@{ TotalCount = $resources.Count } }
}
function Get-VcfUpgradePrecheckOperationsAdapterRow {

    <#
        .SYNOPSIS
        Evaluates whether one Operations adapter is collecting from its associated resources.
        .DESCRIPTION
        Counts receiving, nonreceiving, and unknown states belonging to the exact adapter identity.
        .PARAMETER Adapter
        Adapter inventory record.
        .PARAMETER Resources
        Complete resource inventory for the adapter.
        .OUTPUTS
        [PSCustomObject] Scalar adapter row with collection counts and status.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsAdapterRow -Adapter $adapter -Resources $resources
        .NOTES
        Pass requires at least one receiving resource and a known state for every resource.
        Empty adapters are skipped.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Resources
    )

    $receiving = 0; $notReceiving = 0; $unknown = 0
    $adapterId = [String]$Adapter.Id
    $receivingStates = @('DATARECEIVING', 'OLDDATARECEIVING')
    $notReceivingStates = @('ERROR', 'DOWN', 'NODATARECEIVING', 'NOPARENTMONITORING', 'COLLECTORDOWN')
    foreach ($resource in $Resources) {
        $states = @($resource.ResourceStatusStates | Where-Object { $_ -and [String]$_.AdapterInstanceId -eq $adapterId })
        if ($states.Count -ne 1) { $unknown++; continue }
        $state = ([String]$states[0].ResourceStatus -replace '_', '').ToUpperInvariant()
        switch ($state) {
            { $_ -in $receivingStates } { $receiving++; break }
            { $_ -in $notReceivingStates } { $notReceiving++; break }
            default { $unknown++ }
        }
    }
    $status = if ($Resources.Count -eq 0) { 'Skipped' } elseif ($receiving -gt 0 -and $unknown -eq 0) { 'Pass' } else { 'Fail' }
    return [PSCustomObject]@{
        Name = [String]$Adapter.ResourceKey.Name; AdapterKindKey = [String]$Adapter.ResourceKey.AdapterKindKey
        ResourceCount = $Resources.Count; Receiving = $receiving; NotReceiving = $notReceiving; Unknown = $unknown; Status = $status
    }
}
function New-VcfUpgradePrecheckOperationsAdapterErrorRow {
    <#
        .SYNOPSIS
        Preserves a failed adapter's identity and unavailable resource counts.
        .DESCRIPTION
        Retains the existing Aria and VCF Operations evidence labels.
        .PARAMETER Adapter
        Original inventory record.
        .PARAMETER Mode
        Operations or Aria report contract.
        .OUTPUTS
        [PSCustomObject] Scalar Fail row.
        .EXAMPLE
        New-VcfUpgradePrecheckOperationsAdapterErrorRow -Adapter $adapter -Mode Operations
        .NOTES
        Authentication and transport exceptions are not included in report rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Operations','Aria')] [String]$Mode
    )

    $name = [String]$Adapter.ResourceKey.Name
    $unavailable = 'Unknown'
    if ($Mode -eq 'Operations') {
        $unavailable = 'Unavailable'
        if ([String]::IsNullOrWhiteSpace($name)) { $name = 'Unnamed adapter' }
    }
    return [PSCustomObject]@{ Name = $name; AdapterKindKey = [String]$Adapter.ResourceKey.AdapterKindKey; ResourceCount = $unavailable; Receiving = $unavailable; NotReceiving = $unavailable; Unknown = $unavailable; Status = 'Fail' }
}
function New-VcfUpgradePrecheckOperationsAdapterWorkState {
    <#
        .SYNOPSIS
        Validates adapter identities before dispatch and allocates ordered result slots.
        .DESCRIPTION
        Preserves VCF duplicate-ID rejection and Aria's existing UUID parameter validation.
        .PARAMETER Adapter
        Original adapter inventory in source order.
        .PARAMETER Mode
        Operations or Aria report contract.
        .OUTPUTS
        [PSCustomObject] Queue and indexed result slots.
        .EXAMPLE
        New-VcfUpgradePrecheckOperationsAdapterWorkState -Adapter $adapters -Mode Operations
        .NOTES
        Invalid adapters retain Fail rows and never issue resource requests.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Operations','Aria')] [String]$Mode
    )

    $queue = [System.Collections.Concurrent.ConcurrentQueue[Object]]::new()
    $rows = [Object[]]::new($Adapter.Count)
    $seen = [System.Collections.Generic.HashSet[Guid]]::new()
    for ($index = 0; $index -lt $Adapter.Count; $index++) {
        $item = $Adapter[$index]
        $id = [Guid]::Empty
        $valid = [Guid]::TryParse([String]$item.Id, [Ref]$id)
        if ($valid -and $Mode -eq 'Operations') {
            $valid = -not [String]::IsNullOrWhiteSpace([String]$item.ResourceKey.Name) -and
                -not [String]::IsNullOrWhiteSpace([String]$item.ResourceKey.AdapterKindKey) -and $seen.Add($id)
        }
        if ($valid) { $queue.Enqueue([PSCustomObject]@{ Index = $index; Adapter = $item }) }
        else { $rows[$index] = New-VcfUpgradePrecheckOperationsAdapterErrorRow -Adapter $item -Mode $Mode }
    }
    return [PSCustomObject]@{ Queue = $queue; Rows = $rows }
}
function Get-VcfUpgradePrecheckOperationsAdapterWorkRow {
    <#
        .SYNOPSIS
        Reads and evaluates one adapter without changing its pagination behavior.
        .DESCRIPTION
        Uses the existing REST and pagination helpers and retains per-adapter failures.
        .PARAMETER Adapter
        Validated inventory record.
        .PARAMETER Mode
        Operations or Aria transport.
        .PARAMETER Connection
        Operations endpoint and session token.
        .PARAMETER CredentialInfo
        Aria endpoint, token and certificate policy.
        .PARAMETER AllowInsecureTls
        Explicit Operations certificate exception.
        .OUTPUTS
        [PSCustomObject] Scalar adapter evidence row.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsAdapterWorkRow -Adapter $adapter -Mode Operations -Connection $connection
        .NOTES
        Page requests within this adapter remain sequential.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Operations','Aria')] [String]$Mode,
        [Parameter()] [AllowNull()] [PSObject]$Connection,
        [Parameter()] [AllowNull()] [PSObject]$CredentialInfo,
        [Parameter()] [Switch]$AllowInsecureTls
    )

    try {
        if ($Mode -eq 'Operations') {
            $response = Get-VcfUpgradePrecheckOperationsAdapterResource -Connection $Connection -AdapterId $Adapter.Id -AllowInsecureTls:$AllowInsecureTls
        } else {
            $response = Get-VcfUpgradePrecheckAriaOpsAdapterResource -CredentialInfo $CredentialInfo -AdapterId $Adapter.Id
        }
        return Get-VcfUpgradePrecheckOperationsAdapterRow -Adapter $Adapter -Resources @($response.ResourceList)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not evaluate collection for adapter '$($Adapter.ResourceKey.Name)'."
        return New-VcfUpgradePrecheckOperationsAdapterErrorRow -Adapter $Adapter -Mode $Mode
    }
}
function Invoke-VcfUpgradePrecheckOperationsAdapterWorker {
    <#
        .SYNOPSIS
        Drains adapter work with a private REST transport descriptor.
        .DESCRIPTION
        Reuses one imported module per worker and never opens or shares an SDK client.
        .PARAMETER State
        Queue, immutable transport fields and parent logging configuration.
        .OUTPUTS
        [PSCustomObject] Indexed scalar result envelopes.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOperationsAdapterWorker -State $state
        .NOTES
        Worker lifetime is bounded by the caller's parallel pipeline.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$State
    )

    $Script:VcfUpgradePrecheckLogFilePath = $State.LogFilePath
    $Script:VcfUpgradePrecheckLogLevel = $State.LogLevel
    $Script:VcfUpgradePrecheckCurrentCheckId = $State.CheckId
    $connection = $null; $credentialInfo = $null
    if ($State.Mode -eq 'Operations') {
        $connection = [PSCustomObject]@{ ServiceUri = $State.Transport.ServiceUri; SessionSecret = $State.Transport.SessionSecret }
    } else {
        $credentialInfo = [PSCustomObject]@{ Fqdn = $State.Transport.Fqdn; ApiToken = $State.Transport.ApiToken; AllowInsecureTls = $State.Transport.AllowInsecureTls }
    }
    $item = $null
    while ($State.Queue.TryDequeue([Ref]$item)) {
        $row = Get-VcfUpgradePrecheckOperationsAdapterWorkRow -Adapter $item.Adapter -Mode $State.Mode -Connection $connection -CredentialInfo $credentialInfo -AllowInsecureTls:$State.AllowInsecureTls
        [PSCustomObject]@{ Index = $item.Index; Row = $row }
    }
}
function Get-VcfUpgradePrecheckOperationsAdapterRowSet {
    <#
        .SYNOPSIS
        Collects adapter resources with bounded parallelism and ordered results.
        .DESCRIPTION
        Serializes module initialization, snapshots read-only REST authentication fields, and keeps
        pagination sequential within each adapter. A limit of one runs in the caller's scope.
        .PARAMETER Adapter
        Original inventory records.
        .PARAMETER Mode
        Operations or Aria transport and report contract.
        .PARAMETER Connection
        Operations SDK connection used only to snapshot endpoint and token fields.
        .PARAMETER CredentialInfo
        Aria credential information; acquires its token once before parallel dispatch.
        .PARAMETER AllowInsecureTls
        Explicit Operations certificate exception.
        .PARAMETER MaxConcurrentAdapters
        Maximum concurrent adapter workers, between one and eight. Default three.
        .OUTPUTS
        [Object[]] Scalar adapter rows in inventory order.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsAdapterRowSet -Adapter $adapters -Mode Operations -Connection $connection -MaxConcurrentAdapters 3
        .NOTES
        Worker initialization failures produce Fail rows for any uncollected adapters.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Adapter,
        [Parameter(Mandatory = $true)] [ValidateSet('Operations','Aria')] [String]$Mode,
        [Parameter()] [AllowNull()] [PSObject]$Connection,
        [Parameter()] [AllowNull()] [PSObject]$CredentialInfo,
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [ValidateRange(1,8)] [Int]$MaxConcurrentAdapters = 3
    )

    $work = New-VcfUpgradePrecheckOperationsAdapterWorkState -Adapter $Adapter -Mode $Mode
    $rows = $work.Rows
    if ($work.Queue.Count -eq 0) { return $rows }
    if ($MaxConcurrentAdapters -eq 1 -or $work.Queue.Count -eq 1) {
        $item = $null
        while ($work.Queue.TryDequeue([Ref]$item)) {
            $rows[$item.Index] = Get-VcfUpgradePrecheckOperationsAdapterWorkRow -Adapter $item.Adapter -Mode $Mode -Connection $Connection -CredentialInfo $CredentialInfo -AllowInsecureTls:$AllowInsecureTls
        }
        return $rows
    }
    try {
        if ($Mode -eq 'Operations') {
            $null = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
            $transport = [PSCustomObject]@{ ServiceUri = [String]$Connection.ServiceUri; SessionSecret = [String]$Connection.SessionSecret }
        } else {
            $token = Get-VcfUpgradePrecheckAriaOpsApiToken -CredentialInfo $CredentialInfo
            $transport = [PSCustomObject]@{ Fqdn = [String]$CredentialInfo.Fqdn; ApiToken = [String]$token; AllowInsecureTls = [Bool]$CredentialInfo.AllowInsecureTls }
        }
        $state = @{
            Queue = $work.Queue; Mode = $Mode; Transport = $transport; AllowInsecureTls = $AllowInsecureTls.IsPresent
            ModulePath = Get-VcfUpgradePrecheckModuleManifestPath; ModuleLoadLock = [Object]::new()
            LogFilePath = $Script:VcfUpgradePrecheckLogFilePath; LogLevel = $Script:VcfUpgradePrecheckLogLevel; CheckId = $Script:VcfUpgradePrecheckCurrentCheckId
        }
        $workerCount = [Math]::Min($MaxConcurrentAdapters, $work.Queue.Count)
        $completed = @(1..$workerCount | ForEach-Object -ThrottleLimit $workerCount -Parallel {
            $state = $using:state
            try {
                [Threading.Monitor]::Enter($state.ModuleLoadLock)
                try { Import-Module $state.ModulePath -Force -ErrorAction Stop }
                finally { [Threading.Monitor]::Exit($state.ModuleLoadLock) }
                & (Get-Module VcfUpgradePrecheck) { Param($State) Invoke-VcfUpgradePrecheckOperationsAdapterWorker -State $State } $state
            } catch { [PSCustomObject]@{ Index = -1; Row = $null } }
        })
        foreach ($result in $completed) {
            if ($result.Index -ge 0 -and $result.Index -lt $rows.Length) { $rows[$result.Index] = $result.Row }
            else { Write-LogMessage -Type DEBUG -Message 'An adapter worker could not initialize.' }
        }
    } catch { Write-LogMessage -Type DEBUG -Message 'Adapter worker preparation failed.' }
    for ($index = 0; $index -lt $Adapter.Count; $index++) {
        if ($null -eq $rows[$index]) { $rows[$index] = New-VcfUpgradePrecheckOperationsAdapterErrorRow -Adapter $Adapter[$index] -Mode $Mode }
    }
    return $rows
}
function Resolve-VcfUpgradePrecheckOperationsCertificateScope {
    <#
        .SYNOPSIS
        Validates an exact Operations certificate-management scope.
        .DESCRIPTION
        ARIA has no manager/domain selector. SDDC requires a discovered FQDN and an optional
        owning-domain UUID. Canonicalizes UUIDs without inferring IDs from display names.
        .PARAMETER ComponentType
        Native ARIA or SDDC scope.
        .PARAMETER DomainId
        Optional owning domain UUID.
        .PARAMETER ManagerFqdn
        Exact discovered manager FQDN for SDDC.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckOperationsCertificateScope -ComponentType SDDC -ManagerFqdn 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('ARIA', 'SDDC')] [String]$ComponentType,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DomainId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ManagerFqdn = ''
    )

    if ($ComponentType -eq 'SDDC' -and ([String]::IsNullOrWhiteSpace($ManagerFqdn) -or
        -not $ManagerFqdn.Contains('.') -or [Uri]::CheckHostName($ManagerFqdn) -ne [UriHostNameType]::Dns)) {
        throw [System.ArgumentException]::new('SDDC renewal policy requires the exact discovered manager FQDN.')
    }
    if ($ComponentType -eq 'ARIA' -and ($ManagerFqdn -ne '' -or $DomainId -ne '')) {
        throw [System.ArgumentException]::new('ARIA renewal policy has no manager or domain scope.')
    }
    $domainUuid = [Guid]::Empty
    if ($DomainId -ne '' -and (-not [Guid]::TryParse($DomainId, [Ref]$domainUuid) -or $domainUuid -eq [Guid]::Empty)) {
        throw [System.ArgumentException]::new('Domain renewal policy requires the exact owning-manager domain UUID.')
    }
    if ($DomainId -ne '') { $DomainId = $domainUuid.ToString() }
    return [PSCustomObject]@{ ComponentType = $ComponentType.ToUpperInvariant(); ManagerFqdn = $ManagerFqdn; DomainId = $DomainId }
}
function Get-VcfUpgradePrecheckOperationsCertificateAutoRenewal {

    <#
        .SYNOPSIS
        Reads scoped VCF certificate renewal policy from Operations 9.0.
        .DESCRIPTION
        Uses the existing SDK token and internal read-only status API. Requires explicit Boolean
        evidence and returns policy metadata only. Not enabled can mean an unset setting; enabled
        does not establish certificate eligibility, renewal success or safe expiration headroom.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER ComponentType
        Native 9.0 policy scope: ARIA or SDDC.
        .PARAMETER Connection
        Existing authenticated Operations SDK connection.
        .PARAMETER DomainId
        Optional exact domain UUID from its owning manager; omitted means instance-wide policy.
        .PARAMETER ManagerFqdn
        Exact discovered manager FQDN, required only for SDDC scope.
        .PARAMETER TimeoutSeconds
        Bounded status request timeout, default 30 seconds.
        .OUTPUTS
        [PSCustomObject] Scoped policy evidence without a certificate health verdict.
        .EXAMPLE
        $policy = Get-VcfUpgradePrecheckOperationsCertificateAutoRenewal -Connection $connection -ComponentType SDDC -ManagerFqdn 'sddc.example.com'
        .NOTES
        Domain inheritance is resolved by Operations. Never substitute the instance flag for
        a domain query or infer per-certificate support from this policy flag alone.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateSet('ARIA', 'SDDC')] [String]$ComponentType,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DomainId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ManagerFqdn = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 30
    )

    $scope = Resolve-VcfUpgradePrecheckOperationsCertificateScope -ComponentType $ComponentType -ManagerFqdn $ManagerFqdn -DomainId $DomainId
    $DomainId = $scope.DomainId
    $query = "?vcfComponentType=$($ComponentType.ToUpperInvariant())"
    if ($ComponentType -eq 'SDDC') { $query = "$query&vcfHostName=$([Uri]::EscapeDataString($ManagerFqdn))" }
    if ($DomainId -ne '') { $query = "$query&vcfDomainId=$([Uri]::EscapeDataString($DomainId))" }
    $uri = [Uri]::new([Uri]$Connection.ServiceUri, "/suite-api/internal/certificatemanagement/autorenew/status$query")
    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-Ops-API-use-unsupported'] = 'true'
    $response = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -TimeoutSec $TimeoutSeconds `
        -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
    if ($response.autoRenewEnabled -isnot [Bool]) {
        throw [System.IO.InvalidDataException]::new('Operations certificate renewal policy has no explicit Boolean state.')
    }
    $policyState = 'Not enabled'
    if ($response.autoRenewEnabled) { $policyState = 'Enabled' }
    return [PSCustomObject]@{
        ComponentType = $ComponentType.ToUpperInvariant(); ManagerFqdn = $ManagerFqdn; DomainId = $DomainId
        Enabled = $response.autoRenewEnabled; PolicyState = $policyState; CollectedAtUtc = [DateTime]::UtcNow
    }
}
function Get-VcfUpgradePrecheckOperationsManagedCertificatePage {
    <#
        .SYNOPSIS
        Reads one page of Operations 9.0 managed-certificate metadata.
        .DESCRIPTION
        POSTs only the internal read-only query route. Paging uses URI parameters; the 9.0
        service ignores start/limit body values. No collection, renewal or settings API is invoked.
        .PARAMETER AllowInsecureTls
        Uses the scan certificate exception.
        .PARAMETER Connection
        Existing authenticated Operations connection.
        .PARAMETER Page
        Zero-based page index.
        .PARAMETER PageSize
        Requested page size.
        .PARAMETER Scope
        Validated component/manager/domain scope.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsManagedCertificatePage -Connection $connection -Scope $scope -Page 0 -PageSize 100
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateRange(0, 999)] [Int]$Page,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 1000)] [Int]$PageSize,
        [Parameter(Mandatory = $true)] [PSObject]$Scope
    )

    $criteria = @{ VCF_COMPONENT_TYPE = $Scope.ComponentType }
    if ($Scope.ComponentType -eq 'SDDC') { $criteria.VCF_INSTANCE_ENDPOINT = $Scope.ManagerFqdn }
    if ($Scope.DomainId -ne '') { $criteria.SDDC_DOMAIN_ID = $Scope.DomainId }
    $body = @{ searchCriteria = $criteria } | ConvertTo-Json -Depth 3 -Compress
    $uri = [Uri]::new([Uri]$Connection.ServiceUri, "/suite-api/internal/certificatemanagement/certificates/query?page=$Page&pageSize=$PageSize")
    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-Ops-API-use-unsupported'] = 'true'
    $response = Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Body $body -ContentType 'application/json' `
        -TimeoutSec 30 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
    if ($response.vcfCertificateModels -isnot [Array] -or $response.pageInfo.page -ne $Page -or
        $response.pageInfo.pageSize -ne $PageSize -or @($response.vcfCertificateModels | Where-Object { $null -eq $_ }).Count -gt 0) {
        throw [IO.InvalidDataException]::new('Operations managed-certificate page is missing, malformed or not the requested page.')
    }
    return $response
}
function ConvertTo-VcfUpgradePrecheckOperationsManagedCertificate {
    <#
        .SYNOPSIS
        Projects reported certificate renewal metadata without certificate contents or keys.
        .DESCRIPTION
        Verifies certificate identity and requested manager/domain scope. Keeps per-certificate
        setting, state and operation outcome distinct; unrecognized values remain UNKNOWN.
        Does not assert active deployment, successful renewal or expiration health.
        .PARAMETER Certificate
        One native managed-certificate metadata record.
        .PARAMETER Scope
        Validated query scope.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckOperationsManagedCertificate -Certificate $record -Scope $scope
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Certificate,
        [Parameter(Mandatory = $true)] [PSObject]$Scope
    )

    $key = [Guid]::Empty
    if (-not [Guid]::TryParseExact([String]$Certificate.certificateResourceKey, 'D', [Ref]$key) -or $key -eq [Guid]::Empty) {
        throw [IO.InvalidDataException]::new('Operations managed-certificate identity is invalid.')
    }
    $domain = [String]$Certificate.domainId
    if ($Scope.ComponentType -eq 'SDDC') {
        $domainUuid = [Guid]::Empty
        if ($Certificate.vcfEndpoint -isnot [String] -or $Certificate.vcfEndpoint.TrimEnd('.') -ine $Scope.ManagerFqdn.TrimEnd('.') -or
            -not [Guid]::TryParseExact($domain, 'D', [Ref]$domainUuid) -or $domainUuid -eq [Guid]::Empty -or
            ($Scope.DomainId -ne '' -and $domainUuid.ToString() -ine $Scope.DomainId)) {
            throw [IO.InvalidDataException]::new('Operations managed-certificate evidence belongs to an unverified manager or domain.')
        }
        $domain = $domainUuid.ToString()
    }
    $setting = 'UNKNOWN'; $state = 'UNKNOWN'; $operation = 'UNKNOWN'
    if ($Certificate.autoRenewInfo.autoRenewStatus -in @('ENABLED', 'DISABLED', 'NOT_SUPPORTED', 'UNKNOWN')) { $setting = ([String]$Certificate.autoRenewInfo.autoRenewStatus).ToUpperInvariant() }
    if ($Certificate.autoRenewState -in @('ENABLED', 'DISABLED', 'FAILED', 'NOT_SUPPORTED')) { $state = ([String]$Certificate.autoRenewState).ToUpperInvariant() }
    if ($Certificate.autoRenewInfo.autoRenewOperationStatus -in @('SUCCESS', 'PASS', 'FAILED')) { $operation = ([String]$Certificate.autoRenewInfo.autoRenewOperationStatus).ToUpperInvariant() }
    return [PSCustomObject]@{
        CertificateKey = $key.ToString(); ComponentType = $Scope.ComponentType; ManagerFqdn = $Scope.ManagerFqdn; DomainId = $domain
        ApplianceType = [String]$Certificate.appliance; Category = [String]$Certificate.category; CertificateType = [String]$Certificate.type
        IssuedTo = [String]$Certificate.issuedTo; RenewalSetting = $setting; RenewalState = $state; OperationStatus = $operation
        FailureReported = -not [String]::IsNullOrWhiteSpace([String]$Certificate.autoRenewInfo.autoRenewFailureReason)
    }
}
function Get-VcfUpgradePrecheckOperationsManagedCertificateIdentity {
    <#
        .SYNOPSIS
        Reads one exact managed-certificate identity and renewal record from Operations9.
        .DESCRIPTION
        Requires a certificate UUID, matching returned identity and verified scope. Accepts only
        a SHA256 fingerprint and projects metadata without certificate contents or private keys.
        .PARAMETER AllowInsecureTls
        Uses the scan certificate exception.
        .PARAMETER CertificateKey
        Exact certificate UUID from the complete scoped inventory.
        .PARAMETER ComponentType
        Native ARIA or SDDC scope.
        .PARAMETER Connection
        Existing authenticated Operations connection.
        .PARAMETER DomainId
        Optional exact owning-domain UUID.
        .PARAMETER ManagerFqdn
        Exact discovered SDDC Manager FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsManagedCertificateIdentity -Connection $connection -ComponentType SDDC -ManagerFqdn 'sddc.example.com' -CertificateKey $record.CertificateKey
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Guid]$CertificateKey,
        [Parameter(Mandatory = $true)] [ValidateSet('ARIA', 'SDDC')] [String]$ComponentType,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DomainId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ManagerFqdn = ''
    )

    if ($CertificateKey -eq [Guid]::Empty) { throw [ArgumentException]::new('A managed certificate UUID is required.') }
    $scope = Resolve-VcfUpgradePrecheckOperationsCertificateScope -ComponentType $ComponentType -ManagerFqdn $ManagerFqdn -DomainId $DomainId
    $uri = [Uri]::new([Uri]$Connection.ServiceUri, "/suite-api/internal/certificatemanagement/certificates/$($CertificateKey.ToString())")
    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-Ops-API-use-unsupported'] = 'true'
    $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -TimeoutSec 30 -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
    $record = ConvertTo-VcfUpgradePrecheckOperationsManagedCertificate -Certificate $response -Scope $scope
    $fingerprint = ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $response.thumbPrint
    if ($record.CertificateKey -ne $CertificateKey.ToString() -or $fingerprint -eq '') {
        throw [IO.InvalidDataException]::new('Managed certificate identity or SHA256 fingerprint is unavailable or mismatched.')
    }
    $record | Add-Member -MemberType NoteProperty -Name FingerprintSha256 -Value $fingerprint
    return $record
}
function Get-VcfUpgradePrecheckOperationsManagedCertificate {
    <#
        .SYNOPSIS
        Reads complete scoped Operations 9.0 certificate renewal metadata.
        .DESCRIPTION
        Reuses the shared complete-inventory pager and validated scope. Projects only nonsecret
        metadata and returns no partial inventory after an invalid scope or identity.
        .PARAMETER AllowInsecureTls
        Uses the scan certificate exception.
        .PARAMETER ComponentType
        ARIA for management components or SDDC for one owning instance.
        .PARAMETER Connection
        Existing authenticated Operations connection.
        .PARAMETER DomainId
        Optional exact owning-domain UUID.
        .PARAMETER ManagerFqdn
        Exact discovered manager FQDN for SDDC.
        .PARAMETER PageSize
        Requested page size, default1000.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsManagedCertificate -Connection $connection -ComponentType SDDC -ManagerFqdn 'sddc.example.com'
        .NOTES
        Report integration still requires exact certificate matching; subject text is not ownership proof.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateSet('ARIA', 'SDDC')] [String]$ComponentType,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DomainId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ManagerFqdn = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$PageSize = 1000
    )

    $scope = Resolve-VcfUpgradePrecheckOperationsCertificateScope -ComponentType $ComponentType -ManagerFqdn $ManagerFqdn -DomainId $DomainId
    $reader = {
        Param ($Page, $Size, $Server, $QueryScope, $Tls)
        Get-VcfUpgradePrecheckOperationsManagedCertificatePage -Connection $Server -Scope $QueryScope -Page $Page -PageSize $Size -AllowInsecureTls:$Tls
    }
    $certificates = @(Get-VcfUpgradePrecheckOperationsPagedItem -PageReader $reader -PageArguments @($Connection, $scope, $AllowInsecureTls) `
        -ItemsProperty 'vcfCertificateModels' -IdentityProperty 'certificateResourceKey' -PageSize $PageSize)
    $records = [System.Collections.Generic.List[Object]]::new()
    foreach ($certificate in $certificates) { $records.Add((ConvertTo-VcfUpgradePrecheckOperationsManagedCertificate -Certificate $certificate -Scope $scope)) }
    return $records.ToArray()
}
function Get-VcfUpgradePrecheckOperationsCertificate {

    <#
        .SYNOPSIS
        Reads the public Operations certificate inventory.
        .DESCRIPTION
        Wraps GET /api/certificate through its supported PowerCLI SDK binding.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .OUTPUTS
        [Object] Certificate inventory returned by the SDK.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsCertificate -Connection $connection
        .NOTES
        Shared by Aria Operations and VCF Operations checks.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    return Invoke-VcfOpsGetAllCertificates -Server $Connection -ErrorAction Stop
}
#endregion
