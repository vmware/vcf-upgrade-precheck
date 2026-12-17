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
#region NsxManagerApiHelpers
#
# The NSX Manager node/fabric/cluster REST API (Manager API, "/api/v1/...") is a distinct
# surface from the Policy API ("/policy/api/v1/...") that VMware.Sdk.Nsx.Policy covers.
# No SDK cmdlets exist for API rate-limiting, password expiration, compute-manager status, node
# disk space, or node install/upgrade. A hand-written REST helper is required, same as for
# Aria Suite Lifecycle (see VrslcmHelpers.ps1).

function Invoke-VcfUpgradePrecheckNsxManagerApi {
    <#
        .SYNOPSIS
        Calls NSX Manager's node/fabric/cluster REST API (Manager API) with HTTP Basic Auth.

        .DESCRIPTION
        Thin Invoke-RestMethod wrapper - no PowerCLI/OpenAPI SDK covers the NSX Manager API
        namespace used by these checks (see file header). -SkipCertificateCheck is only passed
        when Context.AllowInsecureTls is $true (the run's resolved AllowInsecureTls value,
        derived from PowerCLI's InvalidCertificateAction setting - see Invoke-VcfUpgradePrecheck in
        Orchestrator.ps1) rather than being unconditional; an untrusted certificate encountered
        while that is $false surfaces as a
        clear, actionable error via Get-VcfUpgradePrecheckTlsTrustErrorMessage instead of being silently
        accepted.

        Requests use a 30-second connection timeout.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object with direct NSX credentials or an SDDC Manager connection.

        .PARAMETER Fqdn
        The NSX Manager (cluster VIP) FQDN.

        .PARAMETER Path
        The NSX Manager API path, e.g. '/api/v1/cluster/api-service'.

        .OUTPUTS
        The parsed JSON response.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $username = if ($Context.NsxManagerFqdn) { '' } else { 'admin' }
    $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType NSXT_MANAGER -AccountType SYSTEM -Fqdn $Fqdn -Username $username

    try {
        return Invoke-RestMethod -Uri "https://$Fqdn$Path" -Method Get -Credential $credential -Authentication Basic `
            -ContentType 'application/json' -ConnectionTimeoutSeconds 30 -SkipCertificateCheck:$Context.AllowInsecureTls -ErrorAction Stop
    } catch {
        $message = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'NSX Manager' -Fqdn $Fqdn -ErrorMessage $_.Exception.Message -ExceptionDetail $_.Exception.ToString()
        if (-not $message) {
            throw
        }
        throw [System.InvalidOperationException]::new($message)
    }
}
function Get-VcfUpgradePrecheckNsxClusterNodeNameMap {
    <#
        .SYNOPSIS
        Gets NSX appliance FQDNs indexed by node UUID.
        .DESCRIPTION
        Reads cluster configuration once and indexes records with a usable UUID and FQDN.
        .PARAMETER Context
        Current NSX connection context.
        .PARAMETER Fqdn
        Owning NSX Manager endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxClusterNodeNameMap -Context $context -Fqdn 'nsx.example.com'
        .NOTES
        API errors propagate so callers can select their own fallback.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $names = @{}
    $cluster = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Fqdn -Path '/api/v1/cluster' -ErrorAction Stop
    foreach ($info in @($cluster.nodes)) {
        if ($info.node_uuid -is [String] -and -not [String]::IsNullOrWhiteSpace($info.node_uuid) -and
            $info.fqdn -is [String] -and -not [String]::IsNullOrWhiteSpace($info.fqdn)) {
            $names[$info.node_uuid] = $info.fqdn
        }
    }
    return $names
}
function Get-VcfUpgradePrecheckNsxManagerPagedResult {

    <#
        .SYNOPSIS
        Reads a complete NSX Manager results list through cursor pagination.
        .DESCRIPTION
        Rejects malformed pages, null records, repeated cursors, and incomplete bounded traversal.
        .PARAMETER Context
        Current manager-scoped credentials and TLS policy.
        .PARAMETER ReuseTopology
        Reuses complete standard topology lists within the current scan.
        .PARAMETER Server
        NSX Manager target FQDN.
        .PARAMETER Path
        Initial Manager API query path.
        .PARAMETER MaximumPages
        Maximum pages accepted before reporting incomplete evidence.
        .PARAMETER IdentityProperty
        Optional field that must identify each record uniquely across pages.
        .PARAMETER Coverage
        Optional state for callers that report evidence from validated pages.
        .OUTPUTS
        [Object[]] Complete inventory, or validated pages when Coverage is supplied.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $context -Server 'nsx.example.com' -Path '/api/v1/alarms?status=OPEN'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Hashtable]$Coverage,
        [Parameter()] [String]$IdentityProperty,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 10000)] [Int]$MaximumPages = 1000,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter()] [Switch]$ReuseTopology,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    if ($ReuseTopology -and $null -eq $Coverage -and -not $IdentityProperty -and $MaximumPages -eq 1000 -and
        $Path -cin '/api/v1/cluster/nodes', '/api/v1/transport-nodes', '/api/v1/fabric/compute-managers') {
        return Get-VcfUpgradePrecheckInventorySnapshot -Context $Context -Kind NsxTopology -Scope $Path -Server $Server -Read {
            Param ($Server)
            Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Path $Path -Server $Server
        } -CanReuse {
            Param ($Item)
            $maximumCachedNodes = 20000
            if ($Item.Count -gt $maximumCachedNodes) { return $false }
            $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($node in $Item) {
                if ($node.id -isnot [String] -or [String]::IsNullOrWhiteSpace($node.id) -or -not $ids.Add($node.id)) { return $false }
            }
            return $true
        }
    }

    $items = [System.Collections.Generic.List[Object]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $separator = if ($Path.Contains('?')) { '&' } else { '?' }
    $cursorPrefix = "$Path${separator}cursor="
    $nextPath = $Path
    $page = 0
    $expectedTotal = $null
    $identities = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $Coverage) { $Coverage.Complete = $false }
    try {
        do {
            $page++
            if ($page -gt $MaximumPages) { throw [System.InvalidOperationException]::new('NSX inventory pagination exceeded its page limit; evidence is incomplete.') }
            $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path $nextPath -ErrorAction Stop
            if ($null -eq $response.results -or $response.results -isnot [Array]) {
                throw [System.InvalidOperationException]::new('NSX inventory response has no valid results array.')
            }
            if ($page -eq 1 -and $null -ne $response.result_count) {
                $expectedTotal = $response.result_count
                if (($expectedTotal -isnot [Int] -and $expectedTotal -isnot [Int64]) -or $expectedTotal -lt 0) {
                    throw [System.InvalidOperationException]::new('NSX inventory returned an invalid result count.')
                }
            }
            foreach ($item in $response.results) {
                if ($item -isnot [PSCustomObject] -and $item -isnot [Collections.IDictionary]) {
                    throw [System.InvalidOperationException]::new('NSX inventory contains a malformed record.')
                }
                if ($IdentityProperty) {
                    $identity = $item.$IdentityProperty
                    if ($identity -isnot [String] -or [String]::IsNullOrWhiteSpace($identity) -or -not $identities.Add($identity)) {
                        throw [System.InvalidOperationException]::new('NSX inventory contains a missing or repeated record identity.')
                    }
                }
            }
            $cursor = $response.cursor
            if ($null -ne $cursor -and $cursor -isnot [String]) { throw [System.InvalidOperationException]::new('NSX inventory returned a malformed pagination cursor.') }
            if ($cursor -and -not $seen.Add($cursor)) { throw [System.InvalidOperationException]::new('NSX inventory repeated a pagination cursor; evidence is incomplete.') }
            if ($null -ne $expectedTotal -and ($items.Count + $response.results.Count) -gt $expectedTotal) {
                throw [System.InvalidOperationException]::new('NSX inventory returned more records than its declared result count.')
            }
            $items.AddRange([Object[]]$response.results)
            if ($cursor -and $null -ne $expectedTotal -and $items.Count -eq $expectedTotal) {
                throw [System.InvalidOperationException]::new('NSX inventory returned a cursor after reaching its declared result count.')
            }
            if (-not $cursor) {
                if ($null -ne $expectedTotal -and $items.Count -ne $expectedTotal) {
                    throw [System.InvalidOperationException]::new('NSX inventory ended before reaching its declared result count.')
                }
                break
            }
            $nextPath = $cursorPrefix + [Uri]::EscapeDataString($cursor)
        } while ($true)
        if ($null -ne $Coverage) { $Coverage.Complete = $true }
    } catch {
        if ($null -eq $Coverage) { throw }
    }
    return $items.ToArray()
}
function Get-VcfUpgradePrecheckNsxCoordinatorAddress {
    <#
        .SYNOPSIS
        Validates the install/upgrade coordinator IP from native service configuration.
        .DESCRIPTION
        Requires explicit boolean enablement and a literal IPv4 or IPv6 address, matching
        InstallUpgradeServiceProperties.enabled_on. Rejects DNS names and abbreviated IPv4.
        .PARAMETER Configuration
        Native node install/upgrade service configuration.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCoordinatorAddress -Configuration $configuration
        .NOTES
        Returns a parsed IP address without DNS lookups or connectivity probes.
        .OUTPUTS
        [System.Net.IPAddress] Verified enabled coordinator identity.
    #>

    [CmdletBinding()]
    [OutputType([System.Net.IPAddress])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Configuration
    )

    $properties = $Configuration.service_properties
    $address = $null
    if ($Configuration -is [Array] -or $properties -is [Array] -or $properties.enabled -isnot [Bool] -or -not $properties.enabled -or
        $properties.enabled_on -isnot [String] -or [String]::IsNullOrWhiteSpace($properties.enabled_on)) {
        throw [System.FormatException]::new('Install/upgrade coordinator is disabled or its IP address is unverified.')
    }
    $value = $properties.enabled_on.Trim()
    if (-not [System.Net.IPAddress]::TryParse($value, [Ref]$address) -or
        ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $value -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')) {
        throw [System.FormatException]::new('Install/upgrade coordinator must report a literal IPv4 or IPv6 address; identity is unverified.')
    }
    return $address
}
function Get-VcfUpgradePrecheckNsxAlarm {
    <#
        .SYNOPSIS
        Retrieves OPEN and optionally ACKNOWLEDGED alarms from NSX Manager's Alarm/Event Framework (Manager API).

        .DESCRIPTION
        GET /api/v1/alarms filtered by status via Invoke-VcfUpgradePrecheckNsxManagerApi - the general alarm
        framework (manager health, remote logging, certificate expiry, cluster health, etc, per
        the NSX Manager API spec's Alarm definition). This is a distinct subsystem from the
        Policy API's /infra/realized-state/alarms (Invoke-ListAlarms, VMware.Sdk.Nsx.Policy),
        which only covers policy-intent-vs-realized-state drift and never reports alarms like
        "Remote logging not configured" - confirmed against nsx_policy_api.yaml/nsx_api.yaml in
        the VCF API specs.

        Follows the response's cursor to collect every page, since the default page_size (1000)
        could otherwise silently truncate a busy manager.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER Coverage
        Optional state for reporting validated pages when collection is incomplete.
        .PARAMETER IncludeAcknowledged
        Includes a separate paginated ACKNOWLEDGED query after OPEN collection succeeds.

        .PARAMETER Server
        The NSX Manager (cluster VIP) FQDN.

        .OUTPUTS
        [Object[]] the raw Alarm objects (id/status/severity/summary/recommended_action/
        node_display_name/...) across every page.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Hashtable]$Coverage,
        [Parameter()] [Switch]$IncludeAcknowledged,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $states = @('OPEN')
    if ($IncludeAcknowledged) { $states = @('OPEN', 'ACKNOWLEDGED') }
    $alarms = [System.Collections.Generic.List[Object]]::new()
    $seenAlarms = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $stateCoverage = $null
    if ($null -ne $Coverage) { $Coverage.Complete = $false; $stateCoverage = @{} }
    foreach ($state in $states) {
        $pageResults = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path "/api/v1/alarms?status=$state" -Coverage $stateCoverage -IdentityProperty id)
        foreach ($alarm in $pageResults) {
            if (-not $seenAlarms.Add($alarm.id)) {
                if ($null -eq $Coverage) { throw [System.InvalidOperationException]::new('NSX alarm identity appeared in multiple state queries.') }
                return $alarms.ToArray()
            }
        }
        $alarms.AddRange($pageResults)
        if ($null -ne $stateCoverage -and -not $stateCoverage.Complete) { return $alarms.ToArray() }
    }
    if ($null -ne $Coverage) { $Coverage.Complete = $true }
    return $alarms.ToArray()
}
function Get-VcfUpgradePrecheckNsxCertificate {
    <#
        .SYNOPSIS
        Retrieves the NSX Manager certificate inventory with parsed X.509 details.

        .DESCRIPTION
        Calls GET /api/v1/trust-management/certificates?details=true and follows every cursor.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Server
        The NSX Manager FQDN.

        .OUTPUTS
        [Object[]] NSX certificate records across all pages.

        .EXAMPLE
        $certificates = Get-VcfUpgradePrecheckNsxCertificate -Context $Context -Server 'nsx.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    return @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path '/api/v1/trust-management/certificates?details=true')
}
function Get-VcfUpgradePrecheckNsxManagerVersion {
    <#
        .SYNOPSIS
        Returns NSX Manager's product version as a [Version].

        .DESCRIPTION
        GET /api/v1/node/version (Manager API) via Invoke-VcfUpgradePrecheckNsxManagerApi, reading
        product_version. NSX version strings carry more dot-separated segments than [Version]
        supports (4 max) and use inconsistent separators before the trailing build number (see
        Test-VcfUpgradePrecheckBomVersionMatch for a confirmed example) - only the leading
        major.minor.patch.revision segments are needed for a >=/< comparison, so those four are
        extracted and the rest (including the build number) is discarded.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER Server
        The NSX Manager (cluster VIP) FQDN.

        .OUTPUTS
        [Version] e.g. 4.2.1.2, or $null if product_version could not be parsed.
    #>

    [CmdletBinding()]
    [OutputType([Version])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/node/version' -ErrorAction Stop
    $productVersion = [String]$response.product_version
    $match = [Regex]::Match($productVersion, '^(\d+)\.(\d+)\.(\d+)\.(\d+)')
    if (-not $match.Success) {
        return $null
    }
    return [Version]::new([Int32]$match.Groups[1].Value, [Int32]$match.Groups[2].Value, [Int32]$match.Groups[3].Value, [Int32]$match.Groups[4].Value)
}
function Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration {
    <#
        .SYNOPSIS
        Retrieves NSX Manager's local user accounts with their password-expiration properties.

        .DESCRIPTION
        GET /api/v1/node/users?internal=true (Manager API) via Invoke-VcfUpgradePrecheckNsxManagerApi - the
        vSphere-Mode-native replacement for the VCF-Mode-only credential-task/poll mechanism
        (Get-VcfUpgradePrecheckNsxCredentialExpiration in Test-VcfNsxtPasswordExpiration.ps1), which depends
        on SDDC Manager's credentials API and has no equivalent when SDDC Manager isn't present.
        -Internal:$true is required to get password_change_frequency/last_password_change on each
        result - without it, the API only returns userid/username/full_name (confirmed against
        nsx_api.yaml's NodeUserProperties/ClusterClusterNodeIdNodeListNodeUsers definitions).

        Each result's remaining-days is password_change_frequency - last_password_change; a
        password_change_frequency of 0 means the account never expires (NSX's own documented
        convention, not an inference). Missing, non-integer or out-of-range values remain
        unverified; a zero lifetime does not require last-change age for expiry evaluation.
        For sparse responses, reads the listed built-in system users individually, up to
        three requests per node. A failed individual read ends the fallback for that node.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Server
        The NSX Manager (cluster VIP) FQDN. Requests to a specific node are routed through it.

        .PARAMETER NodeType
        Manager or Edge. When supplied with NodeId, queries that node's local users through the
        cluster VIP (/api/v1/cluster/{id}/node/users or /api/v1/transport-nodes/{id}/node/users)
        instead of the VIP's own node.

        .PARAMETER NodeId
        The Manager node Id (cluster/nodes) or Edge transport node Id. Requires NodeType.

        .OUTPUTS
        [PSCustomObject[]] one per local user: Username, AccountType, Status,
        PasswordChangeFrequencyDays, LastPasswordChangeDays, DaysUntilExpiration (nullable - $null
        when expiration is disabled or unverified), plus ExpirationMetadataValid.

        .EXAMPLE
        $users = Get-VcfUpgradePrecheckNsxLocalUserPasswordExpiration -Context $Context -Server 'm01-nsx01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [ValidateSet('Manager', 'Edge')] [String]$NodeType,
        [Parameter(Mandatory = $false)] [String]$NodeId
    )

    $path = '/api/v1/node/users'
    if ($NodeType -and $NodeId) {
        $escapedId = [Uri]::EscapeDataString($NodeId)
        $path = if ($NodeType -eq 'Manager') { "/api/v1/cluster/$escapedId/node/users" } else { "/api/v1/transport-nodes/$escapedId/node/users" }
    }
    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path "${path}?internal=true" -ErrorAction Stop

    if ($response -is [Array] -or $response.results -isnot [Array]) {
        throw [System.IO.InvalidDataException]::new('NSX local-user inventory is missing or malformed; password expiry is unverified.')
    }
    $total = $response.result_count
    if (($null -ne $total -and (($total -isnot [Int] -and $total -isnot [Long]) -or $total -ne $response.results.Count)) -or
        ($null -ne $response.cursor -and ($response.cursor -isnot [String] -or $response.cursor.Length -gt 0))) {
        throw [IO.InvalidDataException]::new('NSX local-user inventory is incomplete; password expiry is unverified.')
    }
    $names = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($listedUser in $response.results) {
        if ($listedUser.username -isnot [String] -or [String]::IsNullOrWhiteSpace($listedUser.username) -or -not $names.Add($listedUser.username)) {
            throw [IO.InvalidDataException]::new('NSX local-user inventory contains a missing or duplicate username; password expiry is unverified.')
        }
    }
    $users = [System.Collections.Generic.List[PSCustomObject]]::new()
    $systemUserIds = @{ root = 0; admin = 10000; audit = 10002 }
    $attemptedIds = [System.Collections.Generic.HashSet[Int]]::new()
    $fallbackAvailable = $true
    foreach ($listedUser in $response.results) {
        $user = $listedUser
        $username = [String]$listedUser.username
        if ($fallbackAvailable -and $systemUserIds.ContainsKey($username) -and
            [String]::IsNullOrWhiteSpace($listedUser.status) -and $null -eq $listedUser.password_change_frequency) {
            $userId = $systemUserIds[$username]
            if ([String]$listedUser.userid -eq [String]$userId -and $attemptedIds.Add($userId)) {
                try {
                    $detail = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path "$path/$userId" -ErrorAction Stop
                    if ($detail.username -eq $username -and [String]$detail.userid -eq [String]$userId) { $user = $detail }
                } catch {
                    $fallbackAvailable = $false
                    Write-LogMessage -Type DEBUG -Message "Could not read individual NSX user metadata through ${Server}${path}. $($_.Exception.Message)"
                }
            }
        }
        $frequencyDays = 0L
        $ageDays = 0L
        $frequencyValid = $user.password_change_frequency -isnot [Bool] -and [String]$user.password_change_frequency -match '^\d+$' -and
            [Int64]::TryParse([String]$user.password_change_frequency, [Ref]$frequencyDays) -and $frequencyDays -le 9999
        $ageValid = $user.last_password_change -isnot [Bool] -and [String]$user.last_password_change -match '^\d+$' -and
            [Int64]::TryParse([String]$user.last_password_change, [Ref]$ageDays) -and $ageDays -le 2147483647
        $metadataValid = $frequencyValid -and ($frequencyDays -eq 0 -or $ageValid)
        $daysUntilExpiration = $null
        if ($metadataValid -and $frequencyDays -gt 0) { $daysUntilExpiration = $frequencyDays - $ageDays }
        $reportedFrequency = $null
        $reportedAge = $null
        if ($frequencyValid) { $reportedFrequency = $frequencyDays }
        if ($ageValid) { $reportedAge = $ageDays }
        $users.Add([PSCustomObject]@{
            Username                     = $user.username
            AccountType                  = $user.account_type
            Status                       = $user.status
            PasswordChangeFrequencyDays  = $reportedFrequency
            LastPasswordChangeDays       = $reportedAge
            DaysUntilExpiration          = $daysUntilExpiration
            ExpirationMetadataValid      = $metadataValid
        })
    }

    return $users.ToArray()
}
function Get-VcfUpgradePrecheckNsxNode {
    <#
        .SYNOPSIS
        Lists the individual NSX Manager and NSX Edge nodes behind an NSX Manager cluster VIP.

        .DESCRIPTION
        Paginated GET /api/v1/cluster/nodes (verified Manager roles) and GET /api/v1/transport-nodes filtered to
        node_deployment_info.resource_type EdgeNode (Edge nodes) via Invoke-VcfUpgradePrecheckNsxManagerApi.
        Each node is addressable through the VIP by Id, so per-node data (e.g. local users) can
        be retrieved without connecting to the node directly. ClusterNodeConfig has no fqdn property, so Manager
        FQDNs come from ClusterNodeInfo.fqdn in GET /api/v1/cluster, matched on node_uuid.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Server
        The NSX Manager (cluster VIP) FQDN.

        .PARAMETER ManagerOnly
        Returns only Manager nodes and skips the transport node (Edge) query.

        .OUTPUTS
        [PSCustomObject[]] one per node: Name, Id, ExternalId, NodeType, Fqdn,
        IpAddress, ApiListenIpAddress, and ApplianceConnectionIpAddress.
        Addresses and ExternalId are $null for Edge nodes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [Switch]$ManagerOnly
    )

    $nodes = [System.Collections.Generic.List[PSCustomObject]]::new()

    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $managers = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path '/api/v1/cluster/nodes' -ReuseTopology)
    $fqdnByUuid = @{}
    if (@($managers | Where-Object { [String]::IsNullOrWhiteSpace([String]$_.fqdn) }).Count -gt 0) { try {
        $clusterConfig = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/cluster' -ErrorAction Stop
        foreach ($info in @($clusterConfig.nodes)) {
            if ($info.node_uuid -and $info.fqdn) { $fqdnByUuid[[String]$info.node_uuid] = [String]$info.fqdn }
        }
    } catch { Write-LogMessage -Type DEBUG -Message "NSX cluster configuration is unavailable, so Manager node FQDNs are not resolved: $($_.Exception.Message)" } }
    foreach ($node in $managers) {
        if ($null -eq $node.manager_role -and ($node.controller_role -is [PSCustomObject] -or $node.controller_role -is [System.Collections.IDictionary])) { continue }
        if (($node.manager_role -isnot [PSCustomObject] -and $node.manager_role -isnot [System.Collections.IDictionary]) -or
            $node.id -isnot [String] -or [String]::IsNullOrWhiteSpace($node.id) -or -not $seen.Add("Manager/$($node.id)")) {
            throw [System.FormatException]::new('NSX manager inventory has an unknown role, missing identity or duplicate identity.')
        }
        $name = if ($node.display_name) { $node.display_name } else { $node.appliance_mgmt_listen_addr }
        $fqdn = $node.fqdn
        if ([String]::IsNullOrWhiteSpace([String]$fqdn)) { $fqdn = $fqdnByUuid[[String]$node.id]; if (-not $fqdn) { $fqdn = $fqdnByUuid[[String]$node.external_id] } }
        $nodes.Add([PSCustomObject]@{
            Name      = $name
            Id        = $node.id
            ExternalId = $node.external_id
            NodeType  = 'Manager'
            Fqdn      = $fqdn
            IpAddress = $node.appliance_mgmt_listen_addr
            ApiListenIpAddress = $node.manager_role.api_listen_addr.ip_address
            ApplianceConnectionIpAddress = $node.manager_role.appliance_connection_info.ip_address
        })
    }

    if ($nodes.Count -eq 0) { throw [System.FormatException]::new('NSX cluster inventory contains no verified manager roles.') }
    if ($ManagerOnly) { return $nodes.ToArray() }
    $transportNodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path '/api/v1/transport-nodes' -ReuseTopology)
    foreach ($node in $transportNodes) {
        if ($node.node_deployment_info.resource_type -ne 'EdgeNode') { continue }
        if ($node.id -isnot [String] -or [String]::IsNullOrWhiteSpace($node.id) -or -not $seen.Add("Edge/$($node.id)")) {
            throw [System.FormatException]::new('NSX Edge inventory has a missing or duplicate identity.')
        }
        $nodes.Add([PSCustomObject]@{
            Name = $node.display_name; Id = $node.id; ExternalId = $null; NodeType = 'Edge'
            Fqdn = $null; IpAddress = $null; ApiListenIpAddress = $null; ApplianceConnectionIpAddress = $null
        })
    }

    return $nodes.ToArray()
}
function ConvertTo-VcfUpgradePrecheckHumanReadableKb {
    <#
        .SYNOPSIS
        Formats a KB quantity as a df-style human-readable string (e.g. "1.2G", "512M").

        .DESCRIPTION
        The NSX Manager transport-node status API (system_status.file_systems) reports used/total
        disk space in KB. The Aria disk space checks' DiskUsage rows carry
        Size/Used/Available strings straight from `df -h`, so this mirrors that single-letter
        suffix style (K/M/G/T, one decimal place once >= 1 of the next unit) rather than
        introducing a different-looking format for the same DiskUsage column in the HTML report.

        .PARAMETER Kb
        The quantity, in KB.

        .OUTPUTS
        [String] e.g. "930M", "1.4G".
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$Kb
    )

    $units = @('K', 'M', 'G', 'T')
    $value = $Kb
    $unitIndex = 0
    while ($value -ge 1024 -and $unitIndex -lt $units.Count - 1) {
        $value = $value / 1024
        $unitIndex++
    }
    $rounded = if ($unitIndex -eq 0) { [Math]::Round($value) } else { [Math]::Round($value, 1) }
    return "$rounded$($units[$unitIndex])"
}

#endregion NsxManagerApiHelpers
