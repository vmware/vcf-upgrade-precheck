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
#region VcfFleetManagerHelpers
# VCF 9.0 Fleet Manager has no SDK. These helpers only make read-only REST requests.

function Get-VcfUpgradePrecheckFleetManagerEndpoint {
    <#
        .SYNOPSIS
        Discovers the VCF 9.0 Fleet Manager FQDN from Operations CASA capabilities.
        .DESCRIPTION
        Calls the CASA capabilities endpoint with the Operations credential and requires one distinct
        ops-lcm endpoint. Each capability uses its base URL host when it has no node FQDN.
        .PARAMETER AllowInsecureTls
        Allows an untrusted appliance certificate when explicitly selected.
        .PARAMETER Credential
        Session-only VCF Operations credential.
        .PARAMETER Fqdn
        VCF Operations FQDN.
        .PARAMETER TimeoutSeconds
        REST request timeout.
        .OUTPUTS
        [String] Fleet Manager FQDN, or $null when ops-lcm is absent.
        .EXAMPLE
        $credential = [PSCredential]::new('admin@local', (Read-Host -Prompt 'Password' -AsSecureString))
        $fleet = Get-VcfUpgradePrecheckFleetManagerEndpoint -Fqdn 'ops.example.com' -Credential $credential
        .NOTES
        This is the VCF 9.0 CASA path. The VCF 9.1 VSP path is separate.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 30
    )

    try {
        $response = Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn $Fqdn -Credential $Credential -Path '/casa/capabilities' `
            -TimeoutSeconds $TimeoutSeconds -AllowInsecureTls:$AllowInsecureTls
        $capabilities = @($response)
        if ($null -ne $response.capabilities) { $capabilities = @($response.capabilities) }
        $hosts = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($capability in $capabilities) {
            if ($capability.key -ine 'ops-lcm') { continue }
            $nodeHosts = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($node in @($capability.nodes)) {
                foreach ($address in @($node.addresses | Where-Object type -ieq 'Fqdn')) {
                    $hostname = ([String]$address.value).Trim().TrimEnd('.')
                    if ($hostname) { $null = $nodeHosts.Add($hostname.ToLowerInvariant()) }
                }
            }
            $hosts.UnionWith($nodeHosts)
            if ($nodeHosts.Count -eq 0 -and -not [String]::IsNullOrWhiteSpace($capability.baseUrl)) {
                $baseUrl = [String]$capability.baseUrl
                if ($baseUrl -notmatch '^https?://') { $baseUrl = "https://$baseUrl" }
                $null = $hosts.Add(([Uri]$baseUrl).Host.TrimEnd('.'))
            }
        }
    } catch {
        if (-not $AllowInsecureTls -and $_.Exception.Message -match '(?i)certificate|SSL|TLS|trust') {
            throw [System.Security.Authentication.AuthenticationException]::new("VCF Operations CASA certificate is not trusted on '$Fqdn'. Trust its issuing CA or explicitly enable AllowInsecureTls for this connection.", $_.Exception)
        }
        throw [System.InvalidOperationException]::new("Could not read VCF Operations CASA capabilities on '$Fqdn'.", $_.Exception)
    }
    if ($hosts.Count -gt 1) {
        throw [IO.InvalidDataException]::new('VCF Operations CASA advertised multiple Fleet Manager endpoints.')
    }
    foreach ($hostname in $hosts) { return $hostname }
    return $null
}
function Invoke-VcfUpgradePrecheckFleetManagerApi {
    <#
        .SYNOPSIS
        Calls one read-only VCF 9.0 Fleet Manager API path.
        .DESCRIPTION
        Creates an HTTP Basic header from the in-memory credential for this request only.
        .PARAMETER Connection
        Connection object returned by Connect-VcfUpgradePrecheckFleetManager.
        .PARAMETER Cursor
        Optional opaque cursor for the certificate inventory. Encoded as a query value.
        .PARAMETER EnvironmentId
        Fleet environment ID substituted into the SFTP status path.
        .PARAMETER ProductId
        Fleet product ID substituted into the SFTP status path.
        .PARAMETER RequestId
        Fleet request ID substituted into the request path.
        .PARAMETER PreserveResponse
        Preserves the native REST array shape, including empty and singleton responses.
        .PARAMETER Path
        One of the supported read-only Fleet API paths.
        .OUTPUTS
        REST response object.
        .EXAMPLE
        $details = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $connection -Path '/lcm/lcops/api/v2/settings/system-details'
        .NOTES
        A 9.1 bearer-token Fleet API requires a separate connector.
    #>

    [CmdletBinding()]
    [OutputType([PSObject], [Object[]])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'VCF 9.0 Fleet Manager requires HTTP Basic authentication.')]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateLength(0, 8192)] [String]$Cursor = '',
        [Parameter(Mandatory = $false)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$EnvironmentId,
        [Parameter(Mandatory = $false)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$ProductId,
        [Parameter(Mandatory = $false)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$RequestId,
        [Parameter(Mandatory = $true)] [ValidateSet('/lcm/lcops/api/v2/settings/system-details', '/lcm/lcops/api/v2/environments', '/lcm/health/api/v2/status', '/lcm/lcops/api/depot-configuration', '/lcm/lcops/api/v2/settings/auto-renew-setting', '/lcm/locker/api/v3/certificates', '/lcm/lcops/api/v2/settings/scheduled-backup-configuration', '/lcm/lcops/api/v2/settings/backup-location', '/lcm/lcops/api/lcmVaBackupStatus', '/lcm/request/api/v2/requests', '/lcm/lcops/api/environments/{environmentId}/products/{productId}/sftp/status', '/lcm/request/api/v2/requests/{requestId}')] [String]$Path,
        [Parameter()] [Switch]$PreserveResponse
    )

    if ($PSBoundParameters.ContainsKey('Cursor') -and $Path -ne '/lcm/locker/api/v3/certificates') {
        throw [System.ArgumentException]::new('A pagination cursor is only supported for Fleet certificate inventory.')
    }
    $resolvedPath = $Path
    $tokens = @{ environmentId = $EnvironmentId; productId = $ProductId; requestId = $RequestId }
    foreach ($token in $tokens.Keys) {
        if ($resolvedPath -notmatch "\{$token\}") { continue }
        if ([String]::IsNullOrEmpty($tokens[$token])) {
            throw [System.ArgumentException]::new("Fleet path '$resolvedPath' requires the $token parameter.")
        }
        $resolvedPath = $resolvedPath.Replace("{$token}", [Uri]::EscapeDataString($tokens[$token]))
    }
    $query = ''
    if ($resolvedPath -eq '/lcm/locker/api/v3/certificates') {
        $query = '?limit=20'
        if (-not [String]::IsNullOrEmpty($Cursor)) { $query += '&cursor=' + [Uri]::EscapeDataString($Cursor) }
    }

    $plainPassword = ConvertFrom-SecureStringViaBstr -SecureString $Connection.Credential.Password
    try {
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Connection.Credential.UserName):${plainPassword}"))
        $headers = @{ Authorization = "Basic $encoded"; Accept = 'application/json' }
        $response = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "Fleet Manager read at $($Connection.Fqdn)" -ReadOnly -Request {
            Invoke-RestMethod -Uri "https://$($Connection.Fqdn)$resolvedPath$query" -Method Get -Headers $headers -TimeoutSec $Connection.TimeoutSeconds -SkipCertificateCheck:$Connection.AllowInsecureTls -ErrorAction Stop
        }
        if ($PreserveResponse) { Write-Output -InputObject $response -NoEnumerate; return }
        return $response
    } finally {
        $plainPassword = $null
    }
}
function Connect-VcfUpgradePrecheckFleetManager {
    <#
        .SYNOPSIS
        Authenticates to VCF 9.0 Fleet Manager.
        .DESCRIPTION
        Probes the read-only system-details endpoint and returns an in-memory connection
        containing the session credential for subsequent read-only inventory requests.
        .PARAMETER AllowInsecureTls
        Allows an untrusted appliance certificate when explicitly selected.
        .PARAMETER Fqdn
        Fleet Manager FQDN.
        .PARAMETER Password
        Session-only Fleet Manager password. The application uses admin@local.
        .PARAMETER TimeoutSeconds
        REST request timeout.
        .OUTPUTS
        [PSCustomObject] Fleet connection with Fqdn, fixed-username credential, Version and TLS policy.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        .NOTES
        The connection has no server-side session to disconnect; discard it after discovery.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 30
    )

    $credential = [PSCredential]::new('admin@local', $Password)
    $connection = [PSCustomObject]@{
        PSTypeName        = 'VcfUpgradePrecheck.FleetManagerConnection'
        Fqdn              = $Fqdn
        Credential        = $credential
        TimeoutSeconds    = $TimeoutSeconds
        AllowInsecureTls  = $AllowInsecureTls.IsPresent
        Version           = ''
    }
    $details = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $connection -Path '/lcm/lcops/api/v2/settings/system-details'
    $connection.Version = [String]$details.version
    return $connection
}
function Get-VcfUpgradePrecheckFleetProductFqdn {
    <#
        .SYNOPSIS
        Resolves a Fleet product's node or cluster VIP FQDN.
        .DESCRIPTION
        Prefers a qualified cluster VIP name, then product-level hostname metadata, then a qualified
        node name. Automation node fallback requires exactly one node. Products without a qualified
        DNS name return an empty string so inventory retains their identity.
        .PARAMETER Product
        Product object from the Fleet environments response.
        .OUTPUTS
        [String] resolved FQDN or empty string.
        .EXAMPLE
        $fqdn = Get-VcfUpgradePrecheckFleetProductFqdn -Product $product
        .NOTES
        This helper does not contact VCF Automation or any other managed product.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Product
    )

    $productNodes = @($Product.nodes | Where-Object { $null -ne $_ })
    if ($Product.id -ieq 'vra' -and $productNodes.Count -ne 1) { $productNodes = @() }
    $nodes = @($Product.clusterVIP.clusterVips) + @($Product) + $productNodes
    $hostnameKeys = @('fqdn', 'loadBalancerFqdn', 'clusterFqdn', 'productHostName', 'hostName', 'host')
    foreach ($node in $nodes) {
        if ($null -eq $node) { continue }
        foreach ($key in $hostnameKeys) {
            $candidate = [String]$node.properties.$key
            if (-not [String]::IsNullOrWhiteSpace($candidate)) {
                $candidate = $candidate.Trim().TrimEnd('.')
                if ($candidate.Contains('.') -and [Uri]::CheckHostName($candidate) -eq [UriHostNameType]::Dns) {
                    return $candidate
                }
            }
        }
    }
    return ''
}
function Get-VcfUpgradePrecheckFleetProductAddress {
    <#
        .SYNOPSIS
        Resolves a Fleet product's IP address when no FQDN is recorded.
        .DESCRIPTION
        Prefers a cluster VIP address, then the first node address. Returns an empty string when
        Fleet recorded no address.
        .PARAMETER Product
        Product object from the Fleet environments response.
        .OUTPUTS
        [String] IP address or empty string.
        .EXAMPLE
        $address = Get-VcfUpgradePrecheckFleetProductAddress -Product $product
        .NOTES
        Fleet reports no domain for some products, so the address is the only reliable identifier.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Product
    )

    $nodes = @($Product.clusterVIP.clusterVips) + @($Product.nodes)
    foreach ($node in $nodes) {
        if ($null -eq $node) { continue }
        foreach ($key in @('primaryVip', 'platformIP', 'ip')) {
            $candidate = ([String]$node.properties.$key).Trim()
            $address = $null
            if ($candidate -and [Net.IPAddress]::TryParse($candidate, [Ref]$address)) { return $candidate }
        }
    }
    return ''
}
function Get-VcfUpgradePrecheckFleetImportEndpoint {
    <#
        .SYNOPSIS
        Resolves the legacy address Fleet Lifecycle uses during the 9.1 import.
        .DESCRIPTION
        Uses the component-specific address priority documented by the KB 441858 remediation script.
        Requires one distinct address at the selected priority.
        .PARAMETER Product
        A product from the VCF 9.0 Fleet environments response.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleetImportEndpoint -Product $product
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Product
    )

    $candidate = ''
    switch ($Product.id) {
        { $_ -in 'vra', 'vidb' } {
            foreach ($key in 'primaryVip', 'clusterFqdn', 'fqdn', 'productHostName') {
                $candidate = ([String]$Product.properties.$key).Trim()
                if ($candidate) { break }
            }
        }
        'vrli' {
            $candidate = ([String]$Product.properties.clusterFqdn).Trim()
            if (-not $candidate) {
                $names = @($Product.nodes | Where-Object type -CEQ 'vrli-master' |
                    ForEach-Object { ([String]$_.properties.hostName).Trim().TrimEnd('.').ToLowerInvariant() } |
                    Where-Object { $_ } | Sort-Object -Unique)
                if ($names.Count -gt 1) { throw [Reflection.AmbiguousMatchException]::new('Fleet Manager reported conflicting Logs primary-node import hostnames.') }
                if ($names.Count -eq 1) { $candidate = $names[0] }
            }
        }
        'vrni' {
            $nodes = @($Product.nodes | Where-Object { $_.properties.hostName -ceq 'platform1' })
            if ($nodes.Count -eq 0) { $nodes = @($Product.nodes | Where-Object type -CEQ 'vrni-platform') }
            $addresses = @(foreach ($node in $nodes) {
                $address = $null
                if ([Net.IPAddress]::TryParse(([String]$node.properties.platformIP).Trim(), [Ref]$address)) { $address.ToString() }
            })
            $addresses = @($addresses | Sort-Object -Unique)
            if ($addresses.Count -gt 1) { throw [Reflection.AmbiguousMatchException]::new('Fleet Manager reported conflicting Networks platform import IP addresses.') }
            if ($addresses.Count -eq 1) { return $addresses[0] }
            return ''
        }
    }
    $candidate = $candidate.TrimEnd('.')
    if ([Uri]::CheckHostName($candidate) -in 'Dns', 'IPv4', 'IPv6') { return $candidate }
    return ''
}
function Get-VcfUpgradePrecheckFleetManagerInventory {
    <#
        .SYNOPSIS
        Reads VCF 9.0 Fleet Manager managed-product inventory.
        .DESCRIPTION
        Normalizes every product with its raw ID, display name, version, and optional FQDN. Returns the first
        resolved vra FQDN as VCF Automation endpoint metadata; it does not call that API.
        .PARAMETER Connection
        Authenticated Fleet connection returned by Connect-VcfUpgradePrecheckFleetManager.
        .OUTPUTS
        [PSCustomObject] with Fleet FQDN, version, Products array and AutomationFqdn.
        .EXAMPLE
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $connection
        .NOTES
        The 9.0 public API returns an array of environments. Requires unique environment IDs,
        explicit product arrays and unique per-environment product IDs with reported versions.
        Unavailable or malformed inventory throws before emitting any normalized inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $environments = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/lcops/api/v2/environments' -PreserveResponse
    if ($environments -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Fleet environments must be an explicit array.') }
    $environmentIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $products = [System.Collections.Generic.List[PSObject]]::new()
    $automationFqdn = ''
    foreach ($environment in $environments) {
        if (($environment -isnot [PSCustomObject] -and $environment -isnot [Collections.IDictionary]) -or
            $environment.environmentId -isnot [String] -or [String]::IsNullOrWhiteSpace($environment.environmentId) -or
            -not $environmentIds.Add($environment.environmentId) -or $environment.products -isnot [Collections.IList] -or
            ($null -ne $environment.environmentName -and $environment.environmentName -isnot [String])) {
            throw [IO.InvalidDataException]::new('Fleet environment identity or product collection is missing, malformed or repeated.')
        }
        $productIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($product in $environment.products) {
            if (($product -isnot [PSCustomObject] -and $product -isnot [Collections.IDictionary]) -or
                $product.id -isnot [String] -or [String]::IsNullOrWhiteSpace($product.id) -or
                -not $productIds.Add($product.id.Trim()) -or $product.version -isnot [String] -or [String]::IsNullOrWhiteSpace($product.version)) {
                throw [IO.InvalidDataException]::new('Fleet product identity or version is missing, malformed or repeated within an environment.')
            }
            $productId = $product.id.Trim()
            $fqdn = Get-VcfUpgradePrecheckFleetProductFqdn -Product $product
            $address = Get-VcfUpgradePrecheckFleetProductAddress -Product $product
            $primaryVip = ''
            if ($productId -ieq 'vra') { $primaryVip = Get-VcfUpgradePrecheckAutomationPrimaryVip -Product $product }
            $productName = Get-VcfUpgradePrecheckFleetProductDisplayName -ProductId $productId
            $importEndpoint = ''
            $importEndpointIssue = ''
            try { $importEndpoint = Get-VcfUpgradePrecheckFleetImportEndpoint -Product $product }
            catch [Reflection.AmbiguousMatchException] { $importEndpointIssue = $_.Exception.Message }
            $products.Add([PSCustomObject]@{
                Id              = $productId
                Name            = $productName
                Fqdn            = $fqdn
                Address         = $address
                PrimaryVip      = $primaryVip
                ImportEndpoint  = $importEndpoint
                ImportEndpointIssue = $importEndpointIssue
                Version         = [String]$product.version
                EnvironmentStatus = [String]$environment.environmentStatus
                EnvironmentId   = [String]$environment.environmentId
                EnvironmentName = [String]$environment.environmentName
            })
            if ($productId -ieq 'vra' -and [String]::IsNullOrWhiteSpace($automationFqdn)) {
                $automationFqdn = $fqdn
            }
        }
    }
    return [PSCustomObject]@{
        Fqdn           = $Connection.Fqdn
        Version        = $Connection.Version
        Products       = $products.ToArray()
        AutomationFqdn = $automationFqdn
    }
}
function Get-VcfUpgradePrecheckFleetLatestBackupRequest {

    <#
        .SYNOPSIS
        Finds the most recent Fleet backup request for one product.
        .DESCRIPTION
        Matches requests whose type, name or reason mentions a backup and whose type, name,
        reason or input names the product. Returns the newest match by last update time.
        .PARAMETER ProductName
        Fleet backup product name: VCFA or VIDB.
        .PARAMETER Request
        Request records from the Fleet request history.
        .OUTPUTS
        [PSCustomObject] State, UpdatedUtc and ErrorCause of the newest matching request, or $null.
        .EXAMPLE
        $latest = Get-VcfUpgradePrecheckFleetLatestBackupRequest -ProductName 'VCFA' -Request $requests
        .NOTES
        The request history is bounded, so a missing match does not prove that no backup ran.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VCFA', 'VIDB')] [String]$ProductName,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Request
    )

    $productPattern = @{ VCFA = '(?i)vcfa|automation'; VIDB = '(?i)vidb|identity' }[$ProductName]
    $latest = $null
    foreach ($item in $Request) {
        $label = "$($item.requestType) $($item.requestName) $($item.requestReason)"
        if ($label -notmatch '(?i)backup') { continue }
        if ("$label $($item.inputMap | ConvertTo-Json -Depth 4 -Compress)" -notmatch $productPattern) { continue }
        if ($item.lastUpdatedOn -isnot [Int64] -and $item.lastUpdatedOn -isnot [Int32]) { continue }
        if ($null -eq $latest -or [Int64]$item.lastUpdatedOn -gt $latest.EpochMs) {
            $latest = [PSCustomObject]@{ EpochMs = [Int64]$item.lastUpdatedOn; State = [String]$item.state; ErrorCause = [String]$item.errorCause }
        }
    }
    if ($null -eq $latest) { return $null }
    $cause = ([Regex]::Replace($latest.ErrorCause, '\s+', ' ')).Trim()
    if ($cause.Length -gt 200) { $cause = $cause.Substring(0, 200) + '…' }
    return [PSCustomObject]@{
        State      = $latest.State
        UpdatedUtc = [DateTimeOffset]::FromUnixTimeMilliseconds($latest.EpochMs).UtcDateTime
        ErrorCause = $cause
    }
}
function Get-VcfUpgradePrecheckFleetBackupFinding {

    <#
        .SYNOPSIS
        Grades one Fleet component's backup schedule and latest backup.
        .DESCRIPTION
        Disabled schedules and missing backup locations warn because this check only sees
        application-level backups. Unreadable locations and failed jobs fail the check.
        A stale, absent or in-progress latest backup warns and the message says why.
        .PARAMETER Last
        Object with Status, Utc and Detail for the latest backup, where Utc is $null when none is recorded.
        .PARAMETER Location
        Location state with Destination and Problem from the backup location check.
        .PARAMETER MaximumAgeHours
        Longest accepted time since the last successful backup.
        .PARAMETER NowUtc
        Current time in UTC.
        .PARAMETER Schedule
        One scheduled backup configuration record.
        .OUTPUTS
        [PSCustomObject] Status of Pass, Warning or Fail, and a Message.
        .EXAMPLE
        $finding = Get-VcfUpgradePrecheckFleetBackupFinding -Schedule $schedule -Location $location -Last $last -NowUtc (Get-Date).ToUniversalTime() -MaximumAgeHours 48
        .NOTES
        Request-history states COMPLETED and SUCCESS both count as a successful backup.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Last,
        [Parameter(Mandatory = $true)] [PSObject]$Location,
        [Parameter(Mandatory = $true)] [Int]$MaximumAgeHours,
        [Parameter(Mandatory = $true)] [DateTime]$NowUtc,
        [Parameter(Mandatory = $true)] [PSObject]$Schedule
    )

    if (-not $Schedule.scheduledBackupEnabled) {
        return [PSCustomObject]@{ Status = 'Warning'; Message = 'Scheduled backup is disabled.' }
    }
    if ($Location.Problem) {
        $status = if ($Location.Destination -ceq 'Not configured') { 'Warning' } else { 'Fail' }
        return [PSCustomObject]@{ Status = $status; Message = $Location.Problem }
    }
    if ($Last.Status -cin @('FAILED', 'FAILURE', 'CANCELLED')) {
        $message = 'The latest backup failed.'
        if ($Last.Detail) { $message = "The latest backup failed: $($Last.Detail)" }
        return [PSCustomObject]@{ Status = 'Fail'; Message = $message }
    }
    if ($null -eq $Last.Utc) {
        return [PSCustomObject]@{ Status = 'Warning'; Message = "No completed backup could be verified. $($Last.Detail)".Trim() }
    }
    $ageHours = ($NowUtc - $Last.Utc).TotalHours
    if ($ageHours -gt $MaximumAgeHours) {
        return [PSCustomObject]@{ Status = 'Warning'; Message = "The latest backup is $([Math]::Floor($ageHours)) hours old." }
    }
    return [PSCustomObject]@{ Status = 'Pass'; Message = 'Scheduled and backed up recently.' }
}
function Get-VcfUpgradePrecheckFleetBackupEvidence {

    <#
        .SYNOPSIS
        Reads every Fleet Manager endpoint the backup check needs, one at a time.
        .DESCRIPTION
        A failed read does not stop the others. Each failure is recorded by name in Unread so the
        caller can report which evidence is missing instead of discarding the component rows.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject] Schedules, Location, NodeStatus, Requests and Unread (names that could not be read).
        .EXAMPLE
        $evidence = Get-VcfUpgradePrecheckFleetBackupEvidence -Connection $connection
        .NOTES
        Exception text is discarded because it can carry connection details.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $paths = [ordered]@{
        Schedules  = '/lcm/lcops/api/v2/settings/scheduled-backup-configuration'
        Location   = '/lcm/lcops/api/v2/settings/backup-location'
        NodeStatus = '/lcm/lcops/api/lcmVaBackupStatus'
        Requests   = '/lcm/request/api/v2/requests'
    }
    $evidence = [ordered]@{ Unread = [System.Collections.Generic.List[String]]::new() }
    foreach ($name in $paths.Keys) {
        $evidence[$name] = $null
        try {
            $evidence[$name] = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path $paths[$name]
        } catch {
            $evidence.Unread.Add($name)
        }
    }
    $evidence.Unread = $evidence.Unread.ToArray()
    return [PSCustomObject]$evidence
}
function Get-VcfUpgradePrecheckFleetBackupLocationState {

    <#
        .SYNOPSIS
        Summarizes whether the Fleet backup location is usable and where it points.
        .DESCRIPTION
        The location needs a server and a directory path. A missing field is named in Problem. The
        Destination is built from protocol, server, port and path only.
        .PARAMETER Location
        Backup location record, or $null when it could not be read.
        .PARAMETER Unread
        Whether the backup location read failed.
        .OUTPUTS
        [PSCustomObject] Problem (empty when usable) and Destination.
        .EXAMPLE
        $state = Get-VcfUpgradePrecheckFleetBackupLocationState -Location $location -Unread $false
        .NOTES
        The password, passphrase and user name are never read.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Location,
        [Parameter(Mandatory = $true)] [Bool]$Unread
    )

    if ($Unread -or $null -eq $Location) {
        return [PSCustomObject]@{ Problem = 'The backup location could not be read.'; Destination = 'Not readable' }
    }
    $missing = @('server', 'directoryPath' | Where-Object { [String]::IsNullOrWhiteSpace([String]$Location.$_) })
    if ($missing.Count -gt 0) {
        return [PSCustomObject]@{ Problem = "No backup location is configured (missing: $($missing -join ', '))."; Destination = 'Not configured' }
    }
    $destination = [String]$Location.server
    if ($Location.protocol) { $destination = "$($Location.protocol)://$destination" }
    if ($Location.port) { $destination = "${destination}:$($Location.port)" }
    return [PSCustomObject]@{ Problem = ''; Destination = "$destination$($Location.directoryPath)" }
}
function Get-VcfUpgradePrecheckFleetRepositoryProbe {

    <#
        .SYNOPSIS
        Tests whether the Fleet backup repository host accepts a TCP connection from the precheck host.
        .DESCRIPTION
        Skipped when no usable backup location exists. The port defaults to 22 when the location
        reports none. Reachability from this host does not prove that Fleet Manager can reach the
        repository, so callers should grade an unreachable result as a Warning.
        .PARAMETER Location
        Backup location record, or $null when it could not be read.
        .PARAMETER LocationProblem
        Empty when the backup location is usable; otherwise the problem that makes a probe impossible.
        .PARAMETER TimeoutSeconds
        Longest time to wait for the TCP connection.
        .OUTPUTS
        [PSCustomObject] Status of Reachable, Unreachable or Skipped, and a Message.
        .EXAMPLE
        $probe = Get-VcfUpgradePrecheckFleetRepositoryProbe -Location $location -LocationProblem ''
        .NOTES
        The password, passphrase and user name are never read.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Location,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$LocationProblem,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 120)] [Int]$TimeoutSeconds = 10
    )

    if ($LocationProblem -or $null -eq $Location) {
        return [PSCustomObject]@{ Status = 'Skipped'; Message = 'No usable backup location to probe.' }
    }
    $port = 22
    if ($Location.port -gt 0) { $port = [Int]$Location.port }
    $server = [String]$Location.server
    if (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $server -Port $port -TimeoutSeconds $TimeoutSeconds) {
        return [PSCustomObject]@{ Status = 'Reachable'; Message = "${server}:$port accepts connections from this host." }
    }
    return [PSCustomObject]@{ Status = 'Unreachable'; Message = "${server}:$port did not accept a connection from this host within $TimeoutSeconds seconds." }
}
function Get-VcfUpgradePrecheckFleetSftpStatus {

    <#
        .SYNOPSIS
        Runs Fleet Manager's live SFTP status check for one product and waits for its result.
        .DESCRIPTION
        The SFTP status endpoint starts a Fleet request and returns only its ID. The request is polled
        until it completes, fails or the timeout expires (counted in poll intervals, so request latency adds to it). A failed request is a Fail and names the
        cause Fleet reports. A start or poll error and a request that does not finish in time are
        Warnings because the repository state is then unverified.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .PARAMETER EnvironmentId
        Fleet environment ID that holds the product.
        .PARAMETER PollSeconds
        Delay between request status reads.
        .PARAMETER ProductId
        Fleet product ID, such as vra or vidb.
        .PARAMETER TimeoutSeconds
        Longest time to wait for the request to finish.
        .OUTPUTS
        [PSCustomObject] Status of Pass, Warning or Fail, and a Message.
        .EXAMPLE
        $sftp = Get-VcfUpgradePrecheckFleetSftpStatus -Connection $connection -EnvironmentId 'env1' -ProductId 'vra'
        .NOTES
        Exception text is discarded because it can carry connection details.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [String]$EnvironmentId,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 60)] [Int]$PollSeconds = 3,
        [Parameter(Mandatory = $true)] [String]$ProductId,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$TimeoutSeconds = 60
    )

    $maxPolls = [Math]::Max(1, [Int][Math]::Ceiling($TimeoutSeconds / [Math]::Max(1, $PollSeconds)))
    $requestId = ''
    try {
        $started = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/lcops/api/environments/{environmentId}/products/{productId}/sftp/status' -EnvironmentId $EnvironmentId -ProductId $ProductId
        $requestId = [String]$started.requestId
    } catch {
        return [PSCustomObject]@{ Status = 'Warning'; Message = 'The live SFTP status check could not be started.' }
    }
    if ([String]::IsNullOrWhiteSpace($requestId)) {
        return [PSCustomObject]@{ Status = 'Warning'; Message = 'The live SFTP status check returned no request ID.' }
    }
    for ($poll = 1; $poll -le $maxPolls; $poll++) {
        try {
            $request = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/request/api/v2/requests/{requestId}' -RequestId $requestId
        } catch {
            return [PSCustomObject]@{ Status = 'Warning'; Message = 'The live SFTP status result could not be read.' }
        }
        $state = [String]$request.state
        if ($state -cin @('COMPLETED', 'SUCCESS')) {
            return [PSCustomObject]@{ Status = 'Pass'; Message = 'Fleet Manager reached the SFTP repository.' }
        }
        if ($state -cin @('FAILED', 'FAILURE', 'CANCELLED')) {
            $message = 'The live SFTP status check failed.'
            $cause = ([Regex]::Replace([String]$request.errorCause, '\s+', ' ')).Trim()
            if ($cause.Length -gt 200) { $cause = $cause.Substring(0, 200) + '…' }
            if ($cause) { $message = "The live SFTP status check failed: $cause" }
            return [PSCustomObject]@{ Status = 'Fail'; Message = $message }
        }
        if ($poll -lt $maxPolls) { Start-Sleep -Seconds $PollSeconds }
    }
    return [PSCustomObject]@{ Status = 'Warning'; Message = "The live SFTP status check did not finish within $TimeoutSeconds seconds." }
}
function Get-VcfUpgradePrecheckFleetRepositoryFinding {

    <#
        .SYNOPSIS
        Folds repository reachability evidence into one component's backup finding.
        .DESCRIPTION
        The worst status wins. A Fail from the live SFTP status check and an unreachable host from
        this machine add their messages to the existing finding; a passing finding stays unchanged
        when the repository evidence is clean or absent.
        .PARAMETER Finding
        Result of Get-VcfUpgradePrecheckFleetBackupFinding.
        .PARAMETER HostProbe
        Result of Get-VcfUpgradePrecheckFleetRepositoryProbe.
        .PARAMETER SftpStatus
        Result of Get-VcfUpgradePrecheckFleetSftpStatus, or $null when the check did not run.
        .OUTPUTS
        [PSCustomObject] Status of Pass, Warning or Fail, and a Message.
        .EXAMPLE
        $finding = Get-VcfUpgradePrecheckFleetRepositoryFinding -Finding $finding -HostProbe $probe -SftpStatus $null
        .NOTES
        An unreachable host is a Warning because the probe runs from the precheck host, not Fleet Manager.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Finding,
        [Parameter(Mandatory = $true)] [PSObject]$HostProbe,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$SftpStatus
    )

    $rank = @{ Pass = 0; Warning = 1; Fail = 2 }
    $status = [String]$Finding.Status
    $messages = [System.Collections.Generic.List[String]]::new()
    if ($status -cne 'Pass') { $messages.Add([String]$Finding.Message) }
    $evidence = [System.Collections.Generic.List[Object]]::new()
    if ($HostProbe.Status -ceq 'Unreachable') { $evidence.Add([PSCustomObject]@{ Status = 'Warning'; Message = $HostProbe.Message }) }
    if ($null -ne $SftpStatus -and $SftpStatus.Status -cne 'Pass') { $evidence.Add($SftpStatus) }
    foreach ($item in $evidence) {
        $messages.Add([String]$item.Message)
        if ($rank[[String]$item.Status] -gt $rank[$status]) { $status = [String]$item.Status }
    }
    if ($messages.Count -eq 0) { return $Finding }
    return [PSCustomObject]@{ Status = $status; Message = ($messages -join ' ') }
}
function Get-VcfUpgradePrecheckFleetRepositoryLabel {

    <#
        .SYNOPSIS
        Summarizes repository reachability evidence as short report-row text.
        .DESCRIPTION
        Combines the TCP probe from this host with the live SFTP status check result, when it ran.
        .PARAMETER HostProbe
        Result of Get-VcfUpgradePrecheckFleetRepositoryProbe.
        .PARAMETER SftpStatus
        Result of Get-VcfUpgradePrecheckFleetSftpStatus, or $null when the check did not run.
        .OUTPUTS
        [String] Row text.
        .EXAMPLE
        $label = Get-VcfUpgradePrecheckFleetRepositoryLabel -HostProbe $probe -SftpStatus $null
        .NOTES
        The text never includes credentials.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HostProbe,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$SftpStatus
    )

    $label = "Host $($HostProbe.Status.ToLowerInvariant())"
    if ($null -eq $SftpStatus) { return $label }
    $outcome = @{ Pass = 'reachable'; Warning = 'unverified'; Fail = 'failed' }[[String]$SftpStatus.Status]
    return "$label; Fleet SFTP check $outcome"
}
function Get-VcfUpgradePrecheckFleetLastBackup {

    <#
        .SYNOPSIS
        Finds the latest backup status for one Fleet component and explains any gap.
        .DESCRIPTION
        Fleet Manager uses its backup status endpoint. VCF Automation and VCF Identity Broker use the
        request history. Status is Not readable when the evidence could not be read and Not found when
        the evidence holds no backup, and Detail names which.
        .PARAMETER Evidence
        Result of Get-VcfUpgradePrecheckFleetBackupEvidence.
        .PARAMETER ProductName
        Fleet backup product name: VCFOPSLCM, VCFA or VIDB.
        .OUTPUTS
        [PSCustomObject] Status, Utc (or $null) and Detail.
        .EXAMPLE
        $last = Get-VcfUpgradePrecheckFleetLastBackup -ProductName 'VCFA' -Evidence $evidence
        .NOTES
        The request history is bounded, so Not found does not prove that no backup ran.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateSet('VCFOPSLCM', 'VCFA', 'VIDB')] [String]$ProductName
    )

    $last = [PSCustomObject]@{ Status = 'Not found'; Utc = $null; Detail = 'No backup request was found in the bounded Fleet request history.' }
    if ($ProductName -ceq 'VCFOPSLCM') {
        if ('NodeStatus' -in $Evidence.Unread -or $null -eq $Evidence.NodeStatus) {
            $last.Status = 'Not readable'
            $last.Detail = 'The Fleet Manager backup status could not be read.'
            return $last
        }
        $last.Status = [String]$Evidence.NodeStatus.backupStatus
        $last.Detail = 'Fleet Manager reports no recorded backup.'
        if ($Evidence.NodeStatus.lastBackupTimestamp -gt 0) {
            $last.Utc = [DateTimeOffset]::FromUnixTimeMilliseconds([Int64]$Evidence.NodeStatus.lastBackupTimestamp).UtcDateTime
            $last.Detail = ''
        }
        return $last
    }
    if ('Requests' -in $Evidence.Unread) {
        $last.Status = 'Not readable'
        $last.Detail = 'The Fleet request history could not be read.'
        return $last
    }
    $latest = Get-VcfUpgradePrecheckFleetLatestBackupRequest -ProductName $ProductName -Request @($Evidence.Requests | Where-Object { $null -ne $_ })
    if ($null -ne $latest) {
        $last.Status = $latest.State
        $last.Utc = $latest.UpdatedUtc
        $last.Detail = $latest.ErrorCause
    }
    return $last
}
function ConvertTo-VcfUpgradePrecheckFleetBackupRow {

    <#
        .SYNOPSIS
        Builds one Fleet backup report row, showing Not reported for evidence that is missing.
        .DESCRIPTION
        A component whose schedule is missing still produces a row, so the failure is visible.
        .PARAMETER Component
        Display name of the component.
        .PARAMETER Destination
        Backup destination text from Get-VcfUpgradePrecheckFleetBackupLocationState.
        .PARAMETER Finding
        Result of Get-VcfUpgradePrecheckFleetBackupFinding.
        .PARAMETER Last
        Result of Get-VcfUpgradePrecheckFleetLastBackup.
        .PARAMETER Repository
        Short repository reachability text for the row.
        .PARAMETER Schedule
        Scheduled backup record, or $null when none was returned.
        .OUTPUTS
        [PSCustomObject] Report row.
        .EXAMPLE
        $row = ConvertTo-VcfUpgradePrecheckFleetBackupRow -Component 'VCF Automation' -Schedule $schedule -Last $last -Destination $destination -Finding $finding
        .NOTES
        Row values never include credentials.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [PSObject]$Finding,
        [Parameter(Mandatory = $true)] [PSObject]$Last,
        [Parameter(Mandatory = $false)] [String]$Repository = 'Not checked',
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Schedule
    )

    $lastUtc = 'None recorded'
    if ($null -ne $Last.Utc) { $lastUtc = $Last.Utc.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $row = [ordered]@{
        Component = $Component; ScheduleEnabled = 'Not reported'; HourUtc = 'Not reported'
        IncrementalEnabled = 'Not reported'; RetentionCount = 'Not reported'; BackupLocation = $Destination; RepositoryCheck = $Repository
        LastBackupStatus = $Last.Status; LastBackupUtc = $lastUtc; Result = $Finding.Status; Finding = $Finding.Message
    }
    if ($null -ne $Schedule) {
        $row.ScheduleEnabled = [Bool]$Schedule.scheduledBackupEnabled
        $row.HourUtc = $Schedule.hours
        $row.IncrementalEnabled = [Bool]$Schedule.incrementalBackupEnabled
        $row.RetentionCount = [String]$Schedule.backupRetentionCount
    }
    return [PSCustomObject]$row
}
function Get-VcfUpgradePrecheckFleetRequestUpdateIndex {
    <#
        .SYNOPSIS
        Maps Fleet request IDs to their last update time.
        .DESCRIPTION
        Reads the Fleet request history and indexes each request's vmid to its lastUpdatedOn epoch.
        An unreadable history returns an empty index so callers report dates as not available.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [Hashtable] request vmid to [DateTime] UTC.
        .EXAMPLE
        $index = Get-VcfUpgradePrecheckFleetRequestUpdateIndex -Connection $connection
        .NOTES
        The request history is bounded, so an old component can have no matching request.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $index = @{}
    try {
        $requests = @(Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/request/api/v2/requests')
    } catch {
        return $index
    }
    foreach ($request in $requests) {
        if ($null -eq $request -or $request.vmid -isnot [String] -or ($request.lastUpdatedOn -isnot [Int64] -and $request.lastUpdatedOn -isnot [Int32])) { continue }
        $index[$request.vmid] = [DateTimeOffset]::FromUnixTimeMilliseconds([Int64]$request.lastUpdatedOn).UtcDateTime
    }
    return $index
}
function Get-VcfUpgradePrecheckFleetComponentFinding {
    <#
        .SYNOPSIS
        Finds failed and duplicate components in the VCF Fleet Manager inventory.
        .DESCRIPTION
        Reads every environment and product without requiring unique identifiers, so repeated
        components are reported instead of rejected. A component is failed when its synced status or
        its environment status contains FAIL or ERROR. A component is duplicated when the same product
        type repeats within an environment, or the same product type and FQDN repeat across environments.
        The last state change is the update time of the request that produced the component.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject[]] one row per failed or duplicate component.
        .EXAMPLE
        $findings = Get-VcfUpgradePrecheckFleetComponentFinding -Connection $connection
        .NOTES
        Throws when the environments response is not an explicit array.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $environments = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/lcops/api/v2/environments' -PreserveResponse
    if ($environments -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Fleet environments must be an explicit array.') }
    $updates = Get-VcfUpgradePrecheckFleetRequestUpdateIndex -Connection $Connection
    $entries = [Collections.Generic.List[PSObject]]::new()
    foreach ($environment in $environments) {
        if ($null -eq $environment) { continue }
        foreach ($product in @($environment.products)) {
            if ($null -eq $product -or $product.id -isnot [String]) { continue }
            $requestId = [String]$product.syncedEnvironmentRequestId
            if ([String]::IsNullOrWhiteSpace($requestId)) { $requestId = [String]$environment.requestId }
            $status = [String]$product.syncedEnvironmentStatus
            if ([String]::IsNullOrWhiteSpace($status)) { $status = [String]$environment.environmentStatus }
            $changed = 'Not reported'
            if ($updates.ContainsKey($requestId)) { $changed = $updates[$requestId].ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
            $componentId = [String]$product.vmid
            if ([String]::IsNullOrWhiteSpace($componentId)) { $componentId = $product.id.Trim() }
            $entries.Add([PSCustomObject]@{
                Component = Get-VcfUpgradePrecheckFleetProductDisplayName -ProductId $product.id.Trim()
                TypeKey = $product.id.Trim().ToLowerInvariant()
                Fqdn = (Get-VcfUpgradePrecheckFleetProductFqdn -Product $product).ToLowerInvariant()
                ComponentId = $componentId
                EnvironmentId = [String]$environment.environmentId
                State = $status
                LastStateChange = $changed
            })
        }
    }
    $perEnvironment = $entries | Group-Object -Property EnvironmentId, TypeKey | Where-Object Count -gt 1
    $perFqdn = $entries | Where-Object { $_.Fqdn } | Group-Object -Property TypeKey, Fqdn | Where-Object Count -gt 1
    $duplicates = [Collections.Generic.HashSet[PSObject]]::new()
    foreach ($group in @($perEnvironment) + @($perFqdn)) {
        foreach ($member in @($group.Group)) { [Void]$duplicates.Add($member) }
    }
    $findings = [Collections.Generic.List[PSObject]]::new()
    foreach ($entry in $entries) {
        $problems = [Collections.Generic.List[String]]::new()
        if ($entry.State -match '(?i)FAIL|ERROR') { $problems.Add('Failed') }
        if ($duplicates.Contains($entry)) { $problems.Add('Duplicate') }
        if ($problems.Count -eq 0) { continue }
        $findings.Add([PSCustomObject]@{
            Component = $entry.Component; ComponentId = $entry.ComponentId; EnvironmentId = $entry.EnvironmentId
            Problem = $problems -join ' and '; State = $entry.State; LastStateChange = $entry.LastStateChange
        })
    }
    return $findings.ToArray()
}
function Get-VcfUpgradePrecheckFleetProductDisplayName {
    <#
        .SYNOPSIS
        Maps a Fleet product ID to its VCF display name.
        .DESCRIPTION
        Returns the product ID unchanged when it has no known display name.
        .PARAMETER ProductId
        Fleet product ID such as vra or vidb.
        .OUTPUTS
        [String] display name.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleetProductDisplayName -ProductId 'vra'
        .NOTES
        Matching is case-insensitive.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ProductId
    )

    $names = @{
        'vrops'  = 'VCF Operations'
        'vra'    = 'VCF Automation'
        'vrli'   = 'VCF Operations for Logs'
        'vrni'   = 'VCF Operations for Networks'
        'vidb'   = 'Identity Broker'
        'vrslcm' = 'Fleet Lifecycle'
    }
    $key = $ProductId.ToLowerInvariant()
    if ($names.ContainsKey($key)) { return $names[$key] }
    return $ProductId
}

#endregion VcfFleetManagerHelpers
