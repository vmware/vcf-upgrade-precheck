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
#region VCF Automation cluster health
function Get-VcfUpgradePrecheckAutomationTransportMessage {
    <#
        .SYNOPSIS
        Explains an Automation health transport failure.
        .DESCRIPTION
        Classifies nested transport exceptions without exposing their raw messages.
        .PARAMETER Exception
        Transport exception from the health request.
        .PARAMETER Uri
        Attempted health endpoint.
        .OUTPUTS
        [String] Diagnostic with the endpoint and recovery guidance.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationTransportMessage -Exception $failure.Exception -Uri 'https://auto.example.com:30006/status'
        .NOTES
        Does not issue diagnostic network requests.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Exception]$Exception,
        [Parameter(Mandatory = $true)] [Uri]$Uri
    )

    $reason = 'The platform health service could not be reached.'
    $guidance = 'Allow outbound TCP 30006 from the VCF Upgrade PreCheck host; verify DNS, routing, firewall rules, and that the FQDN reaches the platform health service on this port. Rerun the check after restoring connectivity.'
    $current = $Exception
    while ($null -ne $current) {
        if ($current -is [Security.Authentication.AuthenticationException] -or $current.HttpRequestError -eq 'SecureConnectionError' -or $current.Message -match '(?i)certificate|ssl|tls|trust relationship') {
            return "Automation health at $Uri failed: The platform health service TLS certificate could not be verified. Trust its issuing CA or review the explicitly configured scan TLS setting."
        }
        if ($current.HttpRequestError -eq 'NameResolutionError' -or $current.SocketErrorCode -in @('HostNotFound', 'NoData', 'TryAgain') -or $current.Status -eq 'NameResolutionFailure') {
            $reason = 'DNS lookup failed. Verify the Automation FQDN and DNS resolution from the VCF Upgrade PreCheck host.'
            break
        }
        if ($current.SocketErrorCode -eq 'ConnectionRefused') {
            $reason = 'The connection was refused. Verify that the platform health service is listening on port 30006 and no firewall rejects the connection.'
            break
        }
        if ($current -is [OperationCanceledException] -or $current -is [TimeoutException] -or $current.SocketErrorCode -eq 'TimedOut' -or $current.Status -eq 'Timeout') {
            $reason = 'The health request timed out. Verify network reachability and whether the platform health service is responding.'
            break
        }
        $current = $current.InnerException
    }
    return "Automation health at $Uri failed: $reason $guidance"
}
function Resolve-VcfUpgradePrecheckAutomationHealthTarget {
    <#
        .SYNOPSIS
        Validates Automation health endpoint identities before requests begin.
        .DESCRIPTION
        Rejects conflicting VIP and FQDN mappings and retains per-product metadata errors.
        .PARAMETER Product
        Normalized Automation products from Fleet inventory.
        .OUTPUTS
        [Object[]] Targets with HostName, PrimaryVip, Identity and Error properties.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckAutomationHealthTarget -Product $inventory.Products
        .NOTES
        Performs no network requests. Duplicate consistent identities are deduplicated by the caller.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Product
    )

    $targets = @(
        foreach ($entry in $Product) {
            $vip = ([String]$entry.PrimaryVip).Trim().TrimEnd('.').ToLowerInvariant()
            $hostName = ([String]$entry.Fqdn).Trim().TrimEnd('.').ToLowerInvariant()
            if (-not $hostName) { $hostName = $vip }
            $errorMessage = ''
            if (-not $vip) {
                $errorMessage = 'Fleet Manager did not report a unique, valid Automation primary VIP. Refresh Fleet inventory and verify primaryVip metadata. An application load balancer or node address cannot substitute for the platform primary VIP.'
            }
            [PSCustomObject]@{ HostName = $hostName; PrimaryVip = $vip; Identity = "$($entry.EnvironmentId)/vra"; Error = $errorMessage }
        }
    )
    $valid = @($targets | Where-Object { -not $_.Error })
    foreach ($property in @('PrimaryVip', 'HostName')) {
        $otherProperty = 'PrimaryVip'
        if ($property -eq 'PrimaryVip') { $otherProperty = 'HostName' }
        foreach ($group in @($valid | Group-Object -Property $property)) {
            if (@($group.Group.$otherProperty | Sort-Object -Unique).Count -le 1) { continue }
            foreach ($target in $group.Group) {
                $target.Error = 'Fleet Manager reports conflicting Automation primary VIP and FQDN mappings. Refresh Fleet inventory and correct the endpoint identities before rerunning; no health request was sent for this target.'
            }
        }
    }
    return $targets
}
function Get-VcfUpgradePrecheckAutomationHealthResponse {
    <#
        .SYNOPSIS
        Reads one Automation platform health endpoint.
        .DESCRIPTION
        Sends one unauthenticated HTTPS request to the Automation FQDN on port 30006,
        falling back to the primary VIP when no FQDN is available. Preserves
        documented unhealthy HTTP responses for interpretation; disables redirects and retries.
        .PARAMETER AllowInsecureTls
        Applies the scan's explicitly selected certificate exception.
        .PARAMETER HostName
        Automation FQDN, or primary VIP when no FQDN is available.
        .OUTPUTS
        [PSCustomObject] StatusCode and parsed Checks dictionary.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationHealthResponse -HostName '192.0.2.10'
        .NOTES
        No provider or Fleet credentials are sent to the platform endpoint.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName
    )

    if ([Uri]::CheckHostName($HostName) -eq [UriHostNameType]::Unknown) { throw [ArgumentException]::new('The Automation health endpoint host name is invalid.') }
    $uri = [UriBuilder]::new('https', $HostName, 30006, '/status').Uri
    $redirectGuidance = 'The endpoint redirected the request. Verify the FQDN reaches the platform health service directly; redirects are not followed.'
    try {
        $response = Invoke-WebRequest -Uri $uri -Method Get -Headers @{ Accept = 'application/json' } `
            -SkipHttpErrorCheck -SkipCertificateCheck:$AllowInsecureTls -MaximumRedirection 0 -MaximumRetryCount 0 -TimeoutSec 30 -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'MaximumRedirectExceeded*') {
            throw [Net.Http.HttpRequestException]::new("Automation health at $uri failed: $redirectGuidance", $null, [Net.HttpStatusCode]::Redirect)
        }
        if ($_.Exception -isnot [OperationCanceledException] -and -not (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) { throw }
        $message = Get-VcfUpgradePrecheckAutomationTransportMessage -Exception $_.Exception -Uri $uri
        throw [Net.Http.HttpRequestException]::new($message, $_.Exception)
    }
    $code = [Int]$response.StatusCode
    if ($code -notin @(200, 218, 503)) {
        $guidance = switch ($code) {
            { $_ -in @(301, 302, 303, 307, 308) } { $redirectGuidance }
            { $_ -in @(401, 403) } { 'The endpoint denied this unauthenticated health request. Verify the FQDN and any proxy access policy; this check does not send Automation credentials.' }
            404 { 'The /status endpoint was not found. Verify the FQDN reaches the platform health service on port 30006.' }
            default { 'Verify the platform health service and review its logs; health could not be verified.' }
        }
        throw [Net.Http.HttpRequestException]::new("Automation health at $uri returned unexpected HTTP $code. $guidance", $null, [Net.HttpStatusCode]$code)
    }
    try { $checks = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -ErrorAction Stop } catch {
        throw [IO.InvalidDataException]::new('Automation health returned invalid JSON; health could not be verified.')
    }
    if ($checks -isnot [Collections.IDictionary] -or $checks.Count -eq 0 -or @($checks.Keys | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
        throw [IO.InvalidDataException]::new('Automation health returned no usable check results; health could not be verified.')
    }
    return [PSCustomObject]@{ StatusCode = $code; Checks = $checks }
}
function Test-VcfUpgradePrecheckAutomationClusterEndpoint {
    <#
        .SYNOPSIS
        Evaluates a single Automation cluster's synthetic health evidence.
        .DESCRIPTION
        Fails for unhealthy checks, malformed health states, or contradictory HTTP status.
        Warns when transport, TLS, or HTTP prevents verification. An unreadable successful
        response raises an exception. Native JSON is excluded from the findings.
        .PARAMETER AllowInsecureTls
        Applies the configured scan certificate exception.
        .PARAMETER EnvironmentType
        Installed fleet release family recorded on the finding.
        .PARAMETER RequireUpgradeCoverage
        Requires all twelve platform checks used by the native 9.0-to-9.1 upgrade profile.
        .PARAMETER HostName
        Automation FQDN, or primary VIP when no FQDN is available.
        .OUTPUTS
        [PSCustomObject] Automation cluster health result.
        .EXAMPLE
        Test-VcfUpgradePrecheckAutomationClusterEndpoint -HostName '192.0.2.10'
        .NOTES
        HTTP 218 is unhealthy despite being a successful HTTP response class.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter()] [Switch]$RequireUpgradeCoverage
    )

    $resultArgs = @{
        CheckId = 'vcf_automation_cluster_health'; TargetComponent = $HostName; TargetType = 'VCF Automation'
        Component = 'VCF Automation'; EnvironmentType = $EnvironmentType; StartedAt = Get-Date
    }
    try { $response = Get-VcfUpgradePrecheckAutomationHealthResponse -HostName $HostName -AllowInsecureTls:$AllowInsecureTls } catch [Net.Http.HttpRequestException] {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -CompletedAt (Get-Date) `
            -Detail "Could not verify Automation cluster health for ${HostName}. $($_.Exception.Message)"
    }
    $rows = @($response.Checks.Keys | Sort-Object | ForEach-Object {
        ConvertTo-VcfUpgradePrecheckAutomationHealthRow -Name $_ -Evidence $response.Checks[$_]
    })
    $rank = @{ Fail = 0; Unknown = 1; Pass = 2 }
    $rows = @($rows | Sort-Object -Property @{ Expression = { $rank[$_.Status] } }, Component, CheckName, Check)
    $failed = @($rows | Where-Object Status -eq 'Fail').Count
    $unknown = @($rows | Where-Object Status -eq 'Unknown').Count
    $passed = @($rows | Where-Object Status -eq 'Pass').Count
    $consistent = ($response.StatusCode -eq 200 -and $passed -eq $rows.Count) -or
        ($response.StatusCode -eq 218 -and $failed -gt 0 -and $passed -gt 0) -or
        ($response.StatusCode -eq 503 -and $failed -eq $rows.Count)
    $hasCoverage = @($rows | Where-Object Check -like 'vcfa-*').Count -gt 0 -and @($rows | Where-Object Check -like 'platform-*').Count -gt 0
    $requiredChecks = @(
        'platform-api-server-core', 'platform-control-plane-core', 'platform-control-plane-nodes-core',
        'platform-daemonsets-core', 'platform-deployments-core', 'platform-dns-core', 'platform-etcd-core',
        'platform-machines-core', 'platform-networking-daemonsets-core', 'platform-networking-deployments-core',
        'platform-package-core', 'platform-statefulsets-core'
    )
    $missing = @()
    if ($RequireUpgradeCoverage) { $missing = @($requiredChecks | Where-Object { -not $response.Checks.Contains($_) }) }
    $status = 'Fail'
    $detail = "$passed healthy, $failed failing, $unknown unverified checks (HTTP $($response.StatusCode))."
    if ($hasCoverage -and $consistent -and $unknown -eq 0 -and $failed -eq 0 -and $missing.Count -eq 0) { $status = 'Pass' }
    elseif (-not $consistent) { $detail = "$detail HTTP status and check evidence are inconsistent or incomplete; health could not be verified." }
    if (-not $hasCoverage) { $detail = "$detail Automation service or platform health evidence is missing. Verify the primary VIP and platform health service." }
    if ($missing.Count -gt 0) { $detail = "$detail Required VCF 9.1 upgrade platform checks are missing: $($missing -join ', ')." }
    if ($status -eq 'Fail') { $detail = "$detail Review the actions below and KB 389510. Failures may occur during maintenance; rerun after it completes before proceeding with an upgrade." }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -Detail $detail -CompletedAt (Get-Date)
}
function Invoke-VcfUpgradePrecheckFleet91AutomationHealth {
    <#
        .SYNOPSIS
        Checks the platform health endpoint of each registered VCF Automation instance.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session used to read registered components.
        .OUTPUTS
        [Object[]] Per-endpoint health findings, or one finding for unavailable inventory or verified absence.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckFleet91AutomationHealth -Connection $connection
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection
    )

    $resultArgs = @{
        CheckId = 'vcf_automation_cluster_health'; TargetComponent = $Connection.Origin.Host
        TargetType = 'Management VSP'; Component = 'VCF Automation'; EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection)
    if ($components | Where-Object { [String]::IsNullOrWhiteSpace([String]$_.componentType) }) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Detail 'Fleet Lifecycle returned components without a type. Automation inventory could not be verified.' -CompletedAt (Get-Date)
    }
    $automation = @($components | Where-Object componentType -eq 'VCFA')
    if ($automation.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF Automation not deployed' -Detail 'Fleet Lifecycle reports no registered VCF Automation component.' -CompletedAt (Get-Date)
    }
    $visited = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($component in $automation) {
        $hostname = ([String]$component.fqdn).Trim().TrimEnd('.')
        if ([Uri]::CheckHostName($hostname) -eq [UriHostNameType]::Unknown) {
            New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Detail "Fleet Lifecycle returned no valid health endpoint for Automation component '$($component.id)'." -CompletedAt (Get-Date)
        } elseif ($visited.Add($hostname)) {
            try {
                Test-VcfUpgradePrecheckAutomationClusterEndpoint -HostName $hostname -EnvironmentType VCF9.1 -AllowInsecureTls:$Connection.AllowInsecureTls
            } catch [IO.InvalidDataException] {
                $endpoint = $resultArgs.Clone()
                $endpoint.TargetComponent = $hostname
                $endpoint.TargetType = 'VCF Automation'
                New-VcfUpgradePrecheckResult @endpoint -Status Error -Detail $_.Exception.Message -CompletedAt (Get-Date)
            }
        }
    }
}
function Test-VcfAutomationClusterHealth {
    <#
        .SYNOPSIS
        Checks VCF Automation cluster health through the Automation FQDN.
        .DESCRIPTION
        Uses Fleet inventory to find deployed Automation products. Queries each distinct primary
        VIP once, sequentially, without provider login. Missing or ambiguous primary VIP metadata
        and conflicting VIP/FQDN mappings fail before affected requests. Verified absence skips the check. Uses the discovered
        Automation FQDN for requests and messages when available, otherwise the recorded primary VIP.
        .PARAMETER VcfDestinationRelease
        Selected destination; native platform coverage is required for 9.1 preparation.
        .PARAMETER Connection
        Authenticated Fleet Manager connection containing the scan TLS policy.
        .OUTPUTS
        [Object[]] One result per distinct Automation primary VIP or missing product identity.
        .EXAMPLE
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfAutomationClusterHealth -Connection $connection
        .NOTES
        Requires outbound TCP 30006 from the VCF Upgrade PreCheck host. No remediation is performed.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'vcf_automation_cluster_health'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Automation'; Component = 'VCF Automation'; EnvironmentType = 'VCF9'; StartedAt = Get-Date
    }
    try {
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection
        if ($null -eq $inventory -or $null -eq $inventory.Products) { throw [IO.InvalidDataException]::new('Fleet inventory is incomplete.') }
        $products = @($inventory.Products | Where-Object Id -ieq 'vra')
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence 'Fleet Manager Automation inventory'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read Fleet Manager inventory to identify Automation primary VIPs. Verify Fleet connectivity and credentials; Automation health could not be verified.'
    }
    if ($products.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF Automation not deployed' -CompletedAt (Get-Date) -Detail 'Fleet Manager reports no deployed VCF Automation product.'
    }
    $requireUpgradeCoverage = Test-VcfUpgradePrecheckAutomation91Destination -Destination $VcfDestinationRelease
    $targets = @(Resolve-VcfUpgradePrecheckAutomationHealthTarget -Product $products)
    $visited = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($target in $targets) {
        if ($target.Error) {
            $resultArgs.TargetComponent = $target.Identity
            New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) -Exception $target.Error
            continue
        }
        if (-not $visited.Add($target.PrimaryVip)) { continue }
        Test-VcfUpgradePrecheckAutomationClusterEndpoint -HostName $target.HostName -AllowInsecureTls:$Connection.AllowInsecureTls -RequireUpgradeCoverage:$requireUpgradeCoverage
    }
}
#endregion VCF Automation cluster health
