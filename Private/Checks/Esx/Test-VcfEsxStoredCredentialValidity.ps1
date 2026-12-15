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
#region ESX stored credential authentication
function Get-VcfUpgradePrecheckEsxRootCredentialMap {
    <#
        .SYNOPSIS
        Resolves stored host root credentials in bounded manager inventory pages.
        .DESCRIPTION
        Reads each ESXI credential page once using the owning manager connection. Rejects
        incomplete or inconsistent pagination and duplicate account identities. Ambiguous host
        root records remain unavailable. Returns only PSCredentials, never source records.
        .PARAMETER Context
        Owning SDDC Manager context and SDK connection.
        .EXAMPLE
        $credentials = Get-VcfUpgradePrecheckEsxRootCredentialMap -Context $context
        .NOTES
        Callers release the private map after host workers complete. No authentication retries.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $credentials = @{}
    $identities = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $pageSize = 100
    $pageNumber = 0
    $received = 0
    $expectedTotal = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) {
            throw [InvalidOperationException]::new('Manager connection missing.')
        }
        do {
            Write-LogMessage -Type DEBUG -Message "Reading stored ESX credential inventory page $pageNumber (up to $pageSize accounts)."
            $response = Invoke-VcfGetCredentials -Server @($Context.SddcManagerConnection) -ResourceType ESXI -PageNumber $pageNumber -PageSize $pageSize -ErrorAction Stop
            $metadata = $response.PageMetadata
            $records = @()
            if ($null -ne $response.Elements) { $records = @($response.Elements) }
            $total = $metadata.TotalElements
            if ($null -eq $metadata -or ($total -isnot [Int] -and $total -isnot [Int64]) -or $total -lt 0 -or $total -gt 5000 -or $metadata.PageNumber -ne $pageNumber) {
                throw [IO.InvalidDataException]::new('Credential inventory pagination is invalid.')
            }
            if ($null -eq $expectedTotal) { $expectedTotal = $total }
            $remaining = $expectedTotal - $received
            if ($total -ne $expectedTotal -or $records.Count -ne [Math]::Min($pageSize, $remaining) -or $metadata.TotalPages -ne [Math]::Ceiling($total / [Double]$pageSize)) {
                throw [IO.InvalidDataException]::new('Credential inventory is incomplete or inconsistent.')
            }
            foreach ($record in $records) {
                if ($record.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($record.Id) -or -not $identities.Add($record.Id)) {
                    throw [IO.InvalidDataException]::new('Credential inventory has missing or duplicate identities.')
                }
                if ($record.Username -cne 'root' -or $record.Resource.ResourceName -isnot [String] -or [String]::IsNullOrWhiteSpace($record.Resource.ResourceName) -or $record.Resource.ResourceType -notin @('ESX', 'ESXI')) { continue }
                $name = $record.Resource.ResourceName.TrimEnd('.')
                if ($credentials.ContainsKey($name) -or $record.Password -isnot [String] -or [String]::IsNullOrEmpty($record.Password)) {
                    $credentials[$name] = $null
                } else {
                    $credentials[$name] = [PSCredential]::new('root', (ConvertTo-SecureStringForCredential -PlainText $record.Password))
                }
            }
            $received += $records.Count
            $pageNumber++
            $response = $null; $records = $null; $record = $null
        } while ($received -lt $expectedTotal)
        Write-LogMessage -Type DEBUG -Message "Stored ESX credential inventory read completed: $received accounts in $pageNumber page(s), $($timer.ElapsedMilliseconds) ms."
        return $credentials
    } catch {
        $credentials.Clear()
        throw [InvalidOperationException]::new('Could not resolve complete stored host root credentials from this SDDC Manager.')
    } finally { $response = $null; $records = $null; $record = $null }
}
function Invoke-VcfUpgradePrecheckEsxSoapRead {
    <#
        .SYNOPSIS
        Sends one bounded ESX SOAP session request.
        .DESCRIPTION
        Uses a private cookie session and the scan TLS policy. Redirects are disabled and no
        retry is performed. Callers must not expose request bodies in diagnostics.
        .PARAMETER ApiVersion
        SOAP version advertised by the verified HostAgent. Defaults to6.5 for existing authentication probes.
        .PARAMETER Server
        Explicit host endpoint.
        .PARAMETER Body
        SOAP envelope for service discovery, login, or logout.
        .PARAMETER Session
        Private session owned by this host probe.
        .PARAMETER AllowInsecureTls
        Existing scan certificate exception.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckEsxSoapRead -Server 'esx.example.com' -Body $envelope -Session $session
        .NOTES
        Authentication creates a temporary API session, never a host configuration change.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [Bool]$AllowInsecureTls = $false,
        [Parameter()] [ValidatePattern('\A[0-9]+(?:\.[0-9]+){1,3}\z')] [String]$ApiVersion = '6.5',
        [Parameter(Mandatory = $true)] [String]$Body,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    )

    $stage = 'request'
    if ($Body.Contains('RetrieveServiceContent')) { $stage = 'discovery' }
    elseif ($Body.Contains('<vim:Login>')) { $stage = 'login' }
    elseif ($Body.Contains('<vim:Logout>')) { $stage = 'logout' }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        return Invoke-WebRequest -Uri "https://$Server/sdk" -Method Post -Body $Body -WebSession $Session `
            -Headers @{ SOAPAction = "urn:vim25/$ApiVersion" } -ContentType 'text/xml; charset=utf-8' `
            -TimeoutSec 30 -MaximumRedirection 0 -SkipHttpErrorCheck -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
    } finally {
        Write-LogMessage -Type DEBUG -Message "[$Server] Host SOAP $stage finished in $($timer.ElapsedMilliseconds) ms."
    }
}
function Get-VcfUpgradePrecheckEsxSoapServiceContent {
    <#
        .SYNOPSIS
        Discovers a host API with one retry for a dropped connection or TLS handshake failure.
        .DESCRIPTION
        Sends no credentials. Certificate failures and other errors stop immediately; a second
        transport failure propagates to the caller. Uses the scan TLS policy on both attempts.
        .PARAMETER Context
        TLS policy for this run.
        .PARAMETER Server
        Explicit ESX host endpoint.
        .PARAMETER Session
        Private session owned by this host probe.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxSoapServiceContent -Context $context -Server 'esx.example.com' -Session $session
        .NOTES
        Login and logout requests are never retried by this helper.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    )

    $body = '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25"><soapenv:Body><vim:RetrieveServiceContent><vim:_this type="ServiceInstance">ServiceInstance</vim:_this></vim:RetrieveServiceContent></soapenv:Body></soapenv:Envelope>'
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        try {
            return Invoke-VcfUpgradePrecheckEsxSoapRead -Server $Server -Session $Session -AllowInsecureTls $Context.AllowInsecureTls -Body $body
        } catch {
            $kind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
            if ($attempt -eq 2 -or $kind -notin @('ConnectionDropped', 'TlsHandshakeFailed')) { throw }
            Write-LogMessage -Type DEBUG -Message "[$Server] Host API discovery failed ($kind); retrying once before sending credentials."
            Start-Sleep -Seconds 1
        }
    }
}
function Get-VcfUpgradePrecheckEsxProbeFailureKind {
    <#
        .SYNOPSIS
        Classifies transport, timeout, and response parsing failures.
        .DESCRIPTION
        Inspects exception types before falling back to the shared TLS classifier.
        Never returns exception messages or request content.
        .PARAMETER Failure
        Failed host request.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxProbeFailureKind -Failure $Error[0]
        .NOTES
        Used by the private ESX stored credential probe.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$Failure
    )

    for ($exception = $Failure.Exception; $null -ne $exception; $exception = $exception.InnerException) {
        if ($exception -is [TimeoutException] -or $exception -is [OperationCanceledException] -or
            ($exception -is [Net.WebException] -and $exception.Status -eq [Net.WebExceptionStatus]::Timeout)) { return 'Timeout' }
        if ($exception -is [Net.Sockets.SocketException]) {
            switch ($exception.SocketErrorCode) {
                'HostNotFound' { return 'DnsFailure' }
                'NoData' { return 'DnsFailure' }
                'TryAgain' { return 'DnsFailure' }
                'ConnectionRefused' { return 'ConnectionRefused' }
                'TimedOut' { return 'Timeout' }
            }
        }
        if ($exception -is [Xml.XmlException]) { return 'MalformedXml' }
    }
    return Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $Failure
}
function Get-VcfUpgradePrecheckEsxLoginEvidence {
    <#
        .SYNOPSIS
        Validates a login response without exposing SOAP content.
        .DESCRIPTION
        Distinguishes explicit credential rejection, verified root authentication, and
        unavailable evidence. Returns safe HTTP and SOAP failure descriptions.
        .PARAMETER Response
        Host login HTTP response.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxLoginEvidence -Response ([PSCustomObject]@{ StatusCode = 503; Content = '' })
        .NOTES
        Used by the private ESX stored credential probe.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Response
    )

    $row = [PSCustomObject]@{ Status = 'Fail'; Authentication = 'Unknown'; SessionClosed = $null; Detail = "Login returned HTTP $($Response.StatusCode) without verified authentication evidence." }
    if ($Response.StatusCode -notin @(200, 500)) { return $row }
    $document = [Xml]$Response.Content
    $fault = $document.SelectSingleNode("//*[local-name()='Fault']")
    if ($null -ne $fault) {
        if ($null -ne $fault.SelectSingleNode(".//*[local-name()='InvalidLoginFault' or @*[local-name()='type']='InvalidLogin']")) {
            $row.Authentication = 'Rejected'
            $row.Detail = 'The host explicitly rejected its stored root credential (InvalidLogin). Verify password synchronization, account lock/expiry, and host access policy; no retry was made.'
        } elseif ($null -ne $fault.SelectSingleNode(".//*[local-name()='NoPermissionFault' or @*[local-name()='type']='NoPermission']")) {
            $row.Detail = 'The host returned NoPermission during login. Credential validity could not be verified; check host access policy and permissions.'
        } else { $row.Detail = 'The host returned a SOAP fault during login. Credential validity could not be verified.' }
        return $row
    }
    $result = $document.SelectSingleNode("//*[local-name()='LoginResponse']/*[local-name()='returnval']")
    if ($Response.StatusCode -eq 200 -and $null -ne $result -and $result.key -and $result.userName -ceq 'root') {
        $row.Status = 'Pass'; $row.Authentication = 'Authenticated'
        $row.Detail = 'The stored root credential authenticated directly to the host; the temporary API session was closed.'
    }
    return $row
}
function Close-VcfUpgradePrecheckEsxProbeSession {
    <#
        .SYNOPSIS
        Closes only the host API session owned by this probe.
        .DESCRIPTION
        Sends at most one logout when the private session received a cookie after login.
        Cleanup failure preserves authentication evidence and fails the overall check.
        .PARAMETER Context
        Run TLS policy.
        .PARAMETER LoginAttempted
        Whether a login request was sent.
        .PARAMETER Row
        Mutable authentication evidence.
        .PARAMETER Server
        Explicit host endpoint.
        .PARAMETER Session
        Private host session.
        .PARAMETER SessionManager
        Discovered session manager identity.
        .EXAMPLE
        Close-VcfUpgradePrecheckEsxProbeSession -Context $context -LoginAttempted $true -Row $row -Server 'esx.example.com' -Session $session -SessionManager 'ha-sessionmgr'
        .NOTES
        Used by the private ESX stored credential probe.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Bool]$LoginAttempted,
        [Parameter(Mandatory = $true)] [PSObject]$Row,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$SessionManager
    )

    $cleanupFailure = ''
    if ($LoginAttempted -and $Session.Cookies.GetCookies([Uri]"https://$Server/sdk").Count -gt 0) {
        try {
            $envelope = '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25"><soapenv:Body><vim:Logout><vim:_this type="SessionManager">' + $SessionManager + '</vim:_this></vim:Logout></soapenv:Body></soapenv:Envelope>'
            $logout = Invoke-VcfUpgradePrecheckEsxSoapRead -Server $Server -Session $Session -AllowInsecureTls $Context.AllowInsecureTls -Body $envelope
            $document = [Xml]$logout.Content
            $Row.SessionClosed = $logout.StatusCode -eq 200 -and $null -ne $document.SelectSingleNode("//*[local-name()='LogoutResponse']")
            if (-not $Row.SessionClosed) { $cleanupFailure = " Logout returned HTTP $($logout.StatusCode) without a valid LogoutResponse."; Write-LogMessage -Type DEBUG -Message "[$Server] Logout returned HTTP $($logout.StatusCode) without a LogoutResponse." }
        } catch {
            $Row.SessionClosed = $false
            $kind = Get-VcfUpgradePrecheckEsxProbeFailureKind -Failure $_
            $cleanupFailure = " Logout failed ($kind)."
            Write-LogMessage -Type DEBUG -Message "[$Server] Probe session logout failed ($($_.Exception.GetType().Name)), $kind."
        }
    } elseif ($Row.Authentication -eq 'Authenticated') {
        $Row.SessionClosed = $false
        Write-LogMessage -Type DEBUG -Message "[$Server] Login succeeded but no session cookie was stored for https://$Server/sdk; logout was not sent."
    }
    if ($Row.Authentication -eq 'Authenticated' -and $Row.SessionClosed -ne $true) {
        $Row.Status = 'Fail'; $Row.Detail = 'Direct login succeeded, but closing this probe''s API session could not be verified.' + $cleanupFailure
    }
}
function Test-VcfUpgradePrecheckEsxRootAuthentication {
    <#
        .SYNOPSIS
        Attempts one direct host login and closes only the session it creates.
        .DESCRIPTION
        Validates the endpoint is a HostAgent before sending credentials. Only an explicit
        InvalidLogin SOAP fault fails credentials. Transport, policy, permission, protocol, and
        cleanup errors report Fail. Only credential-free discovery may retry once after a TLS
        transport failure. No login retry, SSH enablement, or default PowerCLI connection.
        .PARAMETER Context
        TLS policy for this run.
        .PARAMETER Credential
        One stored root credential.
        .PARAMETER Server
        Explicit ESX host endpoint.
        .EXAMPLE
        Test-VcfUpgradePrecheckEsxRootAuthentication -Context $context -Credential $credential -Server 'esx.example.com'
        .NOTES
        InvalidLogin does not distinguish a wrong password from a locked/expired account.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $row = [PSCustomObject]@{ Status = 'Fail'; Authentication = 'Unknown'; Detail = 'Direct host authentication could not be verified.'; SessionClosed = $null }
    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $prefix = '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25"><soapenv:Body>'
    $suffix = '</soapenv:Body></soapenv:Envelope>'
    $sessionManager = ''
    $loginAttempted = $false
    try {
        if ($Credential.UserName -cne 'root' -or [Uri]::CheckHostName($Server) -eq [UriHostNameType]::Unknown) { return $row }
        $discovery = Get-VcfUpgradePrecheckEsxSoapServiceContent -Context $Context -Server $Server -Session $session
        if ($discovery.StatusCode -ne 200) { $row.Detail = "Host service discovery returned HTTP $($discovery.StatusCode); no login was attempted."; return $row }
        $document = [Xml]$discovery.Content
        $agent = $document.SelectSingleNode("//*[local-name()='about']/*[local-name()='apiType']")
        $manager = $document.SelectNodes("//*[local-name()='RetrieveServiceContentResponse']/*[local-name()='returnval']/*[local-name()='sessionManager']")
        if ($null -eq $agent -or $agent.InnerText -cne 'HostAgent' -or $manager.Count -ne 1 -or $manager[0].InnerText -notmatch '^[A-Za-z0-9_-]+$') { $row.Detail = 'Endpoint did not provide a valid HostAgent service identity; no login was attempted.'; return $row }
        $sessionManager = $manager[0].InnerText
        $rawPassword=$Credential.GetNetworkCredential().Password
        if ($rawPassword -match '[\r\n]') { return $row }
        $password = [Security.SecurityElement]::Escape($rawPassword)
        $rawPassword=$null
        $body = $prefix + '<vim:Login><vim:_this type="SessionManager">' + $sessionManager + '</vim:_this><vim:userName>root</vim:userName><vim:password>' + $password + '</vim:password></vim:Login>' + $suffix
        $loginAttempted = $true
        $login = Invoke-VcfUpgradePrecheckEsxSoapRead -Server $Server -Session $session -AllowInsecureTls $Context.AllowInsecureTls -Body $body
        $body = $null; $password = $null
        $row = Get-VcfUpgradePrecheckEsxLoginEvidence -Response $login
    } catch {
        $null = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost ([PSCustomObject]@{ Name = $Server }) -DirectHostRequest -Failure $_
        $kind = Get-VcfUpgradePrecheckEsxProbeFailureKind -Failure $_
        $stage = 'service discovery before login'
        if ($loginAttempted) { $stage = 'the login request; no login retry was made' }
        $row.Detail = "Direct host authentication could not be verified during $stage ($kind). Credential validity was not assessed."
        if ($kind -eq 'CertificateExpired') { $row.Detail += ' Renew the expired or not-yet-valid host or issuing CA certificate and verify clocks.' }
        elseif ($kind -eq 'CertificateUntrusted') { $row.Detail += ' Verify the host certificate name and issuing CA trust on the scan machine.' }
        elseif ($kind -eq 'MalformedXml') { $row.Detail += ' The endpoint returned malformed XML; verify the host API and any intervening proxy.' }
        else { $row.Detail += ' Verify the host HTTPS service and the network path from the scan machine.' }
        $diagnostic = Get-VcfUpgradePrecheckExceptionTypeChain -Exception $_.Exception
        $secret = $Credential.GetNetworkCredential().Password
        if ($secret) { $diagnostic = $diagnostic.Replace($secret, '[redacted]').Replace([Security.SecurityElement]::Escape($secret), '[redacted]') }
        $secret = $null
        Write-LogMessage -Type DEBUG -Message "[$Server] Direct host probe failed ($($_.Exception.GetType().Name), $kind): $diagnostic"
    }
    finally {
        $body = $null; $password = $null; $rawPassword=$null
        try {
            Close-VcfUpgradePrecheckEsxProbeSession -Context $Context -LoginAttempted $loginAttempted -Row $row -Server $Server -Session $session -SessionManager $sessionManager
        } finally { $session.Dispose() }
    }
    return $row
}
function Get-VcfUpgradePrecheckEsxCredentialHostResult {
    <#
        .SYNOPSIS
        Runs one host authentication probe in the existing host worker pool.
        .DESCRIPTION
        Resolves credentials in the manager caller before workers run. Missing credentials or
        disconnected inventory never trigger an authentication attempt.
        .PARAMETER Context
        TLS policy for the run.
        .PARAMETER WorkItem
        Indexed host with its session-only root credential.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxCredentialHostResult -Context $context -WorkItem $item
        .NOTES
        Returns only report-safe evidence, never a credential or cookie.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $hostObject = $WorkItem.VMHost
    $outcome = [PSCustomObject]@{ Status = 'Fail'; Authentication = 'Unknown'; Detail = 'Host or stored root credential is unavailable; no login was attempted.'; SessionClosed = $null }
    $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server ([String]$WorkItem.VCenterFqdn) -VMHost $hostObject -DirectHostRequest
    if ($WorkItem.Duplicate) {
        $outcome.Status = 'Skipped'
        $outcome.Detail = 'Duplicate host inventory identity; no additional login was attempted.'
    } elseif ($unavailableReason -or -not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server ([String]$WorkItem.VCenterFqdn) -VMHost $hostObject)) {
        $outcome.Status = 'Skipped'
        $outcome.Detail = Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server ([String]$WorkItem.VCenterFqdn) -VMHost $hostObject
        if ($unavailableReason) { $outcome.Detail = $unavailableReason }
    } elseif ($WorkItem.PSObject.Properties['IdentityIssue'] -and $WorkItem.IdentityIssue) {
        $outcome.Detail = $WorkItem.IdentityIssue
    } elseif ($WorkItem.Credential -isnot [PSCredential]) {
        $outcome.Detail = 'No stored root credential was found for this host; no login was attempted.'
    } else {
        $outcome = Test-VcfUpgradePrecheckEsxRootAuthentication -Context $Context -Credential $WorkItem.Credential -Server $hostObject.Name
    }
    return [PSCustomObject]@{ Index = $WorkItem.Index; Rows = @([PSCustomObject]@{
        Host = [String]$hostObject.Name; HostId = (Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $hostObject).HostId; Cluster = [String]$hostObject.Parent.Name; Account = 'root'
        Status = $outcome.Status; Authentication = $outcome.Authentication; SessionClosed = $outcome.SessionClosed; Detail = $outcome.Detail
    }) }
}
function Get-VcfUpgradePrecheckEsxCredentialHostInventory {
    <#
        .SYNOPSIS
        Resolves selected inventory identities before binding name-keyed stored credentials.
        .PARAMETER Context
        Current manager and its vCenter connections.
        .PARAMETER Server
        Selected managed vCenter endpoints.
        .OUTPUTS
        [PSCustomObject] Per-vCenter inventory and coverage, with ambiguous names and IDs.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxCredentialHostInventory -Context $context -Server $servers
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String[]]$Server
    )

    $hostIdsByName = @{}
    $hostNamesById = @{}
    $ambiguousNames = @{}
    $ambiguousIds = @{}
    $complete = $true
    $domains = foreach ($endpoint in $Server) {
        $domain = [PSCustomObject]@{ Server = $endpoint; Hosts = @(); ConnectionFailure = $null }
        try {
            try { Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $endpoint }
            catch { $domain.ConnectionFailure = $_.Exception.Message; throw }
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $endpoint)
            $domain.Hosts = @(foreach ($vmHost in $hosts) {
                $name = ([String]$vmHost.Name).TrimEnd('.')
                $key = Get-VcfUpgradePrecheckHostInventoryKey -Server $endpoint -VMHost $vmHost
                if ([String]::IsNullOrWhiteSpace($name)) {
                    $complete = $false
                } else {
                    if (-not $key -or ($hostIdsByName.ContainsKey($name) -and $hostIdsByName[$name] -ne $key)) { $ambiguousNames[$name] = $true }
                    $hostIdsByName[$name] = $key
                }
                if ($key) {
                    if ($hostNamesById.ContainsKey($key) -and $hostNamesById[$key] -ne $name) { $ambiguousIds[$key] = $true }
                    $hostNamesById[$key] = $name
                }
                [PSCustomObject]@{ VMHost = $vmHost; Name = $name; Key = $key }
            })
        } catch { $complete = $false }
        if ($domain.Hosts.Count -eq 0) { $complete = $false }
        $domain
    }
    return [PSCustomObject]@{ Domains = @($domains); Complete = $complete; AmbiguousNames = $ambiguousNames; AmbiguousIds = $ambiguousIds }
}
function Invoke-VcfUpgradePrecheckEsxRootHostCheck {
    <#
        .SYNOPSIS
        Validates stored ESX root credentials by direct host API authentication.
        .DESCRIPTION
        Verifies host names across selected domain inventories, resolves credentials using the manager's explicit SDK
        connection, then runs one login per host with shared host concurrency. Known failures
        retain precedence over unavailable evidence. This does not validate service accounts.
        .PARAMETER Context
        Current manager, selected domains, and connection state.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER MaxConcurrentHosts
        Shared host parallelism, 1 through 50; defaults to 10.
        .EXAMPLE
        Test-VcfEsxStoredCredentialValidity -Context $context -MaxConcurrentHosts 10
        .NOTES
        Direct authentication may reveal locked/expired credentials. No retries or password changes.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts = 10
    )

    $startedAt = Get-Date
    $id = 'esx_stored_credential_validity'
    $detail = 'SDDC Manager needs each host''s root password to upgrade it. This check attempts one login per host with a verified credential match.'
    try {
        $servers = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context | Where-Object { -not $Context.AriaOnlyVCenterFqdns.ContainsKey($_) })
        if (@($Context.SelectedDomains).Count -gt 0) { $servers = @($servers | Where-Object { (Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $_) -in $Context.SelectedDomains }) }
        if ($servers.Count -eq 0) { throw [InvalidOperationException]::new('No managed domains selected.') }
    } catch { return New-VcfUpgradePrecheckResult -CheckId $id -Status Error -Detail 'No managed host scope could be established.' -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName }
    $inventory = Get-VcfUpgradePrecheckEsxCredentialHostInventory -Context $Context -Server $servers
    $seen = @{}
    $credentials = @{}
    $credentialReadAttempted = $false
    $outcomes = foreach ($domain in $inventory.Domains) {
        $server = $domain.Server
        $domainStartedAt = Get-Date
        $items = @()
        $rows = [Collections.Generic.List[Object]]::new()
        $connectionFailure = $domain.ConnectionFailure
        try {
            $hosts = $domain.Hosts
            if ($hosts.Count -eq 0) { throw [InvalidOperationException]::new('Host inventory unavailable.') }
            $items = @(for ($index=0; $index -lt $hosts.Count; $index++) {
                $credential = $null
                $entry = $hosts[$index]
                $name = $entry.Name
                $key = $entry.Key
                $identityIssue = ''
                if (-not $key -or [String]::IsNullOrWhiteSpace($name)) {
                    $identityIssue = 'The host inventory identity could not be verified. No login was attempted.'
                } elseif ($inventory.AmbiguousNames.ContainsKey($name) -or $inventory.AmbiguousIds.ContainsKey($key)) {
                    $identityIssue = 'The host name could not be matched to a unique inventory identity. No login was attempted.'
                } elseif (-not $inventory.Complete) {
                    $identityIssue = 'Selected host inventory is incomplete. The credential match could not be verified and no login was attempted.'
                }
                $duplicate = -not $identityIssue -and $seen.ContainsKey($key)
                if (-not $identityIssue -and -not $duplicate) {
                    $seen[$key] = $true
                    if (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $server -VMHost $entry.VMHost) {
                        if (-not $credentialReadAttempted) {
                            $credentialReadAttempted = $true
                            try { $credentials = Get-VcfUpgradePrecheckEsxRootCredentialMap -Context $Context }
                            catch { Write-LogMessage -Type WARNING -Message 'Stored ESX root credential inventory could not be verified; no host logins will be attempted.' }
                        }
                        $credential = $credentials[$name]
                        $credentials.Remove($name)
                    }
                }
                [PSCustomObject]@{Index=$index; VMHost=$entry.VMHost; VCenterFqdn=$server; Credential=$credential; Duplicate=$duplicate; IdentityIssue=$identityIssue}
            })
            $evidence = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $server -WorkItem $items -CommandName 'Get-VcfUpgradePrecheckEsxCredentialHostResult' -CommandParameters @{Context=$Context} -MaxConcurrentHosts $MaxConcurrentHosts -SkipVCenterConnection)
            $evidenceByIndex = @{}
            foreach ($hostResult in $evidence) {
                $key = [String]$hostResult.Index
                if (-not $evidenceByIndex.ContainsKey($key)) { $evidenceByIndex[$key] = [Collections.Generic.List[Object]]::new() }
                $evidenceByIndex[$key].Add($hostResult)
            }
            foreach ($item in $items) {
                $hostEvidence = $evidenceByIndex[[String]$item.Index]
                if ($hostEvidence.Count -eq 1 -and @($hostEvidence[0].Rows).Count -eq 1) { $rows.Add($hostEvidence[0].Rows[0]) }
                else { $rows.Add([PSCustomObject]@{Host=$item.VMHost.Name;HostId=(Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $item.VMHost).HostId;Cluster=$item.VMHost.Parent.Name;Account='root';Status='Fail';Authentication='Unknown';SessionClosed=$null;Detail='Host worker evidence is missing or duplicated.'}) }
                $item.Credential = $null
            }
        } catch {
            if ($null -eq $connectionFailure) {
                for ($index = $rows.Count; $index -lt $items.Count; $index++) {
                    $item = $items[$index]
                    $rows.Add([PSCustomObject]@{Host=$item.VMHost.Name;HostId=(Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $item.VMHost).HostId;Cluster=$item.VMHost.Parent.Name;Account='root';Status='Fail';Authentication='Unknown';SessionClosed=$null;Detail='Host credential evidence could not be collected; credential validity was not assessed.'})
                }
                if ($items.Count -eq 0) { $rows.Add([PSCustomObject]@{Host=$server;Cluster='';Account='root';Status='Fail';Authentication='Unknown';SessionClosed=$null;Detail='Host credential evidence could not be collected for this domain.'}) }
            }
        }
        finally { foreach ($item in $items) { $item.Credential = $null }; $credential = $null }
        $states = @($rows | ForEach-Object Status)
        $status = 'Pass'
        $outcomeDetail = $detail
        if ($null -ne $connectionFailure) { $status = 'Fail'; $outcomeDetail = $connectionFailure }
        elseif ('Fail' -in $states) { $status = 'Fail' }
        elseif ($states.Count -gt 0 -and @($states | Where-Object { $_ -ne 'Skipped' }).Count -eq 0) { $status = 'Skipped' }
        [PSCustomObject]@{VCenterFqdn=$server;Status=$status;Rows=$rows.ToArray();Detail=$outcomeDetail;StartedAt=$domainStartedAt;CompletedAt=(Get-Date)}
    }
    $credentials.Clear()
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $id -Area ESX -StartedAt $startedAt -DisplayName $DisplayName
}
function Test-VcfEsxStoredCredentialValidity {
    <#
        .SYNOPSIS
        Validates registered root credentials by direct API authentication.
        .DESCRIPTION
        Uses one private API session per managed host and the shared host worker pool.
        .PARAMETER Context
        Owning SDDC Manager and selected domain scope.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER MaxConcurrentHosts
        Shared host concurrency, 1 through 50; default 10.
        .EXAMPLE
        Test-VcfEsxStoredCredentialValidity -Context $context
        .NOTES
        No retries, password changes, or SSH enablement.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts = 10
    )

    return Invoke-VcfUpgradePrecheckEsxRootHostCheck -Context $Context -DisplayName $DisplayName -MaxConcurrentHosts $MaxConcurrentHosts
}
#endregion
