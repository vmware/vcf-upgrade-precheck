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
#region AriaOpsForNetworksHelpers
#
# Aria Operations for Networks (formerly vRealize Network Insight) has no PowerCLI/OpenAPI SDK
# coverage, so this connector is hand-rolled REST against its /api/ni/... API. Authentication is
# a token model: POST /api/ni/auth/token with a username/password/domain body returns an opaque
# token and an absolute expiry (epoch milliseconds, valid 5 hours), sent back on every subsequent
# call as "Authorization: NetworkInsight <token>". The token, not just the credential, must be
# cached and refreshed on expiry.
#
# Aria Operations for Networks is not known to SDDC Manager, so
# Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint resolves the user-declared Integrations list
# on an environment (Private/Environments.ps1) as the only source of FQDN/credential.
# Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint acquires a token for one of those by FQDN +
# credential. Only the LOCAL authentication domain is supported; enter the username as
# 'user@local'.

function Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi {
    <#
        .SYNOPSIS
        Calls Aria Operations for Networks' REST API with a NetworkInsight auth token.

        .DESCRIPTION
        Thin Invoke-RestMethod wrapper - no PowerCLI/OpenAPI SDK covers Aria Operations for
        Networks (see file header). -SkipCertificateCheck is only passed when
        Session.AllowInsecureTls is $true, matching every other hand-rolled-REST connector in
        this repo.

        .PARAMETER Body
        JSON request body for a POST operation.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .PARAMETER Method
        HTTP method. Defaults to GET.

        .PARAMETER Path
        The Aria Operations for Networks API path, e.g. '/api/ni/info/version'.

        .OUTPUTS
        [Object] The parsed JSON response.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $session -Path '/api/ni/info/version'

        .NOTES
        Requests use the appliance origin from the authenticated session.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$Body,
        [Parameter(Mandatory = $false)] [ValidateSet('GET', 'POST')] [String]$Method = 'GET',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $pathAndQuery = $Path.Split('?', 2)
    $uri = [UriBuilder]::new('https', $Session.Fqdn, $Session.Port, $pathAndQuery[0])
    if ($pathAndQuery.Count -gt 1) { $uri.Query = $pathAndQuery[1] }
    $parameters = @{
        Uri                  = $uri.Uri
        Method               = $Method
        Headers              = @{ Authorization = "NetworkInsight $($Session.Token)"; Accept = 'application/json' }
        ContentType          = 'application/json'
        SkipCertificateCheck = $Session.AllowInsecureTls
        MaximumRedirection   = 0
        TimeoutSec           = 30
        ErrorAction          = 'Stop'
    }
    if ($PSBoundParameters.ContainsKey('Body')) { $parameters.Body = $Body }

    try {
        return Invoke-RestMethod @parameters
    } catch {
        $friendly = ConvertTo-VcfUpgradePrecheckFriendlyAriaOpsForNetworksError -Fqdn $Session.Fqdn -ErrorMessage $_.Exception.Message
        if ($_.ErrorDetails.Message) {
            $friendly = "$friendly Appliance response: $($_.ErrorDetails.Message)"
        }
        throw [System.InvalidOperationException]::new($friendly)
    }
}
function Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint {
    <#
        .SYNOPSIS
        Resolves the user-declared, standalone Aria Operations for Networks endpoints attached to
        an environment (Private/Environments.ps1's Integrations field).

        .DESCRIPTION
        Filters $Environment.Integrations to entries with Type -eq 'AriaOpsForNetworks' and
        flattens their Endpoints into one object per endpoint, applying each integration's
        SharedCredentials setting to resolve which Username applies (the integration-level one
        when shared, else the endpoint's own). Never resolves a password - see
        Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        When the integration has EnableGuestOsChecks set, also resolves VCenterFqdn/
        VCenterUsername for the vCenter that hosts this endpoint - the integration-level
        AriaVCenterFqdn/AriaVCenterUsername when AriaVCenterSharedAcrossEndpoints is set, else the
        endpoint's own VCenterFqdn/VCenterUsername. Both are left $null when guestOS checks are
        not enabled, so Get-VcfUpgradePrecheckAllVCenterFqdn' dedup loop skips the endpoint. When guestOS
        checks are enabled, not shared, and the endpoint has no VCenterFqdn of its own, both are
        left $null and a warning is logged.

        .PARAMETER Environment
        An environment object as returned by Get-VcfUpgradePrecheckEnvironment.

        .OUTPUTS
        [Object[]] of PSCustomObject with Name, Fqdn, Username, VCenterFqdn, VCenterUsername,
        VmNames, and VmNamesPlatformAppliances. VmNames combines the configured platform and collector VM names. Empty array if
        the environment has no AriaOpsForNetworks integration.

        .EXAMPLE
        Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint -Environment $environment
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Environment
    )

    $results = [System.Collections.Generic.List[PSObject]]::new()
    $integrations = @($Environment.Integrations) | Where-Object { $_ -and $_.Type -eq 'AriaOpsForNetworks' }

    foreach ($integration in $integrations) {
        foreach ($endpoint in @($integration.Endpoints)) {
            if (-not $endpoint) {
                continue
            }
            $username = if ($integration.SharedCredentials) { $integration.Username } else { $endpoint.Username }
            $vCenterFqdn = $null
            $vCenterUsername = $null
            $proxyVCenterGroups = @()
            if ($integration.EnableGuestOsChecks) {
                $proxyVCenterGroups = @($endpoint.ProxyVCenterGroups | Where-Object { $_ })
                if ($integration.AriaVCenterSharedAcrossEndpoints) {
                    $vCenterFqdn = $integration.AriaVCenterFqdn
                    $vCenterUsername = $integration.AriaVCenterUsername
                } else {
                    $vCenterFqdn = $endpoint.VCenterFqdn
                    $vCenterUsername = $endpoint.VCenterUsername
                    if ([String]::IsNullOrWhiteSpace($vCenterFqdn)) {
                        Write-LogMessage -Type WARNING -Message "GuestOS checks are enabled for Aria Operations for Networks endpoint '$($endpoint.Name)' but no VCenterFqdn is configured; skipping guestOS checks for this endpoint."
                    }
                }
            }
            $results.Add([PSCustomObject]@{
                PSTypeName      = 'VcfUpgradePrecheck.AriaOpsForNetworksEndpoint'
                Name            = $endpoint.Name
                Fqdn            = $endpoint.Fqdn
                Username        = $username
                VCenterFqdn     = $vCenterFqdn
                VCenterUsername = $vCenterUsername
                ProxyVCenterGroups = $proxyVCenterGroups
                GuestUsername   = 'support'
                VmNamesCollectorAppliances = @($endpoint.VmNamesCollectorAppliances | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) })
                VmNamesPlatformAppliances = @($endpoint.VmNamesPlatformAppliances | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) })
                CertificateFqdns = @($endpoint.CertificateFqdns | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) })
                VmNames         = @(Get-VcfUpgradePrecheckAriaEndpointVmName -Endpoint $endpoint -IntegrationType $integration.Type)
            })
        }
    }

    return $results.ToArray()
}
function Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint {
    <#
        .SYNOPSIS
        Acquires an auth token for a user-declared, standalone Aria Operations for Networks
        endpoint by FQDN and credential.

        .DESCRIPTION
        Runs a TCP reachability pre-flight against <Fqdn>:<Port>, then POSTs
        '/api/ni/auth/token' with the LOCAL authentication domain. The resulting session is
        cached on $Context.AriaOpsForNetworksEndpointConnections (keyed by Fqdn) and reused while
        more than 60 seconds of its lifetime remain. Unreachable/failed endpoints are cached on
        $Context.UnreachableAriaOpsForNetworksEndpoints (also keyed by Fqdn) so repeat callers
        fail fast.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The endpoint's FQDN, as entered by the user.

        .PARAMETER Credential
        The credential to connect with. The caller is responsible for resolving the password -
        this function never persists or looks one up itself.

        .PARAMETER Port
        The API port. Defaults to 443.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check. Defaults to 15 seconds.

        .OUTPUTS
        [PSCustomObject] with Fqdn/Port/Token/AllowInsecureTls/ExpiresAt properties.

        .EXAMPLE
        Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Context $Context -Fqdn 'vrni.example.com' -Credential $credential
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [Int]$Port = 443,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15
    )

    if (-not $Context.AriaOpsForNetworksEndpointConnections) {
        $Context.AriaOpsForNetworksEndpointConnections = @{}
    }
    if (-not $Context.UnreachableAriaOpsForNetworksEndpoints) {
        $Context.UnreachableAriaOpsForNetworksEndpoints = @{}
    }

    if ($Context.UnreachableAriaOpsForNetworksEndpoints.ContainsKey($Fqdn)) {
        throw [System.InvalidOperationException]::new($Context.UnreachableAriaOpsForNetworksEndpoints[$Fqdn])
    }
    $cached = $Context.AriaOpsForNetworksEndpointConnections[$Fqdn]
    if ($cached -and $cached.ExpiresAt -gt (Get-Date).AddSeconds(60)) {
        return $cached
    }

    if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Fqdn -Port $Port -TimeoutSeconds $ConnectivityTimeoutSeconds)) {
        $reason = "Could not reach Aria Operations for Networks `"$Fqdn`" on port $Port within $ConnectivityTimeoutSeconds second(s). Check VPN/network connectivity to the environment, firewall rules, and that the FQDN resolves to the correct address, then retry."
        $Context.UnreachableAriaOpsForNetworksEndpoints[$Fqdn] = $reason
        throw [System.InvalidOperationException]::new($reason)
    }

    $body = @{
        username = $Credential.UserName
        password = $Credential.GetNetworkCredential().Password
        domain   = @{ domain_type = 'LOCAL' }
    } | ConvertTo-Json
    $parameters = @{
        Uri                  = [UriBuilder]::new('https', $Fqdn, $Port, '/api/ni/auth/token').Uri.AbsoluteUri
        Method               = 'POST'
        Body                 = $body
        ContentType          = 'application/json'
        Headers              = @{ Accept = 'application/json' }
        SkipCertificateCheck = [Bool]$Context.AllowInsecureTls
        MaximumRedirection   = 0
        TimeoutSec           = 30
        ErrorAction          = 'Stop'
    }

    Write-LogMessage -Type INFO -NoNewline -Message "Connecting to Aria Operations for Networks `"$Fqdn`"..."
    try {
        $response = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "Aria Operations for Networks login at $Fqdn" -Request {
            Invoke-RestMethod @parameters
        }
        if ($response.token -isnot [String] -or [String]::IsNullOrWhiteSpace($response.token)) {
            throw [IO.InvalidDataException]::new('The appliance returned no Networks authentication token.')
        }
        Write-LogMessage -Type INFO -Continuation -Message 'connected.'
    } catch {
        Write-LogMessage -Type WARNING -Message "Failed to connect to Aria Operations for Networks `"$Fqdn`"."
        $reason = ConvertTo-VcfUpgradePrecheckFriendlyAriaOpsForNetworksError -Fqdn $Fqdn -ErrorMessage $_.Exception.Message
        $Context.UnreachableAriaOpsForNetworksEndpoints[$Fqdn] = $reason
        throw [System.InvalidOperationException]::new($reason)
    }

    $session = [PSCustomObject]@{
        PSTypeName       = 'VcfUpgradePrecheck.AriaOpsForNetworksSession'
        Fqdn             = $Fqdn
        Port             = $Port
        Token            = $response.token
        AllowInsecureTls = [Bool]$Context.AllowInsecureTls
        ExpiresAt        = [DateTimeOffset]::FromUnixTimeMilliseconds([Int64]$response.expiry).LocalDateTime
    }
    $Context.AriaOpsForNetworksEndpointConnections[$Fqdn] = $session
    return $session
}
function Disconnect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint {
    <#
        .SYNOPSIS
        Revokes the authentication token for one Networks endpoint.
        .DESCRIPTION
        Clears the caller's token reference even if Networks cannot complete the revoke request.
        .PARAMETER Session
        Authenticated Networks REST session that the caller has finished using.
        .EXAMPLE
        Disconnect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Session $session
        .NOTES
        Networks limits the number of active tokens per account.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    if (-not $Session.Token) { return }
    try {
        $uri = [UriBuilder]::new('https', $Session.Fqdn, $Session.Port, '/api/ni/auth/token').Uri
        $null = Invoke-RestMethod -Method Delete -Uri $uri -Headers @{ Authorization = "NetworkInsight $($Session.Token)" } `
            -MaximumRedirection 0 -SkipCertificateCheck:$Session.AllowInsecureTls -TimeoutSec 10 -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -FileOnly -Message "Could not revoke the Networks session token for $($Session.Fqdn)."
    } finally {
        $Session.Token = $null
    }
}
function ConvertTo-VcfUpgradePrecheckFriendlyAriaOpsForNetworksError {
    <#
        .SYNOPSIS
        Translates a raw Aria Operations for Networks API connection exception into a user-facing
        message.

        .DESCRIPTION
        Mirrors ConvertTo-VcfUpgradePrecheckFriendlyAriaOpsForLogsError's translation table (TLS trust, SSL
        handshake, connection refused, DNS resolution, timeout, rejected credentials) so all
        hand-rolled-REST connectors give consistent, actionable messages.

        .PARAMETER Fqdn
        The Aria Operations for Networks FQDN the failed request was made to.

        .PARAMETER ErrorMessage
        The raw exception message to translate.

        .OUTPUTS
        [String] a user-facing error message.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ErrorMessage
    )
    $tlsMessage = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'Aria Operations for Networks' -Fqdn $Fqdn -ErrorMessage $ErrorMessage
    if ($tlsMessage) {
        return $tlsMessage
    }
    if ($ErrorMessage -match '(?i)SSL connection could not be established|handshake') {
        return "Could not establish an SSL connection to Aria Operations for Networks `"$Fqdn`". Verify the appliance is powered on, reachable on its API port, and that VPN/firewall rules allow the connection."
    }
    if ($ErrorMessage -match '(?i)actively refused|connection refused') {
        return "Aria Operations for Networks `"$Fqdn`" refused the connection. Verify the appliance is powered on and its service is running."
    }
    if ($ErrorMessage -match '(?i)No such host is known|could not be resolved|name or service not known') {
        return "Could not resolve Aria Operations for Networks' FQDN `"$Fqdn`". Verify DNS resolution."
    }
    if ($ErrorMessage -match '(?i)timed out|timeout') {
        return "Connection to Aria Operations for Networks `"$Fqdn`" timed out. Verify network connectivity, VPN, and firewall rules."
    }
    if ($ErrorMessage -match '(?i)Unauthorized|401') {
        return "Aria Operations for Networks `"$Fqdn`" rejected the supplied credentials. Enter the username as 'user@local'."
    }
    return $ErrorMessage
}
function Resolve-VcfUpgradePrecheckAriaOpsForNetworksEndpointCredential {
    <#
        .SYNOPSIS
        Resolves and caches a [PSCredential] per standalone Aria Operations for Networks
        endpoint's Username.

        .DESCRIPTION
        For each endpoint returned by Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint, uses a
        matching entry (by Fqdn) in PreSuppliedCredentials when present, otherwise prompts once
        via Read-Host -AsSecureString. Results are cached on
        $Context.AriaOpsForNetworksEndpointCredentials, keyed by Fqdn.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Endpoints
        Endpoint objects as returned by Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint.

        .PARAMETER PreSuppliedCredentials
        Optional array of PSCustomObject/Hashtable with Fqdn/Username/Password (SecureString).
        Endpoints not matched here fall back to an interactive prompt.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckAriaOpsForNetworksEndpointCredential -Context $Context -Endpoints $endpoints -PreSuppliedCredentials $credentials
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PreSuppliedCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Object[]]$Endpoints,
        [Parameter(Mandatory = $false)] [Object[]]$PreSuppliedCredentials = @()
    )

    foreach ($endpoint in @($Endpoints)) {
        if (-not $endpoint -or $Context.AriaOpsForNetworksEndpointCredentials.ContainsKey($endpoint.Fqdn)) {
            continue
        }

        $preSupplied = @($PreSuppliedCredentials) | Where-Object { $_ -and $_.Fqdn -eq $endpoint.Fqdn } | Select-Object -First 1
        if ($preSupplied) {
            $Context.AriaOpsForNetworksEndpointCredentials[$endpoint.Fqdn] = [PSCredential]::new($endpoint.Username, $preSupplied.Password)
            continue
        }

        $securePassword = Read-Host -Prompt "Enter the password for $($endpoint.Username)@$($endpoint.Fqdn) (Aria Operations for Networks - $($endpoint.Name))" -AsSecureString
        if ($securePassword.Length -eq 0) {
            throw [System.InvalidOperationException]::new("Password for Aria Operations for Networks endpoint `"$($endpoint.Fqdn)`" must not be empty.")
        }
        $Context.AriaOpsForNetworksEndpointCredentials[$endpoint.Fqdn] = [PSCredential]::new($endpoint.Username, $securePassword)
    }
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksTarget {
    <#
        .SYNOPSIS
        Resolves every Aria Operations for Networks instance a check should evaluate from the
        standalone endpoints declared on the current environment.

        .DESCRIPTION
        Connects to each target unless SkipConnectionForGuestOs is set for a guest operations
        endpoint. A connection failure for one target never blocks evaluation of the others; it
        is surfaced on that target's ConnectError instead of throwing. Mirrors
        Get-VcfUpgradePrecheckAriaOpsForLogsTarget.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. $Context.AriaOpsForNetworksEndpoints and
        $Context.AriaOpsForNetworksEndpointCredentials must already be populated.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each target's TCP reachability pre-flight check. Defaults to 15
        seconds.

        .PARAMETER EndpointId
        Optional lowercase FQDN of the sole endpoint for a partner package test.

        .PARAMETER SkipConnectionForGuestOs
        Leaves the appliance session empty for endpoints with a configured guest operations vCenter.

        .OUTPUTS
        [Object[]] of PSCustomObject with Name, Fqdn, Session, ConnectError. Empty array if the
        environment has no Aria Operations for Networks Integration declared - callers must treat
        that as Skipped.

        .EXAMPLE
        Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [String]$EndpointId = '',
        [Parameter(Mandatory = $false)] [Switch]$SkipConnectionForGuestOs
    )

    $targets = [System.Collections.Generic.List[PSObject]]::new()

    foreach ($endpoint in @($Context.AriaOpsForNetworksEndpoints) | Where-Object { $_ -and (-not $EndpointId -or $_.Fqdn.ToLowerInvariant() -ceq $EndpointId) }) {
        if ($SkipConnectionForGuestOs -and -not [String]::IsNullOrWhiteSpace([String]$endpoint.VCenterFqdn)) {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = $null })
            continue
        }
        $credential = $Context.AriaOpsForNetworksEndpointCredentials[$endpoint.Fqdn]
        if (-not $credential) {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = "No password was supplied for Aria Operations for Networks endpoint `"$($endpoint.Fqdn)`"." })
            continue
        }
        try {
            $session = Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Context $Context -Fqdn $endpoint.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $session; ConnectError = $null })
        } catch {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = $_.Exception.Message })
        }
    }

    return $targets.ToArray()
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksVersion {
    <#
        .SYNOPSIS
        Queries Aria Operations for Networks' '/api/ni/info/version' endpoint for its API version.

        .DESCRIPTION
        Live-verified 2026-10-02: the response is {"api_version": "6.13.0"}. This is the REST API
        version, which tracks the product release (6.13.0 here) but carries no build number.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .OUTPUTS
        [String] the API version, e.g. '6.13.0'.
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $response = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/info/version'
    return $response.api_version
}
function Invoke-VcfUpgradePrecheckAriaOpsForNetworksBackupApi {
    <#
        .SYNOPSIS
        Calls a backup endpoint under '/api/ni/settings' and falls back to '/api/ni/config'.

        .DESCRIPTION
        Aria Operations for Networks 6.13 serves the backup API under /settings/backup; the 9.1
        specification lists it under /config/backup as well. The /settings path is tried first
        and the /config path is used only if it fails. Both paths answer 404 with a body saying
        the resource "doesn't exist" when no backup has been configured or run; that case returns
        $null. Any other failure is thrown naming both paths.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .PARAMETER Suffix
        The path under the backup resource: '' for the configuration, '/status' for the job status.

        .OUTPUTS
        The parsed JSON response.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [String]$Suffix = ''
    )

    $notConfiguredPattern = '(?is)404.*doesn\S{1,8}t exist'
    try {
        return Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path "/api/ni/settings/backup$Suffix"
    } catch {
        if ($_.Exception.Message -match $notConfiguredPattern) {
            return $null
        }
        $settingsError = $_.Exception.Message
    }

    try {
        return Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path "/api/ni/config/backup$Suffix"
    } catch {
        if ($_.Exception.Message -match $notConfiguredPattern) {
            return $null
        }
        throw [System.InvalidOperationException]::new("/api/ni/settings/backup$Suffix failed ($settingsError); /api/ni/config/backup$Suffix failed ($($_.Exception.Message))")
    }
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksBackupStatus {
    <#
        .SYNOPSIS
        Queries Aria Operations for Networks' '/api/ni/settings/backup/status' endpoint for the
        currently running or last backup job.

        .DESCRIPTION
        The response carries status, backup_file_name, status_updated_timestamp and
        failed_components. The timestamp is documented as an epoch-millisecond string.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .OUTPUTS
        [PSCustomObject] the parsed backup status response, or $null when no backup job exists.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    return Invoke-VcfUpgradePrecheckAriaOpsForNetworksBackupApi -Session $Session -Suffix '/status'
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfig {
    <#
        .SYNOPSIS
        Queries Aria Operations for Networks' '/api/ni/settings/backup' endpoint for the backup
        configuration.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .OUTPUTS
        [PSCustomObject] the parsed BackupRestoreRequest response.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    return Invoke-VcfUpgradePrecheckAriaOpsForNetworksBackupApi -Session $Session
}
function ConvertTo-VcfUpgradePrecheckAriaOpsForNetworksBackupConfigRow {
    <#
        .SYNOPSIS
        Converts a backup configuration into Setting/Value rows for display: the schedule, the
        file server type, and that type's settings.

        .DESCRIPTION
        The settings are read from the property matching the file server type
        (local_file_server, ssh_file_server, ftp_file_server, s3_file_server). Any property whose
        name suggests a secret (password, secret, key, token) is omitted, as is backup_file_name,
        which the API documents as used for restore only.

        .PARAMETER Config
        The response from Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfig. May be $null.

        .OUTPUTS
        [Object[]] of PSCustomObject with Setting and Value. 'Backup Schedule' and
        'File Server Type' are always the first two rows.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Config
    )

    $schedule = $Config.backup_schedule
    $scheduleText = 'Not configured'
    if ($schedule) {
        $scheduleText = 'Disabled'
        if ($schedule.enable) {
            $time = '{0:D2}:{1:D2}' -f [Int]$schedule.hour, [Int]$schedule.minute
            $dayNames = @{ 1 = 'Sunday'; 2 = 'Monday'; 3 = 'Tuesday'; 4 = 'Wednesday'; 5 = 'Thursday'; 6 = 'Friday'; 7 = 'Saturday' }
            $dayText = if ($schedule.schedule_period -eq 'WEEKLY') { " on $($dayNames[[Int]$schedule.day_of_week])" } else { '' }
            $scheduleText = "Enabled: $($schedule.schedule_period)$dayText at $time"
        }
    }

    $serverType = "$($Config.backup_file_server_type)".ToUpperInvariant()
    $rows = [System.Collections.Generic.List[PSObject]]::new()
    $rows.Add([PSCustomObject]@{ Setting = 'Backup Schedule'; Value = $scheduleText })
    $rows.Add([PSCustomObject]@{ Setting = 'File Server Type'; Value = if ($serverType) { $serverType } else { 'Not configured' } })

    if ($serverType) {
        $labels = @{ server_address = 'Server'; port = 'Port'; username = 'Username'; backup_directory = 'Directory'; orgId = 'Organization ID' }
        $server = $Config."$($serverType.ToLowerInvariant())_file_server"
        foreach ($property in @($server.PSObject.Properties)) {
            if ($property.Name -match '(?i)password|secret|key|token|^backup_file_name$' -or $null -eq $property.Value -or "$($property.Value)" -eq '') {
                continue
            }
            $label = if ($labels.ContainsKey($property.Name)) { $labels[$property.Name] } else { $property.Name -replace '_', ' ' }
            $rows.Add([PSCustomObject]@{ Setting = $label; Value = "$($property.Value)" })
        }
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfigRowsSafe {
    <#
        .SYNOPSIS
        Returns the backup configuration as Setting/Value rows, or a single note row when the
        configuration cannot be read.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .OUTPUTS
        [Object[]] of PSCustomObject with Setting and Value.
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    try {
        return @(ConvertTo-VcfUpgradePrecheckAriaOpsForNetworksBackupConfigRow -Config (Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfig -Session $Session))
    } catch {
        return @([PSCustomObject]@{ Setting = 'Backup Configuration'; Value = "Unavailable: $($_.Exception.Message)" })
    }
}
function ConvertTo-VcfUpgradePrecheckAriaOpsForNetworksLicenseV2 {
    <#
        .SYNOPSIS
        Converts a '/api/ni/settings/licensing/' response into the flat shape of
        '/api/ni/settings/licensing/v2'.

        .DESCRIPTION
        Live-verified 2026-10-04 against 6.13.0. The response wraps its fields in 'result':
        'expireDate' (epoch milliseconds, the latest license expiration), 'isGracePeriod',
        'isVCFLicensePresent', 'evaluation', 'numOfValidLicense', 'serviceTag', and a 'licenses'
        array whose items carry productName. The license is reported as expired when
        numOfValidLicense is 0.

        .PARAMETER Response
        The parsed '/api/ni/settings/licensing/' response.

        .OUTPUTS
        [PSCustomObject] with productName, licenseType (VCF_ENABLED, EVALUATION or LICENSED),
        expirationDate, serviceTag, expired and inGracePeriod.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Response
    )

    $result = $Response.result
    $licenseType = 'LICENSED'
    if ($result.isVCFLicensePresent) {
        $licenseType = 'VCF_ENABLED'
    } elseif ($result.evaluation) {
        $licenseType = 'EVALUATION'
    }

    return [PSCustomObject]@{
        productName    = "$(@($result.licenses)[0].productName)"
        licenseType    = $licenseType
        expirationDate = $result.expireDate
        serviceTag     = $result.serviceTag
        expired        = ([Int]$result.numOfValidLicense -eq 0)
        inGracePeriod  = [Bool]$result.isGracePeriod
    }
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksLicense {
    <#
        .SYNOPSIS
        Queries Aria Operations for Networks' '/api/ni/settings/licensing/v2' endpoint for the
        current license, falling back to '/api/ni/settings/licensing/'.

        .DESCRIPTION
        The v2 response carries productName, licenseType (VCF_ENABLED or EVALUATION),
        expirationDate (Unix epoch), expired, inGracePeriod and serviceTag. The license key is
        not part of this response. Release 6.13.0 does not serve v2 (404), so its
        '/api/ni/settings/licensing/' response is read and converted to the v2 shape.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint.

        .OUTPUTS
        [PSCustomObject] the parsed LicensingResponseV2 response.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    try {
        return Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/settings/licensing/v2'
    } catch {
        $v2Error = $_.Exception.Message
    }

    try {
        return ConvertTo-VcfUpgradePrecheckAriaOpsForNetworksLicenseV2 -Response (Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/settings/licensing/')
    } catch {
        throw [System.InvalidOperationException]::new("/api/ni/settings/licensing/v2 failed ($v2Error); /api/ni/settings/licensing/ failed ($($_.Exception.Message))")
    }
}
function ConvertFrom-VcfUpgradePrecheckAriaOpsForNetworksTimestamp {
    <#
        .SYNOPSIS
        Converts an Aria Operations for Networks timestamp value to a local [DateTime].

        .DESCRIPTION
        Accepts an epoch-millisecond number or numeric string, or any date string that
        [DateTimeOffset] can parse. Returns $null when the value is empty or unparseable.

        .PARAMETER Value
        The raw timestamp value from an API response.

        .OUTPUTS
        [DateTime] the local time, or $null.
    #>
    [CmdletBinding()]
    [OutputType([DateTime])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    $text = "$Value".Trim()
    $epochMilliseconds = [Int64]0
    $parsed = [DateTimeOffset]::MinValue
    if ($text -match '^\d{10,}$' -and [Int64]::TryParse($text, [ref]$epochMilliseconds)) {
        return [DateTimeOffset]::FromUnixTimeMilliseconds($epochMilliseconds).LocalDateTime
    }
    if ($text -and [DateTimeOffset]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.LocalDateTime
    }
    return $null
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory {
    <#
        .SYNOPSIS
        Reads the platform and collector inventory for a Networks endpoint.
        .DESCRIPTION
        Requires a complete API response with unique node identifiers. A platform is
        required unless the caller has another source for its identity.
        .PARAMETER AllowMissingPlatform
        Accepts a structurally complete response containing only collectors.
        .PARAMETER InventoryResponse
        Previously read expanded-node API response.
        .PARAMETER Session
        Authenticated Networks REST session.
        .OUTPUTS
        [Object[]] Platform and collector records from the expanded nodes API.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $session
        .NOTES
        The expanded nodes API can omit the platform from its reported inventory.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowMissingPlatform,
        [Parameter()] [AllowNull()] [PSObject]$InventoryResponse,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    if (-not $PSBoundParameters.ContainsKey('InventoryResponse')) {
        $InventoryResponse = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Method GET -Path '/api/ni/infra/expanded-nodes'
    }
    $nodes = $InventoryResponse.results
    $total = $InventoryResponse.total_count
    if ($nodes -isnot [Collections.IList] -or $nodes.Count -eq 0 -or
        ($total -isnot [Int] -and $total -isnot [Long]) -or $total -ne $nodes.Count) {
        throw [System.IO.InvalidDataException]::new('The Networks API did not return a complete cluster inventory.')
    }
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($node in $nodes) {
        if ($node.node_type -notin @('PLATFORM_VM', 'PROXY_VM') -or $node.node_id -isnot [String] -or
            [String]::IsNullOrWhiteSpace($node.node_id) -or -not $seen.Add($node.node_id)) {
            throw [System.IO.InvalidDataException]::new('The Networks inventory contains an unrecognized role or a missing or duplicate node identifier.')
        }
    }
    if (-not $AllowMissingPlatform -and 'PLATFORM_VM' -notin $nodes.node_type) {
        throw [System.IO.InvalidDataException]::new('The Networks inventory did not include a platform node.')
    }
    return $nodes
}
function Get-VcfUpgradePrecheckNetworksManagementEvidence {
    <#
        .SYNOPSIS
        Reads node service status, node inventory, and optional upgrade activity from the management API.
        .DESCRIPTION
        Uses a short-lived local UI session for the read-only management endpoint.
        .PARAMETER Credential
        Configured local Networks administrator credential.
        .PARAMETER IncludeInventory
        Retrieves the management inventory when the public API omits the platform.
        .PARAMETER IncludeUpgradeStatus
        Reads the current upgrade status without starting a workflow.
        .PARAMETER InventoryOnly
        Reads node inventory without requesting service status.
        .PARAMETER Session
        REST session carrying the appliance address and its TLS policy.
        .OUTPUTS
        [PSCustomObject] Service status map, optional inventory and upgrade status, and inventory error.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksManagementEvidence -Credential $credential -Session $session
        .NOTES
        The legacy management endpoint uses a session cookie instead of the public API token.
    #>

    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'The appliance UI requires a password in the HTTPS login payload.')]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [Switch]$IncludeInventory,
        [Parameter()] [Switch]$IncludeUpgradeStatus,
        [Parameter(Mandatory = $false)] [Switch]$InventoryOnly,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $origin = [UriBuilder]::new('https', $Session.Fqdn, $Session.Port).Uri
    $requests = @{
        WebSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        SkipCertificateCheck = $Session.AllowInsecureTls
        MaximumRedirection = 0
        TimeoutSec = 20
        ErrorAction = 'Stop'
    }
    $body = @{
        username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password
        domain = 'localdomain'; authenticationDomains = @{ '0' = 'localdomain' }; nDomains = 1; currentDomain = 0
    }
    try {
        $login = Invoke-RestMethod @requests -Uri ([Uri]::new($origin, '/api/auth/login')) -Method Post -ContentType 'application/json' -Body (ConvertTo-Json -InputObject $body -Compress)
        if ($login.csrfToken -isnot [String] -or [String]::IsNullOrWhiteSpace($login.csrfToken)) {
            throw [System.IO.InvalidDataException]::new('The appliance returned no session token.')
        }
    } catch {
        throw [System.InvalidOperationException]::new('Could not sign in to the Networks management API with the configured credential.')
    } finally {
        $body.Clear()
    }

    $headers = @{ 'x-vrni-csrf-token' = $login.csrfToken }
    try {
        $evidence = [PSCustomObject]@{ StatusMap = $null; Inventory = $null; InventoryError = $null }
        if (-not $InventoryOnly) {
            $report = Invoke-RestMethod @requests -Uri ([Uri]::new($origin, '/api/management/node-status')) -Method Get -Headers $headers
            if ($report.status -isnot [Bool] -or -not $report.status -or
                ($report.data -isnot [PSCustomObject] -and $report.data -isnot [Collections.IDictionary])) {
                throw [System.IO.InvalidDataException]::new('The Networks management API did not return a successful node status report.')
            }
            $evidence.StatusMap = $report.data
        }
        if ($IncludeInventory -or $InventoryOnly) {
            try {
                $evidence.Inventory = Invoke-RestMethod @requests -Uri ([Uri]::new($origin, '/api/management/nodes')) -Method Get -Headers $headers
            } catch {
                $evidence.InventoryError = 'Could not read the platform inventory from the Networks management API.'
            }
        }
        if ($IncludeUpgradeStatus) {
            $upgrade = $null
            try {
                $upgrade = Invoke-RestMethod @requests -Uri ([Uri]::new($origin, '/api/management/upgrade/status')) -Method Get -Headers $headers
            } catch {
                Write-LogMessage -Type DEBUG -FileOnly -Message "Could not read Networks upgrade status at $($Session.Fqdn)."
            }
            $evidence | Add-Member -NotePropertyName UpgradeStatus -NotePropertyValue $upgrade
        }
        return $evidence
    } finally {
        try {
            $null = Invoke-RestMethod @requests -Uri ([Uri]::new($origin, '/api/auth/logout')) -Method Get -Headers $headers
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not close the temporary Networks management session for $($Session.Fqdn)."
        }
    }
}
function ConvertTo-VcfUpgradePrecheckNetworksManagementInventory {
    <#
        .SYNOPSIS
        Normalizes and verifies the management inventory for Networks checks.
        .DESCRIPTION
        Requires platform records and verifies that the management inventory covers
        the collectors reported by the public API. Uses management builds for all nodes
        so the comparison uses the same version format.
        .PARAMETER PublicCollectors
        Collector records from the validated public inventory.
        .PARAMETER Response
        JSON array returned by the management inventory API.
        .OUTPUTS
        [Object[]] Platform and collector nodes with health and software builds.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckNetworksManagementInventory -Response $response -PublicCollectors $collectors
        .NOTES
        Management inventory supplies the build number separately from the release name.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$PublicCollectors,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object]$Response
    )

    if ($Response -isnot [Collections.IList] -or $Response.Count -eq 0) {
        throw [System.IO.InvalidDataException]::new('The Networks management API did not return a node inventory array.')
    }
    $rolesById = [Collections.Generic.Dictionary[String, String]]::new([StringComparer]::OrdinalIgnoreCase)
    $nodes = @(
        foreach ($node in $Response) {
            if ($node.nodeType -notin @('PLATFORM_VM', 'PROXY_VM') -or $node.nodeId -isnot [String] -or
                [String]::IsNullOrWhiteSpace($node.nodeId) -or -not $rolesById.TryAdd($node.nodeId, $node.nodeType)) {
                throw [System.IO.InvalidDataException]::new('The Networks management inventory contains an unrecognized role or a missing or duplicate node identifier.')
            }
            $version = ''
            $productRelease = ''
            $release = [String]$node.version.name
            $build = [String]$node.version.number
            if ($release -match '^\d+\.\d+\.\d+(?:\.\d+)?(?:[-.]\d+)?$' -and $build -match '^\d+$') {
                $productRelease = $release -replace "^((?:6\.\d+|\d+\.\d+\.\d+)\.\d+)[.-]$build$", '$1'
                $version = $release
                if (-not $release.EndsWith(".$build", [StringComparison]::Ordinal) -and
                    -not $release.EndsWith("-$build", [StringComparison]::Ordinal)) {
                    $version = "$release.$build"
                }
            }
            [PSCustomObject]@{
                node_id   = $node.nodeId
                node_type = $node.nodeType
                name      = $node.name
                version   = $version
                release   = $productRelease
                health    = @{ health_status = $node.healthStatus }
            }
        }
    )
    if ('PLATFORM_VM' -notin $nodes.node_type) {
        throw [System.IO.InvalidDataException]::new('Neither Networks inventory API reported a platform node.')
    }
    foreach ($collector in $PublicCollectors) {
        if ($rolesById[$collector.node_id] -ne 'PROXY_VM') {
            throw [System.IO.InvalidDataException]::new("The Networks management inventory did not confirm public API collector '$($collector.node_id)'.")
        }
    }
    return $nodes
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksClusterRelease {
    <#
        .SYNOPSIS
        Reads the installed product release for the entire Networks cluster.
        .DESCRIPTION
        Requires consistent platform and collector product versions. Reads management inventory
        when the public inventory omits the platform. Matches the release without the build suffix.
        .PARAMETER Credential
        Configured local Networks administrator credential for the management inventory fallback.
        .PARAMETER Session
        Authenticated source Networks REST session.
        .OUTPUTS
        [String] The installed product release.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaOpsForNetworksClusterRelease -Session $session -Credential $credential
        .NOTES
        The information API reports its API version, which can omit appliance patch evidence.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $Session -AllowMissingPlatform)
    $usedManagementInventory = 'PLATFORM_VM' -notin $nodes.node_type
    if ($usedManagementInventory) {
        if (-not $Credential) {
            throw [System.InvalidOperationException]::new('The public Networks inventory omitted the platform. A Networks administrator credential is required to read the management inventory.')
        }
        $evidence = Get-VcfUpgradePrecheckNetworksManagementEvidence -Credential $Credential -Session $Session -InventoryOnly
        if ($evidence.InventoryError) {
            throw [System.InvalidOperationException]::new($evidence.InventoryError)
        }
        $nodes = @(ConvertTo-VcfUpgradePrecheckNetworksManagementInventory -Response $evidence.Inventory -PublicCollectors $nodes)
    }

    foreach ($node in $nodes) {
        if ([String]::IsNullOrWhiteSpace($node.version)) {
            throw [System.IO.InvalidDataException]::new("The Networks inventory is missing the installed version for node $($node.node_id).")
        }
    }
    $versions = @($nodes.version | Sort-Object -Unique)
    $releases = $versions
    if ($usedManagementInventory) {
        $releases = @($nodes.release | Sort-Object -Unique)
    }
    if ($versions.Count -ne 1 -or $releases.Count -ne 1 -or $releases[0] -isnot [String] -or $releases[0] -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') {
        throw [System.IO.InvalidDataException]::new('The Networks cluster reported mixed or unrecognized appliance versions.')
    }
    return $releases[0] -replace '^(6\.\d+\.\d+)\.\d+$', '$1'
}
#endregion AriaOpsForNetworksHelpers
