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
#region VidmHelpers
#
# VMware Identity Manager (vIDM) (VMware Identity Manager / Workspace ONE Access, on-premises) is reached over two
# ports, and the connector verifies both. Port 443 serves the tenant REST API: POST
# /SAAS/API/1.0/REST/auth/system/login with username/password/issueToken returns a sessionToken that is
# sent back as "Authorization: HZN <token>" (used for the SCIM PasswordStates lookup). Port 8443 serves
# the configurator's appliance diagnostics under /cfg/API/1.0/REST/diagnostic/systemmetrics. Spring
# Security marks that path security="none", so it takes no token, but the per-metric endpoint reads the
# Accept-Language header and rejects a missing or HTTP-style value, so every call sends the
# Java-style value en_US.
#
# The diagnostics endpoint answers for whichever node the load balancer routes to, so the REST checks
# evaluate the FQDN as a whole rather than each node.
#
# vIDM is not known to SDDC Manager, so Get-VcfUpgradePrecheckEnvironmentVidmEndpoint resolves the user-declared
# Integrations list on an environment (Private/Environments.ps1) as the only source of FQDN/credential.

function Invoke-VcfUpgradePrecheckVidmApi {
    <#
        .SYNOPSIS
        Calls a vIDM tenant REST API path on port 443 with the HZN session token.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Path
        The API path, e.g. '/SAAS/jersey/manager/api/scim/PasswordStates'.

        .PARAMETER Query
        Optional query string without the leading '?'.

        .OUTPUTS
        The parsed JSON response.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter(Mandatory = $false)] [String]$Query = ''
    )

    $uri = "https://$($Session.Fqdn):$($Session.Port)$Path"
    if ($Query) {
        $uri = "${uri}?$Query"
    }
    $parameters = @{
        Uri                  = $uri
        Method               = 'GET'
        Headers              = @{ Authorization = "HZN $($Session.Token)"; Accept = 'application/json' }
        SkipCertificateCheck = $Session.AllowInsecureTls
        ErrorAction          = 'Stop'
    }

    try {
        return Invoke-RestMethod @parameters
    } catch {
        $friendly = ConvertTo-VcfUpgradePrecheckFriendlyVidmError -Fqdn $Session.Fqdn -ErrorMessage $_.Exception.Message
        if ($_.ErrorDetails.Message) {
            $friendly = "$friendly Appliance response: $($_.ErrorDetails.Message)"
        }
        throw [System.InvalidOperationException]::new($friendly)
    }
}
function Invoke-VcfUpgradePrecheckVidmDiagnosticApi {
    <#
        .SYNOPSIS
        Reads one appliance diagnostic metric from the vIDM configurator on port 8443.

        .DESCRIPTION
        GETs /cfg/API/1.0/REST/diagnostic/systemmetrics/<Metric>. The endpoint takes no token. Every
        call sends 'Accept-Language: en_US' because the controller feeds the header to commons-lang
        LocaleUtils.toLocale, which rejects a missing header ('locale must be non-null') and the
        HTTP-style 'en-US' ('Invalid locale format'). Adds ignoreCache=true so the check sees live data
        instead of the appliance's cached result.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Metric
        Metric name such as 'httpsportcheck'. Omit to list the available metrics.

        .OUTPUTS
        The parsed JSON response.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [String]$Metric = ''
    )

    $uri = "https://$($Session.Fqdn):$($Session.DiagnosticsPort)/cfg/API/1.0/REST/diagnostic/systemmetrics"
    if ($Metric) {
        $uri = "$uri/${Metric}?ignoreCache=true"
    }
    $parameters = @{
        Uri                  = $uri
        Method               = 'GET'
        Headers              = @{ Accept = 'application/json'; 'Accept-Language' = 'en_US' }
        SkipCertificateCheck = $Session.AllowInsecureTls
        ErrorAction          = 'Stop'
    }

    try {
        return Invoke-RestMethod @parameters
    } catch {
        $friendly = ConvertTo-VcfUpgradePrecheckFriendlyVidmError -Fqdn $Session.Fqdn -ErrorMessage $_.Exception.Message
        if ($_.ErrorDetails.Message) {
            $friendly = "$friendly Appliance response: $($_.ErrorDetails.Message)"
        }
        throw [System.InvalidOperationException]::new($friendly)
    }
}
function ConvertFrom-VcfUpgradePrecheckVidmDiagnosticDate {
    <#
        .SYNOPSIS
        Parses a date string from a vIDM diagnostics data point.

        .DESCRIPTION
        The controller translates timestamps into 'MMM d, yyyy h:mm:ss tt' (for example
        'Oct 13, 2028 2:20:16 PM') in the appliance's local time zone, with no zone in the string.
        Callers compare at day granularity, so the zone offset is ignored.

        .PARAMETER Value
        The data point value.

        .OUTPUTS
        [Nullable[DateTime]] the parsed date, or $null when the value is empty or does not parse.
    #>

    [CmdletBinding()]
    [OutputType([DateTime], [Nullable[DateTime]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$Value
    )

    $parsed = [DateTime]::MinValue
    if ([DateTime]::TryParseExact($Value, 'MMM d, yyyy h:mm:ss tt', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        return $parsed
    }
    return $null
}
function Get-VcfUpgradePrecheckEnvironmentVidmEndpoint {
    <#
        .SYNOPSIS
        Resolves the user-declared VMware Identity Manager (vIDM) endpoints attached to an environment
        (Private/Environments.ps1's Integrations field).

        .DESCRIPTION
        Filters $Environment.Integrations to entries with Type -eq 'Vidm' and flattens their Endpoints
        into one object per endpoint, applying the integration's SharedCredentials setting to resolve the
        Username. Never resolves a password - see Connect-VcfUpgradePrecheckVidmEndpoint. Logs a warning when an
        endpoint lists a VM count other than 1 or 3, the supported cluster sizes.

        When the integration has EnableGuestOsChecks set, also resolves VCenterFqdn/VCenterUsername for
        the vCenter that hosts this endpoint - the integration-level AriaVCenterFqdn/AriaVCenterUsername
        when AriaVCenterSharedAcrossEndpoints is set, else the endpoint's own values. Both are left
        $null when guestOS checks are not enabled.

        .PARAMETER Environment
        An environment object as returned by Get-VcfUpgradePrecheckEnvironment.

        .OUTPUTS
        [Object[]] of PSCustomObject with Name, Fqdn, Username, VCenterFqdn, VCenterUsername and VmNames.
        Empty array if the environment has no Vidm integration.

        .EXAMPLE
        Get-VcfUpgradePrecheckEnvironmentVidmEndpoint -Environment $environment
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Environment
    )

    $results = [System.Collections.Generic.List[PSObject]]::new()
    $integrations = @($Environment.Integrations) | Where-Object { $_ -and $_.Type -eq 'Vidm' }

    foreach ($integration in $integrations) {
        foreach ($endpoint in @($integration.Endpoints)) {
            if (-not $endpoint) {
                continue
            }
            $username = if ($integration.SharedCredentials) { $integration.Username } else { $endpoint.Username }
            $vCenterFqdn = $null
            $vCenterUsername = $null
            if ($integration.EnableGuestOsChecks) {
                $vCenterFqdn = if ($integration.AriaVCenterSharedAcrossEndpoints) { $integration.AriaVCenterFqdn } else { $endpoint.VCenterFqdn }
                $vCenterUsername = if ($integration.AriaVCenterSharedAcrossEndpoints) { $integration.AriaVCenterUsername } else { $endpoint.VCenterUsername }
                if ([String]::IsNullOrWhiteSpace($vCenterFqdn)) {
                    Write-LogMessage -Type WARNING -Message "GuestOS checks are enabled for vIDM endpoint '$($endpoint.Name)' but no VCenterFqdn is configured; skipping guestOS checks for this endpoint."
                }
            }
            $vmNames = @(Get-VcfUpgradePrecheckAriaEndpointVmName -Endpoint $endpoint -IntegrationType $integration.Type)
            if ($vmNames.Count -ne 1 -and $vmNames.Count -ne 3) {
                Write-LogMessage -Type WARNING -Message "vIDM endpoint '$($endpoint.Name)' lists $($vmNames.Count) VM name(s); a vIDM deployment has 1 or 3 nodes."
            }
            $results.Add([PSCustomObject]@{
                PSTypeName      = 'VcfUpgradePrecheck.VidmEndpoint'
                Name            = $endpoint.Name
                Fqdn            = $endpoint.Fqdn
                Username        = $username
                VCenterFqdn     = $vCenterFqdn
                VCenterUsername = $vCenterUsername
                VmNames         = $vmNames
            })
        }
    }

    return $results.ToArray()
}
function Connect-VcfUpgradePrecheckVidmEndpoint {
    <#
        .SYNOPSIS
        Verifies both vIDM ports and acquires a session token for a user-declared vIDM endpoint.

        .DESCRIPTION
        Runs a TCP reachability pre-flight against <Fqdn>:443 and <Fqdn>:8443, then POSTs
        '/SAAS/API/1.0/REST/auth/system/login' for the System Domain. Either port being unreachable
        fails the endpoint. The session is cached on $Context.VidmEndpointConnections (keyed by Fqdn) and
        reused while its assumed lifetime remains; failures are cached on
        $Context.UnreachableVidmEndpoints so repeat callers fail fast. The session lifetime is not
        documented in the repo, so the cached session is trusted for 20 minutes.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Fqdn
        The endpoint's FQDN, as entered by the user.

        .PARAMETER Credential
        The credential to connect with. The caller resolves the password.

        .PARAMETER Port
        The tenant API port. Defaults to 443.

        .PARAMETER DiagnosticsPort
        The configurator diagnostics port. Defaults to 8443.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each TCP reachability pre-flight check. Defaults to 15 seconds.

        .OUTPUTS
        [PSCustomObject] with Fqdn/Port/DiagnosticsPort/Token/AllowInsecureTls/ExpiresAt properties.

        .EXAMPLE
        Connect-VcfUpgradePrecheckVidmEndpoint -Context $Context -Fqdn 'idm.example.com' -Credential $credential
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [Int]$Port = 443,
        [Parameter(Mandatory = $false)] [Int]$DiagnosticsPort = 8443,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15
    )

    if (-not $Context.VidmEndpointConnections) {
        $Context.VidmEndpointConnections = @{}
    }
    if (-not $Context.UnreachableVidmEndpoints) {
        $Context.UnreachableVidmEndpoints = @{}
    }

    if ($Context.UnreachableVidmEndpoints.ContainsKey($Fqdn)) {
        throw [System.InvalidOperationException]::new($Context.UnreachableVidmEndpoints[$Fqdn])
    }
    $cached = $Context.VidmEndpointConnections[$Fqdn]
    if ($cached -and $cached.ExpiresAt -gt (Get-Date).AddSeconds(60)) {
        return $cached
    }

    foreach ($checkPort in @($Port, $DiagnosticsPort)) {
        if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Fqdn -Port $checkPort -TimeoutSeconds $ConnectivityTimeoutSeconds)) {
            $reason = "Could not reach VMware Identity Manager (vIDM) `"$Fqdn`" on port $checkPort within ${ConnectivityTimeoutSeconds}s. vIDM checks need port $Port (tenant API) and port $DiagnosticsPort (appliance diagnostics). Confirm that your VPN, firewall, and load balancer allow both ports and that the FQDN resolves to the right address, then retry."
            $Context.UnreachableVidmEndpoints[$Fqdn] = $reason
            throw [System.InvalidOperationException]::new($reason)
        }
    }

    $parameters = @{
        Uri                  = "https://${Fqdn}:${Port}/SAAS/API/1.0/REST/auth/system/login"
        Method               = 'POST'
        Body                 = @{ username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password; issueToken = $true } | ConvertTo-Json
        ContentType          = 'application/json'
        Headers              = @{ Accept = 'application/json' }
        SkipCertificateCheck = [Bool]$Context.AllowInsecureTls
        ErrorAction          = 'Stop'
    }

    Write-LogMessage -Type INFO -NoNewline -Message "Connecting to VMware Identity Manager (vIDM) `"$Fqdn`"…"
    try {
        $response = Invoke-RestMethod @parameters
        Write-LogMessage -Type INFO -Continuation -Message 'connected.'
    } catch {
        Write-LogMessage -Type WARNING -Message "Failed to connect to VMware Identity Manager (vIDM) `"$Fqdn`"."
        $reason = ConvertTo-VcfUpgradePrecheckFriendlyVidmError -Fqdn $Fqdn -ErrorMessage $_.Exception.Message
        $Context.UnreachableVidmEndpoints[$Fqdn] = $reason
        throw [System.InvalidOperationException]::new($reason)
    }
    if ([String]::IsNullOrWhiteSpace($response.sessionToken)) {
        $reason = "VMware Identity Manager (vIDM) `"$Fqdn`" accepted the login but returned no session token."
        $Context.UnreachableVidmEndpoints[$Fqdn] = $reason
        throw [System.InvalidOperationException]::new($reason)
    }

    $session = [PSCustomObject]@{
        PSTypeName       = 'VcfUpgradePrecheck.VidmSession'
        Fqdn             = $Fqdn
        Port             = $Port
        DiagnosticsPort  = $DiagnosticsPort
        Token            = $response.sessionToken
        AllowInsecureTls = [Bool]$Context.AllowInsecureTls
        ExpiresAt        = (Get-Date).AddMinutes(20)
    }
    $Context.VidmEndpointConnections[$Fqdn] = $session
    return $session
}
function Get-VcfUpgradePrecheckVidmVersion {
    <#
        .SYNOPSIS
        Reads the installed vIDM version from the appliance's system info endpoint.

        .DESCRIPTION
        Live-verified 2026-10-29 against xint-idm01.rainpole.io: GET /SAAS/API/1.0/REST/system/info returns
        {"buildVersion": "3.3.7.0 Build 21173100", "serverTime": "...", "readOnly": false}.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .OUTPUTS
        [String] the reported build version, e.g. '3.3.7.0 Build 21173100'.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmVersion -Session $session
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    return (Invoke-VcfUpgradePrecheckVidmApi -Session $Session -Path '/SAAS/API/1.0/REST/system/info').buildVersion
}
function ConvertTo-VcfUpgradePrecheckFriendlyVidmError {
    <#
        .SYNOPSIS
        Translates a raw vIDM API connection exception into a user-facing message.

        .DESCRIPTION
        Mirrors ConvertTo-VcfUpgradePrecheckFriendlyAriaOpsForNetworksError's translation table (TLS trust, SSL
        handshake, connection refused, DNS resolution, timeout, rejected credentials) so all
        hand-rolled-REST connectors give consistent, actionable messages.

        .PARAMETER Fqdn
        The vIDM FQDN the failed request was made to.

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

    $tlsMessage = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'VMware Identity Manager (vIDM)' -Fqdn $Fqdn -ErrorMessage $ErrorMessage
    if ($tlsMessage) {
        return $tlsMessage
    }
    if ($ErrorMessage -match '(?i)SSL connection could not be established|handshake') {
        return "Could not establish an SSL connection to VMware Identity Manager (vIDM) `"$Fqdn`". Verify the appliance is powered on, reachable on its API ports, and that VPN/firewall rules allow the connection."
    }
    if ($ErrorMessage -match '(?i)actively refused|connection refused') {
        return "VMware Identity Manager (vIDM) `"$Fqdn`" refused the connection. Verify the appliance is powered on and its service is running."
    }
    if ($ErrorMessage -match '(?i)No such host is known|could not be resolved|name or service not known') {
        return "Could not resolve the FQDN `"$Fqdn`" of VMware Identity Manager (vIDM). Verify DNS resolution."
    }
    if ($ErrorMessage -match '(?i)timed out|timeout') {
        return "Connection to VMware Identity Manager (vIDM) `"$Fqdn`" timed out. Verify network connectivity, VPN, and firewall rules."
    }
    if ($ErrorMessage -match '(?i)Unauthorized|401|Forbidden|403|Invalid credentials') {
        return "VMware Identity Manager (vIDM) `"$Fqdn`" rejected the supplied credentials. Use a local System Domain account such as admin. The configadmin account, tenant users, and directory users cannot sign in to this API, and repeated failures can lock the account."
    }
    return $ErrorMessage
}
function Resolve-VcfUpgradePrecheckVidmEndpointCredential {
    <#
        .SYNOPSIS
        Resolves and caches a [PSCredential] per vIDM endpoint's Username.

        .DESCRIPTION
        For each endpoint returned by Get-VcfUpgradePrecheckEnvironmentVidmEndpoint, uses a matching entry (by
        Fqdn) in PreSuppliedCredentials when present, otherwise prompts once via
        Read-Host -AsSecureString. Results are cached on $Context.VidmEndpointCredentials, keyed by Fqdn.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Endpoints
        Endpoint objects as returned by Get-VcfUpgradePrecheckEnvironmentVidmEndpoint.

        .PARAMETER PreSuppliedCredentials
        Optional array of PSCustomObject/Hashtable with Fqdn/Username/Password (SecureString). Endpoints
        not matched here fall back to an interactive prompt.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckVidmEndpointCredential -Context $Context -Endpoints $endpoints -PreSuppliedCredentials $credentials
    #>

    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PreSuppliedCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Object[]]$Endpoints,
        [Parameter(Mandatory = $false)] [Object[]]$PreSuppliedCredentials = @()
    )

    foreach ($endpoint in @($Endpoints)) {
        if (-not $endpoint -or $Context.VidmEndpointCredentials.ContainsKey($endpoint.Fqdn)) {
            continue
        }

        $preSupplied = @($PreSuppliedCredentials) | Where-Object { $_ -and $_.Fqdn -eq $endpoint.Fqdn } | Select-Object -First 1
        if ($preSupplied) {
            $Context.VidmEndpointCredentials[$endpoint.Fqdn] = [PSCredential]::new($endpoint.Username, $preSupplied.Password)
            continue
        }

        $securePassword = Read-Host -Prompt "Enter the password for $($endpoint.Username)@$($endpoint.Fqdn) (VMware Identity Manager (vIDM) - $($endpoint.Name))" -AsSecureString
        if ($securePassword.Length -eq 0) {
            throw [System.InvalidOperationException]::new("Password for VMware Identity Manager (vIDM) endpoint `"$($endpoint.Fqdn)`" must not be empty.")
        }
        $Context.VidmEndpointCredentials[$endpoint.Fqdn] = [PSCredential]::new($endpoint.Username, $securePassword)
    }
}
function Get-VcfUpgradePrecheckVidmTarget {
    <#
        .SYNOPSIS
        Resolves every VMware Identity Manager (vIDM) instance a check should evaluate from the endpoints
        declared on the current environment.

        .DESCRIPTION
        Connects to each target unless SkipConnectionForGuestOs is set for a guest operations endpoint.
        A connection failure for one target never blocks evaluation of the others; it is surfaced on
        that target's ConnectError instead of throwing. Mirrors Get-VcfUpgradePrecheckAriaOpsForNetworksTarget.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. $Context.VidmEndpoints and $Context.VidmEndpointCredentials must
        already be populated.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each target's TCP reachability pre-flight checks. Defaults to 15 seconds.

        .PARAMETER EndpointId
        Optional lowercase FQDN of the sole endpoint for a partner package test.

        .PARAMETER SkipConnectionForGuestOs
        Leaves the appliance session empty for endpoints with a configured guest operations vCenter.

        .OUTPUTS
        [Object[]] of PSCustomObject with Name, Fqdn, Session, ConnectError. Empty array if the
        environment has no vIDM integration declared - callers must treat that as Skipped.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmTarget -Context $Context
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

    foreach ($endpoint in @($Context.VidmEndpoints) | Where-Object { $_ -and (-not $EndpointId -or $_.Fqdn.ToLowerInvariant() -ceq $EndpointId) }) {
        if ($SkipConnectionForGuestOs -and -not [String]::IsNullOrWhiteSpace([String]$endpoint.VCenterFqdn)) {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = $null })
            continue
        }
        $credential = $Context.VidmEndpointCredentials[$endpoint.Fqdn]
        if (-not $credential) {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = "No password was supplied for VMware Identity Manager (vIDM) endpoint `"$($endpoint.Fqdn)`"." })
            continue
        }
        try {
            $session = Connect-VcfUpgradePrecheckVidmEndpoint -Context $Context -Fqdn $endpoint.Fqdn -Credential $credential -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $session; ConnectError = $null })
        } catch {
            $targets.Add([PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; Session = $null; ConnectError = $_.Exception.Message })
        }
    }

    return $targets.ToArray()
}
function Get-VcfUpgradePrecheckVidmExpiryVerdict {
    <#
        .SYNOPSIS
        Classifies a vIDM expiry date as Pass, Warning, or Fail.

        .DESCRIPTION
        Passwords use the same rule as the other Aria password checks: Fail once expired, Warning
        inside the warning window, Pass otherwise. Certificates use the shared certificate rule:
        Fail at 30 whole days or fewer, Warning inside the warning window, Pass otherwise.

        .PARAMETER ExpiryDate
        The expiry date in the same time basis as Now.

        .PARAMETER Kind
        Password or Certificate.

        .PARAMETER Subject
        Text naming what expires, used at the start of Detail, e.g. 'Password of "configadmin"'.

        .PARAMETER WarningThresholdDays
        Days before expiry at which a Warning is raised.

        .PARAMETER Now
        The current time. Defaults to the local time.

        .OUTPUTS
        [PSCustomObject] with Status, Detail, ExpirationDate, and DaysRemaining properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmExpiryVerdict -ExpiryDate (Get-Date).AddDays(10) -Kind Password -Subject 'Password of "configadmin"' -WarningThresholdDays 30
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$ExpiryDate,
        [Parameter(Mandatory = $true)] [ValidateSet('Password', 'Certificate')] [String]$Kind,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Subject,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays,
        [Parameter(Mandatory = $false)] [DateTime]$Now = (Get-Date)
    )

    $expiryText = $ExpiryDate.ToString('yyyy-MM-dd')
    if ($Kind -eq 'Password') {
        $daysRemaining = [Math]::Ceiling(($ExpiryDate - $Now).TotalDays)
        $failed = $daysRemaining -lt 0
    } else {
        $daysRemaining = [Math]::Floor(($ExpiryDate - $Now).TotalDays)
        $failed = $daysRemaining -le 30
    }

    if ($failed -and $daysRemaining -lt 0) {
        $status = 'Fail'
        $detail = "$Subject expired on $expiryText."
    } elseif ($failed) {
        $status = 'Fail'
        $detail = "$Subject expires on $expiryText ($daysRemaining day(s) remaining), which is 30 days or fewer."
    } elseif ($daysRemaining -lt $WarningThresholdDays) {
        $status = 'Warning'
        $detail = "$Subject expires on $expiryText ($daysRemaining day(s) remaining)."
    } else {
        $status = 'Pass'
        $detail = "$Subject expires on $expiryText ($daysRemaining day(s) remaining), more than $WarningThresholdDays days away."
    }

    return [PSCustomObject]@{
        Status         = $status
        Detail         = $detail
        ExpirationDate = $expiryText
        DaysRemaining  = [Math]::Max(0, $daysRemaining)
    }
}
function Get-VcfUpgradePrecheckVidmPasswordState {
    <#
        .SYNOPSIS
        Reads the SCIM password state of one vIDM user.

        .DESCRIPTION
        Looks the user up by userName, then reads its PasswordState. The locked and expires values
        sit under the urn:scim:schemas:extension:workspace:1.0 extension. A missing expires value,
        or a 404 reporting that the user has no password state, means the password has no expiry.
        An expires value that is not an epoch-millisecond timestamp between 2000 and 2100 throws
        instead of passing silently.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER UserName
        The vIDM userName to look up.

        .OUTPUTS
        [PSCustomObject] with Found, UserName, Display, Active, Locked, and ExpiresAt (local
        [Nullable[DateTime]]) properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmPasswordState -Session $session -UserName 'configadmin'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$UserName
    )

    $scimBase = '/SAAS/jersey/manager/api/scim/Users'
    $escapedName = $UserName.Replace('\', '\\').Replace('"', '\"')
    $filter = [Uri]::EscapeDataString("userName eq `"$escapedName`"")
    $users = @((Invoke-VcfUpgradePrecheckVidmApi -Session $Session -Path $scimBase -Query "filter=$filter").Resources)
    if ($users.Count -eq 0 -or -not $users[0]) {
        return [PSCustomObject]@{ Found = $false; UserName = $UserName; Display = $null; Active = $null; Locked = $null; ExpiresAt = $null }
    }

    $user = $users[0]
    try {
        $state = Invoke-VcfUpgradePrecheckVidmApi -Session $Session -Path "$scimBase/$([Uri]::EscapeDataString([String]$user.id))/PasswordState"
    } catch {
        if ($_.Exception.Message -notmatch 'There is no password state for user') { throw }
        $state = $null
    }
    $extension = $state.'urn:scim:schemas:extension:workspace:1.0'
    $locked = if ($extension -and $null -ne $extension.locked) { [Bool]$extension.locked } else { [Bool]$state.locked }
    $expiresRaw = if ($extension -and $null -ne $extension.expires) { $extension.expires } else { $state.expires }
    $epoch = [Int64]0
    $expiresAt = $null
    if (-not [String]::IsNullOrWhiteSpace("$expiresRaw")) {
        $minimumEpoch = 946684800000
        $maximumEpoch = 4102444800000
        if (-not [Int64]::TryParse("$expiresRaw", [ref]$epoch) -or $epoch -lt $minimumEpoch -or $epoch -gt $maximumEpoch) {
            throw [System.InvalidOperationException]::new("vIDM returned the password expiry value `"$expiresRaw`" for user `"$UserName`", which is not an epoch-millisecond timestamp between 2000 and 2100. The expiry format may have changed, so the check cannot judge this password.")
        }
        $expiresAt = [DateTimeOffset]::FromUnixTimeMilliseconds($epoch).LocalDateTime
    }

    return [PSCustomObject]@{
        Found     = $true
        UserName  = $UserName
        Display   = $user.displayName
        Active    = if ($null -eq $user.active) { $true } else { [Bool]$user.active }
        Locked    = $locked
        ExpiresAt = $expiresAt
    }
}
function Get-VcfUpgradePrecheckVidmDiagnosticDataPoint {
    <#
        .SYNOPSIS
        Flattens the data points of a diagnostic result, including nested results.

        .PARAMETER Result
        The object returned by Invoke-VcfUpgradePrecheckVidmDiagnosticApi for one metric.

        .OUTPUTS
        [Object[]] The data point objects with label and value properties, in document order.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmDiagnosticDataPoint -Result $result
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Result
    )

    $points = [System.Collections.Generic.List[PSObject]]::new()
    if ($Result) {
        foreach ($point in @($Result.dataPoints)) {
            if ($point) { $points.Add($point) }
        }
        foreach ($nested in @($Result.diagnosticResults)) {
            foreach ($point in @(Get-VcfUpgradePrecheckVidmDiagnosticDataPoint -Result $nested)) {
                if ($point) { $points.Add($point) }
            }
        }
    }
    return $points.ToArray()
}
function Get-VcfUpgradePrecheckVidmWorstStatus {
    <#
        .SYNOPSIS
        Returns the most severe status in a list: Fail, then Warning, then Pass.

        .PARAMETER Status
        The statuses to fold.

        .OUTPUTS
        [String] Fail, Warning, or Pass.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmWorstStatus -Status @('Pass', 'Warning')
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Status
    )

    if ($Status -contains 'Fail') { return 'Fail' }
    if ($Status -contains 'Warning') { return 'Warning' }
    return 'Pass'
}
function Invoke-VcfUpgradePrecheckVidmRestCheck {
    <#
        .SYNOPSIS
        Runs one REST-based vIDM check against every declared endpoint.

        .DESCRIPTION
        Returns a Skipped result when no vIDM endpoint is declared. For each target, reports Fail when
        the connection failed, otherwise calls the evaluator and wraps its outcome in a VcfUpgradePrecheck.Result.
        An evaluator exception reports Fail with the exception message.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER CheckId
        The catalog check ID.

        .PARAMETER DisplayName
        Optional friendly display name for the result.

        .PARAMETER Evaluator
        Name of a function called with -Session and -Endpoint plus EvaluatorParameters. It returns an
        object with Status, Detail, Rows, and an optional Remediation.

        .PARAMETER EvaluatorParameters
        Extra parameters splatted to the evaluator.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per endpoint, or one Skipped result.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckVidmRestCheck -Context $Context -CheckId 'vidm_dns' -Evaluator 'Get-VcfUpgradePrecheckVidmDnsEvaluation'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Evaluator,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [Hashtable]$EvaluatorParameters = @{}
    )

    $startedAt = Get-Date
    $component = 'VMware Identity Manager (vIDM)'
    $targets = @(Get-VcfUpgradePrecheckVidmTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail -TargetComponent $target.Fqdn `
                -Exception $target.ConnectError -StartedAt $startedAt -CompletedAt (Get-Date) `
                -DisplayName $resultDisplayName -Component $component
            continue
        }
        try {
            $endpoint = @($Context.VidmEndpoints | Where-Object { $_.Fqdn -eq $target.Fqdn }) | Select-Object -First 1
            $outcome = & $Evaluator -Session $target.Session -Endpoint $endpoint @EvaluatorParameters
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail -TargetComponent $target.Fqdn `
                -Exception "Failed to query ${component}: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }
        $optional = @{}
        if ($outcome.Remediation -and $outcome.Status -ne 'Pass') { $optional.Remediation = $outcome.Remediation }
        New-VcfUpgradePrecheckResult -CheckId $CheckId -Status $outcome.Status -TargetComponent $target.Fqdn `
            -Detail $outcome.Detail -Rows @($outcome.Rows) -StartedAt $startedAt -CompletedAt (Get-Date) `
            -DisplayName $resultDisplayName -Component $component @optional
    }
    return @($results)
}
function Get-VcfUpgradePrecheckVidmGuestOsTarget {
    <#
        .SYNOPSIS
        Returns the vIDM targets for guest OS checks without logging in to the REST API.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .OUTPUTS
        [Object[]] Targets with Name, Fqdn, Session, and ConnectError properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmGuestOsTarget -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    return @(Get-VcfUpgradePrecheckVidmTarget -Context $Context -SkipConnectionForGuestOs)
}
#endregion
