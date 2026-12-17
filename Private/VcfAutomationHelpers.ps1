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
#region VCF Automation authentication
function Connect-VcfUpgradePrecheckVcfAutomation {

    <#
        .SYNOPSIS
        Authenticates to the VCF Automation 9.0 provider API.
        .DESCRIPTION
        Uses Basic authentication over HTTPS and reads the access token from the response headers.
        Allows one retry for HTTP 503 or a transport failure during TLS negotiation and refuses redirects.
        The returned session must be closed with Disconnect-VcfUpgradePrecheckVcfAutomation.
        .PARAMETER AllowInsecureTls
        Allows untrusted certificates when explicitly configured for this run.
        .PARAMETER Credential
        Provider account and session-only password.
        .PARAMETER Fqdn
        Qualified DNS name discovered through Fleet Manager.
        .EXAMPLE
        $credential = [PSCredential]::new('admin', (Read-Host -Prompt 'Automation password' -AsSecureString))
        $connection = Connect-VcfUpgradePrecheckVcfAutomation -Credential $credential -Fqdn 'automation.example.com'
        .NOTES
        Uses the VCF Automation 9.0 OpenAPI provider session endpoint, not the Aria IaaS login.
        .OUTPUTS
        [PSCustomObject] containing Fqdn, AccessToken and AllowInsecureTls for this session only.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $hostName = $Fqdn.Trim().TrimEnd('.')
    if (-not $hostName.Contains('.') -or [Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns) {
        throw [ArgumentException]::new('VCF Automation requires a qualified DNS name.')
    }
    $loginUri = "https://$hostName/cloudapi/1.0.0/sessions/provider"
    $headers = @{ Accept = 'application/json;version=9.0.0' }
    $skipCertificateCheck = $AllowInsecureTls.IsPresent
    try {
        $response = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "VCF Automation provider login at $hostName" -RetryTlsHandshake -Request {
            Invoke-WebRequest -Uri $loginUri -Method Post -Authentication Basic -Credential $Credential -Headers $headers `
                -SkipCertificateCheck:$skipCertificateCheck -MaximumRedirection 0 -MaximumRetryCount 0 -TimeoutSec 30 -ErrorAction Stop
        }
    } catch {
        $message = 'Could not connect to VCF Automation.'
        $failureDetail = Get-VcfExceptionDetail -ErrorRecord $_
        $statusCode = $failureDetail.HttpStatusCode
        if (Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail $failureDetail) {
            throw [InvalidOperationException]::new('VCF Automation provider login returned HTTP 503.', $_.Exception)
        }
        if ($null -ne $statusCode) {
            $message = "VCF Automation provider login failed (HTTP $statusCode)."
            if ($statusCode -in @(401, 403)) {
                $message = "VCF Automation authentication failed (HTTP $statusCode)."
            }
        } else {
            $failureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
            switch ($failureKind) {
                'CertificateExpired' { $message = 'VCF Automation certificate expired or not yet valid.' }
                'CertificateUntrusted' { $message = 'VCF Automation TLS certificate validation failed.' }
                'ConnectionDropped' { $message = 'VCF Automation connection closed during provider login.' }
                'TlsHandshakeFailed' { $message = 'VCF Automation TLS handshake failed during provider login.' }
            }
            Write-LogMessage -Type DEBUG -FileOnly -Message "VCF Automation provider login at $hostName failed ($failureKind). SkipCertificateCheck=$skipCertificateCheck. Exception types: $($failureDetail.ExceptionTypes)."
        }
        throw [InvalidOperationException]::new($message)
    }
    $tokens = @($response.Headers['x-vmware-vcloud-access-token'])
    if ($response.StatusCode -ne 200 -or $tokens.Count -ne 1 -or [String]::IsNullOrWhiteSpace([String]$tokens[0])) {
        throw [IO.InvalidDataException]::new('VCF Automation login did not return an access token.')
    }
    return [PSCustomObject]@{
        Fqdn = $hostName
        AccessToken = [String]$tokens[0]
        AllowInsecureTls = $skipCertificateCheck
    }
}
function Disconnect-VcfUpgradePrecheckVcfAutomation {

    <#
        .SYNOPSIS
        Closes the current VCF Automation provider session and clears its local token.
        .DESCRIPTION
        Sends one DELETE to the current session endpoint. Clears the token even if logout fails;
        a cleanup failure is logged without exposing the token or response body.
        .PARAMETER Connection
        Session returned by Connect-VcfUpgradePrecheckVcfAutomation.
        .EXAMPLE
        Disconnect-VcfUpgradePrecheckVcfAutomation -Connection $connection
        .NOTES
        Only the session created by this connector is closed.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    if ([String]::IsNullOrWhiteSpace([String]$Connection.AccessToken)) { return }
    try {
        $null = Invoke-WebRequest -Uri "https://$($Connection.Fqdn)/cloudapi/1.0.0/sessions/current" -Method Delete `
            -Headers @{ Accept = 'application/json;version=9.0.0'; Authorization = "Bearer $($Connection.AccessToken)" } `
            -SkipCertificateCheck:$Connection.AllowInsecureTls -MaximumRedirection 0 -MaximumRetryCount 0 -TimeoutSec 30 -ErrorAction Stop
    } catch {
        Write-LogMessage -Type WARNING -Message 'Could not close the VCF Automation API session.'
    } finally {
        $Connection.AccessToken = $null
    }
}
#endregion VCF Automation authentication
