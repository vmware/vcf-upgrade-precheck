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
#region VCF Operations Log Management API

function New-VcfUpgradePrecheckOpsLogManagementSession {
    <#
        .SYNOPSIS
        Resolves the Log Management endpoint and exchanges the existing Operations session token.
        .DESCRIPTION
        Uses the registered Log Management address and defaults to HTTPS port 443 when the registration omits the port.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .EXAMPLE
        New-VcfUpgradePrecheckOpsLogManagementSession -Connection $opsConnection
        .OUTPUTS
        [PSCustomObject] Log Management endpoint and scoped token.
        .NOTES
        The token is scoped to Log Management.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Invoke-VcfOpsExchangeOpsTokenWithJwtToken' -ModuleName 'VMware.Sdk.Vcf.Ops'
    $request = Initialize-VcfOpsTokenExchangeRequest -ServiceKeys @('ops-li')
    try {
        $exchange = Invoke-VcfOpsExchangeOpsTokenWithJwtToken -Server $Connection -TokenExchangeRequest $request -IncludeServiceDetails $true -ErrorAction Stop
    } catch {
        $message = 'Could not get a Log Management token. Verify that Log Management is deployed and that your Operations account can access it.'
        throw [InvalidOperationException]::new($message)
    }

    $service = @($exchange.Services | Where-Object Key -eq 'ops-li')
    if ($service.Count -ne 1 -or [String]::IsNullOrWhiteSpace($exchange.JwtToken)) {
        throw [IO.InvalidDataException]::new('VCF Operations did not return a Log Management endpoint and token.')
    }
    $address = [String]$service[0].Address
    $port = $service[0].Port ?? 443
    $basePath = ([String]$service[0].BasePath).Trim('/')
    if ([Uri]::CheckHostName($address) -eq [UriHostNameType]::Unknown -or
        $address -in @('0.0.0.0', '::', '[::]') -or $port -lt 1 -or $port -gt 65535 -or
        ($basePath -ne '' -and $basePath -notmatch '^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$')) {
        throw [IO.InvalidDataException]::new('VCF Operations returned an invalid Log Management endpoint.')
    }

    $endpoint = [UriBuilder]::new('https', $address, $port, "/$basePath")
    return [PSCustomObject]@{ Endpoint = $endpoint.Uri.AbsoluteUri.TrimEnd('/'); Token = $exchange.JwtToken }
}
function Invoke-VcfUpgradePrecheckOpsLogManagementRead {
    <#
        .SYNOPSIS
        Reads forwarder configuration or searches recent logs.
        .PARAMETER AllowInsecureTls
        Uses the scan's certificate policy.
        .PARAMETER Query
        Bounded log search request. Omit it to read configured forwarders.
        .PARAMETER Session
        Log Management endpoint and scoped token.
        .OUTPUTS
        [PSObject] Search response or forwarder array.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [Hashtable]$Query,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $parameters = @{
        Uri = "$($Session.Endpoint)/api/v2/logs/forwarders"; Method = 'Get'
        Headers = @{ 'X-JWT-Token' = $Session.Token }; MaximumRedirection = 0; TimeoutSec = 30
        SkipCertificateCheck = $AllowInsecureTls.IsPresent; ErrorAction = 'Stop'
    }
    if ($PSBoundParameters.ContainsKey('Query')) {
        $parameters.Uri = "$($Session.Endpoint)/api/v2/logs/search"
        $parameters.Method = 'Post'
        $parameters.Body = ConvertTo-Json -InputObject $Query -Depth 20 -Compress
        $parameters.ContentType = 'application/json'
    }
    try {
        $response = Invoke-RestMethod @parameters
    } catch {
        if ([Int]$_.Exception.Response.StatusCode -in @(401, 403)) {
            $message = 'Log Management denied access. Verify that your Operations account has permission to read the requested data.'
            throw [UnauthorizedAccessException]::new($message)
        }
        throw [InvalidOperationException]::new('Could not read from Log Management. Check the service, network connection, and certificate.')
    }

    return ,$response
}
#endregion
