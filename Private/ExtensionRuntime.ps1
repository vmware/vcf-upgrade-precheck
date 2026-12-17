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
#region Partner extension runtime
function ConvertTo-VcfUpgradePrecheckExtensionMap {

    <# .SYNOPSIS Converts a partner JSON-style object into an ordered property map. #>

    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary], [System.Collections.Specialized.OrderedDictionary])]
    Param ([AllowNull()] [Object]$Value)

    if ($Value -is [System.Collections.IDictionary]) { return $Value }
    if ($Value -isnot [PSCustomObject]) { return $null }
    $map = [ordered]@{}
    foreach ($property in $Value.PSObject.Properties) { $map[$property.Name] = $property.Value }
    return $map
}
function Test-VcfUpgradePrecheckExtensionText {

    <# .SYNOPSIS Checks a nonblank bounded UTF-8 text field. #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [AllowNull()] [Object]$Value,
        [Int32]$MaximumBytes
    )

    return ($Value -is [String] -and -not [String]::IsNullOrWhiteSpace($Value) -and [Text.Encoding]::UTF8.GetByteCount($Value) -le $MaximumBytes)
}
function Test-VcfUpgradePrecheckExtensionTable {

    <# .SYNOPSIS Returns a field-specific table issue or an empty string. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([AllowNull()] [Object]$Table)

    $tableMap = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $Table
    if ($null -eq $tableMap) { return 'table must be an object with columns and rows.' }
    if (@($tableMap.Keys | Where-Object { $_ -cnotin @('columns', 'rows') }).Count -gt 0) { return 'table allows only columns and rows.' }
    if (-not $tableMap.Contains('columns') -or $tableMap.columns -isnot [Array] -or $tableMap.columns.Count -lt 1 -or $tableMap.columns.Count -gt 20) {
        return 'table.columns must contain 1–20 columns.'
    }
    if (-not $tableMap.Contains('rows') -or $tableMap.rows -isnot [Array] -or $tableMap.rows.Count -gt 500) {
        return 'table.rows must be an array with at most 500 rows.'
    }
    $keys = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($column in $tableMap.columns) {
        $columnMap = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $column
        if ($null -eq $columnMap -or @($columnMap.Keys | Where-Object { $_ -cnotin @('key', 'label') }).Count -gt 0) {
            return 'Each table column must contain only key and label.'
        }
        if ($columnMap.key -isnot [String] -or [String]::IsNullOrWhiteSpace($columnMap.key) -or $columnMap.key.Length -gt 64 -or
            $columnMap.label -isnot [String] -or [String]::IsNullOrWhiteSpace($columnMap.label) -or $columnMap.label.Length -gt 120) {
            return 'Each table column needs a nonblank key of at most 64 characters and label of at most 120 characters.'
        }
        if (-not $keys.Add($columnMap.key)) { return "Duplicate table column key '$($columnMap.key)'." }
    }
    $numberTypes = @([Byte], [SByte], [Int16], [UInt16], [Int32], [UInt32], [Int64], [UInt64], [Single], [Double], [Decimal])
    $index = 0
    foreach ($row in $tableMap.rows) {
        $index++
        $rowMap = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $row
        if ($null -eq $rowMap) { return "table.rows[$index] must be an object keyed by column key." }
        $missing = @($keys | Where-Object { -not $rowMap.Contains($_) })
        $extra = @($rowMap.Keys | Where-Object { -not $keys.Contains($_) })
        if ($missing.Count -gt 0 -or $extra.Count -gt 0) {
            return "table.rows[$index] keys do not match table.columns. Missing: $($missing -join ', '); unexpected: $($extra -join ', ')."
        }
        foreach ($key in $keys) {
            $cell = $rowMap[$key]
            if ($null -ne $cell -and $cell -isnot [String] -and $cell -isnot [Bool] -and $cell.GetType() -notin $numberTypes) {
                return "table.rows[$index].$key must be a JSON scalar or null."
            }
            if ($cell -is [String] -and [Text.Encoding]::UTF8.GetByteCount($cell) -gt 4096) {
                return "table.rows[$index].$key exceeds the 4 KiB cell limit."
            }
        }
    }
    return ''
}
function Test-VcfUpgradePrecheckExtensionPayload {

    <# .SYNOPSIS Returns a field-specific result-contract issue or an empty string. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Int]$ExtensionApiVersion = 1,
        [AllowNull()] [Object]$Payload
    )

    $map = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $Payload
    if ($null -eq $map) { return 'Partner result must be one object.' }
    $allowed = @('status', 'summary', 'detail', 'table')
    if ($ExtensionApiVersion -eq 2) { $allowed += 'nextStep' }
    $unknown = @($map.Keys | Where-Object { $_ -cnotin $allowed })
    if ($unknown.Count -gt 0) { return "Unknown result property '$($unknown[0])'. Allowed properties: $($allowed -join ', ')." }
    if ($map.status -isnot [String] -or $map.status -cnotin @('Pass', 'Warning', 'Fail', 'Error', 'Skipped')) {
        return "status must be one of: Pass, Warning, Fail, Error, Skipped."
    }
    if (-not (Test-VcfUpgradePrecheckExtensionText -Value $map.summary -MaximumBytes 4096)) { return 'summary must be nonblank text of at most 4 KiB.' }
    if ($map.Contains('detail') -and -not (Test-VcfUpgradePrecheckExtensionText -Value $map.detail -MaximumBytes 4096)) {
        return 'detail must be nonblank text of at most 4 KiB when supplied.'
    }
    if ($map.Contains('table')) {
        $tableIssue = Test-VcfUpgradePrecheckExtensionTable -Table $map.table
        if ($tableIssue) { return $tableIssue }
    }
    try {
        $size = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $Payload -Depth 30 -Compress -ErrorAction Stop))
    } catch {
        return 'Partner result could not be serialized as JSON.'
    }
    if ($size -gt 1048576) { return 'Partner result exceeds the 1 MiB endpoint limit.' }
    return ''
}
function Get-VcfUpgradePrecheckExtensionNextStepIssue {

    <# .SYNOPSIS Checks version 2 operator guidance independently of the finding's severity and evidence. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Payload)

    if (-not $Payload.Contains('nextStep')) {
        if ($Payload.status -cin @('Warning', 'Fail', 'Error')) { return "Extension API 2 requires nextStep for a $($Payload.status) result." }
    } elseif (-not (Test-VcfUpgradePrecheckExtensionText -Value $Payload.nextStep -MaximumBytes 1024)) {
        return 'nextStep must be nonblank plain text of at most 1 KiB.'
    }
    return ''
}
function ConvertTo-VcfUpgradePrecheckSafeExtensionTable {

    <# .SYNOPSIS Copies a validated table and redacts string cells. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [Object]$Table)

    $tableMap = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $Table
    $columns = @($tableMap.columns | ForEach-Object {
        $column = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $_
        [PSCustomObject]@{ key = $column.key; label = $column.label }
    })
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($row in $tableMap.rows) {
        $rowMap = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $row
        $safeRow = [ordered]@{}
        foreach ($column in $columns) {
            $cell = $rowMap[$column.key]
            if ($cell -is [String]) { $cell = Protect-VcfUpgradePrecheckLogMessage -Message $cell }
            $safeRow[$column.key] = $cell
        }
        $rows.Add([PSCustomObject]$safeRow)
    }
    return [PSCustomObject]@{ columns = $columns; rows = $rows.ToArray() }
}
function Get-VcfUpgradePrecheckExtensionValidation {

    <# .SYNOPSIS Revalidates selected package IDs in a fresh PowerShell process. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [String[]]$SelectedIds)

    $scriptPath = Join-Path -Path $PSScriptRoot -ChildPath '../Tools/Invoke-VcfUpgradePrecheckExtensionValidator.ps1'
    $request = @{ contractVersion = 1; operation = 'ValidateSelected'; selectedIds = @($SelectedIds) } | ConvertTo-Json -Depth 4 -Compress
    try {
        $output = $request | & pwsh -NoLogo -NoProfile -NonInteractive -File $scriptPath 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        $response = ConvertFrom-Json -InputObject ($output -join "`n") -ErrorAction Stop
        if ($response.contractVersion -ne 1 -or $null -eq $response.validPackages -or $null -eq $response.diagnostics) { return $null }
        return $response
    } catch {
        return $null
    }
}
function Get-VcfUpgradePrecheckExtensionRoot {

    <# .SYNOPSIS Resolves the validated run's configured extension root. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $root = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Extensions'
    $settingsPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Config/extensions.json'
    if ([IO.File]::Exists($settingsPath)) {
        $settings = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($settings.extensionRoot) { $root = [String]$settings.extensionRoot }
    }
    return [IO.Path]::GetFullPath($root)
}
function Get-VcfUpgradePrecheckExtensionRestAuthorization {

    <#
        .SYNOPSIS
        Formats the authorization header for an established extension REST session.
        .DESCRIPTION
        Uses the token scheme required by the selected product connection.
        .PARAMETER Session
        Product session established by VCF Upgrade PreCheck.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionRestAuthorization -Session $session
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Session)

    if ($Session.PSObject.Properties['Credential']) {
        $plainText = "$($Session.Credential.UserName):$($Session.Credential.GetNetworkCredential().Password)"
        return "Basic $([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plainText)))"
    }
    if ($Session.PSObject.Properties['AuthorizationScheme']) { return "$($Session.AuthorizationScheme) $($Session.SessionId)" }
    if ($Session.PSObject.Properties['SessionId']) { return "Bearer $($Session.SessionId)" }
    return "NetworkInsight $($Session.Token)"
}
function Set-VcfUpgradePrecheckExtensionRestAuthentication {

    <#
        .SYNOPSIS
        Adds the selected product's authentication header to one REST request.
        .DESCRIPTION
        Uses the vCenter API session header or the product's Authorization scheme.
        .PARAMETER Request
        Outbound HTTP request.
        .PARAMETER Session
        Established endpoint session.
        .EXAMPLE
        Set-VcfUpgradePrecheckExtensionRestAuthentication -Request $request -Session $session
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [Net.Http.HttpRequestMessage]$Request,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    if ($Session.PSObject.Properties['SessionHeaderName']) {
        $Request.Headers.TryAddWithoutValidation($Session.SessionHeaderName, $Session.SessionId) | Out-Null
    } else {
        $authorization = Get-VcfUpgradePrecheckExtensionRestAuthorization -Session $Session
        $Request.Headers.TryAddWithoutValidation('Authorization', $authorization) | Out-Null
    }
}
function Invoke-VcfUpgradePrecheckExtensionRestTransport {

    <#
        .SYNOPSIS
        Sends a bounded REST request through an established extension endpoint session.
        .DESCRIPTION
        Sends the request with the session's authentication and returns the HTTP status, content
        type, and body. A supplied message handler lets callers exercise the transport in process.
        .PARAMETER AdditionalHeaders
        Optional extra request headers added after authentication.
        .PARAMETER Method
        HTTP method to send.
        .PARAMETER Path
        Path on the selected endpoint.
        .PARAMETER RequestBody
        Optional JSON request body.
        .PARAMETER Session
        Established endpoint session.
        .PARAMETER MessageHandler
        Optional HTTP handler used instead of the default client handler.
        .PARAMETER TimeoutSeconds
        Deadline for the complete request, including response headers and body.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionRestTransport -Method GET -Path '/api/version' -Session $session
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Hashtable]$AdditionalHeaders = @{},
        [Parameter(Mandatory = $false)] [Net.Http.HttpMessageHandler]$MessageHandler,
        [Parameter(Mandatory = $true)] [String]$Method,
        [Parameter(Mandatory = $true)] [String]$Path,
        [AllowNull()] [String]$RequestBody,
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 60
    )

    if ($null -eq $MessageHandler) {
        $MessageHandler = [Net.Http.HttpClientHandler]::new()
        $MessageHandler.AllowAutoRedirect = $false
        if ($Session.AllowInsecureTls) {
            $MessageHandler.ServerCertificateCustomValidationCallback = [Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
        }
    }
    $client = [Net.Http.HttpClient]::new($MessageHandler)
    $request = $null
    $deadline = $null
    try {
        $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
        $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), "https://$($Session.Fqdn):$($Session.Port)$Path")
        Set-VcfUpgradePrecheckExtensionRestAuthentication -Request $request -Session $Session
        $request.Headers.TryAddWithoutValidation('Accept', 'application/json') | Out-Null
        foreach ($name in $AdditionalHeaders.Keys) { $request.Headers.TryAddWithoutValidation([String]$name, [String]$AdditionalHeaders[$name]) | Out-Null }
        if ($null -ne $RequestBody) {
            $request.Content = [Net.Http.StringContent]::new($RequestBody, [Text.Encoding]::UTF8, 'application/json')
        }
        $response = $client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
        try {
            $stream = $response.Content.ReadAsStreamAsync($deadline.Token).GetAwaiter().GetResult()
            $buffer = [Byte[]]::new(8192)
            $output = [IO.MemoryStream]::new()
            try {
                while (($count = $stream.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
                    if ($output.Length + $count -gt 5242880) {
                        throw [System.InvalidOperationException]::new('REST response exceeds the 5 MiB limit.')
                    }
                    $output.Write($buffer, 0, $count)
                }
                $body = [Text.Encoding]::UTF8.GetString($output.ToArray())
            } finally {
                $output.Dispose()
                $stream.Dispose()
            }
            $contentType = ''
            if ($response.Content.Headers.ContentType) { $contentType = [String]$response.Content.Headers.ContentType }
            return [PSCustomObject]@{ statusCode = [Int]$response.StatusCode; contentType = $contentType; rawBody = $body }
        } finally {
            $response.Dispose()
        }
    } catch [System.OperationCanceledException] {
        throw [System.TimeoutException]::new("REST request did not complete within $TimeoutSeconds second(s).", $_.Exception)
    } finally {
        if ($null -ne $deadline) { $deadline.Dispose() }
        if ($null -ne $request) { $request.Dispose() }
        $client.Dispose()
    }
}
function Get-VcfUpgradePrecheckExtensionVCenterCredential {

    <#
        .SYNOPSIS
        Resolves the selected vCenter's existing SSO credential.
        .DESCRIPTION
        Uses the Aria-hosted credential source for standalone Aria vCenters and the domain SSO source otherwise.
        .PARAMETER Context
        Current check context.
        .PARAMETER Fqdn
        Selected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionVCenterCredential -Context $Context -Fqdn 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCredential])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    return Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Fqdn
}
function Get-VcfUpgradePrecheckVcenterVimSessionToken {

    <#
        .SYNOPSIS
        Resolves the owning vCenter's VIM session secret for VI JSON requests.
        .DESCRIPTION
        Reuses the PowerCLI connection and its teardown lifecycle. Automation API sessions
        are not interchangeable with VIM sessions on vCenter releases before 8.0 Update 3.
        .PARAMETER Context
        Current check context.
        .PARAMETER Fqdn
        Owning vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterVimSessionToken -Context $context -Fqdn 'vc.example.com'
        .NOTES
        Returns the transport secret, not SessionManager.CurrentSession.Key. Never log it.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Fqdn
    $connections = @($global:DefaultVIServers | Where-Object { $_.Name -ieq $Fqdn -and $_.IsConnected })
    if ($connections.Count -ne 1) {
        throw [System.InvalidOperationException]::new("An unambiguous connected VIM session is required for vCenter '$Fqdn'. Reconnect and rerun the scan.")
    }
    $token = ([String]$connections[0].SessionId).Trim('"')
    if ([String]::IsNullOrWhiteSpace($token)) {
        throw [System.InvalidOperationException]::new("The VIM session secret is missing for vCenter '$Fqdn'. Reconnect and rerun the scan.")
    }
    return $token
}
function Get-VcfUpgradePrecheckExtensionVCenterApiToken {

    <#
        .SYNOPSIS
        Acquires and caches an Automation API session for the selected vCenter.
        .DESCRIPTION
        Exchanges the existing SSO credential through POST /api/session and keeps the token in the run context.
        .PARAMETER Context
        Current check context.
        .PARAMETER Fqdn
        Selected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionVCenterApiToken -Context $Context -Fqdn 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $cacheKey = $Fqdn.ToLowerInvariant()
    if ($Context.VCenterApiSessions.ContainsKey($cacheKey)) { return $Context.VCenterApiSessions[$cacheKey] }
    $credential = Get-VcfUpgradePrecheckExtensionVCenterCredential -Context $Context -Fqdn $Fqdn
    try {
        $token = Invoke-RestMethod -Uri "https://$Fqdn/api/session" -Method POST -Credential $credential -Authentication Basic -SkipCertificateCheck:$Context.AllowInsecureTls -ErrorAction Stop
    } catch {
        $tlsMessage = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'vCenter' -Fqdn $Fqdn -ErrorMessage $_.Exception.Message -ExceptionDetail $_.Exception.ToString()
        if ($tlsMessage) { throw [System.InvalidOperationException]::new($tlsMessage) }
        throw
    }
    if ($token -isnot [String] -or [String]::IsNullOrWhiteSpace($token)) {
        throw [System.InvalidOperationException]::new('vCenter did not return an API session token.')
    }
    $Context.VCenterApiSessions[$cacheKey] = $token
    return $token
}
function Invoke-VcfUpgradePrecheckExtensionVCenterRestTransport {

    <#
        .SYNOPSIS
        Sends a bounded vCenter REST request with one API session refresh on HTTP 401.
        .DESCRIPTION
        Uses the selected endpoint's cached Automation API session and run TLS setting.
        .PARAMETER Context
        Current check context.
        .PARAMETER Fqdn
        Selected vCenter FQDN.
        .PARAMETER Method
        HTTP method.
        .PARAMETER Path
        Relative API path.
        .PARAMETER RequestBody
        Optional serialized JSON request body.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionVCenterRestTransport -Context $Context -Fqdn 'vc.example.com' -Method GET -Path '/api/vcenter/vm'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [String]$Method,
        [Parameter(Mandatory = $true)] [String]$Path,
        [AllowNull()] [String]$RequestBody
    )

    $token = Get-VcfUpgradePrecheckExtensionVCenterApiToken -Context $Context -Fqdn $Fqdn
    $session = [PSCustomObject]@{ Fqdn = $Fqdn; Port = 443; SessionId = $token; SessionHeaderName = 'vmware-api-session-id'; AllowInsecureTls = $Context.AllowInsecureTls }
    $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    if ($response.statusCode -eq 401) {
        $null = $Context.VCenterApiSessions.Remove($Fqdn.ToLowerInvariant())
        $session.SessionId = Get-VcfUpgradePrecheckExtensionVCenterApiToken -Context $Context -Fqdn $Fqdn
        $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    }
    return $response
}
function Invoke-VcfUpgradePrecheckExtensionAriaAutomationRestTransport {

    <#
        .SYNOPSIS
        Sends a bounded Aria Automation REST request with one token refresh on HTTP 401.
        .DESCRIPTION
        Uses the platform credential object to acquire and refresh the bearer token.
        .PARAMETER CredentialInfo
        Established Aria Automation endpoint credential object.
        .PARAMETER Method
        HTTP method.
        .PARAMETER Path
        Relative API path.
        .PARAMETER RequestBody
        Optional serialized JSON request body.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionAriaAutomationRestTransport -CredentialInfo $credentialInfo -Method GET -Path '/iaas/api/about'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$CredentialInfo,
        [Parameter(Mandatory = $true)] [String]$Method,
        [Parameter(Mandatory = $true)] [String]$Path,
        [AllowNull()] [String]$RequestBody
    )

    $token = Get-VcfUpgradePrecheckAriaAutomationBearerToken -CredentialInfo $CredentialInfo
    $session = [PSCustomObject]@{ Fqdn = $CredentialInfo.Fqdn; Port = 443; SessionId = $token; AllowInsecureTls = $CredentialInfo.AllowInsecureTls }
    $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    if ($response.statusCode -eq 401) {
        Clear-VcfUpgradePrecheckAriaAutomationBearerToken -CredentialInfo $CredentialInfo
        $session.SessionId = Get-VcfUpgradePrecheckAriaAutomationBearerToken -CredentialInfo $CredentialInfo
        $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    }
    return $response
}
function Invoke-VcfUpgradePrecheckExtensionAriaOpsRestTransport {

    <#
        .SYNOPSIS
        Sends a bounded Aria Operations suite API request with one token refresh on HTTP 401.
        .DESCRIPTION
        Acquires the configured endpoint's API token and returns the raw HTTP response.
        .PARAMETER AdditionalHeaders
        Optional extra request headers.
        .PARAMETER CredentialInfo
        Established Aria Operations endpoint credential object.
        .PARAMETER Method
        HTTP method.
        .PARAMETER Path
        Relative suite API path.
        .PARAMETER RequestBody
        Optional serialized JSON request body.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionAriaOpsRestTransport -CredentialInfo $credentialInfo -Method GET -Path '/suite-api/api/resources'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Hashtable]$AdditionalHeaders = @{},
        [Parameter(Mandatory = $true)] [PSObject]$CredentialInfo,
        [Parameter(Mandatory = $true)] [String]$Method,
        [Parameter(Mandatory = $true)] [String]$Path,
        [AllowNull()] [String]$RequestBody
    )

    $token = Get-VcfUpgradePrecheckAriaOpsApiToken -CredentialInfo $CredentialInfo
    $session = [PSCustomObject]@{ Fqdn = $CredentialInfo.Fqdn; Port = 443; SessionId = $token; AuthorizationScheme = 'vRealizeOpsToken'; AllowInsecureTls = $CredentialInfo.AllowInsecureTls }
    $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -AdditionalHeaders $AdditionalHeaders -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    if ($response.statusCode -eq 401) {
        $CredentialInfo.ApiToken = $null
        $session.SessionId = Get-VcfUpgradePrecheckAriaOpsApiToken -CredentialInfo $CredentialInfo
        $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -AdditionalHeaders $AdditionalHeaders -Method $Method -Path $Path -RequestBody $RequestBody -Session $session
    }
    return $response
}
function Write-VcfUpgradePrecheckExtensionTestOutput {

    <#
        .SYNOPSIS
        Sends redacted test-only engine output to the browser server.

        .DESCRIPTION
        Writes one bounded side-channel record when the browser package tester opted in.

        .PARAMETER Record
        Engine response fields to redact and send.

        .EXAMPLE
        Write-VcfUpgradePrecheckExtensionTestOutput -Record @{ engine = 'REST'; rawBody = '{"status":"OK"}' }
    #>

    [CmdletBinding()]
    Param ([Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Record)

    if ($env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_RAW_OUTPUT -cne '1') { return }
    $safe = [ordered]@{}
    foreach ($key in $Record.Keys) {
        $value = [String]$Record[$key]
        if ($value.Length -gt 8192) { $value = $value.Substring(0, 8192) + ' [truncated]' }
        $value = Protect-VcfUpgradePrecheckLogMessage -Message $value
        $value = $value -replace '(?i)((?:password|token|secret|pwd)\s*[=:]\s*)\S+', '$1[REDACTED]'
        $safe[$key] = $value
    }
    $json = ConvertTo-Json -InputObject $safe -Depth 5 -Compress
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    [Console]::Out.WriteLine("VCF_UPGRADE_PRECHECK_EXTENSION_TEST_OUTPUT: $encoded")
}
function Invoke-VcfUpgradePrecheckExtensionRestRequest {

    <# .SYNOPSIS Calls the active extension endpoint using platform-managed REST authentication. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$EndpointId,
        [AllowNull()] [Object]$JsonBody,
        [Parameter(Mandatory = $true)] [ValidateSet('GET', 'POST')] [String]$Method,
        [Parameter(Mandatory = $true)] [String]$Path
    )

    $active = $Script:VcfUpgradePrecheckExtensionRestSession
    if ($null -eq $active -or $EndpointId -cne $active.EndpointId) {
        throw [System.InvalidOperationException]::new('REST endpoint ID is not active for this extension invocation.')
    }
    if (-not $Path.StartsWith('/') -or $Path.StartsWith('//') -or $Path.Contains('#')) {
        throw [System.InvalidOperationException]::new('REST path must be a relative API path beginning with one slash.')
    }
    if ($Method -eq 'GET' -and $PSBoundParameters.ContainsKey('JsonBody')) {
        throw [System.InvalidOperationException]::new('GET requests cannot have a JSON body.')
    }
    $headers = @{}
    if ($Path.StartsWith('/suite-api/internal/', [StringComparison]::Ordinal)) {
        if ($active.TargetType -cnotin @('ariaOperations', 'vcfOperations')) {
            throw [System.InvalidOperationException]::new('Internal routes are available only for VCF Operations targets.')
        }
        if ($Method -cne 'GET' -or $Path -match '(^|/)\.\.?(/|\?|$)|%2e') {
            throw [System.InvalidOperationException]::new('Internal VCF Operations routes accept GET requests without dot segments only.')
        }
        $headers['X-Ops-API-use-unsupported'] = 'true'
        $routePath = $Path.Split('?')[0]
        Write-LogMessage -Type WARNING -Message "Partner check '$Script:VcfUpgradePrecheckCurrentCheckId' called the unsupported internal VCF Operations route '$routePath'."
        if ($null -ne $Script:VcfUpgradePrecheckExtensionInternalRoutes) { $Script:VcfUpgradePrecheckExtensionInternalRoutes.Add($routePath) }
    }
    $body = $null
    if ($PSBoundParameters.ContainsKey('JsonBody')) {
        $body = ConvertTo-Json -InputObject $JsonBody -Depth 30 -Compress -ErrorAction Stop
        if ([Text.Encoding]::UTF8.GetByteCount($body) -gt 1048576) {
            throw [System.InvalidOperationException]::new('REST request body exceeds the 1 MiB limit.')
        }
    }
    if ($active.TargetType -ceq 'ariaAutomation') {
        $response = Invoke-VcfUpgradePrecheckExtensionAriaAutomationRestTransport -CredentialInfo $active.Session -Method $Method -Path $Path -RequestBody $body
    } elseif ($active.TargetType -cin @('ariaOperations', 'vcfOperations')) {
        $response = Invoke-VcfUpgradePrecheckExtensionAriaOpsRestTransport -AdditionalHeaders $headers -CredentialInfo $active.Session -Method $Method -Path $Path -RequestBody $body
    } elseif ($active.TargetType -ceq 'vCenter') {
        $response = Invoke-VcfUpgradePrecheckExtensionVCenterRestTransport -Context $active.Session.Context -Fqdn $active.Session.Fqdn -Method $Method -Path $Path -RequestBody $body
    } else {
        $response = Invoke-VcfUpgradePrecheckExtensionRestTransport -Method $Method -Path $Path -RequestBody $body -Session $active.Session
    }
    Write-VcfUpgradePrecheckExtensionTestOutput -Record ([ordered]@{ engine = 'REST'; endpointId = $EndpointId; statusCode = $response.statusCode; rawBody = $response.rawBody })
    $parsed = $null
    if (-not [String]::IsNullOrWhiteSpace($response.rawBody)) {
        try { $parsed = ConvertFrom-Json -InputObject $response.rawBody -Depth 40 -ErrorAction Stop } catch { $parsed = $null }
    }
    return [PSCustomObject]@{ statusCode = $response.statusCode; contentType = $response.contentType; rawBody = $response.rawBody; json = $parsed }
}
function Invoke-VcfUpgradePrecheckExtensionRestPagedGet {

    <#
        .SYNOPSIS
        Collects every page of a paged VCF Operations GET collection through the active REST session.
        .DESCRIPTION
        Requests consecutive pages with the page and pageSize query parameters until the collection's
        pageInfo.totalCount is reached, or until a page shorter than PageSize when no total is reported.
        Rejects malformed pages, repeated record IDs, and incomplete collections.
        .PARAMETER EndpointId
        Endpoint ID supplied in the invocation.
        .PARAMETER ItemProperty
        Response property that holds the page's items, for example resourceList.
        .PARAMETER MaxPages
        Maximum number of pages to request.
        .PARAMETER PageSize
        Items requested per page.
        .PARAMETER Path
        Relative collection path; it may already contain a query string.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionRestPagedGet -EndpointId $Invocation.target.endpointId -Path '/suite-api/api/adapters' -ItemProperty adapterInstancesInfoDto
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$EndpointId,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z][A-Za-z0-9]*$')] [String]$ItemProperty,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int32]$MaxPages = 50,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int32]$PageSize = 1000,
        [Parameter(Mandatory = $true)] [String]$Path
    )

    $separator = '?'
    if ($Path.Contains('?')) { $separator = '&' }
    $collectionPath = $Path.Split('?')[0]
    $items = [System.Collections.Generic.List[Object]]::new()
    $seenIdentity = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $expectedTotal = $null
    for ($page = 0; $page -lt $MaxPages; $page++) {
        $pagePath = "$Path${separator}page=$page&pageSize=$PageSize"
        $response = Invoke-VcfUpgradePrecheckExtensionRestRequest -EndpointId $EndpointId -Method GET -Path $pagePath
        if ($response.statusCode -lt 200 -or $response.statusCode -ge 300 -or $null -eq $response.json) {
            throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page returned HTTP $($response.statusCode) without a JSON body.")
        }
        $records = $response.json.$ItemProperty
        if ($records -isnot [Collections.IList] -and $records -isnot [PSCustomObject] -and $records -isnot [Collections.IDictionary]) {
            throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page has no valid '$ItemProperty' collection.")
        }
        $pageItems = @($records)
        if ($pageItems.Count -gt $PageSize -or $pageItems -contains $null) {
            throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page returned an oversized collection or null records.")
        }
        foreach ($item in $pageItems) {
            if ($item -isnot [PSCustomObject] -and $item -isnot [Collections.IDictionary]) {
                throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page returned a malformed record.")
            }
            $identity = $item.identifier ?? $item.id
            if (($identity -is [String] -or $identity -is [Int] -or $identity -is [Int64]) -and
                -not [String]::IsNullOrWhiteSpace($identity) -and -not $seenIdentity.Add([String]$identity)) {
                throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page repeated a record identity.")
            }
        }
        $reportedTotal = $response.json.pageInfo.totalCount
        if ($null -ne $reportedTotal) {
            $total = 0
            if (-not [Int]::TryParse([String]$reportedTotal, [Ref]$total) -or $total -lt 0 -or
                ($null -ne $expectedTotal -and $total -ne $expectedTotal)) {
                throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page returned an invalid or changed total.")
            }
            $expectedTotal = $total
        }
        $items.AddRange($pageItems)
        if ($null -ne $expectedTotal -and ($items.Count -gt $expectedTotal -or ($pageItems.Count -eq 0 -and $items.Count -lt $expectedTotal))) {
            throw [System.InvalidOperationException]::new("Paged request '$collectionPath' page $page did not match the declared collection total.")
        }
        if ($items.Count -eq $expectedTotal -or ($null -eq $expectedTotal -and $pageItems.Count -lt $PageSize)) {
            return [PSCustomObject]@{ items = $items.ToArray(); totalCount = $items.Count }
        }
    }
    throw [System.InvalidOperationException]::new("Paged request '$collectionPath' did not complete within $MaxPages pages; raise MaxPages or narrow the query.")
}
function Get-VcfUpgradePrecheckExtensionSddcGuestOsTarget {

    <# .SYNOPSIS Preflights the configured SDDC Manager guest operations endpoint. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [Switch]$GuestOsEnabled
    )

    $nodeName = ($SddcManagerAddress -split '\.')[0]
    $target = [PSCustomObject]@{ NodeNames = @(); Server = ''; Credential = $null; Error = '' }
    if (-not $GuestOsEnabled.IsPresent) {
        $target.Error = "Node '$nodeName': GuestOS-based checks are disabled for this environment."
        return $target
    }
    if ($null -eq $Context.SddcManagerRootCredential) {
        $target.Error = "Node '$nodeName': SDDC Manager root credential was not supplied for GuestOS-based checks."
        return $target
    }
    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn | Out-Null
        $probe = Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context -RootCredential $Context.SddcManagerRootCredential
        if (-not $probe.Success) {
            $reason = [String]$probe.ErrorMessage
            if ([String]::IsNullOrWhiteSpace($reason)) { $reason = 'SDDC Manager GuestOS credential preflight failed.' }
            $target.Error = "Node '${nodeName}': $reason"
            return $target
        }
        $target.NodeNames = @($nodeName)
        $target.Server = $vcenterFqdn
        $target.Credential = $Context.SddcManagerRootCredential
        return $target
    } catch {
        $reason = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        $target.Error = "Node '${nodeName}': $reason"
        return $target
    }
}
function Get-VcfUpgradePrecheckExtensionVCenterGuestOsTarget {

    <#
        .SYNOPSIS
        Preflights one selected vCenter appliance for GuestOS extension execution.
        .PARAMETER Context
        Current check context.
        .PARAMETER Fqdn
        Selected vCenter appliance FQDN.
        .PARAMETER GuestOsEnabled
        Whether GuestOS-based checks are enabled for this run.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionVCenterGuestOsTarget -Context $Context -Fqdn 'vc01.example.com' -GuestOsEnabled
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Switch]$GuestOsEnabled
    )

    $nodeName = ($Fqdn -split '\.')[0]
    $target = [PSCustomObject]@{ NodeNames = @(); Server = ''; Credential = $null; Error = '' }
    if (-not $GuestOsEnabled.IsPresent) {
        $target.Error = "Node '${nodeName}': GuestOS-based checks are disabled for this environment."
        return $target
    }
    try {
        $server = $Fqdn
        if ($Context.Mode -ceq 'VCF5') { $server = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context }
        $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $Fqdn -Username 'root'
        if ($null -eq $credential) { throw [System.InvalidOperationException]::new('vCenter root credential was not supplied for GuestOS-based checks.') }
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server | Out-Null
        $probe = Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName $nodeName -VCenterFqdn $server -Credential $credential
        if (-not $probe.Success) {
            $reason = [String]$probe.ErrorMessage
            if ([String]::IsNullOrWhiteSpace($reason)) { $reason = 'vCenter GuestOS credential preflight failed.' }
            $target.Error = "Node '${nodeName}': $reason"
            return $target
        }
        $target.NodeNames = @($nodeName)
        $target.Server = $server
        $target.Credential = $credential
        return $target
    } catch {
        $target.Error = "Node '${nodeName}': $(Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message)"
        return $target
    }
}
function Get-VcfUpgradePrecheckExtensionAriaGuestOsTarget {

    <#
        .SYNOPSIS
        Preflights configured Aria appliance nodes for a partner check.
        .PARAMETER ComponentName
        Product name shown in preflight errors.
        .PARAMETER Context
        Current check context.
        .PARAMETER Endpoint
        Configured Aria endpoint, including any additional hosting vCenters.
        .PARAMETER GuestOsEnabled
        Whether GuestOS-based checks are enabled for this run.
        .PARAMETER Username
        Appliance guest account.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionAriaGuestOsTarget -Context $Context -Endpoint $endpoint -ComponentName 'Aria Operations' -GuestOsEnabled
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ComponentName,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Switch]$GuestOsEnabled,
        [ValidateSet('root', 'support')] [String]$Username = 'root'
    )

    $target = [PSCustomObject]@{ NodeNames = @(); Credentials = @{}; Servers = @{}; FailedNodes = @(); Error = '' }
    if (-not $GuestOsEnabled.IsPresent) { $target.Error = 'GuestOS-based checks are disabled for this environment.'; return $target }
    $groups = @(Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $Endpoint | Where-Object { $_.VmNames.Count -gt 0 })
    if ($groups.Count -eq 0) { $target.Error = "No appliance VM names are configured for this $ComponentName endpoint."; return $target }
    $inventory = @{}
    $ambiguous = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $groups) {
        $server = ([String]$group.VCenterFqdn).TrimEnd('.')
        foreach ($nodeName in $group.VmNames) {
            if ($inventory.ContainsKey($nodeName) -and $inventory[$nodeName] -ne $server) { $null = $ambiguous.Add($nodeName) }
            $inventory[$nodeName] = $server
        }
    }
    $passed = [Collections.Generic.List[String]]::new()
    $failed = [Collections.Generic.List[String]]::new()
    foreach ($nodeName in $ambiguous) { $failed.Add("${nodeName}: VM name is configured on multiple vCenters. Use unique VM names for partner GuestOS checks.") }
    $visited = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $groups) {
        $nodeNames = @($group.VmNames | Where-Object { -not $ambiguous.Contains($_) -and $visited.Add($_) })
        if ($nodeNames.Count -eq 0) { continue }
        $server = $group.VCenterFqdn
        try {
            if ([String]::IsNullOrWhiteSpace($server)) {
                throw [InvalidOperationException]::new("No vCenter is configured for this $ComponentName endpoint.")
            }
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server -AriaVCenterUsername $group.VCenterUsername | Out-Null
        } catch {
            $reason = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
            if ($groups.Count -eq 1 -and $failed.Count -eq 0) { $target.Error = $reason; return $target }
            foreach ($nodeName in $nodeNames) { $failed.Add("${nodeName} ($server): $reason") }
            continue
        }
        foreach ($nodeName in $nodeNames) {
            try {
                $credential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $server -VmName $nodeName -Username $Username
                $probe = Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName $nodeName -VCenterFqdn $server -Credential $credential
                if (-not $probe.Success) { throw [InvalidOperationException]::new([String]$probe.ErrorMessage) }
                $target.Credentials[$nodeName] = $credential
                $target.Servers[$nodeName] = $server
                $passed.Add($nodeName)
            } catch {
                $reason = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
                $failed.Add("${nodeName}: $reason")
            }
        }
    }
    $target.NodeNames = $passed.ToArray()
    $target.FailedNodes = $failed.ToArray()
    if ($passed.Count -eq 0) { $target.Error = "GuestOS preflight failed for every configured node: $($failed -join '; ')" }
    return $target
}
function Invoke-VcfUpgradePrecheckExtensionGuestOsCommand {

    <# .SYNOPSIS Runs a bounded guest command on a preflighted extension node. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$EndpointId,
        [Parameter(Mandatory = $true)] [String]$NodeName,
        [Parameter(Mandatory = $true)] [String]$ScriptText
    )

    $active = $Script:VcfUpgradePrecheckExtensionGuestOsSession
    if ($null -eq $active -or $EndpointId -cne $active.EndpointId -or $NodeName -cnotin @($active.NodeNames)) {
        throw [System.InvalidOperationException]::new('GuestOS endpoint or node is not active for this extension invocation.')
    }
    $credential = $active.Credential
    if ($null -ne $active.Credentials) { $credential = $active.Credentials[$NodeName] }
    $server = $active.Server
    $fqdn = $active.Address
    if ($null -ne $active.Servers) {
        $server = $active.Servers[$NodeName]
        $fqdn = ''
    }
    $result = Invoke-VcfApplianceCommand -VmName $NodeName -Server $server -Fqdn $fqdn -Credential $credential -ScriptText $ScriptText
    $output = [String]$result.ScriptOutput
    if ([Text.Encoding]::UTF8.GetByteCount($output) -gt 1048576) {
        throw [System.InvalidOperationException]::new('GuestOS stdout exceeds the 1 MiB limit.')
    }
    $errorDetails = ''
    if (-not $result.Success) { $errorDetails = Protect-VcfUpgradePrecheckLogMessage -Message ([String]$result.ErrorMessage) }
    Write-VcfUpgradePrecheckExtensionTestOutput -Record ([ordered]@{ engine = 'GuestOS'; endpointId = $EndpointId; nodeName = $NodeName; exitCode = $result.ExitCode; stdout = $output; errorDetails = $errorDetails })
    return [PSCustomObject]@{ Succeeded = [Bool]$result.Success; ExitCode = $result.ExitCode; StdOut = $output; ErrorDetails = $errorDetails }
}
function ConvertTo-VcfUpgradePrecheckExtensionResult {

    <#
        .SYNOPSIS
        Maps a validated partner payload to a report result for one endpoint.
        .DESCRIPTION
        Uses per-finding guidance or directs operators to the extension owner. Keeps the declared reference link and redacts text and table cells before report serialization.
        .PARAMETER Address
        Endpoint FQDN used in the report.
        .PARAMETER Descriptor
        Validated package descriptor.
        .PARAMETER Payload
        Validated partner result fields.
        .PARAMETER StartedAt
        Time the endpoint invocation began.
        .PARAMETER TargetName
        Product name displayed for the endpoint.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckExtensionResult -Address 'vc01.example.com' -Descriptor $descriptor -Payload $payload -StartedAt (Get-Date) -TargetName 'vCenter'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Address,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Payload,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [String]$TargetName
    )

    $remediationLink = $null
    $remediation = ''
    if ($null -ne $Descriptor.remediation) {
        $remediationLink = [PSCustomObject]@{ label = $Descriptor.remediation.label; url = $Descriptor.remediation.url }
    }
    if ($Payload.status -cin @('Warning', 'Fail', 'Error')) {
        if ($Descriptor.extensionApiVersion -eq 2 -and (Test-VcfUpgradePrecheckExtensionText -Value $Payload.nextStep -MaximumBytes 1024)) {
            $remediation = Protect-VcfUpgradePrecheckLogMessage -Message $Payload.nextStep
        } elseif ($Descriptor.extensionApiVersion -eq 2 -or $null -eq $remediationLink) {
            $remediation = "Share this finding and the affected endpoint with the owner of extension '$($Descriptor.id)' for next steps."
        }
    }
    $safeTable = $null
    if ($null -ne $Payload.table) { $safeTable = ConvertTo-VcfUpgradePrecheckSafeExtensionTable -Table $Payload.table }
    $result = New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status $Payload.status `
        -Blocking:$Descriptor.blocking -TargetComponent $Address -TargetType $TargetName -Summary $Payload.summary `
        -Detail $Payload.detail -Table $safeTable -Remediation $remediation -RemediationLink $remediationLink -ValidationCriteria $Descriptor.validationCriteria `
        -StartedAt $StartedAt -CompletedAt (Get-Date)
    if ($Descriptor.extensionApiVersion -eq 2) {
        Add-Member -InputObject $result -NotePropertyName RemediationIsPlainText -NotePropertyValue $true
    }
    return $result
}
function Invoke-VcfUpgradePrecheckExtensionAriaOpsSdkCommand {

    <#
        .SYNOPSIS
        Runs an Aria Operations SDK cmdlet against the active package endpoint.
        .DESCRIPTION
        Supplies the platform-managed Aria Operations connection as the SDK Server parameter.
        .PARAMETER EndpointId
        Endpoint ID from the package invocation.
        .PARAMETER CommandName
        Name of a VMware.Sdk.Vcf.Ops SDK cmdlet.
        .PARAMETER Parameters
        Named SDK parameters, excluding Server.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionAriaOpsSdkCommand -EndpointId $Invocation.target.endpointId -CommandName Invoke-VcfOpsGetCollectors -Parameters @{}
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EndpointId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CommandName,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Parameters
    )

    $session = $Script:VcfUpgradePrecheckExtensionAriaOpsSession
    if ($null -eq $session -or $session.EndpointId -cne $EndpointId) {
        throw [System.InvalidOperationException]::new('Aria Operations endpoint ID is not active for this extension invocation.')
    }
    if (@($Parameters.Keys) -icontains 'Server') {
        throw [System.InvalidOperationException]::new('The SDK Server parameter is managed by VCF Upgrade PreCheck.')
    }
    $command = Get-Command -Name $CommandName -Module VMware.Sdk.Vcf.Ops -CommandType Cmdlet -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        throw [System.InvalidOperationException]::new('The requested Aria Operations SDK cmdlet is unavailable.')
    }
    $boundParameters = @{}
    foreach ($key in $Parameters.Keys) { $boundParameters[$key] = $Parameters[$key] }
    $boundParameters.Server = $session.Connection
    $boundParameters.ErrorAction = 'Stop'
    return & $command @boundParameters
}
function Get-VcfUpgradePrecheckExtensionTargetIdentity {

    <#
        .SYNOPSIS
        Resolves the endpoint identity displayed in a partner result and invocation.
        .DESCRIPTION
        Uses the selected target for endpoint adapters and the current SDDC Manager otherwise.
        .PARAMETER SddcManagerAddress
        Current environment's SDDC Manager address.
        .PARAMETER Target
        Selected endpoint target, when one is required.
        .PARAMETER TargetType
        Target type declared by the validated package.
        .EXAMPLE
        Get-VcfUpgradePrecheckExtensionTargetIdentity -SddcManagerAddress 'sddc.example.com' -Target $target -TargetType 'ariaOperations'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [AllowNull()] [PSObject]$Target,
        [Parameter(Mandatory = $true)] [String]$TargetType
    )

    $address = $SddcManagerAddress
    $targetName = 'SDDC Manager'
    $displayName = $targetName
    if ($null -ne $Target) {
        switch -CaseSensitive ($TargetType) {
            'ariaOperationsForNetworks' { $address = $Target.Fqdn; $targetName = 'Aria Operations for Networks' }
            'ariaOperationsForLogs' { $address = $Target.Fqdn; $targetName = 'Aria Operations for Logs' }
            'ariaAutomation' { $address = $Target.Fqdn; $targetName = 'Aria Automation' }
            'vidm' { $address = $Target.Fqdn; $targetName = 'VMware Identity Manager (vIDM)' }
            'vCenter' { $address = $Target.Fqdn; $targetName = 'vCenter' }
            'ariaOperations' { $address = $Target.Fqdn; $targetName = 'Aria Operations' }
            'nsxManager' { $address = $Target.Fqdn; $targetName = 'NSX Manager' }
            'vcfOperations' { $address = $Target.Fqdn; $targetName = 'VCF Operations' }
            'fleetManager' { $address = $Target.Fqdn; $targetName = 'VCF Fleet Manager' }
        }
        if ($TargetType -cin @('ariaOperationsForNetworks', 'ariaOperationsForLogs', 'ariaAutomation', 'vidm', 'vCenter', 'ariaOperations', 'nsxManager', 'vcfOperations', 'fleetManager')) { $displayName = $Target.Name }
    }
    return [PSCustomObject]@{ Address = $address; TargetName = $targetName; DisplayName = $displayName }
}
function Connect-VcfUpgradePrecheckExtensionSdkTarget {

    <#
        .SYNOPSIS
        Establishes the selected vCenter or NSX Manager SDK session.
        .DESCRIPTION
        Uses the existing endpoint connection wrappers before loading partner code.
        .PARAMETER Context
        Current check context.
        .PARAMETER Target
        Selected endpoint target.
        .PARAMETER TargetType
        SDK target type declared by the package.
        .EXAMPLE
        Connect-VcfUpgradePrecheckExtensionSdkTarget -Context $Context -Target $target -TargetType 'nsxManager'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [AllowNull()] [PSObject]$Target,
        [Parameter(Mandatory = $true)] [ValidateSet('vCenter', 'nsxManager')] [String]$TargetType
    )

    if ($null -eq $Target -or [String]::IsNullOrWhiteSpace($Target.Fqdn)) {
        throw [System.InvalidOperationException]::new("$TargetType endpoint is missing.")
    }
    if ($TargetType -ceq 'vCenter') {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Target.Fqdn | Out-Null
    } else {
        Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $Target.Fqdn
    }
}
function New-VcfUpgradePrecheckExtensionRestSession {

    <#
        .SYNOPSIS
        Resolves the selected endpoint's private REST authentication session.
        .DESCRIPTION
        Uses the platform connector or credential source for the package target.
        .PARAMETER Context
        Current check context.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER EndpointId
        Selected endpoint ID.
        .PARAMETER Target
        Selected endpoint target; omitted for SDDC Manager.
        .EXAMPLE
        New-VcfUpgradePrecheckExtensionRestSession -Context $Context -Descriptor $descriptor -EndpointId 'nsx.example.com' -Target $target
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [String]$EndpointId,
        [AllowNull()] [PSObject]$Target
    )

    $session = $Target.Session
    if ($Descriptor.targetType -cin @('ariaAutomation', 'ariaOperations', 'vcfOperations')) {
        $session = $Target.CredentialInfo
    } elseif ($Descriptor.targetType -ceq 'vidm') {
        $session = [PSCustomObject]@{ Fqdn = $Target.Session.Fqdn; Port = $Target.Session.Port; SessionId = $Target.Session.Token; AuthorizationScheme = 'HZN'; AllowInsecureTls = $Target.Session.AllowInsecureTls }
    } elseif ($Descriptor.targetType -ceq 'fleetManager') {
        $session = [PSCustomObject]@{ Fqdn = $Target.Fqdn; Port = 443; Credential = $Target.Credential; AllowInsecureTls = $Context.AllowInsecureTls }
    } elseif ($Descriptor.targetType -ceq 'nsxManager') {
        $username = if ($Context.NsxManagerFqdn) { '' } else { 'admin' }
        $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType NSXT_MANAGER -AccountType SYSTEM -Fqdn $Target.Fqdn -Username $username
        $session = [PSCustomObject]@{ Fqdn = $Target.Fqdn; Port = 443; Credential = $credential; AllowInsecureTls = $Context.AllowInsecureTls }
    } elseif ($Descriptor.targetType -ceq 'vCenter') {
        $session = [PSCustomObject]@{ Context = $Context; Fqdn = $Target.Fqdn }
    } elseif ($Descriptor.targetType -ceq 'sddcManager') {
        $connection = $Context.SddcManagerConnection
        if ($null -eq $connection -or [String]::IsNullOrWhiteSpace([String]$connection.SessionSecret)) {
            throw [System.InvalidOperationException]::new('The SDDC Manager REST session is unavailable.')
        }
        $serviceUri = [Uri]$connection.ServiceUri
        if ($serviceUri.Scheme -cne 'https') { throw [System.InvalidOperationException]::new('The SDDC Manager REST service URI must use HTTPS.') }
        $session = [PSCustomObject]@{ Fqdn = $serviceUri.Host; Port = $serviceUri.Port; SessionId = $connection.SessionSecret; AllowInsecureTls = $Context.AllowInsecureTls }
    }
    return [PSCustomObject]@{ EndpointId = $EndpointId; TargetType = $Descriptor.targetType; Session = $session }
}
function Complete-VcfUpgradePrecheckExtensionGuestOsResult {

    <#
        .SYNOPSIS
        Marks a partner result incomplete when configured GuestOS nodes failed preflight.
        .PARAMETER Result
        Validated endpoint result.
        .PARAMETER GuestOsTarget
        Endpoint preflight outcome.
        .EXAMPLE
        Complete-VcfUpgradePrecheckExtensionGuestOsResult -Result $result -GuestOsTarget $guestOsTarget
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Result,
        [AllowNull()] [PSObject]$GuestOsTarget
    )

    if ($null -eq $GuestOsTarget -or $null -eq $GuestOsTarget.FailedNodes -or @($GuestOsTarget.FailedNodes).Count -eq 0) { return $Result }
    $failureDetail = 'GuestOS preflight failed for: ' + (@($GuestOsTarget.FailedNodes) -join '; ')
    $detail = (@($failureDetail, [String]$Result.Detail) | Where-Object { $_ }) -join "`n"
    while ([Text.Encoding]::UTF8.GetByteCount($detail) -gt 4096) { $detail = $detail.Substring(0, $detail.Length - 1) }
    $Result.Status = 'Error'
    $Result.Detail = $detail
    $Result.Remediation = (@('Resolve the reported GuestOS preflight errors and rerun the check.', $Result.Remediation) | Where-Object { $_ }) -join "`n"
    return $Result
}
function Get-VcfUpgradePrecheckExtensionPackageKind {

    <# .SYNOPSIS Classifies a package by its target type and single engine into the adapter flags the runtime branches on. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor)

    $targetType = $Descriptor.targetType
    $engine = $null
    if (@($Descriptor.engines).Count -eq 1) { $engine = $Descriptor.engines[0] }
    $kind = [ordered]@{
        Networks = $targetType -ceq 'ariaOperationsForNetworks' -and $engine -cin @('rest', 'guestOs')
        Logs = $targetType -ceq 'ariaOperationsForLogs' -and $engine -cin @('rest', 'guestOs')
        Automation = $targetType -ceq 'ariaAutomation' -and $engine -cin @('rest', 'guestOs')
        Vidm = $targetType -ceq 'vidm' -and $engine -cin @('rest', 'guestOs')
        Ops = $targetType -ceq 'ariaOperations' -and $engine -cin @('rest', 'guestOs')
        SddcGuestOs = $targetType -ceq 'sddcManager' -and $engine -ceq 'guestOs'
        VCenter = $targetType -ceq 'vCenter' -and $engine -cin @('vCenterSdk', 'rest', 'guestOs')
        AriaOpsSdk = $targetType -ceq 'ariaOperations' -and $engine -ceq 'ariaOperationsSdk'
        NsxSdk = $targetType -ceq 'nsxManager' -and $engine -ceq 'nsxSdk'
        NsxRest = $targetType -ceq 'nsxManager' -and $engine -ceq 'rest'
        SddcRest = $targetType -ceq 'sddcManager' -and $engine -ceq 'rest'
        VcfOpsSdk = $targetType -ceq 'vcfOperations' -and $engine -ceq 'vcfOperationsSdk'
        Vcf9ManagementRest = $targetType -cin @('vcfOperations', 'fleetManager') -and $engine -ceq 'rest'
        SddcSdk = $targetType -ceq 'sddcManager' -and $engine -ceq 'sddcManagerSdk'
        Engine = $engine
    }
    $kind.AriaRest = $kind.Networks -or $kind.Logs -or $kind.Automation -or $kind.Ops -or $kind.Vidm
    $kind.Supported = $kind.AriaRest -or $kind.SddcGuestOs -or $kind.VCenter -or $kind.AriaOpsSdk -or $kind.NsxSdk -or $kind.NsxRest -or $kind.SddcRest -or $kind.VcfOpsSdk -or $kind.Vcf9ManagementRest -or $kind.SddcSdk
    $kind.UsesGuestOs = $kind.SddcGuestOs -or (($kind.VCenter -or $kind.AriaRest) -and $engine -ceq 'guestOs')
    $kind.UsesSdkConnection = ($kind.VCenter -and $engine -cne 'guestOs') -or $kind.NsxSdk -or $kind.NsxRest
    $kind.UsesRestSession = (($kind.AriaRest -or $kind.VCenter) -and $engine -ceq 'rest') -or $kind.NsxRest -or $kind.SddcRest -or $kind.Vcf9ManagementRest
    return [PSCustomObject]$kind
}
function Assert-VcfUpgradePrecheckExtensionTargetReady {

    <# .SYNOPSIS Throws when the endpoint, connection or GuestOS preflight a package needs is missing or failed. #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Kind,
        [AllowNull()] [PSObject]$Target,
        [AllowNull()] [PSObject]$GuestOsTarget
    )

    if ($Kind.AriaRest -and $null -eq $Target) {
        throw [System.InvalidOperationException]::new('Aria REST endpoint is missing.')
    }
    if ($Kind.AriaRest -and $Target.ConnectError) {
        throw [System.InvalidOperationException]::new($Target.ConnectError)
    }
    if (($Kind.VcfOpsSdk -or $Kind.Vcf9ManagementRest) -and ($null -eq $Target -or $Target.ConnectError)) {
        $reason = 'VCF management endpoint is missing.'
        if ($null -ne $Target -and $Target.ConnectError) { $reason = $Target.ConnectError }
        throw [System.InvalidOperationException]::new($reason)
    }
    if (($Kind.AriaOpsSdk -or $Kind.VcfOpsSdk) -and ($null -eq $Target -or $Target.ConnectError -or $null -eq $Target.Connection)) {
        $reason = 'Operations endpoint or SDK connection is missing.'
        if ($null -ne $Target -and $Target.ConnectError) { $reason = $Target.ConnectError }
        throw [System.InvalidOperationException]::new($reason)
    }
    if ($Kind.UsesGuestOs -and ($null -eq $GuestOsTarget -or $GuestOsTarget.Error -or @($GuestOsTarget.NodeNames).Count -eq 0)) {
        $reason = 'GuestOS preflight did not provide a usable node.'
        if ($null -ne $GuestOsTarget -and $GuestOsTarget.Error) { $reason = $GuestOsTarget.Error }
        throw [System.InvalidOperationException]::new($reason)
    }
}
function Resolve-VcfUpgradePrecheckExtensionPackageScript {

    <# .SYNOPSIS Returns the check.ps1 path of a validated package after confirming it still resolves directly inside the extension root. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [String]$Root
    )

    $packagePath = Join-Path -Path $Root -ChildPath $Descriptor.packagePath
    $packageDirectory = [IO.DirectoryInfo]::new($packagePath)
    $resolved = $packageDirectory.ResolveLinkTarget($true)
    if ($null -ne $resolved) { $packageDirectory = [IO.DirectoryInfo]::new($resolved.FullName) }
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $comparison = [StringComparison]::Ordinal
    if ($IsWindows) { $comparison = [StringComparison]::OrdinalIgnoreCase }
    if (-not [String]::Equals($packageDirectory.Parent.FullName.TrimEnd([IO.Path]::DirectorySeparatorChar), $rootPath, $comparison)) {
        throw [System.InvalidOperationException]::new('Validated package path no longer resolves inside the extension root.')
    }
    return (Join-Path -Path $packagePath -ChildPath 'check.ps1')
}
function Add-VcfUpgradePrecheckExtensionInternalRouteNotice {

    <# .SYNOPSIS Appends a notice to the result detail when the package called unsupported internal routes. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Result,
        [AllowNull()] [String[]]$Routes
    )

    $distinct = @($Routes | Where-Object { $_ } | Select-Object -Unique)
    if ($distinct.Count -eq 0) { return $Result }
    $notice = 'Uses unsupported internal VCF Operations route(s): ' + ($distinct -join ', ') + '.'
    $detail = (@([String]$Result.Detail, $notice) | Where-Object { $_ }) -join "`n"
    while ([Text.Encoding]::UTF8.GetByteCount($detail) -gt 4096) { $detail = $detail.Substring(0, $detail.Length - 1) }
    $Result.Detail = $detail
    return $Result
}
function Invoke-VcfUpgradePrecheckExtensionPackage {

    <#
        .SYNOPSIS
        Invokes one validated partner package for one endpoint.
        .DESCRIPTION
        Validates the result contract and reports missing guidance as a contract error in package tests.
        Live scans preserve valid findings even when their guidance is missing or invalid.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [AllowNull()] [PSObject]$Target,
        [AllowNull()] [PSObject]$GuestOsTarget
    )

    $startedAt = Get-Date
    $kind = Get-VcfUpgradePrecheckExtensionPackageKind -Descriptor $Descriptor
    $identity = Get-VcfUpgradePrecheckExtensionTargetIdentity -SddcManagerAddress $SddcManagerAddress -Target $Target -TargetType $Descriptor.targetType
    $address = $identity.Address
    $targetName = $identity.TargetName
    $previousCheckId = $Script:VcfUpgradePrecheckCurrentCheckId
    $previousRestSession = $Script:VcfUpgradePrecheckExtensionRestSession
    $previousGuestOsSession = $Script:VcfUpgradePrecheckExtensionGuestOsSession
    $previousAriaOpsSession = $Script:VcfUpgradePrecheckExtensionAriaOpsSession
    $previousInternalRoutes = $Script:VcfUpgradePrecheckExtensionInternalRoutes
    $Script:VcfUpgradePrecheckCurrentCheckId = $Descriptor.id
    $Script:VcfUpgradePrecheckExtensionInternalRoutes = [System.Collections.Generic.List[String]]::new()
    try {
        if (-not $kind.Supported) {
            throw [System.InvalidOperationException]::new('This package requires an engine adapter that is not available yet.')
        }
        if ($Context.Mode -cnotin @($Descriptor.supportedEnvironmentTypes)) {
            return New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode
        }
        Assert-VcfUpgradePrecheckExtensionTargetReady -Kind $kind -Target $Target -GuestOsTarget $GuestOsTarget
        if ($kind.UsesSdkConnection) {
            Connect-VcfUpgradePrecheckExtensionSdkTarget -Context $Context -Target $Target -TargetType $Descriptor.targetType
        }
        $scriptPath = Resolve-VcfUpgradePrecheckExtensionPackageScript -Descriptor $Descriptor -Root $Root
        Write-LogMessage -Type INFO -Message "Running custom (partner) check '$($Descriptor.id)' from '$scriptPath' against $($Descriptor.targetType) '$address'."
        $endpointId = $address.ToLowerInvariant()
        $displayName = $identity.DisplayName
        if ($kind.UsesRestSession) {
            $Script:VcfUpgradePrecheckExtensionRestSession = New-VcfUpgradePrecheckExtensionRestSession -Context $Context -Descriptor $Descriptor -EndpointId $endpointId -Target $Target
        }
        if ($kind.AriaOpsSdk -or $kind.VcfOpsSdk) {
            $Script:VcfUpgradePrecheckExtensionAriaOpsSession = [PSCustomObject]@{ EndpointId = $endpointId; Connection = $Target.Connection }
        }
        $guestOsNodes = @()
        if ($kind.UsesGuestOs) {
            $guestOsNodes = @($GuestOsTarget.NodeNames)
            $Script:VcfUpgradePrecheckExtensionGuestOsSession = [PSCustomObject]@{
                EndpointId = $endpointId; NodeNames = $guestOsNodes; Address = $address
                Server = $GuestOsTarget.Server; Credential = $GuestOsTarget.Credential; Credentials = $GuestOsTarget.Credentials; Servers = $GuestOsTarget.Servers
            }
        }
        $parameterValues = [PSCustomObject]@{}
        if ($Descriptor.PSObject.Properties['parameterValues']) { $parameterValues = $Descriptor.parameterValues }
        $apiVersion = 1
        if ($Descriptor.extensionApiVersion -eq 2) { $apiVersion = 2 }
        $invocation = [PSCustomObject]@{
            extensionApiVersion = $apiVersion
            environmentType = $Context.Mode
            target = [PSCustomObject]@{ endpointId = $endpointId; targetType = $Descriptor.targetType; displayName = $displayName; address = $address }
            guestOsNodes = $guestOsNodes
            parameters = $parameterValues
        }
        $outputs = @(& { Param ($Path, $Invocation) . $Path; Invoke-PartnerCheck -Invocation $Invocation } $scriptPath $invocation)
        if ($outputs.Count -ne 1) { throw [System.InvalidOperationException]::new('Partner check must return exactly one result object.') }
        $issue = Test-VcfUpgradePrecheckExtensionPayload -Payload $outputs[0] -ExtensionApiVersion $apiVersion
        if ($issue) { throw [System.InvalidOperationException]::new($issue) }
        $payload = ConvertTo-VcfUpgradePrecheckExtensionMap -Value $outputs[0]
        if ($apiVersion -eq 2) {
            $nextStepIssue = Get-VcfUpgradePrecheckExtensionNextStepIssue -Payload $payload
            if ($nextStepIssue) {
                if ($env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID) {
                    return New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
                        -Blocking:$Descriptor.blocking -TargetComponent $address -TargetType $targetName -Summary $nextStepIssue `
                        -Remediation 'Update the partner check result and run the package test again.' -ValidationCriteria $Descriptor.validationCriteria `
                        -StartedAt $startedAt -CompletedAt (Get-Date)
                }
                Write-LogMessage -Type WARNING -Message "Partner check '$($Descriptor.id)' at '$address': $nextStepIssue"
            }
        }
        $result = ConvertTo-VcfUpgradePrecheckExtensionResult -Descriptor $Descriptor -Payload $payload -Address $address -TargetName $targetName -StartedAt $startedAt
        $result = Add-VcfUpgradePrecheckExtensionInternalRouteNotice -Result $result -Routes $Script:VcfUpgradePrecheckExtensionInternalRoutes
        return Complete-VcfUpgradePrecheckExtensionGuestOsResult -Result $result -GuestOsTarget $GuestOsTarget
    } catch {
        $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        Write-LogMessage -Type ERROR -Message "Partner check '$($Descriptor.id)' failed: $message"
        return New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
            -Blocking:$Descriptor.blocking -TargetComponent $address -TargetType $targetName -Summary 'Partner check could not complete.' `
            -Detail $message -Exception $message -ValidationCriteria $Descriptor.validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date)
    } finally {
        $Script:VcfUpgradePrecheckCurrentCheckId = $previousCheckId
        $Script:VcfUpgradePrecheckExtensionRestSession = $previousRestSession
        $Script:VcfUpgradePrecheckExtensionGuestOsSession = $previousGuestOsSession
        $Script:VcfUpgradePrecheckExtensionAriaOpsSession = $previousAriaOpsSession
        $Script:VcfUpgradePrecheckExtensionInternalRoutes = $previousInternalRoutes
    }
}
function Invoke-VcfUpgradePrecheckAriaExtensionTarget {

    <#
        .SYNOPSIS
        Runs a REST or GuestOS package for each selected Aria product endpoint.
        .DESCRIPTION
        Uses the product connector for REST and configured VM names for GuestOS; retains one result per endpoint.
        .PARAMETER Context
        Current check context.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER EndpointId
        Optional endpoint ID for a targeted package test.
        .PARAMETER Root
        Extension package root.
        .PARAMETER SddcManagerAddress
        Current environment's SDDC Manager address.
        .PARAMETER GuestOsEnabled
        Whether GuestOS-based checks are enabled for this run.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaExtensionTarget -Context $Context -Descriptor $descriptor -EndpointId '' -Root $root -SddcManagerAddress 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $false)] [String]$EndpointId = '',
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [Switch]$GuestOsEnabled
    )

    if ($Context.Mode -cnotin @($Descriptor.supportedEnvironmentTypes)) {
        return @(New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode)
    }
    $targets = @()
    $configuredEndpoints = @()
    if ($Descriptor.engines[0] -ceq 'guestOs') {
        switch ($Descriptor.targetType) {
            'ariaAutomation' { $configuredEndpoints = @($Context.AriaAutomationEndpoints) }
            'ariaOperations' { $configuredEndpoints = @($Context.AriaOpsEndpoints) }
            'ariaOperationsForLogs' { $configuredEndpoints = @($Context.AriaOpsForLogsEndpoints) }
            'ariaOperationsForNetworks' { $configuredEndpoints = @($Context.AriaOpsForNetworksEndpoints) }
            'vidm' { $configuredEndpoints = @($Context.VidmEndpoints) }
        }
        $targets = @($configuredEndpoints | Where-Object { $_ -and (-not $EndpointId -or $_.Fqdn -ieq $EndpointId) } |
            Group-Object -Property Fqdn | ForEach-Object {
                if ($_.Count -eq 1) {
                    [PSCustomObject]@{ Fqdn = $_.Group[0].Fqdn; Name = $_.Group[0].Name; ConnectError = ''; Endpoint = $_.Group[0] }
                } else {
                    $fqdn = $_.Name.ToLowerInvariant()
                    [PSCustomObject]@{ Fqdn = $fqdn; Name = $fqdn; ConnectError = 'Multiple appliance configurations reference this endpoint.'; Endpoint = $null }
                }
            })
    } elseif ($Descriptor.targetType -ceq 'ariaOperationsForNetworks') {
        $targets = @(Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context -EndpointId $EndpointId)
    } elseif ($Descriptor.targetType -ceq 'ariaOperationsForLogs') {
        $targets = @(Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context -EndpointId $EndpointId)
    } elseif ($Descriptor.targetType -ceq 'ariaAutomation') {
        $targets = @(Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context -EndpointId $EndpointId)
    } elseif ($Descriptor.targetType -ceq 'vidm') {
        $targets = @(Get-VcfUpgradePrecheckVidmTarget -Context $Context -EndpointId $EndpointId.ToLowerInvariant())
    } elseif ($Descriptor.targetType -ceq 'ariaOperations') {
        $targets = @(Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context -EndpointId $EndpointId)
    }
    $results = [System.Collections.Generic.List[Object]]::new()
    $componentName = switch ($Descriptor.targetType) { 'ariaOperations' { 'Aria Operations' } 'ariaOperationsForLogs' { 'Aria Operations for Logs' } 'ariaOperationsForNetworks' { 'Aria Operations for Networks' } 'vidm' { 'VMware Identity Manager (vIDM)' } default { 'Aria Automation' } }
    if ($targets.Count -eq 0) {
        if ($EndpointId) {
            return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
                -Blocking:$Descriptor.blocking -Component $componentName -TargetComponent $EndpointId -TargetType $componentName `
                -Summary 'Selected endpoint is no longer available.' -Detail "Discover $componentName endpoints again before testing this package." `
                -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
        }
        return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Skipped `
            -Blocking:$Descriptor.blocking -Component $componentName -TargetType $componentName `
            -Summary "No $componentName endpoint is configured for this environment." -SkipReasonTag "$componentName not configured" `
            -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
    }
    $guestUsername = if ($Descriptor.targetType -ceq 'ariaOperationsForNetworks') { 'support' } else { 'root' }
    foreach ($target in $targets) {
        $guestOsTarget = $null
        if ($Descriptor.engines[0] -ceq 'guestOs') {
            if ($target.ConnectError) {
                $results.Add((New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
                    -Blocking:$Descriptor.blocking -Component $componentName -TargetComponent $target.Fqdn -TargetType $componentName `
                    -Summary $target.ConnectError -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date)))
                continue
            }
            $guestOsTarget = Get-VcfUpgradePrecheckExtensionAriaGuestOsTarget -ComponentName $componentName -Context $Context -Endpoint $target.Endpoint -GuestOsEnabled:$GuestOsEnabled.IsPresent -Username $guestUsername
        }
        $results.Add((Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context -SddcManagerAddress $SddcManagerAddress -Target $target -GuestOsTarget $guestOsTarget))
    }
    return $results.ToArray()
}
function Invoke-VcfUpgradePrecheckAriaOpsExtensionTarget {

    <#
        .SYNOPSIS
        Runs an Aria Operations SDK package against its selected endpoints.
        .DESCRIPTION
        Resolves endpoint connections individually and retains one result per endpoint.
        .PARAMETER Context
        Current check context.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER EndpointId
        Optional endpoint ID for a targeted package test.
        .PARAMETER Root
        Extension package root.
        .PARAMETER SddcManagerAddress
        Current environment's SDDC Manager address.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaOpsExtensionTarget -Context $Context -Descriptor $descriptor -EndpointId '' -Root $root -SddcManagerAddress 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $false)] [String]$EndpointId = '',
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress
    )

    $results = [System.Collections.Generic.List[Object]]::new()
    $targets = @(Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context -EndpointId $EndpointId)
    if ($targets.Count -eq 0) {
        if ($EndpointId) {
            return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
                -Blocking:$Descriptor.blocking -Component 'Aria Operations' -TargetComponent $EndpointId -TargetType 'Aria Operations' `
                -Summary 'Selected endpoint is no longer available.' -Detail 'Discover Aria Operations endpoints again before testing this package.' `
                -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
        }
        return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Skipped `
            -Blocking:$Descriptor.blocking -Component 'Aria Operations' -TargetType 'Aria Operations' `
            -Summary 'No Aria Operations endpoint is configured for this environment.' -SkipReasonTag 'Aria Ops not configured' `
            -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
    }
    foreach ($target in $targets) {
        $results.Add((Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context -SddcManagerAddress $SddcManagerAddress -Target $target))
    }
    return $results.ToArray()
}
function Invoke-VcfUpgradePrecheckNsxExtensionTarget {

    <#
        .SYNOPSIS
        Resolves and runs an NSX package for the primary NSX Manager.
        .DESCRIPTION
        Checks the selected endpoint against current discovery before connecting.
        .PARAMETER Context
        Current check context.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER EndpointId
        Optional endpoint ID for a targeted package test.
        .PARAMETER Root
        Extension package root.
        .PARAMETER SddcManagerAddress
        Current environment's SDDC Manager address.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckNsxExtensionTarget -Context $Context -Descriptor $descriptor -EndpointId '' -Root $root -SddcManagerAddress 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $false)] [String]$EndpointId = '',
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress
    )

    if ($Context.Mode -cnotin @($Descriptor.supportedEnvironmentTypes)) {
        return New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode
    }
    if ($Context.Mode -ceq 'vSphere' -and [String]::IsNullOrWhiteSpace($Context.NsxManagerFqdn)) {
        return New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Skipped `
            -Blocking:$Descriptor.blocking -Component 'NSX Manager' -TargetType 'NSX Manager' `
            -Summary 'No NSX Manager is configured for this environment.' -SkipReasonTag 'NSX Manager not configured' `
            -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date)
    }
    try {
        $fqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
        if ($EndpointId -and $fqdn -ine $EndpointId) {
            throw [System.InvalidOperationException]::new('Selected NSX Manager endpoint is no longer available. Discover the management domain again.')
        }
    } catch {
        $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        return New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
            -Blocking:$Descriptor.blocking -TargetComponent $EndpointId -TargetType 'NSX Manager' -Summary 'NSX Manager discovery failed.' `
            -Detail $message -Exception $message -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date)
    }
    $target = [PSCustomObject]@{ Fqdn = $fqdn; Name = 'NSX Manager' }
    return Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context -SddcManagerAddress $SddcManagerAddress -Target $target
}
function New-VcfUpgradePrecheckExtensionModeSkippedResult {

    <#
        .SYNOPSIS
        Creates the result for a package unsupported in the current environment mode.
        .DESCRIPTION
        Uses the package's blocking and validation metadata in a Skipped result.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER Mode
        Current environment mode.
        .EXAMPLE
        New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $descriptor -Mode 'vSphere'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [String]$Mode
    )

    $componentName = switch ($Descriptor.targetType) {
        'ariaOperationsForNetworks' { 'Aria Operations for Networks' }
        'ariaOperationsForLogs' { 'Aria Operations for Logs' }
        'ariaAutomation' { 'Aria Automation' }
        'vidm' { 'VMware Identity Manager (vIDM)' }
        'ariaOperations' { 'Aria Operations' }
        'nsxManager' { 'NSX Manager' }
        'vCenter' { 'vCenter' }
        'vcfOperations' { 'VCF Operations' }
        'fleetManager' { 'VCF Fleet Manager' }
        default { 'SDDC Manager' }
    }
    return New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Skipped `
        -Blocking:$Descriptor.blocking -Component $componentName -TargetType $componentName `
        -Summary 'Not applicable in this environment mode.' -SkipReasonTag "Not applicable in $Mode mode" `
        -Detail "Package does not support $Mode." -ValidationCriteria $Descriptor.validationCriteria `
        -StartedAt (Get-Date) -CompletedAt (Get-Date)
}
function Invoke-VcfUpgradePrecheckVCenterExtensionTarget {

    <#
        .SYNOPSIS
        Runs a vCenter package once for each discovered vCenter, or only for the endpoint chosen for a package test.
        .PARAMETER Context
        Current check context.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER Root
        Extension package root.
        .PARAMETER SddcManagerAddress
        Current environment's SDDC Manager address.
        .PARAMETER GuestOsEnabled
        Whether GuestOS-based checks are enabled for this run.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVCenterExtensionTarget -Context $Context -Descriptor $descriptor -Root $root -SddcManagerAddress 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [Switch]$GuestOsEnabled
    )

    if ($Context.Mode -cnotin @($Descriptor.supportedEnvironmentTypes)) {
        return @(New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode)
    }
    try {
        $vcenterFqdns = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
    } catch {
        $message = Protect-VcfUpgradePrecheckLogMessage -Message $_.Exception.Message
        return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
            -Blocking:$Descriptor.blocking -Summary 'vCenter discovery failed.' -Detail $message -Exception $message `
            -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
    }
    $testEndpointId = $env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID
    if ($testEndpointId -and $testEndpointId -notin $vcenterFqdns) {
        return @(New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Error `
            -Blocking:$Descriptor.blocking -TargetComponent $testEndpointId -TargetType 'vCenter' `
            -Summary 'Selected vCenter endpoint is no longer available.' `
            -Detail 'Discover workload domains again before testing this package.' `
            -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date))
    }
    $results = [System.Collections.Generic.List[Object]]::new()
    $isVcf5 = $Context.Mode -ceq 'VCF5'
    foreach ($fqdn in $vcenterFqdns) {
        if ($testEndpointId -and $fqdn -ine $testEndpointId) { continue }
        $guestOsTarget = $null
        if ($Descriptor.engines[0] -eq 'guestOs') { $guestOsTarget = Get-VcfUpgradePrecheckExtensionVCenterGuestOsTarget -Context $Context -Fqdn $fqdn -GuestOsEnabled:$GuestOsEnabled.IsPresent }
        $result = Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context `
            -SddcManagerAddress $SddcManagerAddress -Target ([PSCustomObject]@{ Fqdn = $fqdn; Name = $fqdn }) -GuestOsTarget $guestOsTarget
        if ($isVcf5) {
            $result.Domain = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $fqdn
            $result.DomainType = Get-VcfUpgradePrecheckVCenterDomainType -Context $Context -Fqdn $fqdn
        }
        $results.Add($result)
    }
    return $results.ToArray()
}
function Invoke-VcfUpgradePrecheckExtensionDescriptor {

    <#
        .SYNOPSIS
        Runs one validated partner package in the current scan context.
        .DESCRIPTION
        Dispatches the package to the appropriate endpoint or manager handler and returns its findings.
        .PARAMETER Context
        The current scan context.
        .PARAMETER Descriptor
        The validated partner package.
        .PARAMETER GuestOsEnabled
        Allows guest OS checks where the selected environment has enabled them.
        .PARAMETER Root
        The trusted extension root used for the selected batch.
        .PARAMETER SddcManagerAddress
        The manager or standalone vCenter address for the current scan.
        .PARAMETER SkipManagement
        Skips manager checks when the management domain is outside the requested scope.
        .PARAMETER SkipReason
        The reason for excluding the management domain.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckExtensionDescriptor -Context $context -Descriptor $descriptor -Root $root -SddcManagerAddress 'sddc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Descriptor,
        [Parameter()] [Switch]$GuestOsEnabled,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [Parameter()] [Switch]$SkipManagement,
        [Parameter()] [String]$SkipReason = ''
    )

    if ($Descriptor.targetType -cin @('vcfOperations', 'fleetManager')) {
        if ($Context.Mode -cne 'VCF9') { New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode }
        return
    }
    if ($SkipManagement.IsPresent -and $Descriptor.targetType -eq 'sddcManager') {
        New-VcfUpgradePrecheckResult -CheckId $Descriptor.id -Area Custom -DisplayName $Descriptor.displayName -Status Skipped `
            -Blocking:$Descriptor.blocking -Component 'SDDC Manager' -TargetComponent $SddcManagerAddress -TargetType 'SDDC Manager' `
            -Summary 'Management domain is outside the selected scope.' -SkipReasonTag 'Outside selected scope' `
            -Detail $SkipReason -ValidationCriteria $Descriptor.validationCriteria -StartedAt (Get-Date) -CompletedAt (Get-Date)
    } elseif ($Descriptor.targetType -in @('ariaOperationsForNetworks', 'ariaOperationsForLogs', 'ariaAutomation', 'ariaOperations', 'vidm') -and @($Descriptor.engines).Count -eq 1 -and $Descriptor.engines[0] -in @('rest', 'guestOs')) {
        Invoke-VcfUpgradePrecheckAriaExtensionTarget -Context $Context -Descriptor $Descriptor `
            -EndpointId $env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID -Root $Root -SddcManagerAddress $SddcManagerAddress -GuestOsEnabled:$GuestOsEnabled.IsPresent
    } elseif ($Descriptor.targetType -eq 'ariaOperations' -and @($Descriptor.engines).Count -eq 1 -and $Descriptor.engines[0] -eq 'ariaOperationsSdk') {
        if ($Context.Mode -cnotin @($Descriptor.supportedEnvironmentTypes)) {
            New-VcfUpgradePrecheckExtensionModeSkippedResult -Descriptor $Descriptor -Mode $Context.Mode
        } else {
            Invoke-VcfUpgradePrecheckAriaOpsExtensionTarget -Context $Context -Descriptor $Descriptor `
                -EndpointId $env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID -Root $Root -SddcManagerAddress $SddcManagerAddress
        }
    } elseif ($Descriptor.targetType -eq 'nsxManager' -and @($Descriptor.engines).Count -eq 1 -and $Descriptor.engines[0] -in @('nsxSdk', 'rest')) {
        Invoke-VcfUpgradePrecheckNsxExtensionTarget -Context $Context -Descriptor $Descriptor `
            -EndpointId $env:VCF_UPGRADE_PRECHECK_EXTENSION_TEST_ENDPOINT_ID -Root $Root -SddcManagerAddress $SddcManagerAddress
    } elseif ($Descriptor.targetType -eq 'vCenter' -and @($Descriptor.engines).Count -eq 1 -and $Descriptor.engines[0] -in @('vCenterSdk', 'rest', 'guestOs')) {
        Invoke-VcfUpgradePrecheckVCenterExtensionTarget -Context $Context -Descriptor $Descriptor `
            -Root $Root -SddcManagerAddress $SddcManagerAddress -GuestOsEnabled:$GuestOsEnabled.IsPresent
    } elseif ($Descriptor.targetType -eq 'sddcManager' -and @($Descriptor.engines).Count -eq 1 -and $Descriptor.engines[0] -eq 'guestOs') {
        $guestOsTarget = $null
        if ($Context.Mode -cin @($Descriptor.supportedEnvironmentTypes)) {
            $guestOsTarget = Get-VcfUpgradePrecheckExtensionSddcGuestOsTarget -Context $Context -SddcManagerAddress $SddcManagerAddress -GuestOsEnabled:$GuestOsEnabled.IsPresent
        }
        Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context -SddcManagerAddress $SddcManagerAddress -GuestOsTarget $guestOsTarget
    } else {
        Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $Descriptor -Root $Root -Context $Context -SddcManagerAddress $SddcManagerAddress
    }
}
function Invoke-VcfUpgradePrecheckSelectedExtension {

        <#
        .SYNOPSIS
        Revalidates and runs selected partner packages without blocking first-party checks.
        .DESCRIPTION
        Validates the selected packages together before dispatching them in order.
        .PARAMETER Context
        The current scan context.
        .PARAMETER GuestOsEnabled
        Allows guest OS checks where the selected environment has enabled them.
        .PARAMETER SddcManagerAddress
        The manager or standalone vCenter address for the current scan.
        .PARAMETER SelectedIds
        The partner package IDs selected for this scan.
        .PARAMETER SkipManagement
        Skips manager checks when the management domain is outside the requested scope.
        .PARAMETER SkipReason
        The reason for excluding the management domain.
        .PARAMETER StreamManagerResults
        Emits each VCF 9 manager package's findings before marking that package complete.
        .PARAMETER StreamPackageUpdates
        Emits each package's findings and diagnostics for publication by the VCF 5 or vSphere orchestrator.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckSelectedExtension -Context $context -SddcManagerAddress 'sddc.example.com' -SelectedIds 'custom.example.nsx'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Switch]$GuestOsEnabled,
        [Parameter(Mandatory = $true)] [String]$SddcManagerAddress,
        [Parameter(Mandatory = $true)] [String[]]$SelectedIds,
        [Parameter()] [Switch]$SkipManagement,
        [Parameter()] [String]$SkipReason = '',
        [Parameter()] [Switch]$StreamManagerResults,
        [Parameter()] [Switch]$StreamPackageUpdates
    )

    $results = [System.Collections.Generic.List[Object]]::new()
    $response = Get-VcfUpgradePrecheckExtensionValidation -SelectedIds $SelectedIds
    if ($null -eq $response) {
        Write-LogMessage -Type ERROR -Message 'Partner extension validation service failed; selected partner checks were not loaded.'
        foreach ($id in $SelectedIds) {
            $results.Add((New-VcfUpgradePrecheckResult -CheckId $id -Area Custom -DisplayName $id -Status Error `
                -Summary 'Partner check could not start.' -Exception 'Partner extension validation service failed.' -StartedAt (Get-Date) -CompletedAt (Get-Date)))
        }
        if ($StreamManagerResults.IsPresent) { return $results.ToArray() }
        return [PSCustomObject]@{ Results = $results.ToArray(); Diagnostics = @() }
    }
    if ($response.settings.status -ne 'Valid') {
        Write-LogMessage -Type ERROR -Message 'Partner extension settings are invalid; selected partner checks were not loaded.'
        if ($StreamManagerResults.IsPresent) { return $results.ToArray() }
        return [PSCustomObject]@{ Results = @(); Diagnostics = @($response.diagnostics) }
    }
    try {
        $root = Get-VcfUpgradePrecheckExtensionRoot
    } catch {
        Write-LogMessage -Type ERROR -Message "Could not resolve the extension root: $($_.Exception.Message)"
        foreach ($id in $SelectedIds) {
            $results.Add((New-VcfUpgradePrecheckResult -CheckId $id -Area Custom -DisplayName $id -Status Error `
                -Summary 'Partner check could not start.' -Exception 'Extension root could not be resolved.' -StartedAt (Get-Date) -CompletedAt (Get-Date)))
        }
        if ($StreamManagerResults.IsPresent) { return $results.ToArray() }
        return [PSCustomObject]@{ Results = $results.ToArray(); Diagnostics = @($response.diagnostics) }
    }
    Write-LogMessage -Type INFO -Message "Running $(@($response.validPackages).Count) custom (partner) check(s) from extension root '$root': $(@($response.validPackages).id -join ', ')"
    $packages = @($response.validPackages)
    $diagnostics = @($response.diagnostics)
    for ($packageIndex = 0; $packageIndex -lt $packages.Count; $packageIndex++) {
        $descriptor = $packages[$packageIndex]
        if ($StreamManagerResults.IsPresent) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check ([PSCustomObject]@{ Id = $descriptor.id; DisplayName = $descriptor.displayName })
        } elseif ($StreamPackageUpdates.IsPresent -and $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
            Write-VcfUpgradePrecheckCheckProgress -Index ($packageIndex + 1) -Total $packages.Count -CheckId $descriptor.id -DisplayName $descriptor.displayName
        }
        $findings = @(Invoke-VcfUpgradePrecheckExtensionDescriptor -Context $Context -Descriptor $descriptor -Root $root `
            -SddcManagerAddress $SddcManagerAddress -GuestOsEnabled:$GuestOsEnabled.IsPresent -SkipManagement:$SkipManagement.IsPresent -SkipReason $SkipReason)
        if ($StreamManagerResults.IsPresent) {
            $findings
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.id
        } elseif ($StreamPackageUpdates.IsPresent) {
            [PSCustomObject]@{ CheckId = $descriptor.id; Results = $findings; Diagnostics = $diagnostics }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.id
        } else {
            $results.AddRange($findings)
        }
    }
    if ($StreamManagerResults.IsPresent -or ($StreamPackageUpdates.IsPresent -and $packages.Count -gt 0)) { return }
    return [PSCustomObject]@{ Results = $results.ToArray(); Diagnostics = $diagnostics }
}
#endregion Partner extension runtime
