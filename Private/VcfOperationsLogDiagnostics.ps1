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
#region Explicit VCF Operations Log Management diagnostics

function Invoke-VcfUpgradePrecheckOpsLogManagementWrite {
    <#
        .SYNOPSIS
        Submits a sample event or runs the Log Management forwarder test.
        .DESCRIPTION
        Uses the scoped token and strips response details from failures.
        .PARAMETER AllowInsecureTls
        Allows an untrusted certificate on the Log Management API connection.
        .PARAMETER Body
        JSON request for the selected diagnostic.
        .PARAMETER Path
        Log Management API path for sending the diagnostic.
        .PARAMETER Session
        Log Management endpoint and scoped token.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOpsLogManagementWrite -Session $session -Path '/api/v2/events' -Body $sampleJson
        .NOTES
        An ambiguous response may follow a successful send. The request is never retried.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Body,
        [Parameter(Mandatory = $true)] [ValidateSet('/api/v2/events', '/api/v2/logs/forwarders/test')] [String]$Path,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $parameters = @{
        Uri = "$($Session.Endpoint)$Path"; Method = 'Post'; Body = $Body
        Headers = @{ 'X-JWT-Token' = $Session.Token }; ContentType = 'application/json'
        MaximumRedirection = 0; TimeoutSec = 30; ErrorAction = 'Stop'
        SkipCertificateCheck = $AllowInsecureTls.IsPresent
    }
    try {
        return Invoke-RestMethod @parameters
    } catch {
        $statusCode = [Int]$_.Exception.Response.StatusCode
        if ($statusCode -in @(401, 403)) {
            throw [UnauthorizedAccessException]::new('Log Management denied the test request. Verify your Operations account permissions.')
        }
        if ($statusCode -in @(404, 405)) {
            throw [NotSupportedException]::new('This Log Management endpoint does not expose the requested diagnostic API.')
        }
        if ($statusCode -eq 502 -and $Path -eq '/api/v2/logs/forwarders/test' -and $_.ErrorDetails.Message) {
            try {
                $errorBody = ConvertFrom-Json -InputObject $_.ErrorDetails.Message -AsHashtable -ErrorAction Stop
            } catch {
                $errorBody = $null
            }
            if ($errorBody -is [Collections.IDictionary] -and $errorBody.errorCode -ceq 'SSL_ERROR') {
                $message = 'Log Management could not complete the TLS handshake with the destination.'
                if ($errorBody.errorMessage -match 'certificate not trusted') {
                    $message = 'Log Management did not trust the destination certificate.'
                }
                throw [Security.Authentication.AuthenticationException]::new($message)
            }
        }
        throw [InvalidOperationException]::new('Log Management did not confirm the test request. Check the service and destination before running the test again.')
    }
}
function Invoke-VcfUpgradePrecheckOpsLogForwardingTest {
    <#
        .SYNOPSIS
        Sends a test message to a configured forwarder and reports TLS evidence.
        .DESCRIPTION
        Resolves a single forwarder by name and tests its existing settings.
        .PARAMETER AllowInsecureTls
        Allows an untrusted certificate on the Log Management API connection.
        .PARAMETER ForwarderName
        Exact name of the configured forwarder.
        .PARAMETER Session
        Log Management endpoint and scoped token.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOpsLogForwardingTest -Session $session -ForwarderName 'Security syslog'
        .NOTES
        Only the destination can confirm receipt of the test message.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ForwarderName,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $result = [PSCustomObject]@{
        Diagnostic = 'Forwarder test'; Status = 'Error'; Forwarder = $ForwarderName
        Destination = $null; Port = $null; Tls = 'Unverified'; Finding = $null
    }
    try {
        $inventory = Invoke-VcfUpgradePrecheckOpsLogManagementRead -Session $Session -AllowInsecureTls:$AllowInsecureTls.IsPresent
        if ($inventory -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('Log Management returned an invalid forwarder inventory.')
        }
        $selectedForwarders = @($inventory | Where-Object { $_.name -ceq $ForwarderName })
        if ($selectedForwarders.Count -ne 1) {
            throw [IO.InvalidDataException]::new('Select a unique forwarder by its exact name in Log Management.')
        }
        $forwarder = $selectedForwarders[0]
        $transport = $forwarder.transportProtocol ?? 'TCP'
        if ($forwarder.host -isnot [String] -or [Uri]::CheckHostName($forwarder.host) -eq [UriHostNameType]::Unknown -or
            ($forwarder.port -isnot [Int] -and $forwarder.port -isnot [Long]) -or $forwarder.port -lt 1 -or $forwarder.port -gt 65535 -or
            $forwarder.sslEnabled -isnot [Bool] -or $forwarder.protocol -cnotin @('SYSLOG', 'RAW', 'RAWPLUS') -or
            $transport -cnotin @('TCP', 'TCP_OCTET', 'UDP') -or ($transport -eq 'UDP' -and $forwarder.sslEnabled)) {
            throw [IO.InvalidDataException]::new('The selected forwarder has invalid destination, protocol, or TLS settings.')
        }
        $result.Destination = $forwarder.host
        $result.Port = $forwarder.port
        if (-not $forwarder.sslEnabled) { $result.Tls = 'Disabled' }
        # Sending the certificate would allow Log Management to save it to its trust store.
        $settings = @{
            name = $forwarder.name; host = $forwarder.host; port = $forwarder.port
            protocol = $forwarder.protocol; transportProtocol = $transport; sslEnabled = $forwarder.sslEnabled
        }
        $body = ConvertTo-Json -InputObject $settings -Compress
        $null = Invoke-VcfUpgradePrecheckOpsLogManagementWrite -Session $Session -Path '/api/v2/logs/forwarders/test' -Body $body -AllowInsecureTls:$AllowInsecureTls.IsPresent
        $result.Status = 'Pass'
        $result.Finding = 'Log Management reports that it sent the test message. Check the destination to confirm receipt.'
        if ($forwarder.sslEnabled) { $result.Tls = 'Verified' }
    } catch [Security.Authentication.AuthenticationException] {
        $result.Tls = 'Failed'
        $result.Finding = $_.Exception.Message
    } catch {
        $result.Finding = $_.Exception.Message
    }
    return $result
}
function Invoke-VcfUpgradePrecheckOpsLogIngestionTest {
    <#
        .SYNOPSIS
        Submits one sample event and checks that it becomes searchable.
        .DESCRIPTION
        Searches for the exact sample text with a bounded wait for indexing.
        .PARAMETER AllowInsecureTls
        Allows an untrusted certificate on the Log Management API connection.
        .PARAMETER Session
        Log Management endpoint and scoped token.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOpsLogIngestionTest -Session $session
        .NOTES
        Existing forwarding and alert rules may match the sample.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $sampleId = [Guid]::NewGuid().ToString('N')
    $sampleText = "VCF Upgrade PreCheck Log Management diagnostic $sampleId"
    $now = [DateTimeOffset]::UtcNow
    $result = [PSCustomObject]@{
        Diagnostic = 'Ingestion and search'; Status = 'Error'; SampleId = $sampleId; Finding = $null
    }
    $body = ConvertTo-Json -InputObject @(@{ text = $sampleText; timestamp = $now.ToUnixTimeMilliseconds() }) -Compress
    $query = @{
        size = 1
        query = @{ bool = @{ filter = @(
            @{ range = @{ logTimestamp = @{
                gte = [String]$now.AddMinutes(-1).ToUnixTimeMilliseconds()
                lte = [String]$now.AddMinutes(5).ToUnixTimeMilliseconds()
            } } }
            @{ match_phrase = @{ originalText = $sampleText } }
        ) } }
    }
    try {
        $accepted = Invoke-VcfUpgradePrecheckOpsLogManagementWrite -Session $Session -Path '/api/v2/events' -Body $body -AllowInsecureTls:$AllowInsecureTls.IsPresent
        if ($accepted.status -cne 'ok' -or ($accepted.received -isnot [Int] -and $accepted.received -isnot [Long]) -or $accepted.received -ne 1) {
            throw [IO.InvalidDataException]::new('Log Management did not acknowledge ingestion of exactly one sample event.')
        }
        for ($attempt = 0; $attempt -lt 6; $attempt++) {
            if ($attempt -gt 0) { Start-Sleep -Seconds 5 }
            $search = Invoke-VcfUpgradePrecheckOpsLogManagementRead -Session $Session -Query $query -AllowInsecureTls:$AllowInsecureTls.IsPresent
            if ($search.timedOut -or $search.failureReason -or $search.failureMessage -or $search.events.hits -isnot [Collections.IList]) {
                throw [IO.InvalidDataException]::new('Log Management returned incomplete search results for the sample event.')
            }
            if ($sampleText -cin $search.events.hits.msgContent.originalText) {
                $result.Status = 'Pass'
                $result.Finding = 'Log Management accepted the sample event and returned it in search.'
                return $result
            }
        }
        $result.Status = 'Warning'
        $result.Finding = "Log Management accepted the sample event. The event did not appear in six search attempts. Search Log Management again for SampleId $sampleId. If it is still missing, verify the ingestion path, resolve any reported issue, and rerun the diagnostic."
    } catch {
        $result.Finding = $_.Exception.Message
    }
    return $result
}
function Invoke-VcfUpgradePrecheckLogManagementDiagnostic {
    <#
        .SYNOPSIS
        Runs one active VCF 9.1 Log Management diagnostic.
        .DESCRIPTION
        Sends one forwarder test message or ingests one sample and checks that you can search for it.
        .PARAMETER AllowInsecureTls
        Allows an untrusted Log Management API certificate. The forwarder still uses its configured trust.
        .PARAMETER Connection
        Authenticated VCF Operations connection from Connect-VcfOpsServer.
        .PARAMETER ForwarderName
        Exact name of one forwarder to test.
        .PARAMETER Ingestion
        Sends one sample event and searches for it in Log Management.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckLogManagementDiagnostic -Connection $opsConnection -ForwarderName 'Security syslog'
        .EXAMPLE
        Invoke-VcfUpgradePrecheckLogManagementDiagnostic -Connection $opsConnection -Ingestion
        .NOTES
        Both diagnostics can create logs or trigger existing alert rules.
    #>

    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true, ParameterSetName = 'Forwarder')] [ValidateNotNullOrEmpty()] [String]$ForwarderName,
        [Parameter(Mandatory = $true, ParameterSetName = 'Ingestion')] [ValidateScript({ $_.IsPresent })] [Switch]$Ingestion
    )

    $target = 'VCF Operations Log Management'
    $action = 'Submit one sample event and search for it'
    if (-not $Ingestion.IsPresent) {
        $target = $ForwarderName
        $action = 'Send one Log Management forwarding test message'
    }
    if (-not $PSCmdlet.ShouldProcess($target, $action)) { return }

    $session = New-VcfUpgradePrecheckOpsLogManagementSession -Connection $Connection
    if ($PSCmdlet.ParameterSetName -eq 'Forwarder') {
        return Invoke-VcfUpgradePrecheckOpsLogForwardingTest -Session $session -ForwarderName $ForwarderName -AllowInsecureTls:$AllowInsecureTls.IsPresent
    }
    return Invoke-VcfUpgradePrecheckOpsLogIngestionTest -Session $session -AllowInsecureTls:$AllowInsecureTls.IsPresent
}
#endregion
