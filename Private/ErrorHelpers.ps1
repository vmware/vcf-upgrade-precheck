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
#region Error Helpers

function Get-VcfExceptionDetail {

    <#
        .SYNOPSIS
        Extracts the full exception chain and any REST/HTTP detail from a caught error.

        .DESCRIPTION
        PowerCLI/VCF SDK cmdlets frequently throw a generic top-level exception (for example
        "value ('-1') must be a non-negative value. (Parameter 'value')" from Invoke-VcfGetResult)
        whose real cause is only visible in $_.Exception.InnerException, $_.ErrorDetails.Message
        (the REST response body), or $_.Exception.Response.StatusCode. Reading only
        $_.Exception.Message during a live customer session hides that detail, making the error
        hard to diagnose from logs alone. This walks the full InnerException chain and pulls in
        any REST-specific fields so callers can log one line with everything available. HTTP
        status comes from typed response/direct properties along the chain, never message text.

        .PARAMETER ErrorRecord
        The ErrorRecord from a catch block (normally $_).

        .OUTPUTS
        [PSCustomObject] with PSTypeName 'VcfUpgradePrecheck.ExceptionDetail': Message (InnerException
        chain joined with ' | '), ExceptionTypes (matching chain of .NET type names),
        ResponseBody ($_.ErrorDetails.Message or $null), HttpStatusCode (Int or $null), and
        FullDetail (Message plus ResponseBody/HttpStatusCode when present, for DEBUG logging).

        .EXAMPLE
        try {
            Invoke-VcfGetResult -RunId $runId -ErrorAction Stop
        } catch {
            $detail = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -Message "Invoke-VcfGetResult failed for run `"$runId`": $($detail.FullDetail)"
            Write-LogMessage -Type ERROR -Message "Invoke-VcfGetResult failed for run `"$runId`": $($detail.Message)"
        }
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNull()] [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $messages = [System.Collections.Generic.List[String]]::new()
    $exceptionTypes = [System.Collections.Generic.List[String]]::new()
    $httpStatusCode = $null
    $currentException = $ErrorRecord.Exception
    while ($currentException) {
        $messages.Add($currentException.Message)
        $exceptionTypes.Add($currentException.GetType().FullName)
        if ($null -eq $httpStatusCode) {
            $statusValue = $null
            if ($currentException.PSObject.Properties['StatusCode']) { $statusValue = $currentException.StatusCode }
            elseif ($currentException.PSObject.Properties['Response'] -and $null -ne $currentException.Response -and
                $currentException.Response.PSObject.Properties['StatusCode']) { $statusValue = $currentException.Response.StatusCode }
            $parsedStatus = 0
            if ($statusValue -is [System.Net.HttpStatusCode]) { $parsedStatus = [Int]$statusValue }
            else { $null = [Int]::TryParse([String]$statusValue, [Ref]$parsedStatus) }
            if ($parsedStatus -ge 100 -and $parsedStatus -le 599) { $httpStatusCode = $parsedStatus }
        }
        $currentException = $currentException.InnerException
    }

    $responseBody = $null
    if ($ErrorRecord.ErrorDetails.Message) {
        $responseBody = $ErrorRecord.ErrorDetails.Message
    }

    $message = $messages -join ' | '
    $fullDetail = $message
    if ($responseBody) {
        $fullDetail = "$fullDetail | ResponseBody: $responseBody"
    }
    if ($null -ne $httpStatusCode) {
        $fullDetail = "$fullDetail | HttpStatusCode: $httpStatusCode"
    }

    return [PSCustomObject]@{
        PSTypeName     = 'VcfUpgradePrecheck.ExceptionDetail'
        Message        = $message
        ExceptionTypes = $exceptionTypes -join ' | '
        ResponseBody   = $responseBody
        HttpStatusCode = $httpStatusCode
        FullDetail     = $fullDetail
    }
}
function Test-VcfUpgradePrecheckHttpServiceUnavailable {
    <#
        .SYNOPSIS
        Recognizes HTTP 503, including the fault text returned by PowerCLI.
        .PARAMETER ExceptionDetail
        Exception chain produced by Get-VcfExceptionDetail.
        .EXAMPLE
        Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail (Get-VcfExceptionDetail -ErrorRecord $_)
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory)] [PSObject]$ExceptionDetail
    )

    if ($null -ne $ExceptionDetail.HttpStatusCode) {
        return $ExceptionDetail.HttpStatusCode -eq [Int][Net.HttpStatusCode]::ServiceUnavailable
    }
    return $ExceptionDetail.Message -match 'HTTPException\([''"]503 Service Unavailable[''"]\)|\bHTTP(?:/\d(?:\.\d)?)?\s+503\b'
}
function Get-VcfUpgradePrecheckHttpUnavailableOutcome {
    <#
        .SYNOPSIS
        Returns warning properties for HTTP 503 and logs diagnostic context.
        .PARAMETER Evidence
        The read operation or data that could not be verified.
        .PARAMETER Failure
        The original error record from the failed read.
        .PARAMETER Target
        The endpoint or resource the read targeted.
        .EXAMPLE
        Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $fqdn -Evidence 'Fleet Lifecycle inventory'
        .OUTPUTS
        [Hashtable] Warning properties for an HTTP 503, otherwise no output.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$Evidence,
        [Parameter(Mandatory)] [Management.Automation.ErrorRecord]$Failure,
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$Target
    )

    $detail = Get-VcfExceptionDetail -ErrorRecord $Failure
    if (-not (Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail $detail)) { return }
    if (-not $Evidence) { $Evidence = 'check evidence' }
    if (-not $Target) { $Target = 'the configured endpoint' }
    $diagnostic = "[$Target] HTTP 503 collecting $Evidence. Error ID: $($Failure.FullyQualifiedErrorId). Exception types: $($detail.ExceptionTypes). $($detail.Message)"
    if ($detail.ResponseBody) {
        try { $body = ConvertFrom-Json -InputObject $detail.ResponseBody -AsHashtable -NoEnumerate -ErrorAction Stop }
        catch { $body = $null }
        if ($body -is [Collections.IDictionary]) {
            foreach ($field in 'code', 'referenceId', 'requestId') {
                $value = $body[$field]
                if ($value -is [String] -and $value -cmatch '\A[A-Za-z0-9_.:-]{1,128}\z') {
                    $diagnostic = "$diagnostic, $field=$value"
                }
            }
        }
    }
    Write-LogMessage -Type DEBUG -FileOnly -Message $diagnostic
    return @{
        Status = 'Warning'
        Detail = "The request for $Evidence on $Target returned HTTP 503 (Service Unavailable). The check could not verify the evidence."
        Remediation = "Check service availability on $Target and review the logs for $Evidence around the scan time. Rerun the check when the service is responding."
    }
}
function Invoke-VcfUpgradePrecheckHttpRequestWithRetry {

    <#
        .SYNOPSIS
        Runs an HTTP operation with one bounded retry for a temporary service failure.
        .DESCRIPTION
        Retries a structured HTTP 503. Callers may also opt read-only requests into HTTP 502
        and 504 retries. A Retry-After beyond five seconds causes the original error to propagate.
        .PARAMETER Operation
        A short description for the log, without request headers, credentials, or query parameters.
        .PARAMETER ReadOnly
        Allows gateway errors to be retried when the operation is safe to replay.
        .PARAMETER Request
        Sends exactly one request and throws on failure. The caller controls its timeout and TLS policy.
        .PARAMETER RetryTlsHandshake
        Allows one retry when establishing TLS fails before HTTP and the exception has no certificate validation evidence.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation 'Fleet system details' -ReadOnly -Request {
            Invoke-RestMethod -Uri $uri -Method Get -ErrorAction Stop
        }
        .NOTES
        Diagnostics use the structured HTTP status and omit response bodies and exception text.
        .OUTPUTS
        [Object] The response from the request.
    #>

    [CmdletBinding()]
    [OutputType([Object], [Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Operation,
        [Parameter()] [Switch]$ReadOnly,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Request,
        [Parameter()] [Switch]$RetryTlsHandshake
    )

    $httpMaxRetryDelaySeconds = 5
    $httpRetryableStatuses = @(503)
    if ($ReadOnly) { $httpRetryableStatuses = @(502, 503, 504) }
    $httpAttemptTimer = [Diagnostics.Stopwatch]::new()
    for ($httpAttempt = 1; $httpAttempt -le 2; $httpAttempt++) {
        $httpAttemptTimer.Restart()
        try {
            $httpRetryResult = & $Request
        } catch {
            $httpElapsedMs = $httpAttemptTimer.ElapsedMilliseconds
            $httpStatusCode = (Get-VcfExceptionDetail -ErrorRecord $_).HttpStatusCode
            $tlsFailureKind = $null
            if ($RetryTlsHandshake -and $null -eq $httpStatusCode -and
                $_.Exception -is [Net.Http.HttpRequestException] -and
                $_.Exception.HttpRequestError -eq [Net.Http.HttpRequestError]::SecureConnectionError) {
                $tlsFailureKind = Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_
            }
            $retryHandshake = $tlsFailureKind -in @('ConnectionDropped', 'TlsHandshakeFailed')
            $httpCanRetry = $httpStatusCode -in $httpRetryableStatuses -or $retryHandshake
            if ($httpCanRetry -or $httpAttempt -eq 2) {
                $httpFailure = 'without an HTTP status'
                if ($null -ne $httpStatusCode) { $httpFailure = "with HTTP $httpStatusCode" }
                elseif ($retryHandshake) { $httpFailure = "during TLS negotiation ($tlsFailureKind)" }
                Write-LogMessage -Type DEBUG -FileOnly -Message "$Operation failed on attempt $httpAttempt after ${httpElapsedMs}ms $httpFailure."
            }
            if (-not $httpCanRetry -or $httpAttempt -eq 2) { throw }

            $httpRetryDelaySeconds = 3
            $httpFailureException = $_.Exception
            while ($null -ne $httpFailureException -and $httpFailureException -isnot [Microsoft.PowerShell.Commands.HttpResponseException]) {
                $httpFailureException = $httpFailureException.InnerException
            }
            $httpRetryAfter = $null
            if ($null -ne $httpFailureException -and [Int]$httpFailureException.Response.StatusCode -eq $httpStatusCode) {
                $httpRetryAfter = $httpFailureException.Response.Headers.RetryAfter
            }
            if ($null -ne $httpRetryAfter) {
                if ($null -ne $httpRetryAfter.Delta) {
                    $httpRetryDelaySeconds = $httpRetryAfter.Delta.TotalSeconds
                } elseif ($null -ne $httpRetryAfter.Date) {
                    $httpRetryDelaySeconds = [Math]::Max(0, ($httpRetryAfter.Date - [DateTimeOffset]::UtcNow).TotalSeconds)
                }
            }
            if ($httpRetryDelaySeconds -gt $httpMaxRetryDelaySeconds) {
                Write-LogMessage -Type DEBUG -FileOnly -Message "$Operation received a retry delay above the $httpMaxRetryDelaySeconds-second limit."
                throw
            }
            Write-LogMessage -Type DEBUG -FileOnly -Message "Retrying $Operation in $httpRetryDelaySeconds seconds."
            Start-Sleep -Seconds $httpRetryDelaySeconds
            continue
        }
        if ($httpAttempt -eq 2) {
            $httpOutcome = 'completed'
            if ($httpRetryResult -is [Microsoft.PowerShell.Commands.WebResponseObject]) {
                $httpOutcome = "returned HTTP $($httpRetryResult.StatusCode)"
            }
            Write-LogMessage -Type DEBUG -FileOnly -Message "$Operation $httpOutcome on attempt $httpAttempt after $($httpAttemptTimer.ElapsedMilliseconds)ms."
        }
        return ,$httpRetryResult
    }
}
#endregion Error Helpers
