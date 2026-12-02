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

#endregion Error Helpers
