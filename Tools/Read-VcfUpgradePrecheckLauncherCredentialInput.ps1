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

function Read-VcfUpgradePrecheckLauncherCredentialInput {

    <#
        .SYNOPSIS Reads one credential message from redirected stdin or the direct-launch environment.
        .PARAMETER Name Credential names needed by this launcher.
        .EXAMPLE
        Read-VcfUpgradePrecheckLauncherCredentialInput -Name 'VCF_UPGRADE_PRECHECK_SDDC_PASSWORD'
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$Name
    )

    $fromPipe = $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN -ceq '1'
    $env:VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN = $null
    if ($fromPipe) {
        try {
            $message = [Console]::ReadLine()
            $payload = ConvertFrom-Json -InputObject $message -AsHashtable -NoEnumerate -ErrorAction Stop
            if ($payload -isnot [System.Collections.IDictionary]) {
                throw [System.IO.InvalidDataException]::new('Expected a JSON object.')
            }
            foreach ($key in $payload.Keys) {
                if ($key -cnotin $Name -or $payload[$key] -isnot [String]) {
                    throw [System.IO.InvalidDataException]::new('Unexpected launcher credential field.')
                }
            }
        } catch {
            throw [System.IO.InvalidDataException]::new('Launcher credential input is missing or invalid.')
        }
    }

    $credentials = @{}
    foreach ($key in $Name) {
        if ($fromPipe) {
            $credentials[$key] = $payload[$key]
        } else {
            $credentials[$key] = [Environment]::GetEnvironmentVariable($key)
        }
        [Environment]::SetEnvironmentVariable($key, $null)
    }
    return $credentials
}
function Initialize-VcfUpgradePrecheckLauncherCertificatePolicy {
    <#
        .SYNOPSIS
        Applies the server's certificate policy inside its PowerShell child process.
        .PARAMETER BrowserLaunch
        Indicates that this process received a credential message from the local server.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckLauncherCertificatePolicy -BrowserLaunch:$browserLaunch
        .NOTES
        Session scope is shared by PowerCLI runspaces in this process.
    #>

    [CmdletBinding()]
    Param ([Parameter()] [Switch]$BrowserLaunch)

    $policy = $env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS
    if (-not $BrowserLaunch -or $policy -notin @('true', 'false')) { return }

    $certificateAction = 'Fail'
    if ($policy -eq 'true') { $certificateAction = 'Ignore' }
    $null = Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction $certificateAction -Confirm:$false -ErrorAction Stop
}
