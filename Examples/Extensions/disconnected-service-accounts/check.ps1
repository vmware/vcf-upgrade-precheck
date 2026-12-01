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
#region Partner check
function Invoke-PartnerCheck {

    <#
        .SYNOPSIS
        Finds disconnected SDDC Manager service accounts through the authenticated SDK session.

        .PARAMETER Invocation
        The VCF Upgrade PreCheck extension API v1 invocation object.

        .OUTPUTS
        [PSCustomObject] one partner result.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Invocation)

    $credentials = @((Invoke-VcfGetCredentials -AccountType SERVICE -ErrorAction Stop).Elements)
    $disconnected = @($credentials | Where-Object { $_.Expiry.ConnectivityStatus -eq 'ERROR' })
    if ($disconnected.Count -eq 0) {
        return [PSCustomObject]@{
            status = 'Pass'
            summary = 'No disconnected SDDC Manager service accounts were found.'
        }
    }

    $rows = @($disconnected | ForEach-Object {
        [PSCustomObject]@{ credentialType = $_.CredentialType; username = $_.Username }
    })
    return [PSCustomObject]@{
        status = 'Fail'
        summary = "Found $($rows.Count) disconnected SDDC Manager service account(s)."
        table = [PSCustomObject]@{
            columns = @(
                [PSCustomObject]@{ key = 'credentialType'; label = 'Credential Type' }
                [PSCustomObject]@{ key = 'username'; label = 'Username' }
            )
            rows = $rows
        }
    }
}
#endregion Partner check
