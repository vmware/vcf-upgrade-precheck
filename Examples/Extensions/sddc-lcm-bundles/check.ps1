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

    <# .SYNOPSIS Finds SDDC Manager LCM bundles whose download status is not SUCCESS. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Invocation)

    if (@($Invocation.guestOsNodes).Count -eq 0) {
        throw [System.InvalidOperationException]::new('No preflighted SDDC Manager GuestOS node was supplied.')
    }
    $query = "SELECT bundle_id, bundle_type, bundle_download_status FROM bundle WHERE bundle_download_status != 'SUCCESS';"
    $command = "/usr/pgsql/13/bin/psql -h localhost -U postgres -d lcm -t -A -F '|' -v ON_ERROR_STOP=1 -c `"$query`""
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($nodeName in @($Invocation.guestOsNodes)) {
        $execution = Invoke-VcfUpgradePrecheckExtensionGuestOsCommand -EndpointId $Invocation.target.endpointId -NodeName $nodeName -ScriptText $command
        if (-not $execution.Succeeded -or $execution.ExitCode -ne 0) {
            throw [System.InvalidOperationException]::new("LCM bundle query failed on '$nodeName': $($execution.ErrorDetails)")
        }
        foreach ($line in @($execution.StdOut -split "`r?`n" | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })) {
            $fields = $line.Split([Char]'|')
            if ($line -match '^(ERROR|FATAL|psql:)' -or $fields.Count -ne 3 -or @($fields | Where-Object { [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                throw [System.InvalidOperationException]::new("LCM bundle query returned malformed output on '$nodeName'.")
            }
            $rows.Add([PSCustomObject]@{ bundle_id = $fields[0]; bundle_type = $fields[1]; bundle_download_status = $fields[2] })
        }
    }
    if ($rows.Count -eq 0) {
        return [PSCustomObject]@{ status = 'Pass'; summary = 'No LCM bundles with an unsuccessful download status were found.' }
    }
    return [PSCustomObject]@{
        status = 'Fail'
        summary = "$($rows.Count) LCM bundle(s) have a download status other than SUCCESS."
        table = [PSCustomObject]@{
            columns = @(
                [PSCustomObject]@{ key = 'bundle_id'; label = 'Bundle ID' }
                [PSCustomObject]@{ key = 'bundle_type'; label = 'Bundle type' }
                [PSCustomObject]@{ key = 'bundle_download_status'; label = 'Download status' }
            )
            rows = $rows.ToArray()
        }
    }
}
#endregion Partner check
