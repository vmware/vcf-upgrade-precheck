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

    <# .SYNOPSIS Checks health of Aria Operations for Networks nodes through the authenticated REST helper. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Invocation)

    $response = Invoke-VcfUpgradePrecheckExtensionRestRequest -EndpointId $Invocation.target.endpointId -Method GET -Path '/api/ni/infra/expanded-nodes'
    if ($response.statusCode -lt 200 -or $response.statusCode -ge 300) {
        throw [System.InvalidOperationException]::new("Node health request returned HTTP $($response.statusCode).")
    }
    if ($null -eq $response.json -or $null -eq $response.json.results -or @($response.json.results).Count -eq 0) {
        throw [System.InvalidOperationException]::new('Node health response has no results.')
    }
    $nodes = [ordered]@{}
    foreach ($node in @($response.json.results)) {
        $name = [String]$node.name
        $health = [String]$node.health.health_status
        if ([String]::IsNullOrWhiteSpace($name) -or $health -cnotin @('HEALTHY', 'UNHEALTHY', 'UNKNOWN')) {
            throw [System.InvalidOperationException]::new('Node health response contains a node without a usable name or health status.')
        }
        $messages = @($node.health.health_details | Where-Object { $_ -and -not [String]::IsNullOrWhiteSpace([String]$_.message) } | ForEach-Object { [String]$_.message })
        if ($messages.Count -eq 0) {
            $messages = @($node.health_details | Where-Object { $_ -and -not [String]::IsNullOrWhiteSpace([String]$_.message) } | ForEach-Object { [String]$_.message })
        }
        if (-not $nodes.Contains($name)) {
            $nodes[$name] = [PSCustomObject]@{ node = $name; health = $health; details = [System.Collections.Generic.List[String]]::new() }
        }
        $record = $nodes[$name]
        if ($health -cne 'HEALTHY' -and ($record.health -ceq 'HEALTHY' -or $health -ceq 'UNHEALTHY')) { $record.health = $health }
        foreach ($message in $messages) {
            if (-not $record.details.Contains($message)) { $record.details.Add($message) }
        }
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $degraded = 0
    foreach ($record in $nodes.Values) {
        if ($record.health -cne 'HEALTHY') { $degraded++ }
        $rows.Add([PSCustomObject]@{ node = $record.node; health = $record.health; details = ($record.details -join '; ') })
    }
    $status = 'Pass'
    if ($degraded -gt 0) { $status = 'Warning' }
    return [PSCustomObject]@{
        status = $status
        summary = "$degraded of $($rows.Count) Aria Operations for Networks node(s) are not healthy."
        table = [PSCustomObject]@{
            columns = @(
                [PSCustomObject]@{ key = 'node'; label = 'Node' }
                [PSCustomObject]@{ key = 'health'; label = 'Health' }
                [PSCustomObject]@{ key = 'details'; label = 'Health details' }
            )
            rows = $rows.ToArray()
        }
    }
}
#endregion Partner check
