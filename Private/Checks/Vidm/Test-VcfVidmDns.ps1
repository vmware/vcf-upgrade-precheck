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
#region Vidm
function Get-VcfUpgradePrecheckVidmDnsEvaluation {

    <#
        .SYNOPSIS
        Evaluates forward and reverse DNS resolution from the appliance diagnostics.

        .DESCRIPTION
        Reads the portconnectivitycheck metric and evaluates only the "Forward DNS Entry" and
        "Reverse DNS Entry" data points, grouped under the preceding "Node Type" data point. A value that
        starts with Found passes. Any other value fails. The metric's port connectivity data is ignored.

        .PARAMETER Session
        The object returned by Connect-VcfUpgradePrecheckVidmEndpoint.

        .PARAMETER Endpoint
        The endpoint object from Get-VcfUpgradePrecheckEnvironmentVidmEndpoint. Not used by this evaluator.

        .OUTPUTS
        [PSCustomObject] with Status, Detail, Rows, and Remediation properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckVidmDnsEvaluation -Session $session -Endpoint $endpoint
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $false)] [PSObject]$Endpoint
    )

    $remediation = 'Create matching forward (A) and reverse (PTR) DNS records for the appliance, and confirm the appliance DNS servers can resolve them.'
    $result = Invoke-VcfUpgradePrecheckVidmDiagnosticApi -Session $Session -Metric 'portconnectivitycheck'
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $nodeType = 'Unknown'

    foreach ($point in @(Get-VcfUpgradePrecheckVidmDiagnosticDataPoint -Result $result)) {
        $label = "$($point.label)"
        if ($label -eq 'Node Type') {
            $nodeType = "$($point.value)"
        } elseif ($label -in @('Forward DNS Entry', 'Reverse DNS Entry')) {
            $status = if ("$($point.value)" -match '^\s*Found\b') { 'Pass' } else { 'Fail' }
            $rows.Add([PSCustomObject]@{ NodeType = $nodeType; Lookup = $label; Result = "$($point.value)"; Status = $status })
        }
    }

    if ($rows.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'The appliance returned no forward or reverse DNS data.'; Rows = @(); Remediation = $remediation }
    }
    $failed = @($rows | Where-Object { $_.Status -eq 'Fail' })
    if ($failed.Count -gt 0) {
        $detail = ($failed | ForEach-Object { "$($_.Lookup) for $($_.NodeType): $($_.Result)" }) -join '; '
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $detail; Rows = $rows.ToArray(); Remediation = $remediation }
    }
    return [PSCustomObject]@{ Status = 'Pass'; Detail = "All $($rows.Count) forward and reverse DNS lookups resolved."; Rows = $rows.ToArray(); Remediation = $remediation }
}
function Test-VcfVidmDns {

    <#
        .SYNOPSIS
        Checks forward and reverse DNS resolution reported by vIDM.

        .DESCRIPTION
        Connects to each declared VMware Identity Manager (vIDM) endpoint and reads the configurator's
        portconnectivitycheck metric on port 8443, evaluating only the DNS lookups.

        Outcome behavior:
        - Skipped: No vIDM endpoint is declared.
        - Fail: The connection failed, no DNS data was returned, or a forward or reverse lookup failed.
        - Pass: Every forward and reverse lookup resolved.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmDns -Context $context
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Dns is an acronym, not a plural.')]
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckVidmRestCheck -Context $Context -CheckId 'vidm_dns' `
        -DisplayName $DisplayName -Evaluator 'Get-VcfUpgradePrecheckVidmDnsEvaluation'
}
#endregion
