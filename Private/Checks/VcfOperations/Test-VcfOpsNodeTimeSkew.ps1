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
#region Operations cross-node time skew
function Test-VcfOpsNodeTimeSkew {

    <#
        .SYNOPSIS
        Compares eligible Operations node clocks against the native upgrade skew limit.
        .DESCRIPTION
        Samples actual CASA node times and accounts for elapsed collection time and request
        uncertainty. Proven skew above 30 seconds fails. Incomplete or inconclusive evidence
        reports Fail. With one eligible node, reports that node's offset from the scanner
        clock and warns on a proven offset above 30 seconds. No eligible node is Skipped.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for CASA queries.
        .PARAMETER Credential
        Session-only Operations credential.
        .PARAMETER Fqdn
        Configured Operations endpoint used as the result target.
        .OUTPUTS
        [PSCustomObject] One environment-level cross-node time comparison.
        .EXAMPLE
        Test-VcfOpsNodeTimeSkew -Credential $credential -Fqdn 'ops.example.com'
        .NOTES
        One-way remote collectors are excluded as in the native upgrade check. This does not
        establish synchronization with external NTP servers and never changes node clocks.
        The single-node comparison trusts the scanning machine's clock as its reference.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_node_time_skew'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $collection = Get-VcfUpgradePrecheckOperationsClockCollection -Credential $Credential -Fqdn $Fqdn -AllowInsecureTls:$AllowInsecureTls
        $verdict = Get-VcfUpgradePrecheckOperationsTimeSkewVerdict -Sample $collection.Sample -Incomplete:$collection.Incomplete
        $rows = [System.Collections.Generic.List[Object]]::new()
        $rows.AddRange(@($collection.Rows))
        $scannerReference = $collection.Sample.Count -eq 1 -and -not $collection.Incomplete
        $baseline = 0
        if ($scannerReference) {
            $verdict = Get-VcfUpgradePrecheckOperationsScannerOffsetVerdict -Sample $collection.Sample[0] -OriginMs $collection.OriginMs
            $baseline = $collection.OriginMs
        } elseif ($collection.Sample.Count -gt 0) {
            $baseline = ($collection.Sample | Measure-Object -Property NormalizedMs -Minimum).Minimum
        }
        foreach ($sample in $collection.Sample) {
            $offsetSeconds = [Math]::Round(($sample.NormalizedMs - $baseline) / 1000, 3)
            $rowStatus = 'Pass'
            if ([Math]::Abs($offsetSeconds) -gt 30) { $rowStatus = 'Fail' }
            $rows.Add([PSCustomObject]@{
                Node = $sample.Node; 'System time (UTC)' = $sample.'System time (UTC)'
                RoundTripMs = [Math]::Round($sample.RoundTripMs, 3)
                OffsetSeconds = $offsetSeconds; Status = $rowStatus
            })
        }
        $detail = 'No eligible Operations node clock could be compared; this does not verify external NTP synchronization.'
        if ($verdict.Status -eq 'Fail') { $detail = 'Could not complete the node-clock comparison because eligibility, clock readings, or measurement bounds could not be verified.' }
        if ($scannerReference -and $verdict.Status -ne 'Fail') {
            $offset = [Math]::Round($verdict.OffsetMs / 1000, 3)
            $detail = "Only one eligible Operations node, so its clock was compared with the scanner clock: offset $offset seconds; limit 30 seconds. The scanner clock is not an authoritative reference, so an excess warns."
        }
        if ($null -ne $verdict.SpreadMs) {
            $spread = [Math]::Round($verdict.SpreadMs / 1000, 3)
            $detail = "Compared $($collection.Sample.Count) eligible node clocks: observed spread $spread seconds; upgrade limit 30 seconds. Incomplete or inconclusive evidence reports Fail."
        }
        $skipArgs = @{}
        if ($verdict.Status -eq 'Skipped') { $skipArgs.SkipReasonTag = 'No eligible node' }
        return New-VcfUpgradePrecheckResult @resultArgs @skipArgs -Status $verdict.Status -Rows $rows.ToArray() `
            -Detail $detail -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not verify Operations node clocks. Check the configured endpoint, node availability, and credentials.'
    }
}
#endregion
