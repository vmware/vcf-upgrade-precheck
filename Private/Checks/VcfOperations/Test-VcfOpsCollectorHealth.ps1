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
#region VCF Operations collector health
function Test-VcfOpsCollectorHealth {

    <#
        .SYNOPSIS
        Checks VCF Operations collector health and reports collector inventory.
        .DESCRIPTION
        Reads every registered collector from the public API. DOWN collectors fail; missing,
        unknown, or ambiguous state reports Fail. Type and last heartbeat are inventory fields.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        Operations endpoint used as the result target.
        .OUTPUTS
        [PSCustomObject] One environment-level collector health result.
        .EXAMPLE
        Test-VcfOpsCollectorHealth -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        Host addresses can be IP addresses. Heartbeat age is not an independent alarm threshold.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_collector_health'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $typeLabels = @{
        INTERNAL = 'Internal'; REMOTE = 'Remote'; CLOUDPROXY = 'Cloud proxy'
        UNIFIEDCLOUDPROXY = 'Unified cloud proxy'; OTHER = 'Other'
    }
    try {
        $response = Get-VcfUpgradePrecheckOperationsCollector -Connection $Connection
        if ($response.Collector -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('Collector inventory is missing or malformed.')
        }
        $incomplete = $null -in $response.Collector
        $collectors = @($response.Collector | Where-Object { $null -ne $_ })
        if ($collectors.Count -eq 0) {
            throw [System.InvalidOperationException]::new('No collector inventory was reported.')
        }
        foreach ($collector in $collectors) {
            $identifier = [String]$collector.Id
            $name = [String]$collector.Name
            if ([String]::IsNullOrWhiteSpace($name)) { $name = $identifier }
            $state = [String]$collector.State
            $type = [String]$collector.Type
            $typeKey = $type -replace '_', ''
            if ($typeLabels.ContainsKey($typeKey)) { $type = $typeLabels[$typeKey] }
            if ([String]::IsNullOrWhiteSpace($type)) { $type = 'Not reported' }
            $rowStatus = switch ($state) { 'UP' { 'Pass' }; default { 'Fail' } }
            if ($state -notin @('UP', 'DOWN')) { $incomplete = $true }
            if ([String]::IsNullOrWhiteSpace($identifier) -or -not $seen.Add($identifier)) { $rowStatus = 'Fail'; $incomplete = $true }
            try {
                $heartbeat = ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $collector.LastHeartbeat
            } catch {
                $heartbeat = 'Invalid timestamp'
                $rowStatus = 'Fail'
                $incomplete = $true
            }
            $rows.Add([PSCustomObject]@{
                Collector = $name; 'Host address' = [String]$collector.HostName; Type = $type
                State = $state; 'Last heartbeat (UTC)' = $heartbeat; Status = $rowStatus
            })
        }
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Exception 'Could not read VCF Operations collector inventory. Check its connection and credentials.'
    }
    $statuses = @($rows | ForEach-Object { $_.Status })
    $status = if ($incomplete -or 'Fail' -in $statuses) { 'Fail' } else { 'Pass' }
    $detail = "Checked $($rows.Count) registered VCF Operations collector(s)."
    if ($status -eq 'Pass') { $detail += ' All report UP.' }
    if (@($rows | Where-Object { $_.State -eq 'DOWN' }).Count -gt 0) { $detail += ' One or more collectors report DOWN.' }
    if ($incomplete) { $detail += ' Collector inventory, state, or heartbeat data is incomplete or invalid.' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows @($rows.ToArray() | Sort-Object Collector) `
        -Detail $detail -CompletedAt (Get-Date)
}
#endregion
