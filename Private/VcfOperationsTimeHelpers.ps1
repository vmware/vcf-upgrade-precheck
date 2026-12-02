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
#region Operations node time and NTP configuration evidence
function Get-VcfUpgradePrecheckOperationsNodeTimeSample {

    <#
        .SYNOPSIS
        Samples one Operations node's clock with a monotonic request-time reference.
        .DESCRIPTION
        Measures the request interval, normalizes the node timestamp to the scan stopwatch,
        and retains half the round-trip duration as measurement uncertainty.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for the node request.
        .PARAMETER Credential
        Session-only Operations credential.
        .PARAMETER Fqdn
        Validated node address from CASA inventory.
        .PARAMETER Stopwatch
        Running monotonic stopwatch shared by all node samples.
        .OUTPUTS
        [PSCustomObject] Node clock sample and timing uncertainty in milliseconds.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsNodeTimeSample -Fqdn 'ops.example.com' -Credential $credential -Stopwatch $watch
        .NOTES
        Sampling never calls the NTP synchronization endpoint.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [Diagnostics.Stopwatch]$Stopwatch
    )

    if (-not $Stopwatch.IsRunning) { throw [System.ArgumentException]::new('The node sample requires a running scan stopwatch.') }
    $before = $Stopwatch.Elapsed.TotalMilliseconds
    $response = Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn $Fqdn -Credential $Credential `
        -Path '/casa/sysadmin/slice/ntp/current_time' -AllowInsecureTls:$AllowInsecureTls
    $after = $Stopwatch.Elapsed.TotalMilliseconds
    $timestamp = [Int64]0
    if (-not [Int64]::TryParse([String]$response.currentTime, [Ref]$timestamp) -or $timestamp -le 0) {
        throw [System.FormatException]::new('The node returned no valid clock timestamp.')
    }
    $utc = ConvertTo-VcfUpgradePrecheckOperationsUtcTimestamp -Timestamp $timestamp
    return [PSCustomObject]@{
        Node = $Fqdn; 'System time (UTC)' = $utc; NormalizedMs = $timestamp - (($before + $after) / 2)
        UncertaintyMs = ($after - $before) / 2; RoundTripMs = $after - $before
    }
}
function Get-VcfUpgradePrecheckOperationsTimeSkewVerdict {

    <#
        .SYNOPSIS
        Compares eligible node clock samples against the native 30-second upgrade limit.
        .DESCRIPTION
        Includes request-time uncertainty. A proven excess fails; an interval crossing the
        limit or incomplete collection reports Fail. One eligible node is not applicable.
        .PARAMETER Incomplete
        One or more node identities, roles, or clocks could not be verified.
        .PARAMETER Sample
        Valid node samples from Get-VcfUpgradePrecheckOperationsNodeTimeSample.
        .OUTPUTS
        [PSCustomObject] Status, measured spread, and conservative uncertainty bounds.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsTimeSkewVerdict -Sample $samples
        .NOTES
        This measures cross-node skew, not synchronization with external time servers.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$Incomplete,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Sample
    )

    if ($Sample.Count -lt 2) {
        $status = 'Skipped'
        if ($Incomplete) { $status = 'Fail' }
        return [PSCustomObject]@{ Status = $status; SpreadMs = $null; LowerMs = $null; UpperMs = $null }
    }
    $values = @($Sample | ForEach-Object { [Double]$_.NormalizedMs })
    $lower = @($Sample | ForEach-Object { [Double]$_.NormalizedMs - [Double]$_.UncertaintyMs })
    $upper = @($Sample | ForEach-Object { [Double]$_.NormalizedMs + [Double]$_.UncertaintyMs })
    $spread = ($values | Measure-Object -Maximum).Maximum - ($values | Measure-Object -Minimum).Minimum
    $lowerBound = [Math]::Max(0, ($lower | Measure-Object -Maximum).Maximum - ($upper | Measure-Object -Minimum).Minimum)
    $upperBound = ($upper | Measure-Object -Maximum).Maximum - ($lower | Measure-Object -Minimum).Minimum
    $status = 'Pass'
    if ($Incomplete -or $lowerBound -gt 30000 -or $upperBound -gt 30000) { $status = 'Fail' }
    return [PSCustomObject]@{ Status = $status; SpreadMs = $spread; LowerMs = $lowerBound; UpperMs = $upperBound }
}
function Get-VcfUpgradePrecheckOperationsClockCollection {

    <#
        .SYNOPSIS
        Collects eligible node clocks and explicit collection failures.
        .DESCRIPTION
        Validates deployment identities, reads node roles through the configured endpoint,
        and samples clocks directly on eligible nodes. One-way remote collectors are excluded.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for all requests.
        .PARAMETER Credential
        Session-only Operations credential.
        .PARAMETER Fqdn
        Configured Operations endpoint for inventory and role queries.
        .OUTPUTS
        [PSCustomObject] Samples, collection rows, an incomplete-evidence flag, and the scanner
        epoch in milliseconds at stopwatch start.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsClockCollection -Credential $credential -Fqdn 'ops.example.com'
        .NOTES
        The role exclusion follows the product upgrade time_sync_check.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $queryArgs = @{ Fqdn = $Fqdn; Credential = $Credential; AllowInsecureTls = $AllowInsecureTls }
    $inventory = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path '/casa/deployment/cluster/current')
    $nodes = @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)
    $samples = [System.Collections.Generic.List[Object]]::new()
    $rows = [System.Collections.Generic.List[Object]]::new()
    $incomplete = $false
    $originMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($node in $nodes) {
            $address = [String]$node.slice_address
            try {
                $roles = Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path "/casa/deployment/slice/role/status/$($node.slice_uuid)"
                $enabledRoles = @(Get-VcfUpgradePrecheckOperationsEnabledRoleName -RoleStatus $roles)
                if ('ONE_WAY_REMOTE_COLLECTOR' -in $enabledRoles) {
                    $rows.Add([PSCustomObject]@{ Node = $address; 'System time (UTC)' = 'Not sampled'; RoundTripMs = $null; OffsetSeconds = $null; Status = 'Excluded' })
                    continue
                }
                $samples.Add((Get-VcfUpgradePrecheckOperationsNodeTimeSample -Fqdn $address -Credential $Credential `
                    -AllowInsecureTls:$AllowInsecureTls -Stopwatch $watch))
            } catch {
                $incomplete = $true
                $rows.Add([PSCustomObject]@{ Node = $address; 'System time (UTC)' = 'Not verified'; RoundTripMs = $null; OffsetSeconds = $null; Status = 'Fail' })
            }
        }
    } finally { $watch.Stop() }
    return [PSCustomObject]@{ Sample = $samples.ToArray(); Rows = $rows.ToArray(); Incomplete = $incomplete; OriginMs = $originMs }
}
function Get-VcfUpgradePrecheckOperationsScannerOffsetVerdict {

    <#
        .SYNOPSIS
        Compares one Operations node clock with the scanner clock against the 30-second limit.
        .DESCRIPTION
        Used when a single eligible node leaves nothing to compare across nodes. Includes request-time
        uncertainty. A proven excess warns because the scanner clock is not an authoritative
        reference; an interval crossing the limit reports Fail.
        .PARAMETER OriginMs
        Scanner epoch in milliseconds captured when the sample stopwatch started.
        .PARAMETER Sample
        One node sample from Get-VcfUpgradePrecheckOperationsNodeTimeSample.
        .OUTPUTS
        [PSCustomObject] Status, signed offset and conservative uncertainty bounds in milliseconds.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsScannerOffsetVerdict -Sample $sample -OriginMs $originMs
        .NOTES
        This measures the offset from the scanning machine, not synchronization with external time servers.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Int64]$OriginMs,
        [Parameter(Mandatory = $true)] [PSObject]$Sample
    )

    $offset = [Double]$Sample.NormalizedMs - $OriginMs
    $uncertainty = [Double]$Sample.UncertaintyMs
    $lowerBound = [Math]::Max(0, [Math]::Abs($offset) - $uncertainty)
    $upperBound = [Math]::Abs($offset) + $uncertainty
    $status = 'Pass'
    if ($lowerBound -gt 30000) { $status = 'Warning' }
    elseif ($upperBound -gt 30000) { $status = 'Fail' }
    return [PSCustomObject]@{ Status = $status; OffsetMs = $offset; LowerMs = $lowerBound; UpperMs = $upperBound }
}
#endregion
