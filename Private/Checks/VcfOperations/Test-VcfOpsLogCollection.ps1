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
#region VCF Operations Log Management collection

function Get-VcfUpgradePrecheckOpsLogCollectionSource {
    <#
        .SYNOPSIS
        Reads vCenter addresses from the Operations adapter inventory.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .OUTPUTS
        [String[]] Unique vCenter addresses.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    try {
        $inventory = Get-VcfUpgradePrecheckOperationsAdapterInstance -Connection $Connection -AdapterKindKey 'VMWARE'
    } catch {
        throw [InvalidOperationException]::new('Could not read the Operations vCenter inventory. Verify that your account can view vCenter adapters.')
    }
    if ($inventory.AdapterInstancesInfoDto -isnot [Collections.IList]) {
        throw [IO.InvalidDataException]::new('Operations returned no vCenter adapter inventory array.')
    }

    $sources = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($adapter in $inventory.AdapterInstancesInfoDto) {
        $identifiers = @($adapter.ResourceKey.ResourceIdentifiers | Where-Object { $_.IdentifierType.Name -ieq 'VCURL' })
        $address = ([String]($identifiers | Select-Object -ExpandProperty Value -First 1)).Trim().TrimEnd('.')
        if ($identifiers.Count -ne 1 -or [Uri]::CheckHostName($address) -eq [UriHostNameType]::Unknown) {
            throw [IO.InvalidDataException]::new('Operations returned a vCenter adapter without a valid address. Review the adapter settings.')
        }
        [void]$sources.Add($address.ToLowerInvariant())
    }
    return $sources | Sort-Object
}
function Get-VcfUpgradePrecheckOpsLogCollectionEvidence {
    <#
        .SYNOPSIS
        Counts recent logs by vCenter in one bounded search.
        .PARAMETER AllowInsecureTls
        Uses the scan's certificate policy.
        .PARAMETER End
        End of the search window.
        .PARAMETER Session
        Log Management endpoint and scoped token.
        .PARAMETER Source
        vCenter addresses to match against the vmw_vcenter field.
        .OUTPUTS
        [Hashtable] Event counts by vCenter address.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$End,
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $true)] [ValidateCount(1, 20)] [String[]]$Source
    )

    $query = @{
        size = $Source.Count
        query = @{ bool = @{ filter = @(
            @{ range = @{ logTimestamp = @{ gte = [String]$End.AddHours(-1).ToUnixTimeMilliseconds(); lte = [String]$End.ToUnixTimeMilliseconds() } } }
            @{ terms = @{ vmw_vcenter = $Source } }
        ) } }
        aggregations = @{ vcenters = @{ multi_terms = @{ terms = @(@{ field = 'vmw_vcenter' }); size = $Source.Count; min_doc_count = 1 } } }
    }
    $response = Invoke-VcfUpgradePrecheckOpsLogManagementRead -Session $Session -AllowInsecureTls:$AllowInsecureTls -Query $query
    $aggregation = $response.aggregations
    if ($response.timedOut -or $response.failureReason -or $response.failureMessage -or
        $aggregation.truncated -isnot [Bool] -or $aggregation.truncated -or
        $aggregation.buckets -isnot [Collections.IList] -or ($aggregation.total -isnot [Int] -and $aggregation.total -isnot [Long]) -or
        $aggregation.total -ne $aggregation.buckets.Count) {
        throw [IO.InvalidDataException]::new('Log Management returned incomplete search results. Check service health and rerun the check.')
    }

    $counts = @{}
    foreach ($bucket in $aggregation.buckets) {
        $name = $bucket.key | Select-Object -First 1
        $count = $bucket.doc_count
        if ($bucket.key -isnot [Collections.IList] -or $bucket.key.Count -ne 1 -or $name -isnot [String] -or
            $name -cnotin $Source -or $counts.ContainsKey($name) -or ($count -isnot [Int] -and $count -isnot [Long]) -or $count -lt 1) {
            throw [IO.InvalidDataException]::new('Log Management returned invalid event counts for the vCenter search.')
        }
        $counts[$name] = $count
    }
    return $counts
}
function Test-VcfOpsLogCollection {
    <#
        .SYNOPSIS
        Checks whether Log Management has recent events tagged with each configured vCenter address.
        .DESCRIPTION
        Uses the Operations adapter inventory to identify vCenters and searches the last hour for each source.
        .PARAMETER AllowInsecureTls
        Uses the scan's certificate policy.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        VCF Operations endpoint used as the report target.
        .EXAMPLE
        Test-VcfOpsLogCollection -Connection $opsConnection -Fqdn 'ops.example.com'
        .OUTPUTS
        [PSCustomObject] Environment-level log collection result.
        .NOTES
        Skips the search when the Operations inventory contains no vCenter adapters.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $end = [DateTimeOffset]::UtcNow
    $resultArgs = @{
        CheckId = 'ops_log_collection'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9.1'; StartedAt = $end.LocalDateTime
    }
    $rows = [Collections.Generic.List[Object]]::new()
    try {
        $sources = @(Get-VcfUpgradePrecheckOpsLogCollectionSource -Connection $Connection)
        if ($sources.Count -eq 0) {
            return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'No vCenter adapters' -Detail 'Operations lists no vCenter adapters to check.' -CompletedAt (Get-Date)
        }
        $session = New-VcfUpgradePrecheckOpsLogManagementSession -Connection $Connection
        $batchSize = 20
        for ($offset = 0; $offset -lt $sources.Count; $offset += $batchSize) {
            $last = [Math]::Min($offset + $batchSize, $sources.Count) - 1
            $batch = $sources[$offset..$last]
            $counts = Get-VcfUpgradePrecheckOpsLogCollectionEvidence -Session $session -Source $batch -End $end -AllowInsecureTls:$AllowInsecureTls
            foreach ($source in $batch) {
                $status = 'Warning'
                $finding = 'No matching events in the last hour. If you expect logs, verify collection and search access.'
                $count = 0
                if ($counts.ContainsKey($source)) {
                    $status = 'Pass'
                    $finding = 'Log Management returned matching events from the last hour.'
                    $count = $counts[$source]
                }
                $rows.Add([PSCustomObject]@{ VCenter = $source; MatchingEvents = $count; Status = $status; Finding = $finding })
            }
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $resultArgs.TargetComponent -Evidence 'Operations log collection evidence'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -Rows $rows.ToArray() -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Rows $rows.ToArray() -Exception $_.Exception.Message -CompletedAt (Get-Date)
    }

    $status = 'Pass'
    $detail = 'Log Management returned recent events for every listed vCenter.'
    if ('Warning' -in $rows.Status) {
        $status = 'Warning'
        $detail = 'Some vCenters have no matching events from the last hour. Verify collection for each expected source.'
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Detail $detail -Rows $rows.ToArray() -CompletedAt (Get-Date)
}
#endregion
