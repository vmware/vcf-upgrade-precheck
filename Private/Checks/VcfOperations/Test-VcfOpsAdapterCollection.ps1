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
#region VCF Operations adapter collection
function Test-VcfOpsAdapterCollection {

    <#
        .SYNOPSIS
        Checks collection evidence for every VCF Operations adapter instance.
        .DESCRIPTION
        Reads configured adapters and all associated resource pages. An adapter passes when at least
        one resource is receiving data and every resource has a known collection state.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER Fqdn
        Operations endpoint used as the report target.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception for public resource requests.
        .PARAMETER MaxConcurrentAdapters
        Maximum concurrent adapter resource readers, between one and eight. Default three.
        .OUTPUTS
        [PSCustomObject] One environment-level result with adapter rows.
        .EXAMPLE
        Test-VcfOpsAdapterCollection -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        Scope includes all configured adapters. Review Operations alerts for individual resource failures.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter()] [ValidateRange(1,8)] [Int]$MaxConcurrentAdapters = 3
    )

    $resultArgs = @{
        CheckId = 'ops_adapter_collection'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    try {
        $response = Get-VcfUpgradePrecheckOperationsAdapterInstance -Connection $Connection
        if ($response.AdapterInstancesInfoDto -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('Adapter inventory is missing or malformed.')
        }
        $incomplete = $null -in $response.AdapterInstancesInfoDto
        $adapters = @($response.AdapterInstancesInfoDto | Where-Object { $null -ne $_ })
        if ($adapters.Count -eq 0) {
            throw [System.InvalidOperationException]::new('No configured adapter inventory was reported.')
        }
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read VCF Operations adapter inventory. Check its connection and credentials.'
    }
    $rows = @(Get-VcfUpgradePrecheckOperationsAdapterRowSet -Adapter $adapters -Mode Operations -Connection $Connection -AllowInsecureTls:$AllowInsecureTls -MaxConcurrentAdapters $MaxConcurrentAdapters)
    $states = @($rows | ForEach-Object { $_.Status })
    $activeRows = @($rows | Where-Object { $_.Status -ne 'Skipped' })
    $status = if ($incomplete -or 'Fail' -in $states) { 'Fail' } elseif ($activeRows.Count -eq 0) { 'Skipped' } else { 'Pass' }
    if ($status -eq 'Pass') {
        $detail = "All $($activeRows.Count) configured adapters with monitored resources have known collection states and at least one resource receiving data."
    } elseif ($status -eq 'Skipped') {
        $detail = 'No configured adapters have associated monitored resources.'
    } else {
        $names = @($rows | Where-Object { $_.Status -eq 'Fail' } | ForEach-Object { $_.Name })
        $detail = 'Adapter collection requires review.'
        if ($names.Count -gt 0) { $detail = "Adapter collection requires review: $($names -join ', ')." }
        if ($incomplete) { $detail += ' VCF Operations returned incomplete adapter inventory.' }
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows @($rows | Sort-Object Name) `
        -Detail $detail -CompletedAt (Get-Date)
}
#endregion
