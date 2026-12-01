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
#region SDDC Manager service health
function Get-VcfUpgradePrecheckSddcServiceHealthRow {
    <#
        .SYNOPSIS
        Evaluates the five native required SDDC Manager services.
        .DESCRIPTION
        Reads GET /v1/vcf-services using the explicit owning connection and shared request
        timeout. UP passes, DOWN fails; unknown or ambiguous evidence reports Fail.
        Optional page metadata is checked for incomplete or inconsistent responses.
        .PARAMETER Context
        Owning SDDC Manager context.
        .PARAMETER RequestTimeoutSeconds
        Wall-clock bound for the service request.
        .OUTPUTS
        [Object[]] Scalar service findings with collection/coverage errors preserved.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcServiceHealthRow -Context $context
        .NOTES
        No service action is performed; collection task completion does not imply health.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds = 120
    )

    $required = @('COMMON_SERVICES', 'LCM', 'OPERATIONS_MANAGER', 'DOMAIN_MANAGER', 'SDDC_MANAGER_UI')
    $page = $null
    $collectionError = ''
    try {
        if ($null -eq $Context.SddcManagerConnection) { throw [InvalidOperationException]::new('Owning manager connection is unavailable.') }
        $page = Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Services -Connection $Context.SddcManagerConnection -TimeoutSeconds $RequestTimeoutSeconds
    } catch { $collectionError = 'Direct service inventory could not be read from the owning manager within the request budget.' }
    $elements = @()
    if ($null -ne $page -and $page -isnot [Array] -and $page.Elements -is [System.Collections.IEnumerable] -and $page.Elements -isnot [String] -and $page.Elements -isnot [System.Collections.IDictionary]) {
        $elements = @($page.Elements)
    } else { $collectionError = 'Direct service inventory is missing or malformed.' }
    if ($null -ne $page.PageMetadata) {
        $metadata = $page.PageMetadata
        $numbers = @{}
        foreach ($field in @('PageNumber', 'PageSize', 'TotalElements', 'TotalPages')) {
            $number = 0L
            if (-not [Int64]::TryParse([String]$metadata.$field, [Ref]$number) -or $number -lt 0) { $collectionError = 'Service page metadata is incomplete or malformed.' }
            $numbers[$field] = $number
        }
        if ($numbers.PageNumber -ne 0 -or ($numbers.TotalPages -gt 1 -or ($elements.Count -gt 0 -and $numbers.TotalPages -ne 1)) -or $numbers.TotalElements -ne $elements.Count -or $numbers.PageSize -lt $elements.Count) {
            $collectionError = 'Service inventory is incomplete or page metadata is inconsistent; the API exposes no page-selection parameters.'
        }
    }
    $ids = @($elements | Where-Object { $_.Id -is [String] -and -not [String]::IsNullOrWhiteSpace($_.Id) } | ForEach-Object { $_.Id })
    if ($ids.Count -ne $elements.Count -or @($ids | Select-Object -Unique).Count -ne $ids.Count) { $collectionError = 'Service identities are missing or duplicated.' }
    $rows = @(foreach ($name in $required) {
        $serviceMatches = @($elements | Where-Object { $_.Name -is [String] -and $_.Name.Trim() -ieq $name })
        $status = 'Fail'; $state = ''; $detail = 'Exactly one identified service with a known state is required.'
        if ($serviceMatches.Count -eq 1 -and $serviceMatches[0].Id -is [String] -and -not [String]::IsNullOrWhiteSpace($serviceMatches[0].Id) -and @($ids | Where-Object { $_ -eq $serviceMatches[0].Id }).Count -eq 1) {
            if ($serviceMatches[0].Status -is [String]) { $state = $serviceMatches[0].Status.Trim().ToUpperInvariant() }
            if ($state -eq 'UP') { $status = 'Pass'; $detail = '' }
            elseif ($state -eq 'DOWN') { $status = 'Fail'; $detail = 'Required service is DOWN; restore service health before upgrading.' }
            else { $detail = if ($state) { "Service status '$state' is not recognized; expected UP." } else { 'Service status is missing or malformed.' } }
        }
        [PSCustomObject]@{ SubTask = "Service: $name"; Status = $status; Error = $detail }
    })
    if ($collectionError) {
        $rows += [PSCustomObject]@{ SubTask = 'Service inventory coverage'; Status = 'Fail'; Error = $collectionError }
    }
    return $rows
}
function New-VcfUpgradePrecheckSddcCombinedHealthResult {
    <#
        .SYNOPSIS
        Keeps direct service health independent of health-summary collection execution.
        .DESCRIPTION
        Preserves failures over Warning and Pass. Rows share scalar columns
        so service identities survive HTML and browser rendering.
        .PARAMETER CollectionResult
        Existing collection/task check result.
        .PARAMETER Context
        Owning SDDC Manager context.
        .PARAMETER DisplayName
        Optional check display name.
        .PARAMETER ServiceRows
        Direct service findings and coverage errors.
        .PARAMETER StartedAt
        Overall check start time.
        .OUTPUTS
        [PSObject] Combined check result retaining the existing catalog classification.
        .EXAMPLE
        New-VcfUpgradePrecheckSddcCombinedHealthResult -CollectionResult $collection -Context $context -ServiceRows $rows -StartedAt (Get-Date)
        .NOTES
        Successful collection does not evaluate unparsed archive contents.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$CollectionResult,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$ServiceRows,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt
    )

    if ($ServiceRows.Count -eq 0) { return $CollectionResult }
    $states = @($CollectionResult.Status) + @($ServiceRows.Status)
    $status = 'Pass'
    foreach ($severity in @('Fail', 'Warning')) {
        if ($severity -in $states) { $status = $severity; break }
    }
    $message = [String]$CollectionResult.Detail
    if ([String]::IsNullOrWhiteSpace($message)) { $message = [String]$CollectionResult.Exception }
    $rows = @([PSCustomObject]@{ SubTask = 'Health-summary collection'; Status = $CollectionResult.Status; Error = $message })
    $rows += @($CollectionResult.Rows | ForEach-Object {
        [PSCustomObject]@{ SubTask = $_.SubTask; Status = $_.Status; Error = $_.Error }
    })
    $rows += $ServiceRows
    $detail = "Collection: $($CollectionResult.Status). Direct services: $(($ServiceRows | ForEach-Object { "$($_.SubTask)=$($_.Status)" }) -join '; ')."
    return New-VcfUpgradePrecheckResult -CheckId 'sddc_check_health_summary' -Status $status -TargetComponent $Context.SddcManagerFqdn -DisplayName $DisplayName -Rows $rows -Detail $detail -Remediation ([String]$CollectionResult.Remediation) -StartedAt $StartedAt -CompletedAt (Get-Date)
}
#endregion
