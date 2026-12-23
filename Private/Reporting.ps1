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
#region Reporting

$Script:VcfUpgradePrecheckReportIdentityFieldPattern = '^\s*(?:vm|cluster|host|datastore)[\s_-]*id\s*$'

function Get-VcfUpgradePrecheckRecoveryReport {

    <#
        .SYNOPSIS
        Reads committed findings retained by the local scan supervisor after a process failure.
        .DESCRIPTION
        Only a supervised continuation with the matching run identity can load the fixed seed
        inside its output directory. Invalid or missing recovery evidence stops continuation.
        .PARAMETER OutputPath
        The current run's findings directory.
        .PARAMETER RunId
        The identity shared by the original process and its continuation.
        .OUTPUTS
        [PSCustomObject] Previous findings, or null for an ordinary run.
        .EXAMPLE
        $recovered = Get-VcfUpgradePrecheckRecoveryReport -OutputPath $OutputPath -RunId $RunId
        .NOTES
        Recovery seeds contain report evidence only, never credentials or SDK connections.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$OutputPath,
        [Parameter(Mandatory = $true)] [String]$RunId
    )

    if ($env:VCF_UPGRADE_PRECHECK_RECOVERY_RUN -cne $RunId) { return $null }
    if ($RunId -notmatch '^[A-Za-z0-9_-]+$') {
        throw [IO.InvalidDataException]::new('Invalid recovery run identity.')
    }
    $path = Join-Path -Path $OutputPath -ChildPath ".recovery-$RunId.json"
    $report = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 100 -ErrorAction Stop
    if ($report.runId -cne $RunId -or $report.results -isnot [Array] -or $report.checkIds -isnot [Array]) {
        throw [IO.InvalidDataException]::new('Recovery report does not match the supervised run.')
    }
    return $report
}
function Test-VcfUpgradePrecheckReportBlockingFlag {

    <#
        .SYNOPSIS
        Interprets Boolean blocking flags and their legacy string equivalents.
        .PARAMETER Value
        The blocking flag from a check result.
        .OUTPUTS
        [Bool] Whether the result is marked blocking.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [AllowEmptyCollection()] [Object]$Value
    )

    return ($Value -is [Bool] -and $Value) -or ($Value -is [String] -and $Value -ieq 'true')
}
function ConvertTo-VcfUpgradePrecheckHtmlEvidenceList {

    <#
        .SYNOPSIS
        Retains the displayable entries in a finding evidence list.
        .DESCRIPTION
        Validates the list shape and preserves the order of usable entries.
        .PARAMETER Issues
        Receives the field label if some evidence is malformed.
        .PARAMETER Kind
        The supported shape of each entry.
        .PARAMETER Label
        The field label used in the warning.
        .PARAMETER Value
        The evidence list from the finding.
        .OUTPUTS
        [Object[]] The displayable entries.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues ([Collections.Generic.List[String]]::new()) -Kind Text -Label 'skipped clusters' -Value @('cluster-01')
        .NOTES
        An absent field is allowed and an empty list remains a list.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Collections.Generic.List[String]]$Issues,
        [Parameter()] [ValidateSet('Record', 'Text', 'Column')] [String]$Kind = 'Record',
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter()] [AllowNull()] [Object]$Value
    )

    if ($null -eq $Value) { return ,@() }
    if ($Value -isnot [Collections.IList]) {
        $Issues.Add($Label)
        return ,@()
    }
    $entries = [Collections.Generic.List[Object]]::new()
    foreach ($entry in $Value) {
        $valid = $entry -is [PSCustomObject] -or $entry -is [Collections.IDictionary]
        if ($Kind -eq 'Text') {
            $valid = $entry -is [String] -and -not [String]::IsNullOrWhiteSpace($entry)
        } elseif ($Kind -eq 'Column' -and $valid) {
            $valid = $entry.key -is [String] -and -not [String]::IsNullOrWhiteSpace($entry.key) -and $entry.label -is [String]
        }
        if ($valid) { $entries.Add($entry) }
    }
    if ($entries.Count -ne $Value.Count) { $Issues.Add($Label) }
    return ,$entries.ToArray()
}
function ConvertTo-VcfUpgradePrecheckHtmlFindingEvidence {

    <#
        .SYNOPSIS
        Prepares a finding for saved HTML and identifies details that cannot be displayed.
        .DESCRIPTION
        Retains the verified parts of a finding and adds a warning for malformed detail fields.
        .PARAMETER Issues
        Receives the labels of malformed evidence fields.
        .PARAMETER Result
        A finding with a supported verdict and check ID.
        .OUTPUTS
        [PSObject] The displayable finding.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlFindingEvidence -Issues ([Collections.Generic.List[String]]::new()) -Result ([PSCustomObject]@{ CheckId = 'fixture'; Status = 'Pass' })
        .NOTES
        Changes to the display copy do not modify the recorded finding.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Collections.Generic.List[String]]$Issues,
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $rows = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Label 'result rows' -Value $Result.Rows
    $hostEntries = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Label 'host details' -Value $Result.HostDetails
    for ($hostIndex = 0; $hostIndex -lt $hostEntries.Count; $hostIndex++) {
        $hostEntry = $hostEntries[$hostIndex]
        if ($null -eq $hostEntry.Components) { continue }
        $before = $Issues.Count
        $components = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Label 'host components' -Value $hostEntry.Components
        if ($Issues.Count -ne $before) {
            if ($hostEntry -is [Collections.IDictionary]) { $hostEntry = [PSCustomObject]$hostEntry } else { $hostEntry = $hostEntry.PSObject.Copy() }
            $hostEntry.Components = $components
            $hostEntries[$hostIndex] = $hostEntry
        }
    }
    $skippedClusters = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Kind Text -Label 'skipped clusters' -Value $Result.SkippedClusters
    $table = $Result.Table
    if ($null -ne $table) {
        if ($table.columns -is [Collections.IList] -and $table.rows -is [Collections.IList]) {
            $table = [PSCustomObject]@{
                columns = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Kind Column -Label 'table columns' -Value $table.columns
                rows    = ConvertTo-VcfUpgradePrecheckHtmlEvidenceList -Issues $Issues -Label 'table rows' -Value $table.rows
            }
        } else {
            $Issues.Add('table')
            $table = $null
        }
    }
    if ($Issues.Count -eq 0) { return $Result }
    if ($Result -is [Collections.IDictionary]) { $Result = [PSCustomObject]$Result } else { $Result = $Result.PSObject.Copy() }
    Add-Member -InputObject $Result -NotePropertyMembers @{
        Rows            = $rows
        HostDetails     = $hostEntries
        SkippedClusters = $skippedClusters
        Table           = $table
        EvidenceWarning = 'Some report evidence could not be displayed because it was malformed (' + (($Issues | Select-Object -Unique) -join ', ') + ').'
    } -Force
    return $Result
}
function Get-VcfUpgradePrecheckReportEvidence {

    <#
        .SYNOPSIS
        Counts findings with recognized check verdicts.
        .PARAMETER Results
        The check results to assess.
        .PARAMETER IncludeResults
        Includes valid findings for display.
        .PARAMETER ForHtml
        Requires check IDs and validates nested findings for the saved HTML report.
        .OUTPUTS
        [PSCustomObject] Summary counts and optional valid findings.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$ForHtml,
        [Parameter()] [Switch]$IncludeResults,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Results
    )

    $summary = [Ordered]@{
        total            = 0
        pass             = 0
        warning          = 0
        fail             = 0
        error            = 0
        skipped          = 0
        blockingFailures = 0
    }
    $findings = [System.Collections.Generic.List[Object]]::new()
    $incompleteDetails = $false
    $verdicts = @('Pass', 'Warning', 'Fail', 'Error', 'Skipped')
    foreach ($result in $Results) {
        if ($result.Status -isnot [String] -or $result.Status -notin $verdicts) { continue }
        if ($ForHtml -and ($result.CheckId -isnot [String] -or [String]::IsNullOrWhiteSpace($result.CheckId))) { continue }
        $summary[$result.Status.ToLowerInvariant()]++
        $summary.total++
        if ($result.Status -ieq 'Fail' -and (Test-VcfUpgradePrecheckReportBlockingFlag -Value $result.Blocking)) {
            $summary.blockingFailures++
        }
        if ($ForHtml) {
            $issues = [Collections.Generic.List[String]]::new()
            $result = ConvertTo-VcfUpgradePrecheckHtmlFindingEvidence -Issues $issues -Result $result
            $incompleteDetails = $incompleteDetails -or $issues.Count -gt 0
        }
        if ($IncludeResults) { $findings.Add($result) }
    }
    return [PSCustomObject]@{
        Summary           = $summary
        Results           = $findings.ToArray()
        InvalidCount      = $Results.Count - $summary.total
        IncompleteDetails = $incompleteDetails
    }
}
function ConvertTo-VcfUpgradePrecheckReportJson {

    <#
        .SYNOPSIS
        Builds the aggregate run JSON object from a list of check results.

        .DESCRIPTION
        Produces the schema consumed by the bundled Python report server: a run-level summary
        (counts per status plus blockingFailures) and the full array of per-check result objects.

        .PARAMETER RunId
        Unique identifier for this run (e.g. a timestamp string).

        .PARAMETER EnvironmentName
        Display name of the environment at scan time, omitted when blank.

        .PARAMETER SddcManagerFqdn
        The SDDC Manager this run was executed against.

        .PARAMETER CheckId
        The explicit check ID(s) that were requested for this run. Empty means every check
        in the catalog ran.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects (from New-VcfUpgradePrecheckResult).

        .PARAMETER StartedAt
        UTC timestamp when the run began.

        .PARAMETER CompletedAt
        UTC timestamp when the run finished (or "now" for a partial/in-progress flush).

        .PARAMETER VcfVersion
        The running SDDC Manager's version string for this environment
        (Get-VcfUpgradePrecheckVcfVersion), e.g. "5.2.1.0-24305054". Empty when it could not be resolved -
        a non-fatal condition, see Invoke-VcfUpgradePrecheck.

        .PARAMETER OperationsFqdn
        VCF Operations FQDN for VCF 9 runs; omitted from the report when empty.

        .PARAMETER OperationsVersion
        VCF Operations version for VCF 9 runs; omitted from the report when empty.

        .PARAMETER VCenterFqdn
        The directly connected vCenter of a vSphere run; omitted from the report when empty.

        .PARAMETER VCenterVersion
        The release of that vCenter; omitted from the report when empty.

        .PARAMETER VcfDestinationRelease
        Requested upgrade release or family, omitted when the caller uses per-check defaults.

        .PARAMETER EnvironmentType
        The environment type the run executed against (e.g. 'VCF5', 'vSphere'), recorded in the
        scope block so the UI can explain out-of-scope areas.

        .PARAMETER SelectedDomain
        The domain names the run was limited to. Empty means every domain.

        .PARAMETER ScopeExclusion
        Areas that were wholly out of scope (Get-VcfUpgradePrecheckScopeExclusion). Empty for a partial
        in-progress flush, since an area is only known to be excluded once every check has run.

        .PARAMETER ScanInventory
        vCenter, cluster, host, physical-core, and vSAN witness inventory when available.

        .PARAMETER ScopeObservation
        Cumulative per-check scope decisions retained across supervised process batches.

        .PARAMETER ExtensionDiagnostics
        Invalid or missing partner packages, kept separate from check results.

        .OUTPUTS
        [PSCustomObject] ready for ConvertTo-Json.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [String[]]$CheckId = @(),
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [DateTime]$CompletedAt,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VcfVersion = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentType = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$OperationsFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$OperationsVersion = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterVersion = '',
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$SelectedDomain = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ScopeExclusion = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ScopeObservation = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$ScanInventory = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ExtensionDiagnostics = @(),
        [Parameter()] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $scope = [Ordered]@{
        environmentType = $EnvironmentType
        selectedDomains = @($SelectedDomain)
        excludedAreas   = @($ScopeExclusion)
        checkOutcomes   = @($ScopeObservation)
    }
    if ($null -ne $ScanInventory) { $scope['inventory'] = $ScanInventory }
    if (-not [String]::IsNullOrWhiteSpace($VcfDestinationRelease)) { $scope['requestedVcfDestinationRelease'] = $VcfDestinationRelease.Trim() }

    if ($null -eq $Results) { $Results = @() }
    $evidence = Get-VcfUpgradePrecheckReportEvidence -Results $Results

    $report = [Ordered]@{
        runId           = $RunId
        toolVersion      = $Script:VcfUpgradePrecheckVersion
        vcfVersion       = $VcfVersion
        startedAt        = $StartedAt.ToUniversalTime().ToString('o')
        completedAt      = $CompletedAt.ToUniversalTime().ToString('o')
        sddcManagerFqdn  = $SddcManagerFqdn
    }
    if (-not [String]::IsNullOrWhiteSpace($EnvironmentName)) { $report['environmentName'] = $EnvironmentName }
    if ($OperationsFqdn) { $report['operationsFqdn'] = $OperationsFqdn }
    if ($OperationsVersion) { $report['operationsVersion'] = $OperationsVersion }
    if ($VCenterFqdn) { $report['vcenterFqdn'] = $VCenterFqdn }
    if ($VCenterVersion) { $report['vcenterVersion'] = $VCenterVersion }
    $report['checkIds'] = $CheckId
    $report['summary'] = $evidence.Summary
    $report['scope'] = [PSCustomObject]$scope
    $report['extensionDiagnostics'] = @($ExtensionDiagnostics)
    $report['results'] = $Results
    return [PSCustomObject]$report
}
function Write-VcfUpgradePrecheckReportFragmentContent {
    <#
        .SYNOPSIS
        Writes JSON fragments through one bounded UTF-8 buffer.
        .DESCRIPTION
        Writes a prefix, comma-separated result fragments, and a suffix without joining the
        complete report. Leaves the caller-owned stream open and releases its writer on failure.
        .PARAMETER Prefix
        JSON text preceding the first result.
        .PARAMETER ResultFragment
        Already serialized results in publication order, including an empty collection.
        .PARAMETER Stream
        Writable stream owned by the caller.
        .PARAMETER Suffix
        JSON text following the last result.
        .EXAMPLE
        Write-VcfUpgradePrecheckReportFragmentContent -Stream $stream -Prefix '{"results":[' -ResultFragment $fragments -Suffix ']}'
        .NOTES
        Encoding has no BOM; a single fragment may exceed the writer buffer size.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [String]$Prefix,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$ResultFragment,
        [Parameter(Mandatory)] [IO.Stream]$Stream,
        [Parameter(Mandatory)] [String]$Suffix
    )

    $writer = [IO.StreamWriter]::new($Stream, [Text.UTF8Encoding]::new($false), 65536, $true)
    try {
        $writer.Write($Prefix)
        for ($index = 0; $index -lt $ResultFragment.Count; $index++) {
            if ($index -gt 0) { $writer.Write(',') }
            $writer.Write($ResultFragment[$index])
        }
        $writer.Write($Suffix)
        $writer.Flush()
    } finally { $writer.Dispose() }
}
function Write-VcfUpgradePrecheckReportJsonFile {
    <#
        .SYNOPSIS
        Writes a report checkpoint without constructing a complete JSON string.
        .DESCRIPTION
        Preserves ordered serialized results and metadata using a bounded UTF-8 writer.
        The caller handles transient I/O retries and journal publication.
        .PARAMETER LiteralPath
        Destination report file.
        .PARAMETER MetadataJson
        Serialized report object without its results property.
        .PARAMETER ResultFragment
        Already serialized results, including an empty collection.
        .EXAMPLE
        Write-VcfUpgradePrecheckReportJsonFile -LiteralPath $path -MetadataJson $metadata -ResultFragment $fragments
        .NOTES
        Disposes the file stream on every exit. A failed write leaves the recovery journal intact.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [String]$LiteralPath,
        [Parameter(Mandatory)] [String]$MetadataJson,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$ResultFragment
    )

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LiteralPath)
    $stream = [IO.FileStream]::new($resolvedPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $prefix = "$($MetadataJson.Substring(0, $MetadataJson.Length - 1)),`"results`":["
        Write-VcfUpgradePrecheckReportFragmentContent -Stream $stream -Prefix $prefix -ResultFragment $ResultFragment -Suffix "]}$([Environment]::NewLine)"
    } finally { $stream.Dispose() }
}
function Set-VcfUpgradePrecheckReportFileWithRetry {

    <#
        .SYNOPSIS
        Writes report content to a file, retrying on a transient Windows file-lock error.

        .DESCRIPTION
        Retries transient Windows file-lock failures. Fragment-based report checkpoints use a
        bounded UTF-8 writer; callers supplying only Value retain ordinary text-file writes.

        .PARAMETER LiteralPath
        Path to the file to write.

        .PARAMETER Value
        Content to write, or report metadata when ResultFragment is supplied.

        .PARAMETER ResultFragment
        Ordered serialized results for a report checkpoint; may be empty.

        .OUTPUTS
        None.

        .EXAMPLE
        Set-VcfUpgradePrecheckReportFileWithRetry -LiteralPath $path -Value $metadata -ResultFragment $fragments
        .NOTES
        Retries the complete checkpoint after a failed streamed write; recovery journals remain caller-owned.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$LiteralPath,
        [Parameter()] [AllowEmptyCollection()] [String[]]$ResultFragment,
        [Parameter(Mandatory = $true)] [String]$Value
    )

    $maxAttempts = 5
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            if ($PSBoundParameters.ContainsKey('ResultFragment')) {
                Write-VcfUpgradePrecheckReportJsonFile -LiteralPath $LiteralPath -MetadataJson $Value -ResultFragment $ResultFragment
            } else { Set-Content -LiteralPath $LiteralPath -Value $Value -ErrorAction Stop }
            return
        } catch [System.IO.IOException] {
            if ($attempt -eq $maxAttempts) {
                throw [System.InvalidOperationException]::new("Could not write report file `"$LiteralPath`" after $maxAttempts attempts: $($_.Exception.Message)")
            }
            Write-LogMessage -Type DEBUG -Message "Report file '$LiteralPath' was locked by another process (attempt $attempt/$maxAttempts); retrying."
            Start-Sleep -Milliseconds (200 * $attempt)
        }
    }
}
function Read-VcfUpgradePrecheckReportJournalLine {

    <#
        .SYNOPSIS
        Streams newline-committed records from a report journal snapshot.
        .DESCRIPTION
        Reads only the opening file length and ignores an unterminated tail. Buffers one
        record, with a transport limit, instead of retaining the complete journal history.
        .PARAMETER Path
        Journal file path.
        .PARAMETER MaximumRecordBytes
        Largest supported committed update, in bytes.
        .EXAMPLE
        Read-VcfUpgradePrecheckReportJournalLine -Path './Findings/latest.json.journal'
        .NOTES
        Writers append UTF-8 records and may replace the file while this reader is open.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [ValidateRange(1, [Int]::MaxValue)] [Int]$MaximumRecordBytes = 128MB,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $record = [IO.MemoryStream]::new()
    $buffer = [Byte[]]::new(65536)
    $encoding = [Text.UTF8Encoding]::new($false, $true)
    try {
        $remaining = $stream.Length
        while ($remaining -gt 0) {
            $count = $stream.Read($buffer, 0, [Int][Math]::Min($buffer.Length, $remaining))
            if ($count -eq 0) { break }
            $remaining -= $count
            $offset = 0
            while ($offset -lt $count) {
                $newline = [Array]::IndexOf($buffer, [Byte]10, $offset, ($count - $offset))
                $end = $count
                if ($newline -ge 0) { $end = $newline }
                if ($record.Length + $end - $offset -gt $MaximumRecordBytes) {
                    throw [IO.InvalidDataException]::new("Report journal record exceeds the $MaximumRecordBytes byte limit.")
                }
                $record.Write($buffer, $offset, ($end - $offset))
                if ($newline -ge 0) {
                    $encoding.GetString($record.GetBuffer(), 0, [Int]$record.Length)
                    $record.SetLength(0)
                    $offset = $end + 1
                } else { $offset = $end }
            }
        }
    } finally {
        $record.Dispose()
        $stream.Dispose()
    }
}
function Get-VcfUpgradePrecheckPublishedReport {

    <#
        .SYNOPSIS
        Reads a saved report including committed updates newer than its full checkpoint.
        .DESCRIPTION
        Reconstructs ordered journal records and ignores an uncommitted trailing line. Invalid
        committed updates fail rather than selecting rerun checks from stale findings.
        .PARAMETER Path
        Report JSON path with an optional adjacent .journal file.
        .EXAMPLE
        $report = Get-VcfUpgradePrecheckPublishedReport -Path './Findings/latest.json'
        .NOTES
        Journal recovery is also used by the bundled Python viewer and export endpoints.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $journalPath = "$Path.journal"
    $hasJournal = Test-Path -LiteralPath $journalPath -PathType Leaf
    $checkpoint = $null
    $results = [System.Collections.Generic.List[Object]]::new()
    $validVerdictCounts = [System.Collections.Generic.List[Int]]::new()
    $validVerdictCounts.Add(0)
    $verdicts = @('Pass', 'Warning', 'Fail', 'Error', 'Skipped')
    $runId = $null
    $report = $null
    $sequence = 0
    if ($hasJournal) {
        Read-VcfUpgradePrecheckReportJournalLine -Path $journalPath | ForEach-Object {
            $record = $_ | ConvertFrom-Json -ErrorAction Stop
            $integerVersion = $record.version -is [Int64] -or $record.version -is [Int]
            $integerSequence = $record.sequence -is [Int64] -or $record.sequence -is [Int]
            $integerOffset = $record.replaceFrom -is [Int64] -or $record.replaceFrom -is [Int]
            if (-not $integerVersion -or $record.version -ne 1 -or -not $integerSequence -or $record.sequence -ne $sequence -or
                -not $integerOffset -or $record.replaceFrom -lt 0 -or $record.replaceFrom -gt $results.Count -or
                $record.results -isnot [Array] -or $record.report.runId -isnot [String] -or [String]::IsNullOrWhiteSpace($record.report.runId) -or
                ($runId -and $runId -cne $record.report.runId)) {
                throw [IO.InvalidDataException]::new('Invalid committed report journal update.')
            }
            $runId = $record.report.runId
            $replacementOffset = [Int]$record.replaceFrom
            $removed = $results.Count - $replacementOffset
            $results.RemoveRange($replacementOffset, $removed)
            $results.AddRange([Object[]]$record.results)
            $validVerdictCounts.RemoveRange($replacementOffset + 1, $removed)
            $validCount = $validVerdictCounts[$replacementOffset]
            foreach ($result in $record.results) {
                if ($result.Status -is [String] -and $result.Status -in $verdicts) { $validCount++ }
                $validVerdictCounts.Add($validCount)
            }
            $total = $record.report.summary.total
            $integerTotal = $total -is [Int64] -or $total -is [Int]
            if (-not $integerTotal -or $total -lt 0 -or $total -gt $results.Count) {
                throw [IO.InvalidDataException]::new('The report journal result count does not match its summary.')
            }
            if ($total -ne $results.Count -and $total -ne $validCount) {
                throw [IO.InvalidDataException]::new('The report journal result count does not match its summary.')
            }
            $report = $record.report
            $sequence++
        }
    }
    $checkpointNewer = $false
    if ($hasJournal -and $null -ne $report -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        try {
            $checkpointNewer = (Get-Item -LiteralPath $Path -ErrorAction Stop).LastWriteTimeUtc -gt
                (Get-Item -LiteralPath $journalPath -ErrorAction Stop).LastWriteTimeUtc
        } catch { $checkpointNewer = $false }
    }
    if (-not $hasJournal -or $null -eq $report -or $checkpointNewer) {
        try { $checkpoint = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch {
            if (-not $hasJournal) { throw }
        }
    }
    if ($null -eq $report) { return $checkpoint }
    if ($checkpointNewer -and $null -ne $checkpoint -and $checkpoint.runId -cne $runId) { return $checkpoint }
    Add-Member -InputObject $report -NotePropertyName results -NotePropertyValue $results.ToArray() -Force
    return $report
}
function New-VcfUpgradePrecheckReportPublicationState {

    <#
        .SYNOPSIS
        Creates isolated state for durable result updates and bounded report checkpoints.
        .DESCRIPTION
        Each update is flushed to a journal before a full checkpoint may be deferred.
        .PARAMETER CheckpointIntervalMilliseconds
        Maximum elapsed interval between checkpoint opportunities.
        .PARAMETER MaximumJournalBytes
        Checkpoint when the active journal reaches this byte threshold; the next update starts a compact journal.
        .PARAMETER MaximumPendingPublications
        Maximum updates between full checkpoints.
        .PARAMETER MinimumReportCharacters
        Small reports keep full publication to avoid durability-flush overhead.
        .EXAMPLE
        $publicationState = New-VcfUpgradePrecheckReportPublicationState
        .NOTES
        Create one state per run and finalize it before returning normally.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [ValidateRange(1, 60000)] [Int]$CheckpointIntervalMilliseconds = 5000,
        [Parameter()] [ValidateRange(1, [Int64]::MaxValue)] [Int64]$MaximumJournalBytes = 32MB,
        [Parameter()] [ValidateRange(1, 1000)] [Int]$MaximumPendingPublications = 20,
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$MinimumReportCharacters = 262144
    )

    return @{
        Clock = [Diagnostics.Stopwatch]::StartNew()
        Interval = $CheckpointIntervalMilliseconds
        MaximumPending = $MaximumPendingPublications
        MaximumJournalBytes = $MaximumJournalBytes
        ResetJournal = $false
        MinimumCharacters = $MinimumReportCharacters
        Enabled = $false
        SharedJournal = $false
        LastCheckpoint = -$CheckpointIntervalMilliseconds
        Pending = 0
        Sequence = 0
        Fragments = [System.Collections.Generic.List[String]]::new()
        Lengths = @{}
        LastReport = $null
        Completed = $false
        CheckpointCurrent = $false
    }
}
function Add-VcfUpgradePrecheckReportJournalRecord {

    <#
        .SYNOPSIS
        Flushes a complete JSON update to a report journal with transient I/O retries.
        .DESCRIPTION
        Reset replaces the journal atomically. Append retries truncate to the last committed
        length so a partial write cannot poison subsequent updates.
        .PARAMETER CommittedLength
        Byte offset of the previous committed update.
        .PARAMETER LiteralPath
        Journal path next to its report.
        .PARAMETER Reset
        Starts a new run using a unique temporary file and atomic replacement.
        .PARAMETER ResultFragment
        Optional results written between Value and Suffix without joining them.
        .PARAMETER Suffix
        Closing JSON text when ResultFragment is supplied.
        .PARAMETER Value
        One newline-terminated JSON record, or its prefix when ResultFragment is supplied.
        .EXAMPLE
        $length = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value $record -CommittedLength 0 -Reset
        .NOTES
        Flush(true) makes committed updates independent of PowerShell cleanup handlers.
    #>

    [CmdletBinding()]
    [OutputType([Int64])]
    Param (
        [Parameter(Mandatory)] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$CommittedLength,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$LiteralPath,
        [Parameter()] [Switch]$Reset,
        [Parameter()] [AllowEmptyCollection()] [String[]]$ResultFragment,
        [Parameter()] [AllowEmptyString()] [String]$Suffix = '',
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$Value
    )

    $bytes = $null
    $hasFragments = $PSBoundParameters.ContainsKey('ResultFragment')
    if (-not $hasFragments) { $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Value) }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        $stream = $null
        $temporaryPath = $null
        try {
            $writePath = $LiteralPath
            if ($Reset) {
                $temporaryPath = Join-Path -Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($LiteralPath))) -ChildPath "vcf-upgrade-precheck-journal-$([Guid]::NewGuid().ToString('N')).tmp"
                $writePath = $temporaryPath
            }
            $stream = [IO.FileStream]::new($writePath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
            if ($stream.Length -lt $CommittedLength) {
                throw [IO.InvalidDataException]::new('The report journal is shorter than its committed length.')
            }
            $stream.SetLength($CommittedLength)
            $stream.Position = $CommittedLength
            if ($hasFragments) {
                Write-VcfUpgradePrecheckReportFragmentContent -Stream $stream -Prefix $Value -ResultFragment $ResultFragment -Suffix $Suffix
            } else { $stream.Write($bytes, 0, $bytes.Length) }
            $stream.Flush($true)
            $length = $stream.Position
            $stream.Dispose()
            $stream = $null
            if ($Reset) { [IO.File]::Move($temporaryPath, $LiteralPath, $true) }
            return $length
        } catch [IO.IOException], [UnauthorizedAccessException] {
            if ($attempt -eq 5) {
                $message = "Could not publish report journal '$LiteralPath' after $attempt attempts: $($_.Exception.Message)"
                throw [IO.IOException]::new($message, $_.Exception)
            }
            Start-Sleep -Milliseconds (200 * $attempt)
        } finally {
            if ($null -ne $stream) { $stream.Dispose() }
            if ($temporaryPath -and [IO.File]::Exists($temporaryPath)) { [IO.File]::Delete($temporaryPath) }
        }
    }
}
function New-VcfUpgradePrecheckReportJournalLink {

    <#
        .SYNOPSIS
        Atomically shares a journal between its run report and latest.json when supported.
        .DESCRIPTION
        A hard link permits one durable flush to publish both views. Unsupported filesystems
        fall back to independently flushed journals.
        .PARAMETER LiteralPath
        Latest report journal path.
        .PARAMETER Target
        Existing run report journal.
        .EXAMPLE
        $shared = New-VcfUpgradePrecheckReportJournalLink -LiteralPath $latestJournal -Target $runJournal
        .NOTES
        The temporary link is replaced atomically so readers retain a complete prior journal.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory)] [String]$LiteralPath,
        [Parameter(Mandatory)] [String]$Target
    )

    $temporaryPath = Join-Path -Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($LiteralPath))) -ChildPath "vcf-upgrade-precheck-journal-$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $null = New-Item -ItemType HardLink -Path $temporaryPath -Target $Target -ErrorAction Stop
        [IO.File]::Move($temporaryPath, $LiteralPath, $true)
        return $true
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Shared report journals are unavailable; using independent durable journal files.'
        return $false
    } finally {
        if ([IO.File]::Exists($temporaryPath)) { [IO.File]::Delete($temporaryPath) }
    }
}
function Update-VcfUpgradePrecheckReportJournal {

    <#
        .SYNOPSIS
        Publishes durable result changes and decides whether a full checkpoint is due.
        .DESCRIPTION
        Stores metadata and the changed result suffix. Unchanged result fragments are omitted.
        .PARAMETER Final
        Requires a full checkpoint regardless of interval or pending count.
        .PARAMETER MetadataJson
        Compact report metadata without results.
        .PARAMETER Path
        The run report and latest.json paths.
        .PARAMETER ResultFragment
        Ordered JSON fragments for the current results.
        .PARAMETER State
        Publication state belonging to this run.
        .EXAMPLE
        $checkpoint = Update-VcfUpgradePrecheckReportJournal -State $state -MetadataJson $metadata -ResultFragment $fragments -Path $paths
        .NOTES
        State advances only after both journals have committed the same update.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter()] [Switch]$Final,
        [Parameter(Mandatory)] [String]$MetadataJson,
        [Parameter(Mandatory)] [String[]]$Path,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$ResultFragment,
        [Parameter(Mandatory)] [Hashtable]$State
    )

    if (-not $State.Enabled) {
        $characters = $MetadataJson.Length
        foreach ($fragment in $ResultFragment) { $characters += $fragment.Length }
        if ($characters -lt $State.MinimumCharacters) { return $true }
        foreach ($reportPath in $Path) {
            if ([Text.Encoding]::UTF8.GetByteCount([IO.Path]::GetFileName($reportPath)) -gt 247) { return $true }
        }
        $State.Enabled = $true
    }
    $firstChanged = 0
    $sequence = $State.Sequence
    if ($State.ResetJournal) { $sequence = 0 }
    while (-not $State.ResetJournal -and $firstChanged -lt $State.Fragments.Count -and $firstChanged -lt $ResultFragment.Count -and
        $State.Fragments[$firstChanged] -ceq $ResultFragment[$firstChanged]) { $firstChanged++ }
    $delta = [System.Collections.Generic.List[String]]::new()
    for ($index = $firstChanged; $index -lt $ResultFragment.Count; $index++) { $delta.Add($ResultFragment[$index]) }
    $record = "{`"version`":1,`"sequence`":$sequence,`"replaceFrom`":$firstChanged,`"report`":$MetadataJson,`"results`":["
    $recordSuffix = "]}`n"
    $lengths = @{}
    $runJournalPath = "$($Path[0]).journal"
    for ($pathIndex = 0; $pathIndex -lt $Path.Count; $pathIndex++) {
        $journalPath = "$($Path[$pathIndex]).journal"
        if ($pathIndex -eq 1 -and $sequence -eq 0) {
            $State.SharedJournal = New-VcfUpgradePrecheckReportJournalLink -LiteralPath $journalPath -Target $runJournalPath
        }
        if ($pathIndex -eq 1 -and $State.SharedJournal) {
            $lengths[$journalPath] = $lengths[$runJournalPath]
            continue
        }
        $committedLength = 0
        if ($sequence -gt 0 -and $State.Lengths.ContainsKey($journalPath)) { $committedLength = $State.Lengths[$journalPath] }
        $lengths[$journalPath] = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $journalPath -Value $record `
            -CommittedLength $committedLength -Reset:($sequence -eq 0) -ResultFragment $delta.ToArray() -Suffix $recordSuffix
    }
    $State.Lengths = $lengths
    $State.Sequence = $sequence + 1
    $State.ResetJournal = $false
    $State.Pending++
    $State.Fragments.Clear()
    $State.Fragments.AddRange($ResultFragment)
    return $Final -or $State.Pending -ge $State.MaximumPending -or
        $lengths[$runJournalPath] -ge $State.MaximumJournalBytes -or
        ($State.Clock.ElapsedMilliseconds - $State.LastCheckpoint) -ge $State.Interval
}
function Remove-VcfUpgradePrecheckReportRecoveryJournal {

    <#
        .SYNOPSIS
        Removes recovery journals after a complete full checkpoint.
        .DESCRIPTION
        A locked recovery file is retained with a diagnostic; the complete report remains valid.
        .PARAMETER State
        Publication state whose checkpoint is current.
        .EXAMPLE
        Remove-VcfUpgradePrecheckReportRecoveryJournal -State $publicationState
        .NOTES
        File removal does not affect an already published full report.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [Hashtable]$State
    )

    foreach ($journalPath in $State.Lengths.Keys) {
        try { Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop } catch {
            Write-LogMessage -Type WARNING -Message "The final report is complete but its recovery journal could not be removed: $journalPath"
        }
    }
    $State.Completed = $true
}
function Complete-VcfUpgradePrecheckReportPublication {

    <#
        .SYNOPSIS
        Writes the final full report for the last durably published result set.
        .DESCRIPTION
        Used on normal VCF 9 completion and when an orchestrator exits through an exception.
        .PARAMETER State
        Publication state for the run.
        .PARAMETER SuppressFailure
        Logs a finalization failure while preserving an exception already being propagated.
        .EXAMPLE
        Complete-VcfUpgradePrecheckReportPublication -State $publicationState
        .NOTES
        Hard process termination is recovered from the committed journal by report readers.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [Hashtable]$State,
        [Parameter()] [Switch]$SuppressFailure
    )

    if ($State.Completed -or $null -eq $State.LastReport) { return }
    if ($State.CheckpointCurrent) {
        Remove-VcfUpgradePrecheckReportRecoveryJournal -State $State
        return
    }
    try {
        $null = Write-VcfUpgradePrecheckReport -Report $State.LastReport -OutputPath $State.OutputPath -EnvironmentName $State.EnvironmentName `
            -SerializedResultCache $State.Cache -PublicationState $State -Final
    } catch {
        if (-not $SuppressFailure) { throw }
        Write-LogMessage -Type WARNING -Message "Final report checkpoint failed; committed findings remain in its journal: $($_.Exception.Message)"
    }
}
function ConvertTo-VcfUpgradePrecheckReportResultFragment {

    <#
        .SYNOPSIS
        Serializes changed results while reusing unchanged JSON fragments.
        .DESCRIPTION
        Keeps result order and the existing bounded depth fallback. Cached fragments retain
        their source result identity; removed results are discarded from the cache.
        .PARAMETER Results
        Current ordered report results, including an empty report.
        .PARAMETER SerializedResultCache
        Optional cache belonging to this report publication.
        .OUTPUTS
        [PSCustomObject] Fragments array and CacheHits count.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckReportResultFragment -Results $report.results -SerializedResultCache $cache
        .NOTES
        Updates the supplied fragment cache in place.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter()] [AllowNull()] [System.Collections.Generic.List[Object]]$SerializedResultCache
    )

    $serializationCacheHits = 0
    $resultIndex = 0
    $resultFragments = @(foreach ($result in $Results) {
        if ($null -ne $SerializedResultCache -and $resultIndex -lt $SerializedResultCache.Count -and
            [Object]::ReferenceEquals($SerializedResultCache[$resultIndex].Result, $result)) {
            $serializationCacheHits++
            $cachedJson = $SerializedResultCache[$resultIndex].Json
            $resultIndex++
            $cachedJson
            continue
        }
        $resultJson = $null
        foreach ($depth in @(12, 8, 5, 3, 2)) {
            try {
                $resultJson = $result | ConvertTo-Json -Depth $depth -Compress -ErrorAction Stop
                break
            } catch {
                if ($depth -eq 2) {
                    throw $_
                }
                Write-LogMessage -Type DEBUG -Message "Result '$($result.CheckId)' serialization at -Depth $depth failed ($($_.Exception.Message)); retrying at a shallower depth."
            }
        }
        if ($null -ne $SerializedResultCache) {
            $entry = [PSCustomObject]@{ Result = $result; Json = $resultJson }
            if ($resultIndex -lt $SerializedResultCache.Count) {
                $SerializedResultCache[$resultIndex] = $entry
            } else {
                $SerializedResultCache.Add($entry)
            }
        }
        $resultIndex++
        $resultJson
    })
    if ($null -ne $SerializedResultCache -and $SerializedResultCache.Count -gt $resultIndex) {
        $SerializedResultCache.RemoveRange($resultIndex, $SerializedResultCache.Count - $resultIndex)
    }

    return [PSCustomObject]@{ Fragments = $resultFragments; CacheHits = $serializationCacheHits }
}
function Clear-VcfUpgradePrecheckPublishedResultPayload {
    <#
        .SYNOPSIS
        Releases detailed result objects after a domain report has been durably published.
        .DESCRIPTION
        Retains compact summaries and the existing immutable JSON fragments for checkpoints.
        Standalone module calls preserve their complete in-memory return values.
        .PARAMETER Cache
        Result identities and serialized fragments owned by the active domain.
        .PARAMETER RunId
        Owning supervised domain run.
        .EXAMPLE
        Clear-VcfUpgradePrecheckPublishedResultPayload -Cache $cache -RunId $runId
        .NOTES
        Called only after report publication succeeds. Keeping the existing serialized copy
        avoids repeated disk reads or JSON parsing while releasing the larger PowerShell graph.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Collections.Generic.List[Object]]$Cache,
        [Parameter(Mandatory)] [String]$RunId
    )

    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -cne $RunId -or $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -cne $RunId) { return }
    foreach ($entry in $Cache) {
        if ($entry.PSObject.Properties['DetailsReleased']) { continue }
        foreach ($property in @('HostDetails','Rows')) {
            if ($null -ne $entry.Result.PSObject.Properties[$property]) { $entry.Result.$property = @() }
        }
        $entry | Add-Member -NotePropertyName DetailsReleased -NotePropertyValue $true
    }
}
function Write-VcfUpgradePrecheckReport {

    <#
        .SYNOPSIS
        Writes a run report to disk as both <environmentName>-<runId>-findings.json and latest.json.

        .DESCRIPTION
        The bundled Python report server polls the output directory for these files - there is
        no network API between the PowerShell engine and the Python viewer. Without publication
        state, every call writes both full reports. With state, large reports publish durable
        result updates to adjacent journals between full checkpoints. The bundled viewers and
        rerun selection recover these updates if the writer is terminated. Finalization writes
        the complete report and removes its journals. Filenames remain keyed on the run ID.
        Compact JSON preserves the parsed report schema and evidence.

        .PARAMETER Report
        The object returned by ConvertTo-VcfUpgradePrecheckReportJson.

        .PARAMETER OutputPath
        Directory to write <environmentName>-<runId>-findings.json and latest.json into. Created if missing.

        .PARAMETER EnvironmentName
        Human-readable name of the environment (from environments.json), used in report filenames.
        When omitted, falls back to the run-<id>.json format for backwards compatibility.

        .PARAMETER PublicationState
        Optional run-local state enabling durable updates between bounded full checkpoints.

        .PARAMETER Final
        Forces a final full checkpoint and removes its recovery journals after successful writes.

        .PARAMETER SerializedResultCache
        Optional per-run cache of result objects and their JSON fragments.

        .OUTPUTS
        [String] path to the run-specific JSON file written.

        .EXAMPLE
        Write-VcfUpgradePrecheckReport -Report $report -OutputPath "$env:VcfUpgradePrecheckBaseDirectory\Findings" -EnvironmentName "VCF520-vRSLCM"

        .NOTES
        Keep a report's .journal file with its checkpoint until recovery or finalization completes.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter()] [Switch]$Final,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter()] [AllowNull()] [Hashtable]$PublicationState,
        [Parameter(Mandatory = $true)] [PSObject]$Report,
        [Parameter(Mandatory = $false)] [AllowNull()] [System.Collections.Generic.List[Object]]$SerializedResultCache
    )

    if ($null -ne $PublicationState) {
        $OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    }
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force
    }

    $serializationTimer = [Diagnostics.Stopwatch]::StartNew()
    $serialization = ConvertTo-VcfUpgradePrecheckReportResultFragment -Results $Report.results -SerializedResultCache $SerializedResultCache
    $resultFragments = $serialization.Fragments
    $resultIndex = $resultFragments.Count
    $serializationCacheHits = $serialization.CacheHits

    $reportWithoutResults = $Report | Select-Object -Property * -ExcludeProperty results
    $metadataDepth = 5
    if ($null -ne $Report.scope.inventory.vCenterDetails) { $metadataDepth = 12 }
    $topJson = $reportWithoutResults | ConvertTo-Json -Depth $metadataDepth -Compress
    $jsonCharacters = $topJson.Length + ',"results":[]'.Length + [Math]::Max(0, $resultIndex - 1)
    foreach ($fragment in @($resultFragments)) { $jsonCharacters += $fragment.Length }
    Write-VcfUpgradePrecheckResourceSnapshot -Stage report-serialize -Counters @{
        ResultCount = $resultIndex; CacheHits = $serializationCacheHits; SerializedResults = $resultIndex - $serializationCacheHits
        ElapsedMs = $serializationTimer.Elapsed.TotalMilliseconds; JsonCharacters = $jsonCharacters
    }
    $writeTimer = [Diagnostics.Stopwatch]::StartNew()

    if ([String]::IsNullOrWhiteSpace($EnvironmentName)) {
        $runFilePath = Join-Path -Path $OutputPath -ChildPath "run-$($Report.runId).json"
    } else {
        $runFilePath = Join-Path -Path $OutputPath -ChildPath "$EnvironmentName-$($Report.runId)-findings.json"
    }
    $latestFilePath = Join-Path -Path $OutputPath -ChildPath 'latest.json'

    if ($null -ne $PublicationState) {
        if ($PublicationState.Completed) { throw [InvalidOperationException]::new('The report publication state is already complete.') }
        $PublicationState.CheckpointCurrent = $false
        if ($PublicationState.RunPath -and $PublicationState.RunPath -cne $runFilePath) {
            throw [ArgumentException]::new('Report publication state cannot be shared across report paths or runs.')
        }
        $PublicationState.RunPath = $runFilePath
        $fragments = @()
        if ($null -ne $resultFragments) { $fragments = @($resultFragments) }
        $checkpoint = Update-VcfUpgradePrecheckReportJournal -State $PublicationState -MetadataJson $topJson -ResultFragment $fragments `
            -Path @($runFilePath, $latestFilePath) -Final:$Final
        $PublicationState.LastReport = $Report
        $PublicationState.OutputPath = $OutputPath
        $PublicationState.EnvironmentName = $EnvironmentName
        $PublicationState.Cache = $SerializedResultCache
        if (-not $checkpoint) {
            Write-VcfUpgradePrecheckResourceSnapshot -Stage report-write -Counters @{
                ResultCount = $resultIndex; JsonCharacters = $jsonCharacters; CheckpointWritten = $false; ElapsedMs = $writeTimer.Elapsed.TotalMilliseconds
            }
            return $runFilePath
        }
    }
    Set-VcfUpgradePrecheckReportFileWithRetry -LiteralPath $runFilePath -Value $topJson -ResultFragment $resultFragments
    Set-VcfUpgradePrecheckReportFileWithRetry -LiteralPath $latestFilePath -Value $topJson -ResultFragment $resultFragments
    if ($null -eq $PublicationState) {
        foreach ($journalPath in @("$runFilePath.journal", "$latestFilePath.journal")) {
            if (Test-Path -LiteralPath $journalPath) { Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop }
        }
    }
    if ($null -ne $PublicationState) {
        $PublicationState.LastCheckpoint = $PublicationState.Clock.ElapsedMilliseconds
        $PublicationState.Pending = 0
        $PublicationState.CheckpointCurrent = $true
        $PublicationState.ResetJournal = $true
        if ($Final) { Remove-VcfUpgradePrecheckReportRecoveryJournal -State $PublicationState }
    }

    Write-VcfUpgradePrecheckResourceSnapshot -Stage report-write -Counters @{
        ResultCount = $resultIndex; JsonCharacters = $jsonCharacters; CheckpointWritten = $true; ElapsedMs = $writeTimer.Elapsed.TotalMilliseconds
    }
    if ($null -ne $SerializedResultCache) {
        Clear-VcfUpgradePrecheckPublishedResultPayload -Cache $SerializedResultCache -RunId $Report.runId
    }
    return $runFilePath
}
function Get-VcfUpgradePrecheckTimestampedReportPath {

    <#
        .SYNOPSIS
        Builds a human-friendly, timestamp-based path for a completed run's report file.

        .DESCRIPTION
        Findings/report filenames are keyed on the run's internal run ID (e.g. a short hex
        string handed down by the bundled Python server) while the run is in progress, so every
        partial flush for that run overwrites the same file. Once the run is complete there is
        no further need for that consistency, and the run ID is not a useful lookup key for a
        human browsing the Findings folder - this swaps it for a "yyyyMMdd-HHmmss" timestamp.

        .PARAMETER Path
        Path to an existing report artifact (e.g. the findings JSON file) whose filename
        contains -RunId.

        .PARAMETER RunId
        The run ID currently embedded in the filename.

        .PARAMETER CompletedAt
        The run's completion time, used to build the replacement timestamp.

        .OUTPUTS
        [String] the new path, or the original -Path unchanged if -RunId was not found in the
        filename.

        .EXAMPLE
        Get-VcfUpgradePrecheckTimestampedReportPath -Path 'VCF52-VRSLCM-df248dbfd49b-findings.json' -RunId 'df248dbfd49b' -CompletedAt (Get-Date)
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter(Mandatory = $true)] [DateTime]$CompletedAt
    )

    $leaf = Split-Path -Path $Path -Leaf
    if ($leaf -notmatch [Regex]::Escape($RunId)) {
        return $Path
    }

    $directory = Split-Path -Path $Path -Parent
    $timestamp = $CompletedAt.ToString('yyyyMMdd-HHmmss')
    $newLeaf = $leaf -replace [Regex]::Escape($RunId), $timestamp

    if ([String]::IsNullOrWhiteSpace($directory)) {
        return $newLeaf
    }
    return Join-Path -Path $directory -ChildPath $newLeaf
}
function Write-VcfUpgradePrecheckCheckProgress {

    <#
        .SYNOPSIS
        Prints a "[N/Total] Running <check>..." line before a check starts.

        .DESCRIPTION
        This module's own replacement for PowerCLI cmdlets' (Invoke-VMScript in particular)
        default Write-Progress rendering, which surfaces as raw, unstyled "[percent complete: N]"
        noise in the console - confirmed live to be genuinely confusing/unhelpful output, not
        useful progress information, since it reflects one internal API call's wait state rather
        than the run's actual progress. $ProgressPreference is set to SilentlyContinue for the
        whole run (see Invoke-VcfUpgradePrecheck) to suppress that noise; this function is the
        intentional replacement, so a live run is never completely silent between checks.

        .PARAMETER Index
        1-based position of this check in the run.

        .PARAMETER Total
        Total number of checks in this run.

        .PARAMETER CheckId
        The check ID.

        .PARAMETER DisplayName
        The check's human-readable title (Data/CheckCatalog.json's "displayName") - shown instead
        of -CheckId so a live run reads like the report a user will see, not the internal id.

        .OUTPUTS
        None. Writes directly to the console.

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are intentional interactive console output. Use Write-LogMessage for diagnostic logging.
        Sets $Script:VcfUpgradePrecheckCurrentCheckId so worker diagnostics retain the active check identity.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [Int]$Index,
        [Parameter(Mandatory = $true)] [Int]$Total,
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    $label = if ($DisplayName) { $DisplayName } else { $CheckId }
    $Script:VcfUpgradePrecheckCurrentCheckId = $CheckId
    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
        Write-Host "VCF_UPGRADE_PRECHECK_CHECK_START: $CheckId"
    }
    Write-Host "[$Index/$Total] Running $label..." -ForegroundColor Gray
    Write-LogMessage -Type INFO -FileOnly -Message "[$Index/$Total] Running $label..."
    Write-VcfUpgradePrecheckResourceSnapshot -Stage check-start -CheckId $CheckId
}
function Write-VcfUpgradePrecheckCheckCompletion {

    <#
        .SYNOPSIS
        Signals that a supervised check finished publishing its findings.
        .DESCRIPTION
        Call after saving the check's findings and scope observations.
        .PARAMETER CheckId
        The check ID used in the corresponding start marker.
        .EXAMPLE
        Write-VcfUpgradePrecheckCheckCompletion -CheckId 'esx_hardware_detail'
        .NOTES
        Write-Host is the primary output mechanism in this function because the launcher reads the completion marker from the console stream.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId
    )

    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
        Write-Host "VCF_UPGRADE_PRECHECK_CHECK_END: $CheckId"
    }
}
function Write-VcfUpgradePrecheckCheckOutcome {

    <#
        .SYNOPSIS
        Prints the one-line, color-coded outcome of a finding.

        .DESCRIPTION
        Paired with Write-VcfUpgradePrecheckCheckProgress - together they give real-time, per-check
        feedback for a live run, replacing the raw PowerCLI progress-bar noise this project
        deliberately suppresses. Uses the same color convention as Write-VcfUpgradePrecheckConsoleSummary
        (Red = blocking fail, Yellow = fail/warning, DarkYellow = error, Green = pass).

        .PARAMETER Result
        The result just produced for this check, including a missing result.

        .OUTPUTS
        None. Writes directly to the console.

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are intentional interactive console output. Use Write-LogMessage for diagnostic logging.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Result
    )

    $status = $Result.Status
    if ($status -isnot [String] -or [String]::IsNullOrWhiteSpace($status)) { $status = 'Missing or invalid verdict' }
    $checkId = [String]$Result.CheckId
    $blocking = Test-VcfUpgradePrecheckReportBlockingFlag -Value $Result.Blocking
    $color = switch ($status) {
        'Pass' { 'Green' }
        'Skipped' { 'DarkGray' }
        'Warning' { 'Yellow' }
        'Fail' { if ($blocking) { 'Red' } else { 'Yellow' } }
        'Error' { 'DarkYellow' }
        'Missing or invalid verdict' { 'DarkYellow' }
        default { 'White' }
    }
    $suffix = if ($status -eq 'Fail' -and $blocking) { 'BLOCKING FAIL' } else { $status.ToUpperInvariant() }
    $baseLabel = if ($Result.DisplayName) { $Result.DisplayName } elseif ($checkId) { $checkId } else { 'Check' }
    $label = if ($Result.Component) { "$baseLabel [$($Result.Component)]" } elseif ($Result.Domain) { "$baseLabel [$($Result.Domain)]" } else { $baseLabel }
    $durationSuffix = if ($null -ne $Result.DurationMs) { " ($(Format-VcfUpgradePrecheckDuration -Milliseconds $Result.DurationMs))" } else { '' }

    Write-Host "  -> ${label}: $suffix$durationSuffix" -ForegroundColor $color
    Write-LogMessage -Type INFO -FileOnly -Message "  -> ${label}: $suffix$durationSuffix"
    Write-VcfUpgradePrecheckResourceSnapshot -Stage check-result -CheckId $checkId -Scope ([String]$Result.TargetComponent) `
        -Counters @{ ElapsedMs = $Result.DurationMs; Rows = [Int]$Result.Rows.Count; HostDetails = [Int]$Result.HostDetails.Count }
}
function Get-VcfUpgradePrecheckSubProgressEstimate {

    <#
        .SYNOPSIS
        Estimates the seconds remaining in an iterating check from the pace of the items finished so far.

        .DESCRIPTION
        Returns $null until the first batch (BatchSize items) has completed, and once every item is
        done. Otherwise averages the elapsed time over the items completed since TimingBaselineCurrent
        and multiplies by the items remaining. A parallel caller can exclude its startup batch.

        .PARAMETER Current
        Number of items completed so far.

        .PARAMETER Total
        Total number of items being iterated.

        .PARAMETER BatchSize
        Items processed concurrently; no estimate is made before this many have completed.

        .PARAMETER ScanStartedAt
        UTC time the measured iteration began.

        .PARAMETER TimingBaselineCurrent
        Items already complete when the measurement began; excluded from the sampled pace.

        .OUTPUTS
        [Nullable[Int]] Estimated seconds remaining, or $null when no estimate is available.

        .EXAMPLE
        Get-VcfUpgradePrecheckSubProgressEstimate -Current 10 -Total 50 -BatchSize 10 -ScanStartedAt ([DateTime]::UtcNow.AddSeconds(-30))
        # 120
    #>

    [CmdletBinding()]
    [OutputType([Nullable[Int]])]
    Param (
        [Parameter(Mandatory = $true)] [Int]$Current,
        [Parameter(Mandatory = $true)] [Int]$Total,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 50)] [Int]$BatchSize,
        [Parameter(Mandatory = $true)] [DateTime]$ScanStartedAt,
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$TimingBaselineCurrent = 0
    )

    $sampleCount = $Current - $TimingBaselineCurrent
    if ($sampleCount -lt $BatchSize -or $Current -ge $Total) { return $null }
    $elapsedSeconds = ([DateTime]::UtcNow - $ScanStartedAt).TotalSeconds
    return [Int][Math]::Ceiling($elapsedSeconds / $sampleCount * ($Total - $Current))
}
function Write-VcfUpgradePrecheckSubProgress {

    <#
        .SYNOPSIS
        Reports a long-running check's internal iteration progress (e.g. "host 3/12") for the
        browser UI to display alongside the per-check progress bar.

        .DESCRIPTION
        Writes a small progress.json into $Context.OutputPath - the same directory latest.json
        lives in - polled by the bundled Python server's /api/run/status endpoint and rendered by
        Tools/vcf-upgrade-precheck-ui.html as a sub-progress line under "Current: <check name>". A check
        with only one item (or that never calls this) simply never gets a sub-progress line.

        Best-effort: a write failure here must never fail the check itself, so all errors are
        swallowed after a DEBUG log line.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. No-ops if Context.OutputPath was never set (e.g. a check
        function invoked directly in a unit test, outside Invoke-VcfUpgradePrecheck).

        .PARAMETER Current
        Number of items completed so far.

        .PARAMETER Total
        Total number of items being iterated.

        .PARAMETER Label
        Human-readable name of the current item (e.g. an ESX host's name).

        .PARAMETER Unit
        What Current/Total are counting, rendered by the browser UI (e.g. "hosts", "vSAN hosts",
        "poll attempts"). Defaults to 'hosts'. Counts include only items eligible for this check.

        .PARAMETER VCenterFqdn
        vCenter whose eligible hosts are counted; omitted for progress without a vCenter scope.

        .PARAMETER ScanStartedAt
        UTC time the iteration began. When supplied, the first completed batch yields an estimated
        time remaining in the log line and in progress.json (etaSeconds).

        .PARAMETER TimingBaselineCurrent
        Items already complete at ScanStartedAt; progress counts still include these items.

        .PARAMETER BatchSize
        Items processed concurrently; the estimate starts once this many measured items have completed.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Int]$Current,
        [Parameter(Mandatory = $true)] [Int]$Total,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Label = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Unit = 'hosts',
        [Parameter()] [AllowEmptyString()] [String]$VCenterFqdn = '',
        [Parameter(Mandatory = $false)] [Nullable[DateTime]]$ScanStartedAt = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$BatchSize = 1,
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$TimingBaselineCurrent = 0
    )

    $etaSeconds = $null
    if ($null -ne $ScanStartedAt) {
        $etaSeconds = Get-VcfUpgradePrecheckSubProgressEstimate -Current $Current -Total $Total -BatchSize $BatchSize -ScanStartedAt $ScanStartedAt -TimingBaselineCurrent $TimingBaselineCurrent
    }
    $etaSuffix = if ($null -ne $etaSeconds) { ", estimated $(Format-VcfUpgradePrecheckDurationCompact -Milliseconds ($etaSeconds * 1000)) remaining" } else { '' }
    $labelSuffix = if ([String]::IsNullOrEmpty($Label)) { '' } else { " (last: $Label)" }
    $progressText = if ($Unit -eq 'hosts') { "$Current hosts out of $Total hosts scanned" } else { "$Current of $Total $Unit" }
    if (-not [String]::IsNullOrWhiteSpace($VCenterFqdn)) {
        $progressText = "vCenter ${VCenterFqdn}: $Current/$Total $Unit"
        if ($Unit -in @('hosts', 'vSAN hosts')) { $progressText += ' scanned' }
    }
    Write-LogMessage -Type INFO -FileOnly -Message "Progress: $progressText$labelSuffix$etaSuffix"

    if ([String]::IsNullOrWhiteSpace($Context.OutputPath)) {
        return
    }

    try {
        if (-not (Test-Path -LiteralPath $Context.OutputPath -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $Context.OutputPath -Force
        }
        $payload = [Ordered]@{
            current   = $Current
            total     = $Total
            label     = $Label
            unit      = $Unit
            vCenterFqdn = $VCenterFqdn
            etaSeconds = $etaSeconds
            updatedAt = [DateTime]::UtcNow.ToString('o')
        }
        $progressPath = Join-Path -Path $Context.OutputPath -ChildPath 'progress.json'
        Set-Content -LiteralPath $progressPath -Value ($payload | ConvertTo-Json -Depth 2) -ErrorAction Stop
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not write sub-progress file: $($_.Exception.Message)"
    }
}
function Clear-VcfUpgradePrecheckSubProgress {

    <#
        .SYNOPSIS
        Clears any sub-progress reported by the check that just finished, so a later, shorter
        check never displays a stale "host 12/12" line left over from a prior check.

        .DESCRIPTION
        Called by Invoke-VcfUpgradePrecheck immediately after every check returns, regardless of that
        check's status - not just the ones that call Write-VcfUpgradePrecheckSubProgress. Best-effort,
        same as Write-VcfUpgradePrecheckSubProgress.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. No-ops if Context.OutputPath was never set.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if ([String]::IsNullOrWhiteSpace($Context.OutputPath)) {
        return
    }

    $progressPath = Join-Path -Path $Context.OutputPath -ChildPath 'progress.json'
    try {
        if (Test-Path -LiteralPath $progressPath -PathType Leaf) {
            Remove-Item -LiteralPath $progressPath -Force -ErrorAction Stop
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not clear sub-progress file: $($_.Exception.Message)"
    }
}
function Format-VcfUpgradePrecheckDuration {

    <#
        .SYNOPSIS
        Formats a duration in milliseconds as a short, human-readable string.

        .PARAMETER Milliseconds
        Duration in milliseconds (e.g. VcfUpgradePrecheck.Result's DurationMs).

        .OUTPUTS
        [String] "123ms" for sub-second durations, otherwise "12.3s".

        .EXAMPLE
        Format-VcfUpgradePrecheckDuration -Milliseconds 46150.85
        # '46.2s'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$Milliseconds
    )

    if ($Milliseconds -lt 1000) {
        return "$([Math]::Round($Milliseconds))ms"
    }
    return "$([Math]::Round($Milliseconds / 1000, 1))s"
}
function Write-VcfUpgradePrecheckConsoleSummary {

    <#
        .SYNOPSIS
        Prints a human-readable pass/fail summary of a precheck run to the console.

        .DESCRIPTION
        Complements the JSON report (machine-readable, for the bundled web viewer) with a
        plain-text summary a user can read directly in their terminal without opening a browser:
        blocking failures first, then non-blocking failures, warnings, errors, then a one-line
        Pass/Skipped count. Every line includes the check's Detail/Exception text (already passed
        through Protect-VcfUpgradePrecheckLogMessage at result-creation time in New-VcfUpgradePrecheckResult),
        so "what failed and why" is visible without cross-referencing the JSON.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects.

        .OUTPUTS
        None. Writes to the console.

        .EXAMPLE
        Write-VcfUpgradePrecheckConsoleSummary -Results $results

        .NOTES
        Write-Host is the primary output mechanism in this function; all Write-Host calls are intentional interactive console output. Use Write-LogMessage for diagnostic logging.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Results
    )

    $evidence = Get-VcfUpgradePrecheckReportEvidence -Results $Results -IncludeResults
    $Results = $evidence.Results
    $failures = @($Results | Where-Object { $_.Status -eq 'Fail' })
    $blockingFailures = @($failures | Where-Object { Test-VcfUpgradePrecheckReportBlockingFlag -Value $_.Blocking })
    $nonBlockingFailures = @($failures | Where-Object { -not (Test-VcfUpgradePrecheckReportBlockingFlag -Value $_.Blocking) })
    $warnings = @($Results | Where-Object { $_.Status -eq 'Warning' })
    $errors = @($Results | Where-Object { $_.Status -eq 'Error' })
    $passed = @($Results | Where-Object { $_.Status -eq 'Pass' })
    $skipped = @($Results | Where-Object { $_.Status -eq 'Skipped' })

    Write-Host ''
    Write-Host '===== VcfUpgradePrecheck summary =====' -ForegroundColor Cyan

    # Detail (and Remediation) can be multi-line (e.g. a per-component breakdown) -
    # a bare Write-Host "         $Text" only indents the first line, leaving every subsequent
    # line unindented and visually detached from the check it belongs to (confirmed live,
    # 2026-07-16). Every line gets the same indent/color instead.
    $writeIndentedLines = {
        Param ([String]$Text, [String]$Color)
        foreach ($line in ($Text -split "`r?`n")) {
            Write-Host "         $line" -ForegroundColor $Color
        }
    }

    if ($blockingFailures.Count -gt 0) {
        Write-Host ''
        Write-Host "BLOCKING FAILURES ($($blockingFailures.Count)) - will interrupt the upgrade:" -ForegroundColor Red
        foreach ($result in $blockingFailures) {
            Write-Host "  [FAIL] $($result.CheckId) - $($result.DisplayName)" -ForegroundColor Red
            & $writeIndentedLines $result.Detail 'Red'
            if ($result.Remediation) { & $writeIndentedLines "Remediation: $($result.Remediation)" 'Red' }
        }
    }

    if ($nonBlockingFailures.Count -gt 0) {
        Write-Host ''
        Write-Host "FAILURES ($($nonBlockingFailures.Count)):" -ForegroundColor Yellow
        foreach ($result in $nonBlockingFailures) {
            Write-Host "  [FAIL] $($result.CheckId) - $($result.DisplayName)" -ForegroundColor Yellow
            & $writeIndentedLines $result.Detail 'Yellow'
            if ($result.Remediation) { & $writeIndentedLines "Remediation: $($result.Remediation)" 'Yellow' }
        }
    }

    if ($warnings.Count -gt 0) {
        Write-Host ''
        Write-Host "WARNINGS ($($warnings.Count)):" -ForegroundColor Yellow
        foreach ($result in $warnings) {
            Write-Host "  [WARN] $($result.CheckId) - $($result.DisplayName)" -ForegroundColor Yellow
            & $writeIndentedLines $result.Detail 'Yellow'
            if ($result.Remediation) { & $writeIndentedLines "Remediation: $($result.Remediation)" 'Yellow' }
        }
    }

    if ($errors.Count -gt 0) {
        Write-Host ''
        Write-Host "TOOL ERRORS ($($errors.Count)) - the check itself could not complete:" -ForegroundColor DarkYellow
        foreach ($result in $errors) {
            $errorText = if (-not [String]::IsNullOrWhiteSpace($result.Exception)) { $result.Exception } else { $result.Detail }
            Write-Host "  [ERROR] $($result.CheckId) - $($result.DisplayName): $errorText" -ForegroundColor DarkYellow
        }
    }

    if ($skipped.Count -gt 0) {
        Write-Host ''
        Write-Host "SKIPPED ($($skipped.Count)) - not run, with reason:" -ForegroundColor DarkGray
        foreach ($result in $skipped) {
            Write-Host "  [SKIP] $($result.CheckId) - $($result.DisplayName)" -ForegroundColor DarkGray
            & $writeIndentedLines $result.Detail 'DarkGray'
        }
    }

    Write-Host ''
    $totalsLine = "Pass: $($passed.Count)  Skipped: $($skipped.Count)  Warning: $($warnings.Count)  Fail: $($nonBlockingFailures.Count)  Blocking Fail: $($blockingFailures.Count)  Error: $($errors.Count)  Total: $($Results.Count)"
    Write-Host $totalsLine -ForegroundColor Cyan
    Write-LogMessage -Type INFO -FileOnly -Message $totalsLine
    if ($evidence.InvalidCount -gt 0) {
        $incompleteLine = "RUN STATUS: INCOMPLETE - $($evidence.InvalidCount) result(s) had a missing or unsupported verdict"
        Write-Host $incompleteLine -ForegroundColor DarkYellow
        Write-LogMessage -Type INFO -FileOnly -Message $incompleteLine
    } elseif ($errors.Count -gt 0) {
        Write-Host "RUN STATUS: COMPLETED with $($errors.Count) check error$(if ($errors.Count -ne 1) { 's' }) (see TOOL ERRORS)" -ForegroundColor DarkYellow
    } else {
        Write-Host 'RUN STATUS: SCAN COMPLETED' -ForegroundColor Cyan
    }
    Write-Host '================================' -ForegroundColor Cyan
    Write-Host ''
}
function Export-VcfUpgradePrecheckReportCsv {

    <#
        .SYNOPSIS
        Exports a precheck run's results to a flat CSV file.

        .DESCRIPTION
        A portable, spreadsheet-friendly alternative to the JSON report - useful for sharing a
        run's results with a stakeholder who doesn't want to open the bundled web viewer (a plain
        tabular export alongside the primary report, not a replacement for it).

        Deliberately does not include Rows: each check defines its own row schema, so a run mixing
        several checks' Rows has no single consistent set of CSV columns to flatten them into.
        Rows is JSON/HTML-report-only - see ConvertTo-VcfUpgradePrecheckReportJson and
        Export-VcfUpgradePrecheckReportHtml.

        Prefixes text that a spreadsheet may interpret as a formula with an apostrophe.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects.

        .PARAMETER Path
        Destination .csv file path.

        .OUTPUTS
        [String] the path written.

        .EXAMPLE
        Export-VcfUpgradePrecheckReportCsv -Results $results -Path "$env:VcfUpgradePrecheckBaseDirectory\Findings\run-20260716.csv"
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path
    )

    $parentDirectory = Split-Path -Parent $Path
    if ($parentDirectory -and -not (Test-Path -LiteralPath $parentDirectory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parentDirectory -Force
    }

    $formulaPrefix = '^(?:[\x00-\x1F\x7F]|[\s\x00-\x1F\x7F\u200B\uFEFF]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20])'
    $Results |
        Select-Object CheckId, Area, Domain, DomainType, Component, DisplayName, Status, Blocking, TargetComponent, Detail, Remediation, StartedAt, CompletedAt, DurationMs, Exception |
        ForEach-Object {
            foreach ($property in $_.PSObject.Properties) {
                if ($property.Value -is [String] -and $property.Value -match $formulaPrefix) {
                    $property.Value = "'" + $property.Value
                }
            }
            $_
        } |
        Export-Csv -LiteralPath $Path -NoTypeInformation -UseQuotes Always -ErrorAction Stop

    return $Path
}
function ConvertTo-VcfUpgradePrecheckHostHierarchyJson {

    <#
        .SYNOPSIS
        Converts hosts grouped by vCenter and cluster into a hierarchical JSON structure.

        .DESCRIPTION
        Takes a hashtable of vCenter FQDN → hosts and produces a JSON string where vCenter FQDN
        is the top-level key for readability:
        { "vcenter-fqdn": { "clusters": [ { "clusterName": "...", "esxHostNames": [...] }, ... ] }, ... }

        This improves readability in the UI and provides clean output for eventual JSON export.

        Handles both:
        - VMHost objects (uses .Parent.Name for cluster, .Name for host)
        - AdvancedSetting objects (uses .Entity.Parent.Name for cluster, .Entity.Name for host)

        .PARAMETER HostsByVcenter
        Hashtable where keys are vCenter FQDNs and values are collections of host objects (VMHost or AdvancedSetting).

        .OUTPUTS
        [String] Formatted JSON string with vCenter FQDN as top-level key, then Cluster → Hosts hierarchy.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$HostsByVcenter
    )

    if ($HostsByVcenter.Count -eq 0) {
        return '{}'
    }

    $hierarchy = [Ordered]@{}

    foreach ($vcenterFqdn in ($HostsByVcenter.Keys | Sort-Object)) {
        $hosts = $HostsByVcenter[$vcenterFqdn]

        # Group hosts by cluster
        $hostsByCluster = @{}
        foreach ($hostItem in $hosts) {
            # Detect whether this is an AdvancedSetting (has Entity) or direct VMHost
            $vmHost = if ($hostItem.Entity) { $hostItem.Entity } else { $hostItem }
            $clusterName = $vmHost.Parent.Name
            $hostName = $vmHost.Name

            if (-not $hostsByCluster.ContainsKey($clusterName)) {
                $hostsByCluster[$clusterName] = @()
            }
            $hostsByCluster[$clusterName] += $hostName
        }

        # Build clusters array for this vCenter
        $clustersArray = @()
        foreach ($cluster in ($hostsByCluster.Keys | Sort-Object)) {
            $sortedHosts = @($hostsByCluster[$cluster] | Sort-Object)
            $clustersArray += @{
                clusterName = $cluster
                esxHostNames = $sortedHosts
            }
        }

        $hierarchy[$vcenterFqdn] = @{ clusters = $clustersArray }
    }

    # See Write-VcfUpgradePrecheckReport for why this is a single depth rather than a try/catch retry
    # loop - ConvertTo-Json does not throw on exceeding -Depth, it silently stringifies whatever
    # it finds past the limit, so a catch-based retry never actually recovers anything. This
    # structure only nests 3 levels deep (vCenter -> clusters -> clusterName/esxHostNames), so
    # -Depth 5 already has headroom.
    return $hierarchy | ConvertTo-Json -Depth 5
}
function ConvertTo-VcfUpgradePrecheckHtmlEncoded {

    <#
        .SYNOPSIS
        HTML-encodes a value for safe interpolation into Export-VcfUpgradePrecheckReportHtml's output.

        .DESCRIPTION
        The single shared escaping helper for the static HTML report - every dynamic value
        (Detail, Remediation, TargetComponent, a Rows cell, a derived table header, etc.) must
        pass through this before being interpolated into the document, since that data ultimately
        originates from live SDDC Manager/vCenter/NSX API responses and appliance command output,
        not trusted input. Wraps [System.Net.WebUtility]::HtmlEncode (available cross-platform on
        PowerShell 7) rather than System.Web.HttpUtility, which is not reliably available there.

        .PARAMETER Value
        The value to encode. Coerced to a string first if not already one; $null becomes an empty
        string.

        .OUTPUTS
        [String] the HTML-encoded value.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value = $null
    )

    if ($null -eq $Value) {
        return ''
    }
    return [System.Net.WebUtility]::HtmlEncode([String]$Value)
}
function ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded {

    <#
        .SYNOPSIS
        HTML-encodes report text and renders Markdown links and plain HTTPS URLs as anchors.

        .PARAMETER BroadcomOnly
        Links only HTTPS URLs on the Broadcom Knowledge Base host.

        .PARAMETER Value
        The report text to encode. Null becomes an empty string.

        .OUTPUTS
        [String] The HTML-encoded value with supported links rendered as anchors.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$BroadcomOnly,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value = $null
    )

    $text = [String]$Value
    if ($BroadcomOnly -and $text.IndexOf('https://knowledge.broadcom.com', [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        return ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $text
    }
    $pattern = '\[(?<Label>[^\[\]\r\n]+)\]\((?<MarkdownUrl>https?://[^\s<>"''()]+)\)|(?<PlainUrl>https://[^\s<>"''()\[\]]+)'
    $builder = [System.Text.StringBuilder]::new()
    $offset = 0
    foreach ($link in [Regex]::Matches($text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        $url = $link.Groups['MarkdownUrl'].Value
        $label = $link.Groups['Label'].Value
        $length = $link.Length
        if (-not $link.Groups['MarkdownUrl'].Success) {
            $url = $link.Groups['PlainUrl'].Value.TrimEnd([Char[]]'.,;:!?')
            $label = $url
            $length = $url.Length
        }
        if ($BroadcomOnly -and $url -notmatch '^https://knowledge\.broadcom\.com(?:[/?#]|$)') { continue }

        $leadingText = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $text.Substring($offset, $link.Index - $offset)
        $encodedUrl = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $url
        $encodedLabel = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label
        $null = $builder.Append($leadingText).Append('<a href="').Append($encodedUrl).Append('" target="_blank" rel="noopener noreferrer">').Append($encodedLabel).Append('</a>')
        $offset = $link.Index + $length
    }
    if ($offset -lt $text.Length) {
        $null = $builder.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $text.Substring($offset)))
    }
    return $builder.ToString()
}
function Get-VcfUpgradePrecheckReportStylesheet {

    <#
        .SYNOPSIS
        Extracts the browser report's inline <style> block from Tools/vcf-upgrade-precheck-ui.html so the
        static HTML report can embed the exact same CSS.

        .DESCRIPTION
        The single source of truth for this report's visual design is Tools/vcf-upgrade-precheck-ui.html -
        both surfaces must always look identical, so this reads that file's own <style>...</style>
        text verbatim at generation time rather than maintaining a second, hand-written copy that
        can drift out of sync. Fails loudly (throws) when the file is missing or has no <style>
        block - there is no stale hand-written fallback to silently degrade to.

        .PARAMETER Path
        Path to vcf-upgrade-precheck-ui.html. Defaults to Tools/vcf-upgrade-precheck-ui.html relative to this module.

        .OUTPUTS
        [String] the CSS text between the <style> and </style> tags.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Path = (Join-Path -Path $PSScriptRoot -ChildPath (Join-Path -Path '..' -ChildPath (Join-Path -Path 'Tools' -ChildPath 'vcf-upgrade-precheck-ui.html')))
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw [System.InvalidOperationException]::new("Cannot extract report stylesheet: `"$Path`" was not found.")
    }

    try {
        $html = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    } catch {
        throw [System.InvalidOperationException]::new("Cannot extract report stylesheet: failed to read `"$Path`": $($_.Exception.Message)")
    }

    $styleMatch = [Regex]::Match($html, '<style>(.*?)</style>', [Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $styleMatch.Success) {
        throw [System.InvalidOperationException]::new("Cannot extract report stylesheet: no <style> block found in `"$Path`".")
    }

    return $styleMatch.Groups[1].Value
}
function Get-VcfUpgradePrecheckUiSourceRegion {

    <#
        .SYNOPSIS
        Returns the text between a TEST-EXTRACT marker pair in Tools/ui/common.js.

        .DESCRIPTION
        The browser report's chip filter script and Content-Security-Policy template live in
        common.js. The static report embeds that text verbatim so both reports share one source.
        Throws when the file or marker pair is missing, so a stale copy is never used silently.

        .PARAMETER Name
        The marker name, e.g. SUMMARYCHIPFILTER for TEST-EXTRACT-SUMMARYCHIPFILTER-START/END.

        .PARAMETER Path
        Path to common.js. Defaults to Tools/ui/common.js relative to this module.

        .OUTPUTS
        [String] the region text with LF line endings.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Z]+$')] [String]$Name,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$Path = (Join-Path -Path $PSScriptRoot -ChildPath (Join-Path -Path '..' -ChildPath (Join-Path -Path 'Tools' -ChildPath (Join-Path -Path 'ui' -ChildPath 'common.js'))))
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw [System.InvalidOperationException]::new("Cannot extract report script: `"$Path`" was not found.")
    }
    $source = (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop) -replace "`r`n", "`n"
    $pattern = '// TEST-EXTRACT-' + $Name + '-START\n(.*?)// TEST-EXTRACT-' + $Name + '-END'
    $match = [Regex]::Match($source, $pattern, [Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $match.Success) {
        throw [System.InvalidOperationException]::new("Cannot extract report script: marker $Name not found in `"$Path`".")
    }
    return $match.Groups[1].Value
}
function Get-VcfUpgradePrecheckReportFilterScript {

    <#
        .SYNOPSIS
        Returns the shared filter, search, disclosure, upgrade-copy, and snapshot timestamp scripts for the static report.

        .DESCRIPTION
        Extracts VcfUpgradePrecheckUI.installSummaryChipFilter, the same function the live UI runs and the
        downloaded report serializes, and wraps it in a call on the document.

        .OUTPUTS
        [String] the JavaScript text.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $region = Get-VcfUpgradePrecheckUiSourceRegion -Name 'SUMMARYCHIPFILTER'
    $start = $region.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $end = $region.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($start -lt 0 -or $end -lt $start) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installSummaryChipFilter was not found.')
    }
    $filterScript = $region.Substring($start, $end + 1 - $start)
    $chipFilter = "($filterScript)(document);"

    $searchRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'REPORTSEARCH'
    $searchStart = $searchRegion.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $searchEnd = $searchRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($searchStart -lt 0 -or $searchEnd -lt $searchStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installReportSearch was not found.')
    }
    $expandRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'EXPANDALL'
    $expandStart = $expandRegion.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $expandEnd = $expandRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($expandStart -lt 0 -or $expandEnd -lt $expandStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installExpandAllToggle was not found.')
    }
    $copyRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'UPGRADECOPY'
    $copyStart = $copyRegion.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $copyEnd = $copyRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($copyStart -lt 0 -or $copyEnd -lt $copyStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installUpgradeCopy was not found.')
    }
    $searchScript = $searchRegion.Substring($searchStart, $searchEnd + 1 - $searchStart)
    $expandScript = $expandRegion.Substring($expandStart, $expandEnd + 1 - $expandStart)
    $copyScript = $copyRegion.Substring($copyStart, $copyEnd + 1 - $copyStart)
    $statusRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'STATUSFILTER'
    $statusStart = $statusRegion.IndexOf('function (doc,', [StringComparison]::Ordinal)
    $statusEnd = $statusRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($statusStart -lt 0 -or $statusEnd -lt $statusStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installStatusFilter was not found.')
    }
    $statusScript = $statusRegion.Substring($statusStart, $statusEnd + 1 - $statusStart)
    $skipTitleRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'SKIPGROUPTITLE'
    $skipTitleStart = $skipTitleRegion.IndexOf('function (skippedResults)', [StringComparison]::Ordinal)
    $skipTitleEnd = $skipTitleRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($skipTitleStart -lt 0 -or $skipTitleEnd -lt $skipTitleStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: skipGroupTitle was not found.')
    }
    $skipTitleScript = $skipTitleRegion.Substring($skipTitleStart, $skipTitleEnd + 1 - $skipTitleStart)
    $interopTimeRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'INTEROPTIME'
    $interopTimeStart = $interopTimeRegion.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $interopTimeEnd = $interopTimeRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($interopTimeStart -lt 0 -or $interopTimeEnd -lt $interopTimeStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: localizeInteropSnapshotTimes was not found.')
    }
    $interopTimeScript = $interopTimeRegion.Substring($interopTimeStart, $interopTimeEnd + 1 - $interopTimeStart)
    $backupLinkRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'BACKUPCHECKLINKS'
    $backupLinkStart = $backupLinkRegion.IndexOf('function (doc)', [StringComparison]::Ordinal)
    $backupLinkEnd = $backupLinkRegion.LastIndexOf('};', [StringComparison]::Ordinal)
    if ($backupLinkStart -lt 0 -or $backupLinkEnd -lt $backupLinkStart) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: installBackupCheckLinks was not found.')
    }
    $backupLinkScript = $backupLinkRegion.Substring($backupLinkStart, $backupLinkEnd + 1 - $backupLinkStart)
    $supervisorRegion = Get-VcfUpgradePrecheckUiSourceRegion -Name 'SUPERVISORGROUPS'
    if (-not $supervisorRegion.Contains('VcfUpgradePrecheckUI.groupSupervisorResults = function (root, supervisorResultLabel)')) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: groupSupervisorResults was not found.')
    }
    $supervisorScript = "(function () { var VcfUpgradePrecheckUI = {}; $supervisorRegion VcfUpgradePrecheckUI.groupSupervisorResults(document.getElementById('results'), VcfUpgradePrecheckUI.supervisorResultLabel); })();"
    return "$chipFilter$supervisorScript($searchScript)(document);($expandScript)(document);($copyScript)(document);($statusScript)(document,$skipTitleScript);($interopTimeScript)(document);($backupLinkScript)(document);"
}
function Get-VcfUpgradePrecheckReportContentSecurityPolicy {

    <#
        .SYNOPSIS
        Returns the report's Content-Security-Policy with the script nonce filled in.

        .DESCRIPTION
        The template is VcfUpgradePrecheckUI.REPORT_CSP_TEMPLATE in Tools/ui/common.js, shared with the
        downloaded report. Only the one nonce-bearing inline script can run, so markup injected
        through an escaping gap cannot execute.

        .PARAMETER Nonce
        The base64 nonce carried by the report's script tag.

        .OUTPUTS
        [String] the policy text.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9+/=]+$')] [String]$Nonce
    )

    $region = Get-VcfUpgradePrecheckUiSourceRegion -Name 'REPORTCSP'
    $match = [Regex]::Match($region, 'REPORT_CSP_TEMPLATE\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
        throw [System.InvalidOperationException]::new('Cannot extract report script: REPORT_CSP_TEMPLATE was not found.')
    }
    return $match.Groups[1].Value.Replace('{NONCE}', $Nonce)
}
function New-VcfUpgradePrecheckReportNonce {

    <#
        .SYNOPSIS
        Returns a random base64 value for the report's script nonce.

        .OUTPUTS
        [String] 16 random bytes, base64-encoded.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $bytes = [Byte[]]::new(16)
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    } finally {
        $generator.Dispose()
    }
    return [Convert]::ToBase64String($bytes)
}
function Format-VcfUpgradePrecheckHtmlFilterScriptTag {

    <#
        .SYNOPSIS
        Builds the nonce-bearing <script> that makes the report's summary chips filter results.

        .PARAMETER Nonce
        The base64 nonce the Content-Security-Policy allows.

        .OUTPUTS
        [String] the script element.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9+/=]+$')] [String]$Nonce
    )

    return '<script nonce="' + $Nonce + '">' + (Get-VcfUpgradePrecheckReportFilterScript) + '</script>'
}
function Format-VcfUpgradePrecheckHtmlDocumentHead {

    <#
        .SYNOPSIS
        Builds the <head> element (title + inline styles) for the static HTML report.

        .DESCRIPTION
        A single inline <style> block, no external assets - this document must open standalone
        with no server. The CSS itself is extracted verbatim from Tools/vcf-upgrade-precheck-ui.html by
        Get-VcfUpgradePrecheckReportStylesheet, not hand-written here, so the static report and the browser
        report's downloadable export always share one canonical stylesheet.

        Navigation and sorting are pure CSS (anchor links + native <details>/<summary> disclosure).
        The shared report interactions (Format-VcfUpgradePrecheckHtmlFilterScriptTag) use one script, and the
        Content-Security-Policy meta tag lets only that nonce-bearing script run, so markup that
        slips past HTML encoding cannot execute.

        .PARAMETER Title
        Document <title> text. Must already be HTML-encoded by the caller.

        .PARAMETER Nonce
        The base64 nonce shared with the filter script tag.

        .PARAMETER DomainCss
        Generated By domain filter rules (Get-VcfUpgradePrecheckHtmlDomainCss), appended to the stylesheet.

        .OUTPUTS
        [String] the <head>...</head> markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Title,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9+/=]+$')] [String]$Nonce,
        [Parameter(Mandatory = $false)] [String]$DomainCss = ''
    )

    $stylesheet = Get-VcfUpgradePrecheckReportStylesheet
    $policy = Get-VcfUpgradePrecheckReportContentSecurityPolicy -Nonce $Nonce
    return @"
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="$policy">
<title>$Title</title>
<style>
$stylesheet
$DomainCss
</style>
</head>
"@
}
function Format-VcfUpgradePrecheckHtmlFilterTile {

    <#
        .SYNOPSIS
        Builds one click-to-filter tile for the static HTML report.

        .DESCRIPTION
        A hidden checkbox followed by a label styled as a tile. Unchecking the box hides matching
        result rows through :has() rules in
        Tools/vcf-upgrade-precheck-ui.html that key off the checkbox id and the rows' data-status,
        data-blocking and data-area attributes.

        .PARAMETER Id
        The checkbox id the stylesheet's filter rules reference.

        .PARAMETER Count
        The count shown on the tile.

        .PARAMETER Label
        The tile caption. Must not be HTML-encoded; this function encodes it.

        .PARAMETER TileClass
        Extra CSS classes for the tile, such as tile-fail or blocking.

        .PARAMETER Tooltip
        Optional hover text, rendered as the label's title attribute. Must not be HTML-encoded.

        .OUTPUTS
        [String] the checkbox and label markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Id,
        [Parameter(Mandatory = $true)] [Int]$Count,
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter(Mandatory = $false)] [String]$TileClass = '',
        [Parameter(Mandatory = $false)] [String]$Tooltip = ''
    )

    $classes = (@('tile', $TileClass, 'filter-tile') | Where-Object { $_ }) -join ' '
    $titleAttribute = if ($Tooltip) { '" title="' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Tooltip) } else { '' }
    return '<input type="checkbox" class="export-filter-input" id="' + $Id + '" checked><label class="' + $classes + '" for="' + $Id + $titleAttribute +
        '"><span class="filter-check"></span><span class="count">' + $Count + '</span><span class="label">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Label) + '</span></label>'
}
function Get-VcfUpgradePrecheckHtmlDomainKey {

    <#
        .SYNOPSIS
        Returns the By domain tile key for one result.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.resultDomainKey in Tools/ui/filters.js: a result without a Domain maps
        to the Non-Domain Components key. Domain results use the owning SDDC Manager when known
        and fall back to the VCF Operations instance name for older reports.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .OUTPUTS
        [String] the domain tile key.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $domain = ([String]$Result.Domain).Trim()
    if (-not $domain) { return '__non_domain__' }
    $scope = ([String]$Result.ExecutionManager).Trim() -replace '\.$', ''
    if (-not $scope) { $scope = [String]$Result.InstanceName }
    return "domain:$($scope.ToLowerInvariant())$([Char]0x1F)$($domain.ToLowerInvariant())"
}
function Get-VcfUpgradePrecheckHtmlNonDomainTooltip {

    <#
        .SYNOPSIS
        Builds the Non-Domain Components tile tooltip from the results that fall under it.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.nonDomainTooltip in Tools/ui/filters.js. Only known members are listed:
        Aria, SDDC Manager, and each VCF Management Services component (Fleet Manager,
        VCF Operations).

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects.

        .OUTPUTS
        [String] the tooltip text.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $names = [System.Collections.Generic.List[String]]::new()
    foreach ($result in $Results) {
        if ((Get-VcfUpgradePrecheckHtmlDomainKey -Result $result) -ne '__non_domain__') { continue }
        $name = switch ($result.Area) {
            'Aria Suite' { 'Aria' }
            'SDDC Manager' { 'SDDC Manager' }
            'VCF Management Services' {
                if ($result.Component) { ([String]$result.Component -replace '\s*\([^)]*\)\s*$', '') -replace '^VCF Fleet Manager$', 'Fleet Manager' }
            }
        }
        if ($name -and -not $names.Contains([String]$name)) { $names.Add([String]$name) }
    }
    if ($names.Count -eq 0) { return 'Components that do not belong to a workload domain' }
    $names.Sort([StringComparer]::Ordinal)
    return 'Includes: ' + ($names -join ', ')
}
function Get-VcfUpgradePrecheckHtmlDomainTile {

    <#
        .SYNOPSIS
        Builds the ordered By domain tile list for a report.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.buildDomainFilterTiles in Tools/ui/filters.js. One tile per distinct
        domain (VCF 9 labels are prefixed with the environment name), Management domains first,
        then ordinal label order, with a trailing Non-Domain Components tile when any result has
        no domain. Returns nothing when no result carries a domain, so the row is omitted.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects.

        .OUTPUTS
        [Object[]] PSCustomObject entries with Key, Label, and Tooltip properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $byKey = @{}
    $labelCounts = [Collections.Generic.Dictionary[String, Int]]::new([StringComparer]::Ordinal)
    $hasNonDomain = $false
    foreach ($result in $Results) {
        $key = Get-VcfUpgradePrecheckHtmlDomainKey -Result $result
        if ($key -eq '__non_domain__') { $hasNonDomain = $true; continue }
        if ($byKey.ContainsKey($key)) { continue }
        $manager = [String]$result.ExecutionManager
        $prefix = [String]$result.InstanceName
        if (-not $prefix) { $prefix = $manager }
        $label = if ($prefix) { "${prefix}: $($result.Domain)" } else { [String]$result.Domain }
        $labelCounts[$label] = 1 + $labelCounts[$label]
        $byKey[$key] = [PSCustomObject]@{ Key = $key; Label = $label; Manager = $manager; IsManagement = ($result.DomainType -eq 'MANAGEMENT') }
    }
    if ($byKey.Count -eq 0) { return @() }
    foreach ($entry in $byKey.Values) {
        if ($entry.Manager -and $labelCounts[$entry.Label] -gt 1) { $entry.Label += " ($($entry.Manager))" }
    }

    $entries = [System.Collections.Generic.List[Object]]::new()
    $entries.AddRange([Object[]]@($byKey.Values))
    $entries.Sort({ param($a, $b)
            if ($a.IsManagement -ne $b.IsManagement) { return $(if ($a.IsManagement) { -1 } else { 1 }) }
            return [String]::CompareOrdinal($a.Label, $b.Label)
        })
    $tiles = @($entries | ForEach-Object { [PSCustomObject]@{ Key = $_.Key; Label = $_.Label; Tooltip = '' } })
    if ($hasNonDomain) {
        $tiles += [PSCustomObject]@{ Key = '__non_domain__'; Label = 'Non-Domain Components'; Tooltip = (Get-VcfUpgradePrecheckHtmlNonDomainTooltip -Results $Results) }
    }
    return $tiles
}
function Get-VcfUpgradePrecheckHtmlDomainCss {

    <#
        .SYNOPSIS
        Generates the :has() rules that hide result rows of an unchecked By domain tile.

        .DESCRIPTION
        Domain names are only known at report time, so these rules cannot live in the shared
        stylesheet. Indexed ids and data-domain values keep report data out of the CSS.

        .PARAMETER DomainTile
        The tile list from Get-VcfUpgradePrecheckHtmlDomainTile.

        .OUTPUTS
        [String] the CSS text, or an empty string when there are no tiles.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$DomainTile
    )

    if ($DomainTile.Count -eq 0) { return '' }
    $selectors = for ($index = 0; $index -lt $DomainTile.Count; $index++) {
        ".export-layout:has(#export-domain-$index`:not(:checked)) #results .result-row[data-domain=`"$index`"]"
    }
    return ($selectors -join ",`n") + " { --report-filtered-out: 1; display: none; }`n"
}
function Format-VcfUpgradePrecheckHtmlSummaryTile {

    <#
        .SYNOPSIS
        Builds the static status/component count tiles for the HTML report.

        .DESCRIPTION
        Mirrors Tools/vcf-upgrade-precheck-ui.html's buildExportTilesHtml() markup and classes
        (.tiles/.tile/.tile-<key>/.count/.label). Status tiles and the standard component tiles
        are click-to-filter checkbox/label pairs (Format-VcfUpgradePrecheckHtmlFilterTile) driven by CSS
        for row visibility, with a shared script for exclusive Blocking selection. Excluded and unrecognized-area tiles stay
        static, as in the downloaded report.

        .PARAMETER Summary
        The report's summary object (ConvertTo-VcfUpgradePrecheckReportJson), with blockingFailures/fail/
        warning/error/skipped/pass counts.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects, used to compute the per-area tile counts.

        .PARAMETER DomainTile
        Precomputed domain tiles for the report.
        .PARAMETER ScopeExclusion
        The report's scope.excludedAreas entries (area/reason/hint). Each excluded area with no
        results is rendered as a Not in scope tile. Components render in the downloaded report's
        fixed order (Get-VcfUpgradePrecheckHtmlAreaOrder), including zero-count standard areas.
        Custom appears only when it has results. An area outside that list gets a trailing tile
        only when it has results. Scope exclusions apply to the fixed list.

        .OUTPUTS
        [String] the tiles markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Summary,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$DomainTile,
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [Object[]]$ScopeExclusion = @()
    )

    $statusTiles = [Ordered]@{
        fail             = 'Failures'
        warning          = 'Warnings'
        error            = 'Errors'
        skipped          = 'Skipped'
        pass             = 'Passed'
    }

    $sb = [System.Text.StringBuilder]::new()
    $exclusions = @($ScopeExclusion | Where-Object { $_ })
    $totalResults = [Int]$Summary.pass + [Int]$Summary.warning + [Int]$Summary.fail + [Int]$Summary.error + [Int]$Summary.skipped
    $resultNoun = if ($totalResults -eq 1) { 'result' } else { 'results' }
    $null = $sb.Append("<div class=`"tiles-section`"><div class=`"tiles-section-heading`"><p class=`"tiles-section-label`">Filter by status <span class=`"tiles-total-count`">($totalResults $resultNoun)</span></p>")
    $null = $sb.Append('<button type="button" class="result-sort-option" id="show-all-statuses">Show all</button></div><div class="tiles" id="tiles">')
    $null = $sb.Append('<input type="checkbox" class="export-filter-input" id="export-filter-blockingFailures"><label class="tile tile-blockingFailures filter-tile blocking" for="export-filter-blockingFailures" title="Show only blocking failures. The Failures filter includes both types."><span class="filter-check"></span><span class="count">').Append([Int]$Summary.blockingFailures).Append('</span><span class="label">Blocking failures only</span></label>')
    foreach ($key in $statusTiles.Keys) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFilterTile -Id "export-filter-$key" -Count ([Int]$Summary.$key) -Label $statusTiles[$key] -TileClass "tile-$key"))
    }
    $null = $sb.Append('</div></div>')

    $areaCounts = @{}
    foreach ($result in $Results) {
        $area = if ($result.Area) { [String]$result.Area } else { 'Other' }
        if (-not $areaCounts.ContainsKey($area)) { $areaCounts[$area] = 0 }
        $areaCounts[$area]++
    }
    $exclusionByArea = @{}
    foreach ($exclusion in $exclusions) { $exclusionByArea[[String]$exclusion.area] = $exclusion }
    $knownAreas = @(Get-VcfUpgradePrecheckHtmlAreaOrder)
    if (-not $areaCounts.ContainsKey('Custom')) {
        $knownAreas = @($knownAreas | Where-Object { $_ -ne 'Custom' })
    }
    $extraAreas = @(@($areaCounts.Keys) | Where-Object { $knownAreas -notcontains $_ } | Sort-Object -Unique)

    $domainTiles = $DomainTile
    if (-not $PSBoundParameters.ContainsKey('DomainTile')) { $domainTiles = @(Get-VcfUpgradePrecheckHtmlDomainTile -Results $Results) }
    $scopeLabel = if ($domainTiles.Count -gt 0) { 'Filter by component or domain' } else { 'Filter by component' }
    $null = $sb.Append('<details class="report-scope-filters" id="report-scope-filters" open><summary class="result-sort-option">').Append($scopeLabel).Append('<span class="report-scope-filter-state">Active</span></summary>')
    $null = $sb.Append('<div class="tiles-section"><p class="tiles-section-label">By component</p><div class="tiles area-tiles" id="area-tiles">')
    foreach ($area in @($knownAreas + $extraAreas)) {
        $count = if ($areaCounts.ContainsKey($area)) { $areaCounts[$area] } else { 0 }
        $encodedArea = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $area
        if ($count -eq 0 -and $exclusionByArea.ContainsKey($area)) {
            $exclusion = $exclusionByArea[$area]
            $tooltip = if ($exclusion.hint) { "$($exclusion.reason). $($exclusion.hint)" } else { "$($exclusion.reason)." }
            $null = $sb.Append('<div class="tile tile-out-of-scope" tabindex="0" title="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $tooltip)).Append('">')
            $null = $sb.Append('<div class="label">').Append($encodedArea).Append('</div><div class="scope-state">Not in scope</div>')
            $null = $sb.Append('<div class="scope-reason">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $exclusion.reason)).Append('</div></div>')
            continue
        }
        if ($knownAreas -contains $area) {
            $areaId = 'export-area-' + ($area.ToLowerInvariant() -replace '[^a-z0-9]+', '-')
            $tileLabel = if ($area -eq 'VCF Management Services') { 'VCF Fleet Components' } else { $area }
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFilterTile -Id $areaId -Count $count -Label $tileLabel))
            continue
        }
        $null = $sb.Append('<div class="tile"><div class="count">').Append($count).Append('</div><div class="label">').Append($encodedArea).Append('</div></div>')
    }
    $null = $sb.Append('</div></div>')

    if ($domainTiles.Count -gt 0) {
        $domainCounts = @{}
        foreach ($result in $Results) {
            $domainKey = Get-VcfUpgradePrecheckHtmlDomainKey -Result $result
            $domainCounts[$domainKey] = 1 + [Int]$domainCounts[$domainKey]
        }
        $null = $sb.Append('<div class="tiles-section"><p class="tiles-section-label">By domain</p><div class="tiles area-tiles" id="domain-tiles">')
        for ($index = 0; $index -lt $domainTiles.Count; $index++) {
            $tile = $domainTiles[$index]
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFilterTile -Id "export-domain-$index" -Count ([Int]$domainCounts[$tile.Key]) -Label $tile.Label -Tooltip $tile.Tooltip))
        }
        $null = $sb.Append('</div></div>')
    }
    $null = $sb.Append('</details>')
    $null = $sb.Append('<p id="status-filter-summary" class="status-filter-summary" role="status"></p>')

    return $sb.ToString()
}
function Format-VcfUpgradePrecheckLocalTimestamp {

    <#
        .SYNOPSIS
        Formats an ISO 8601 timestamp in the local time zone as "yyyy-MM-dd HH-mm-ss UTC+hh:mm".

        .PARAMETER Value
        An ISO 8601 timestamp string or a DateTime/DateTimeOffset value.

        .OUTPUTS
        [String] the formatted local timestamp, or an empty string when Value is empty or unparseable.

        .EXAMPLE
        Format-VcfUpgradePrecheckLocalTimestamp -Value '2026-10-30T14:18:22.2496142Z'
        # '2026-10-30 10-18-22 UTC-04:00'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    $parsed = [DateTimeOffset]::MinValue
    $text = if ($Value -is [DateTime]) { $Value.ToUniversalTime().ToString('o') } else { [String]$Value }
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTimeOffset]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$parsed)) { return '' }
    $local = $parsed.ToLocalTime()
    $offset = $local.ToString('zzz', [Globalization.CultureInfo]::InvariantCulture)
    return "$($local.ToString('yyyy-MM-dd HH-mm-ss', [Globalization.CultureInfo]::InvariantCulture)) UTC$offset"
}
function Format-VcfUpgradePrecheckElapsedTime {

    <#
        .SYNOPSIS
        Formats a duration in milliseconds as hours, minutes and seconds.

        .PARAMETER Milliseconds
        Duration in milliseconds.

        .OUTPUTS
        [String] for example "0h 39m 11s".

        .EXAMPLE
        Format-VcfUpgradePrecheckElapsedTime -Milliseconds 2351600
        # '0h 39m 12s'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$Milliseconds
    )

    $span = [TimeSpan]::FromSeconds([Math]::Round($Milliseconds / 1000))
    return '{0}h {1}m {2}s' -f [Math]::Floor($span.TotalHours), $span.Minutes, $span.Seconds
}
function Format-VcfUpgradePrecheckHtmlTimingBreakdown {

    <#
        .SYNOPSIS
        Builds the collapsible per-check timing table shown above the tiles.

        .DESCRIPTION
        Mirrors buildExportTimingHtml() in Tools/ui/export.js and VcfUpgradePrecheckUI.buildTimingBreakdown.

        .PARAMETER Results
        The report's result objects.

        .OUTPUTS
        [String] the timing markup, or an empty string when no result has a duration.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $byName = [System.Collections.Generic.Dictionary[String, Object]]::new()
    $totalMs = 0.0
    foreach ($result in $Results) {
        if ($result.status -eq 'Skipped' -or $null -eq $result.durationMs -or $result.durationMs -isnot [ValueType]) { continue }
        $name = if ($result.displayName) { [String]$result.displayName } else { [String]$result.checkId }
        if (-not $byName.ContainsKey($name)) { $byName[$name] = [PSCustomObject]@{ Name = $name; Count = 0; TotalMs = 0.0 } }
        $byName[$name].Count++
        $byName[$name].TotalMs += [Double]$result.durationMs
        $totalMs += [Double]$result.durationMs
    }
    if ($byName.Count -eq 0) { return '' }

    $rows = @($byName.Values | Sort-Object -Property @{ Expression = 'TotalMs'; Descending = $true }, @{ Expression = 'Name'; Descending = $false })
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="timing-breakdown"><summary>Elapsed time per check</summary><table>')
    $null = $sb.Append('<thead><tr><th>Check</th><th>Time</th><th>% of check time</th></tr></thead><tbody>')
    foreach ($row in $rows) {
        $label = if ($row.Count -gt 1) { "$($row.Name) (x$($row.Count))" } else { $row.Name }
        $percent = if ($totalMs -gt 0) { ($row.TotalMs / $totalMs) * 100 } else { 0 }
        $percentText = if ($percent -gt 0 -and $percent -lt 0.1) { '<0.1%' } else { $percent.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) + '%' }
        $null = $sb.Append('<tr><td>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</td><td>')
        $null = $sb.Append((Format-VcfUpgradePrecheckDurationCompact -Milliseconds $row.TotalMs)).Append('</td><td>')
        $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $percentText)).Append('</td></tr>')
    }
    $null = $sb.Append('</tbody><tfoot><tr><td>Total check time</td><td>').Append((Format-VcfUpgradePrecheckDurationCompact -Milliseconds $totalMs)).Append('</td><td></td></tr></tfoot></table><p>Skipped checks are excluded.</p></details>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckDurationCompact {

    <#
        .SYNOPSIS
        Formats milliseconds the way VcfUpgradePrecheckUI.formatDurationCompact does ("850 ms", "45s", "3m 5s", "1h 2m 3s").

        .PARAMETER Milliseconds
        The duration in milliseconds.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$Milliseconds
    )

    if ($Milliseconds -lt 1000) { return "$([Math]::Round($Milliseconds, [MidpointRounding]::AwayFromZero)) ms" }
    $totalSeconds = [Int][Math]::Round($Milliseconds / 1000, [MidpointRounding]::AwayFromZero)
    $hours = [Math]::Floor($totalSeconds / 3600)
    $minutes = [Math]::Floor(($totalSeconds % 3600) / 60)
    $seconds = $totalSeconds % 60
    if ($hours -gt 0) { return "${hours}h ${minutes}m ${seconds}s" }
    if ($minutes -gt 0) { return "${minutes}m ${seconds}s" }
    return "${seconds}s"
}
function Format-VcfUpgradePrecheckHtmlDomainScopeSummary {

    <#
        .SYNOPSIS
        Builds the "Showing results for" line listing the domains present in the report.

        .DESCRIPTION
        Mirrors buildExportDomainScopeHtml() in Tools/ui/export.js.

        .PARAMETER DomainTile
        The report's domain filter tiles.

        .OUTPUTS
        [String] the markup, or an empty string when no result carries a domain.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$DomainTile
    )

    $names = @($DomainTile | Where-Object Key -CNE '__non_domain__' | ForEach-Object Label)
    if ($names.Count -eq 0) { return '' }
    return '<div id="domain-scope-summary" class="mb-4"><div>Showing results for: ' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($names -join ', ')) + '</div></div>'
}
function Get-VcfUpgradePrecheckUpgradeReviewAction {

    <#
        .SYNOPSIS
        Gets the upgrade review action for an actionable warning.
        .DESCRIPTION
        Uses the same checks and evidence as upgradeReviewAction in Tools/ui/report-render.js.
        .PARAMETER Result
        One serialized warning result.
        .OUTPUTS
        [String] The action, or an empty string when the warning has no review action.
        .EXAMPLE
        Get-VcfUpgradePrecheckUpgradeReviewAction -Result ([PSCustomObject]@{ CheckId = 'vcf_management_https_certificate'; Status = 'Warning' })
        .NOTES
        Row-based actions require a warning row with qualifying evidence.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $checkId = $Result.CheckId
    if ($checkId -ceq 'vcf_management_https_certificate') {
        return 'Review each affected endpoint. Check expiry against the upgrade and rollback window, verify hostname coverage, or inspect the failed renewal task as indicated.'
    }
    if ($checkId -ceq 'vcf_automation_certificate_expiration') {
        $warnings = @($Result.Rows | Where-Object Status -CEQ 'Warning')
        $unknownUsage = $warnings.Count -eq 0 -or ($warnings | Where-Object { -not $_.Usage } | Select-Object -First 1)
        $actions = @(
            if ($unknownUsage -or ($warnings | Where-Object Usage -CEQ '0 consumer(s)' | Select-Object -First 1)) {
                'Verify usage for library certificates that show zero consumers before deciding whether to renew or remove them.'
            }
            if ($unknownUsage -or ($warnings | Where-Object Usage -CNE '0 consumer(s)' | Select-Object -First 1)) {
                'For certificates in use, check expiry against the upgrade and rollback dates and renew if needed.'
            }
        )
        return $actions -join ' '
    }
    if ($checkId -ceq 'nsxt_certificate_expiration') {
        return 'Verify hostname coverage for an identity warning. For near expiry, compare certificate validity with the upgrade and rollback dates.'
    }
    if ($checkId -cin @('ops_certificate_expiration', 'vcenter_password_policy_expiry')) {
        return 'Check the required certificate or account against the upgrade and rollback dates. Renew or rotate it if needed.'
    }
    if ($checkId -cnotin @('vsan_resync_headroom', 'nsxt_edge_cluster_readiness', 'nsxt_distributed_load_balancer_compatibility')) { return '' }

    foreach ($row in $Result.Rows) {
        if ($row.Status -cne 'Warning') { continue }
        switch -CaseSensitive ($checkId) {
            'vsan_resync_headroom' {
                $forecast = $row.ForecastHours
                if (($forecast -is [Int] -or $forecast -is [Int64] -or $forecast -is [Double] -or $forecast -is [Single] -or $forecast -is [Decimal]) -and
                    [Double]::IsFinite($forecast)) {
                    return 'Review the rebuild forecast and active resync. Adjust the host batches or maintenance window if needed.'
                }
            }
            'nsxt_edge_cluster_readiness' {
                if ($row.Scope -or $null -ne $row.MembersUp) {
                    return 'Check gateway failover capacity and plan for interruption during Edge rotation.'
                }
            }
            'nsxt_distributed_load_balancer_compatibility' {
                if ($row.ConnectivityPath -cmatch '^/infra/' -or ($row.UnsupportedFeatures -and $row.UnsupportedFeatures -cnotin @('None configured', 'Unknown'))) {
                    return 'Review connection interruption and feature resets for the affected load balancers.'
                }
            }
        }
    }
    return ''
}
function Get-VcfUpgradePrecheckHtmlUnassessedCheckCount {

    <#
        .SYNOPSIS
        Counts checks that remain unassessed.
        .DESCRIPTION
        Older recovery reports identify exhausted checks by crash ID.
        .PARAMETER Execution
        Execution metadata from the report.
        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlUnassessedCheckCount -Execution ([PSCustomObject]@{ status = 'completed' })
        .NOTES
        An explicit coverage list takes precedence over crash history.
    #>

    [CmdletBinding()]
    [OutputType([Int])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Execution
    )

    if ($Execution.unassessedCheckIds -is [System.Collections.IList]) { return $Execution.unassessedCheckIds.Count }
    if ($Execution.status -eq 'completed_with_errors') { return $Execution.crashedCheckIds.Count }
    return 0
}
function Get-VcfUpgradePrecheckBackupRestoreEntry {

    <#
        .SYNOPSIS
        Identifies the backup action supported by each component's scan results.
        .DESCRIPTION
        Keeps missing backup settings distinct from checks that need manual follow-up.
        .PARAMETER Result
        A serialized check result, including older results without backup evidence rows.
        .OUTPUTS
        [PSCustomObject] Component name and backup action.
        .EXAMPLE
        Get-VcfUpgradePrecheckBackupRestoreEntry -Result ([PSCustomObject]@{ CheckId = 'vcenter_recent_backup'; Status = 'Warning' })
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    if ($Result.Status -ceq 'Skipped') { return }
    $rows = $Result.Rows
    $hasPassed = $Result.Status -ceq 'Pass'
    $state = 'Verify'
    switch -CaseSensitive ($Result.CheckId) {
        'fleet_backup' {
            if (-not $rows) { return [PSCustomObject]@{ Name = 'VCF Fleet Manager backups'; State = $state } }
            foreach ($row in $rows) {
                if ($row.Component -isnot [String] -or [String]::IsNullOrWhiteSpace($row.Component)) { continue }
                $state = 'Verify'
                if (($row.ScheduleEnabled -is [Bool] -and -not $row.ScheduleEnabled) -or $row.BackupLocation -ceq 'Not configured') {
                    $state = 'Not configured'
                } elseif ($row.Result -ceq 'Pass' -and $row.LastBackupStatus -cin @('COMPLETED', 'SUCCESS')) {
                    $state = 'Passing'
                }
                $target = [String]$row.Target
                if (-not $target -and $row.Component -ceq 'Fleet Manager (Management Node)') { $target = [String]$Result.TargetComponent }
                [PSCustomObject]@{ Name = $row.Component; State = $state; Target = $target; UseResultTarget = $false }
            }
            return
        }
        'fleet91_runtime_backup' {
            $name = 'VCF Services Runtime'
            if (-not $rows) { return [PSCustomObject]@{ Name = $name; State = 'Verify' } }
            foreach ($row in $rows) {
                if (-not $row.Target) { continue }
                $state = 'Verify'
                if ($row.ScheduleEnabled -is [Bool] -and -not $row.ScheduleEnabled) {
                    $state = 'Not configured'
                } elseif ($row.Status -ceq 'Pass' -and $row.LatestRestorePoint) {
                    $state = 'Passing'
                }
                [PSCustomObject]@{ Name = $name; State = $state; Target = [String]$row.Target }
            }
            return
        }
        { $_ -cin @('sddc_manager_backup', 'nsxt_backup_history') } {
            $name = 'NSX Manager'
            $disabledDetail = 'Automated backups are disabled.'
            $expectedRows = @('Cluster', 'Node', 'Inventory')
            if ($Result.CheckId -ceq 'sddc_manager_backup') {
                $name = 'SDDC Manager'
                $disabledDetail = 'Scheduled backups are not enabled.'
                $expectedRows = @('Last backup')
            }
            $notConfigured = $rows | Where-Object {
                ($_.Name -ceq 'Backup destination' -and $_.'Backup Target' -ceq 'Not configured') -or
                ($_.Name -ceq 'Automated backups' -and $_.Detail -ceq $disabledDetail)
            } | Select-Object -First 1
            $successfulRows = @($rows | Where-Object -Property Status -CEQ 'Pass' | ForEach-Object { $_.Name })
            $hasSuccessfulHistory = -not ($expectedRows | Where-Object { $_ -cnotin $successfulRows })
            if ($hasSuccessfulHistory) { [PSCustomObject]@{ Name = $name; State = 'Passing' } }
            if ($notConfigured) { [PSCustomObject]@{ Name = $name; State = 'Not configured' } }
            if (-not $hasSuccessfulHistory) { [PSCustomObject]@{ Name = $name; State = $state } }
            return
        }
        'vcenter_recent_backup' {
            $hasSuccessfulJob = $hasPassed -and ($rows | Where-Object -Property Status -CEQ 'SUCCEEDED' | Select-Object -First 1)
            $missingSchedule = $rows | Where-Object { $_.Type -ceq 'Backup configuration' -and $_.Status -ceq 'Not configured' } | Select-Object -First 1
            if ($hasSuccessfulJob) { [PSCustomObject]@{ Name = 'vCenter'; State = 'Passing' } }
            if ($missingSchedule) { [PSCustomObject]@{ Name = 'vCenter'; State = 'Not configured' } }
            if (-not $hasSuccessfulJob) {
                [PSCustomObject]@{ Name = 'vCenter'; State = $state }
            }
            return
        }
        'vcf_networks_recent_backup' {
            $name = 'VCF Operations for Networks'
            $scheduleMissing = $rows | Where-Object { $_.'Backup Schedule' -cin @('Disabled', 'Not configured') } | Select-Object -First 1
            $recent = $rows | Where-Object {
                ($_.'Latest Backup Verified' -is [Bool] -and $_.'Latest Backup Verified') -or (
                    -not $_.PSObject.Properties['Latest Backup Verified'] -and
                    $_.'Last Backup Status' -cin @('SUCCESS', 'COMPLETED') -and -not $_.'Failed Components' -and
                    ($hasPassed -or ($_.Status -ceq 'Warning' -and
                        ($_.'Age (Hours)' -is [Double] -or $_.'Age (Hours)' -is [Decimal] -or $_.'Age (Hours)' -is [Int] -or $_.'Age (Hours)' -is [Long]) -and
                        $_.'Age (Hours)' -ge 0 -and $_.'Age (Hours)' -lt 24))
                )
            } | Select-Object -First 1
            if ($scheduleMissing) { [PSCustomObject]@{ Name = $name; State = 'Review schedule' } }
            if ($recent) { [PSCustomObject]@{ Name = $name; State = 'Passing' }; return }
            return [PSCustomObject]@{ Name = $name; State = $state }
        }
        'aria_ops_for_networks_recent_backup' {
            if ($rows | Where-Object { $_.Setting -ceq 'File Server Type' -and $_.Value -ceq 'Not configured' } | Select-Object -First 1) {
                $state = 'Not configured'
            } elseif ($hasPassed -and ($rows | Where-Object { $_.Setting -ceq 'Status' -and $_.Value -cin @('SUCCESS', 'COMPLETED') } | Select-Object -First 1)) {
                $state = 'Passing'
            }
            return [PSCustomObject]@{ Name = 'Aria Operations for Networks'; State = $state }
        }
    }
    if (-not $Result.TargetComponent) { return }
    switch ($Result.TargetType) {
        'ariaautomation' { return [PSCustomObject]@{ Name = 'Aria Automation'; State = $state; ProductOnly = $true } }
        'ariaoperations' { return [PSCustomObject]@{ Name = 'Aria Operations'; State = $state; ProductOnly = $true } }
        'arialogs' { return [PSCustomObject]@{ Name = 'Aria Operations for Logs'; State = $state; ProductOnly = $true } }
        'VCF Operations' { return [PSCustomObject]@{ Name = 'VCF Operations cluster'; State = $state; ProductOnly = $true } }
    }
}
function Format-VcfUpgradePrecheckHtmlBackupRestore {

    <#
        .SYNOPSIS
        Formats the backup actions to take before upgrading.
        .DESCRIPTION
        Uses the static report's result order for links into failed or unverified backup checks.
        .PARAMETER Results
        The report's serialized check results.
        .OUTPUTS
        [String] Backup action markup or an empty string.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlBackupRestore -Results @($report.results)
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $items = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    $groups = [ordered]@{
        'Passing' = '<strong>Test restores for backups that passed VCF Upgrade PreCheck.</strong> Confirm you can retrieve the backup and any required passphrase while the source system is offline. Test the restore in an isolated environment. Verify that the restored service or configuration works.'
        'Not configured' = '<strong>Application-level backups are not configured.</strong> Confirm the backup method is supported for each component and planned upgrade. Verify you can retrieve a current backup while the source is offline and test an isolated restore.'
        'Review schedule' = '<strong>Scheduled Networks backups are off or unconfigured.</strong> Review the backup schedule for these appliances.'
        'Verify' = "<strong>Confirm a current backup.</strong> VCF Upgrade PreCheck couldn’t confirm a passing backup. Find a current backup in your backup system and test a restore."
    }
    $sources = @{
        'VCF Automation' = @('https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/fleet-management/backup-and-restore-of-cloud-foundation/restore-vcf-automation.html', 'Restore VCF Automation (VCF 9.0)')
        'VCF Identity Broker' = @('https://knowledge.broadcom.com/external/article/436356/restore-and-failover-of-vcf-identity-bro.html', 'VCF Identity Broker planned recovery (VCF 9.0.x)')
        'SDDC Manager' = @('https://developer.broadcom.com/xapis/vmware-cloud-foundation-api/latest/backup-restore/', 'SDDC Manager file-based backup and restore (API guide)')
        'NSX Manager' = @('https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-0/administration-guide/backing-up-and-restoring-the-nsx-manager.html', 'NSX Manager backup and restore (NSX 4.x)')
        'vCenter' = @('https://knowledge.broadcom.com/external/article/318731', 'vCenter backup and restore options')
        'Aria Operations for Networks' = @('https://techdocs.broadcom.com/us/en/vmware-cis/aria/aria-operations-for-networks/6-14/vrealize-network-insight-ug-4-1-and-later-6-14/backup-and-restore-of-deployment/backup-restore-prcocedure.html', 'Aria Operations for Networks backup and restore (6.14)')
        'Aria Automation' = @('https://knowledge.broadcom.com/external/article/404870', 'Aria Automation recovery planning (8.x)')
        'Aria Operations' = @('https://knowledge.broadcom.com/external/article/441149/backups-on-vcf-operationsaria-operations.html', 'Aria Operations backup options (8.x)')
        'Aria Operations for Logs' = @('https://knowledge.broadcom.com/external/article/451583/restore-aria-operations-for-logs-from-ba.html', 'Restore Aria Operations for Logs (8.18.x)')
        'VCF Services Runtime' = @('https://knowledge.broadcom.com/external/article/457119', 'VCF Management Services component restore (VCF 9.1)')
        'VCF Operations cluster' = @('https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/fleet-management/backup-and-restore-of-cloud-foundation/configure-vmware-cloud-foundation-operations-vm-level-backup.html', 'VCF Operations image-based backup (VCF 9.0)')
    }
    $sortedResults = $null
    foreach ($result in $Results) {
        $target = @(@($result.Domain, $result.TargetComponent).Where({ $_ }) | Select-Object -Unique) -join ' / '
        foreach ($entry in (Get-VcfUpgradePrecheckBackupRestoreEntry -Result $result)) {
            $label = $entry.Name
            $entryTarget = $target
            $domainKey = ([String]$result.Domain).ToLowerInvariant()
            $addressKey = [String]$result.TargetComponent
            if ($entry.Target -or $entry.UseResultTarget -eq $false) {
                $entryTarget = $entry.Target
                $domainKey = ''
                $addressKey = [String]$entry.Target
            }
            if ($entryTarget -and -not $entry.ProductOnly) { $label += " ($entryTarget)" }
            if ($entry.ProductOnly) { $domainKey = ''; $addressKey = '' }
            if ($addressKey.Trim() -match '^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?$') {
                $addressKey = $addressKey.Trim().TrimEnd('.').ToLowerInvariant()
            }
            $key = ConvertTo-Json -InputObject @($entry.Name, $domainKey, $addressKey) -Compress
            $state = $entry.State
            if (-not $items.Contains($key)) { $items[$key] = @{} }
            $actions = $items[$key]
            $failedVerification = $state -ceq 'Verify' -and ($result.Status -in @('Fail', 'Error') -or
                ($result.CheckId -ceq 'vcenter_recent_backup' -and $result.Rows.Status -ccontains 'FAILED'))
            if ($actions.ContainsKey($state) -and (-not $failedVerification -or $actions['FailedVerification'])) { continue }
            if ($failedVerification) { $actions['FailedVerification'] = $true }
            $encodedLabel = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label
            $row = "<strong>$encodedLabel</strong>"
            $source = $sources[$entry.Name]
            $hasBackupCheck = -not $entry.ProductOnly
            if ($state -cne 'Passing' -and $hasBackupCheck) {
                if ($null -eq $sortedResults) { $sortedResults = @(Get-VcfUpgradePrecheckHtmlSortedResult -Results $Results) }
                $index = [Array]::IndexOf($sortedResults, $result)
                $row = "<a data-backup-check href=`"#check-$index`" aria-label=`"View $encodedLabel backup check`">$row</a>"
            } elseif ($source) {
                $row += " <a href=`"$($source[0])`" target=`"_blank`" rel=`"noopener noreferrer`">$($source[1])</a>"
            }
            $actions[$state] = "<li>$row</li>"
        }
    }
    if ($items.Count -eq 0) { return '' }
    $sections = foreach ($state in $groups.Keys) {
        $rows = foreach ($actions in $items.Values) {
            if ($state -ceq 'Passing' -and $actions['FailedVerification']) { continue }
            if ($state -ceq 'Verify' -and -not $actions['FailedVerification'] -and ($actions['Passing'] -or $actions['Not configured'])) { continue }
            if ($actions[$state]) { $actions[$state] }
        }
        if ($rows) {
            "<p>$($groups[$state])</p><ul>$($rows -join '')</ul>"
        }
    }
    $backupNote = 'Use a backup method your component supports for the installed release. For snapshot-based VM backups, check whether it supports recovery from a crash-consistent backup.'
    return "<details class=`"readiness-attention readiness-backup`"><summary>Backup and restore readiness ($($items.Count))</summary>$($sections -join '')<p>$backupNote</p></details>"
}
function Format-VcfUpgradePrecheckHtmlUpgradeReview {

    <#
        .SYNOPSIS
        Formats upgrade review warnings, restore tests, unverified prerequisites, and unassessed coverage.
        .DESCRIPTION
        Mirrors buildUpgradeReviewHtml in Tools/ui/report-render.js.
        .PARAMETER Execution
        Optional execution status and IDs of unassessed checks.
        .PARAMETER FleetHealth
        Uses fleet health coverage and VCF 9.1 patch readiness wording.
        .PARAMETER Results
        The report's serialized check results.
        .OUTPUTS
        [String] The review markup, or an empty string if there are no review items.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlUpgradeReview -Results @()
        .NOTES
        The warning disclosure starts open for up to five items.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Execution,
        [Parameter()] [Switch]$FleetHealth,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $items = [System.Collections.Generic.List[String]]::new()
    $unverified = 0
    foreach ($result in $Results) {
        if ($result.Status -ieq 'Error' -and (Test-VcfUpgradePrecheckReportBlockingFlag -Value $result.Blocking)) { $unverified++ }
        $action = ''
        if ($FleetHealth) {
            if ($result.CheckId -eq 'fleet91_patch_readiness' -and $result.Status -in @('Warning', 'Fail', 'Error')) {
                $action = 'Review the Fleet Lifecycle patch readiness findings.'
            }
        } elseif ($result.Status -ieq 'Warning') {
            $action = Get-VcfUpgradePrecheckUpgradeReviewAction -Result $result
        }
        if (-not $action) { continue }
        $label = if ($result.DisplayName) { $result.DisplayName } else { $result.CheckId }
        $target = @($result.Domain, $result.TargetComponent).Where({ $_ }) -join ' / '
        if ($target) { $label += " ($target)" }
        $items.Add('<li><strong>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label) + '</strong> ' +
            (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $action) + '</li>')
    }
    $html = ''
    if ($Execution) {
        $unassessed = Get-VcfUpgradePrecheckHtmlUnassessedCheckCount -Execution $Execution
        if ($unassessed -gt 0) {
            $coverage = if ($unassessed -eq 1) { '1 selected check remains unassessed.' } else { "$unassessed selected checks remain unassessed." }
            $html = "<p class=`"readiness-attention readiness-coverage`">$coverage</p>"
        } elseif ($Execution.status -in @('cancelled', 'failed')) {
            $html = '<p class="readiness-attention readiness-coverage">The scan did not finish normally. Selected checks may remain unassessed.</p>'
        }
    }
    if ($unverified -gt 0) {
        $suffix = if ($unverified -eq 1) { '' } else { 's' }
        $coverage = if ($FleetHealth) { "$unverified blocking check$suffix could not be evaluated." } else { "Could not verify $unverified upgrade prerequisite$suffix." }
        $html += "<p class=`"readiness-attention`">$coverage Review the check errors.</p>"
    }
    if ($items.Count -gt 0) {
        $open = if ($items.Count -le 5) { ' open' } else { '' }
        $heading = if ($FleetHealth) { 'Review patch readiness' } else { 'Review before upgrade' }
        $html += '<details class="readiness-attention"' + $open + "><summary>$heading ($($items.Count))</summary><ul>" +
            ($items -join '') + '</ul></details>'
    }
    return $html + (Format-VcfUpgradePrecheckHtmlBackupRestore -Results $Results)
}
function Get-VcfUpgradePrecheckReportScopeKey {

    <#
        .SYNOPSIS
        Identifies a finding by check, endpoint, and recorded manager or legacy labels.
        .PARAMETER Result
        Finding for comparison.
        .PARAMETER UseExecutionManager
        Include the recorded manager address when available.
        .PARAMETER IgnoreDomain
        Build the equivalent key for a finding without a recorded domain name.
        .OUTPUTS
        [String] Finding scope key.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Result,
        [Parameter()] [Switch]$UseExecutionManager,
        [Parameter()] [Switch]$IgnoreDomain
    )

    $target = [String]$result.TargetComponent
    $address = $target.Trim() -replace '\.$', ''
    if ($address -match '[.:]' -and [Uri]::CheckHostName($address) -ne [UriHostNameType]::Unknown) {
        $target = $address.ToLowerInvariant()
    }
    $instance = [String]$result.InstanceName
    $component = [String]$result.Component
    $manager = ([String]$result.ExecutionManager).Trim()
    $managerKey = $manager -replace '\.$', ''
    if ($UseExecutionManager -and $managerKey) {
        $suffix = if ($instance) { " ($instance)" } else { " ($manager)" }
        if ($component.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
            $component = $component.Substring(0, $component.Length - $suffix.Length)
        }
        $instance = ''
    }
    if (-not $UseExecutionManager) { $managerKey = '' }
    $domain = if ($IgnoreDomain) { '' } else { ([String]$Result.Domain).Trim().ToLowerInvariant() }
    $scope = @($Result.CheckId, $domain, $target, $instance, $component, $managerKey.ToLowerInvariant())
    return [String]::Join('', @($scope | ForEach-Object { "$(([String]$_).Length):$_" }))
}
function Get-VcfUpgradePrecheckReportScopeCount {

    <#
        .SYNOPSIS
        Counts valid verdicts, unknown verdicts, issues, blocking failures, and passes by finding scope.
        .PARAMETER Results
        Findings to compare with another run.
        .PARAMETER ScopeAliases
        Maps unambiguous legacy finding keys to their recorded manager keys.
        .PARAMETER DomainAliases
        Maps findings without a domain to the unique named scope for their endpoint.
        .OUTPUTS
        [Collections.Generic.Dictionary[String,Object]] Verdict counts keyed by check and scope.
    #>

    [CmdletBinding()]
    [OutputType([Collections.Generic.Dictionary[String,Object]])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter(Mandatory)] [Collections.Generic.Dictionary[String,String]]$ScopeAliases,
        [Parameter(Mandatory)] [Collections.Generic.Dictionary[String,String]]$DomainAliases
    )

    $countsByScope = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::Ordinal)
    foreach ($result in $Results) {
        if ($result.CheckId -isnot [String] -or [String]::IsNullOrWhiteSpace($result.CheckId)) { continue }
        $key = Get-VcfUpgradePrecheckReportScopeKey -Result $result -UseExecutionManager
        if ($ScopeAliases.ContainsKey($key) -and $ScopeAliases[$key]) { $key = $ScopeAliases[$key] }
        if ($DomainAliases.ContainsKey($key) -and $DomainAliases[$key]) { $key = $DomainAliases[$key] }
        if (-not $countsByScope.ContainsKey($key)) {
            $countsByScope[$key] = [PSCustomObject]@{ CheckId = $result.CheckId; Valid = 0; Assessed = 0; Invalid = 0; Issues = 0; Blocking = 0; Passes = 0 }
        }
        $counts = $countsByScope[$key]
        if ($result.Status -isnot [String] -or $result.Status -notin 'Pass', 'Warning', 'Fail', 'Error', 'Skipped') {
            $counts.Invalid++
            continue
        }
        if ($result.Status -ieq 'Skipped') { continue }
        $counts.Valid++
        $unavailable = ($result.EvidenceUnavailable -is [Bool] -and $result.EvidenceUnavailable) -or
            ([String]$result.Detail).StartsWith('The vCenter API rejected the session.', [StringComparison]::Ordinal)
        if ($result.Status -ine 'Error' -and -not $unavailable) { $counts.Assessed++ }
        if ($result.Status -in 'Warning', 'Fail', 'Error') {
            $counts.Issues++
            if ($result.Status -ieq 'Fail' -and (Test-VcfUpgradePrecheckReportBlockingFlag -Value $result.Blocking)) { $counts.Blocking++ }
        } elseif ($result.Status -ieq 'Pass' -and -not $unavailable) {
            $counts.Passes++
        }
    }
    return $countsByScope
}
function Compare-VcfUpgradePrecheckReport {

    <#
        .SYNOPSIS
        Compares findings from two runs using the same scope and resolution rules as the live report.
        .PARAMETER Current
        Current run findings.
        .PARAMETER Previous
        Previous run findings from the same environment.
        .OUTPUTS
        [PSCustomObject] The resolved and new finding counts.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Current,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Previous
    )

    $findings = $Current + $Previous
    $scopeAliases = [Collections.Generic.Dictionary[String,String]]::new([StringComparer]::Ordinal)
    foreach ($finding in $findings) {
        if ([String]::IsNullOrWhiteSpace([String]$finding.ExecutionManager)) { continue }
        $legacyKey = Get-VcfUpgradePrecheckReportScopeKey -Result $finding
        $ownerKey = Get-VcfUpgradePrecheckReportScopeKey -Result $finding -UseExecutionManager
        if ($scopeAliases.TryAdd($legacyKey, $ownerKey)) { continue }
        if ($scopeAliases[$legacyKey] -cne $ownerKey) { $scopeAliases[$legacyKey] = '' }
    }
    $domainAliases = [Collections.Generic.Dictionary[String,String]]::new([StringComparer]::Ordinal)
    foreach ($finding in $findings) {
        if ($finding.CheckId -isnot [String] -or -not $finding.CheckId.Trim() -or [String]::IsNullOrWhiteSpace([String]$finding.Domain)) { continue }
        $target = ([String]$finding.TargetComponent).Trim().TrimEnd('.')
        if ($target -notmatch '[.:]' -or [Uri]::CheckHostName($target) -eq [UriHostNameType]::Unknown) { continue }
        $domainKey = Get-VcfUpgradePrecheckReportScopeKey -Result $finding -UseExecutionManager
        $unassignedKeys = @(Get-VcfUpgradePrecheckReportScopeKey -Result $finding -UseExecutionManager -IgnoreDomain)
        if ($finding.ExecutionManager -and ($finding.InstanceName -or $finding.Component)) {
            $unassignedKeys += Get-VcfUpgradePrecheckReportScopeKey -Result $finding -IgnoreDomain
        }
        if ($scopeAliases.ContainsKey($domainKey) -and $scopeAliases[$domainKey]) {
            $domainKey = $scopeAliases[$domainKey]
        }
        foreach ($unassignedKey in $unassignedKeys) {
            if ($domainAliases.TryAdd($unassignedKey, $domainKey)) { continue }
            if ($domainAliases[$unassignedKey] -cne $domainKey) { $domainAliases[$unassignedKey] = '' }
        }
    }
    $currentScopes = Get-VcfUpgradePrecheckReportScopeCount -Results $Current -ScopeAliases $scopeAliases -DomainAliases $domainAliases
    $previousScopes = Get-VcfUpgradePrecheckReportScopeCount -Results $Previous -ScopeAliases $scopeAliases -DomainAliases $domainAliases
    $previousIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($scope in $previousScopes.Values) {
        if ($scope.Valid) { $null = $previousIds.Add($scope.CheckId) }
    }
    $sharedIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($scope in $currentScopes.Values) {
        if ($scope.Valid -and $previousIds.Contains($scope.CheckId)) { $null = $sharedIds.Add($scope.CheckId) }
    }

    $comparedIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $delta = [PSCustomObject]@{ comparedChecks = 0; resolved = 0; new = 0; blockingResolved = 0; blockingNew = 0; unverified = 0 }
    $empty = [PSCustomObject]@{ Valid = 0; Invalid = 0; Issues = 0; Blocking = 0; Passes = 0 }
    foreach ($entry in $previousScopes.GetEnumerator()) {
        if ($entry.Value.Issues -and -not $currentScopes[$entry.Key].Assessed) {
            $delta.unverified += $entry.Value.Issues
        }
    }
    foreach ($entry in $currentScopes.GetEnumerator()) {
        $now = $entry.Value
        if (-not $sharedIds.Contains($now.CheckId)) { continue }
        $before = $previousScopes[$entry.Key] ?? $empty
        if ($before.Invalid -and -not $before.Valid) { continue }
        $issueChange = $now.Issues - $before.Issues
        $blockingChange = $now.Blocking - $before.Blocking
        $resolved = [Math]::Min([Math]::Max(0, -$issueChange), [Math]::Max(0, $now.Passes - $before.Passes))
        if ($now.Valid -and $before.Valid) { $null = $comparedIds.Add($now.CheckId) }
        if ($now.Assessed) { $delta.unverified += [Math]::Max(0, -$issueChange - $resolved) }
        $otherIssueDecrease = [Math]::Max(0, $blockingChange - $issueChange)
        $delta.resolved += $resolved
        $delta.blockingResolved += [Math]::Max(0, $resolved - $otherIssueDecrease)
        $delta.new += [Math]::Max(0, [Math]::Max($issueChange, $blockingChange))
        $delta.blockingNew += [Math]::Max(0, $blockingChange)
    }
    $delta.comparedChecks = $comparedIds.Count
    return $delta
}
function Add-VcfUpgradePrecheckReportComparisonVersion {

    <#
        .SYNOPSIS
        Records a target version under its component or selection and owner.
        .PARAMETER Targets
        The target versions collected so far.
        .PARAMETER Key
        The component or selection being compared.
        .PARAMETER Manager
        The recorded SDDC Manager address, or an empty string for unscoped evidence.
        .PARAMETER Version
        The requested or resolved target version.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory)] [Hashtable]$Targets,
        [Parameter(Mandatory)] [String]$Key,
        [Parameter()] [AllowEmptyString()] [String]$Manager,
        [Parameter(Mandatory)] [String]$Version
    )

    if (-not $Targets.ContainsKey($Key)) { $Targets[$Key] = @{} }
    if ($Version -notin $Targets[$Key][$Manager]) { $Targets[$Key][$Manager] += @($Version) }
}
function Get-VcfUpgradePrecheckReportComparisonTarget {

    <#
        .SYNOPSIS
        Collects the recorded release selections and resolved upgrade-path targets.
        .DESCRIPTION
        Keeps target evidence comparable even when both scans requested the latest release.
        .PARAMETER Report
        Saved findings with scope metadata and upgrade-path rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckReportComparisonTarget -Report $report
        .NOTES
        Reports without target evidence leave the corresponding comparison keys empty.
        .OUTPUTS
        [Hashtable] Target versions by selection or component and manager.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Report
    )

    $targets = @{}
    $requested = ([String]$Report.scope.requestedVcfDestinationRelease).Trim()
    if ($requested) { Add-VcfUpgradePrecheckReportComparisonVersion -Targets $targets -Key 'requested' -Version $requested }
    $pathChecks = @('sddc_component_upgrade_path', 'vsphere_component_upgrade_path', 'vcf_management_appliance_upgrade_path')
    foreach ($result in $Report.results) {
        if ($result.CheckId -cnotin $pathChecks) { continue }
        $requested = ([String]$result.Destination).Trim()
        $manager = ([String]$result.ExecutionManager).Trim() -replace '\.$', ''
        $selectionKey = "$($result.CheckId):requested"
        if ($requested) { Add-VcfUpgradePrecheckReportComparisonVersion -Targets $targets -Key $selectionKey -Manager $manager -Version $requested }
        foreach ($entry in @($result.HostDetails) + @($result.Rows)) {
            $component = [String]$entry.Component
            $version = ([String]$entry.DestinationVersion).Trim()
            if (-not $component -or -not $version) { continue }
            Add-VcfUpgradePrecheckReportComparisonVersion -Targets $targets -Key $component -Manager $manager -Version $version
        }
    }
    return $targets
}
function Test-VcfUpgradePrecheckReportComparisonTargetChanged {

    <#
        .SYNOPSIS
        Detects target version differences for scopes both runs recorded.
        .PARAMETER Current
        Target versions from the current report.
        .PARAMETER Previous
        Target versions from the baseline.
        .OUTPUTS
        [Boolean] Whether a comparable target changed.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory)] [Hashtable]$Current,
        [Parameter(Mandatory)] [Hashtable]$Previous
    )

    foreach ($key in $Current.Keys) {
        if (-not $Previous.ContainsKey($key)) { continue }
        $now = $Current[$key]
        $before = $Previous[$key]
        if (@($now.Keys).Where({ $_ }, 'First').Count -and @($before.Keys).Where({ $_ }, 'First').Count) {
            foreach ($manager in $now.Keys) {
                if ($before.ContainsKey($manager) -and (Compare-Object -ReferenceObject $before[$manager] -DifferenceObject $now[$manager])) {
                    return $true
                }
            }
        } else {
            $previousVersions = @($before.Values | ForEach-Object { $_ } | Sort-Object -Unique)
            $currentVersions = @($now.Values | ForEach-Object { $_ } | Sort-Object -Unique)
            if (Compare-Object -ReferenceObject $previousVersions -DifferenceObject $currentVersions) { return $true }
        }
    }
    return $false
}
function Get-VcfUpgradePrecheckReportEndpoint {

    <#
        .SYNOPSIS
        Returns distinct canonical endpoints from a saved report field.
        .PARAMETER Value
        An endpoint or comma-separated endpoint list.
        .OUTPUTS
        [String[]] Report endpoint addresses.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter()] [AllowNull()] [AllowEmptyString()] [String]$Value
    )

    $addresses = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in ($Value -split ',')) {
        $address = $entry.Trim().TrimEnd('.')
        if ($address -and $addresses.Add($address)) { $address }
    }
}
function Read-VcfUpgradePrecheckReadinessArchive {

    <#
        .SYNOPSIS
        Reads a comparison archive, returning no report when its findings cannot be used.
        .PARAMETER File
        The archived findings file.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ([Parameter(Mandatory)] [IO.FileInfo]$File)

    try {
        $report = Get-Content -LiteralPath $File.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 100 -ErrorAction Stop
        if ($report.runId -is [String] -and $report.runId -and $report.results -is [Collections.IList]) { return $report }
    } catch {
        return
    }
}
function Get-VcfUpgradePrecheckReadinessCacheDirectory {

    <#
        .SYNOPSIS
        Resolves the private comparison cache shared with the report viewer.
        .DESCRIPTION
        Workspace reports use Run/Readiness and custom report folders use a hidden cache directory.
        .PARAMETER File
        The archived findings file.
        .OUTPUTS
        [IO.DirectoryInfo]
        .EXAMPLE
        Get-VcfUpgradePrecheckReadinessCacheDirectory -File (Get-Item -LiteralPath $findingsPath)
        .NOTES
        Linked cache directories are rejected.
    #>

    [CmdletBinding()]
    [OutputType([IO.DirectoryInfo])]
    Param ([Parameter(Mandatory = $true)] [IO.FileInfo]$File)

    $directory = $File.Directory
    if ($directory.Name -ieq 'Findings' -and ($directory.Parent.Name -ine 'Findings' -or
        [IO.Directory]::Exists([IO.Path]::Combine($directory.Parent.FullName, 'Run')))) {
        $runtime = Join-Path -Path $directory.Parent.FullName -ChildPath 'Run'
        $cacheRoot = Join-Path -Path $runtime -ChildPath 'Readiness'
        $paths = @($runtime, $cacheRoot)
    } elseif ($directory.Parent.Name -ieq 'Findings') {
        $runtime = Join-Path -Path $directory.Parent.Parent.FullName -ChildPath 'Run'
        $cacheRoot = Join-Path -Path $runtime -ChildPath 'Readiness'
        $paths = @($runtime, $cacheRoot, (Join-Path -Path $cacheRoot -ChildPath $directory.Name))
    } else {
        $paths = @(Join-Path -Path $directory.FullName -ChildPath '.readiness-cache')
    }
    foreach ($path in $paths) {
        $info = [IO.DirectoryInfo]::new($path)
        if (($info.Attributes -ne -1 -and ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) -or
            [IO.File]::Exists($path)) {
            throw [IO.IOException]::new("Readiness cache path must be an ordinary directory: $path")
        }
    }
    return $info
}
function Get-VcfUpgradePrecheckReadinessArchiveMetadatum {

    <#
        .SYNOPSIS
        Reuses small comparison metadata while its archive size and timestamp match.
        .DESCRIPTION
        The Python server shares this cache format. A cache miss or write failure falls back to the archive.
        .PARAMETER File
        The archived findings file.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ([Parameter(Mandatory)] [IO.FileInfo]$File)

    $cacheDirectory = $null
    $cachePath = $null
    $journalPath = "$($File.FullName).journal"
    $cacheLimit = 64KB
    $version = @($File.Length, $File.LastWriteTimeUtc.Ticks)
    $isCacheable = -not [IO.File]::Exists($journalPath)
    if ($isCacheable) {
        try {
            $cacheDirectory = Get-VcfUpgradePrecheckReadinessCacheDirectory -File $File
            $cachePath = Join-Path -Path $cacheDirectory.FullName -ChildPath "$($File.Name).readiness"
            if ([IO.File]::Exists($cachePath)) {
                $info = [IO.FileInfo]::new($cachePath)
                if ($info.Length -le $cacheLimit -and -not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    $cache = Get-Content -LiteralPath $cachePath -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 8 -ErrorAction Stop
                    if ($cache.schema -eq 1 -and $cache.source -is [Array] -and $cache.source.Count -eq 2 -and
                        $cache.source[0] -eq $version[0] -and $cache.source[1] -eq $version[1] -and
                        $cache.report.runId -is [String] -and $cache.report.runId) { return $cache.report }
                }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read comparison metadata for '$($File.Name)'. Rebuilding from findings."
        }
    }
    $report = Read-VcfUpgradePrecheckReadinessArchive -File $File
    if ($null -eq $report) { return }
    $metadata = [Ordered]@{ runId = $report.runId }
    foreach ($key in @('completedAt', 'environmentName', 'sddcManagerFqdn', 'vcenterFqdn')) {
        $value = $report.$key
        if ($value -is [DateTime] -or $value -is [DateTimeOffset]) { $value = $value.ToString('o') }
        if ($value -is [String]) { $metadata[$key] = $value }
    }
    if ($report.execution.status -is [String]) { $metadata.execution = @{ status = $report.execution.status } }
    if (-not $cachePath) { return [PSCustomObject]$metadata }
    $temporaryPath = Join-Path -Path $cacheDirectory.FullName -ChildPath ".readiness-$([Guid]::NewGuid()).tmp"
    try {
        $File.Refresh()
        if (-not [IO.File]::Exists($journalPath) -and $File.Length -eq $version[0] -and
            $File.LastWriteTimeUtc.Ticks -eq $version[1]) {
            $json = ConvertTo-Json -InputObject @{ schema = 1; source = $version; report = $metadata } -Depth 5 -Compress
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            if ($bytes.Length -le $cacheLimit) {
                if ($IsWindows) { $null = [IO.Directory]::CreateDirectory($cacheDirectory.FullName) }
                else { $null = [IO.Directory]::CreateDirectory($cacheDirectory.FullName, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute') }
                $options = [IO.FileStreamOptions]::new()
                $options.Mode = [IO.FileMode]::CreateNew
                $options.Access = [IO.FileAccess]::Write
                if (-not $IsWindows) { $options.UnixCreateMode = [IO.UnixFileMode]'UserRead, UserWrite' }
                $stream = [IO.FileStream]::new($temporaryPath, $options)
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
                [IO.File]::Move($temporaryPath, $cachePath, $true)
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not cache comparison metadata for '$($File.Name)'."
    } finally {
        if ([IO.File]::Exists($temporaryPath)) { Remove-Item -LiteralPath $temporaryPath -ErrorAction SilentlyContinue }
    }
    return [PSCustomObject]$metadata
}
function Get-VcfUpgradePrecheckSavedReportDelta {

    <#
        .SYNOPSIS
        Compares the current run with the latest prior findings file in its environment directory.
        .PARAMETER FindingsPath
        The current run's archived findings file.
        .PARAMETER Report
        The current report, including its findings and run ID.
        .OUTPUTS
        [PSCustomObject] The comparison counts when a prior report is available.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$FindingsPath,
        [Parameter(Mandatory)] [PSObject]$Report
    )

    if (-not $Report.runId -or $Report.results -isnot [Collections.IList]) { return }
    try {
        $current = Get-Item -LiteralPath $FindingsPath -ErrorAction Stop
        $currentTime = [DateTimeOffset]::MinValue
        $currentCompletedAt = $Report.completedAt
        if ($currentCompletedAt -is [DateTime] -or $currentCompletedAt -is [DateTimeOffset]) { $currentCompletedAt = $currentCompletedAt.ToString('o') }
        $hasCurrentTime = [DateTimeOffset]::TryParse([String]$currentCompletedAt, [Ref]$currentTime)
        $currentTicks = $currentTime.UtcDateTime.Ticks
        $currentTicks -= $currentTicks % 10
        $endpointFields = @('sddcManagerFqdn', 'vcenterFqdn')
        $currentEndpoints = @{}
        foreach ($property in $endpointFields) {
            $addresses = @(Get-VcfUpgradePrecheckReportEndpoint -Value $Report.$property)
            if ($addresses.Count) { $currentEndpoints[$property] = $addresses }
        }
        [IO.FileInfo[]]$candidates = @(Get-ChildItem -LiteralPath $current.DirectoryName -File -Filter '*.json' -ErrorAction Stop |
            Where-Object {
                $_.Name -match '^(?:run-.*|.*-findings)\.json$' -and $_.Name -ne $current.Name -and
                -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                ($hasCurrentTime -or $_.LastWriteTimeUtc -le $current.LastWriteTimeUtc)
            })
        [Array]::Sort($candidates, [Comparison[IO.FileInfo]]{
            param($left, $right)
            $archiveOrder = ($right.Name -like '*-findings.json').CompareTo(($left.Name -like '*-findings.json'))
            if ($archiveOrder) { return $archiveOrder }
            $modifiedOrder = $right.LastWriteTimeUtc.CompareTo($left.LastWriteTimeUtc)
            if ($modifiedOrder) { return $modifiedOrder }
            return [String]::CompareOrdinal($left.Name, $right.Name)
        })
        $seenRuns = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $null = $seenRuns.Add([String]$Report.runId)
        $baselines = @(foreach ($file in $candidates) {
            $candidate = Get-VcfUpgradePrecheckReadinessArchiveMetadatum -File $file
            if ($null -eq $candidate -or $seenRuns.Contains($candidate.runId)) { continue }
            if ($candidate.environmentName -and $Report.environmentName -and $candidate.environmentName -ine $Report.environmentName) { continue }
            $disjointEndpoints = $false
            foreach ($property in $endpointFields) {
                if (-not $currentEndpoints.ContainsKey($property)) { continue }
                $addresses = @(Get-VcfUpgradePrecheckReportEndpoint -Value $candidate.$property)
                if ($addresses.Count -eq 0) { continue }
                $disjointEndpoints = $addresses.Where({ $_ -in $currentEndpoints[$property] }, 'First').Count -eq 0
                break
            }
            if ($disjointEndpoints) { continue }
            $null = $seenRuns.Add($candidate.runId)
            if ($candidate.execution.status -in @('cancelled', 'failed', 'running')) { continue }
            $candidateTicks = $file.LastWriteTimeUtc.Ticks
            if ($hasCurrentTime) {
                $candidateTime = [DateTimeOffset]::MinValue
                $completedAt = $candidate.completedAt
                if ($completedAt -is [DateTime] -or $completedAt -is [DateTimeOffset]) { $completedAt = $completedAt.ToString('o') }
                if (-not [DateTimeOffset]::TryParse([String]$completedAt, [Ref]$candidateTime)) { continue }
                $candidateTicks = $candidateTime.UtcDateTime.Ticks
                $candidateTicks -= $candidateTicks % 10
                if ($candidateTicks -ge $currentTicks) { continue }
            }
            [PSCustomObject]@{ File = $file; Ticks = $candidateTicks; RunId = $candidate.runId }
        })
        $previous = $null
        foreach ($baseline in ($baselines | Sort-Object -Property Ticks -Descending -Stable)) {
            $candidate = Read-VcfUpgradePrecheckReadinessArchive -File $baseline.File
            if ($candidate.runId -ceq $baseline.RunId -and $candidate.execution.status -notin @('cancelled', 'failed', 'running')) {
                $previous = $candidate
                break
            }
        }
        if ($null -eq $previous) { return }
        $currentTargets = Get-VcfUpgradePrecheckReportComparisonTarget -Report $Report
        $baselineTargets = Get-VcfUpgradePrecheckReportComparisonTarget -Report $previous
        $targetChanged = Test-VcfUpgradePrecheckReportComparisonTargetChanged -Current $currentTargets -Previous $baselineTargets
        $delta = [PSCustomObject]@{ targetChanged = $true }
        if (-not $targetChanged) { $delta = Compare-VcfUpgradePrecheckReport -Current @($Report.results) -Previous @($previous.results) }
        $delta | Add-Member -NotePropertyName previousRunId -NotePropertyValue ([String]$previous.runId)
        return $delta
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not compare the current report with the previous run: $($_.Exception.Message)"
    }
}
function Format-VcfUpgradePrecheckHtmlReadinessDelta {

    <#
        .SYNOPSIS
        Formats the previous-run comparison when the report contains comparison counts.
        .PARAMETER Delta
        Resolved and new finding counts for the comparison.
        .OUTPUTS
        [String] The comparison markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Delta
    )

    if ($null -eq $Delta) { return '' }
    $comparison = 'Since the last run'
    if ($Delta.previousRunId -is [String] -and -not [String]::IsNullOrWhiteSpace($Delta.previousRunId)) {
        $comparison = "Compared with run $(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Delta.previousRunId)"
    }
    if ($Delta.targetChanged -eq $true) {
        return "<p class=`"readiness-delta`">${comparison}: upgrade target changed. Finding counts aren’t comparable.</p>"
    }
    foreach ($property in 'resolved', 'new', 'blockingResolved', 'blockingNew') {
        $value = $Delta.$property
        if (($value -isnot [Int] -and $value -isnot [Long]) -or $value -lt 0) { return '' }
    }
    $parts = [Collections.Generic.List[String]]::new()
    $otherResolved = [Long]$Delta.resolved - [Long]$Delta.blockingResolved
    $otherNew = [Long]$Delta.new - [Long]$Delta.blockingNew
    if ($Delta.blockingResolved -gt 0) { $parts.Add("$([Long]$Delta.blockingResolved) blocking resolved") }
    if ($Delta.blockingNew -gt 0) { $parts.Add("$([Long]$Delta.blockingNew) new blocking") }
    if ($otherResolved -gt 0) { $parts.Add("$otherResolved other resolved") }
    if ($otherNew -gt 0) { $parts.Add("$otherNew other new") }
    if ($Delta.unverified -gt 0) {
        $suffix = if ($Delta.unverified -eq 1) { '' } else { 's' }
        $parts.Add("$([Long]$Delta.unverified) previous finding$suffix unverified")
    }
    $text = 'no change'
    if ($Delta.comparedChecks -eq 0) { $text = 'no comparable checks' }
    if ($parts.Count -gt 0) { $text = $parts -join ' · ' }
    return "<p class=`"readiness-delta`">${comparison}: $text.</p>"
}
function Format-VcfUpgradePrecheckHtmlReadinessSummary {

    <#
        .SYNOPSIS
        Builds the readiness verdict, counts, and upgrade review shown above the tiles.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.readinessVerdict and buildExportReadinessHtml() in Tools/ui/export.js.

        .PARAMETER IncompleteEvidence
        The report includes invalid findings or malformed finding details.

        .PARAMETER Delta
        Optional resolved and new finding counts since the previous run.

        .PARAMETER Summary
        The report's summary object.

        .PARAMETER Execution
        Optional execution state identifying cancelled or incomplete assessment coverage.

        .PARAMETER FleetHealth
        Uses fleet health coverage and VCF 9.1 patch readiness wording.

        .PARAMETER Results
        The report's serialized check results.

        .OUTPUTS
        [String] the readiness markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Delta,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Execution,
        [Parameter()] [Switch]$FleetHealth,
        [Parameter()] [Switch]$IncompleteEvidence,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Results = @(),
        [Parameter(Mandatory = $true)] [PSObject]$Summary
    )

    $blocking = [Int]$Summary.blockingFailures
    $failures = [Math]::Max([Int]$Summary.fail - $blocking, 0)
    $errors = [Int]$Summary.error
    $warnings = [Int]$Summary.warning
    $level = 'ready'
    $skipped = [Int]$Summary.skipped
    $assessed = [Int]$Summary.pass + [Int]$Summary.fail + $errors + $warnings
    $text = if ($FleetHealth) { 'All assessed fleet checks passed.' } else { 'No blocking issues found in assessed checks.' }
    if ($assessed -eq 0 -and $blocking -eq 0) {
        $level = 'review'
        $text = if ($FleetHealth) { 'No fleet checks assessed.' } else { 'No checks assessed. Readiness has not been established.' }
    } elseif ($blocking -gt 0) {
        $level = 'blocked'
        $issueCount = "$blocking blocking issue$(if ($blocking -ne 1) { 's' })"
        $text = if ($FleetHealth) { "$issueCount found. Review the failed checks." } else { "$issueCount must be resolved before upgrading." }
    } elseif ($IncompleteEvidence -or ($Execution -and ($Execution.status -in @('cancelled', 'failed', 'running') -or (Get-VcfUpgradePrecheckHtmlUnassessedCheckCount -Execution $Execution) -gt 0))) {
        $level = 'review'
        $state = if ($Execution.status -eq 'cancelled') { 'Scan cancelled.' } else { 'Scan incomplete.' }
        $coverage = if ($FleetHealth) { 'Fleet health coverage is incomplete.' } else { 'Readiness has not been established.' }
        $text = "$state $coverage"
    } elseif ($failures -gt 0 -or $errors -gt 0) {
        $open = [System.Collections.Generic.List[String]]::new()
        if ($failures -gt 0) { $open.Add("$failures failure$(if ($failures -ne 1) { 's' })") }
        if ($errors -gt 0) { $open.Add("$errors check error$(if ($errors -ne 1) { 's' })") }
        $level = 'review'
        $text = "0 blocking issues, but $($open -join ' and ') need review."
    } elseif ($warnings -gt 0) {
        $level = 'review'
        $text = "0 blocking issues. $warnings warning$(if ($warnings -ne 1) { 's' }) to review."
    } elseif ($skipped -gt 0) {
        $level = 'review'
        $text = "No blocking issues found in assessed checks. Review $skipped skipped check$(if ($skipped -ne 1) { 's' }) for coverage gaps."
    }
    $counts = @("$blocking blocking failure$(if ($blocking -ne 1) { 's' })", "$failures non-blocking failure$(if ($failures -ne 1) { 's' })", "$warnings warning$(if ($warnings -ne 1) { 's' })", "$errors error$(if ($errors -ne 1) { 's' })", "$([Int]$Summary.pass) passed", "$skipped skipped") -join ' · '
    return '<div class="readiness-summary readiness-' + $level + '" role="status"><p class="readiness-verdict">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $text) +
        '</p><p class="readiness-counts">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $counts) + '</p>' +
        (Format-VcfUpgradePrecheckHtmlReadinessDelta -Delta $Delta) +
        (Format-VcfUpgradePrecheckHtmlUpgradeReview -Execution $Execution -FleetHealth:$FleetHealth.IsPresent -Results $Results) + '</div>'
}
function Format-VcfUpgradePrecheckHtmlScanHostTable {
    <#
        .SYNOPSIS
        Renders scanned host rows and their vSAN witness evidence.
        .DESCRIPTION
        Displays host-reported cores and gives the inventory reason when a number is excluded or missing.
        .PARAMETER HostRow
        Projected report hosts in a single inventory group.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlScanHostTable -HostRow $cluster.hosts
        .NOTES
        Inventory and witness strings are HTML encoded before rendering.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$HostRow
    )

    if ($HostRow.Count -eq 0) { return '<p>No hosts in this group.</p>' }
    $rows = foreach ($currentHost in ($HostRow | Sort-Object -Property name)) {
        $cores = [String]($currentHost.physicalCores ?? 'Unavailable')
        $connection = switch ($currentHost.connectionState) {
            'connected' { 'Connected' }
            'disconnected' { 'Disconnected' }
            'notResponding' { 'Not responding' }
            default { 'Unknown' }
        }
        if ($null -ne $currentHost.physicalCores -and $connection -in @('Disconnected', 'Not responding')) {
            $cores += ' (vCenter inventory)'
        }
        if ($currentHost.included -eq $false) { $cores += ' (excluded)' }
        $hostType = switch ($currentHost.type) {
            'Nested ESXi' { 'Nested ESX' }
            'Virtual vSAN witness' { 'Nested ESX (vSAN Witness)' }
            'Physical vSAN witness' { 'Physical ESX (vSAN Witness)' }
            default { $currentHost.type }
        }
        $typeHtml = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $hostType
        if ($currentHost.servedClusters) {
            $served = ($currentHost.servedClusters | Sort-Object -Property name | ForEach-Object { "$($_.name) ($($_.architecture))" }) -join ', '
            $witness = "Serves $served"
            if ($currentHost.witnessVirtual -eq $true) {
                $witness += " · Deployment $($currentHost.deploymentMode)"
                if ($currentHost.backingVm) { $witness += " · VM $($currentHost.backingVm.name) on $($currentHost.backingVm.vCenter)" }
                else { $witness += " · $($currentHost.backingVmStatus)" }
            }
            $typeHtml = "$typeHtml<br><small>$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $witness)</small>"
        }
        $name = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $currentHost.name
        $model = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($currentHost.model ?? 'Unknown')
        $coreText = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $cores
        "<tr><td>$name</td><td>$model</td><td>$typeHtml</td><td>$connection</td><td>$coreText</td></tr>"
    }
    return @"
<table><thead><tr><th scope="col">Host</th><th scope="col">Model</th><th scope="col">Host type</th><th scope="col">Connection</th><th scope="col">Physical cores</th></tr></thead><tbody>$($rows -join '')</tbody></table>
"@
}
function Format-VcfUpgradePrecheckScanHostCoreCount {
    <#
        .SYNOPSIS
        Formats a host count and its combined physical core count.
        .DESCRIPTION
        Includes whichever counts are available and marks incomplete core counts as partial.
        .PARAMETER HostCount
        Number of hosts included in the resource group.
        .PARAMETER CoreCount
        Sum of available physical core counts for the group.
        .PARAMETER Partial
        Indicates that the core count is incomplete.
        .EXAMPLE
        Format-VcfUpgradePrecheckScanHostCoreCount -HostCount 8 -CoreCount 128
        .NOTES
        The caller HTML-encodes the returned text.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [Nullable[Long]]$HostCount,
        [Parameter()] [AllowNull()] [Nullable[Long]]$CoreCount,
        [Parameter()] [Switch]$Partial
    )

    $hosts = if ($null -ne $HostCount) { "$HostCount host$(if ($HostCount -ne 1) { 's' })" } else { '' }
    if ($null -eq $CoreCount) { return $hosts }
    $cores = "$CoreCount physical core$(if ($CoreCount -ne 1) { 's' })"
    if ($hosts) {
        $cores += ' combined'
        if ($Partial) { $cores += ', partial' }
        return "$hosts ($cores)"
    }
    if ($Partial) { $cores += ' (partial)' }
    return $cores
}
function Format-VcfUpgradePrecheckHtmlScanResource {
    <#
        .SYNOPSIS
        Renders the collapsed scanned resource details section.
        .DESCRIPTION
        Shows host counts and core subtotals for each vCenter and cluster in nested disclosures.
        .PARAMETER Inventory
        Report inventory with projected host rows, counts, and witness VMs.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlScanResource -Inventory $report.scope.inventory
        .NOTES
        Older reports without resource details omit this section.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory
    )

    if ($null -eq $Inventory.vCenterDetails) { return '' }
    $partialCores = $Inventory.partial -eq $true -or $Inventory.corePartial -eq $true -or $Inventory.missingCoreCounts -gt 0
    $hostCoreCount = Format-VcfUpgradePrecheckScanHostCoreCount -HostCount $Inventory.hosts -CoreCount $Inventory.physicalCores -Partial:$partialCores
    $counts = @(
        if ($null -ne $Inventory.vCenters) { "$($Inventory.vCenters) vCenter$(if ($Inventory.vCenters -ne 1) { 's' })" }
        if ($null -ne $Inventory.clusters) { "$($Inventory.clusters) cluster$(if ($Inventory.clusters -ne 1) { 's' })" }
        if ($hostCoreCount) { $hostCoreCount }
    ) -join ', '
    if ($Inventory.excludedHosts -gt 0) { $counts += " · $($Inventory.excludedHosts) HCX excluded" }
    if ($Inventory.missingCoreCounts -gt 0) { $counts += " · $($Inventory.missingCoreCounts) missing core counts" }
    $groups = foreach ($vcenter in ($Inventory.vCenterDetails | Sort-Object -Property name)) {
        $clusteredHostCount = 0
        $sections = foreach ($cluster in ($vcenter.clusters | Sort-Object -Property name)) {
            $clusterHostCount = @($cluster.hosts).Where({ $null -ne $_ -and $_.included -ne $false }).Count
            $clusteredHostCount += $clusterHostCount
            $clusterTotal = Format-VcfUpgradePrecheckScanHostCoreCount -HostCount $clusterHostCount -CoreCount $cluster.physicalCores -Partial:($cluster.missingCoreCounts -gt 0)
            if ($cluster.missingCoreCounts -gt 0) { $clusterTotal += " · $($cluster.missingCoreCounts) host(s) missing core counts" }
            $label = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "Cluster Name: $($cluster.name) · $clusterTotal"
            $hosts = Format-VcfUpgradePrecheckHtmlScanHostTable -HostRow $cluster.hosts
            '<details class="scan-resource-group"><summary>' + $label + '</summary><div class="scan-resource-children">' + $hosts + '</div></details>'
        }
        if ($vcenter.standaloneHosts.Count) {
            $hosts = Format-VcfUpgradePrecheckHtmlScanHostTable -HostRow $vcenter.standaloneHosts
            $sections = @($sections) + ('<details class="scan-resource-group"><summary>Standalone hosts</summary><div class="scan-resource-children">' + $hosts + '</div></details>')
        }
        if (-not $sections) { $sections = '<p>No clusters or standalone hosts in this vCenter.</p>' }
        $vcenterHostCount = $vcenter.hosts ?? ($clusteredHostCount + @($vcenter.standaloneHosts).Where({ $null -ne $_ -and $_.included -ne $false }).Count)
        $subtotal = Format-VcfUpgradePrecheckScanHostCoreCount -HostCount $vcenterHostCount -CoreCount $vcenter.physicalCores -Partial:($vcenter.missingCoreCounts -gt 0)
        if ($vcenter.missingCoreCounts -gt 0) { $subtotal += " · $($vcenter.missingCoreCounts) host(s) missing core counts" }
        $label = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "vCenter FQDN: $($vcenter.name) · $subtotal"
        '<details class="scan-resource-group"><summary>' + $label + '</summary><div class="scan-resource-children">' + ($sections -join '') + '</div></details>'
    }
    $witnessHtml = ''
    if ($Inventory.witnessVms.Count) {
        $vmRows = foreach ($vm in ($Inventory.witnessVms | Sort-Object -Property name, vCenter)) {
            $assignment = if ($vm.assignment -eq 'unassigned') { 'Unassigned' } else { 'Assignment unverified' }
            $cells = foreach ($cell in @($vm.name, $vm.vCenter, $vm.deploymentMode, $assignment)) {
                '<td>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $cell) + '</td>'
            }
            '<tr>' + ($cells -join '') + '</tr>'
        }
        $witnessHtml = '<details class="scan-resource-group"><summary>Additional vSAN witness VMs</summary><div class="scan-resource-children"><table><thead><tr><th scope="col">VM</th><th scope="col">vCenter</th><th scope="col">Deployment mode</th><th scope="col">Assignment</th></tr></thead><tbody>' +
            ($vmRows -join '') + '</tbody></table></div></details>'
    }
    $coverage = ''
    if ($Inventory.unavailableVCenters) {
        $coverage = '<p>Inventory unavailable for ' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($Inventory.unavailableVCenters -join ', ')) + '.</p>'
    }
    if ($Inventory.witnessPartial -eq $true) { $coverage += '<p>vSAN witness discovery is incomplete.</p>' }
    return '<details class="scan-resources"><summary>Scanned Resource Details <span>' +
        (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $counts) + '</span></summary><div class="scan-resource-body">' +
        '<p>Core counts use CPU topology from ESX hosts, including nested hosts. The totals exclude HCX Mobility Agents. Offline hosts may show core counts from the last vCenter inventory update.</p>' +
        ($groups -join '') + $witnessHtml + $coverage + '</div></details>'
}
function Format-VcfUpgradePrecheckHtmlRunSummary {

    <#
        .SYNOPSIS
        Builds the run-level summary block with the environment name, metadata, and counts.

        .DESCRIPTION
        The counts portion is Format-VcfUpgradePrecheckHtmlSummaryTile's tile markup. The run-metadata table
        and report labels above it mirror buildReportRunSummary() in Tools/ui/export.js
        and use the shared stylesheet.

        .PARAMETER DomainTile
        Domain filter tiles shared by the heading and scope filters.

        .PARAMETER Evidence
        Optional verified results and verdict counts used by the saved report.

        .PARAMETER Report
        The report object from ConvertTo-VcfUpgradePrecheckReportJson.

        .OUTPUTS
        [String] the summary block markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Object[]]$DomainTile,
        [Parameter()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [PSObject]$Report
    )

    $totalExecutionTimeText = '&mdash;'
    if ($Report.startedAt -and $Report.completedAt) {
        $totalExecutionTimeMs = ([DateTimeOffset]::Parse("$($Report.completedAt)", [Globalization.CultureInfo]::InvariantCulture) - [DateTimeOffset]::Parse("$($Report.startedAt)", [Globalization.CultureInfo]::InvariantCulture)).TotalMilliseconds
        if ($totalExecutionTimeMs -ge 0) { $totalExecutionTimeText = Format-VcfUpgradePrecheckElapsedTime -Milliseconds $totalExecutionTimeMs }
    }
    $startedText = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value (Format-VcfUpgradePrecheckLocalTimestamp -Value $Report.startedAt)
    $completedText = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value (Format-VcfUpgradePrecheckLocalTimestamp -Value $Report.completedAt)
    $execution = $null
    if ($Report -is [System.Collections.IDictionary]) {
        $execution = $Report['execution']
    } elseif ($Report.PSObject.Properties['execution']) {
        $execution = $Report.execution
    }
    if ($null -eq $Evidence) {
        $Evidence = Get-VcfUpgradePrecheckReportEvidence -ForHtml -IncludeResults -Results @($Report.results)
    }
    $summary = $Evidence.Summary
    $incompleteEvidence = $Evidence.InvalidCount -gt 0 -or $Evidence.IncompleteDetails
    $scopeExclusion = if ($Report.PSObject.Properties['scope'] -and $Report.scope) { @($Report.scope.excludedAreas) } else { @() }
    if (-not $PSBoundParameters.ContainsKey('DomainTile')) { $DomainTile = @(Get-VcfUpgradePrecheckHtmlDomainTile -Results $Evidence.Results) }
    $preTilesHtml = (Format-VcfUpgradePrecheckHtmlTimingBreakdown -Results $Evidence.Results) +
        (Format-VcfUpgradePrecheckHtmlDomainScopeSummary -DomainTile $DomainTile) +
        (Format-VcfUpgradePrecheckHtmlReadinessSummary -Delta $Report.readinessDelta -Execution $execution -FleetHealth:($Report.scope.environmentType -eq 'VCF9.1') -IncompleteEvidence:$incompleteEvidence -Results $Evidence.Results -Summary $summary)
    $tilesHtml = Format-VcfUpgradePrecheckHtmlSummaryTile -Summary $summary -Results $Evidence.Results -ScopeExclusion $scopeExclusion -DomainTile $DomainTile

    $toolErrorCount = [Int]$summary.error
    $runStatusText = if ($toolErrorCount -gt 0) {
        "&#9888; Completed with $toolErrorCount check error$(if ($toolErrorCount -ne 1) { 's' })"
    } else {
        'Scan completed'
    }
    $incompleteExecution = $execution -and ($execution.status -in @('cancelled', 'failed', 'running') -or (Get-VcfUpgradePrecheckHtmlUnassessedCheckCount -Execution $execution) -gt 0)
    if ($execution.status -eq 'running') {
        $runStatusText = 'Scan in progress'
    } elseif ($execution.status -eq 'cancelled') {
        $runStatusText = 'Cancelled - selected checks may remain unassessed'
    } elseif ($Evidence.InvalidCount -gt 0) {
        $runStatusText = 'Incomplete - findings have missing or invalid check IDs or verdicts'
    } elseif ($Evidence.IncompleteDetails) {
        $runStatusText = 'Incomplete - some finding details could not be displayed'
    } elseif ($incompleteExecution) {
        $runStatusText = 'Incomplete - selected checks remain unassessed'
    } elseif ($execution.status -eq 'completed_with_errors' -and $Evidence.Results.Where({ $_.ProcessFailure -eq $true }, 'First').Count -gt 0) {
        $runStatusText = 'Completed after a process failure'
    }
    $runStatusColor = if ($toolErrorCount -gt 0 -or $incompleteExecution -or $incompleteEvidence) { 'var(--warning-text)' } else { 'inherit' }
    $operationsRowHtml = ''
    if ($Report.PSObject.Properties['operationsFqdn'] -and $Report.operationsFqdn) {
        $operationsText = [String]$Report.operationsFqdn
        if ($Report.PSObject.Properties['operationsVersion'] -and $Report.operationsVersion) { $operationsText += " ($($Report.operationsVersion))" }
        $operationsRowHtml = "<tr><th>VCF Operations</th><td>$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $operationsText)</td></tr>"
    }
    $managerLabel = 'SDDC Manager'
    $managerText = [String]$Report.sddcManagerFqdn
    $managerVersion = [String]$Report.vcfVersion
    if ($Report.PSObject.Properties['vcenterFqdn'] -and $Report.vcenterFqdn) {
        $managerLabel = 'vCenter'
        $managerText = [String]$Report.vcenterFqdn
        $managerVersion = if ($Report.PSObject.Properties['vcenterVersion']) { [String]$Report.vcenterVersion } else { '' }
    }
    if ($managerVersion) { $managerText += " ($managerVersion)" }
    $inventoryRowHtml = ''
    $coreRowHtml = ''
    $scanResourcesHtml = ''
    if ($Report.PSObject.Properties['scope'] -and $Report.scope -and $Report.scope.PSObject.Properties['inventory'] -and $Report.scope.inventory) {
        $inventory = $Report.scope.inventory
        $labels = [Ordered]@{ vCenters = 'vCenter(s)'; clusters = 'cluster(s)'; hosts = 'host(s)' }
        $counts = @(foreach ($key in $labels.Keys) {
            $value = $inventory.$key
            if (($value -is [Int] -or $value -is [Long]) -and $value -ge 0) { "$value $($labels[$key])" }
        })
        if ($counts.Count -gt 0) {
            $label = 'Scanned'
            if (($inventory.partial -is [Bool] -and $inventory.partial) -or $counts.Count -lt $labels.Count) { $label = 'Scanned (partial inventory)' }
            $inventoryRowHtml = "<tr><th>$label</th><td>$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($counts -join ', '))</td></tr>"
        }
        if (($inventory.physicalCores -is [Int] -or $inventory.physicalCores -is [Long]) -and $inventory.physicalCores -ge 0) {
            $cores = [String]$inventory.physicalCores
            if ($inventory.partial -eq $true -or $inventory.corePartial -eq $true -or $inventory.missingCoreCounts -gt 0) { $cores += ' (partial)' }
            $coreRowHtml = "<tr><th>Total Physical Cores</th><td>$cores</td></tr>"
        }
        if ($counts.Count -eq 0 -and $inventory.unavailableVCenters) {
            $servers = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($inventory.unavailableVCenters -join ', ')
            $inventoryRowHtml = "<tr><th>Scanned</th><td>Inventory unavailable for $servers.</td></tr>"
            $coreRowHtml = '<tr><th>Total Physical Cores</th><td>Unavailable</td></tr>'
        }
        $scanResourcesHtml = Format-VcfUpgradePrecheckHtmlScanResource -Inventory $inventory
    }
    if (-not $coreRowHtml -and $execution.status -notin @('running', 'cancelled', 'failed') -and
        $Report.checkIds -is [Array] -and $Report.checkIds -cnotcontains 'esx_host_connectivity') {
        $coreRowHtml = '<tr><th>Total Physical Cores</th><td>Unavailable. This run omitted ESX Host Connectivity. Select it and rerun to collect core counts.</td></tr>'
    }

    $environmentHtml = ''
    if ($Report.environmentName -is [String] -and -not [String]::IsNullOrWhiteSpace($Report.environmentName)) {
        $environmentHtml = '<p class="report-environment">Environment: ' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.environmentName) + '</p>'
    }

    return @"
<h1>VCF Upgrade PreCheck Report</h1>
$environmentHtml
<table class="run-meta"><tbody>
$operationsRowHtml
<tr><th>$managerLabel</th><td>$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $managerText)</td></tr>
<tr><th>VCF Upgrade PreCheck Version</th><td>$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.toolVersion)</td></tr>
<tr><th>Started</th><td>$startedText</td></tr>
<tr><th>Completed</th><td>$completedText</td></tr>
<tr><th>Total Execution Time</th><td>$totalExecutionTimeText</td></tr>
$inventoryRowHtml$coreRowHtml
<tr><th>Run Status</th><td style="color: $runStatusColor; font-weight: bold;">$runStatusText</td></tr>
</tbody></table>
<p class="report-run-id">Run ID: $(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.runId)</p>
$scanResourcesHtml
$preTilesHtml
$tilesHtml
"@
}
function Format-VcfUpgradePrecheckHtmlSearch {

    <#
        .SYNOPSIS
        Builds the search box that filters the report's results by check name.

        .DESCRIPTION
        Matches Tools/vcf-upgrade-precheck-ui.html's buildExportSearch() markup and classes exactly. The input is
        wired up by the embedded installReportSearch script (Get-VcfUpgradePrecheckReportFilterScript).

        .OUTPUTS
        [String] the search group markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    return '<div class="result-search-group export-search-group">' +
        '<input type="search" id="report-search" class="export-search-input" placeholder="Search check names" aria-label="Search check names" autocomplete="off">' +
        '<span id="report-search-count" class="export-search-count" aria-live="polite"></span></div>'
}
function ConvertTo-VcfUpgradePrecheckParsedExpiryDate {

    <#
        .SYNOPSIS
        Parses a vendor-API expiration-date string using the one set of rules every
        certificate/expiry check and the report's display normalizer must share.

        .DESCRIPTION
        Certificate and expiry checks (e.g. Test-VcfAriaOpsCertificateExpiration) and the
        report/UI's display-only normalizer (ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText,
        common.js's normalizeExpiryCellValue) each used to parse the same raw Expires string
        with their own DateTime.TryParse call and their own set of styles. When one parser
        succeeded and the other failed, a check could record DaysRemaining as 'Unknown' while
        the report still displayed a clean, normalized date for the same value - looking like a
        parsing bug rather than the two-parser mismatch it actually was. Centralizing the parse
        here means a check and the report can never disagree again: both call this.

        Tries, in order: the known vendor-API exact format (Java's Date.toString(), e.g. "Fri
        Feb 19 00:00:00 UTC 2027"), then a culture-invariant generic parse assuming UTC when no
        offset is present. Date.toString() renders the JVM's local timezone abbreviation
        (UTC, EDT, PST, CEST, ...), so the exact-format match strips whatever abbreviation is
        present rather than requiring the literal "UTC" - a JVM running outside UTC would
        otherwise fall through to the generic parse, which cannot resolve non-standard
        abbreviations like "EDT" either and returns $null.

        .PARAMETER Value
        The raw, unparsed expiration-date string from the vendor API.

        .OUTPUTS
        [DateTime] or $null if Value could not be parsed as a date.
    #>

    [CmdletBinding()]
    [OutputType([DateTime])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Value
    )

    if ([String]::IsNullOrWhiteSpace($Value)) {
        return $null
    }

    $javaDateToStringPattern = '^(?<dow>[A-Za-z]{3}) (?<mon>[A-Za-z]{3}) (?<day>\d{2}) (?<time>\d{2}:\d{2}:\d{2}) (?<tz>[A-Za-z]{2,5}(?:[+-]\d{2}:?\d{2})?) (?<year>\d{4})$'
    $exactFormats = @('ddd MMM dd HH:mm:ss \U\T\C yyyy')
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $parsedDate = [DateTime]::MinValue
    $javaDateMatch = [Regex]::Match($Value, $javaDateToStringPattern)
    if ($javaDateMatch.Success) {
        $normalizedValue = '{0} {1} {2} {3} UTC {4}' -f $javaDateMatch.Groups['dow'].Value, $javaDateMatch.Groups['mon'].Value, $javaDateMatch.Groups['day'].Value, $javaDateMatch.Groups['time'].Value, $javaDateMatch.Groups['year'].Value
        $parsed = [DateTime]::TryParseExact($normalizedValue, $exactFormats, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$parsedDate)
    } else {
        $parsed = [DateTime]::TryParse($Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$parsedDate)
    }
    if (-not $parsed) {
        return $null
    }
    return $parsedDate
}
function ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText {

    <#
        .SYNOPSIS
        Reformats an expiration-date column's display text to YYYY-MM-DD.

        .DESCRIPTION
        Check functions emit expiration dates in several different formats (full ISO 8601,
        raw vendor-API strings, culture-default .NET DateTime text, "Never", free-text day
        counts). This normalizes only the report/UI display text for columns whose name looks
        like an expiration date (matches "Expir...Date", e.g. ExpiryDate, ExpirationDate,
        "Expiry Date"), a "Next Rotation" column, or a "Last Backup Date" column; the
        underlying JSON result is untouched since this runs on the already-stringified table
        cell, not the check's Rows object. A value that isn't a parseable date (e.g. "Never",
        or a "Last Backup Date" cell with a trailing "more than 48 hours ago." suffix) is
        returned unchanged. Parsing is delegated to ConvertTo-VcfUpgradePrecheckParsedExpiryDate so this
        can never disagree with a check's own DaysRemaining calculation.

        .PARAMETER ColumnName
        The row's property name for this cell, before camelCase-to-space label formatting.

        .PARAMETER Value
        The cell's already-stringified display text.

        .OUTPUTS
        [String]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ColumnName,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Value
    )

    if ($ColumnName -notmatch 'Expir.*Date|Next Rotation|Last Backup Date' -or [String]::IsNullOrWhiteSpace($Value)) {
        return $Value
    }

    $parsedDate = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $Value
    if ($null -eq $parsedDate) {
        return $Value
    }
    return $parsedDate.ToString('yyyy-MM-dd')
}
function Move-VcfUpgradePrecheckVerdictColumnsLast {

    <#
        .SYNOPSIS
        Returns table columns with verdict fields after evidence fields.

        .PARAMETER Columns
        Property names or partner column specifications.

        .OUTPUTS
        [Object[]] Each column or specification in display order.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Columns)

    $ordinary = [System.Collections.Generic.List[Object]]::new()
    $statuses = [System.Collections.Generic.List[Object]]::new()
    $compatibility = [System.Collections.Generic.List[Object]]::new()
    $results = [System.Collections.Generic.List[Object]]::new()
    foreach ($column in $Columns) {
        $label = if ($column -is [String]) { $column } else { [String]$column.label }
        $name = $label -replace '\s+', ''
        if ($name -ieq 'Result') { $results.Add($column) }
        elseif ($name -ieq 'Compatibility') { $compatibility.Add($column) }
        elseif ($name -imatch 'Status$') { $statuses.Add($column) }
        else { $ordinary.Add($column) }
    }
    return @($ordinary.ToArray() + $statuses.ToArray() + $compatibility.ToArray() + $results.ToArray())
}
function Get-VcfUpgradePrecheckHtmlRowsTableColumn {

    <#
        .SYNOPSIS
        Selects visible columns from the first report row in display order.

        .PARAMETER Rows
        Structured table rows.

        .PARAMETER PreserveColumnOrder
        Keeps the source order for lookup tables.

        .OUTPUTS
        [String] Each visible column name.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $false)] [Switch]$PreserveColumnOrder
    )

    if ($Rows[0] -is [String]) {
        $columns = @('Value')
    } else {
        $columns = @($Rows[0].PSObject.Properties | Select-Object -ExpandProperty Name | Where-Object {
            $column = $_
            if ($column -match $Script:VcfUpgradePrecheckReportIdentityFieldPattern) { return $false }
            $Rows | Where-Object { $_ -isnot [String] -and $_.PSObject.Properties[$column] -and -not [String]::IsNullOrWhiteSpace([String]$_.PSObject.Properties[$column].Value) }
        })
    }
    if ('locking_context' -in $columns -and 'resource_type' -in $columns -and 'creation_time' -in $columns) {
        $columns = @($columns | Where-Object { $_ -ne 'modification_time' })
    }
    $adapterKind = $Rows[0].PSObject.Properties['AdapterKindKey']
    if (($adapterKind -and $adapterKind.Value -is [PSCustomObject] -and $adapterKind.Value.kind -eq 'details') -or 'ContainsSANStatus' -in $columns) {
        $columns = @($columns | Where-Object { $_ -ne 'Status' })
    }
    if (-not $PreserveColumnOrder) {
        $columns = @(Move-VcfUpgradePrecheckVerdictColumnsLast -Columns $columns)
    }
    return $columns
}
function ConvertTo-VcfUpgradePrecheckHtmlImageProfileRow {
    <#
        .SYNOPSIS
        Presents image inventory in five columns while retaining lifecycle evidence in details.
        .DESCRIPTION
        Returns other row schemas unchanged. Supports saved reports and vCenter-only inventory.
        .PARAMETER Row
        Report row with scalar inventory and lifecycle collections.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlImageProfileRow -Row $imageRow
        .NOTES
        Does not modify the source evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Row
    )

    if ($null -eq $Row -or -not $Row.PSObject.Properties['ImageProfileName'] -or -not $Row.PSObject.Properties['FirmwareAndDriversAddOn']) { return $Row }
    $fields = [ordered]@{
        ImageProfileName = 'Image profile'; Vendor = 'Profile vendor'; AcceptanceLevel = 'Acceptance level'
        AddOn = 'OEM add-on'; Components = 'Components'; FirmwareAndDriversAddOn = 'Firmware and drivers add-on'
        ComplianceImpact = 'Compliance impact'; NonCompliantHosts = 'Noncompliant hosts'
        IncompatibleHosts = 'Incompatible hosts'; UnavailableHosts = 'Unavailable hosts'
    }
    $groups = @(
        foreach ($field in $fields.Keys) {
            $items = @($Row.$field | Where-Object { $null -ne $_ -and -not [String]::IsNullOrWhiteSpace([String]$_) })
            if ($items.Count -eq 0) { $items = @('N/A') }
            [PSCustomObject]@{ label = $fields[$field]; items = $items }
        }
    )
    return [PSCustomObject]@{
        Cluster = $Row.Cluster
        Hosts = [Regex]::Replace([String]$Row.Hostname, '^All (\d+) hosts? in the cluster have the identical image$', '$1 hosts (identical image)')
        'Installed Image' = $Row.Image
        'Image Compliance' = $Row.ComplianceStatus
        Details = [PSCustomObject]@{ kind = 'details'; open = $false; summary = 'Profile, add-ons and affected hosts'; groups = $groups }
    }
}
function ConvertTo-VcfUpgradePrecheckHtmlComponentClockRow {
    <#
        .SYNOPSIS
        Presents clock comparisons in five columns with expandable timing evidence.
        .DESCRIPTION
        Preserves the original evidence and supports saved reports with the clock row schema.
        .PARAMETER Row
        Manager-to-component clock comparison.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlComponentClockRow -Row $clockRow
        .NOTES
        Mirrors the browser report without changing JSON or CSV evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Row
    )

    if ($null -eq $Row -or -not $Row.PSObject.Properties['SignedOffsetSeconds'] -or -not $Row.PSObject.Properties['Boundary']) { return $Row }
    $visible = @('Component', 'Type', 'SignedOffsetSeconds', 'Detail', 'Status')
    $groups = @(
        foreach ($property in $Row.PSObject.Properties) {
            if ($property.Name -notin $visible -and -not [String]::IsNullOrWhiteSpace([String]$property.Value)) {
                [PSCustomObject]@{ label = $property.Name; items = @([String]$property.Value) }
            }
        }
    )
    return [PSCustomObject]@{
        Component = [PSCustomObject]@{ kind = 'details'; open = $false; summary = $Row.Component; groups = $groups }
        Type = $Row.Type; 'Offset (s)' = $Row.SignedOffsetSeconds; Finding = $Row.Detail; Status = $Row.Status
    }
}
function ConvertTo-VcfUpgradePrecheckHtmlNsxCertificateRow {

    <#
        .SYNOPSIS
        Presents the NSX certificate expiry and IssuedTo results in separate columns with expandable evidence.
        .DESCRIPTION
        Sorts unknown expiry first, then remaining days and certificate name, preserving source rows.
        .PARAMETER Rows
        HTTPS and optional CBM_CORFU certificate rows from an NSX certificate check.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlNsxCertificateRow -Rows $result.Rows
        .NOTES
        Mirrors the browser report and its standalone HTML export.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $columns = @('EntityName', 'EntityType', 'ExpiryDate', 'DaysRemaining', 'IssuedTo', 'ExpiryResult', 'ContainsNamesStatus', 'Status')
    $includePurposes = @($Rows | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['AuthenticationPurposesStatus'] }).Count -gt 0
    if ($includePurposes) { $columns += 'AuthenticationPurposesStatus' }
    $sortedRows = @($Rows | Sort-Object -Property @(
        @{ Expression = {
            $days = 0.0
            if ([Double]::TryParse([String]$_.DaysRemaining, [Ref]$days) -and -not [Double]::IsNaN($days) -and -not [Double]::IsInfinity($days)) { $days }
            else { [Double]::NegativeInfinity }
        } }, 'EntityName'
    ))
    foreach ($row in $sortedRows) {
        $groups = @(
            foreach ($property in $row.PSObject.Properties) {
                if ($property.Name -notin $columns -and -not [String]::IsNullOrWhiteSpace([String]$property.Value)) {
                    [PSCustomObject]@{ label = $property.Name; items = @([String]$property.Value) }
                }
            }
        )
        $entityName = $row.EntityName
        if ($groups.Count -gt 0) {
            $entityName = [PSCustomObject]@{ kind = 'details'; open = $false; summary = $row.EntityName; groups = $groups }
        }
        $projected = [Ordered]@{ EntityName = $entityName; EntityType = $row.EntityType; ExpiryDate = $row.ExpiryDate; DaysRemaining = $row.DaysRemaining; IssuedTo = $row.IssuedTo; ExpiryResult = $row.ExpiryResult; ContainsNamesStatus = $row.ContainsNamesStatus }
        if ($includePurposes) { $projected.AuthenticationPurposesStatus = $row.AuthenticationPurposesStatus }
        $projected.Status = $row.Status
        [PSCustomObject]$projected
    }
}
function ConvertTo-VcfUpgradePrecheckHtmlNetworksCertificateRow {

    <#
        .SYNOPSIS
        Presents Networks certificate findings in one row per node and role.
        .DESCRIPTION
        Shows the most urgent expiry and combined name and SAN verdicts alongside findings and additional certificate evidence.
        .PARAMETER Rows
        Certificate evidence from a Networks result, including saved platform-only reports.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlNetworksCertificateRow -Rows $result.Rows
        .NOTES
        Mirrors the browser report and its HTML export.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $nodes = [Ordered]@{}
    $severity = @('Error', 'Fail', 'Warning', 'Pass', 'Skipped')
    $roleLabels = @{ PLATFORM_VM = 'Platform'; PROXY_VM = 'Collector' }
    foreach ($row in $Rows) {
        if (-not $row) { continue }
        $name = ([String]($row.Node ? $row.Node : ($row.EntityName ? $row.EntityName : 'Unknown'))).Trim().TrimEnd('.')
        $role = if ($row.Role) { ([String]$row.Role).ToUpperInvariant() } else { 'PLATFORM_VM' }
        $key = "$role|$name"
        if (-not $nodes.Contains($key)) {
            $nodes[$key] = [PSCustomObject]@{ Name = $name; Role = $role; Rows = [System.Collections.Generic.List[Object]]::new() }
        }
        $nodes[$key].Rows.Add($row)
    }
    foreach ($node in $nodes.Values) {
        $entries = @($node.Rows | Sort-Object -Stable -Property @(
            @{ Expression = {
                $rank = [Array]::IndexOf($severity, $_.ExpiryStatus)
                if ($rank -eq -1) { $severity.Count } else { $rank }
            } },
            @{ Expression = {
                $days = 0.0
                if ([Double]::TryParse([String]$_.DaysRemaining, [Ref]$days) -and [Double]::IsFinite($days)) { $days }
                else { [Double]::PositiveInfinity }
            } }
        ))
        $sanStatuses = @(foreach ($row in $entries) {
            $row.ContainsSANStatus
            $row.'Fleet SAN'
            $row.ContainsNamesStatus
            $row.'Platform certificate names'
        })
        $statuses = @(foreach ($row in $entries) { if ($row.Status) { $row.Status } else { $row.OverallStatus } })
        $findings = @(foreach ($row in $entries) {
            if ($row.HttpsDetail) { $row.HttpsDetail }
            if (($row.Status ? $row.Status : $row.OverallStatus) -ne 'Pass') {
                if ($row.Detail) { $row.Detail }
                if ($row.NameDetail) { $row.NameDetail }
            }
        })
        $evidence = @(foreach ($row in $entries) {
            $issuedTo = if ($row.IssuedTo) { $row.IssuedTo } else { '—' }
            $date = if ($row.ExpiryDate) { ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText -ColumnName 'Expiry date' -Value ([String]$row.ExpiryDate) } else { '—' }
            $days = $row.DaysRemaining ?? '—'
            $expiry = if ($row.ExpiryStatus -in $severity) { $row.ExpiryStatus } else { 'Not assessed' }
            [PSCustomObject]@{
                IssuedTo = $issuedTo; Date = $date; Days = $days; Status = $expiry
                Description = "$issuedTo · Expiry date $date · Days remaining $days · $expiry"
            }
        })
        $primary = $evidence[0]
        $other = @($evidence.Description | Where-Object { $_ -cne $primary.Description } | Select-Object -Unique)
        $groups = @(
            if ($findings.Count -gt 0) { [PSCustomObject]@{ Label = 'Findings'; Items = @($findings | Select-Object -Unique) } }
            if ($other.Count -gt 0) { [PSCustomObject]@{ Label = 'Additional certificate evidence'; Items = $other } }
        )
        $roleLabel = $roleLabels[$node.Role] ?? $node.Role
        $label = "$($node.Name)`n($roleLabel)"
        [PSCustomObject]@{
            Node = if ($groups.Count -gt 0) { [PSCustomObject]@{ Kind = 'details'; Inline = $true; Summary = $label; Groups = $groups } } else { $label }
            'Issued to' = $primary.IssuedTo
            'Expiry date' = $primary.Date
            'Days remaining' = $primary.Days
            'Expiry status' = $primary.Status
            ContainsSANStatus = ($severity | Where-Object { $_ -in $sanStatuses } | Select-Object -First 1) ?? 'Not assessed'
            Status = ($severity | Where-Object { $_ -in $statuses } | Select-Object -First 1) ?? 'Not assessed'
        }
    }
}
function Get-VcfUpgradePrecheckOrdinalSortedText {

    <#
        .SYNOPSIS
        Sorts text ordinally on its lowercase form, breaking ties on the original text.

        .DESCRIPTION
        Sort-Object compares with the current culture, so the same alert names can order
        differently on two machines. This comparison depends only on the characters, which keeps
        report ordering identical everywhere and identical to Tools/ui/common.js.

        .PARAMETER Text
        Strings to sort. $null or empty returns an empty array.

        .OUTPUTS
        [String[]] the sorted strings.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyCollection()] [String[]]$Text = @()
    )

    $list = [System.Collections.Generic.List[String]]::new()
    foreach ($item in @($Text)) { if ($null -ne $item) { $list.Add($item) } }
    $list.Sort([System.Comparison[String]]{
        param ($left, $right)
        $order = [String]::CompareOrdinal($left.ToLowerInvariant(), $right.ToLowerInvariant())
        if ($order -ne 0) { $order } else { [String]::CompareOrdinal($left, $right) }
    })
    return $list.ToArray()
}
function ConvertTo-VcfUpgradePrecheckHtmlAlertGroupRow {

    <#
        .SYNOPSIS
        Collapses an alert list into one expandable row per alert definition.

        .DESCRIPTION
        Each unique AlertDefinition becomes one row whose
        summary carries a badge per criticality (CRITICAL/IMMEDIATE) with its alert count. The body
        lists one line per resource and criticality with its hit count and the first and last
        valid StartTime. Alerts that need verification retain their ID and action in a separate table.
        Definitions, resources and criticalities sort ordinally on their lowercase text.
        A blank definition, resource or start time shows as "N/A" and a blank criticality as
        "UNKNOWN". An empty list is returned unchanged.

        .PARAMETER Rows
        Alert rows with AlertDefinition, Resource, Criticality and StartTime properties. VCF
        Operations rows with Alert and 'Started (UTC)' properties are accepted and keep the Alert
        column name.

        .OUTPUTS
        [Object[]] the grouped display rows, or the original rows when grouping does not apply.

        .NOTES
        Mirrors Tools/ui/common.js's VcfUpgradePrecheckUI.groupAlertRows().
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) {
        return $Rows
    }

    $opsRows = $null -eq $Rows[0].PSObject.Properties['AlertDefinition'] -and $null -ne $Rows[0].PSObject.Properties['Alert']
    $nameKey = if ($opsRows) { 'Alert' } else { 'AlertDefinition' }
    $startKey = if ($opsRows) { 'Started (UTC)' } else { 'StartTime' }
    $badgeTones = @{ 'CRITICAL' = 'fail'; 'IMMEDIATE' = 'warning' }
    $alertColumns = @('Resource', 'Criticality', 'Hits', 'First seen', 'Last seen')
    $dateFormats = [String[]]@('yyyy-MM-dd', "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'")
    $textOf = { param ($Value, $Fallback) $trimmed = ([String]$Value).Trim(); if ($trimmed -eq '') { $Fallback } else { $trimmed } }
    $definitions = [System.Collections.Generic.Dictionary[String, Object]]::new([System.StringComparer]::Ordinal)
    foreach ($row in $Rows) {
        $name = & $textOf $row.$nameKey 'N/A'
        $level = (& $textOf $row.Criticality 'UNKNOWN').ToUpperInvariant()
        $resource = & $textOf $row.Resource 'N/A'
        $start = & $textOf $row.$startKey ''
        if (-not $definitions.ContainsKey($name)) {
            $definitions[$name] = [PSCustomObject]@{
                Levels  = [System.Collections.Generic.Dictionary[String, Int32]]::new([System.StringComparer]::Ordinal)
                Entries = [System.Collections.Generic.Dictionary[String, Object]]::new([System.StringComparer]::Ordinal)
                Verification = [System.Collections.Generic.List[Object]]::new()
            }
        }
        $definition = $definitions[$name]
        if ($row.Action) { $definition.Verification.Add(@($resource, $level, $start, [String]$row.'Alert ID', [String]$row.Action)) }
        $definition.Levels[$level] = $(if ($definition.Levels.ContainsKey($level)) { $definition.Levels[$level] } else { 0 }) + 1
        $key = "$resource`0$level"
        if (-not $definition.Entries.ContainsKey($key)) {
            $definition.Entries[$key] = [PSCustomObject]@{ Resource = $resource; Level = $level; Hits = 0; First = $null; Last = $null; FirstTime = [DateTime]::MaxValue; LastTime = [DateTime]::MinValue }
        }
        $entry = $definition.Entries[$key]
        $entry.Hits++
        $instant = [DateTime]::MinValue
        if (-not [DateTime]::TryParseExact($start.Replace(' ', 'T'), $dateFormats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$instant)) { continue }
        if ($null -eq $entry.First -or $instant -lt $entry.FirstTime -or
                ($instant -eq $entry.FirstTime -and [String]::CompareOrdinal($start, $entry.First) -lt 0)) {
            $entry.First = $start; $entry.FirstTime = $instant
        }
        if ($null -eq $entry.Last -or $instant -gt $entry.LastTime -or
                ($instant -eq $entry.LastTime -and [String]::CompareOrdinal($start, $entry.Last) -gt 0)) {
            $entry.Last = $start; $entry.LastTime = $instant
        }
    }

    foreach ($name in (Get-VcfUpgradePrecheckOrdinalSortedText -Text @($definitions.Keys))) {
        $definition = $definitions[$name]
        $badges = @(foreach ($level in (Get-VcfUpgradePrecheckOrdinalSortedText -Text @($definition.Levels.Keys))) {
            $tone = if ($badgeTones.ContainsKey($level)) { $badgeTones[$level] } else { 'skipped' }
            [PSCustomObject]@{ label = $level; count = $definition.Levels[$level]; tone = $tone }
        })
        $tableRows = @(foreach ($key in (Get-VcfUpgradePrecheckOrdinalSortedText -Text @($definition.Entries.Keys))) {
            $entry = $definition.Entries[$key]
            $first = if ($entry.First) { $entry.First } else { 'N/A' }
            $last = if ($entry.Last) { $entry.Last } else { 'N/A' }
            , @($entry.Resource, $entry.Level, [String]$entry.Hits, $first, $last)
        })
        $groups = @([PSCustomObject]@{ label = 'Affected resources'; columns = $alertColumns; rows = $tableRows })
        if ($definition.Verification.Count -gt 0) {
            $groups += [PSCustomObject]@{
                label = 'Alerts to verify'; columns = @('Resource', 'Criticality', 'Started (UTC)', 'Alert ID', 'Action')
                rows = $definition.Verification.ToArray()
            }
        }
        $cell = [PSCustomObject]@{ kind = 'details'; open = $false; summary = $name; badges = $badges; groups = $groups }
        [PSCustomObject]@{ $nameKey = $cell }
    }
}
function ConvertTo-VcfUpgradePrecheckHtmlAdapterGroupRow {

    <#
        .SYNOPSIS
        Groups adapter instance rows under their adapter kind.

        .DESCRIPTION
        Each unique AdapterKindKey becomes one expandable row whose body lists the member adapters
        (Name, ResourceCount, Receiving, NotReceiving, Unknown, Status) and whose Status column
        carries the worst member status (Fail, Error, Warning, Pass, Skipped), so the status
        filter chips still apply to the groups. Groups containing a non-Pass member start open.
        Kinds and members sort ordinally on their lowercase text. Rows are returned unchanged
        when no row carries an adapter kind.

        .PARAMETER Rows
        Adapter rows with AdapterKindKey, Name and Status properties.

        .OUTPUTS
        [Object[]] the grouped display rows, or the original rows when grouping does not apply.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlAdapterGroupRow -Rows $adapterRows

        .NOTES
        Mirrors Tools/ui/common.js's VcfUpgradePrecheckUI.groupAdapterRows().
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $Rows = @($Rows | Where-Object { $null -ne $_ })
    $statusOrder = @('fail', 'error', 'warning', 'pass', 'skipped')
    $badgeTones = @{ 'fail' = 'fail'; 'error' = 'fail'; 'warning' = 'warning'; 'pass' = 'pass' }
    $memberColumns = @('Name', 'ResourceCount', 'Receiving', 'NotReceiving', 'Unknown', 'Status')
    $textOf = { param ($Value, $Fallback) $trimmed = ([String]$Value).Trim(); if ($trimmed -eq '') { $Fallback } else { $trimmed } }
    $rankOf = { param ($Status) $index = $statusOrder.IndexOf($Status.ToLowerInvariant()); if ($index -eq -1) { $statusOrder.Count } else { $index } }
    if (-not ($Rows | Where-Object { (& $textOf $_.AdapterKindKey '') -ne '' })) {
        return $Rows
    }

    $kinds = [System.Collections.Generic.Dictionary[String, Object]]::new([System.StringComparer]::Ordinal)
    foreach ($row in $Rows) {
        $kind = & $textOf $row.AdapterKindKey 'N/A'
        if (-not $kinds.ContainsKey($kind)) { $kinds[$kind] = [System.Collections.Generic.List[Object]]::new() }
        $kinds[$kind].Add($row)
    }
    $passRank = & $rankOf 'pass'
    foreach ($kind in (Get-VcfUpgradePrecheckOrdinalSortedText -Text @($kinds.Keys))) {
        $membersByName = [System.Collections.Generic.Dictionary[String, Object]]::new([System.StringComparer]::Ordinal)
        foreach ($member in $kinds[$kind]) {
            $name = & $textOf $member.Name 'N/A'
            if (-not $membersByName.ContainsKey($name)) { $membersByName[$name] = [System.Collections.Generic.List[Object]]::new() }
            $membersByName[$name].Add($member)
        }
        $sortedNames = @(Get-VcfUpgradePrecheckOrdinalSortedText -Text @($membersByName.Keys))
        $members = @(foreach ($name in $sortedNames) { $membersByName[$name] })
        $counts = [System.Collections.Generic.Dictionary[String, Int32]]::new([System.StringComparer]::Ordinal)
        $worst = ''
        foreach ($member in $members) {
            $status = & $textOf $member.Status 'Unknown'
            $counts[$status] = $(if ($counts.ContainsKey($status)) { $counts[$status] } else { 0 }) + 1
            if ($worst -eq '' -or (& $rankOf $status) -lt (& $rankOf $worst)) { $worst = $status }
        }
        $badges = @(foreach ($status in @($counts.Keys | Sort-Object -Property @{ Expression = { & $rankOf $_ } }, @{ Expression = { $_.ToLowerInvariant() } }, @{ Expression = { $_ } })) {
            $tone = if ($badgeTones.ContainsKey($status.ToLowerInvariant())) { $badgeTones[$status.ToLowerInvariant()] } else { 'skipped' }
            [PSCustomObject]@{ label = $status; count = $counts[$status]; tone = $tone }
        })
        $tableRows = @(foreach ($member in $members) {
            , @(foreach ($column in $memberColumns) { & $textOf $member.$column 'N/A' })
        })
        $group = [PSCustomObject]@{ label = 'Adapter instances'; columns = $memberColumns; rows = $tableRows }
        $cell = [PSCustomObject]@{ kind = 'details'; open = ((& $rankOf $worst) -lt $passRank); summary = $kind; badges = $badges; groups = @($group) }
        [PSCustomObject]@{ AdapterKindKey = $cell; Status = $worst }
    }
}
function Get-VcfUpgradePrecheckHtmlColumnLabel {
    <#
        .SYNOPSIS
        Returns a readable table header or responsive field label.
        .OUTPUTS
        [String] the display label.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Column
    )

    $labels = @{
        DeviceType = 'Device type'
        InstalledFirmware = 'Installed firmware'
        CommonFirmwareState = 'Shared firmware status'
        RecommendedCertifiedOnBoth = 'Certified on both releases'
        CurrentlyUsedByvSAN = 'Used by vSAN'
        VsanMode = 'vSAN architecture'
        LatestCompatibleRelease = 'Latest ESX match'
        TargetRelease = 'Target release'
        ManifestVcfRelease = 'VCF release'
        ManifestSddcManagerVersion = 'SDDC version'
        ManifestSequence = 'Sequence'
        ManifestPublishedUtc = 'Published (UTC)'
        ManifestAgeDays = 'Age (days)'
        NodeHealth = 'Node health'
        ServiceHealth = 'Service health'
        UnhealthyServices = 'Unhealthy services'
        ServiceEvidenceComplete = 'Service evidence complete'
        ContainsSANStatus = 'Name / SAN status'
        MinimumDirectUpgradeVersion = 'Minimum source version'
        ReadyforUpgrade = 'Upgrade ready'
        InstalledVersion = 'Installed version'
        SupervisorName = 'Supervisor name'
        DestinationVersion = 'Target version'
        FailureReason = 'Failure reason'
        ExpectedBomVersion = 'Expected BOM'
        MigrationTargetComponent = 'Migration target'
        MigrationTargetVersion = 'Migration version'
        ContainsNamesStatus = 'Name status'
        'Last Password Change' = 'Password changed'
        'Shared Allocation Capacity' = 'Shared capacity'
        'Allocation Utilization (%)' = 'Allocation used (%)'
    }
    if ($labels.ContainsKey($Column)) { return $labels[$Column] }
    return $Column
}
function Add-VcfUpgradePrecheckHtmlRowsTableCell {

    <#
        .SYNOPSIS
        Appends a structured result row's cells to the report markup.

        .DESCRIPTION
        Applies report labels, status styles, and value formatting to each cell in column order.

        .PARAMETER Columns
        The source property names in display order.

        .PARAMETER Hcl
        Applies HCL status formatting.

        .PARAMETER Row
        The structured result row or a string in the Value column.

        .PARAMETER Table
        The builder containing the report table markup.

        .PARAMETER VCenterRowSpan
        The number of rows covered by the vCenter heading. Zero omits the heading for a continuing group.
        The default keeps the vCenter cell in every row.

        .EXAMPLE
        $table = [System.Text.StringBuilder]::new()
        Add-VcfUpgradePrecheckHtmlRowsTableCell -Columns 'Status' -Row ([PSCustomObject]@{ Status = 'Pass' }) -Table $table

        .NOTES
        Used by Format-VcfUpgradePrecheckHtmlRowsTable.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Columns,
        [Parameter(Mandatory = $false)] [Switch]$Hcl,
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [Object]$Row,
        [Parameter(Mandatory = $true)] [System.Text.StringBuilder]$Table,
        [Parameter(Mandatory = $false)] [Int]$VCenterRowSpan = -1
    )

    foreach ($column in $Columns) {
        if ($VCenterRowSpan -ge 0 -and $column -eq 'vCenter') {
            if ($VCenterRowSpan -gt 0) {
                $name = if ([String]::IsNullOrWhiteSpace($Row.vCenter)) { 'N/A' } else { $Row.vCenter }
                $null = $Table.Append('<th scope="rowgroup" rowspan="').Append($VCenterRowSpan).Append('" data-label="vCenter">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $name)).Append('</th>')
            }
            continue
        }
        $cellValue = $null
        if ($row -is [String]) {
            if ($column -eq 'Value') { $cellValue = $row }
        } elseif ($row.PSObject.Properties[$column]) {
            $cellValue = $row.PSObject.Properties[$column].Value
        }
        $isDetailsCell = $cellValue -is [PSCustomObject] -and $cellValue.Kind -eq 'details'
        $dataLabel = ' data-label="' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value (Get-VcfUpgradePrecheckHtmlColumnLabel -Column $column)) + '"'
        if ($isDetailsCell) {
            $null = $Table.Append('<td').Append($dataLabel).Append('>').Append((Format-VcfUpgradePrecheckHtmlDetailsCell -Cell $cellValue)).Append('</td>')
            continue
        }
        $isMultiValueCell = $cellValue -is [System.Collections.IEnumerable] -and $cellValue -isnot [String]
        $cellItems = @(if ($isMultiValueCell) { $cellValue })
        if ($cellItems.Count -gt 1) {
            $listItems = foreach ($item in $cellItems) {
                '<li>' + (ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value (ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText -ColumnName $column -Value ([String]$item))) + '</li>'
            }
            $listClassNames = @(Get-VcfUpgradePrecheckHtmlRowCellClass -Column $column -Value '')
            $listClassAttribute = if ($listClassNames.Count -gt 0) { " class=`"$($listClassNames -join ' ')`"" } else { '' }
            $null = $Table.Append('<td').Append($dataLabel).Append($listClassAttribute).Append('><ul class="cell-list">').Append(($listItems -join '')).Append('</ul></td>')
            continue
        }
        $cellText = if ($isMultiValueCell) { [String]$cellItems[0] } else { [String]$cellValue }
        $cellText = ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText -ColumnName $column -Value $cellText
        if ([String]::IsNullOrWhiteSpace($cellText)) { $cellText = 'N/A' }
        $classNames = @(Get-VcfUpgradePrecheckHtmlRowCellClass -Column $column -Value $cellText)
        $classAttribute = if ($classNames.Count -gt 0) { " class=`"$($classNames -join ' ')`"" } else { '' }
        if ($hcl -and $column -eq 'Status') { $cellText = ($cellText -creplace '([a-z])([A-Z])', '$1 $2').ToLowerInvariant(); $cellText = $cellText.Substring(0, 1).ToUpperInvariant() + $cellText.Substring(1); $cellText = $cellText -creplace '^Vsan ', 'vSAN ' }
        $errorList = if ($column -eq 'Error') { Format-VcfUpgradePrecheckHtmlErrorCell -Value $cellText } else { '' }
        $cellHtml = if ($errorList) { $errorList } else { ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $cellText }
        if ($column -in 'Detail', 'Action' -and $cellText -notmatch 'https://knowledge\.broadcom\.com') {
            $cellHtml = $cellHtml -creplace '(?<!\[)\bKB (454682|327195|314657)\b', '<a href="https://knowledge.broadcom.com/external/article/$1" target="_blank" rel="noopener noreferrer">KB $1</a>'
        }
        $null = $Table.Append('<td').Append($dataLabel).Append($classAttribute).Append('>').Append($cellHtml).Append('</td>')
    }
}
function Format-VcfUpgradePrecheckHtmlRowsTable {

    <#
        .SYNOPSIS
        Renders a check result's structured Rows as an HTML table with the "rows-table" class.

        .DESCRIPTION
        Column headers are derived from the first row's properties, excluding internal VM, cluster, and host IDs.
        Status, compatibility, and result columns move to the right. Every
        subsequent row reads that same fixed list of property names (a row
        missing one of those properties renders an empty cell; an extra property on a later row
        not present on the first is ignored) rather than shifting columns per row. This is a
        deliberate, documented behavior: a check's own Rows are expected to share one schema.

        Any cell whose trimmed value case-insensitively matches a known status word
        (Pass/Fail/Warning/Error/Skipped/GREEN/YELLOW/RED) gets the matching status CSS class,
        scoped by the "rows-table" class to the same --pass/--warning/--fail/--error/--skipped
        variables the browser report's rows tables use. A "Compatibility" column's Compatible/
        Deprecated/Unsupported values get the same treatment, but only in that column, since
        "Unsupported" etc. aren't safe to color-code globally the way Pass/Fail are.

        A cell value that is a collection with more than one item (e.g. a check reporting several
        vLCM components for one cluster) renders as a bulleted list instead of being flattened to a
        single delimited string - a run-on "A; B; C" cell is hard to scan once a cluster has more
        than one or two entries. A single-item collection renders as plain text, matching every other
        cell.

        A column present on $Rows[0] but blank (null/empty/whitespace) on every row is dropped
        entirely, rather than rendering as an empty column - e.g. a "Message" property some checks
        only populate for unhealthy rows and leave $null everywhere else.

        A cell that is blank (null/empty/whitespace) on a row where the column is otherwise kept
        renders as "N/A" rather than an empty <td>, so a reviewer can distinguish "queried and
        found nothing" from a rendering gap.

        When $Rows has both a Severity and a Count column, rows are reordered by severity
        (ERROR, CRITICAL, HIGH, MEDIUM, LOW, WARNING, INFO, then anything else), then by
        descending Count, then by Summary alphabetically - matching
        Tools/ui/common.js's VcfUpgradePrecheckUI.sortRowsBySeverityCount().

        .PARAMETER Rows
        Array of PSCustomObject "table rows". $null or empty returns an empty string (no <table>
        emitted at all).

        .PARAMETER LicenseUtilization
        Uses desktop column widths, numeric alignment, and a shared heading for each vCenter's metrics.

        .PARAMETER PreserveColumnOrder
        Keeps the source order for the Status Reference legend.

        .PARAMETER ChipColumn
        Name of a status column (Pass/Warning/Fail/Error/Skipped). Each row is tagged with a
        data-chip attribute from that column so a Summary bar's chips can hide it.

        .PARAMETER ChipValueColumn
        Name of a severity column (CRITICAL/HIGH/MEDIUM/LOW/other). Each row is tagged with a
        data-chip attribute from the lowercased value, matching ConvertTo-VcfUpgradePrecheckHtmlSeverityChipKey.

        .OUTPUTS
        [String] the <table>...</table> markup, or an empty string when Rows is empty/absent.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false, Position = 2)] [String]$ChipColumn = '',
        [Parameter(Mandatory = $false, Position = 3)] [String]$ChipValueColumn = '',
        [Parameter(Mandatory = $false)] [Switch]$LicenseUtilization,
        [Parameter(Mandatory = $false, Position = 1)] [Switch]$PreserveColumnOrder,
        [Parameter(Mandatory = $false, Position = 0)] [AllowNull()] [Object[]]$Rows = @()
    )

    if (-not $Rows -or $Rows.Count -eq 0) {
        return ''
    }

    $Rows = @($Rows | ForEach-Object { ConvertTo-VcfUpgradePrecheckHtmlImageProfileRow -Row $_ } |
        ForEach-Object { ConvertTo-VcfUpgradePrecheckHtmlComponentClockRow -Row $_ } |
        ForEach-Object { ConvertTo-VcfUpgradePrecheckHtmlLookupTrustRow -Row $_ } |
        ForEach-Object { ConvertTo-VcfUpgradePrecheckHtmlAutomationHealthRow -Row $_ })
    $columns = @(Get-VcfUpgradePrecheckHtmlRowsTableColumn -Rows $Rows -PreserveColumnOrder:$PreserveColumnOrder.IsPresent)
    $noTransformColumns = @('UsedPercent', 'vCenter')
    $hcl = 'LatestCompatibleRelease' -in $columns -or 'CurrentlyUsedByvSAN' -in $columns -or ('DeviceType' -in $columns -and
        ('Device count' -in $columns -or ($Rows[0].PSObject.Properties['Details'] -and $Rows[0].Details.PSObject.Properties['Preview'])))

    $severityOrder = @{ 'ERROR' = 0; 'CRITICAL' = 1; 'HIGH' = 2; 'MEDIUM' = 3; 'LOW' = 4; 'WARNING' = 5; 'INFO' = 6 }
    if ('Severity' -in $columns -and 'Count' -in $columns) {
        $Rows = @($Rows | Sort-Object -Property @(
            @{ Expression = { $rank = $severityOrder[([String]$_.Severity).Trim().ToUpperInvariant()]; if ($null -eq $rank) { 99 } else { $rank } } },
            @{ Expression = {
                    $count = 0L
                    $null = [Int64]::TryParse([String]$_.Count, [Ref]$count)
                    $count
                }; Descending = $true },
            @{ Expression = { [String]$_.Summary } }
        ))
    }

    $sb = [System.Text.StringBuilder]::new()
    $tableClass = if ($columns.Count -gt 8) { 'rows-table rows-table-wide' } else { 'rows-table' }
    if ('Vendor / model' -in $columns) { $tableClass = "$tableClass io-compatibility" }
    if ($hcl) { $tableClass = "$tableClass hcl-components" }
    if ($LicenseUtilization) { $tableClass = "$tableClass license-utilization-table" }
    $groupVCenter = $LicenseUtilization -and 'vCenter' -in $columns
    $groupSizes = @{}
    if ($groupVCenter) {
        foreach ($row in $Rows) { $groupSizes[[String]$row.vCenter]++ }
    }
    $null = $sb.Append('<table class="').Append($tableClass).Append('">')
    if ($groupVCenter) { $null = $sb.Append('<thead>') }
    $null = $sb.Append('<tr>')
    foreach ($column in $columns) {
        $label = if ($column -in $noTransformColumns) { $column } else { ($column -creplace '([a-z])([A-Z])', '$1 $2') -creplace ' Mi B$', ' in MiB' }
        $displayLabel = Get-VcfUpgradePrecheckHtmlColumnLabel -Column $column
        if ($displayLabel -ne $column) { $label = $displayLabel }
        if ($label -eq 'Capacity GB') { $label = 'Capacity (GB)' }
        if ($label -eq 'Host Name') { $label = 'Hostname/IP' }
        $thTag = if ($column -eq 'Error') { '<th class="col-error">' } elseif ($hcl -and $column -eq 'Details') { '<th class="col-details">' } else { '<th>' }
        $null = $sb.Append($thTag).Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</th>')
    }
    $null = $sb.Append('</tr>')
    if ($groupVCenter) { $null = $sb.Append('</thead>') }

    $remainingInGroup = 0
    foreach ($row in $Rows) {
        $chipAttr = ''
        if ($ChipColumn -and $row.PSObject.Properties[$ChipColumn]) {
            $chipKey = ConvertTo-VcfUpgradePrecheckHtmlChipKey -Status ([String]$row.PSObject.Properties[$ChipColumn].Value)
            if ($chipKey) { $chipAttr = " data-chip=`"$chipKey`"" }
        } elseif ($ChipValueColumn -and $row.PSObject.Properties[$ChipValueColumn]) {
            $chipAttr = " data-chip=`"$(ConvertTo-VcfUpgradePrecheckHtmlSeverityChipKey -Severity ([String]$row.PSObject.Properties[$ChipValueColumn].Value))`""
        }
        $startGroup = $groupVCenter -and $remainingInGroup -eq 0
        if ($startGroup) {
            $remainingInGroup = $groupSizes[[String]$row.vCenter]
            $null = $sb.Append('<tbody>')
        }
        $null = $sb.Append('<tr').Append($chipAttr).Append('>')
        $rowSpan = if ($startGroup) { $remainingInGroup } elseif ($groupVCenter) { 0 } else { -1 }
        Add-VcfUpgradePrecheckHtmlRowsTableCell -Columns $columns -Hcl:$hcl -Row $row -Table $sb -VCenterRowSpan $rowSpan
        $null = $sb.Append('</tr>')
        if ($groupVCenter) {
            $remainingInGroup--
            if ($remainingInGroup -eq 0) { $null = $sb.Append('</tbody>') }
        }
    }

    $null = $sb.Append('</table>')
    return $sb.ToString()
}
function ConvertTo-VcfUpgradePrecheckHtmlLookupTrustRow {
    <#
        .SYNOPSIS
        Presents a lookup service trust comparison as a service endpoint, finding and expandable trust evidence.
        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.compactLookupTrustRow. Returns other row schemas unchanged.
        .PARAMETER Row
        Lookup service trust row carrying the registered and presented SHA-256 values.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHtmlLookupTrustRow -Row $trustRow
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Row
    )

    if ($null -eq $Row -or -not $Row.PSObject.Properties['RegisteredSha256'] -or -not $Row.PSObject.Properties['PresentedSha256'] -or -not $Row.PSObject.Properties['DifferingTrustRecords']) { return $Row }
    $registered = [String]$Row.RegisteredSha256
    $presented = [String]$Row.PresentedSha256
    $serviceId = if ($Row.ServiceId) { [String]$Row.ServiceId } else { 'N/A' }
    $endpoint = if ($Row.URL) { [String]$Row.URL } elseif ($Row.Endpoint) { [String]$Row.Endpoint } else { 'N/A' }
    $groups = [System.Collections.Generic.List[Object]]::new()
    $groups.Add([PSCustomObject]@{ label = 'Service ID'; items = @($serviceId) })
    $groups.Add([PSCustomObject]@{ label = 'Endpoint'; items = @($endpoint) })
    if ($registered -ne '' -and $registered -eq $presented) {
        $groups.Add([PSCustomObject]@{ label = 'SHA-256 (registered = presented)'; items = @($registered) })
    } else {
        $registeredText = if ($registered) { $registered } else { 'None' }
        $presentedText = if ($presented) { $presented } else { 'None' }
        $groups.Add([PSCustomObject]@{ label = 'Registered SHA-256'; items = @($registeredText) })
        $groups.Add([PSCustomObject]@{ label = 'Presented SHA-256'; items = @($presentedText) })
    }
    $groups.Add([PSCustomObject]@{ label = 'Registered trust records'; items = @([String]$Row.RegisteredTrustCount) })
    $isDifferent = $Row.DifferingTrustRecords -eq 'Yes'
    if ($isDifferent) { $groups.Add([PSCustomObject]@{ label = 'Differing trust records'; items = @('Yes') }) }
    $path = [Regex]::Replace([String]$Row.URL, '^[a-z]+://[^/]+', '', 'IgnoreCase')
    if (-not $path) { $path = $Row.Endpoint }
    return [PSCustomObject]@{
        'Service endpoint' = $path
        Finding = $Row.Message
        Details = [PSCustomObject]@{ kind = 'details'; open = ($Row.Status -ne 'Pass' -or $isDifferent); summary = 'Trust evidence'; groups = @($groups) }
        Status = $Row.Status
    }
}
function Get-VcfUpgradePrecheckHtmlRowCellClass {
    <#
        .SYNOPSIS
        Returns the CSS classes a rows-table cell takes from its column and value.
        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.rowStatusClass and rowsTableCellClass: status words color a cell, the vSAN HCL Status
        and CPU Compatibility values apply only to their own columns, and Devices, Supported Combinations and
        Installed columns carry layout classes.
        .PARAMETER Column
        The column name.
        .PARAMETER Value
        The cell text.
        .OUTPUTS
        [String[]] the class names, possibly none.
        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlRowCellClass -Column 'Status' -Value 'NotListed'
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Column,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Value
    )

    $statusClasses = @{
        'PASS' = 'cell-pass'; 'PASSED' = 'cell-pass'; 'GREEN' = 'cell-pass'
        'WARNING' = 'cell-warning'; 'WARNED' = 'cell-warning'; 'YELLOW' = 'cell-warning'
        'FAIL' = 'cell-fail'; 'FAILED' = 'cell-fail'; 'RED' = 'cell-fail'
        'ERROR' = 'cell-error'
        'SKIPPED' = 'cell-skipped'
    }
    $hclStatusClasses = @{
        'COMPATIBLE' = 'cell-pass'; 'SUPPORTED' = 'cell-pass'
        'DRIVER UPDATE REQUIRED' = 'cell-warning'; 'FIRMWARE UPDATE REQUIRED' = 'cell-warning'
        'DEVICE NOT CERTIFIED FOR TARGET' = 'cell-warning'; 'DEVICE NOT FOUND IN GUIDE DATA' = 'cell-warning'
        'COULD NOT VERIFY' = 'cell-warning'; 'VENDOR RESTRICTIONS APPLY' = 'cell-warning'
        'FIRMWARENOTCERTIFIED' = 'cell-warning'; 'NOTLISTED' = 'cell-warning'; 'NOTVERIFIABLEOFFLINE' = 'cell-warning'; 'UNKNOWN' = 'cell-warning'
        'INCOMPATIBLEWITHTARGETRELEASE' = 'cell-fail'; 'VSANMODENOTCERTIFIED' = 'cell-fail'
    }
    $cpuClasses = @{ 'COMPATIBLE' = 'cell-pass'; 'DEPRECATED' = 'cell-warning'; 'UNSUPPORTED' = 'cell-fail' }
    $key = $Value.Trim().ToUpperInvariant()
    $statusClass = $null
    if ($Column -eq 'Status' -and $hclStatusClasses.ContainsKey($key)) { $statusClass = $hclStatusClasses[$key] }
    elseif ($Column -eq 'Compatibility' -and $cpuClasses.ContainsKey($key)) { $statusClass = $cpuClasses[$key] }
    elseif ($Column -eq 'LatestCompatibleRelease' -and $Value.Trim() -match '^(\d+)\.(\d+)' -and [Int]$Matches[1] -lt 9) { $statusClass = 'cell-fail' }
    elseif ($statusClasses.ContainsKey($key)) { $statusClass = $statusClasses[$key] }

    $classNames = [System.Collections.Generic.List[String]]::new()
    if ($statusClass) { $classNames.Add($statusClass) }
    if ($Column -eq 'Devices') { $classNames.Add('cell-devices') }
    if ($Column -in 'SupportedCombinations', 'Supported Combinations') { $classNames.Add('cell-combinations') }
    if ($Column -eq 'Installed') { $classNames.Add('cell-installed') }
    return [String[]]$classNames.ToArray()
}
function Format-VcfUpgradePrecheckHtmlErrorCell {
    <#
        .SYNOPSIS
        Groups a semicolon-joined error cell into one list item per repeated message.
        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.groupErrorMessages and buildErrorGroupLine: messages that differ only by host name collapse
        into one line with a host list.
        .PARAMETER Value
        The Error cell text.
        .OUTPUTS
        [String] the list markup, or an empty string when the text holds fewer than two messages.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlErrorCell -Value 'Bad on a.b.example.com; Bad on c.d.example.com'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Value
    )

    if ($Value.IndexOf(';') -eq -1 -or $Value -match 'https://knowledge\.broadcom\.com') { return '' }
    $items = @($Value -split ';\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($items.Count -le 1) { return '' }
    $hostPattern = '\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){2,}\b'
    $order = [System.Collections.Generic.List[String]]::new()
    $groups = @{}
    foreach ($item in $items) {
        $hosts = @([Regex]::Matches($item, $hostPattern) | ForEach-Object { $_.Value })
        $template = if ($hosts.Count) { [Regex]::Replace($item, $hostPattern, '{host}') } else { $item }
        if (-not $groups.ContainsKey($template)) {
            $groups[$template] = @{ Items = [System.Collections.Generic.List[String]]::new(); Hosts = [System.Collections.Generic.List[String]]::new() }
            $order.Add($template)
        }
        $groups[$template].Items.Add($item)
        foreach ($hostName in $hosts) { if (-not $groups[$template].Hosts.Contains($hostName)) { $groups[$template].Hosts.Add($hostName) } }
    }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<ul class="error-message-list">')
    foreach ($template in $order) {
        $group = $groups[$template]
        $line = $group.Items[0]
        if ($group.Items.Count -gt 1) {
            $line = ([Regex]::new('\{host\}')).Replace($template, '', 1).Trim() + " ($($group.Items.Count) hosts): " + ($group.Hosts -join ', ')
        }
        $null = $sb.Append('<li>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $line)).Append('</li>')
    }
    $null = $sb.Append('</ul>')
    return $sb.ToString()
}
function ConvertTo-VcfUpgradePrecheckHtmlChipKey {

    <#
        .SYNOPSIS
        Maps a row status word to the summary-chip key the stylesheet filters on.

        .PARAMETER Status
        Pass, Warning, Fail, Error, or Skipped (case-insensitive).

        .OUTPUTS
        [String] compatible, deprecated, unsupported, error, or neutral; empty for any other value.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Status
    )

    $keys = @{ 'PASS' = 'compatible'; 'WARNING' = 'deprecated'; 'FAIL' = 'unsupported'; 'ERROR' = 'error'; 'SKIPPED' = 'neutral' }
    $key = $keys[$Status.Trim().ToUpperInvariant()]
    if ($key) { return $key }
    return ''
}
function Get-VcfUpgradePrecheckHtmlStatusChipColumn {

    <#
        .SYNOPSIS
        Finds the column whose values drive a rows table's status chips.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.statusChipColumn: Status when any row carries a recognized status word;
        otherwise State, but only when every row's State is a recognized status word, so a State
        column holding other values never produces chips.

        .PARAMETER Rows
        The rows to inspect.

        .OUTPUTS
        [String] Status, State, or an empty string.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlStatusChipColumn -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $list = @($Rows | Where-Object { $_ -and $_ -isnot [String] })
    if ($list.Count -eq 0) { return '' }
    $hasStatus = @($list | Where-Object { $_.PSObject.Properties['Status'] -and (ConvertTo-VcfUpgradePrecheckHtmlChipKey -Status ([String]$_.Status)) }).Count -gt 0
    if ($hasStatus) { return 'Status' }
    $stateRecognized = @($list | Where-Object { $_.PSObject.Properties['State'] -and (ConvertTo-VcfUpgradePrecheckHtmlChipKey -Status ([String]$_.State)) }).Count
    if ($stateRecognized -eq $list.Count) { return 'State' }
    return ''
}
function Format-VcfUpgradePrecheckHtmlRowsSummaryBar {

    <#
        .SYNOPSIS
        Renders the Summary bar above a status-bearing rows table, with a chip per non-zero status.

        .PARAMETER Rows
        Rows with a Status property.

        .PARAMETER Label
        Bar label. Defaults to 'Results'.

        .PARAMETER StatusColumn
        Name of the column holding the status word. Defaults to 'Status'.

        .OUTPUTS
        [String] the bar markup, or an empty string when no row carries a recognized status.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $false)] [String]$Label = 'Results',
        [Parameter(Mandatory = $false)] [String]$StatusColumn = 'Status'
    )

    $order = @(
        @{ Key = 'unsupported'; Text = 'Fail' }, @{ Key = 'error'; Text = 'Error' },
        @{ Key = 'deprecated'; Text = 'Warning' }, @{ Key = 'compatible'; Text = 'Pass' }, @{ Key = 'neutral'; Text = 'Skipped' }
    )
    $tally = @{}
    foreach ($row in $Rows) {
        if (-not $row.PSObject.Properties[$StatusColumn]) { continue }
        $key = ConvertTo-VcfUpgradePrecheckHtmlChipKey -Status ([String]$row.PSObject.Properties[$StatusColumn].Value)
        if ($key) { $tally[$key] = 1 + [Int]$tally[$key] }
    }
    if ($tally.Count -eq 0) { return '' }

    $attention = $Rows.Count - [Int]$tally['compatible']
    $chipsOff = if ($Rows.Count -gt 20 -and $attention -gt 0 -and $tally['compatible']) { 'compatible' } else { '' }
    $chips = [System.Text.StringBuilder]::new()
    foreach ($entry in $order) {
        $count = [Int]$tally[$entry.Key]
        if ($count -eq 0) { continue }
        $null = $chips.Append((Format-VcfUpgradePrecheckHtmlFilterChip -ChipClass $entry.Key -Label "$count $($entry.Text)"))
    }
    return Format-VcfUpgradePrecheckHtmlSummaryBar -Label $Label -TotalLabel "$($Rows.Count) Total" -ChipHtml $chips.ToString() -ChipsOff $chipsOff
}
function ConvertTo-VcfUpgradePrecheckHtmlSeverityChipKey {

    <#
        .SYNOPSIS
        Maps an alarm severity to the summary-chip key a severity filter bar uses.

        .PARAMETER Severity
        CRITICAL, HIGH, MEDIUM, or LOW (case-insensitive). Any other value is unknown.

        .OUTPUTS
        [String] critical, high, medium, low, or unknown.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Severity
    )

    $key = $Severity.Trim().ToLowerInvariant()
    if ($key -in 'critical', 'high', 'medium', 'low') { return $key }
    return 'unknown'
}
function Format-VcfUpgradePrecheckHtmlSeverityFilteredRow {

    <#
        .SYNOPSIS
        Renders a Summary bar with one chip per severity present, followed by the rows table whose
        rows each chip can hide.

        .DESCRIPTION
        Counts are alarm instances (the Count column, or 1 for a row without one). The bar starts with
        every chip selected, matching Tools/ui/common.js's VcfUpgradePrecheckUI.severityChipBarHtml().

        .PARAMETER Rows
        Rows with Severity and, optionally, Count properties.

        .OUTPUTS
        [String] the bar markup plus the table markup, or an empty string when Rows is empty.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    if (-not $Rows -or $Rows.Count -eq 0) { return '' }

    $levels = @(
        @{ Key = 'critical'; Text = 'Critical'; ChipClass = 'unsupported' }, @{ Key = 'high'; Text = 'High'; ChipClass = 'unsupported' },
        @{ Key = 'medium'; Text = 'Medium'; ChipClass = 'deprecated' }, @{ Key = 'low'; Text = 'Low'; ChipClass = 'deprecated' },
        @{ Key = 'unknown'; Text = 'Unknown'; ChipClass = 'neutral' }
    )
    $tally = @{}
    $total = 0
    foreach ($row in $Rows) {
        $parsedCount = 0
        $instances = if ($row.PSObject.Properties['Count'] -and [Int]::TryParse([String]$row.Count, [Ref]$parsedCount) -and $parsedCount -gt 0) { $parsedCount } else { 1 }
        $key = ConvertTo-VcfUpgradePrecheckHtmlSeverityChipKey -Severity ([String]$row.Severity)
        $tally[$key] = $instances + [Int]$tally[$key]
        $total += $instances
    }

    $chips = [System.Text.StringBuilder]::new()
    foreach ($level in $levels) {
        if (-not $tally[$level.Key]) { continue }
        $null = $chips.Append((Format-VcfUpgradePrecheckHtmlFilterChip -ChipClass $level.ChipClass -Label "$($tally[$level.Key]) $($level.Text)" -ChipKey $level.Key))
    }
    $bar = Format-VcfUpgradePrecheckHtmlSummaryBar -Label 'Summary' -TotalLabel "$total Total" -ChipHtml $chips.ToString()
    return $bar + (Format-VcfUpgradePrecheckHtmlRowsTable -Rows $Rows -ChipValueColumn 'Severity')
}
function Format-VcfUpgradePrecheckHtmlHostDetailFieldValue {

    <#
        .SYNOPSIS
        Returns the display value for a host detail summary field, matching
        Tools/ui/common.js's hostDetailFieldValue().

        .DESCRIPTION
        CPU and server/BIOS certification enums use readable labels. Missing matched CPU series render as N/A.
        Aria Operations appliance storage values include GiB and the exact byte count.

        .PARAMETER FieldName
        The PSCustomObject property name (e.g. 'CpuCompatibility').

        .PARAMETER Value
        The raw property value.

        .OUTPUTS
        [String] the display value.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$FieldName,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    if ($null -eq $Value -or ($Value -is [String] -and [String]::IsNullOrEmpty($Value))) {
        if ($FieldName -in @('CpuCompatibilityMatchedSeries', 'CpuDeprecationMatchedSeries')) {
            return 'N/A'
        }
        return ''
    }

    if ($FieldName -in @('BiosCompatibility', 'ServerCompatibility')) {
        if ($Value -eq 'NotListed') {
            if ($FieldName -eq 'BiosCompatibility') { return 'Not certified' }
            return 'Model not found in Guide data'
        }
        if ($Value -eq 'NotCertified') { return 'Not certified for target ESX' }
        if ($Value -eq 'Unknown') { return 'Could not verify' }
        if ($Value -eq 'NotEvaluated') { return 'Not checked' }
    }

    if ($FieldName -eq 'CpuCompatibility' -and $Value -eq 'NotListed') {
        return 'Not Supported'
    }

    if ($FieldName -eq 'CpuDeprecationStatus' -and $Value -eq 'None') {
        return 'Not Deprecated'
    }

    if ($FieldName -in @('DB free bytes', 'Package requirement bytes')) {
        $bytes = 0L
        if ([Int64]::TryParse([String]$Value, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [Ref]$bytes)) {
            $gibibytes = [Math]::Round(([Decimal]$bytes / 1GB), 2, [MidpointRounding]::AwayFromZero)
            return [String]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:F2} GiB ({1:N0} bytes)', $gibibytes, $bytes)
        }
    }

    return $Value
}
function Get-VcfUpgradePrecheckHtmlHostDetailFieldClass {

    <#
        .SYNOPSIS
        Colors the certification verdict and the hardware field that needs attention.

        .DESCRIPTION
        Matches the live UI and browser export. A stale snapshot warning keeps model findings amber.
        Fields without a certification finding retain their normal appearance.

        .PARAMETER FieldName
        The host detail property being rendered.

        .PARAMETER HostDetail
        The host row carrying the certification verdicts and overall status.

        .PARAMETER Value
        The raw property value.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlHostDetailFieldClass -FieldName BiosVersion -HostDetail $hostRow -Value '1.15.2'

        .OUTPUTS
        [String] a CSS class, or an empty string when no color applies.

        .NOTES
        Display labels carry the meaning even when the reader cannot distinguish the colors.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$FieldName,
        [Parameter(Mandatory = $true)] [Object]$HostDetail,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    if ($FieldName -eq 'Status') {
        $classes = @{ Pass = 'cell-pass'; Warning = 'cell-warning'; Fail = 'cell-fail'; Error = 'cell-error'; Skipped = 'cell-skipped' }
        return [String]$classes[[String]$Value]
    }
    if ($FieldName -in @('BiosCompatibility', 'ServerCompatibility')) {
        if ($Value -eq 'Certified') { return 'cell-pass' }
        if ($Value -eq 'NotCertified') {
            if ($HostDetail.Status -eq 'Warning') { return 'cell-warning' }
            return 'cell-fail'
        }
        if ($Value -eq 'NotListed') { return 'cell-warning' }
        if ($Value -eq 'Unknown') {
            if ($FieldName -eq 'ServerCompatibility') { return 'cell-warning' }
            return 'cell-skipped'
        }
        if ($Value -eq 'NotEvaluated') { return 'cell-skipped' }
    }
    if ($FieldName -in @('BiosVersion', 'Note', 'BiosRemediation') -and $HostDetail.BiosCompatibility -eq 'NotListed') { return 'cell-warning' }
    if ($FieldName -eq 'Model' -and $HostDetail.ServerCompatibility -eq 'NotCertified') {
        if ($HostDetail.Status -eq 'Warning') { return 'cell-warning' }
        return 'cell-fail'
    }
    if ($FieldName -eq 'Model' -and $HostDetail.ServerCompatibility -in @('NotListed', 'Unknown')) { return 'cell-warning' }
    return ''
}
function Get-VcfUpgradePrecheckCountNoun {

    <#
        .SYNOPSIS
        Returns the singular form of a plural count noun when the count is 1, otherwise the plural.

        .DESCRIPTION
        Mirrors Tools/ui/common.js's VcfUpgradePrecheckUI.countNoun(). Singularizes by dropping a trailing
        "s", which covers the nouns used in summary pills (Hosts, Clusters, Disks, Witness VMs).

        .PARAMETER Count
        The number the noun quantifies.

        .PARAMETER PluralNoun
        The plural noun, e.g. 'Hosts'.

        .OUTPUTS
        [String] the noun matching the count.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Int]$Count,
        [Parameter(Mandatory = $true)] [String]$PluralNoun
    )

    if ($Count -eq 1) {
        return ($PluralNoun -replace 's$', '')
    }

    return $PluralNoun
}
function Format-VcfUpgradePrecheckHtmlHostSummaryBar {

    <#
        .SYNOPSIS
        Renders the "Hosts" summary bar shown above a check result's per-host detail cards,
        matching Tools/ui/common.js's VcfUpgradePrecheckUI.renderHostSummaryBar() markup exactly.

        .DESCRIPTION
        Tallies each host's CPU status via Get-VcfUpgradePrecheckHtmlHostCpuStatus and renders a total
        host-count pill alongside a Compatible/Deprecated/Incompatible pill for each non-zero
        count, so an operator can see the overall CPU compatibility mix without expanding any
        cluster or host card.

        .PARAMETER HostDetails
        Array of per-host PSCustomObjects.

        .PARAMETER CountNoun
        Plural noun used in the total pill ("<n> <CountNoun> Total"). Defaults to 'Hosts'.

        .OUTPUTS
        [String] the "host-summary-bar" markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails,
        [Parameter(Mandatory = $false)] [String]$CountNoun = 'Hosts'
    )

    $counts = Get-VcfUpgradePrecheckHtmlHostCompatibilityCount -HostDetails $HostDetails

    $totalLabel = "$($HostDetails.Count) $(Get-VcfUpgradePrecheckCountNoun -Count $HostDetails.Count -PluralNoun $CountNoun) Total"
    $needsAttention = @($HostDetails | Where-Object { $_.Status -and $_.Status -notin 'Pass', 'Informational' }).Count + $counts['Deprecated'] + $counts['Unsupported']
    $chips = [System.Text.StringBuilder]::new()
    $chipSpecs = [System.Collections.Generic.List[Object]]::new()
    foreach ($status in @('Compatible', 'Deprecated', 'Unsupported')) {
        $statusLabel = if ($status -eq 'Unsupported') { 'Incompatible' } else { $status }
        $chipSpecs.Add(@{ Key = $status.ToLowerInvariant(); Count = $counts[$status]; Suffix = $statusLabel })
    }
    $statusKey = [Ordered]@{ Pass = 'compatible'; Warning = 'deprecated'; Fail = 'unsupported'; Error = 'error'; Skipped = 'neutral'; Informational = 'informational' }
    $statusHosts = @($HostDetails | Where-Object { $_.Status -and -not (Get-VcfUpgradePrecheckHtmlHostBootStorageStatus -HostDetail $_) })
    foreach ($status in $statusKey.Keys) {
        $label = if ($CountNoun -eq 'VMs' -and $status -eq 'Fail') { 'Critical' } else { $status }
        $chipSpecs.Add(@{ Key = $statusKey[$status]; Count = @($statusHosts | Where-Object { $_.Status -eq $status }).Count; Suffix = $label })
    }
    $hclHostCount = @{}
    foreach ($hostDetail in $HostDetails) {
        $hostCounts = Get-VcfUpgradePrecheckHtmlHclStatusCount -HostDetails @($hostDetail)
        $hostSeverityKeys = @{}
        foreach ($hclStatus in $hostCounts.Keys) {
            if ($hostCounts[$hclStatus] -eq 0) { continue }
            $hostSeverityKeys[(Get-VcfUpgradePrecheckHtmlHclSeverityKey -Status $hclStatus)] = $true
        }
        foreach ($hclKey in $hostSeverityKeys.Keys) {
            $hclHostCount[$hclKey] = 1 + [Int]$hclHostCount[$hclKey]
        }
    }
    foreach ($entry in @(@{ Key = 'compatible'; Suffix = 'HCL Compatible' }, @{ Key = 'deprecated'; Suffix = 'HCL Warning' }, @{ Key = 'unsupported'; Suffix = 'HCL Incompatible' }, @{ Key = 'neutral'; Suffix = 'HCL Unknown' })) {
        $chipSpecs.Add(@{ Key = $entry.Key; Count = [Int]$hclHostCount[$entry.Key]; Suffix = $entry.Suffix; Merge = $true })
    }
    $chipLabels = [Ordered]@{}
    foreach ($spec in $chipSpecs) {
        if ($spec.Count -eq 0) { continue }
        $chipLabel = "$($spec.Count) $(Get-VcfUpgradePrecheckCountNoun -Count $spec.Count -PluralNoun $CountNoun) $($spec.Suffix)"
        if (-not $chipLabels.Contains($spec.Key)) { $chipLabels[$spec.Key] = $chipLabel }
        elseif ($spec.Merge) { $chipLabels[$spec.Key] += " / $chipLabel" }
    }
    foreach ($key in $chipLabels.Keys) {
        $null = $chips.Append((Format-VcfUpgradePrecheckHtmlFilterChip -ChipClass $key -Label $chipLabels[$key]))
    }
    $chipsOff = if ($HostDetails.Count -gt 20 -and $needsAttention -gt 0 -and $chipLabels.Contains('compatible')) { 'compatible' } else { '' }
    return Format-VcfUpgradePrecheckHtmlSummaryBar -Label $CountNoun -TotalLabel $totalLabel -ChipHtml $chips.ToString() -ChipsOff $chipsOff
}
function Format-VcfUpgradePrecheckHtmlFilterChip {

    <#
        .SYNOPSIS
        Renders one status chip, the same span the browser report renders. The embedded filter
        script makes it clickable.

        .PARAMETER ChipClass
        The chip's status class: compatible, deprecated, unsupported, error, or neutral.

        .PARAMETER Label
        Visible chip text, e.g. "3 Hosts Compatible".

        .PARAMETER ChipKey
        Optional explicit filter key, emitted as data-chip-key. Overrides the key derived from the chip class.

        .OUTPUTS
        [String] the chip markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ChipClass,
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter(Mandatory = $false)] [String]$ChipKey = ''
    )

    $keyAttr = if ($ChipKey) { ' data-chip-key="' + $ChipKey + '"' } else { '' }
    return '<span class="cluster-badge ' + $ChipClass + '"' + $keyAttr + '>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Label) + '</span>'
}
function Format-VcfUpgradePrecheckHtmlSummaryBar {

    <#
        .SYNOPSIS
        Renders a Summary bar, the same div the browser report renders. The embedded filter script
        turns its chips into toggles and its Total chip into a reset.

        .PARAMETER Label
        Bar label, e.g. "Hosts".

        .PARAMETER TotalLabel
        Text of the neutral total chip.

        .PARAMETER ChipHtml
        Concatenated Format-VcfUpgradePrecheckHtmlFilterChip markup. Empty for a bar with no chips.

        .PARAMETER ChipsOff
        Comma-separated chip keys that start switched off.

        .OUTPUTS
        [String] the bar markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter(Mandatory = $true)] [String]$TotalLabel,
        [Parameter(Mandatory = $false)] [String]$ChipHtml = '',
        [Parameter(Mandatory = $false)] [String]$ChipsOff = ''
    )

    $offAttr = if ($ChipsOff) { ' data-chips-off="' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $ChipsOff) + '"' } else { '' }
    return '<div class="host-summary-bar"' + $offAttr + '><span class="host-summary-label">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Label) + '</span>' +
        '<span class="cluster-badge neutral">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $TotalLabel) + '</span>' + $ChipHtml + '</div>'
}
function Format-VcfUpgradePrecheckHtmlBadgeFilterBar {

    <#
        .SYNOPSIS
        Wraps already-rendered count badges in a Summary bar, as the browser report does.

        .DESCRIPTION
        The badges stay exactly as rendered, one chip each. The embedded filter script reads the
        chip classes and data-chip-status attributes, so no per-chip filter markup is built here.

        .PARAMETER Label
        Bar label, e.g. "Summary".

        .PARAMETER BadgeHtml
        Concatenated '<span class="cluster-badge <class>">text</span>' markup.

        .OUTPUTS
        [String] the bar markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$BadgeHtml
    )

    return '<div class="host-summary-bar"><span class="host-summary-label">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Label) + '</span>' + $BadgeHtml + '</div>'
}
function Format-VcfUpgradePrecheckHtmlUpgradeAction {

    <#
        .SYNOPSIS
        Renders a device upgrade action with paired versions and verification controls.
        .DESCRIPTION
        Encodes every evidence value and permits only HTTPS verification links. Copy controls
        use the shared report script with a selectable-text fallback when clipboard access fails.
        .PARAMETER Action
        Structured action projected by Get-VcfUpgradePrecheckEsxIoDisplayDetail.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlUpgradeAction -Action $cell.action
        .OUTPUTS
        [String] encoded upgrade action markup.
        .NOTES
        The comparison preserves the selected certification pair.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Action
    )

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<section class="io-upgrade-action"><p class="io-upgrade-description">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Action.description)).Append('</p>')
    if ($Action.comparison) {
        $null = $sb.Append('<table class="io-upgrade-comparison"><thead><tr>')
        foreach ($column in $Action.comparison.columns) {
            $null = $sb.Append('<th scope="col">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $column)).Append('</th>')
        }
        $null = $sb.Append('</tr></thead><tbody>')
        foreach ($row in $Action.comparison.rows) {
            $null = $sb.Append('<tr>')
            for ($index = 0; $index -lt $row.Count; $index++) {
                $tag = 'td'
                $openTag = '<td>'
                if ($index -eq 0) { $tag = 'th'; $openTag = '<th scope="row">' }
                $null = $sb.Append($openTag).Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $row[$index])).Append("</$tag>")
            }
            $null = $sb.Append('</tr>')
        }
        $null = $sb.Append('</tbody></table>')
    }
    $null = $sb.Append('<p class="io-upgrade-next">Next step: ').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Action.nextStep)).Append('</p><div class="io-upgrade-controls">')
    $linkLabel = 'Review Compatibility Guide ↗'
    if ($Action.comparison) { $linkLabel = 'Verify certified combination ↗' }
    if ($Action.url -cmatch '^https://[^\s]+$') {
        $null = $sb.Append('<a class="io-upgrade-verify" href="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Action.url)).Append('" target="_blank" rel="noopener noreferrer">').Append($linkLabel).Append('</a>')
    }
    $null = $sb.Append('<button class="io-upgrade-copy" type="button" data-upgrade-copy="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Action.copyText)).Append('">Copy upgrade details</button><span class="io-upgrade-feedback" role="status"></span></div>')
    if ($Action.reason) {
        $null = $sb.Append('<p class="io-upgrade-reason">Why this option? ').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Action.reason)).Append('</p>')
    }
    $null = $sb.Append('</section>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlDetailsCell {

    <#
        .SYNOPSIS
        Renders a table cell with an expandable or inline list of evidence, matching
        VcfUpgradePrecheckUI.detailsCellToHtml() in Tools/ui/common.js.

        .PARAMETER Cell
        A details cell as built by ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow (.Kind, .Open,
        .Summary, .Groups where each group has .Label and .Items). An optional .Badges list
        (.Label, .Count, .Tone) renders as count badges under the summary text. Set .Inline
        to show the evidence without a disclosure control.

        .OUTPUTS
        [String] the HTML markup for the evidence cell.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSCustomObject]$Cell
    )

    $inline = $Cell.PSObject.Properties['Inline'] -and $Cell.Inline
    $openAttr = if ($Cell.PSObject.Properties['Open'] -and $Cell.Open) { ' open' } else { '' }
    $sb = [System.Text.StringBuilder]::new()
    if ($inline) {
        $null = $sb.Append('<div class="cell-details cell-details-inline"><div>')
    } else {
        $null = $sb.Append('<details class="cell-details"').Append($openAttr).Append('><summary>')
    }
    $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Cell.Summary))
    $badgesProperty = $Cell.PSObject.Properties['Badges']
    $badges = if ($badgesProperty) { @($badgesProperty.Value | Where-Object { $null -ne $_ }) } else { @() }
    if ($badges.Count -gt 0) {
        $null = $sb.Append('<span class="cell-badges">')
        foreach ($badge in $badges) {
            $badgeText = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "$($badge.Label) $($badge.Count)"
            $null = $sb.Append('<span class="cell-badge cell-badge-').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $badge.Tone)).Append('">').Append($badgeText).Append('</span>')
        }
        $null = $sb.Append('</span>')
    }
    $previewProperty = $Cell.PSObject.Properties['Preview']
    if ($previewProperty) {
        foreach ($line in $previewProperty.Value) {
            if ($line.Label -match $Script:VcfUpgradePrecheckReportIdentityFieldPattern) { continue }
            $null = $sb.Append('<span class="cell-details-preview"><strong>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $line.Label)).Append('</strong><span>').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $line.Text)).Append('</span></span>')
        }
    }
    $null = $sb.Append($(if ($inline) { '</div>' } else { '</summary>' }))
    if ($Cell.PSObject.Properties['action'] -and $Cell.action) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlUpgradeAction -Action $Cell.action))
    }
    foreach ($group in $Cell.Groups) {
        if ($group.Label -match $Script:VcfUpgradePrecheckReportIdentityFieldPattern) { continue }
        $columnsProperty = $group.PSObject.Properties['Columns']
        if ($columnsProperty -and $columnsProperty.Value) {
            $columns = @($columnsProperty.Value)
            $visible = @(for ($index = 0; $index -lt $columns.Count; $index++) {
                if ($columns[$index] -notmatch $Script:VcfUpgradePrecheckReportIdentityFieldPattern) { $index }
            })
            if (-not $visible.Count) { continue }
            $null = $sb.Append('<div class="cell-details-label">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $group.Label)).Append('</div><table class="cell-details-table"><thead><tr>')
            foreach ($index in $visible) {
                $null = $sb.Append('<th>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $columns[$index])).Append('</th>')
            }
            $null = $sb.Append('</tr></thead><tbody>')
            foreach ($tableRow in $group.Rows) {
                $null = $sb.Append('<tr>')
                foreach ($index in $visible) {
                    $null = $sb.Append('<td>').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $tableRow[$index])).Append('</td>')
                }
                $null = $sb.Append('</tr>')
            }
            $null = $sb.Append('</tbody></table>')
            continue
        }
        $collapsedProperty = $group.PSObject.Properties['Collapsed']
        if ($collapsedProperty -and $collapsedProperty.Value) {
            $null = $sb.Append('<details class="cell-details-nested"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $group.Label)).Append('</summary><ul class="cell-details-list">')
        } else {
            $null = $sb.Append('<div class="cell-details-label">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $group.Label)).Append('</div><ul class="cell-details-list">')
        }
        foreach ($item in $group.Items) {
            if ($item -cmatch '^https://[^\s]+$' -and $item -notmatch '^https://knowledge\.broadcom\.com') {
                $encodedItem = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $item
                $encodedItem = '<a href="' + $encodedItem + '" target="_blank" rel="noopener noreferrer">' + $encodedItem + '</a>'
            } else {
                $encodedItem = ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $item
            }
            $null = $sb.Append('<li>').Append($encodedItem).Append('</li>')
        }
        $null = $sb.Append('</ul>')
        if ($collapsedProperty -and $collapsedProperty.Value) { $null = $sb.Append('</details>') }
    }
    $null = $sb.Append($(if ($inline) { '</div>' } else { '</details>' }))
    return $sb.ToString()
}
function Group-VcfUpgradePrecheckHtmlCombinationByDriver {

    <#
        .SYNOPSIS
        Collapses combination strings into one line per driver version listing its firmware revisions.

        .DESCRIPTION
        Matches Tools/ui/common.js's VcfUpgradePrecheckUI.groupCombinationsByDriver(). Strings of the
        form "driver version / firmware fw" sharing a driver and version merge into
        "driver version / firmware fw1, fw2"; strings in any other shape pass through unchanged,
        after the merged lines.

        .PARAMETER Combination
        Combination display strings from Get-VcfUpgradePrecheckVsanHclSupportedCombination.

        .OUTPUTS
        [String[]] one line per driver version, then any unparsed strings.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$Combination
    )

    $firmwareByDriver = [Ordered]@{}
    $passthrough = [System.Collections.Generic.List[String]]::new()
    foreach ($text in $Combination) {
        if ($text -notmatch '^(\S+ \S+) / firmware (.+)$') { $passthrough.Add($text); continue }
        if (-not $firmwareByDriver.Contains($Matches[1])) { $firmwareByDriver[$Matches[1]] = [System.Collections.Generic.List[String]]::new() }
        $firmwareByDriver[$Matches[1]].Add($Matches[2])
    }
    $lines = @(foreach ($driver in $firmwareByDriver.Keys) { "$driver / firmware $($firmwareByDriver[$driver] -join ', ')" })
    return @($lines) + @($passthrough)
}
function ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow {

    <#
        .SYNOPSIS
        Projects a vSAN HCL component row into the compact display shape, matching
        Tools/ui/common.js's VcfUpgradePrecheckUI.compactComponentRow().

        .DESCRIPTION
        Vendor and Model share one Model cell, installed driver and firmware share one Installed
        cell, and the long lists (Devices, SupportedVsanTypes, SupportedCombinations) move into one
        expandable Details cell so they wrap inside the cell instead of widening the table.
        CurrentlyUsedByvSAN is dropped because the table title already states it. Rows that are
        not Compatible start expanded. A component with a RecommendedCombination shows it first and
        folds the remaining combinations into a collapsed group, replacing the separate
        "certified for both" list, which the recommendation already summarizes.

        .PARAMETER Component
        A component row from Get-VcfUpgradePrecheckVsanHclHostDetail.

        .PARAMETER DeviceCount
        Total devices represented by a fleet row. Host-local device names are omitted when supplied.

        .OUTPUTS
        [PSCustomObject] the compact display row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] [Object]$Component,
        [Parameter(Mandatory = $false)] [Int32]$DeviceCount
    )

    process {
        $vendor = if ($Component.Vendor -and $Component.Vendor -ne 'Unknown') { "$($Component.Vendor) " } else { '' }
        $installed = [System.Collections.Generic.List[String]]::new()
        if ($Component.InstalledDriverVersion) {
            $driverType = if ($Component.InstalledDriverType) { " ($($Component.InstalledDriverType))" } else { '' }
            $installed.Add("Driver: $($Component.InstalledDriverVersion)$driverType")
        }
        if ($Component.InstalledFirmware) { $installed.Add("Firmware: $($Component.InstalledFirmware)") }

        $fleetSummary = $PSBoundParameters.ContainsKey('DeviceCount')
        $devices = @(if (-not $fleetSummary) { @($Component.Devices) -split ',\s*' | Where-Object { $_ } })
        $vsanTypes = @(@($Component.SupportedVsanTypes) | Where-Object { $_ } | ForEach-Object { [String]$_ })
        $combinations = @(@($Component.SupportedCombinations) | Where-Object { $_ } | ForEach-Object { [String]$_ })
        $commonFirmware = @(@($Component.CommonFirmwareVersions) | Where-Object { $_ } | ForEach-Object { [String]$_ })
        $installedLabel = if ($Component.CurrentRelease) { "ESX $($Component.CurrentRelease) (installed)" } else { 'the installed ESX release' }
        $targetLabel = if ($Component.TargetRelease) { "ESX $($Component.TargetRelease) (target)" } else { 'the target ESX release' }
        $commonLabel = "Firmware certified for both $installedLabel and $targetLabel"

        $recommendedProperty = $Component.PSObject.Properties['RecommendedCombination']
        $recommended = if ($recommendedProperty -and $recommendedProperty.Value) { [String]$recommendedProperty.Value } else { '' }
        $certifiedOnBothProperty = $Component.PSObject.Properties['RecommendedCertifiedOnBoth']
        $certifiedOnBoth = [bool]($certifiedOnBothProperty -and $certifiedOnBothProperty.Value)
        $recommendedLabel = if ($certifiedOnBoth) { "Recommended update (certified for both $installedLabel and $targetLabel)" } else { "Recommended update (certified for $targetLabel only; apply after the ESX upgrade)" }
        $alternatives = @(if ($recommended) { Group-VcfUpgradePrecheckHtmlCombinationByDriver -Combination @($combinations | Where-Object { $_ -ne $recommended }) })

        $groups = [System.Collections.Generic.List[Object]]::new()
        $summaryParts = [System.Collections.Generic.List[String]]::new()
        $preview = [System.Collections.Generic.List[Object]]::new()
        if ($recommended) {
            $preview.Add([PSCustomObject]@{ Label = 'Recommended update'; Text = $recommended.Replace(' / firmware ', "`nFirmware: ") })
            if (-not $certifiedOnBoth) { $preview.Add([PSCustomObject]@{ Label = 'Apply after the ESX upgrade'; Text = "Certified for $targetLabel only" }) }
            $groups.Add([PSCustomObject]@{ Label = 'Compatibility'; Items = @($recommendedLabel) })
        }
        if ($devices.Count -gt 0) {
            $deviceSummary = ($devices | Select-Object -First 2) -join ', '
            if ($devices.Count -gt 2) { $deviceSummary += " + $($devices.Count - 2) more" }
            $preview.Add([PSCustomObject]@{ Label = 'Applies to'; Text = $deviceSummary })
        }
        if ($devices.Count -gt 0) {
            $groups.Add([PSCustomObject]@{ Label = 'Devices'; Items = $devices })
            $summaryParts.Add("$($devices.Count) $(if ($devices.Count -eq 1) { 'device' } else { 'devices' })")
        }
        $modeMismatch = $Component.Status -eq 'VsanModeNotCertified'
        if ($modeMismatch) {
            $architecture = if ($Component.VsanMode) { "vSAN $($Component.VsanMode)" } else { "the cluster's vSAN architecture" }
            $label = if ($Component.CurrentlyUsedByvSAN) { 'Blocking vSAN architecture mismatch' } else { 'vSAN architecture mismatch' }
            $groups.Add([PSCustomObject]@{ Label = $label; Items = @("The installed configuration lacks certification for $architecture on $targetLabel.") })
            $typeLabels = @{
                'AF-Cache' = 'vSAN OSA all-flash cache'; 'AF-Cap' = 'vSAN OSA all-flash capacity'
                'HY-Cache' = 'vSAN OSA hybrid cache'; 'HY-Cap' = 'vSAN OSA hybrid capacity'
                'vSANESA-Singletier' = 'vSAN ESA single tier'; 'vSAN' = 'vSAN OSA'
            }
            $vsanTypes = @($vsanTypes | ForEach-Object { if ($typeLabels.ContainsKey($_)) { $typeLabels[$_] } else { $_ } })
        }
        if ($vsanTypes.Count -gt 0) {
            $label = if ($modeMismatch) { 'Certified vSAN types on the target ESX release' } else { 'Supported vSAN types' }
            $groups.Add([PSCustomObject]@{ Label = $label; Items = $vsanTypes })
        }
        if ($modeMismatch -and $Component.CurrentlyUsedByvSAN) {
            $groups.Add([PSCustomObject]@{ Label = 'Replacement before the ESX upgrade'; Items = @("Verify that the replacement is certified for $architecture on both $installedLabel and $targetLabel.") })
        }
        if ($recommended) {
            $summaryParts.Add('1 recommended')
            if ($alternatives.Count -gt 0) {
                $alternativesLabel = "$($alternatives.Count) other certified driver $(if ($alternatives.Count -eq 1) { 'version' } else { 'versions' })"
                $groups.Add([PSCustomObject]@{ Label = $alternativesLabel; Items = $alternatives; Collapsed = $true })
                $summaryParts.Add("$($alternatives.Count) $(if ($alternatives.Count -eq 1) { 'alternative' } else { 'alternatives' })")
            }
        } else {
            if ($combinations.Count -gt 0) {
                $label = if ($modeMismatch) { 'HCL-listed combinations' } else { 'Supported combinations' }
                $groups.Add([PSCustomObject]@{ Label = $label; Items = $combinations })
                $summaryParts.Add("$($combinations.Count) $(if ($combinations.Count -eq 1) { 'combination' } else { 'combinations' })")
            }
            if ($Component.CommonFirmwareState -eq 'Common' -and $commonFirmware.Count -gt 0) {
                $groups.Add([PSCustomObject]@{ Label = $commonLabel; Items = $commonFirmware })
            } elseif (-not $modeMismatch -and $Component.CommonFirmwareState -eq 'NoneCommon') {
                $groups.Add([PSCustomObject]@{ Label = $commonLabel; Items = @('None: no firmware is certified for both releases') })
            }
        }

        $details = ''
        if ($groups.Count -gt 0 -and -not ($fleetSummary -and $Component.Status -eq 'Compatible')) {
            $details = [PSCustomObject]@{
                Kind    = 'details'
                Open    = ($Component.Status -ne 'Compatible')
                Summary = if ($recommended) { 'Compatibility details' + $(if ($alternatives.Count -gt 0) { " · $($alternatives.Count) $(if ($alternatives.Count -eq 1) { 'alternative' } else { 'alternatives' })" }) } elseif ($summaryParts.Count -gt 0) { $summaryParts -join ', ' } else { 'Details' }
                Preview = $preview.ToArray()
                Groups  = $groups.ToArray()
            }
        }
        $row = [Ordered]@{
            DeviceType              = $Component.DeviceType
            Model                   = "$vendor$($Component.Model)"
            Installed               = $installed -join "`n"
            LatestCompatibleRelease = $Component.LatestCompatibleRelease
            Status                  = $Component.Status
        }
        if ($fleetSummary) { $row['Device count'] = $DeviceCount }
        $row['Details'] = $details
        [PSCustomObject]$row
    }
}
function Format-VcfUpgradePrecheckHtmlVsanHclDeviceMetaSummary {

    <#
        .SYNOPSIS
        Renders fleet-wide vSAN HCL device counts and recommendations using the same compact
        display as the host cards and Tools/ui/common.js's VcfUpgradePrecheckUI.renderVsanHclDeviceMetaSummary().

        .DESCRIPTION
        Get-VcfUpgradePrecheckVsanHclHostDetail's Components are already grouped by DeviceType/Vendor/Model/
        Status/Devices within a single host. Across hosts, a device count represents hardware in
        use by vSAN that shares the same installed configuration and compatibility guidance.

        .PARAMETER HostDetails
        Array of per-host PSCustomObjects, as passed to Format-VcfUpgradePrecheckHtmlHostDetailCard. Returns
        an empty string if none of them carry a Components array with a CurrentlyUsedByvSAN
        property (i.e. this is not the vSAN HCL Compliance check).

        .OUTPUTS
        [String] a "host-detail-field" <details> block containing the summary table, or an empty
        string when HostDetails has no vSAN HCL Components data.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails
    )

    $hasComponents = $HostDetails | Where-Object {
        $_.Components -and @($_.Components).Count -gt 0 -and $null -ne @($_.Components)[0].PSObject.Properties['CurrentlyUsedByvSAN']
    }
    if (-not $hasComponents) {
        return ''
    }

    $groups = [Ordered]@{}
    foreach ($hostDetail in $HostDetails) {
        foreach ($component in @($hostDetail.Components)) {
            if (-not $component.CurrentlyUsedByvSAN) { continue }
            $guidance = $null
            if ($component.Status -ne 'Compatible') {
                $commonFirmware = $null
                if (-not $component.RecommendedCombination) {
                    $commonFirmware = @($component.CommonFirmwareState, $component.CommonFirmwareVersions)
                }
                $guidance = @($component.CurrentRelease, $component.TargetRelease, $component.RecommendedCombination,
                    [Bool]$component.RecommendedCertifiedOnBoth, $component.SupportedCombinations, $component.SupportedVsanTypes,
                    $(if ($component.Status -eq 'VsanModeNotCertified') { $component.VsanMode }), $commonFirmware)
            }
            $keyParts = @($component.Category, $component.DeviceType, $component.Vendor, $component.Model,
                $component.InstalledDriverVersion, $component.InstalledDriverType, $component.InstalledFirmware,
                $component.Status, $component.LatestCompatibleRelease, $guidance)
            $key = ConvertTo-Json -Compress -Depth 4 -InputObject $keyParts
            if (-not $groups.Contains($key)) {
                $groups[$key] = [PSCustomObject]@{ Component = $component; DeviceCount = 0 }
            }
            $deviceCount = @(@($component.Devices) -split ',\s*' | Where-Object { $_ }).Count
            $groups[$key].DeviceCount += [Math]::Max(1, $deviceCount)
        }
    }

    $sb = [System.Text.StringBuilder]::new()
    $sortProperties = @({ $_.Component.Status }, { $_.Component.DeviceType }, { $_.Component.Vendor }, { $_.Component.Model })
    $sortedGroups = @($groups.Values | Sort-Object -Property $sortProperties -Stable)
    foreach ($spec in @(@{ Title = 'Unique Adapters In Use By vSAN'; IsDrive = $false }, @{ Title = 'Unique Drives In Use By vSAN'; IsDrive = $true })) {
        $rows = @(foreach ($group in $sortedGroups) {
            if (($group.Component.Category -eq 'Drive') -eq $spec.IsDrive) {
                ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow -Component $group.Component -DeviceCount $group.DeviceCount
            }
        })
        $table = Format-VcfUpgradePrecheckHtmlRowsTable -Rows $rows
        if (-not $table) { continue }
        $null = $sb.Append('<details class="host-detail-field vsan-hcl-meta-summary" open><summary>')
        $null = $sb.Append($spec.Title).Append(' (').Append($rows.Count).Append(')</summary>')
        $null = $sb.Append($table).Append('</details>')
    }

    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlCpuCompatibilitySummary {

    <#
        .SYNOPSIS
        Renders a fleet-wide table of unique CpuSeries/Compatibility combinations for the ESX
        Hardware Summary and CPU Compatibility Check, matching Tools/ui/common.js's
        VcfUpgradePrecheckUI.renderCpuCompatibilitySummary() markup exactly.

        .DESCRIPTION
        Each host already carries its own CpuSeries and Compatibility badge (via
        Get-VcfUpgradePrecheckHtmlHostCpuStatus), but a fleet of dozens of otherwise-identical hosts still
        repeats the same CPU series once per host. Re-grouping across every host into one row per
        distinct CpuSeries/Compatibility combination, with a count of the hosts matching it,
        surfaces the actual remediation surface at a glance instead of requiring every per-host
        card to be expanded to find it.

        .PARAMETER HostDetails
        Array of per-host PSCustomObjects, as passed to Format-VcfUpgradePrecheckHtmlHostDetailCard. Returns
        an empty string if none of them carry a CpuCompatibility property (i.e. this is not the
        CPU check).

        .OUTPUTS
        [String] a "host-detail-field" <details> block containing the summary table, or an empty
        string when HostDetails has no CPU compatibility data.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails
    )

    $hasCpuData = $HostDetails | Where-Object { $null -ne $_.PSObject.Properties['CpuCompatibility'] }
    if (-not $hasCpuData) {
        return ''
    }

    $compatibilitySortRank = @{ Unsupported = 0; Deprecated = 1; Compatible = 2 }
    $groups = [Ordered]@{}
    foreach ($hostDetail in $HostDetails) {
        $compatibility = Get-VcfUpgradePrecheckHtmlHostCpuStatus -HostDetail $hostDetail
        if (-not $compatibility) { continue }
        $cpuSeries = if ($hostDetail.CpuSeries) { $hostDetail.CpuSeries } else { 'Unknown' }
        $key = "$cpuSeries|$compatibility"
        if (-not $groups.Contains($key)) {
            $groups[$key] = [PSCustomObject]@{ 'CPU Series' = $cpuSeries; 'Host Count' = 0; Compatibility = $compatibility }
        }
        $groups[$key].'Host Count'++
    }

    $rows = @($groups.Values | Sort-Object -Property @{ Expression = { $compatibilitySortRank[$_.Compatibility] } }, 'CPU Series')
    $table = Format-VcfUpgradePrecheckHtmlRowsTable -Rows $rows
    if (-not $table) {
        return ''
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="host-detail-field cpu-compatibility-summary" open><summary>')
    $null = $sb.Append('Unique CPU Series (').Append($rows.Count).Append(')</summary>')
    $null = $sb.Append($table).Append('</details>')

    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlHostDetailCard {

    <#
        .SYNOPSIS
        Renders a check result's per-host structured data as one collapsible <details> section
        per host, matching Tools/vcf-upgrade-precheck-ui.html's hostDetailsToHtml() markup exactly.

        .DESCRIPTION
        Unlike Format-VcfUpgradePrecheckHtmlRowsTable (one flat table for the whole result), each host
        gets its own native HTML <details class="host-details"> block - collapsed by default, no
        JavaScript required - so a report with many hosts stays scannable. A host's own hardware
        summary fields (any property whose value is not itself an array) render as a plain
        key/value table; array-valued properties (NetworkAdapters, StorageAdapters, StorageDevices,
        etc.) each render as their own "rows-table" sub-table via Format-VcfUpgradePrecheckHtmlRowsTable,
        using the property name (space-separated from PascalCase) as its heading.

        .PARAMETER HostDetails
        Array of per-host PSCustomObjects. $null or empty returns an empty string (no markup
        emitted at all). Must include a HostName property, used as the <summary> label.

        .PARAMETER HostDetailsLabel
        The result's HostDetailsLabel. Accepts 'Certificates', 'Components', 'Disks', 'VMs', and labels ending in 'Nodes' as count nouns.

        .OUTPUTS
        [String] the concatenated <details>...</details> markup, or an empty string when
        HostDetails is empty/absent.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$HostDetails = @(),
        [Parameter(Mandatory = $false)] [String]$HostDetailsLabel = 'Hosts'
    )

    if (-not $HostDetails -or $HostDetails.Count -eq 0) {
        return ''
    }

    $countNoun = if ($HostDetailsLabel -in @('Certificates', 'Components', 'Disks', 'VMs')) { $HostDetailsLabel } else { 'Hosts' }
    if ($HostDetailsLabel -match 'Nodes$') { $countNoun = 'Nodes' }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlHostSummaryBar -HostDetails $HostDetails -CountNoun $countNoun))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlVsanHclDeviceMetaSummary -HostDetails $HostDetails))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlCpuCompatibilitySummary -HostDetails $HostDetails))

    if ($countNoun -ne 'Disks' -and @($HostDetails | Where-Object { -not [String]::IsNullOrWhiteSpace($_.GroupName) }).Count -gt 0) {
        $typeOf = { if ([String]::IsNullOrWhiteSpace($_.GroupName)) { 'Summary' } else { [String]$_.GroupName } }
        foreach ($typeGroup in @($HostDetails | Group-Object -Property $typeOf | Sort-Object -Property Name)) {
            $typeHosts = @($typeGroup.Group | Sort-Object -Property HostName)
            $body = ''
            if (@($typeHosts | Where-Object { -not [String]::IsNullOrWhiteSpace($_.ClusterName) }).Count -gt 0) {
                $body = Format-VcfUpgradePrecheckHtmlHostClusterGroup -HostDetails $typeHosts -CountNoun $countNoun
            } else {
                $body = (@($typeHosts | ForEach-Object { Format-VcfUpgradePrecheckHtmlHostDetailItem -HostDetail $_ }) -join '')
            }
            $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $typeGroup.Name))
            $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlGroupVersionBadge -HostDetails $typeHosts)).Append((Format-VcfUpgradePrecheckHtmlClusterBadge -HostDetails $typeHosts -CountNoun $countNoun)).Append('</summary><div class="host-cluster-body">').Append($body).Append('</div></details>')
        }
        return $sb.ToString()
    }
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlHostClusterGroup -HostDetails $HostDetails -CountNoun $countNoun))

    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlGroupVersionBadge {

    <#
        .SYNOPSIS
        Renders one neutral badge per distinct installed release in a group.

        .PARAMETER HostDetails
        Per-host objects; groups whose objects carry no InstalledVersion property get no badges.

        .OUTPUTS
        [String] the badges' markup, each followed by a space, or an empty string.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [Object[]]$HostDetails)

    if (@($HostDetails | Where-Object { $null -ne $_.PSObject.Properties['InstalledVersion'] }).Count -eq 0) { return '' }
    $labels = @($HostDetails | ForEach-Object { 'Version ' + $(if ([String]::IsNullOrWhiteSpace([String]$_.InstalledVersion)) { 'unknown' } else { [String]$_.InstalledVersion }) } | Sort-Object -Unique)
    return (@($labels | ForEach-Object { '<span class="cluster-badge neutral">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $_) + '</span> ' }) -join '')
}
function Format-VcfUpgradePrecheckHtmlHostClusterGroup {

    <#
        .SYNOPSIS
        Renders collapsible groups of host cards by cluster or disk cards by ESX host.

        .PARAMETER HostDetails
        Host cards with ClusterName or disk cards with Host. Missing group names fall under
        "Summary" for host cards and "Unknown host" for disk cards.

        .PARAMETER CountNoun
        Noun for the count badge ('Hosts' or 'Disks').

        .OUTPUTS
        [String] the cluster groups' markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails,
        [Parameter(Mandatory = $true)] [String]$CountNoun
    )

    $sb = [System.Text.StringBuilder]::new()
    $groupLabel = { param($HostDetail) if ([String]::IsNullOrWhiteSpace($HostDetail.ClusterName)) { 'Summary' } else { [String]$HostDetail.ClusterName } }
    $groupKey = { if ($_.ClusterId) { "id:$($_.ClusterId)" } else { "name:$(& $groupLabel -HostDetail $_)" } }
    if ($CountNoun -eq 'Disks') {
        $groupLabel = { param($HostDetail) if ([String]::IsNullOrWhiteSpace($HostDetail.Host)) { 'Unknown host' } else { ([String]$HostDetail.Host).Trim() } }
        $groupKey = { & $groupLabel -HostDetail $_ }
    }
    $groups = $HostDetails | Group-Object -Property $groupKey | Sort-Object -Property @{ Expression = { & $groupLabel -HostDetail $_.Group[0] } }, Name
    foreach ($group in $groups) {
        $groupHosts = @($group.Group | Sort-Object -Property HostName)
        $label = & $groupLabel -HostDetail $group.Group[0]
        $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label))
        $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlGroupVersionBadge -HostDetails $groupHosts)).Append((Format-VcfUpgradePrecheckHtmlClusterBadge -HostDetails $groupHosts -CountNoun $CountNoun)).Append('</summary><div class="host-cluster-body">')
        foreach ($hostDetail in $groupHosts) {
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlHostDetailItem -HostDetail $hostDetail))
        }
        $null = $sb.Append('</div></details>')
    }
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlBiosCertificationComparison {

    <#
        .SYNOPSIS
        Renders the host BIOS certification overlap and expandable revision lists.

        .PARAMETER Comparison
        Source and destination BIOS sets calculated by the server compatibility check.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlBiosCertificationComparison -Comparison $hostDetail.BiosCertificationComparison

        .NOTES
        Uses the same region order and labels as the live report.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Comparison
    )

    if (-not $Comparison) { return '' }
    $recommendationOnly = $Comparison.Message -and ($Comparison.Message -eq $Comparison.Recommendation -or $Comparison.Message -clike 'For UEFI hosts,*')
    if ($recommendationOnly -and -not $Comparison.SourceNote) { return '' }
    $html = [System.Text.StringBuilder]::new('<details class="host-detail-field bios-comparison"><summary>BIOS certification comparison</summary>')
    if ($Comparison.SourceNote) {
        $null = $html.Append('<p class="bios-source-note">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Comparison.SourceNote)).Append('</p>')
    }
    if ($Comparison.Message) {
        if (-not $recommendationOnly) {
            $null = $html.Append('<p>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Comparison.Message)).Append('</p>')
        }
        return $html.Append('</details>').ToString()
    }
    if ($Comparison.RequiresUefi -and -not ($Comparison.SourceOnly.Count -or $Comparison.Both.Count -or $Comparison.DestinationOnly.Count)) {
        if ($Comparison.SourceNote) { return $html.Append('</details>').ToString() }
        return ''
    }

    $regions = @(
        @{ Label = 'Source only'; Release = $Comparison.Source; Revisions = @($Comparison.SourceOnly) }
        @{ Label = 'Certified on both'; Revisions = @($Comparison.Both) }
        @{ Label = 'Destination only'; Release = $Comparison.Destination; Revisions = @($Comparison.DestinationOnly) }
    )
    $null = $html.Append('<div class="bios-venn" aria-hidden="true">')
    foreach ($region in $regions) {
        $null = $html.Append('<div><strong>').Append($region.Revisions.Count).Append('</strong><span>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $region.Label)).Append('</span>')
        if ($region.Release) {
            $null = $html.Append('<small>ESX ').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $region.Release)).Append('</small>')
        }
        $null = $html.Append('</div>')
    }
    $null = $html.Append('</div>')
    if ($Comparison.Both.Count -eq 0) {
        $noOverlap = if ($Comparison.BootMode) { 'No shared certified BIOS found for the reported boot mode.' }
            else { 'No shared certified BIOS found. Confirm upgrade sequencing with the server vendor.' }
        $null = $html.Append('<p>').Append($noOverlap).Append('</p>')
    }
    if (-not $Comparison.SourceNote -and $Comparison.Installed -and $Comparison.Installed -notin @($Comparison.SourceOnly + $Comparison.Both + $Comparison.DestinationOnly)) {
        $null = $html.Append('<p>Installed BIOS ').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Comparison.Installed)).Append(' has no exact match in either list.</p>')
    }
    foreach ($region in $regions) {
        $revisions = $region.Revisions
        $heading = if ($region.Release) { "$($region.Label) (ESX $($region.Release))" } else { $region.Label }
        $null = $html.Append('<details><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $heading)).Append(" ($($revisions.Count))</summary>")
        if ($revisions.Count -eq 0) {
            $null = $html.Append('<p>No listed revisions.</p></details>')
            continue
        }
        $null = $html.Append('<ul>')
        foreach ($revision in $revisions) {
            $installedLabel = if ($revision -eq $Comparison.Installed) { ' (installed)' } else { '' }
            $null = $html.Append('<li>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $revision)).Append($installedLabel).Append('</li>')
        }
        $null = $html.Append('</ul></details>')
    }
    return $html.Append('</details>').ToString()
}
function Format-VcfUpgradePrecheckHtmlHostDetailItem {

    <#
        .SYNOPSIS
        Renders one host's collapsible <details> card, matching Tools/ui/common.js's
        hostDetailCardToHtml() markup.

        .PARAMETER HostDetail
        A single per-host PSCustomObject with a HostName property.

        .OUTPUTS
        [String] the host's <details class="host-details"> markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$HostDetail
    )

    $sb = [System.Text.StringBuilder]::new()
    $summaryFields = [Ordered]@{}
    $arrayFields = [Ordered]@{}
    $isVm = $null -ne $HostDetail.PSObject.Properties['VM ID']
    $hardwareLabels = $null
    if ($HostDetail.PSObject.Properties['Virtual Hardware'] -and $HostDetail.PSObject.Properties['Effective Minimum']) {
        $hardwareLabels = @{ 'Virtual Hardware' = 'Hardware version'; 'Effective Minimum' = 'Minimum applied'; Detail = 'Finding' }
    }
    $biosComparison = $HostDetail.BiosCertificationComparison
    $biosRecommendation = $biosComparison.Recommendation
    if (-not $biosRecommendation -and $biosComparison.Message -clike 'For UEFI hosts,*') {
        $biosRecommendation = $biosComparison.Message
    }

    foreach ($property in $HostDetail.PSObject.Properties) {
        $propName = $property.Name
        $propValue = $property.Value

        if ($propName -match $Script:VcfUpgradePrecheckReportIdentityFieldPattern -or
            $propName -in 'HostName', 'ClusterName', 'GroupName', 'BiosCertificationComparison' -or ($isVm -and $propName -eq 'Status')) {
            continue
        }
        if ($hardwareLabels -and -not $hardwareLabels.ContainsKey($propName)) { continue }
        if ($biosComparison.RecommendedRevision -and $propName -in 'Note', 'BiosRemediation') { continue }

        if ($propValue -is [Array]) {
            $componentsArray = @($propValue)
            if ($propName -eq 'Components' -and $componentsArray.Count -gt 0 -and $null -ne $componentsArray[0].PSObject.Properties['CurrentlyUsedByvSAN']) {
                $arrayFields['ComponentsInUseByVsan'] = @($componentsArray | Where-Object { $_.Category -ne 'Drive' -and $_.CurrentlyUsedByvSAN } | ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow)
                $arrayFields['DrivesInUseByVsan'] = @($componentsArray | Where-Object { $_.Category -eq 'Drive' -and $_.CurrentlyUsedByvSAN } | ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow)
                $arrayFields['ComponentsNotUsedByVsan'] = @($componentsArray | Where-Object { $_.Category -ne 'Drive' -and -not $_.CurrentlyUsedByvSAN } | ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow)
                $arrayFields['DrivesNotUsedByVsan'] = @($componentsArray | Where-Object { $_.Category -eq 'Drive' -and -not $_.CurrentlyUsedByvSAN } | ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow)
            } elseif ($propName -eq 'DiskUsage' -and $HostDetail.Role -in 'Manager', 'Transport') {
                $hasDetail = @($componentsArray | Where-Object { $_.Detail }).Count -gt 0
                $arrayFields[$propName] = @(foreach ($row in $componentsArray) {
                    $compact = [PSCustomObject]@{ Filesystem = $row.Filesystem; Mount = $row.Mount; Size = $row.Size; Used = $row.Used
                        Available = $row.Available; 'Usage %' = $row.UsedPercent; Status = $row.Status }
                    if ($hasDetail) { $compact | Add-Member -NotePropertyName Detail -NotePropertyValue ([String]$row.Detail) }
                    $compact
                })
            } else {
                $arrayFields[$propName] = $componentsArray
            }
        } else {
            $summaryFields[$propName] = $propValue
            if ($propName -eq 'BiosVersion' -and $biosComparison.BootMode) { $summaryFields['BiosBootMode'] = $biosComparison.BootMode }
            if ($propName -eq 'BiosCompatibility' -and $biosRecommendation) { $summaryFields['BiosRecommendation'] = $biosRecommendation }
        }
    }

    $summaryLabel = (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $HostDetail.HostName)

    $hostStatusBadgeClass = @{ Pass = 'compatible'; Warning = 'deprecated'; Fail = 'unsupported'; Error = 'error'; Skipped = 'neutral'; Informational = 'informational' }
    if ($HostDetail.PSObject.Properties['Status'] -and $HostDetail.Status) {
        $badgeClass = if ($hostStatusBadgeClass.ContainsKey([String]$HostDetail.Status)) { $hostStatusBadgeClass[[String]$HostDetail.Status] } else { 'error' }
        $statusLabel = if ($isVm -and $HostDetail.Status -eq 'Fail') { 'Critical' } else { $HostDetail.Status }
        $summaryLabel += '<span class="cluster-badge ' + $badgeClass + '">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $statusLabel) + '</span>'
    }

    $cpuStatus = Get-VcfUpgradePrecheckHtmlHostCpuStatus -HostDetail $HostDetail
    if ($cpuStatus) {
        $cpuStatusLabel = @{ Compatible = 'Compatible CPU'; Deprecated = 'Deprecated CPU'; Unsupported = 'Unsupported CPU' }[$cpuStatus]
        $summaryLabel += ' <span class="cpu-status-badge ' + $cpuStatus.ToLowerInvariant() + '">' + $cpuStatusLabel + '</span>'
    }

    $summaryLabel += Format-VcfUpgradePrecheckHtmlHclBadge -Counts (Get-VcfUpgradePrecheckHtmlHclStatusCount -HostDetails @($HostDetail))

    $attentionAttr = if ($HostDetail.PSObject.Properties['Status'] -and $HostDetail.Status -and $HostDetail.Status -notin 'Pass', 'Informational') { ' data-attention="true"' } else { '' }
    $adapterAttr = if ($HostDetail.PSObject.Properties['Flagged adapters']) {
        ' data-adapter-types="' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value ($HostDetail.'Flagged adapters'.'Adapter Type' -join '|')) + '"'
    } else { '' }
    $null = $sb.Append('<details class="host-details"').Append($attentionAttr).Append($adapterAttr).Append('><summary>').Append($summaryLabel).Append('</summary><div class="host-details-body">')

    $null = $sb.Append('<table class="host-detail-summary">')
    $storageLabels = $null
    if ($summaryFields.Contains('DB free bytes')) {
        $storageLabels = @{
            'DB free bytes' = 'Free space on /storage/db'
            'Package requirement bytes' = 'Upgrade package space requirement'
            'PostgreSQL data' = 'PostgreSQL data'
            'PostgreSQL replication' = 'PostgreSQL replication'
            FailureReasons = 'Findings'
        }
    }
    foreach ($fieldName in $summaryFields.Keys) {
        $label = if ($hardwareLabels) {
            $hardwareLabels[$fieldName]
        } elseif ($storageLabels -and $storageLabels.ContainsKey($fieldName)) {
            $storageLabels[$fieldName]
        } elseif ($fieldName -eq 'CpuCompatibility') {
            'VCF 9.1 CPU Compatibility'
        } elseif ($fieldName -eq 'BiosCompatibility') {
            if ($biosComparison.Destination) { "BIOS Certification (target ESX $($biosComparison.Destination))" }
            else { 'BIOS Certification' }
        } elseif ($fieldName -eq 'ServerCompatibility') {
            'Server Certification'
        } elseif ($fieldName -eq 'BiosBootMode') {
            'Boot Mode'
        } else {
            (($fieldName -creplace '([a-z])([A-Z])', '$1 $2') -creplace ' Mi B$', ' in MiB') -creplace '\bCpu\b', 'CPU' -creplace '\bBios\b', 'BIOS'
        }
        $value = Format-VcfUpgradePrecheckHtmlHostDetailFieldValue -FieldName $fieldName -Value $summaryFields[$fieldName]
        $cellClass = Get-VcfUpgradePrecheckHtmlHostDetailFieldClass -FieldName $fieldName -HostDetail $HostDetail -Value $summaryFields[$fieldName]
        $cellClassAttr = if ($cellClass) { " class=`"$cellClass`"" } else { '' }
        $null = $sb.Append('<tr><th>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</th><td').Append($cellClassAttr).Append('>')
        if ($fieldName -eq 'BiosRecommendation' -and $biosComparison.RecommendedRevision) {
            $sentenceEnd = $value.IndexOf('. ', [StringComparison]::Ordinal)
            $leadLength = if ($sentenceEnd -ge 0) { $sentenceEnd + 1 } else { $value.Length }
            $null = $sb.Append('<strong>').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $value.Substring(0, $leadLength))).Append('</strong>')
            $value = $value.Substring($leadLength)
        }
        $cellHtml = ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $value
        if ($fieldName -eq 'BiosRecommendation' -and $value -notmatch 'https://knowledge\.broadcom\.com') {
            $cellHtml = $cellHtml -creplace '(?<!\[)\bKB 313152\b', '<a href="https://knowledge.broadcom.com/external/article/313152" target="_blank" rel="noopener noreferrer">KB 313152</a>'
        }
        $null = $sb.Append($cellHtml).Append('</td></tr>')
    }
    $null = $sb.Append('</table>')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlBiosCertificationComparison -Comparison $HostDetail.BiosCertificationComparison))

    foreach ($fieldName in $arrayFields.Keys) {
        $subTable = Format-VcfUpgradePrecheckHtmlRowsTable -Rows $arrayFields[$fieldName]
        if ($subTable) {
            $label = switch ($fieldName) {
                'ComponentsInUseByVsan' { 'All Components In Use By vSAN' }
                'ComponentsNotUsedByVsan' { 'All Components Not Used By vSAN' }
                'DrivesInUseByVsan' { 'All Drives In Use By vSAN' }
                'DrivesNotUsedByVsan' { 'All Drives Not Used By vSAN' }
                default { (($fieldName -creplace '([a-z])([A-Z])', '$1 $2') -creplace ' Mi B$', ' in MiB') -creplace '\bCpu\b', 'CPU' -creplace '\bBios\b', 'BIOS' }
            }
            $openAttr = if ($fieldName -in 'ComponentsNotUsedByVsan', 'DrivesNotUsedByVsan') { '' } else { ' open' }
            $null = $sb.Append('<details class="host-detail-field"').Append($openAttr).Append('><summary>')
            $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</summary>').Append($subTable).Append('</details>')
        }
    }

    $null = $sb.Append('</div></details>')

    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlHostBootStorageStatus {

    <#
        .SYNOPSIS
        Maps a boot-storage host's Pass/Fail Status to Compatible/Unsupported, matching
        Tools/ui/common.js's hostBootStorageStatus().

        .PARAMETER HostDetail
        A single per-host PSCustomObject.

        .OUTPUTS
        [String] 'Compatible' or 'Unsupported'; $null when the host is not a boot-storage host or
        its Status is neither Pass nor Fail.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$HostDetail
    )

    if ($null -eq $HostDetail.PSObject.Properties['BootDeviceStatus'] -or $null -eq $HostDetail.PSObject.Properties['BootBankStatus']) {
        return $null
    }
    if ($HostDetail.Status -eq 'Pass') { return 'Compatible' }
    if ($HostDetail.Status -eq 'Fail') { return 'Unsupported' }
    return $null
}
function Get-VcfUpgradePrecheckHtmlHostCompatibilityCount {

    <#
        .SYNOPSIS
        Counts hosts per Compatible/Deprecated/Unsupported bucket from CPU or boot-storage status.

        .PARAMETER HostDetails
        Array of per-host PSCustomObjects.

        .OUTPUTS
        [System.Collections.Specialized.OrderedDictionary] counts keyed Compatible, Deprecated, Unsupported.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails
    )

    $counts = [Ordered]@{ Compatible = 0; Deprecated = 0; Unsupported = 0 }
    foreach ($hostDetail in $HostDetails) {
        $status = Get-VcfUpgradePrecheckHtmlHostCpuStatus -HostDetail $hostDetail
        if (-not $status) { $status = Get-VcfUpgradePrecheckHtmlHostBootStorageStatus -HostDetail $hostDetail }
        if ($status) { $counts[$status]++ }
    }
    return $counts
}
function Get-VcfUpgradePrecheckHtmlHclSeverityKey {

    <#
        .SYNOPSIS
        Maps a vSAN HCL device status to the summary-chip class it rolls up under, matching
        Tools/ui/common.js's HCL_SEVERITY_KEY.

        .PARAMETER Status
        An HCL device status such as Compatible or NotListed.

        .OUTPUTS
        [String] compatible, deprecated, unsupported, or neutral.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Status
    )

    switch ($Status) {
        'Compatible' { return 'compatible' }
        { $_ -in 'FirmwareNotCertified', 'NotVerifiableOffline' } { return 'deprecated' }
        { $_ -in 'VsanModeNotCertified', 'NotListed', 'IncompatibleWithTargetRelease' } { return 'unsupported' }
        default { return 'neutral' }
    }
}
function Get-VcfUpgradePrecheckHtmlHclStatusCount {

    <#
        .SYNOPSIS
        Counts the vSAN HCL device/status combinations in use by vSAN, matching Tools/ui/common.js's
        hostHclStatusCounts() for one host and clusterHclStatusCounts() for a cluster of hosts.

        .PARAMETER HostDetails
        The hosts whose Components rows are counted.

        .PARAMETER Unique
        Counts each distinct combination once across all hosts (cluster view) instead of once per
        Components row.

        .OUTPUTS
        [System.Collections.Specialized.OrderedDictionary] HCL status name to count, in display order.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails,
        [Parameter(Mandatory = $false)] [Switch]$Unique
    )

    $counts = [Ordered]@{ Compatible = 0; FirmwareNotCertified = 0; VsanModeNotCertified = 0; IncompatibleWithTargetRelease = 0; NotListed = 0; NotVerifiableOffline = 0; Unknown = 0 }
    $seenCombinations = @{}
    foreach ($hostDetail in $HostDetails) {
        if (-not $hostDetail.PSObject.Properties['Components']) { continue }
        foreach ($component in @($hostDetail.Components)) {
            if (-not $component.CurrentlyUsedByvSAN -or -not $counts.Contains([String]$component.Status)) { continue }
            if ($Unique) {
                $combination = @($component.Category, $component.DeviceType, $component.Vendor, $component.Model, $component.InstalledDriverVersion, $component.InstalledDriverType, $component.InstalledFirmware, $component.Status) -join '|'
                if ($seenCombinations.ContainsKey($combination)) { continue }
                $seenCombinations[$combination] = $true
            }
            $counts[[String]$component.Status]++
        }
    }
    return $counts
}
function Format-VcfUpgradePrecheckHtmlHclBadge {

    <#
        .SYNOPSIS
        Renders one "<n> <Status> Device Models" badge per non-zero vSAN HCL status, matching
        Tools/ui/common.js's hclStatusCountsBadgesHtml().

        .PARAMETER Counts
        HCL status name to count, as returned by Get-VcfUpgradePrecheckHtmlHclStatusCount.

        .OUTPUTS
        [String] the concatenated badge <span> markup, or an empty string when every count is zero.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.Specialized.OrderedDictionary]$Counts
    )

    $sb = [System.Text.StringBuilder]::new()
    foreach ($status in $Counts.Keys) {
        if ($Counts[$status] -eq 0) { continue }
        $null = $sb.Append(' <span class="hcl-status-badge ').Append($status).Append(' ').Append((Get-VcfUpgradePrecheckHtmlHclSeverityKey -Status $status)).Append('">')
        $null = $sb.Append($Counts[$status]).Append(' ').Append($status).Append(' Device Models</span>')
    }
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlClusterBadge {

    <#
        .SYNOPSIS
        Renders a cluster group's total, compatibility and host-status bubbles, matching
        Tools/ui/common.js's hostDetailsToHtml() cluster summary.

        .PARAMETER HostDetails
        The hosts belonging to one cluster.

        .PARAMETER CountNoun
        Plural noun used in the total pill ("<n> <CountNoun> Total"). Defaults to 'Hosts'.

        .OUTPUTS
        [String] the concatenated badge <span> markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails,
        [Parameter(Mandatory = $false)] [String]$CountNoun = 'Hosts'
    )

    $counts = Get-VcfUpgradePrecheckHtmlHostCompatibilityCount -HostDetails $HostDetails
    $totalClass = 'cluster-badge neutral'
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<span class="').Append($totalClass).Append('">').Append($HostDetails.Count).Append(' ').Append((Get-VcfUpgradePrecheckCountNoun -Count $HostDetails.Count -PluralNoun $CountNoun)).Append(' Total</span>')
    foreach ($status in @('Compatible', 'Deprecated', 'Unsupported')) {
        if ($counts[$status] -eq 0) { continue }
        $statusLabel = if ($status -eq 'Unsupported') { 'Incompatible' } else { $status }
        $null = $sb.Append('<span class="cluster-badge ').Append($status.ToLowerInvariant()).Append('">')
        $null = $sb.Append($counts[$status]).Append(' ').Append((Get-VcfUpgradePrecheckCountNoun -Count $counts[$status] -PluralNoun 'Hosts')).Append(' ').Append($statusLabel).Append('</span>')
    }
    $statusHosts = @($HostDetails | Where-Object { $_.Status -and -not (Get-VcfUpgradePrecheckHtmlHostBootStorageStatus -HostDetail $_) })
    $statusBadgeClass = @{ Pass = 'compatible'; Warning = 'deprecated'; Fail = 'unsupported'; Error = 'error'; Skipped = 'neutral'; Informational = 'informational' }
    foreach ($status in @('Pass', 'Warning', 'Fail', 'Error', 'Skipped', 'Informational')) {
        $count = @($statusHosts | Where-Object { $_.Status -eq $status }).Count
        if ($count -eq 0) { continue }
        $statusLabel = if ($CountNoun -eq 'VMs' -and $status -eq 'Fail') { 'Critical' } else { $status }
        $null = $sb.Append(' <span class="cluster-badge ').Append($statusBadgeClass[$status]).Append('">').Append($count).Append(' ').Append($statusLabel).Append('</span>')
    }
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlHclBadge -Counts (Get-VcfUpgradePrecheckHtmlHclStatusCount -HostDetails $HostDetails -Unique)))
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlHostCpuStatus {

    <#
        .SYNOPSIS
        Classifies a host's CPU as Compatible/Deprecated/Unsupported for the "Compatible/Deprecated/
        Unsupported CPU" badge, matching Tools/ui/common.js's hostCpuStatus() exactly.

        .PARAMETER HostDetail
        A single per-host PSCustomObject, as passed to Format-VcfUpgradePrecheckHtmlHostDetailCard.

        .OUTPUTS
        [String] 'Compatible', 'Deprecated', or 'Unsupported'; $null if the host has neither a
        CpuCompatibility nor a CpuDeprecationStatus property (i.e. this is not the CPU check).
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$HostDetail
    )

    if ($HostDetail.CpuCompatibility -eq 'NotListed' -or $HostDetail.CpuDeprecationStatus -eq 'Discontinued') {
        return 'Unsupported'
    }
    if ($HostDetail.CpuDeprecationStatus -eq 'Deprecated') {
        return 'Deprecated'
    }
    if ($HostDetail.CpuCompatibility -eq 'Compatible') {
        return 'Compatible'
    }
    return $null
}
function Format-VcfUpgradePrecheckHtmlPartnerTable {

    <# .SYNOPSIS Renders a partner table with internal identity columns hidden and verdict columns last. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([AllowNull()] [Object]$Table)

    if ($null -eq $Table) { return '' }
    $visibleColumns = @($Table.columns | Where-Object {
        $_.key -notmatch $Script:VcfUpgradePrecheckReportIdentityFieldPattern -and
        $_.label -notmatch $Script:VcfUpgradePrecheckReportIdentityFieldPattern
    })
    if (-not $visibleColumns.Count) { return '' }
    $columns = @(Move-VcfUpgradePrecheckVerdictColumnsLast -Columns $visibleColumns)
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<table class="rows-table"><tr>')
    foreach ($column in $columns) {
        $null = $sb.Append('<th>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $column.label)).Append('</th>')
    }
    $null = $sb.Append('</tr>')
    foreach ($row in @($Table.rows)) {
        $null = $sb.Append('<tr>')
        foreach ($column in $columns) {
            $value = $row.($column.key)
            $null = $sb.Append('<td data-label="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $column.label)).Append('">').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $value)).Append('</td>')
        }
        $null = $sb.Append('</tr>')
    }
    if (@($Table.rows).Count -eq 0) {
        $null = $sb.Append('<tr><td colspan="').Append($columns.Count).Append('">No rows</td></tr>')
    }
    $null = $sb.Append('</table>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlRemediationLink {

    <# .SYNOPSIS Renders a validated partner guidance link as encoded HTML. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([AllowNull()] [Object]$Link)

    if ($null -eq $Link -or [String]::IsNullOrWhiteSpace([String]$Link.label)) { return '' }
    $url = [String]$Link.url
    $uri = $null
    if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [Ref]$uri) -or
        $uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.Fragment) { return '' }
    $encodedUrl = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $url
    $encodedLabel = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Link.label
    return "<a href=`"$encodedUrl`" rel=`"noopener noreferrer`">$encodedLabel</a>"
}
function Get-VcfUpgradePrecheckHtmlTargetComponentText {

    <#
        .SYNOPSIS
        Labels a result's target component for the HTML report.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .OUTPUTS
        [String] The labeled target component, or its original value when no label applies.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Result)

    # ESX/vSAN/Tanzu-area checks run per-vCenter and their TargetComponent is always a vCenter
    # FQDN, not an ESX host or vSAN cluster - see New-VcfUpgradePrecheckPerDomainResult in
    # Connections.ps1.
    $targetTypeLabels = @{
        'ESX' = 'vCenter'; 'vSAN' = 'vCenter'; 'vCenter' = 'vCenter'; 'Tanzu' = 'vCenter'
        'NSX' = 'NSX Manager'; 'SDDC Manager' = 'SDDC Manager'; 'Aria Suite' = 'Aria Suite Lifecycle'
    }
    # One SDDC-Manager-area check routes through the same per-vCenter merge helpers as
    # the ESX/vSAN checks above, so its TargetComponent is a vCenter FQDN too, despite the
    # "SDDC Manager" area - the Area-based table alone would mislabel it as targeting SDDC
    # Manager itself.
    $targetTypeOverridesByCheckId = @{
        'sddc_cluster_resource_utilization' = 'vCenter'
        'aria_vm_cluster_placement'         = 'vCenter'
        'aria_ops_adapter_collection_status' = 'Aria Operations'
        'aria_ops_collector_status'         = 'Aria Operations'
        'aria_ops_critical_alert'          = 'Aria Operations'
        'aria_ops_certificate_expiration'   = 'Aria Operations'
        'aria_ops_collector_type'           = 'Aria Operations'
        'aria_ops_lifecycle_status'         = 'Aria Operations'
        'aria_ops_appliance_readiness'      = 'Aria Operations'
        'aria_ops_legacy_collector'          = 'Aria Operations'
        'aria_ops_upgrade_health'            = 'Aria Operations'
        'aria_ops_license'                  = 'Aria Operations'
        'aria_ops_sizing_overview'          = 'Aria Operations'
        'aria_ops_ntp_status'               = 'Aria Operations'
        'aria_ops_disk_space'               = 'Aria Operations'
        'aria_ops_for_logs_disk_space'      = 'Aria Operations for Logs'
        'aria_ops_for_networks_disk_space'  = 'Aria Operations for Networks'
        'aria_ops_ssh_server_status'        = 'Aria Operations'
        'aria_ops_root_password_expiration'        = 'Aria Operations'
        'aria_automation_lifecycle_status'           = 'Aria Automation'
        'aria_automation_cloud_account_health'       = 'Aria Automation'
        'aria_automation_vro_integration_health'     = 'Aria Automation'
        'aria_automation_project_zone_configuration' = 'Aria Automation'
        'aria_automation_appliance_health'           = 'Aria Automation'
        'aria_automation_certificate_expiration'     = 'Aria Automation'
        'aria_automation_disk_space'                 = 'Aria Automation'
        'aria_automation_dns_configuration'          = 'Aria Automation'
        'aria_automation_fips_status'                = 'Aria Automation'
        'aria_automation_licensing'                  = 'Aria Automation'
        'aria_automation_ntp_status'                 = 'Aria Automation'
        'aria_automation_orchestrator_extension'    = 'Aria Automation'
        'aria_automation_orchestrator_property'    = 'Aria Automation'
        'aria_automation_ssh_server_status'          = 'Aria Automation'
        'aria_automation_root_password_expiration'          = 'Aria Automation'
        'aria_ops_for_logs_certificate_expiration'   = 'Aria Operations for Logs'
        'aria_ops_for_logs_cluster_vip_status'        = 'Aria Operations for Logs'
        'aria_ops_for_logs_license'                  = 'Aria Operations for Logs'
        'aria_ops_for_logs_lifecycle_status'         = 'Aria Operations for Logs'
        'aria_ops_for_logs_vsphere_integration_status' = 'Aria Operations for Logs'
        'aria_ops_for_logs_log_forwarder_status'     = 'Aria Operations for Logs'
        'aria_ops_for_logs_ntp_status'                = 'Aria Operations for Logs'
        'aria_ops_for_logs_smtp_configuration'        = 'Aria Operations for Logs'
        'aria_ops_for_logs_vidm_status'              = 'Aria Operations for Logs'
        'aria_ops_for_logs_ssh_server_status'        = 'Aria Operations for Logs'
        'aria_ops_for_logs_root_password_expiration'        = 'Aria Operations for Logs'
        'aria_ops_for_networks_certificate_expiration' = 'Aria Operations for Networks'
        'aria_ops_for_networks_license'              = 'Aria Operations for Networks'
        'aria_ops_for_networks_recent_backup'        = 'Aria Operations for Networks'
        'aria_ops_for_networks_password_expiration'  = 'Aria Operations for Networks'
        'aria_ops_for_networks_ntp_status'           = 'Aria Operations for Networks'
        'aria_ops_for_networks_ssh_server_status'    = 'Aria Operations for Networks'
    }
    $targetComponentText = $Result.TargetComponent
    if ([String]::IsNullOrWhiteSpace($targetComponentText)) { return $targetComponentText }
    if ($Result.CheckId -in @('esx_host_connectivity', 'vsan_check_disk_and_group') -and $Result.TargetType -ieq 'esx') {
        return "vCenter: $targetComponentText"
    }
    $friendlyNames = @{
        'ariaautomation' = 'Aria Automation'
        'ariaoperations' = 'Aria Operations'
        'vrslcm' = 'Aria Suite Lifecycle'
        'vrslm' = 'Aria Suite Lifecycle'
        'arialogs' = 'Aria Operations for Logs'
        'ariaoperationsforlogs' = 'Aria Operations for Logs'
        'ariaopsfornetworks' = 'Aria Operations for Networks'
        'ariaoperationsfornetworks' = 'Aria Operations for Networks'
        'vidm' = 'VMware Identity Manager (vIDM)'
    }
    $targetTypeLabel = ''
    if ($Result.Area -in @('Aria Suite', 'NSX', 'SDDC Manager') -and $Result.PSObject.Properties['TargetType']) {
        $targetTypeLabel = ([String]$Result.TargetType).Trim()
    }
    if ($friendlyNames.ContainsKey($targetTypeLabel)) { $targetTypeLabel = $friendlyNames[$targetTypeLabel] }
    if (-not $targetTypeLabel) { $targetTypeLabel = $targetTypeOverridesByCheckId[$Result.CheckId] }
    if (-not $targetTypeLabel -and $Result.CheckId -like 'vidm_*') { $targetTypeLabel = $friendlyNames['vidm'] }
    if (-not $targetTypeLabel -and $targetTypeLabels.ContainsKey($Result.Area)) { $targetTypeLabel = $targetTypeLabels[$Result.Area] }
    if ($targetTypeLabel) { return "${targetTypeLabel}: $targetComponentText" }
    return $targetComponentText
}
function Format-VcfUpgradePrecheckHtmlResultRow {

    <#
        .SYNOPSIS
        Renders a result's structured Rows with the check-specific layout, or a generic table.

        .DESCRIPTION
        Routes the check ids that have a dedicated renderer (the same set the downloaded report
        special-cases) and falls back to Format-VcfUpgradePrecheckHtmlRowsTable, preceded by a status
        summary bar when a generic table has a Status column with a recognized status.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .PARAMETER Rows
        The rows to render, after any check-specific compaction.

        .OUTPUTS
        [String] the markup, or an empty string when there is nothing to render.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlResultRow -Result $result -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    switch ($Result.CheckId) {
        'vcenter_deprecated_vm_network_adapters' { if ($Result.HostDetails.Count) { return '' } }
        'vsan_diskformat_version_check' { return Format-VcfUpgradePrecheckHtmlDiskFormat -Rows $Rows }
        'esx_distributed_networking' { return Format-VcfUpgradePrecheckHtmlDistributedNetworking -Rows $Rows }
        'esx_stored_credential_validity' { return Format-VcfUpgradePrecheckHtmlStoredCredentialValidity -Rows $Rows }
        'vsan_witnessnode_version' { return Format-VcfUpgradePrecheckHtmlWitnessVersion -Rows $Rows }
        'vcenter_check_drs_and_affinity_rule' { return Format-VcfUpgradePrecheckHtmlClusterRule -Rows $Rows }
        'vcenter_supervisor_health' {
            $Rows = @(foreach ($row in $Rows) {
                if ($row -is [Collections.IDictionary]) { $row = [PSCustomObject]$row }
                $row | Select-Object -Property '*' -ExcludeProperty Supervisor
            })
        }
        'vsan_health_check' { return Format-VcfUpgradePrecheckHtmlVsanHealth -Rows $Rows -SkylineDetails $Result.HostDetails }
        'vsan_resync_headroom' { return Format-VcfUpgradePrecheckHtmlVsanResyncHeadroom -Rows $Rows }
        'sddc_version_alias_check' { return Format-VcfUpgradePrecheckHtmlComponentFinding -Rows $Rows -Kind 'Version' }
        'nsxt_alarm' { return Format-VcfUpgradePrecheckHtmlSeverityFilteredRow -Rows $Rows }
        'password_complexity' { return Format-VcfUpgradePrecheckHtmlComponentFinding -Rows (Get-VcfUpgradePrecheckHtmlPasswordRow -Rows $Rows) -Kind 'Password' }
        'esx_manager_dns_readiness' { $Rows = @($Rows | Sort-Object -Property Object -Stable) }
        'ops_certificate_expiration' { $Rows = @($Rows | Sort-Object -Property Component, Endpoint -Stable) }
        'ops_health' { $Rows = @($Rows | Sort-Object -Property Node, Service -Stable) }
        'fleet_manager_status' { $Rows = @($Rows | Sort-Object -Property Service -Stable) }
        'ops_node_time_skew' { $Rows = @($Rows | Sort-Object -Property Node -Stable) }
        'nsxt_password_expiration' { $Rows = @($Rows | Sort-Object -Property Hostname, Username -Stable) }
        'sddc_root_password_expiration' { $Rows = @($Rows | Sort-Object -Property Appliance, Username -Stable) }
        'sddc_trust_and_known_hosts_health' { $Rows = @($Rows | Sort-Object -Property Finding -Stable) }
        'sddc_pre_check_ui' {
            if (@($Rows).Count -gt 10) { return Format-VcfUpgradePrecheckHtmlComponentFinding -Rows (Get-VcfUpgradePrecheckHtmlPrecheckRow -Rows $Rows) -Kind 'Precheck' }
        }
    }
    if (Test-VcfUpgradePrecheckHtmlMaintenanceGroup -Result $Result) { return Format-VcfUpgradePrecheckHtmlMaintenanceReadiness -Rows $Rows }

    $licenseUtilization = $Result.CheckId -eq 'ops_license_utilization'
    if ($licenseUtilization) {
        $Rows = @($Rows | Where-Object { $null -ne $_ } | Sort-Object -Property vCenter -Stable | ForEach-Object {
            $usage = $_.'vCenter Usage'
            if ($null -ne $usage -and [String]$usage -ne '' -and $_.Unit) { $usage = "$usage $($_.Unit)" }
            [PSCustomObject]@{
                vCenter = $_.vCenter
                Metric = $_.Metric
                Usage = $usage
                'Shared Allocation Used' = $_.'Shared Allocation Used'
                'Shared Allocation Capacity' = $_.'Shared Allocation Capacity'
                'Allocation Utilization (%)' = $_.'Allocation Utilization (%)'
                State = $_.State
            }
        })
    }
    $rowsBar = ''
    $chipColumn = ''
    $verdictColumn = Get-VcfUpgradePrecheckHtmlStatusChipColumn -Rows $Rows
    if ($verdictColumn) {
        $rowsBar = Format-VcfUpgradePrecheckHtmlRowsSummaryBar -Rows @($Rows) -StatusColumn $verdictColumn
        if ($rowsBar) { $chipColumn = $verdictColumn }
    }
    return $rowsBar + (Format-VcfUpgradePrecheckHtmlRowsTable -Rows $Rows -ChipColumn $chipColumn -LicenseUtilization:$licenseUtilization)
}
function Get-VcfUpgradePrecheckFleetBackupRecoveryAction {

    <#
        .SYNOPSIS
        Provides recovery guidance for Fleet components with unconfigured backups.
        .PARAMETER Component
        Component names from unconfigured Fleet Manager backup rows.
        .OUTPUTS
        [String] One instruction per applicable backup method.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleetBackupRecoveryAction -Component 'Fleet Manager (Management Node)'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$Component
    )

    if ($Component -ccontains 'Fleet Manager (Management Node)') {
        'For the Management Node on VCF Operations 9.0.0.0 or 9.0.1.0, use an image-based backup stored outside the appliance. For other builds, open a Broadcom Support case with the installed build and recovery scenario. Confirm the supported backup and restore procedure before relying on the backup. [Management Node backup guidance (KB 420088)](https://knowledge.broadcom.com/external/article/420088)'
    }
    $sftpComponents = @($Component | Where-Object { $_ -cin @('VCF Automation', 'VCF Identity Broker') } | Select-Object -Unique)
    if ($sftpComponents.Count -gt 0) {
        "Configure native SFTP backups for $($sftpComponents -join ' and '). Verify a fresh backup in the repository and use the documented component restore procedure. [Configure SFTP backups (KB 455965)](https://knowledge.broadcom.com/external/article/455965)"
    }
}
function Format-VcfUpgradePrecheckHtmlResultCardDetail {

    <#
        .SYNOPSIS
        Builds the dt/dd field pairs inside one result row's <dl class="result-detail">, matching
        Tools/ui/export.js's resultToHtml() field list and order.

        .DESCRIPTION
        Follows the live report's finding fields and status rules. Selected checks show their
        assessment outcome in Detail when they pass. Skipped findings omit Information and Validation Criteria. Maintenance
        findings render scope in the results instead of the Detail field.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .PARAMETER Detail
        Detail text for the card, after any interop snapshot has been moved to the footer.

        .OUTPUTS
        [String] the concatenated <dt>/<dd> pairs.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter()] [AllowNull()] [String]$Detail = $Result.Detail
    )

    $targetComponentText = Get-VcfUpgradePrecheckHtmlTargetComponentText -Result $Result

    $isSkipped = $Result.Status -eq 'Skipped'
    $showRemediation = $Result.Status -in @('Fail', 'Warning', 'Error')
    $isMaintenance = Test-VcfUpgradePrecheckHtmlMaintenanceGroup -Result $Result
    $resultRows = $Result.Rows
    $fleetNotes = @()
    if ($Result.CheckId -ceq 'vcenter_snapshot_size' -and $resultRows) {
        $resultRows = @(foreach ($row in $resultRows) {
            if ($row -is [Collections.IDictionary]) { $row = [PSCustomObject]$row }
            if ($row.PSObject.Properties['Next step']) {
                $row = $row.PSObject.Copy()
                $row.PSObject.Properties.Remove('Next step')
            }
            $row
        })
    }
    if ($Result.CheckId -ceq 'fleet_backup' -and $resultRows) {
        $fleetEntries = @(Get-VcfUpgradePrecheckBackupRestoreEntry -Result $Result)
        if ($fleetEntries.State -ccontains 'Not configured') {
            $notConfiguredComponents = @($fleetEntries | Where-Object State -CEQ 'Not configured' | ForEach-Object { $_.Name })
            $fleetNotes = @(
                'Application-level backups are not configured for these components. Confirm the backup method is supported for each component and planned upgrade.'
                Get-VcfUpgradePrecheckFleetBackupRecoveryAction -Component $notConfiguredComponents
                'Verify you can retrieve a current backup while the source is offline and test an isolated restore.'
            )
            $resultRows = @(foreach ($row in $resultRows) {
                if ($row.Component -cin $notConfiguredComponents) {
                    $row = $row.PSObject.Copy()
                    $row.Result = 'Not configured'
                }
                $row
            })
            $showRemediation = $showRemediation -and ($resultRows | Where-Object { $_.Result -cin @('Fail', 'Warning', 'Error') } | Select-Object -First 1)
        }
    }

    $fields = [Ordered]@{
        'Target'      = $targetComponentText
        'Destination' = $Result.Destination
    }
    if (-not $isSkipped -and -not $isMaintenance -and $Result.CheckId -notin @('sddc_bundle_repository_access', 'ops_license_utilization')) {
        $fields['Information'] = $Result.Information
    }
    $fields['Summary'] = $Result.Summary
    $showDetail = $Result.Status -ne 'Pass' -or $Result.CheckId -in 'vcenter_vm_hardware_compatibility',
        'vcenter_deprecated_vm_network_adapters', 'vcenter_host_profile_version', 'vcenter_multiwriter_enabled_vm', 'vsan_inaccessible_object'
    if (-not $isMaintenance -and $showDetail) { $fields['Detail'] = $Detail }
    $fields['Evidence'] = $Result.EvidenceWarning
    if (-not $isSkipped -and -not $isMaintenance) { $fields['Validation Criteria'] = $Result.ValidationCriteria }
    if ($showRemediation) { $fields['Remediation'] = $Result.Remediation }
    if ($Result.CheckId -eq 'vsan_hcl_compliance') { $fields['Status Reference'] = Format-VcfUpgradePrecheckHtmlRowsTable -Rows (Get-VcfUpgradePrecheckVsanHclStatusLegend) -PreserveColumnOrder }
    $fields['Exception'] = $Result.Exception

    $sb = [System.Text.StringBuilder]::new()
    foreach ($fieldName in $fields.Keys) {
        $fieldValue = $fields[$fieldName]
        if ([String]::IsNullOrWhiteSpace([String]$fieldValue)) { continue }
        $literal = $fieldName -eq 'Remediation' -and $Result.RemediationIsPlainText -eq $true
        $linkify = $fieldName -in @('Information', 'Detail', 'Validation Criteria', 'Remediation') -and
            -not ($fieldName -eq 'Detail' -and $Result.Area -eq 'Custom')
        $encodedFieldValue = if ($fieldName -eq 'Status Reference') {
            $fieldValue
        } elseif ($literal) {
            ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $fieldValue
        } else {
            ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -Value $fieldValue -BroadcomOnly:(-not $linkify)
        }
        $ddAttributes = ''
        if ($literal) { $ddAttributes = ' style="white-space:pre-wrap"' }
        if ($isMaintenance -and $fieldName -eq 'Remediation') { $ddAttributes = ' class="result-remediation"' }
        if ($fieldName -eq 'Status Reference') { $ddAttributes = ' class="hcl-status-reference"' }
        $null = $sb.Append('<dt>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $fieldName)).Append("</dt><dd$ddAttributes>").Append($encodedFieldValue).Append('</dd>')
    }

    if ($showRemediation) {
        $remediationLink = Format-VcfUpgradePrecheckHtmlRemediationLink -Link $Result.RemediationLink
        if ($remediationLink) { $null = $sb.Append('<dt>Remediation</dt><dd>').Append($remediationLink).Append('</dd>') }
    }

    if ($Result.CheckId -eq 'nsxt_certificate_expiration') { $resultRows = @(ConvertTo-VcfUpgradePrecheckHtmlNsxCertificateRow -Rows $resultRows) }
    if ($Result.CheckId -eq 'aria_ops_for_networks_certificate_expiration') { $resultRows = @(ConvertTo-VcfUpgradePrecheckHtmlNetworksCertificateRow -Rows $resultRows) }
    if ($Result.CheckId -in @('aria_ops_critical_alert', 'ops_active_critical_alert')) { $resultRows = @(ConvertTo-VcfUpgradePrecheckHtmlAlertGroupRow -Rows $resultRows) }
    if ($Result.CheckId -in @('aria_ops_adapter_collection_status', 'ops_adapter_collection')) { $resultRows = @(ConvertTo-VcfUpgradePrecheckHtmlAdapterGroupRow -Rows $resultRows) }
    $rowsTable = Format-VcfUpgradePrecheckHtmlResultRow -Result $Result -Rows $resultRows
    if ($rowsTable) {
        $null = $sb.Append('<dt>Results</dt><dd>')
        if ($isMaintenance -and $Detail) {
            $null = $sb.Append('<div class="rows-caption">').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $Detail)).Append('</div>')
        }
        if ($Result.RowsCaption) {
            $null = $sb.Append('<div class="rows-caption">').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $Result.RowsCaption)).Append('</div>')
        }
        $null = $sb.Append($rowsTable)
        foreach ($fleetNote in $fleetNotes) {
            $null = $sb.Append('<p>').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -BroadcomOnly -Value $fleetNote)).Append('</p>')
        }
        $null = $sb.Append('</dd>')
    }
    if ($isMaintenance) { $null = $sb.Append('<dd>').Append((Format-VcfUpgradePrecheckHtmlMaintenanceMethodology -Result $Result)).Append('</dd>') }

    $partnerTable = Format-VcfUpgradePrecheckHtmlPartnerTable -Table $Result.Table
    if ($partnerTable) {
        $null = $sb.Append('<dt>Results</dt><dd>').Append($partnerTable).Append('</dd>')
    }

    $hostDetailCards = if ($Result.CheckId -ne 'vsan_health_check') {
        Format-VcfUpgradePrecheckHtmlHostDetailCard -HostDetails $Result.HostDetails -HostDetailsLabel $(if ($Result.HostDetailsLabel) { $Result.HostDetailsLabel } else { 'Hosts' })
    }
    if ($hostDetailCards) {
        $hostDetailsLabel = if ($Result.HostDetailsLabel) { $Result.HostDetailsLabel } else { 'Hosts' }
        $null = $sb.Append('<dt>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $hostDetailsLabel)).Append('</dt><dd>').Append($hostDetailCards).Append('</dd>')
    }

    if ($Result.PSObject.Properties['SkippedClusters'] -and @($Result.SkippedClusters).Count -gt 0) {
        $null = $sb.Append('<dd>')
        foreach ($skippedCluster in @($Result.SkippedClusters)) {
            $null = $sb.Append('<span class="cluster-badge neutral">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "$skippedCluster - Skipped - no vSAN")).Append('</span>')
        }
        $null = $sb.Append('</dd>')
    }

    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlDurationLabel {

    <#
        .SYNOPSIS
        Formats a check duration for the report's per-check duration badge.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.formatCheckDuration in Tools/ui/common.js so the saved and downloaded
        reports show identical badge text.

        .PARAMETER Milliseconds
        Duration in milliseconds.

        .OUTPUTS
        [String] "123 ms to execute" below one second, otherwise "12.3 seconds to execute".

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlDurationLabel -Milliseconds 46150.85
        # '46.2 seconds to execute'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Double]$Milliseconds
    )

    if ($Milliseconds -lt 1000) {
        return "$([Math]::Round($Milliseconds, [MidpointRounding]::AwayFromZero)) ms to execute"
    }
    return "$([Math]::Round($Milliseconds / 100, [MidpointRounding]::AwayFromZero) / 10) seconds to execute"
}
function Get-VcfUpgradePrecheckHtmlDomainPillLabel {

    <#
        .SYNOPSIS
        Returns the label shown before a result's domain name on its card.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.domainPillLabel in Tools/ui/report-render.js: a VCENTER domain type reads
        "vCenter", anything else reads "Domain".

        .PARAMETER DomainType
        The result's DomainType value; may be empty.

        .OUTPUTS
        [String] "vCenter" or "Domain".

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlDomainPillLabel -DomainType 'VCENTER'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$DomainType = ''
    )

    if ($DomainType -eq 'VCENTER') { return 'vCenter' }
    return 'Domain'
}
function Get-VcfUpgradePrecheckHtmlDomainPillClass {

    <#
        .SYNOPSIS
        Returns the CSS modifier class (with leading space) for a result's domain pill.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.domainPillClass in Tools/ui/report-render.js: MANAGEMENT gets the
        management color, any other non-empty type gets the workload color, and an empty type gets
        no modifier.

        .PARAMETER DomainType
        The result's DomainType value; may be empty.

        .OUTPUTS
        [String] " result-domain-management", " result-domain-workload", or an empty string.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlDomainPillClass -DomainType 'MANAGEMENT'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$DomainType = ''
    )

    if ($DomainType -eq 'MANAGEMENT') { return ' result-domain-management' }
    if ($DomainType) { return ' result-domain-workload' }
    return ''
}
function Get-VcfUpgradePrecheckHtmlCheckDescription {

    <#
        .SYNOPSIS
        Returns a check's one-line description for the report's info icon.

        .DESCRIPTION
        Mirrors checkDescriptionFor() in Tools/ui/report-render.js: looks up Area then DisplayName
        in Data/CheckDescription.json, the same file the browser report is fed from. Resolves the
        file from $env:VcfUpgradePrecheckBaseDirectory first and the module's bundled copy second, and
        caches the parsed file per path. A missing or unreadable file yields no description.

        .PARAMETER Area
        The result's Area.

        .PARAMETER DisplayName
        The result's DisplayName.

        .PARAMETER Path
        Path to CheckDescription.json. Defaults to the runtime data directory copy, then the
        module's bundled copy.

        .OUTPUTS
        [String] the description, or an empty string when none is defined.

        .EXAMPLE
        $description = Get-VcfUpgradePrecheckHtmlCheckDescription -Area 'vSAN' -DisplayName 'vSAN Health'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Area,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$DisplayName,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Path = ''
    )

    $resolvedPath = $Path
    if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
        if (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
            $candidate = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory.Trim() -ChildPath 'Data/CheckDescription.json'
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $resolvedPath = $candidate }
        }
        if ([String]::IsNullOrWhiteSpace($resolvedPath)) {
            $resolvedPath = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'Data/CheckDescription.json'
        }
    }

    if ($null -eq $Script:VcfUpgradePrecheckDescriptionCache) { $Script:VcfUpgradePrecheckDescriptionCache = @{} }
    if (-not $Script:VcfUpgradePrecheckDescriptionCache.ContainsKey($resolvedPath)) {
        $parsed = @{}
        if (Test-Path -LiteralPath $resolvedPath -PathType Leaf) {
            try {
                $parsed = Get-Content -LiteralPath $resolvedPath -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not read check descriptions from `"$resolvedPath`": $($_.Exception.Message)"
            }
        }
        $Script:VcfUpgradePrecheckDescriptionCache[$resolvedPath] = $parsed
    }

    $byArea = $Script:VcfUpgradePrecheckDescriptionCache[$resolvedPath]
    if ($byArea -is [Hashtable] -and $byArea.ContainsKey($Area) -and $byArea[$Area] -is [Hashtable] -and $byArea[$Area].ContainsKey($DisplayName)) {
        return [String]$byArea[$Area][$DisplayName]
    }
    return ''
}
function Get-VcfUpgradePrecheckHtmlResultScopeLabel {

    <#
        .SYNOPSIS
        Resolves the category and scope labels for a collapsed result heading.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .PARAMETER Title
        The visible check title.

        .OUTPUTS
        [PSCustomObject] with Area, Domain, and Component labels.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter(Mandatory = $true)] [String]$Title
    )

    $area = [String]$Result.Area
    $component = [String]$Result.Component
    $instanceName = if ($Result.PSObject.Properties['InstanceName']) { [String]$Result.InstanceName } else { '' }
    $legacyPrefix = "$area ("
    if (-not $instanceName -and $area -and $area -notin @('Custom', 'Sample') -and
        $component.StartsWith($legacyPrefix, [StringComparison]::Ordinal) -and $component.EndsWith(')')) {
        $instanceName = $component.Substring($legacyPrefix.Length, $component.Length - $legacyPrefix.Length - 1)
    }
    if ($instanceName) {
        $component = "SDDC Manager instance: $instanceName"
    } elseif ($Result.TargetComponent -and $area -in @('Aria Suite', 'NSX', 'SDDC Manager')) {
        $component = Get-VcfUpgradePrecheckHtmlTargetComponentText -Result $Result
    }
    $areaInTitle = $area -and $Title -match ('\b' + [Regex]::Escape($area) + '\b')
    $specificAriaComponent = $area -eq 'Aria Suite' -and $component -match '^(Aria |VMware Identity Manager\b|vIDM\b)'
    $domain = ''
    if ($Result.Domain) {
        $prefix = Get-VcfUpgradePrecheckHtmlDomainPillLabel -DomainType $Result.DomainType
        $domain = "${prefix}: $($Result.Domain)"
    }
    if ($areaInTitle -or $specificAriaComponent) { $area = '' }
    return [PSCustomObject]@{ Area = $area; Domain = $domain; Component = $component }
}
function Format-VcfUpgradePrecheckHtmlResultStatus {

    <#
        .SYNOPSIS
        Formats a result's status badge and any confirmed upgrade impact.

        .DESCRIPTION
        Provides the HTML-encoded status for filtering and the markup for the report card.

        .PARAMETER Blocking
        Indicates that the check can block an upgrade if it fails.

        .PARAMETER FleetHealth
        Uses fleet health wording for blocking findings.

        .PARAMETER Result
        The result with its status and any recorded blocked upgrade steps.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlResultStatus -Result ([PSCustomObject]@{ Status = 'Pass' })

        .OUTPUTS
        [Hashtable] with Status, Badge, and Impact.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [Switch]$Blocking,
        [Parameter()] [Switch]$FleetHealth,
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $statusText = [Globalization.CultureInfo]::InvariantCulture.TextInfo.ToTitleCase(([String]$Result.Status).ToLowerInvariant())
    $encodedStatus = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $statusText
    $label = $encodedStatus
    $badgeClass = "badge $encodedStatus"
    $badgeTitle = ''
    $impact = ''
    if ($statusText -eq 'Pass') { $label = 'Passed' }
    if ($statusText -eq 'Fail') {
        $label = 'Non-blocking failure'
        $badgeTitle = ' title="May impact VCF Upgrade"'
    }
    if ($Blocking -and $statusText -eq 'Fail') {
        $label = 'Blocking failure'
        $badgeClass += ' blocking-failure'
        $badgeTitle = ' title="Will impact VCF Upgrade"'
        $storedSteps = $Result.PSObject.Properties['BlockedUpgradeSteps']
        $blockedSteps = @(if ($storedSteps -and $storedSteps.Value -is [Array]) {
            foreach ($step in $storedSteps.Value) {
                if ($step -is [String] -and -not [String]::IsNullOrWhiteSpace($step)) { $step.Trim() }
            }
        })
        $catalogComponents = @()
        if ($blockedSteps.Count -eq 0 -and -not [String]::IsNullOrWhiteSpace($Result.CheckId)) {
            $entry = (Get-VcfUpgradePrecheckCatalog)[$Result.CheckId]
            if ($entry.blocking) {
                $catalogComponents = @($entry.blockingComponent | Where-Object { $_ -is [String] -and -not [String]::IsNullOrWhiteSpace($_) })
            }
        }
        if ($blockedSteps.Count -gt 0 -or $catalogComponents.Count -gt 0) {
            $phases = $blockedSteps -ireplace ' upgrade$', ''
            if ($catalogComponents.Count -gt 0) { $phases = $catalogComponents }
            $phaseLabel = 'phase'
            $phaseNames = $phases[0]
            if ($phases.Count -gt 1) {
                $phaseLabel = 'phases'
                $separator = if ($phases.Count -eq 2) { ' and ' } else { ', and ' }
                $phaseNames = "$($phases[0..($phases.Count - 2)] -join ', ')$separator$($phases[-1])"
            }
            $blockingLabel = "Blocks $($blockedSteps -join ', ')"
            if ($catalogComponents.Count -gt 0) {
                $upgradeLabel = if ($phases.Count -eq 1) { 'upgrade' } else { 'upgrades' }
                $blockingLabel = "Blocks $phaseNames $upgradeLabel"
            }
            $blockingTitle = $blockingLabel
            if (-not $FleetHealth) {
                $blockingTitle = "Resolve this issue before starting the $phaseNames $phaseLabel of the upgrade."
            }
            $encodedTitle = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $blockingTitle
            $encodedLabel = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $blockingLabel
            $impact = "<span class=`"result-upgrade-impact`" title=`"$encodedTitle`">$encodedLabel</span>"
        }
    }
    return @{
        Status = $encodedStatus
        Badge = "<span class=`"$badgeClass`"$badgeTitle>$label</span>"
        Impact = $impact
    }
}
function Format-VcfUpgradePrecheckHtmlResultCard {

    <#
        .SYNOPSIS
        Builds a result row with its status, title, scope, and evidence, matching the browser export's markup and classes
        exactly (.result-row/.result-summary/.badge/.result-name/.result-area/.result-detail).

        .DESCRIPTION
        Uses a native <details>/<summary> pair with evidence stored in an inert template.
        The embedded report script loads evidence when the check opens or before printing.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .PARAMETER Index
        The result's position in the report's results array - used as the row's anchor id
        (#check-<Index>), since a per-domain split can repeat the same CheckId across several
        results, so CheckId alone cannot serve as a unique anchor. Also its severity sort rank.

        .PARAMETER AlphabeticalRank
        The result's position when all results are ordered by check name. Emitted as the row's
        --sort-alpha CSS custom property for the report's Alphabetical sort option.

        .PARAMETER DomainIndexByKey
        Maps each By domain tile key to its tile index. The row's data-domain attribute holds the
        index so the generated per-domain CSS rules can hide it.

        .PARAMETER FleetHealth
        Uses fleet health wording for blocking findings.

        .OUTPUTS
        [String] the <details>...</details> markup for this one result.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter(Mandatory = $true)] [Int]$Index,
        [Parameter(Mandatory = $false)] [Int]$AlphabeticalRank = $Index,
        [Parameter(Mandatory = $false)] [Hashtable]$DomainIndexByKey = @{},
        [Parameter()] [Switch]$FleetHealth
    )

    $baseLabel = if ($Result.DisplayName) { $Result.DisplayName } else { $Result.CheckId }
    $duration = ''
    if ($null -ne $Result.DurationMs) { $duration = Format-VcfUpgradePrecheckHtmlDurationLabel -Milliseconds $Result.DurationMs }

    $scopeLabel = Get-VcfUpgradePrecheckHtmlResultScopeLabel -Result $Result -Title $baseLabel
    $scopeHtml = ''
    if ($scopeLabel.Area) {
        $scopeHtml = " <span class=`"result-area`">($(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $scopeLabel.Area))</span>"
    }
    if ($scopeLabel.Domain) {
        $domainModifier = Get-VcfUpgradePrecheckHtmlDomainPillClass -DomainType $Result.DomainType
        $scopeHtml += " <span class=`"result-domain$domainModifier`">$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $scopeLabel.Domain)</span>"
    }
    if ($scopeLabel.Component) {
        $scopeHtml += " <span class=`"result-domain result-domain-component`">$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $scopeLabel.Component)</span>"
    }
    $optionalDiagnosticHtml = ''
    if ($Result.OptionalDiagnostic) { $optionalDiagnosticHtml = ' <span class="result-optional-diagnostic">Optional diagnostic</span>' }
    $skipReasonHtml = ''
    if ($Result.Status -eq 'Skipped' -and $Result.SkipReasonTag) {
        $skipReasonTitle = if ($Result.Detail) { $Result.Detail } else { $Result.SkipReasonTag }
        $skipReasonHtml = " <span class=`"result-skip-reason`" title=`"$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $skipReasonTitle)`">$(ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Result.SkipReasonTag)</span>"
    }

    $blocking = Test-VcfUpgradePrecheckReportBlockingFlag -Value $Result.Blocking
    $statusMarkup = Format-VcfUpgradePrecheckHtmlResultStatus -Blocking:$blocking -FleetHealth:$FleetHealth.IsPresent -Result $Result
    $blockingAttr = if ($blocking) { 'true' } else { 'false' }
    $encodedLabel = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $baseLabel
    $description = Get-VcfUpgradePrecheckHtmlCheckDescription -Area $Result.Area -DisplayName $baseLabel
    $descriptionClass = ''
    $infoIconHtml = ''
    if ($description) {
        $descriptionClass = ' has-description'
        $infoIconHtml = '<span class="result-info-icon result-description-tip" tabindex="0" data-tooltip="' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $description) + '"><svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="11" x2="12" y2="16"/><circle cx="12" cy="7.5" r="1.3" fill="currentColor" stroke="none"/></svg></span>'
    }

    $detail = [String]$Result.Detail
    if ($Result.CheckId -eq 'esx_server_compatibility') {
        $detail = $detail -creplace '(?:^|\s+)ESX server compatibility snapshot: (?:retrieved [0-9]{4}-[0-9]{2}-[0-9]{2} UTC, [0-9]+ days? old|retrieval date unknown)\.(?=\s+Interop data snapshot: version |$)', ''
    }
    $snapshotHtml = ''
    $snapshot = [Regex]::Match($detail, '(?:^|\s+)Interop data snapshot: version (?<Version>[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{6}) \((?<Source>shipped|downloaded)\), retrieved (?<Time>[0-9]{4}-[0-9]{2}-[0-9]{2} UTC|[A-Za-z]+ [0-9]{1,2}, [0-9]{4} at [0-9]{1,2}:[0-9]{2} [AP]M UTC[+-][0-9]{2}:[0-9]{2})(?<Age>, [0-9]+ days? old\.)$')
    $retrieved = [DateTime]::MinValue
    $dateStyles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if ($snapshot.Success -and [DateTime]::TryParseExact($snapshot.Groups['Version'].Value, 'yyyy.MM.dd-HHmmss', [Globalization.CultureInfo]::InvariantCulture, $dateStyles, [Ref]$retrieved)) {
        $detail = $detail.Substring(0, $snapshot.Index)
        $source = if ($snapshot.Groups['Source'].Value -eq 'shipped') { 'included with VCF Upgrade PreCheck' } else { 'installed update' }
        $label = 'Compatibility data version {0} ({1}), retrieved ' -f $snapshot.Groups['Version'].Value, $source
        $snapshotHtml = '<div class="interop-snapshot">{0}<time datetime="{1}">{2}</time>{3}</div>' -f
            (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label),
            $retrieved.ToString('yyyy-MM-ddTHH:mm:ss.fffK', [Globalization.CultureInfo]::InvariantCulture),
            (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $snapshot.Groups['Time'].Value),
            (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $snapshot.Groups['Age'].Value)
    }
    $detailsHtml = Format-VcfUpgradePrecheckHtmlResultCardDetail -Result $Result -Detail $detail

    $sb = [System.Text.StringBuilder]::new()
    $maintenanceClass = if ($Result.CheckId -eq 'esx_maintenance_readiness') { ' maintenance-result' } else { '' }
    $null = $sb.Append('<details class="result-row').Append($maintenanceClass).Append($descriptionClass).Append('" id="check-').Append($Index).Append('" data-status="').Append($statusMarkup.Status)
    $null = $sb.Append('" data-blocking="').Append($blockingAttr).Append('" data-area="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Result.Area))
    $domainKey = Get-VcfUpgradePrecheckHtmlDomainKey -Result $Result
    $domainAttr = if ($DomainIndexByKey.ContainsKey($domainKey)) { '" data-domain="' + $DomainIndexByKey[$domainKey] } else { '' }
    $null = $sb.Append('" data-name="').Append($encodedLabel).Append($domainAttr).Append('"')
    if ($Result.Area -eq 'vCenter' -and $Result.TargetComponent -and $Result.CheckId -in @('vcenter_detect_vsphere_supervisor',
            'vcenter_vsphere_supervisor_cluster_version', 'vcenter_supervisor_health', 'vcenter_supervisor_upgrade_path', 'vcenter_vkr_compatibility')) {
        $owner = if ($Result.ExecutionManager) { $Result.ExecutionManager } else { $Result.InstanceName }
        $noSupervisor = $Result.Status -eq 'Skipped' -and $Result.Detail -cmatch '^No Supervisor(?:/Workload Management cluster)? is enabled(?: on this vCenter)?\.$|^vSphere Supervisor is not deployed \(no Supervisor clusters found\)\.$'
        $attributes = [Ordered]@{
            'supervisor-check' = $Result.CheckId; 'vcenter' = $Result.TargetComponent; 'vcenter-version' = $Result.VCenterVersion
            'manager' = $owner; 'scope' = $Result.Domain; 'no-supervisor' = ([String]$noSupervisor).ToLowerInvariant()
        }
        foreach ($attribute in $attributes.Keys) {
            $null = $sb.Append(' data-').Append($attribute).Append('="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $attributes[$attribute])).Append('"')
        }
    }
    $null = $sb.Append(' style="--sort-severity:').Append($Index).Append(';--sort-alpha:').Append($AlphabeticalRank).Append('"><summary class="result-summary">').Append($infoIconHtml)
    $null = $sb.Append($statusMarkup.Badge)
    $null = $sb.Append('<span class="result-name"><span class="result-name-text" title="').Append($encodedLabel).Append('">').Append($encodedLabel).Append('</span>')
    $null = $sb.Append($scopeHtml).Append($optionalDiagnosticHtml).Append($skipReasonHtml).Append($statusMarkup.Impact).Append('</span>')
    $null = $sb.Append('<span class="result-chevron">&#9660;</span></summary><template class="result-detail-template"><dl class="result-detail open">').Append($detailsHtml)
    if ($snapshotHtml -or $duration) {
        $null = $sb.Append('<div class="check-result-footer">').Append($snapshotHtml)
        if ($duration) {
            $null = $sb.Append('<div class="check-duration-badge">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $duration)).Append('</div>')
        }
        $null = $sb.Append('</div>')
    }
    $null = $sb.Append('</dl></template></details>')
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlAreaOrder {

    <#
        .SYNOPSIS
        Returns the report's component (Area) names in display order.

        .DESCRIPTION
        Mirrors AREA_ORDER in Tools/ui/filters.js, which drives both the downloaded report's
        component tiles and its result ordering.

        .OUTPUTS
        [String[]] the area names, first to last.

        .EXAMPLE
        $areas = Get-VcfUpgradePrecheckHtmlAreaOrder
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param ()

    return [String[]]@('Aria Suite', 'ESX', 'VCF Management Services', 'NSX', 'SDDC Manager', 'vCenter', 'vSAN', 'Custom')
}
function Get-VcfUpgradePrecheckHtmlSortedResult {

    <#
        .SYNOPSIS
        Orders results the way the downloaded report does: by status, then blocking first, then area.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.sortResultsForDisplay (default mode) in Tools/ui/report-render.js, using
        the STATUS_ORDER and AREA_ORDER tables from Tools/ui/filters.js. Unknown statuses and areas
        sort last, and the sort is stable so ties keep report order.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects, in report order.

        .OUTPUTS
        [Object[]] the results in display order.

        .EXAMPLE
        $ordered = Get-VcfUpgradePrecheckHtmlSortedResult -Results @($Report.results)
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $statusOrder = @{ Fail = 0; Warning = 1; Error = 2; Pass = 3; Skipped = 4 }
    $areaOrder = @{}
    $areaNames = @(Get-VcfUpgradePrecheckHtmlAreaOrder)
    for ($areaIndex = 0; $areaIndex -lt $areaNames.Count; $areaIndex++) { $areaOrder[$areaNames[$areaIndex]] = $areaIndex }

    $sortKeys = @(
        @{ Expression = { if ($statusOrder.ContainsKey([String]$_.Status)) { $statusOrder[[String]$_.Status] } else { 99 } } }
        @{ Expression = { if (Test-VcfUpgradePrecheckReportBlockingFlag -Value $_.Blocking) { 0 } else { 1 } } }
        @{ Expression = { if ($areaOrder.ContainsKey([String]$_.Area)) { $areaOrder[[String]$_.Area] } else { 99 } } }
    )
    return @($Results | Sort-Object -Stable -Property $sortKeys)
}
function Get-VcfUpgradePrecheckHtmlAlphabeticalRank {

    <#
        .SYNOPSIS
        Returns each result's position when ordered by check name, A to Z.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.sortResultsForDisplay's "alphabetical" mode in Tools/ui/report-render.js
        (DisplayName, falling back to CheckId, case-insensitive). The sort is stable so ties keep
        report order.

        .PARAMETER Results
        Array of VcfUpgradePrecheck.Result objects, in the order they are rendered.

        .OUTPUTS
        [Int[]] one rank per input result, at the same index as that result.

        .EXAMPLE
        $ranks = Get-VcfUpgradePrecheckHtmlAlphabeticalRank -Results $results
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results
    )

    $ranks = [Int[]]::new($Results.Count)
    if ($Results.Count -eq 0) { return , $ranks }

    $labels = @($Results | ForEach-Object { if ($_.DisplayName) { [String]$_.DisplayName } else { [String]$_.CheckId } })
    $rank = 0
    foreach ($position in @(0..($Results.Count - 1) | Sort-Object -Stable -Property @{ Expression = { $labels[$_] } })) {
        $ranks[$position] = $rank++
    }
    return , $ranks
}
function Format-VcfUpgradePrecheckHtmlSortControl {

    <#
        .SYNOPSIS
        Builds the Severity/Alphabetical sort selector for the static HTML report.

        .DESCRIPTION
        An Expand all checkbox followed by two radio inputs with label buttons, matching
        buildExportSortControlHtml() in Tools/ui/export.js and the live toolbar order. The choices are applied by CSS in Tools/vcf-upgrade-precheck-ui.html: each result row carries
        --sort-severity and --sort-alpha ranks and the checked radio selects which one drives the
        row's flex order, and Expand all forces every row's <details> content visible.

        .OUTPUTS
        [String] the sort control markup.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $options = @(
        @{ Mode = 'severity'; Label = 'Severity'; Title = 'Most serious statuses first: blocking failures, non-blocking failures, warnings, errors, passed checks, then skipped checks'; Checked = ' checked' }
        @{ Mode = 'alphabetical'; Label = 'Alphabetical'; Title = 'Order check results by check name, A to Z'; Checked = '' }
    )
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="result-sort-group export-sort-group" role="group" aria-label="Result details">')
    $null = $sb.Append('<input type="checkbox" class="export-sort-input" id="export-expand-all">')
    $null = $sb.Append('<label class="result-sort-option" for="export-expand-all" title="Open every result''s details at once">Expand all</label></div>')
    $null = $sb.Append('<div class="result-sort-group export-sort-group" role="radiogroup" aria-label="Sort results by"><span>Sort by:</span>')
    foreach ($option in $options) {
        $null = $sb.Append('<input type="radio" class="export-sort-input" name="export-sort" id="export-sort-').Append($option.Mode).Append('"').Append($option.Checked).Append('>')
        $null = $sb.Append('<label class="result-sort-option" for="export-sort-').Append($option.Mode).Append('" title="').Append($option.Title).Append('">').Append($option.Label).Append('</label>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlSkipGroupStart {

    <#
        .SYNOPSIS
        Builds the opening markup and collapsed summary for the skipped checks.

        .PARAMETER Results
        Display-ordered findings, with skipped checks at the end.

        .PARAMETER SkippedCount
        Number of skipped checks at the end of Results.

        .OUTPUTS
        [String] Opening disclosure markup, or an empty string when no checks were skipped.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Results,
        [Parameter(Mandatory = $true)] [Int]$SkippedCount
    )

    if ($SkippedCount -eq 0) { return '' }
    $title = 'These checks were skipped. Each result explains why and whether action is needed.'
    $names = [Collections.Generic.List[String]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $allNotDeployed = $true
    for ($index = $Results.Count - $SkippedCount; $index -lt $Results.Count; $index++) {
        if ($Results[$index].SkipReasonTag -cnotmatch '^(.+) not deployed$') {
            $allNotDeployed = $false
            break
        }
        if ($seen.Add($Matches[1])) { $names.Add($Matches[1]) }
    }
    if ($allNotDeployed) {
        $verb = if ($names.Count -eq 1) { 'was' } else { 'were' }
        $title = "Checks not applicable because $($names -join ', ') $verb not found : no action required"
    }
    $encodedTitle = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $title
    $countLabel = if ($SkippedCount -eq 1) { '1 check' } else { "$SkippedCount checks" }
    $rank = $Results.Count
    return "<details class=`"result-row skip-group`" style=`"--sort-severity:${rank};--sort-alpha:$rank`"><summary class=`"result-summary`"><span class=`"badge Skipped`">Skipped</span><span class=`"result-name`"><span class=`"result-name-text`">$encodedTitle</span></span><span class=`"skip-group-count`">$countLabel</span><span class=`"result-chevron`">&#9660;</span></summary><div class=`"skip-group-body`">"
}
function Format-VcfUpgradePrecheckHtmlDocument {

    <#
        .SYNOPSIS
        Assembles the full static HTML document for a precheck run report.

        .DESCRIPTION
        Wraps <main> (run summary/tiles/search/results) in a
        div#top.export-layout, matching Tools/vcf-upgrade-precheck-ui.html's buildHtmlExportContent() body
        structure and CSS ordering exactly, so the two reports lay out identically.

        .PARAMETER Report
        The report object from ConvertTo-VcfUpgradePrecheckReportJson.

        .PARAMETER Title
        Document title, not yet HTML-encoded - this function encodes it once for the <title>.

        .PARAMETER Theme
        Either 'light' or 'dark'. Matches Tools/vcf-upgrade-precheck-ui.html's own body.light CSS toggle so
        the static report opens in the same theme the user last chose there. Defaults to 'light'
        for readable contrast when no preference has been saved yet.

        .PARAMETER Writer
        Optional caller-owned writer receiving the header, each result card, and the footer.
        .OUTPUTS
        [String] The complete document when Writer is omitted; otherwise no output.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlDocument -Report $report -Title 'VCF Upgrade PreCheck Report'
        .NOTES
        A supplied writer remains caller-owned. Streaming retains at most one formatted result card.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Report,
        [Parameter(Mandatory = $true)] [String]$Title,
        [Parameter(Mandatory = $false)] [ValidateSet('light', 'dark')] [String]$Theme = 'light',
        [Parameter()] [IO.TextWriter]$Writer
    )

    $evidence = Get-VcfUpgradePrecheckReportEvidence -ForHtml -IncludeResults -Results @($Report.results)
    $results = @(Get-VcfUpgradePrecheckHtmlSortedResult -Results $evidence.Results)
    $alphabeticalRanks = Get-VcfUpgradePrecheckHtmlAlphabeticalRank -Results $results
    $encodedTitle = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Title
    $bodyClass = if ($Theme -eq 'dark') { '' } else { ' class="light"' }
    $nonce = New-VcfUpgradePrecheckReportNonce
    $domainTiles = @(Get-VcfUpgradePrecheckHtmlDomainTile -Results $results)
    $fleetHealth = $Report.scope.environmentType -eq 'VCF9.1'
    $domainIndexByKey = @{}
    for ($index = 0; $index -lt $domainTiles.Count; $index++) { $domainIndexByKey[$domainTiles[$index].Key] = $index }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<!DOCTYPE html><html lang="en">')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlDocumentHead -Title $encodedTitle -Nonce $nonce -DomainCss (Get-VcfUpgradePrecheckHtmlDomainCss -DomainTile $domainTiles)))
    $toolVersionHtml = if ($Report.toolVersion) { '<span class="version-badge">' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.toolVersion) + '</span>' } else { '' }
    $null = $sb.Append('<body').Append($bodyClass).Append('><header><div class="header-title"><h1>VCF Upgrade PreCheck</h1>').Append($toolVersionHtml).Append('</div></header>')
    $null = $sb.Append('<div id="top" class="export-layout"><main>')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRunSummary -Report $Report -Evidence $evidence -DomainTile $domainTiles))
    $null = $sb.Append('<div class="results-toolbar">').Append((Format-VcfUpgradePrecheckHtmlSortControl)).Append((Format-VcfUpgradePrecheckHtmlSearch)).Append('</div>')
    $null = $sb.Append('<details class="filter-hidden-summary" id="filter-hidden-summary" hidden><summary id="filter-hidden-summary-text"></summary><ul id="filter-hidden-summary-list"></ul></details>')
    $null = $sb.Append('<div id="results" data-vcenter="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.vcenterFqdn))
    $null = $sb.Append('" data-vcenter-version="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.vcenterVersion))
    $null = $sb.Append('" data-destination="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Report.scope.requestedVcfDestinationRelease)).Append('">')
    if ($null -ne $Writer) { $Writer.Write($sb.ToString()); $null = $sb.Clear() }
    $skippedCount = $evidence.Summary.skipped
    $firstSkippedIndex = $results.Count - $skippedCount
    for ($index = 0; $index -lt $results.Count; $index++) {
        if ($index -eq $firstSkippedIndex) {
            $groupStart = Format-VcfUpgradePrecheckHtmlSkipGroupStart -Results $results -SkippedCount $skippedCount
            if ($null -ne $Writer) { $Writer.Write($groupStart) } else { $null = $sb.Append($groupStart) }
        }
        $card = Format-VcfUpgradePrecheckHtmlResultCard -Result $results[$index] -Index $index -AlphabeticalRank $alphabeticalRanks[$index] -DomainIndexByKey $domainIndexByKey -FleetHealth:$fleetHealth
        if ($null -ne $Writer) { $Writer.Write($card) } else { $null = $sb.Append($card) }
    }
    if ($skippedCount -gt 0) { $null = $sb.Append('</div></details>') }
    $null = $sb.Append('<div class="results-showing">Showing ').Append($results.Count).Append(' of ').Append($results.Count).Append(' checks</div>')
    $null = $sb.Append('</div>')
    if (@($Report.extensionDiagnostics).Count -gt 0) {
        $null = $sb.Append('<h2>Partner Extension Diagnostics</h2><div class="extension-diagnostics">')
        foreach ($diagnostic in @($Report.extensionDiagnostics)) {
            $label = if ($diagnostic.id) { $diagnostic.id } else { $diagnostic.packagePath }
            $null = $sb.Append('<section><h3>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</h3>')
            $null = $sb.Append('<p>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $diagnostic.state)).Append('</p><ul>')
            foreach ($issue in @($diagnostic.issues)) {
                $location = @($issue.sourceFile, $issue.propertyPath) | Where-Object { $_ }
                $issueText = if ($location.Count -gt 0) { ($location -join ': ') + ': ' + $issue.message } else { $issue.message }
                $null = $sb.Append('<li>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $issueText)).Append('</li>')
            }
            $null = $sb.Append('</ul></section>')
        }
        $null = $sb.Append('</div>')
    }
    $null = $sb.Append('</main>')
    $null = $sb.Append('</div>').Append((Format-VcfUpgradePrecheckHtmlFilterScriptTag -Nonce $nonce)).Append('</body></html>')
    if ($null -ne $Writer) { $Writer.Write($sb.ToString()); return }
    return $sb.ToString()
}
function Publish-VcfUpgradePrecheckFinalReportFile {

    <#
        .SYNOPSIS
        Renames a completed run's findings JSON to its completion timestamp and writes the matching HTML report.

        .DESCRIPTION
        Shared by every run mode so each completed run leaves the same pair of files. Each step is
        best-effort: a failed rename or HTML export is logged as a warning and never fails the run,
        and the HTML file is named after whichever JSON path survives so the pair always matches.

        .PARAMETER Report
        The finalized report object, as built by ConvertTo-VcfUpgradePrecheckReportJson.

        .PARAMETER ReportPath
        Path of the findings JSON written for this run.

        .PARAMETER RunId
        Run identifier embedded in the findings filename.

        .OUTPUTS
        [String] the findings JSON path after any rename.

        .EXAMPLE
        $reportPath = Publish-VcfUpgradePrecheckFinalReportFile -Report $finalReport -ReportPath $reportPath -RunId $runId
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Report,
        [Parameter(Mandatory = $true)] [String]$ReportPath,
        [Parameter(Mandatory = $true)] [String]$RunId
    )

    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and $env:VCF_UPGRADE_PRECHECK_PROCESS_BATCH_FINAL -ceq 'false') { return $ReportPath }
    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $RunId) { return $ReportPath }

    try {
        $timestampedReportPath = Get-VcfUpgradePrecheckTimestampedReportPath -Path $ReportPath -RunId $RunId -CompletedAt (Get-Date)
        if ($timestampedReportPath -ne $ReportPath) {
            Rename-Item -LiteralPath $ReportPath -NewName (Split-Path -Path $timestampedReportPath -Leaf) -Force -ErrorAction Stop
            $ReportPath = $timestampedReportPath
            Write-LogMessage -Type INFO -Message "Report renamed to `"$ReportPath`" for easier lookup."
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not rename the findings report to a timestamp-based name: $($_.Exception.Message)"
    }

    try {
        $reportLeaf = Split-Path -Path $ReportPath -Leaf
        $htmlLeaf = if ($reportLeaf -match '-findings\.json$') {
            $reportLeaf -replace '-findings\.json$', '-report.html'
        } else {
            $reportLeaf -replace '^run-(.+)\.json$', 'report-$1.html'
        }
        $htmlPath = Export-VcfUpgradePrecheckReportHtml -FindingsPath $ReportPath -Report $Report -Path (Join-Path -Path (Split-Path -Path $ReportPath -Parent) -ChildPath $htmlLeaf)
        Write-LogMessage -Type INFO -Message "HTML report written to `"$htmlPath`"."
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not generate the HTML report: $($_.Exception.Message)"
    }

    return $ReportPath
}
function Export-VcfUpgradePrecheckReportHtml {

    <#
        .SYNOPSIS
        Writes a self-contained, static HTML report for a precheck run - no server required.

        .DESCRIPTION
        Consumes the same $Report object ConvertTo-VcfUpgradePrecheckReportJson already produces (run
        id, SDDC Manager FQDN, vcfVersion, summary, results[]), so there is exactly one source of
        truth for report data rather than a second parallel data-shaping path. Composed from small
        Format-VcfUpgradePrecheckHtml* helpers (nav/summary/rows/cards), each independently testable, whose
        markup and CSS classes mirror Tools/vcf-upgrade-precheck-ui.html's own exported HTML report exactly.
        Every dynamic value is routed through ConvertTo-VcfUpgradePrecheckHtmlEncoded before being
        interpolated. Carries a single nonce-bearing script for chip filters, search, and deferred
        check details under a Content-Security-Policy that blocks every other script. Sorting and
        tile filters use CSS; native disclosures load their evidence when opened.

        .PARAMETER Report
        The report object from ConvertTo-VcfUpgradePrecheckReportJson.

        .PARAMETER FindingsPath
        Optional path to the current run's archived findings. The report uses its directory to find the previous run.

        .PARAMETER Path
        Destination .html file path. Parent directory is created if missing.

        .PARAMETER Title
        Optional document title override. Defaults to "VCF Upgrade PreCheck Report - <SddcManagerFqdn> -
        <RunId>".

        .PARAMETER Theme
        Either 'light' or 'dark'. When omitted, resolved from the browser's saved preference via
        Get-VcfUpgradePrecheckThemePreference so this static report opens in the same theme as the browser
        report, rather than always falling back to the CSS default (light).

        .OUTPUTS
        [String] the path written.

        .EXAMPLE
        Export-VcfUpgradePrecheckReportHtml -Report $report -Path "$env:VcfUpgradePrecheckBaseDirectory\Findings\report.html"
        .NOTES
        Resolves filesystem provider paths and releases the writer on every exit.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Report,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Path,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Title = '',
        [Parameter(Mandatory = $false)] [ValidateSet('', 'light', 'dark')] [String]$Theme = '',
        [Parameter()] [String]$FindingsPath
    )

    $parentDirectory = Split-Path -Parent $Path
    if ($parentDirectory -and -not (Test-Path -LiteralPath $parentDirectory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parentDirectory -Force
    }

    $resolvedTitle = $Title
    if ([String]::IsNullOrWhiteSpace($resolvedTitle)) {
        $resolvedTitle = "VCF Upgrade PreCheck Report - $($Report.sddcManagerFqdn) - $($Report.runId)"
    }

    $resolvedTheme = $Theme
    if ([String]::IsNullOrWhiteSpace($resolvedTheme)) {
        $resolvedTheme = Get-VcfUpgradePrecheckThemePreference
    }

    if ($FindingsPath -and -not $Report.readinessDelta) {
        $delta = Get-VcfUpgradePrecheckSavedReportDelta -FindingsPath $FindingsPath -Report $Report
        if ($null -ne $delta) {
            if ($Report -is [Collections.IDictionary]) { $Report = [PSCustomObject]$Report } else { $Report = $Report.PSObject.Copy() }
            Add-Member -InputObject $Report -NotePropertyName readinessDelta -NotePropertyValue $delta -Force
        }
    }

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $writer = [IO.StreamWriter]::new($resolvedPath, $false, [Text.UTF8Encoding]::new($false), 65536)
    try {
        Format-VcfUpgradePrecheckHtmlDocument -Report $Report -Title $resolvedTitle -Theme $resolvedTheme -Writer $writer
        $writer.WriteLine()
    } finally { $writer.Dispose() }

    return $Path
}

#endregion Reporting
