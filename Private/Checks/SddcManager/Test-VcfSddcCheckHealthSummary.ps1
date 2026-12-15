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
function Invoke-VcfUpgradePrecheckHealthSummaryRequest {

    <#
        .SYNOPSIS
        Bounds one SDDC Manager health-summary or service SDK request.

        .DESCRIPTION
        Runs an SDK request in a separate runspace with the connected server passed explicitly.
        The SDK cmdlets do not expose a request timeout parameter.

        .PARAMETER Connection
        The connected SDDC Manager server, when available.

        .PARAMETER Id
        Health-summary or task identifier for status and task requests.

        .PARAMETER Operation
        Start, Status, Task, or read-only Services.

        .PARAMETER Spec
        Health-summary specification for Start.

        .PARAMETER TimeoutSeconds
        Maximum wall-clock time for one request.

        .OUTPUTS
        [PSObject] The SDK response.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Status -Id 'task-1' -TimeoutSeconds 120
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Connection = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Id = '',
        [Parameter(Mandatory = $true)] [ValidateSet('Start', 'Status', 'Task', 'Services')] [String]$Operation,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Spec = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$TimeoutSeconds = 120
    )

    if ($Operation -eq 'Services' -and $null -eq $Connection) {
        throw [InvalidOperationException]::new('Direct service requests require an explicit owning manager connection.')
    }
    $request = {
        Param ($requestOperation, $requestConnection, $requestId, $requestSpec)
        Import-Module -Name VMware.Sdk.Vcf.SddcManager -ErrorAction Stop
        $serverParams = @{}
        if ($null -ne $requestConnection) { $serverParams['Server'] = $requestConnection }
        switch ($requestOperation) {
            'Services' { Invoke-VcfGetVcfServices @serverParams -ErrorAction Stop }
            'Start' { Invoke-VcfStartHealthCheck -HealthSummarySpec $requestSpec @serverParams -ErrorAction Stop }
            'Status' { Invoke-VcfGetHealthCheckStatus -Id $requestId @serverParams -ErrorAction Stop }
            'Task' { Invoke-VcfGetTask -Id $requestId @serverParams -ErrorAction Stop }
        }
    }
    try {
        return Invoke-VcfUpgradePrecheckWithTimeout -ScriptBlock $request -ArgumentList @($Operation, $Connection, $Id, $Spec) -TimeoutSeconds $TimeoutSeconds
    } catch [System.TimeoutException] {
        throw [System.TimeoutException]::new("Health summary $Operation request exceeded $TimeoutSeconds seconds.", $_.Exception)
    }
}
function Resolve-VcfUpgradePrecheckInProgressHealthCheckId {

    <#
        .SYNOPSIS
        Extracts an already-running health-summary task's Id from
        Invoke-VcfStartHealthCheck's OPERATION_IN_PROGRESS error message, if present.

        .DESCRIPTION
        SDDC Manager permits only one health-summary task at a time and rejects concurrent requests
        with an OPERATION_IN_PROGRESS error. Parses the active task GUID from the exception message
        so execution can attach to and poll the running task.

        .PARAMETER ErrorMessage
        The exception message text to check (Invoke-VcfStartHealthCheck's $_.Exception.Message).

        .OUTPUTS
        [String] the in-progress task's Id, or $null if ErrorMessage does not match an
        OPERATION_IN_PROGRESS error.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$ErrorMessage
    )

    if ([String]::IsNullOrWhiteSpace($ErrorMessage) -or $ErrorMessage -notmatch 'OPERATION_IN_PROGRESS') {
        return $null
    }

    $match = [Regex]::Match($ErrorMessage, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
    if ($match.Success) {
        return $match.Value
    }
    return $null
}
function New-VcfUpgradePrecheckHealthSummarySpec {

    <#
        .SYNOPSIS
        Builds the explicit HealthSummarySpec submitted by Test-VcfSddcCheckHealthSummary.

        .DESCRIPTION
        Constructs a HealthSummarySpec with all 11 health-check categories enabled, Force set to $false,
        SkipKnownHostCheck set to $false, and SummaryReport set to $true.

        Scopes the check to IncludeAllDomains and IncludeFreeHosts. Omits obsolete parameters to maintain
        compatibility with the API schema.

        .OUTPUTS
        [PSObject] a VMware.Bindings.Vcf.SddcManager.Model.HealthSummarySpec.

        .EXAMPLE
        New-VcfUpgradePrecheckHealthSummarySpec

        .NOTES
        Preserves the native active-workflow guard and SSH known-host verification.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ()

    $config = Initialize-VcfHealthSummaryConfig -Force $false -SkipKnownHostCheck $false
    $includeItems = Initialize-VcfHealthSummaryIncludeItems -SummaryReport $true
    $option = Initialize-VcfHealthSummaryOption -Config $config -Include $includeItems

    $scope = Initialize-VcfHealthSummaryScope -IncludeAllDomains $true -IncludeFreeHosts $true

    $healthChecks = Initialize-VcfHealthChecks -ServicesHealth $true -NtpHealth $true -GeneralHealth $true `
        -CertificateHealth $true -PasswordHealth $true -ConnectivityHealth $true -ComputeHealth $true `
        -StorageHealth $true -DnsHealth $true -HardwareCompatibilityHealth $true -VersionHealth $true

    return Initialize-VcfHealthSummarySpec -Options $option -Scope $scope -HealthChecks $healthChecks
}
function Write-VcfUpgradePrecheckHealthSummaryProgress {

    <#
        .SYNOPSIS
        Reports Test-VcfSddcCheckHealthSummary's poll progress via Write-VcfUpgradePrecheckSubProgress.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, passed straight through to Write-VcfUpgradePrecheckSubProgress.

        .PARAMETER Attempt
        1-based poll attempt number so far (0 before the first poll).

        .PARAMETER MaxAttempts
        The check's MaxPollAttempts, used as the sub-progress Total.

        .PARAMETER Status
        The health-summary task's current Status string. May be blank/whitespace before SDDC
        Manager assigns one.

        .PARAMETER StartedAt
        When Test-VcfSddcCheckHealthSummary started, used to compute elapsed time for the label.

        .PARAMETER SubTasks
        Best-effort per-category sub-task detail from Get-VcfUpgradePrecheckHealthSummarySubTaskList (each
        with Name/Status), used to append a "N/M sub-tasks complete" count - and, once any have
        failed, their names - to the label. Empty/$null if none were resolved.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Int]$Attempt,
        [Parameter(Mandatory = $true)] [Int]$MaxAttempts,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Status,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject[]]$SubTasks = @()
    )

    $elapsed = (Get-Date) - $StartedAt
    $elapsedText = "{0}m {1}s" -f [Int][Math]::Floor($elapsed.TotalMinutes), $elapsed.Seconds
    $statusText = if ([String]::IsNullOrWhiteSpace($Status)) { 'starting' } else { $Status }
    $label = "Health-summary task status: $statusText (elapsed $elapsedText)"

    $subTasks = @($SubTasks | Where-Object { $_ })
    if ($subTasks.Count -gt 0) {
        $completeCount = @($subTasks | Where-Object { $_.Status -match 'SUCCE|COMPLET|FAIL' }).Count
        $label += " - $completeCount/$($subTasks.Count) sub-tasks complete"
        $failedNames = @($subTasks | Where-Object { $_.Status -match 'FAIL' } | ForEach-Object { $_.Name })
        if ($failedNames.Count -gt 0) {
            $label += ", failed: $($failedNames -join ', ')"
        }
    }

    Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $Attempt -Total $MaxAttempts -Label $label -Unit 'poll attempts'
}
function Get-VcfUpgradePrecheckHealthSummarySubTaskList {

    <#
        .SYNOPSIS
        Queries health-summary sub-tasks via SDDC Manager's task system.

        .DESCRIPTION
        Retrieves category-level sub-tasks (Task.SubTasks) associated with the health-summary task Id
        using Invoke-VcfGetTask. Provides sub-task status details for logging and progress reporting.

        Returns an empty array if the task Id is not found or if the query fails.

        .PARAMETER Id
        The health-summary task's Id.

        .PARAMETER Connection
        The connected SDDC Manager server, when available.

        .PARAMETER Coverage
        Optional state that records whether a nonempty list of readable categories was returned.

        .PARAMETER RequestTimeoutSeconds
        Maximum wall-clock time for the task request.

        .OUTPUTS
        [PSObject[]] Readable sub-tasks, or an empty array.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Connection = $null,
        [Parameter()] [Hashtable]$Coverage,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Id,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds = 120
    )

    if ($null -ne $Coverage) { $Coverage.Complete = $false }
    try {
        $task = Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Task -Id $Id -Connection $Connection -TimeoutSeconds $RequestTimeoutSeconds
        $items = $task.SubTasks
        if ($items -isnot [Collections.IList] -or $items.Count -eq 0) { return @() }
        $rows = @($items | Where-Object { $_.Name -is [String] -and -not [String]::IsNullOrWhiteSpace($_.Name) })
        if ($null -ne $Coverage) { $Coverage.Complete = $rows.Count -eq $items.Count }
        return $rows
    } catch {
        return @()
    }
}
function Get-VcfUpgradePrecheckHealthSummarySubTaskRowStatus {

    <#
        .SYNOPSIS
        Maps a health-summary sub-task status to the Pass/Warning/Fail row vocabulary.

        .PARAMETER Status
        The sub-task Status string reported by SDDC Manager.

        .OUTPUTS
        [String] Fail for failed statuses, Pass for successful or completed statuses, otherwise Warning.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$Status
    )

    if ($Status -match '^\s*(FAIL(?:ED)?|COMPLETED[ _]WITH[ _]FAILURE)\s*$') { return 'Fail' }
    if ($Status -match '^\s*(SUCCESS(?:FUL)?|SUCCEEDED|COMPLETED(?:[ _]WITH[ _]SUCCESS)?)\s*$') { return 'Pass' }
    return 'Warning'
}
function Get-VcfUpgradePrecheckHealthSummarySubTaskSignature {

    <#
        .SYNOPSIS
        Builds a comparable signature of sub-task name/status pairs for stall detection.

        .DESCRIPTION
        Joins each sub-task's Name and Status into a single sorted string so
        Test-VcfSddcCheckHealthSummary can detect when consecutive polls report no change to an
        in-progress sub-task. Unchanged status does not establish whether the task is progressing.

        .PARAMETER SubTasks
        Sub-tasks from Get-VcfUpgradePrecheckHealthSummarySubTaskList. Returns an empty string if empty/$null.

        .OUTPUTS
        [String] the sub-task signature, or an empty string when no sub-tasks are available.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject[]]$SubTasks = @()
    )

    $subTasks = @($SubTasks | Where-Object { $_ } | Sort-Object -Property Name)
    if ($subTasks.Count -eq 0) {
        return ''
    }
    return (($subTasks | ForEach-Object { "$($_.Name):$($_.Status)" }) -join '|')
}
function Write-VcfUpgradePrecheckHealthSummarySubTaskLog {

    <#
        .SYNOPSIS
        Logs health-summary sub-task names and statuses.

        .PARAMETER SubTasks
        Sub-tasks from Get-VcfUpgradePrecheckHealthSummarySubTaskList. No-ops if empty/$null.

        .OUTPUTS
        None.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject[]]$SubTasks = @()
    )

    foreach ($subTask in @($SubTasks | Where-Object { $_ })) {
        Write-LogMessage -Type DEBUG -Message "Health-summary sub-task `"$($subTask.Name)`": $($subTask.Status)."
    }
}
function Get-VcfUpgradePrecheckHealthSummaryStatePath {
    <#
        .SYNOPSIS
        Resolves a supervised run's manager-specific collection record.
        .DESCRIPTION
        Uses a hashed endpoint identity inside the supervisor's private directory.
        .PARAMETER Context
        Owning manager context.
        .PARAMETER RunId
        Scan identity; persistence requires a matching supervisor identity.
        .EXAMPLE
        $path = Get-VcfUpgradePrecheckHealthSummaryStatePath -Context $context -RunId $runId
        .OUTPUTS
        [String] Record path, or empty for an unsupervised invocation.
        .NOTES
        Linked directories and records are rejected before reading or writing.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$RunId = ''
    )

    if ([String]::IsNullOrWhiteSpace($RunId) -or $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -cne $RunId -or
        $env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN -cne $RunId) { return '' }
    $root = $env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_ROOT
    if ([String]::IsNullOrWhiteSpace($root)) { throw [IO.InvalidDataException]::new('The health-summary state directory is missing.') }
    $directory = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $root -Force
    $identity = [Text.Encoding]::UTF8.GetBytes($Context.SddcManagerFqdn.ToLowerInvariant())
    $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($identity))
    $path = Join-Path -Path $directory.FullName -ChildPath "$key.json"
    if (Test-Path -LiteralPath $path) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $path }
    return $path
}
function Initialize-VcfUpgradePrecheckDeferredHealthSummary {
    <#
        .SYNOPSIS
        Starts selected health collection without waiting for completion.
        .DESCRIPTION
        Reuses run-owned task evidence across process batches and captures direct service health.
        Startup failures remain attached to this check while independent checks continue.
        .PARAMETER CheckId
        Checks selected in this invocation.
        .PARAMETER Context
        Connected owning manager context.
        .PARAMETER MaxPollAttempts
        Poll budget used to establish the collection deadline; zero uses the default.
        .PARAMETER RunId
        Current scan identity.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckDeferredHealthSummary -Context $context -CheckId $checkIds -RunId $runId
        .NOTES
        The remote workflow continues if the local scan is canceled, matching synchronous collection behavior.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [AllowEmptyCollection()] [String[]]$CheckId = @(),
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [ValidateRange(0, 60)] [Int]$MaxPollAttempts = 0,
        [Parameter()] [AllowEmptyString()] [String]$RunId = ''
    )

    if ($Context.PSObject.Properties['DeferredHealthSummary']) { return }
    if ('sddc_check_health_summary' -notin $CheckId -and
        ([String]::IsNullOrWhiteSpace($RunId) -or $env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN -cne $RunId)) { return }
    $state = [PSCustomObject]@{
        Version = 1; RunId = $RunId; Manager = $Context.SddcManagerFqdn
        StartedAt = [DateTime]::UtcNow; Deadline = [DateTime]::UtcNow
        Task = $null; ErrorDetail = $null; ServiceRows = @()
    }
    $Context | Add-Member -NotePropertyName DeferredHealthSummary -NotePropertyValue $state
    $path = ''
    try {
        $path = Get-VcfUpgradePrecheckHealthSummaryStatePath -Context $Context -RunId $RunId
        if ($path -and (Test-Path -LiteralPath $path)) {
            $saved = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($saved.Version -ne 1 -or $saved.RunId -cne $RunId -or $saved.Manager -ine $Context.SddcManagerFqdn -or
                ($null -eq $saved.ErrorDetail -and [String]::IsNullOrWhiteSpace([String]$saved.Task.Id)) -or
                [DateTime]$saved.Deadline -lt [DateTime]$saved.StartedAt) {
                throw [IO.InvalidDataException]::new('Health-summary state does not match this run and manager.')
            }
            $Context.DeferredHealthSummary = $saved
            Write-LogMessage -Type INFO -Message "Resuming health-summary collection for $($state.Manager); independent checks can continue."
            return
        }
        if ($MaxPollAttempts -eq 0) { $MaxPollAttempts = 24 }
        $state.Deadline = $state.StartedAt.AddSeconds(15 + (30 * ($MaxPollAttempts - 1)))
        if ($path) {
            $state.ErrorDetail = [PSCustomObject]@{ Message = 'Health-summary submission was interrupted before its task ID was committed. Review the running task in SDDC Manager.'; FullDetail = '' }
            $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value ($state | ConvertTo-Json -Depth 20 -Compress) -CommittedLength 0 -Reset
            $state.ErrorDetail = $null
        }
        try {
            $spec = New-VcfUpgradePrecheckHealthSummarySpec
            $submitted = Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Start -Spec $spec -Connection $Context.SddcManagerConnection
            if ([String]::IsNullOrWhiteSpace([String]$submitted.Id)) { throw [IO.InvalidDataException]::new('Health-summary submission returned no task ID.') }
            $state.Task = [PSCustomObject]@{ Id = [String]$submitted.Id; Status = [String]$submitted.Status }
        } catch {
            $taskId = Resolve-VcfUpgradePrecheckInProgressHealthCheckId -ErrorMessage $_.Exception.Message
            if ([String]::IsNullOrWhiteSpace($taskId)) { $state.ErrorDetail = Get-VcfExceptionDetail -ErrorRecord $_ }
            else { $state.Task = [PSCustomObject]@{ Id = $taskId; Status = '' } }
        }
        $state.ServiceRows = @(Get-VcfUpgradePrecheckSddcServiceHealthRow -Context $Context)
        if ($path) {
            $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value ($state | ConvertTo-Json -Depth 20 -Compress) -CommittedLength 0 -Reset
            Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $path
        }
        if ($null -eq $state.ErrorDetail) {
            Write-LogMessage -Type INFO -Message "Health-summary collection started for $($state.Manager); continuing independent checks."
        } else { Write-LogMessage -Type WARNING -Message "Health-summary submission failed for $($state.Manager): $($state.ErrorDetail.Message)" }
    } catch {
        $state.ErrorDetail = Get-VcfExceptionDetail -ErrorRecord $_
        $Context.DeferredHealthSummary = $state
        Write-LogMessage -Type WARNING -Message "Health-summary preparation failed for $($state.Manager): $($state.ErrorDetail.Message)"
    }
}
function Get-VcfUpgradePrecheckDeferredHealthSummaryResult {
    <#
        .SYNOPSIS
        Collects a previously submitted health task within its remaining wait budget.
        .DESCRIPTION
        Always refreshes status once, including after the deadline, without restarting collection.
        .PARAMETER Context
        Owning context containing deferred collection state.
        .PARAMETER DisplayName
        Check display name.
        .PARAMETER MaxPollAttempts
        Maximum remaining status requests.
        .PARAMETER PollDelaySeconds
        Delay between requests.
        .PARAMETER RequestTimeoutSeconds
        Per-request SDK timeout.
        .PARAMETER StallPollThreshold
        Consecutive unchanged active polls allowed.
        .EXAMPLE
        Get-VcfUpgradePrecheckDeferredHealthSummaryResult -Context $context -MaxPollAttempts 24 -PollDelaySeconds 30 -RequestTimeoutSeconds 120 -StallPollThreshold 4
        .OUTPUTS
        [PSObject] Collection result.
        .NOTES
        Time spent running independent checks counts against the original wait budget.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts,
        [Parameter(Mandatory)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds,
        [Parameter(Mandatory)] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds,
        [Parameter(Mandatory)] [ValidateRange(2, 20)] [Int]$StallPollThreshold
    )

    $state = $Context.DeferredHealthSummary
    $startedAt = ([DateTime]$state.StartedAt).ToLocalTime()
    if ($null -ne $state.ErrorDetail) {
        return New-VcfUpgradePrecheckHealthSummaryErrorResult -Context $Context -ErrorDetail $state.ErrorDetail -StartedAt $startedAt -DisplayName $DisplayName
    }
    try {
        $pollArgs = @{
            Context = $Context; Task = [PSCustomObject]@{ Id = $state.Task.Id; Status = '' }; StartedAt = $startedAt
            InitialDelaySeconds = 0; MaxPollAttempts = $MaxPollAttempts; PollDelaySeconds = $PollDelaySeconds
            RequestTimeoutSeconds = $RequestTimeoutSeconds; StallPollThreshold = $StallPollThreshold
            Deadline = ([DateTime]$state.Deadline).ToLocalTime()
        }
        $pollState = Wait-VcfUpgradePrecheckHealthSummaryTask @pollArgs
        return New-VcfUpgradePrecheckHealthSummaryResult -Context $Context -PollState $pollState -StartedAt $startedAt -DisplayName $DisplayName
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        return New-VcfUpgradePrecheckHealthSummaryErrorResult -Context $Context -ErrorDetail $detail -StartedAt $startedAt -DisplayName $DisplayName
    }
}
function Wait-VcfUpgradePrecheckHealthSummaryTask {

    <#
        .SYNOPSIS
        Polls a health-summary task within its request and progress budgets.
        .DESCRIPTION
        Returns the last task and sub-task evidence, stopping on completion, a stall, or the poll limit.
        .PARAMETER Deadline
        Latest time to continue polling; a final bounded status request is always allowed.
        .PARAMETER Context
        Connected SDDC Manager context and progress destination.
        .PARAMETER Task
        Started or attached health-summary task.
        .PARAMETER StartedAt
        Check start time for elapsed progress.
        .PARAMETER InitialDelaySeconds
        Delay before the first poll when the task status requires polling.
        .PARAMETER MaxPollAttempts
        Maximum number of status requests.
        .PARAMETER PollDelaySeconds
        Delay between status requests.
        .PARAMETER RequestTimeoutSeconds
        Maximum duration of each SDK request.
        .PARAMETER StallPollThreshold
        Unchanged nonterminal sub-task polls permitted before stopping.
        .OUTPUTS
        [PSCustomObject] Last task, sub-tasks, and polling counters.
        .EXAMPLE
        Wait-VcfUpgradePrecheckHealthSummaryTask -Context $context -Task $task -StartedAt (Get-Date)
        .NOTES
        Request failures propagate to the check's error handler.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [DateTime]$Deadline = [DateTime]::MaxValue,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 600)] [Int]$InitialDelaySeconds = 15,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 24,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds = 120,
        [Parameter(Mandatory = $false)] [ValidateRange(2, 20)] [Int]$StallPollThreshold = 4,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [PSObject]$Task
    )

    $status = [String]$task.Status
    $categoryCoverage = @{ Complete = $false }
    $subTasks = @(Get-VcfUpgradePrecheckHealthSummarySubTaskList -Id $task.Id -Connection $Context.SddcManagerConnection -Coverage $categoryCoverage -RequestTimeoutSeconds $RequestTimeoutSeconds)
    Write-VcfUpgradePrecheckHealthSummarySubTaskLog -SubTasks $subTasks
    Write-VcfUpgradePrecheckHealthSummaryProgress -Context $Context -Attempt 0 -MaxAttempts $MaxPollAttempts -Status $status -StartedAt $startedAt -SubTasks $subTasks

    if ($InitialDelaySeconds -gt 0 -and ([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING')) {
        $remainingSeconds = [Math]::Max(0.0, ($Deadline - (Get-Date)).TotalSeconds)
        if ($remainingSeconds -gt 0) { Start-Sleep -Seconds ([Math]::Min([Double]$InitialDelaySeconds, $remainingSeconds)) }
    }

    $attempt = 0
    $stallCount = 0
    $previousSubTaskSignature = Get-VcfUpgradePrecheckHealthSummarySubTaskSignature -SubTasks $subTasks
    while (([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') -and $attempt -lt $MaxPollAttempts -and $stallCount -lt $StallPollThreshold -and ($attempt -eq 0 -or (Get-Date) -lt $Deadline)) {
        $task = Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Status -Id $task.Id -Connection $Context.SddcManagerConnection -TimeoutSeconds $RequestTimeoutSeconds
        $status = [String]$task.Status
        $currentSubTasks = @(Get-VcfUpgradePrecheckHealthSummarySubTaskList -Id $task.Id -Connection $Context.SddcManagerConnection -Coverage $categoryCoverage -RequestTimeoutSeconds $RequestTimeoutSeconds)
        if ($currentSubTasks.Count -gt 0) { $subTasks = $currentSubTasks }
        Write-VcfUpgradePrecheckHealthSummarySubTaskLog -SubTasks $subTasks
        $attempt++
        Write-VcfUpgradePrecheckHealthSummaryProgress -Context $Context -Attempt $attempt -MaxAttempts $MaxPollAttempts -Status $status -StartedAt $startedAt -SubTasks $subTasks

        $subTaskSignature = Get-VcfUpgradePrecheckHealthSummarySubTaskSignature -SubTasks $subTasks
        $hasNonTerminalSubTask = @($currentSubTasks | Where-Object { $_.Status -match '^\s*(IN[ _]?PROGRESS|PENDING|QUEUED)\s*$' }).Count -gt 0
        if ([String]::IsNullOrEmpty($subTaskSignature) -or -not $hasNonTerminalSubTask) {
            $stallCount = 0
        } elseif ($subTaskSignature -eq $previousSubTaskSignature) {
            $stallCount++
        } else {
            $stallCount = 0
        }
        $previousSubTaskSignature = $subTaskSignature

        if (([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') -and $attempt -lt $MaxPollAttempts -and $stallCount -lt $StallPollThreshold) {
            $remainingSeconds = [Math]::Max(0.0, ($Deadline - (Get-Date)).TotalSeconds)
            if ($remainingSeconds -gt 0) { Start-Sleep -Seconds ([Math]::Min([Double]$PollDelaySeconds, $remainingSeconds)) }
        }
    }

    return [PSCustomObject]@{
        Task = $task; SubTasks = $subTasks; CategoryCoverageComplete = $categoryCoverage.Complete
        Attempt = $attempt; StallCount = $stallCount
        DeadlineReached = $Deadline -ne [DateTime]::MaxValue -and (Get-Date) -ge $Deadline
        MaxPollAttempts = $MaxPollAttempts; StallPollThreshold = $StallPollThreshold
    }
}
function New-VcfUpgradePrecheckHealthSummaryResult {

    <#
        .SYNOPSIS
        Converts health-summary collection evidence to a check result.
        .DESCRIPTION
        Prioritizes failed sub-tasks and warns when collection or category execution remains incomplete.
        Missing task status reports Fail.
        .PARAMETER Context
        SDDC Manager context containing the result target.
        .PARAMETER PollState
        Last task, sub-tasks, and counters from Wait-VcfUpgradePrecheckHealthSummaryTask.
        .PARAMETER StartedAt
        Check start time.
        .PARAMETER DisplayName
        Check display name.
        .OUTPUTS
        [PSObject] VcfUpgradePrecheck result with scalar category rows.
        .EXAMPLE
        New-VcfUpgradePrecheckHealthSummaryResult -Context $context -PollState $pollState -StartedAt (Get-Date)
        .NOTES
        Collection completion does not establish the findings inside the generated health report.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$PollState,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $checkId = 'sddc_check_health_summary'
    $task = $PollState.Task
    $status = [String]$task.Status
    $subTasks = @($PollState.SubTasks)
    $attempt = $PollState.Attempt
    $stallCount = $PollState.StallCount
    $MaxPollAttempts = $PollState.MaxPollAttempts
    $StallPollThreshold = $PollState.StallPollThreshold
    $subTaskRows = @($subTasks | Where-Object { $_ } | ForEach-Object {
            [PSCustomObject]@{
                SubTask = $_.Name
                Status  = Get-VcfUpgradePrecheckHealthSummarySubTaskRowStatus -Status $_.Status
                Error   = if (@($_.Errors).Count -gt 0) {
                    (@($_.Errors | Where-Object { $_ } | ForEach-Object {
                                if ($_.Message) { $_.Message } elseif ($_.Label) { $_.Label } else { $null }
                            } | Where-Object { $_ }) -join '; ')
                } else { $null }
            }
        })
    $failedSubTaskNames = @($subTaskRows | Where-Object Status -eq 'Fail' | ForEach-Object { $_.SubTask })
    $elapsedSeconds = [Int][Math]::Round(((Get-Date) - $startedAt).TotalSeconds)
    Write-LogMessage -Type DEBUG -Message "Health-summary task `"$($task.Id)`" polling ended after $attempt/$MaxPollAttempts attempt(s) and $elapsedSeconds second(s) with status `"$status`"."

    if ([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') {
        $inProgressSubTaskNames = @($subTasks | Where-Object { $_ -and $_.Status -match 'IN[\s_]?PROGRESS|PENDING' } | ForEach-Object { $_.Name })
        $stalled = $stallCount -ge $StallPollThreshold -and $attempt -lt $MaxPollAttempts
        if ($stalled) {
            Write-LogMessage -Type WARNING -Message "Stopped monitoring health-summary task `"$($task.Id)`" after $stallCount consecutive poll(s) with unchanged sub-task status ($elapsedSeconds second(s) elapsed) while still reporting `"$status`"."
            $detail = "Stopped monitoring health-summary task `"$($task.Id)`": sub-task status was unchanged across $stallCount consecutive poll(s) ($elapsedSeconds second(s)). The task may still be progressing."
        } elseif ($PollState.PSObject.Properties['DeadlineReached'] -and $PollState.DeadlineReached) {
            $detail = "Health-summary task `"$($task.Id)`" is still reporting `"$status`" after its original wait budget expired ($elapsedSeconds second(s), including time spent running independent checks)."
            Write-LogMessage -Type WARNING -Message $detail
        } else {
            Write-LogMessage -Type WARNING -Message "Health-summary task `"$($task.Id)`" hit its poll budget ($MaxPollAttempts attempt(s), $elapsedSeconds second(s) elapsed) while still reporting `"$status`"."
            $detail = "Health-summary task `"$($task.Id)`" did not complete after $MaxPollAttempts poll(s) ($elapsedSeconds second(s))."
        }
        if ($inProgressSubTaskNames.Count -gt 0) {
            $detail += " Still in progress: $($inProgressSubTaskNames -join ', ')."
        }
        if ($failedSubTaskNames.Count -gt 0) {
            $detail += " Already failed: $($failedSubTaskNames -join ', ')."
        }
        $resultStatus = 'Fail'
        if (-not [String]::IsNullOrWhiteSpace($status)) { $resultStatus = 'Warning' }
        $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry (Get-VcfUpgradePrecheckCatalog)[$checkId] -EnvironmentType ([String]$Context.Mode)
        if ($stalled) {
            $remediation += ' Review the running task in SDDC Manager and rerun after it completes. Increasing the Health Summary poll budget does not extend the unchanged-status monitoring limit.'
        } else {
            $remediation += ' If the task is still progressing normally, consider increasing the Health Summary poll budget in Settings and re-running the check.'
        }
        if ($failedSubTaskNames.Count -gt 0) {
            $resultStatus = 'Fail'
            $remediation += ' Review the failed sub-tasks, resolve the reported errors, and rerun the check.'
        }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $resultStatus `
            -TargetComponent $Context.SddcManagerFqdn -Detail $detail -Remediation $remediation `
            -Rows $subTaskRows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($status -in 'COMPLETED_WITH_SUCCESS', 'SUCCESS', 'SUCCESSFUL' -and $failedSubTaskNames.Count -eq 0) {
        $incompleteNames = @($subTaskRows | Where-Object Status -eq 'Warning' | ForEach-Object { $_.SubTask })
        if ($subTaskRows.Count -eq 0 -or $PollState.CategoryCoverageComplete -eq $false -or $incompleteNames.Count -gt 0) {
            $detail = "Health-summary task $($task.Id) completed with status `"$status`", but sub-task status is incomplete."
            if ($incompleteNames.Count -gt 0) { $detail = "Health-summary collection completed, but sub-task status is incomplete: $($incompleteNames -join ', ')." }
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning `
                -TargetComponent $Context.SddcManagerFqdn -Detail $detail `
                -Remediation (Get-VcfUpgradePrecheckRemediation -CatalogEntry (Get-VcfUpgradePrecheckCatalog)[$checkId] -EnvironmentType ([String]$Context.Mode)) `
                -Rows $subTaskRows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
        }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
            -TargetComponent $Context.SddcManagerFqdn -Detail "Health-summary task `"$($task.Id)`" completed with status `"$status`"." `
            -Rows $subTaskRows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($status -match 'COMPLETED_WITH_FAILURE|FAIL' -or $failedSubTaskNames.Count -gt 0) {
        $detail = "Health-summary task `"$($task.Id)`" reported status `"$status`"."
        if ($failedSubTaskNames.Count -gt 0) {
            $detail += " Failed sub-task(s): $($failedSubTaskNames -join ', ')."
        }
        $resultParams = @{
            CheckId = $checkId; Status = 'Fail'; TargetComponent = $Context.SddcManagerFqdn; Detail = $detail
            Rows = $subTaskRows; StartedAt = $startedAt; CompletedAt = (Get-Date); DisplayName = $displayName
        }
        $expiredCertificate = Get-VcfUpgradePrecheckExpiredCertificateFinding -Text (@($subTaskRows | ForEach-Object { $_.Error }) -join ' ')
        if ($expiredCertificate) {
            $resultParams['Detail'] = "$detail A sub-task reported an expired or not-yet-valid certificate on $($expiredCertificate.Component)."
            $resultParams['Remediation'] = $expiredCertificate.Remediation
        }
        return New-VcfUpgradePrecheckResult @resultParams
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
        -TargetComponent $Context.SddcManagerFqdn -Detail "Health-summary task `"$($task.Id)`" completed with unexpected status `"$status`"." `
        -Rows $subTaskRows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
}
function New-VcfUpgradePrecheckHealthSummaryErrorResult {

    <#
        .SYNOPSIS
        Builds the failure result for a health-summary request that raised an exception.

        .DESCRIPTION
        Carries the exception message and, when the exception reports an expired or not-yet-valid
        certificate, certificate-specific remediation.

        .PARAMETER Context
        The connected VcfUpgradePrecheck.Context object.

        .PARAMETER ErrorDetail
        The object returned by Get-VcfExceptionDetail.

        .PARAMETER StartedAt
        When the check started.

        .PARAMETER DisplayName
        Display name for the check result.

        .EXAMPLE
        New-VcfUpgradePrecheckHealthSummaryErrorResult -Context $context -ErrorDetail $detail -StartedAt $startedAt -DisplayName $displayName

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds and returns a result object - no system state is changed despite the New- verb.')]
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$ErrorDetail,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $resultParams = @{
        CheckId = 'sddc_check_health_summary'; Status = 'Fail'; TargetComponent = $Context.SddcManagerFqdn
        Exception = $ErrorDetail.Message; StartedAt = $StartedAt; CompletedAt = (Get-Date); DisplayName = $DisplayName
    }
    $expiredCertificate = Get-VcfUpgradePrecheckExpiredCertificateFinding -Text ([String]$ErrorDetail.FullDetail)
    if ($expiredCertificate) {
        $resultParams['Remediation'] = $expiredCertificate.Remediation
    }
    return New-VcfUpgradePrecheckResult @resultParams
}
function Get-VcfUpgradePrecheckHealthSummaryCollectionResult {

    <#
        .SYNOPSIS
        Runs SDDC Manager's health-summary check and reports its overall status.

        .DESCRIPTION
        Executes SDDC Manager health-summary collection and reports its task status.
        Collection still in progress at a monitoring limit and successful collection with
        incomplete category status report Warning. Missing or unrecognized task status reports Fail.
        A failed sub-task reports Fail even if the task remains in progress or reports success.

        To avoid security risks associated with downloading and extracting archive files over REST APIs,
        this cmdlet reads task status fields directly via Invoke-VcfStartHealthCheck and
        Invoke-VcfGetHealthCheckStatus.

        Itemized health details (DNS lookup status, password expiry, certificate status, NTP sync,
        and per-service health) are contained within the generated health report archive. To review
        detailed findings, use the SDDC Manager UI or Invoke-VcfExportHealthCheckByID.

        Tasks requiring polling use an initial 90-second wait followed by up to 24 attempts at
        30-second intervals. Terminal and unrecognized nonblank statuses return without waiting.
        Each SDK request has its own RequestTimeoutSeconds limit, so total elapsed time can exceed
        the scheduled wait budget.
        Polling also stops early, before the full budget, if a sub-task already reporting
        IN_PROGRESS/PENDING stops changing across StallPollThreshold consecutive polls - SDDC Manager
        has been observed to leave a health-summary task permanently "IN_PROGRESS" after one of its
        sub-tasks (e.g. VSAN-CHECK) fails, so waiting out the full budget in that case only delays the
        result. Sub-task sets made up entirely of terminal statuses (e.g. only "Pre-Validation:
        Successful" reported so far, with later categories not yet started) never count toward the
        stall threshold, since that reflects normal SDDC Manager pacing rather than a stalled task.

        Configures an explicit HealthSummarySpec (enabling all 11 health-check categories and
        SummaryReport, with Force disabled) scoped to IncludeAllDomains and IncludeFreeHosts, evaluating SDDC Manager across
        all domains in a single request.

        SDDC Manager permits only one health-summary task at a time. If a task is already active,
        Resolve-VcfUpgradePrecheckInProgressHealthCheckId detects the OPERATION_IN_PROGRESS response and
        attaches to the running task Id to poll its completion status.

        Reports and logs sub-task details by inspecting SDDC Manager's generic task system
        (Invoke-VcfGetTask), retrieving category-level status (Task.SubTasks) for additional context
        without requiring file extraction.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly check name for the result.

        .PARAMETER InitialDelaySeconds
        Delay before the first status poll, giving the task time to leave its initial
        not-yet-started state before polling begins. Skipped when the status does not require polling.
        Default 15.

        .PARAMETER MaxPollAttempts
        Maximum number of status polls before giving up. Default 24.

        .PARAMETER PollDelaySeconds
        Delay between polls. Default 30.

        .PARAMETER RequestTimeoutSeconds
        Maximum wall-clock time for each SDDC Manager SDK request. Default 120.

        .PARAMETER StallPollThreshold
        Number of consecutive polls with an unchanged set of sub-task name/status pairs, where at
        least one sub-task is still IN_PROGRESS/PENDING, before polling is abandoned as stalled, even
        though MaxPollAttempts has not been reached. Default 4.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
        .EXAMPLE
        Test-VcfSddcCheckHealthSummary -Context $context
        .NOTES
        Reports collection execution status; review the generated health report for itemized findings.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(0, 600)] [Int]$InitialDelaySeconds = 15,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 24,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds = 120,
        [Parameter(Mandatory = $false)] [ValidateRange(2, 20)] [Int]$StallPollThreshold = 4
    )

    if ($Context.PSObject.Properties['DeferredHealthSummary']) {
        return Get-VcfUpgradePrecheckDeferredHealthSummaryResult -Context $Context -DisplayName $DisplayName -MaxPollAttempts $MaxPollAttempts `
            -PollDelaySeconds $PollDelaySeconds -RequestTimeoutSeconds $RequestTimeoutSeconds -StallPollThreshold $StallPollThreshold
    }

    $startedAt = Get-Date
    $checkId = 'sddc_check_health_summary'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $spec = New-VcfUpgradePrecheckHealthSummarySpec
        $task = Invoke-VcfUpgradePrecheckHealthSummaryRequest -Operation Start -Spec $spec -Connection $Context.SddcManagerConnection -TimeoutSeconds $RequestTimeoutSeconds
    } catch {
        $inProgressTaskId = Resolve-VcfUpgradePrecheckInProgressHealthCheckId -ErrorMessage $_.Exception.Message
        if ([String]::IsNullOrWhiteSpace($inProgressTaskId)) {
            $detail = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -Message "Health summary start failed: $($detail.FullDetail) ExceptionTypes=$($detail.ExceptionTypes)"
            return New-VcfUpgradePrecheckHealthSummaryErrorResult -Context $Context -ErrorDetail $detail -StartedAt $startedAt -DisplayName $displayName
        }
        $task = [PSCustomObject]@{ Id = $inProgressTaskId; Status = '' }
    }

    try {
        $pollArgs = @{
            Context = $Context; Task = $task; StartedAt = $startedAt
            InitialDelaySeconds = $InitialDelaySeconds; MaxPollAttempts = $MaxPollAttempts
            PollDelaySeconds = $PollDelaySeconds; RequestTimeoutSeconds = $RequestTimeoutSeconds
            StallPollThreshold = $StallPollThreshold
        }
        $pollState = Wait-VcfUpgradePrecheckHealthSummaryTask @pollArgs
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        Write-LogMessage -Type DEBUG -Message "Health summary poll failed: $($detail.FullDetail) ExceptionTypes=$($detail.ExceptionTypes)"
        return New-VcfUpgradePrecheckHealthSummaryErrorResult -Context $Context -ErrorDetail $detail -StartedAt $startedAt -DisplayName $displayName
    }
    return New-VcfUpgradePrecheckHealthSummaryResult -Context $Context -PollState $pollState -StartedAt $startedAt -DisplayName $displayName
}
function Test-VcfSddcCheckHealthSummary {
    <#
        .SYNOPSIS
        Checks direct service health and health-summary collection execution.
        .DESCRIPTION
        Reads required services through GET /v1/vcf-services and retains existing collection
        behavior and polling controls. Known failures take precedence over independent errors.
        Collection completion does not establish health inside the generated report archive.
        .PARAMETER Context
        Owning connected SDDC Manager context.
        .PARAMETER DisplayName
        Optional friendly check name.
        .PARAMETER InitialDelaySeconds
        Initial collection poll delay; default 15 seconds.
        .PARAMETER MaxPollAttempts
        Maximum collection polls; default 24.
        .PARAMETER PollDelaySeconds
        Collection poll interval; default 30 seconds.
        .PARAMETER RequestTimeoutSeconds
        Bound for each service or collection request; default 120 seconds.
        .PARAMETER StallPollThreshold
        Consecutive unchanged active-task polls before reporting a stall.
        .OUTPUTS
        [PSObject] Combined direct-service and collection findings.
        .EXAMPLE
        Test-VcfSddcCheckHealthSummary -Context $context
        .NOTES
        Service discovery is read-only; the existing health-summary workflow starts a collection task.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(0, 600)] [Int]$InitialDelaySeconds = 15,
        [Parameter()] [ValidateRange(1, 60)] [Int]$MaxPollAttempts = 24,
        [Parameter()] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 30,
        [Parameter()] [ValidateRange(1, 600)] [Int]$RequestTimeoutSeconds = 120,
        [Parameter()] [ValidateRange(2, 20)] [Int]$StallPollThreshold = 4
    )

    $startedAt = Get-Date
    $collectionArgs = @{
        Context = $Context; DisplayName = $DisplayName; InitialDelaySeconds = $InitialDelaySeconds
        MaxPollAttempts = $MaxPollAttempts; PollDelaySeconds = $PollDelaySeconds
        RequestTimeoutSeconds = $RequestTimeoutSeconds; StallPollThreshold = $StallPollThreshold
    }
    try { $collection = Get-VcfUpgradePrecheckHealthSummaryCollectionResult @collectionArgs }
    catch {
        $collection = New-VcfUpgradePrecheckResult -CheckId 'sddc_check_health_summary' -Status Fail -TargetComponent $Context.SddcManagerFqdn -Detail 'Health-summary collection could not be evaluated.'
    }
    $services = @()
    if ($Context.PSObject.Properties['DeferredHealthSummary']) { $services = @($Context.DeferredHealthSummary.ServiceRows) }
    else { $services = @(Get-VcfUpgradePrecheckSddcServiceHealthRow -Context $Context -RequestTimeoutSeconds $RequestTimeoutSeconds) }
    return New-VcfUpgradePrecheckSddcCombinedHealthResult -Context $Context -CollectionResult $collection -ServiceRows $services -DisplayName $DisplayName -StartedAt $startedAt
}
