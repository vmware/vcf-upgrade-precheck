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
function Test-VcfSddcCheckUi {

    <#
        .SYNOPSIS
        Reports SDDC Manager pre-upgrade check-set results separately for each selected domain.

        .DESCRIPTION
        Resolves domain names from Context.SelectedDomains and runs an independent assessment
        for each matching domain. With no selection, assesses every domain. An explicit DomainId
        overrides the context selection. Each result names its workload domain in the details
        and validation criteria. Scans can start the first domain early and collect its result
        after independent checks. Remaining domains run in order, each with its own wait budget.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, already connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional display name override for the check.

        .PARAMETER DomainId
        Optional SDDC Manager domain ID to assess instead of Context.SelectedDomains.

        .PARAMETER InitialDelaySeconds
        Delay before the first status poll for each domain. Default 30.

        .PARAMETER MaxPollAttempts
        Maximum number of status polls per domain. Default 40.

        .PARAMETER PollDelaySeconds
        Delay between polls. Default 20.

        .EXAMPLE
        Test-VcfSddcCheckUi -Context $context -DomainId 'domain-1'

        .NOTES
        Query, trigger, and polling failures are reported on the affected domain result.
        Only check-sets returned by Get-VcfSddcAllowedCheckSetId are started. The NSX, vCenter, and
        cluster sets can change NSX upgrade plans or vCenter SSH state, or touch hosts, so they are
        listed in the result detail and never triggered.

        .OUTPUTS
        [PSObject[]] VcfUpgradePrecheck.Result objects with Domain and DomainType populated.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$DomainId,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$InitialDelaySeconds = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$MaxPollAttempts = 40,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 20
    )

    $checkId = 'sddc_pre_check_ui'
    if ([String]::IsNullOrEmpty($DisplayName)) {
        $DisplayName = (Get-VcfUpgradePrecheckCatalog)[$checkId].displayName
    }

    $scope = $null
    if (-not $DomainId -and $Context.PSObject.Properties['DeferredCheckUi']) { $scope = $Context.DeferredCheckUi.Scope }
    if ($null -eq $scope) { $scope = Get-VcfSddcCheckUiScope -Context $Context -DisplayName $DisplayName -DomainId $DomainId }
    if ($scope.Result) { return $scope.Result }
    $domains = @($scope.Domains)

    foreach ($domain in $domains) {
        $domainResult = Invoke-VcfSddcDomainCheckUi -Context $Context -DomainId $domain.Id `
            -DisplayName $DisplayName -InitialDelaySeconds $InitialDelaySeconds `
            -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds
        $domainResult.Domain = $domain.Name
        $domainResult.DomainType = $domain.Type
        $domainScope = "Workload domain `"$($domain.Name)`"."
        $domainResult.Detail = "$domainScope $($domainResult.Detail)".TrimEnd()
        $domainResult.ValidationCriteria = "$domainScope $($domainResult.ValidationCriteria)"
        $domainResult
    }
}
function Get-VcfSddcCheckUiScope {
    <#
        .SYNOPSIS
        Resolves the assessment's selected domains or returns a discovery failure.
        .DESCRIPTION
        An explicit domain ID overrides the context selection.
        .PARAMETER Context
        Connected manager and selected domains.
        .PARAMETER DisplayName
        Check display name.
        .PARAMETER DomainId
        Optional explicit domain ID.
        .EXAMPLE
        Get-VcfSddcCheckUiScope -Context $context -DisplayName 'Pre-upgrade assessment'
        .OUTPUTS
        [PSCustomObject] Domains and an optional failure result.
        .NOTES
        Discovery errors remain attached to the assessment.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$DisplayName,
        [Parameter()] [String]$DomainId
    )

    $startedAt = Get-Date
    $checkId = 'sddc_pre_check_ui'
    $scopeResult = $null
    try {
        $domainPage = Invoke-VcfGetDomains -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage -AllowEmpty
        $domains = @($domainPage.Elements)
        if ($DomainId) {
            $domains = @($domains | Where-Object { $_.Id -eq $DomainId })
        } elseif (@($Context.SelectedDomains).Count -gt 0) {
            $domains = @($domains | Where-Object { $_.Name -in $Context.SelectedDomains })
        }
        if ($domains.Count -eq 0) {
            $status = 'Fail'
            $detail = 'No domains were found to query for applicable check-sets.'
            if ($DomainId -or @($Context.SelectedDomains).Count -gt 0) {
                $status = 'Fail'
                $detail = 'No domains matched the selected pre-upgrade check-set scope.'
            }
            $scopeResult = New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
                -TargetComponent $Context.SddcManagerFqdn -Detail $detail `
                -Remediation 'Verify SDDC Manager domain inventory and retry the pre-upgrade check-set query.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
            return [PSCustomObject]@{ Domains = @(); Result = $scopeResult }
        }
    } catch {
        $scopeResult = New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if ($scopeResult) { return [PSCustomObject]@{ Domains = @(); Result = $scopeResult } }
    return [PSCustomObject]@{ Domains = $domains; Result = $null }
}
function Get-VcfSddcAllowedCheckSetId {

    <#
        .SYNOPSIS
        Returns the SDDC Manager check-set IDs reviewed as read-only.

        .DESCRIPTION
        The native upgrade check-sets are started as a whole. The NSX set runs the upgrade-coordinator
        validator, which resets and rewrites the NSX upgrade plan. The vCenter set runs the root-account
        validator, which enables SSH on the vCenter appliance. The cluster set runs host-level validators
        that are not reviewed. Only sets listed here are triggered. See
        InternalDocs/sddc-check-set-allowlist.md.

        .OUTPUTS
        [String[]] Allowed check-set IDs.

        .EXAMPLE
        Get-VcfSddcAllowedCheckSetId
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param ()

    return [String[]]@(
        'sddc-manager-upgrade-perspective-VCF_5x'
    )
}
function Select-VcfSddcAllowedCheckSet {

    <#
        .SYNOPSIS
        Splits queried check-set resources into allowlisted selections and blocked check-set names.

        .PARAMETER ResourceResult
        Resources returned by Invoke-VcfQueryCheckSets, each with a CheckSets collection.

        .OUTPUTS
        [PSCustomObject] Resources (only allowlisted sets, empty resources dropped) and BlockedNames.

        .EXAMPLE
        Select-VcfSddcAllowedCheckSet -ResourceResult $resourceResults
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$ResourceResult
    )

    $allowedIds = Get-VcfSddcAllowedCheckSetId
    $blockedNames = [System.Collections.Generic.List[String]]::new()
    $resources = [System.Collections.Generic.List[Object]]::new()
    foreach ($resource in $ResourceResult) {
        $permitted = [System.Collections.Generic.List[Object]]::new()
        foreach ($checkSet in @($resource.CheckSets)) {
            if ($checkSet.CheckSetId -in $allowedIds) {
                $permitted.Add($checkSet)
            } else {
                $label = if ([String]::IsNullOrWhiteSpace([String]$checkSet.CheckSetName)) { $checkSet.CheckSetId } else { $checkSet.CheckSetName }
                $blockedNames.Add("$($resource.ResourceType) `"$label`"")
            }
        }
        if ($permitted.Count -gt 0) {
            $resources.Add([PSCustomObject]@{
                ResourceName = $resource.ResourceName; ResourceId = $resource.ResourceId
                ResourceType = $resource.ResourceType; Domain = $resource.Domain; CheckSets = $permitted.ToArray()
            })
        }
    }
    return [PSCustomObject]@{ Resources = $resources.ToArray(); BlockedNames = $blockedNames.ToArray() }
}
function Start-VcfSddcDomainCheckUi {
    <#
        .SYNOPSIS
        Submits the allowlisted assessment for one domain.
        .DESCRIPTION
        Returns a run ID or a final result when no assessment can start.
        .PARAMETER Context
        Connected owning manager.
        .PARAMETER DisplayName
        Check display name.
        .PARAMETER DomainId
        Owning domain ID.
        .EXAMPLE
        Start-VcfSddcDomainCheckUi -Context $context -DisplayName 'Pre-upgrade assessment' -DomainId 'domain-1'
        .OUTPUTS
        [PSObject] Submission evidence or a final check result.
        .NOTES
        Sets outside the read-only allowlist are never submitted.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$DisplayName,
        [Parameter(Mandatory)] [String]$DomainId
    )

    $startedAt = Get-Date
    $checkId = 'sddc_pre_check_ui'
    try {
        $domainResources = @(Initialize-VcfCheckSetQueryDomainResources -DomainId $DomainId)

        $queryInput = Initialize-VcfCheckSetQueryInput -CheckSetType 'UPGRADE' -Domains $domainResources
        $queryResult = Invoke-VcfQueryCheckSets -CheckSetQueryInput $queryInput -ErrorAction Stop
        $resourceResults = @($queryResult.Resources | Where-Object { $_ -and $_.Domain.DomainId -eq $DomainId -and @($_.CheckSets).Count -gt 0 })

        if ($resourceResults.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
                -TargetComponent $Context.SddcManagerFqdn -Detail 'No resources with an applicable upgrade check-set were found.' -SkipReasonTag 'no applicable check-set' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
        }

        $selection = Select-VcfSddcAllowedCheckSet -ResourceResult $resourceResults
        $resourceResults = @($selection.Resources)
        if ($resourceResults.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
                -TargetComponent $Context.SddcManagerFqdn -SkipReasonTag 'no allowlisted check-set' `
                -Detail "No check-set on the read-only allowlist applies. Not started: $($selection.BlockedNames -join '; ')." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
        }

        $resourceSelections = @($resourceResults | ForEach-Object {
                $resourceResult = $_
                $domainInfo = Initialize-VcfDomainInfo -DomainId $resourceResult.Domain.DomainId -DomainName $resourceResult.Domain.DomainName
                $candidates = @($resourceResult.CheckSets | ForEach-Object { Initialize-VcfSelectedCheckSetCandidate -CheckSetId $_.CheckSetId })
                Initialize-VcfCheckSetResourceSelection -ResourceName $resourceResult.ResourceName -ResourceId $resourceResult.ResourceId `
                    -ResourceType $resourceResult.ResourceType -Domain $domainInfo -CheckSets $candidates
            })

        $runInput = Initialize-VcfCheckSetRunInput -QueryId $queryResult.QueryId -Resources $resourceSelections
        $task = Invoke-VcfTriggerCheckRun -CheckSetRunInput $runInput -ErrorAction Stop
        if ([String]::IsNullOrWhiteSpace([String]$task.Id)) { throw [IO.InvalidDataException]::new('Assessment submission returned no run ID.') }
        return [PSCustomObject]@{ RunId = [String]$task.Id; BlockedNames = @($selection.BlockedNames) }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

}
function Get-VcfSddcCheckUiStatePath {
    <#
        .SYNOPSIS
        Returns a run-owned assessment record path for one manager and domain.
        .DESCRIPTION
        Uses a hashed identity under the private supervisor state directory.
        .PARAMETER Context
        Owning manager context.
        .PARAMETER DomainId
        Owning domain ID.
        .PARAMETER RunId
        Supervised scan identity.
        .EXAMPLE
        Get-VcfSddcCheckUiStatePath -Context $context -DomainId 'domain-1' -RunId $runId
        .OUTPUTS
        [String] Record path, or empty for an unsupervised invocation.
        .NOTES
        Linked directories and records are rejected before use.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$DomainId,
        [Parameter()] [String]$RunId = ''
    )

    if ([String]::IsNullOrWhiteSpace($RunId) -or $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -cne $RunId -or
        $env:VCF_UPGRADE_PRECHECK_CHECK_UI_RUN -cne $RunId) { return '' }
    $root = $env:VCF_UPGRADE_PRECHECK_CHECK_UI_ROOT
    if ([String]::IsNullOrWhiteSpace($root)) { throw [IO.InvalidDataException]::new('The assessment state directory is missing.') }
    $directory = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $root -Force
    $identity = @($Context.SddcManagerFqdn.ToLowerInvariant(), $DomainId) | ConvertTo-Json -Compress
    $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
    $path = Join-Path -Path $directory.FullName -ChildPath "$key.json"
    if (Test-Path -LiteralPath $path) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $path }
    return $path
}
function New-VcfSddcCheckUiRunState {
    <#
        .SYNOPSIS
        Starts or resumes one domain assessment without polling.
        .DESCRIPTION
        Retains submission evidence and the original wait deadline across process batches.
        .PARAMETER Context
        Connected owning manager.
        .PARAMETER DisplayName
        Check display name.
        .PARAMETER DomainId
        Owning domain ID.
        .PARAMETER InitialDelaySeconds
        Initial wait allowance.
        .PARAMETER MaxPollAttempts
        Maximum status requests.
        .PARAMETER PollDelaySeconds
        Interval used to establish the wait deadline.
        .PARAMETER RunId
        Supervised scan identity.
        .EXAMPLE
        New-VcfSddcCheckUiRunState -Context $context -DisplayName 'Pre-upgrade assessment' -DomainId 'domain-1'
        .OUTPUTS
        [PSCustomObject] Run identity, deadline, and optional final result.
        .NOTES
        An interrupted submission remains a failure rather than risking a duplicate remote run.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$DisplayName,
        [Parameter(Mandatory)] [String]$DomainId,
        [Parameter()] [ValidateRange(0, 300)] [Int]$InitialDelaySeconds = 30,
        [Parameter()] [ValidateRange(1, 80)] [Int]$MaxPollAttempts = 40,
        [Parameter()] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 20,
        [Parameter()] [String]$RunId = ''
    )

    $state = [PSCustomObject]@{
        Version = 1; ScanId = $RunId; Manager = $Context.SddcManagerFqdn; DomainId = $DomainId
        StartedAt = [DateTime]::UtcNow; Deadline = [DateTime]::UtcNow
        RunId = ''; BlockedNames = @(); Result = $null; MaxPollAttempts = $MaxPollAttempts
    }
    try {
        $path = Get-VcfSddcCheckUiStatePath -Context $Context -DomainId $DomainId -RunId $RunId
        if ($path -and (Test-Path -LiteralPath $path)) {
            $saved = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($saved.Version -ne 1 -or $saved.ScanId -cne $RunId -or $saved.Manager -ine $Context.SddcManagerFqdn -or
                $saved.DomainId -cne $DomainId -or $saved.MaxPollAttempts -lt 1 -or $saved.MaxPollAttempts -gt 80 -or ($null -eq $saved.Result -and [String]::IsNullOrWhiteSpace([String]$saved.RunId)) -or
                [DateTime]$saved.Deadline -lt [DateTime]$saved.StartedAt) {
                throw [IO.InvalidDataException]::new('Assessment state does not match this run, manager, and domain.')
            }
            return $saved
        }
        $state.Deadline = $state.StartedAt.AddSeconds($InitialDelaySeconds + ($PollDelaySeconds * ($MaxPollAttempts - 1)))
        if ($path) {
            $state.Result = New-VcfUpgradePrecheckResult -CheckId sddc_pre_check_ui -Status Fail -TargetComponent $Context.SddcManagerFqdn `
                -Detail 'Assessment submission was interrupted before its run ID was committed. Review the running task in SDDC Manager.' -DisplayName $DisplayName
            $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value ($state | ConvertTo-Json -Depth 30 -Compress) -CommittedLength 0 -Reset
            $state.Result = $null
        }
        $submitted = Start-VcfSddcDomainCheckUi -Context $Context -DisplayName $DisplayName -DomainId $DomainId
        if ($submitted.PSObject.Properties['CheckId']) { $state.Result = $submitted }
        else { $state.RunId = $submitted.RunId; $state.BlockedNames = @($submitted.BlockedNames) }
        if ($path) {
            $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value ($state | ConvertTo-Json -Depth 30 -Compress) -CommittedLength 0 -Reset
            Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $path
        }
    } catch {
        $state.Result = New-VcfUpgradePrecheckResult -CheckId sddc_pre_check_ui -Status Fail -TargetComponent $Context.SddcManagerFqdn `
            -Exception $_.Exception.Message -DisplayName $DisplayName -StartedAt $state.StartedAt -CompletedAt (Get-Date)
    }
    return $state
}
function Initialize-VcfUpgradePrecheckDeferredCheckUi {
    <#
        .SYNOPSIS
        Submits selected domain assessments before independent checks run.
        .DESCRIPTION
        Starts the first selected domain early and retains its run identity or submission failure.
        Remaining domains are submitted in order when results are collected.
        .PARAMETER CheckId
        Checks selected in this process.
        .PARAMETER Context
        Connected owning manager and selected domains.
        .PARAMETER MaxPollAttempts
        Poll budget; zero uses the default.
        .PARAMETER RunId
        Supervised scan identity.
        .EXAMPLE
        Initialize-VcfUpgradePrecheckDeferredCheckUi -Context $context -CheckId $checkIds -RunId $runId
        .NOTES
        Only one domain is submitted early per manager, preserving sequential domain assessment.
        Remote assessments continue if the local scan is canceled.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [AllowEmptyCollection()] [String[]]$CheckId = @(),
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [ValidateRange(0, 80)] [Int]$MaxPollAttempts = 0,
        [Parameter()] [String]$RunId = ''
    )

    if ($Context.PSObject.Properties['DeferredCheckUi']) { return }
    if ('sddc_pre_check_ui' -notin $CheckId -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $RunId -and
        -not [String]::IsNullOrWhiteSpace($RunId)) { return }
    if ('sddc_pre_check_ui' -notin $CheckId -and
        ([String]::IsNullOrWhiteSpace($RunId) -or $env:VCF_UPGRADE_PRECHECK_CHECK_UI_RUN -cne $RunId)) { return }
    if ($MaxPollAttempts -eq 0) {
        $MaxPollAttempts = 40
        if ($env:VCF_UPGRADE_PRECHECK_CHECK_UI_RUN -ceq $RunId -and $env:VCF_UPGRADE_PRECHECK_CHECK_UI_POLL_ATTEMPTS) {
            $MaxPollAttempts = [Int]$env:VCF_UPGRADE_PRECHECK_CHECK_UI_POLL_ATTEMPTS
        }
    }
    $displayName = (Get-VcfUpgradePrecheckCatalog)['sddc_pre_check_ui'].displayName
    $scope = Get-VcfSddcCheckUiScope -Context $Context -DisplayName $displayName
    $state = [PSCustomObject]@{ Scope = $scope; Runs = @{}; RunId = $RunId }
    $Context | Add-Member -NotePropertyName DeferredCheckUi -NotePropertyValue $state
    foreach ($domain in @($scope.Domains | Select-Object -First 1)) {
        $state.Runs[$domain.Id] = New-VcfSddcCheckUiRunState -Context $Context -DisplayName $displayName -DomainId $domain.Id `
            -MaxPollAttempts $MaxPollAttempts -RunId $RunId
    }
    Write-LogMessage -Type INFO -Message "Pre-upgrade assessments prepared for $($Context.SddcManagerFqdn); continuing independent checks."
}
function Invoke-VcfSddcDomainCheckUi {

    <#
        .SYNOPSIS
        Runs SDDC Manager's pre-upgrade check-set assessment and reports per-resource results.

        .DESCRIPTION
        Queries applicable UPGRADE-type check-sets for one domain via Invoke-VcfQueryCheckSets,
        triggers a check run against returned resources via Invoke-VcfTriggerCheckRun, and
        polls the run to completion via Invoke-VcfGetResult.

        For an assessment submitted earlier, the reported duration measures result collection.

        The check run produces an AssessmentOutput object whose detail is structured as a recursive
        EntityRest tree under PhysicalPresentedData. The tree is flattened by Get-VcfUpgradePrecheckUiCheckRunRowSet
        into structured result rows representing resource classifications and error details.

        Status determination:
        - Fail: Any flattened check reports an ERROR or FAIL severity, the run orchestration fails, or the run is canceled, times out, or returns incomplete evidence.
        - Warning: Any check reports a WARNING severity and no errors are present.
        - Pass: All checks complete without warnings or errors.

        If the SDK fails to deserialize the task response (Guid path-parameter formatting issues, or
        non-negative-value validation errors on progress/duration fields), polling falls back to direct
        REST requests using Get-VcfUpgradePrecheckCheckSetResultViaRest.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Display name for the check result.

        .PARAMETER DomainId
        The SDDC Manager domain ID to assess.

        .PARAMETER InitialDelaySeconds
        Delay before the first status poll. Default 30.

        .PARAMETER MaxPollAttempts
        Maximum number of status polls before giving up. Default 40.

        .PARAMETER PollDelaySeconds
        Delay between polls. Default 20.

        .EXAMPLE
        Invoke-VcfSddcDomainCheckUi -Context $context -DomainId 'domain-1' -DisplayName 'Pre-upgrade assessment'

        .NOTES
        Queries and triggers resources belonging only to the supplied domain ID.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DisplayName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DomainId,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$InitialDelaySeconds = 30,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$MaxPollAttempts = 40,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 300)] [Int]$PollDelaySeconds = 20
    )

    $startedAt = Get-Date
    $checkId = 'sddc_pre_check_ui'

    $state = $null
    if ($Context.PSObject.Properties['DeferredCheckUi']) { $state = $Context.DeferredCheckUi.Runs[$DomainId] }
    if ($null -eq $state) {
        $scanId = ''
        if ($Context.PSObject.Properties['DeferredCheckUi']) { $scanId = $Context.DeferredCheckUi.RunId }
        $state = New-VcfSddcCheckUiRunState -Context $Context -DisplayName $DisplayName -DomainId $DomainId `
            -InitialDelaySeconds $InitialDelaySeconds -MaxPollAttempts $MaxPollAttempts -PollDelaySeconds $PollDelaySeconds -RunId $scanId
        if (-not $Context.PSObject.Properties['DeferredCheckUi']) { $state.Deadline = [DateTime]::MaxValue }
    }
    if ($state.Result) { return $state.Result.PSObject.Copy() }
    $assessmentStartedAt = ([DateTime]$state.StartedAt).ToLocalTime()
    $deadline = ([DateTime]$state.Deadline).ToLocalTime()
    $runId = $state.RunId
    $MaxPollAttempts = [Math]::Min($MaxPollAttempts, $state.MaxPollAttempts)

    $result = $null
    $status = ''
    Write-VcfUpgradePrecheckSubProgress -Context $Context -Current 0 -Total $MaxPollAttempts -Unit 'poll attempts' `
        -Label 'SDDC Manager check-set run status: starting'

    $initialWait = [Math]::Max(0.0, ($assessmentStartedAt.AddSeconds($InitialDelaySeconds) - (Get-Date)).TotalSeconds)
    if ($initialWait -gt 0) {
        $remainingSeconds = [Math]::Max(0.0, ($deadline - (Get-Date)).TotalSeconds)
        if ($remainingSeconds -gt 0) { Start-Sleep -Seconds ([Math]::Min($initialWait, $remainingSeconds)) }
    }

    $attempt = 0
    $useRestFallback = $false
    while (([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') -and $attempt -lt $MaxPollAttempts) {
        try {
            $result = if ($useRestFallback) {
                Get-VcfUpgradePrecheckCheckSetResultViaRest -Context $Context -RunId $runId
            } else {
                Invoke-VcfGetResult -RunId $runId -ErrorAction Stop
            }
        } catch {
            $detail = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -Message "Polling SDDC Manager check-set run `"$runId`" failed: $($detail.FullDetail) ExceptionTypes=$($detail.ExceptionTypes)"
            $isSdkDeserializationBug = $_.Exception.Message -match 'Variant,\d+,Version,\d+ is not a valid runId' -or
                $_.Exception.Message -match "must be a non-negative value.*Parameter 'value'"
            if ($useRestFallback -or -not $isSdkDeserializationBug) {
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                    -TargetComponent $Context.SddcManagerFqdn -Exception $detail.Message `
                    -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
            }
            Write-LogMessage -Type DEBUG -Message "SDDC Manager SDK's Invoke-VcfGetResult failed to deserialize the task response for run `"$runId`" - falling back to direct REST API calls."
            $useRestFallback = $true
            try {
                $result = Get-VcfUpgradePrecheckCheckSetResultViaRest -Context $Context -RunId $runId
            } catch {
                $fallbackDetail = Get-VcfExceptionDetail -ErrorRecord $_
                Write-LogMessage -Type DEBUG -Message "Direct REST fallback for SDDC Manager check-set run `"$runId`" failed: $($fallbackDetail.FullDetail) ExceptionTypes=$($fallbackDetail.ExceptionTypes)"
                return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                    -TargetComponent $Context.SddcManagerFqdn `
                    -Detail "SDDC Manager rejected run `"$runId`" due to a client library Guid path-parameter formatting issue, and the direct REST fallback also failed: $($fallbackDetail.Message)" `
                    -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
            }
        }
        $status = [String]$result.Status
        $attempt++
        Write-LogMessage -Type DEBUG -Message "SDDC Manager check-set run `"$runId`" poll $attempt/$MaxPollAttempts status: `"$status`"."
        Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $attempt -Total $MaxPollAttempts -Unit 'poll attempts' `
            -Label "SDDC Manager check-set run status: $(if ([String]::IsNullOrWhiteSpace($status)) { 'starting' } else { $status })"

        if ((Get-Date) -ge $deadline) { break }

        if (([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') -and $attempt -lt $MaxPollAttempts) {
            $remainingSeconds = [Math]::Max(0.0, ($deadline - (Get-Date)).TotalSeconds)
            if ($PollDelaySeconds -gt 0 -and $remainingSeconds -gt 0) { Start-Sleep -Seconds ([Math]::Min([Double]$PollDelaySeconds, $remainingSeconds)) }
        }
    }

    if ([String]::IsNullOrWhiteSpace($status) -or $status -match 'IN[\s_]?PROGRESS|PENDING') {
        $elapsedSeconds = [Int][Math]::Round(((Get-Date) - $assessmentStartedAt).TotalSeconds)
        Write-LogMessage -Type WARNING -Message "SDDC Manager check-set run `"$runId`" reached its wait or poll budget ($attempt of $MaxPollAttempts attempt(s), $elapsedSeconds second(s) elapsed) while still reporting `"$status`"."
        $remediation = 'Check the SDDC Manager Tasks tab for the run''s live status. If the run is still ' +
        'progressing normally, consider increasing the Pre-Upgrade Check-Set poll budget in Settings and re-running the check.'
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $Context.SddcManagerFqdn `
            -Detail "SDDC Manager check-set run `"$runId`" did not complete within its wait budget ($attempt of $MaxPollAttempts polls; $elapsedSeconds second(s), including time spent running independent checks). Check the SDDC Manager Tasks tab for its live status." `
            -Remediation $remediation `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $uiResult = New-VcfSddcCheckUiResult -Context $Context -DisplayName $displayName -Result $result `
        -RunId $runId -StartedAt $startedAt -Status $status
    if ($state.BlockedNames.Count -gt 0) {
        $uiResult.Detail = "$($uiResult.Detail) Not started (outside the read-only allowlist): $($state.BlockedNames -join '; ')."
    }
    return $uiResult
}
function Get-VcfUpgradePrecheckUiAssessmentSummary {

    <#
        .SYNOPSIS
        Reads readiness counts from native assessment summary artifacts.
        .DESCRIPTION
        Validates per-domain counts independently of the optional classification tree.
        .PARAMETER Result
        Public assessment response containing presentedArtifactsMap.
        .OUTPUTS
        [PSCustomObject] Summary rows and aggregate counts, or null when no summary is supplied.
        .EXAMPLE
        Get-VcfUpgradePrecheckUiAssessmentSummary -Result $assessment
        .NOTES
        A successful collection can contain critical findings even with no classification rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $summaries = @($Result.PresentedArtifactsMap.'validation-domain-summary' | Where-Object { $_ })
    if ($summaries.Count -eq 0) { return $null }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $totals = @{ criticalGapsCount = 0; warningGapsCount = 0; errorValidationsCount = 0; internalErrorValidationsCount = 0; validationsRunCount = 0; successfulValidationsCount = 0 }
    $countNames = @($totals.Keys)
    foreach ($summary in $summaries) {
        if ([String]::IsNullOrWhiteSpace([String]$summary.domainName)) {
            throw [System.FormatException]::new('The assessment summary omitted its domain identity.')
        }
        $counts = @{}
        foreach ($name in $countNames) {
            if ($null -eq $summary.$name) {
                throw [System.FormatException]::new("The assessment summary omitted $name.")
            }
            $count = [Double]$summary.$name
            if ([Double]::IsNaN($count) -or [Double]::IsInfinity($count) -or $count -lt 0 -or $count -ne [Math]::Truncate($count)) {
                throw [System.FormatException]::new("The assessment summary reported invalid $name.")
            }
            $counts[$name] = $count
            $totals[$name] += $count
        }
        if ($counts.successfulValidationsCount -gt $counts.validationsRunCount) {
            throw [System.FormatException]::new('The assessment summary has more successful validations than total validations.')
        }
        $rows.Add([PSCustomObject]@{
            Domain = [String]$summary.domainName; Validations = $counts.validationsRunCount
            Successful = $counts.successfulValidationsCount; Critical = $counts.criticalGapsCount
            Warnings = $counts.warningGapsCount; Errors = $counts.errorValidationsCount
            'Internal errors' = $counts.internalErrorValidationsCount
        })
    }
    return [PSCustomObject]@{ Rows = $rows.ToArray(); Counts = $totals }
}
function New-VcfSddcCheckUiResult {

    <#
        .SYNOPSIS
        Converts a completed domain check-set assessment into a VcfUpgradePrecheck.Result.

        .DESCRIPTION
        Flattens resource classifications and reads per-domain summary counts. Derives the verdict
        from both sources so missing classification rows cannot hide summary findings.

        .PARAMETER Context
        The connected VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Display name for the check result.

        .PARAMETER Result
        The completed SDDC Manager assessment output.

        .PARAMETER RunId
        The check-set run ID.

        .PARAMETER StartedAt
        When VCF Upgrade PreCheck began processing this domain's assessment or collecting a deferred result.

        .PARAMETER Status
        The assessment's final run status.

        .EXAMPLE
        New-VcfSddcCheckUiResult -Context $context -DisplayName 'Pre-upgrade assessment' `
            -Result $assessment -RunId $runId -StartedAt $startedAt -Status $assessment.Status

        .NOTES
        The caller adds the domain name and type to the returned result.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds and returns a result object - no system state is changed despite the New- verb.')]
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DisplayName,
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Status
    )

    $checkId = 'sddc_pre_check_ui'
    $classificationRows = @(Get-VcfUpgradePrecheckUiCheckRunRowSet -Entity $Result.PhysicalPresentedData)
    $findingRows = @(Get-VcfUpgradePrecheckUiValidationFindingRowSet -Node $Result.ValidationResult)
    $rows = @($classificationRows + $findingRows | Select-Object -Property Resource, Check, Status, Error, Action -Unique)
    $summary = $null
    $summaryError = $false
    try {
        $summary = Get-VcfUpgradePrecheckUiAssessmentSummary -Result $Result
    } catch {
        $summaryError = $true
        Write-LogMessage -Type DEBUG -Message "Could not interpret native assessment summary: $($_.Exception.Message)"
    }
    $remediation = $null
    $summaryFailures = 0
    $summaryWarnings = 0
    $summaryInternalErrors = 0
    if ($null -ne $summary) {
        $summaryFailures = $summary.Counts.criticalGapsCount
        $summaryWarnings = $summary.Counts.warningGapsCount
        $summaryInternalErrors = [Math]::Max($summary.Counts.internalErrorValidationsCount, $summary.Counts.errorValidationsCount - $summaryFailures)
        if ($rows.Count -eq 0) { $rows = @($summary.Rows) }
    }

    $failureCount = [Math]::Max($summaryFailures, @($rows | Where-Object { $_.Status -match 'ERROR|FAIL|^CRITICAL$' }).Count)
    $warningCount = [Math]::Max($summaryWarnings, @($rows | Where-Object { $_.Status -match 'WARN' }).Count)

    if ($status -match 'FAILURE|ERROR' -or $failureCount -gt 0) {
        $resultStatus = 'Fail'
        if ($failureCount -gt 0) {
            $detail = "SDDC Manager pre-upgrade check-set run `"$RunId`" found $failureCount failing check(s)."
        } else {
            $inputErrors = @(Get-VcfUpgradePrecheckInputErrorText -InputError @($Result.InputValidationErrors))
            if ($inputErrors.Count -gt 0) {
                $joinedErrors = $inputErrors -join ' '
                $expiredCertificate = Get-VcfUpgradePrecheckExpiredCertificateFinding -Text $joinedErrors
                if ($expiredCertificate) {
                    $detail = "SDDC Manager stopped run `"$runId`" before running any checks because the TLS certificate presented by $($expiredCertificate.Component), or a certificate in its chain, is expired or not yet valid. SDDC Manager reported: $joinedErrors"
                    $remediation = $expiredCertificate.Remediation
                } else {
                    $detail = "SDDC Manager stopped run `"$runId`" before running any checks: $joinedErrors"
                    $rejectedCredential = Get-VcfUpgradePrecheckRejectedCredentialFinding -Text $joinedErrors
                    if ($rejectedCredential) {
                        $remediation = $rejectedCredential.Remediation
                        $disconnectedText = Get-VcfUpgradePrecheckDisconnectedAccountText -Context $Context -Component $rejectedCredential.Component
                        if ($disconnectedText) { $detail = "$detail $disconnectedText" }
                    }
                }
            } else {
                $detail = "SDDC Manager ended run `"$runId`" with status `"$Status`" but reported no failing checks or summary counts. Open this run in the SDDC Manager Tasks tab to find the failed subtask."
            }
            Write-LogMessage -Type WARNING -Message "SDDC Manager check-set run `"$runId`" ended with status `"$Status`" and no failing checks. SummaryError=$summaryError ArtifactKeys=$(@($Result.PresentedArtifactsMap.Keys) -join ',')"
        }
    } elseif ($status -match 'CANCEL') {
        $resultStatus = 'Fail'
        $detail = "SDDC Manager check-set run `"$runId`" was cancelled."
    } elseif ($summaryError -or $summaryInternalErrors -gt 0 -or $status -notmatch '^COMPLETED_?WITH_?SUCCESS$') {
        $resultStatus = 'Fail'
        $detail = "SDDC Manager check-set run `"$RunId`" did not return a complete, interpretable assessment result."
    } elseif ($warningCount -gt 0) {
        $resultStatus = 'Warning'
        $detail = "SDDC Manager pre-upgrade check-set run `"$RunId`" found $warningCount check(s) with warnings."
    } elseif (($null -ne $summary -and $summary.Counts.validationsRunCount -eq 0) -or ($null -eq $summary -and $null -eq $Result.PhysicalPresentedData)) {
        $resultStatus = 'Fail'
        $detail = "SDDC Manager check-set run `"$RunId`" returned no validation evidence."
    } elseif ($rows.Count -eq 0) {
        $resultStatus = 'Pass'
        $detail = "SDDC Manager's own pre-upgrade check-set assessment completed with status `"$status`" and returned no per-check results, which SDDC Manager reports when there is nothing to flag."
    } else {
        $resultStatus = 'Pass'
        $validationCount = if ($null -ne $summary) { $summary.Counts.validationsRunCount } else { $rows.Count }
        $detail = "SDDC Manager's own pre-upgrade check-set assessment found no failures or warnings across $validationCount check(s)."
    }

    $resultParams = @{
        CheckId         = $checkId
        Status          = $resultStatus
        TargetComponent = $Context.SddcManagerFqdn
        Detail          = $detail
        Rows            = $rows
        StartedAt       = $startedAt
        CompletedAt     = (Get-Date)
    }
    if ($resultStatus -eq 'Fail') {
        $resultParams['Blocking'] = $true
    }
    if ($remediation) {
        $resultParams['Remediation'] = $remediation
    }

    return New-VcfUpgradePrecheckResult @resultParams -DisplayName $displayName
}
function Get-VcfUpgradePrecheckCheckSetResultViaRest {

    <#
        .SYNOPSIS
        Fetches a check-set run's result directly via REST API.

        .DESCRIPTION
        Issues a GET request to `/v1/system/check-sets/{runId}` via Invoke-RestMethod using the
        bearer token and ServiceUri from Context.SddcManagerConnection.

        This provides a fallback endpoint query when client SDK parameter formatting prevents
        direct cmdlet execution.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER RunId
        The check-set run ID as a string.

        .OUTPUTS
        [PSObject] the raw AssessmentOutput JSON payload.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId
    )

    $connection = $Context.SddcManagerConnection
    $uri = "$($connection.ServiceUri.ToString().TrimEnd('/'))/v1/system/check-sets/$RunId"
    $headers = @{
        Authorization = "Bearer $($connection.SessionSecret)"
        Accept        = 'application/json'
    }
    return Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -SkipCertificateCheck:$Context.AllowInsecureTls -ErrorAction Stop
}
function Get-VcfUpgradePrecheckInputErrorText {
    <#
        .SYNOPSIS
        Flattens SDDC Manager input validation errors into message strings that include their causes.

        .DESCRIPTION
        SDDC Manager reports the reason an input validation failed (for example a TLS or login
        failure) in the error's causes and nested errors rather than in its message. Each returned
        string is the message followed by every cause message and the remediation message, and
        nested errors follow as their own strings, so the reason reaches the result detail.

        .PARAMETER InputError
        Error objects from an assessment's InputValidationErrors property.

        .EXAMPLE
        Get-VcfUpgradePrecheckInputErrorText -InputError $assessment.InputValidationErrors

        .OUTPUTS
        [String[]] one string per error, nested errors included.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject[]]$InputError
    )

    foreach ($inputError in @($InputError | Where-Object { $_ })) {
        $parts = [Collections.Generic.List[String]]::new()
        if ($inputError.Message) { $parts.Add([String]$inputError.Message) }
        foreach ($cause in @($inputError.Causes | Where-Object { $_ })) {
            if ($cause.Message) { $parts.Add("Cause: $($cause.Message)") }
        }
        if ($inputError.RemediationMessage) { $parts.Add("Remediation: $($inputError.RemediationMessage)") }
        if ($parts.Count -gt 0) { Format-VcfUpgradePrecheckInputErrorMessage -Text ($parts -join ' ') }
        Get-VcfUpgradePrecheckInputErrorText -InputError @($inputError.NestedErrors)
    }
}
function Format-VcfUpgradePrecheckInputErrorMessage {

    <#
        .SYNOPSIS
        Cleans an SDDC Manager input validation error message for display.

        .DESCRIPTION
        Removes serialized fault dumps such as "(vim.fault.InvalidLogin) { faultCause = null }",
        collapses whitespace and line breaks, drops repeated "Cause:" segments, and ends the
        message with a period.

        .PARAMETER Text
        The raw error message.

        .EXAMPLE
        Format-VcfUpgradePrecheckInputErrorMessage -Text $rawMessage

        .OUTPUTS
        [String] the cleaned message.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    $withoutDumps = [Regex]::Replace($Text, '\(\w+(?:\.\w+)+\)\s*\{[^{}]*\}', ' ')
    $segments = @(($withoutDumps -split '\bCause:') | ForEach-Object { ($_ -replace '\s+', ' ').Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if ($segments.Count -eq 0) { return '' }
    $message = $segments[0]
    foreach ($segment in @($segments | Select-Object -Skip 1)) { $message = "$message Cause: $segment" }
    if ($message -notmatch '[.!?]$') { $message = "$message." }
    return $message
}
function Get-VcfUpgradePrecheckUiCheckRunRowSet {

    <#
        .SYNOPSIS
        Flattens a check-set run's AssessmentOutput.PhysicalPresentedData entity tree into
        individual classification rows.

        .DESCRIPTION
        Emits classifications from each node in PhysicalPresentedData (EntityRest model).
        A node's name sets the Resource context for its descendants.

        .PARAMETER Entity
        An EntityRest node representing a level in the PhysicalPresentedData hierarchy.

        .PARAMETER Resource
        Internal - nearest ancestor grouping node's Name passed during recursion.

        .OUTPUTS
        [PSObject[]] array of structured rows: Resource, Check, Status, Error.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Entity = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Resource = ''
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    if (-not $Entity) {
        return $rows.ToArray()
    }

    $children = @($Entity.ChildEntities | Where-Object { $_ })
    if ($children.Count -gt 0) {
        foreach ($child in $children) {
            foreach ($childRow in @(Get-VcfUpgradePrecheckUiCheckRunRowSet -Entity $child -Resource $Entity.Name)) {
                $rows.Add($childRow)
            }
        }
    }

    foreach ($classification in @($Entity.Classifications | Where-Object { $_ })) {
        $rows.Add([PSCustomObject]@{
                Resource = $Resource
                Check    = $Entity.Name
                Status   = $classification.Value
                Error    = $classification.Description
            })
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckUiValidationFindingRowSet {

    <#
        .SYNOPSIS
        Flattens a check-set run's ValidationResult tree into one row per failing or warning validation.

        .DESCRIPTION
        Emits the deepest actionable findings. Keeps a parent if it has higher severity than its
        descendants or supplies a remedy they do not repeat. Resource is the nearest entity name.

        .PARAMETER Node
        A validation result node with Context, Message, RemediationMessage, Cause, and NestedErrors.

        .PARAMETER Resource
        Internal - nearest ancestor entity name passed during recursion.

        .OUTPUTS
        [PSObject[]] array of structured rows: Resource, Check, Status, Error, Action.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Node = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Resource = ''
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    if (-not $Node) {
        return $rows.ToArray()
    }

    $entityName = [String]$Node.Context.entityName
    if (-not [String]::IsNullOrWhiteSpace($entityName)) { $Resource = $entityName }

    foreach ($child in @($Node.NestedErrors | Where-Object { $_ })) {
        foreach ($childRow in @(Get-VcfUpgradePrecheckUiValidationFindingRowSet -Node $child -Resource $Resource)) {
            $rows.Add($childRow)
        }
    }

    $severity = ([String]$Node.Context.severity).ToUpperInvariant()
    $severityRank = @{ WARNING = 1; ERROR = 2; CRITICAL = 3 }
    $action = [String]$Node.RemediationMessage
    if ($severityRank.ContainsKey($severity) -and ($rows.Count -eq 0 -or
            -not ($rows | Where-Object { $severityRank[$_.Status] -ge $severityRank[$severity] } | Select-Object -First 1) -or
            ($action -and $action -notin $rows.Action))) {
        $rows.Add([PSCustomObject]@{
                Resource = $Resource
                Check    = [String]$Node.Message
                Status   = $severity
                Error    = [String]$Node.Cause
                Action   = $action
            })
    }

    return $rows.ToArray()
}
