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
#region PerTargetCheck
# Shared runner for checks that query every connected product target (Aria, vIDM, and similar):
# emits Skipped when no target exists, a Fail row for each target that failed to connect or query,
# and delegates the per-target evaluation to the calling check.

function Invoke-VcfUpgradePrecheckPerTargetCheck {
    <#
        .SYNOPSIS
        Runs a query and an evaluation against each connected product target and returns one result per target.

        .DESCRIPTION
        Emits a single Skipped result when Target is empty. Otherwise, for each target: a connection
        error becomes a Fail result, a query that throws becomes a Fail result, and every other
        target is passed to the Evaluate script block. One target's failure never prevents the others
        from being checked.

        The Evaluate script block runs in a child scope of the calling check, so it can read the
        check's own variables (for example a warning threshold parameter or a timestamp captured
        before the call). Use 'return', never 'continue', to leave Evaluate early.

        .PARAMETER CheckId
        Catalog check ID.

        .PARAMETER Component
        Product display name.

        .PARAMETER DisplayName
        Optional friendly result name. The target name is appended when there is more than one target.

        .PARAMETER StartedAt
        When the check began. Defaults to the time of this call; pass the check's own start time so reported durations include target discovery.

        .PARAMETER Target
        Targets from the product's Get-VcfUpgradePrecheck<Product>Target function.

        .PARAMETER QueryDescription
        What Query fetches, used in the failure message 'Failed to query <Component> for <QueryDescription>: ...'.

        .PARAMETER Query
        Script block that accepts a target and returns the data to evaluate.

        .PARAMETER Evaluate
        Script block that accepts the target, the Query output, and a hashtable of New-VcfUpgradePrecheckResult
        parameters (CheckId, Component, DisplayName, TargetComponent, StartedAt). It returns the result
        objects for that target, typically 'New-VcfUpgradePrecheckResult @ResultParameters -Status ... -CompletedAt (Get-Date)'.

        .OUTPUTS
        [Object[]] of VcfUpgradePrecheck.Result objects.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId 'aria_ops_license' -Component 'Aria Operations' -Target @() -QueryDescription 'license entitlement' -Query { param($Target) } -Evaluate { param($Target, $QueryResult, $ResultParameters) }
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [Nullable[DateTime]]$StartedAt = $null,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$Target,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$QueryDescription,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Query,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Evaluate
    )

    $startedAt = if ($null -ne $StartedAt) { $StartedAt } else { Get-Date }
    $targetList = @($Target | Where-Object { $null -ne $_ })
    if ($targetList.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$Component is not deployed in this environment." -SkipReasonTag "$Component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $perTargetResults = foreach ($currentTarget in $targetList) {
        $resultDisplayName = if ($targetList.Count -gt 1) { "$DisplayName ($($currentTarget.Name))" } else { $DisplayName }
        $resultParameters = @{
            CheckId         = $CheckId
            Component       = $Component
            DisplayName     = $resultDisplayName
            TargetComponent = $currentTarget.Fqdn
            StartedAt       = $startedAt
        }

        if ($currentTarget.ConnectError) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Fail -Exception $currentTarget.ConnectError -CompletedAt (Get-Date) `
                -Remediation "Verify network access and the configured $Component credentials for $($currentTarget.Fqdn), then rerun the check."
            continue
        }

        try {
            $queryResult = & $Query $currentTarget
        } catch {
            New-VcfUpgradePrecheckResult @resultParameters -Status Fail -CompletedAt (Get-Date) `
                -Exception "Failed to query $Component for ${QueryDescription}: $($_.Exception.Message)" `
                -Remediation "Review the query error for $($currentTarget.Fqdn). Verify that the scan account can read $QueryDescription, then rerun the check."
            continue
        }

        & $Evaluate $currentTarget $queryResult $resultParameters
    }
    return @($perTargetResults)
}
#endregion PerTargetCheck
