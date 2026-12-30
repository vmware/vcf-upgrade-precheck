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
#region Domain execution planning
function Get-VcfUpgradePrecheckDomainExecutionPlan {
    <#
        .SYNOPSIS
        Discovers domain execution identities without loading host inventory.
        .DESCRIPTION
        Resolves each selected manager independently and validates its domain selection.
        Only plain manager, domain and vCenter identities leave the connection scope.
        .PARAMETER AllowInsecureTls
        Applies the scan's existing certificate policy.
        .PARAMETER Manager
        Session-only manager credentials and optional selected domain names.
        .EXAMPLE
        $plan = Get-VcfUpgradePrecheckDomainExecutionPlan -Manager $managers
        .OUTPUTS
        [Object[]] Domain identities owned by the selected managers.
        .NOTES
        Connections are closed even when discovery fails; credentials are never persisted.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Manager
    )

    $domains = [Collections.Generic.List[Object]]::new()
    foreach ($endpoint in $Manager) {
        $context = New-VcfUpgradePrecheckContext
        $context.AllowInsecureTls = $AllowInsecureTls.IsPresent
        $context.SelectedDomains = @($endpoint.Domains | Where-Object { $_ })
        $context.AriaOpsEndpoints = @($endpoint.IntegrationVCenters | Where-Object { $_ } | ForEach-Object { [PSCustomObject]@{VCenterFqdn=[String]$_} })
        try {
            Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $endpoint.Fqdn -User $endpoint.Username -Password $endpoint.Password -IgnoreInvalidCertificate:$AllowInsecureTls.IsPresent
            $targets = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $context)
            $healthSelected = -not [String]::IsNullOrWhiteSpace($env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN) -and
                $env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_RUN -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN
            $managementSelected = $context.SelectedDomains.Count -eq 0 -or @($targets | Where-Object {
                $context.VCenterDomainTypesByFqdn[$_] -eq 'MANAGEMENT'
            }).Count -gt 0
            if ($healthSelected -and $managementSelected) {
                Initialize-VcfUpgradePrecheckDeferredHealthSummary -Context $context -RunId $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN `
                    -MaxPollAttempts ([Int]$env:VCF_UPGRADE_PRECHECK_HEALTH_SUMMARY_POLL_ATTEMPTS)
            }
            Initialize-VcfUpgradePrecheckDeferredCheckUi -Context $context -RunId $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN
            $byDomain = @{}
            foreach ($fqdn in $targets) {
                $name = Get-VcfUpgradePrecheckVCenterDomainName -Context $context -Fqdn $fqdn
                $type = [String]$context.VCenterDomainTypesByFqdn[$fqdn]
                if ([String]::IsNullOrWhiteSpace($name)) {
                    if (-not $context.AriaOnlyVCenterFqdns.ContainsKey($fqdn)) { throw [IO.InvalidDataException]::new("Discovered vCenter '$fqdn' has no owning domain.") }
                    $name = $fqdn
                    $type = 'INTEGRATION'
                }
                if (-not $byDomain.ContainsKey($name)) {
                    $byDomain[$name] = [PSCustomObject]@{ Manager=[String]$endpoint.Fqdn; Name=$name; Type=$type; VCenters=[Collections.Generic.List[String]]::new() }
                }
                $byDomain[$name].VCenters.Add($fqdn)
            }
            foreach ($entry in @($byDomain.Values | Sort-Object -Property @{ Expression = { $_.Type -ne 'MANAGEMENT' } }, Name)) {
                $domains.Add([PSCustomObject]@{ Manager=$entry.Manager; Name=$entry.Name; Type=$entry.Type; VCenters=@($entry.VCenters.ToArray()) })
            }
        } finally { Disconnect-VcfUpgradePrecheckAll -Context $context }
    }
    return $domains.ToArray()
}
function Publish-VcfUpgradePrecheckDomainExecutionPlan {
    <#
        .SYNOPSIS
        Commits live domain discovery for the local supervisor.
        .DESCRIPTION
        Uses a fixed run-owned filename inside the launcher's private output directory.
        .PARAMETER AllowInsecureTls
        Applies the scan's existing certificate policy.
        .PARAMETER Manager
        Session-only manager credentials and selected domains.
        .PARAMETER OutputPath
        Private output directory owned by this discovery attempt.
        .PARAMETER RunId
        Current supervised run identity.
        .EXAMPLE
        Publish-VcfUpgradePrecheckDomainExecutionPlan -Manager $managers -OutputPath $path -RunId $runId
        .NOTES
        The supervisor validates ownership and completeness before scheduling any domain.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Manager,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]+$')] [String]$RunId
    )

    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -cne $RunId) { throw [InvalidOperationException]::new('Domain discovery requires the owning supervised run.') }
    $directory = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $OutputPath -Force
    $domains = @(Get-VcfUpgradePrecheckDomainExecutionPlan -Manager $Manager -AllowInsecureTls:$AllowInsecureTls.IsPresent)
    $record = @{ Version=1; RunId=$RunId; Domains=$domains } | ConvertTo-Json -Depth 8 -Compress
    $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath (Join-Path -Path $directory.FullName -ChildPath 'domain-plan.json') -Value $record -CommittedLength 0 -Reset
}
#endregion
function Export-VcfUpgradePrecheckCompletedDomainReport {
    <#
        .SYNOPSIS
        Renders the aggregate HTML report after all domain scanner processes have exited.
        .DESCRIPTION
        Runs without endpoint connections so SDK collection and full report rendering do not overlap.
        .PARAMETER OutputPath
        Private findings directory containing the supervisor's complete aggregate JSON.
        .PARAMETER RunId
        Owning supervised run identity.
        .EXAMPLE
        Export-VcfUpgradePrecheckCompletedDomainReport -OutputPath $path -RunId $runId
        .NOTES
        JSON findings remain available if the separate HTML export cannot finish.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]+$')] [String]$RunId
    )

    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -cne $RunId) { throw [InvalidOperationException]::new('Report export requires the owning supervised run.') }
    $path = Join-Path -Path $OutputPath -ChildPath "run-$RunId.json"
    $report = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 100 -ErrorAction Stop
    if ($report.runId -cne $RunId) { throw [IO.InvalidDataException]::new('The aggregate report does not match the supervised run.') }
    $null = Export-VcfUpgradePrecheckReportHtml -Report $report -FindingsPath $path -Path (Join-Path -Path $OutputPath -ChildPath "report-$RunId.html")
}
