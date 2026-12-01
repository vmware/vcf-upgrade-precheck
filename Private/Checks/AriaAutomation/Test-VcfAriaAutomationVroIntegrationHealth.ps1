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
#region AriaAutomation
function ConvertTo-VcfUpgradePrecheckAriaVroIntegrationRow {
    <#
        .SYNOPSIS
        Projects one legacy integration into scalar enumeration evidence.
        .DESCRIPTION
        FINISHED remains advisory because freshness and reachability are unavailable. FAILED
        is a known failure; absent, malformed or unrecognized states are Fail. Non-vRO
        integrations remain out of scope without copying integration credentials/properties.
        .PARAMETER Integration
        One resource from the validated paged inventory.
        .EXAMPLE
        $row = ConvertTo-VcfUpgradePrecheckAriaVroIntegrationRow -Integration $integration
        .NOTES
        Does not initiate enumeration or invoke workflows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Integration
    )

    $name = [String]$Integration.id
    if ($Integration.name -is [String] -and -not [String]::IsNullOrWhiteSpace($Integration.name)) { $name = $Integration.name }
    $type = 'Unknown'
    $state = 'Unknown'
    $status = 'Unknown'
    if ($Integration.integrationType -is [String] -and -not [String]::IsNullOrWhiteSpace($Integration.integrationType) -and
        $Integration.integrationType -ceq $Integration.integrationType.Trim()) {
        $type = $Integration.integrationType
        if ($type -eq 'vro') {
            $properties = $Integration.customProperties
            if (($properties -is [PSCustomObject] -or $properties -is [Collections.IDictionary]) -and
                $properties.enumerationTaskState -is [String] -and -not [String]::IsNullOrWhiteSpace($properties.enumerationTaskState)) {
                $state = $properties.enumerationTaskState
                if ($state -ceq 'FINISHED') { $status = 'Warning' }
                elseif ($state -ceq 'FAILED') { $status = 'Fail' }
            }
        } else {
            $state = 'Not evaluated'
            $status = 'Skipped'
        }
    }
    return [PSCustomObject]@{ Name = $name; IntegrationType = $type; EnumerationTaskState = $state; Status = $status }
}
function Test-VcfAriaAutomationVroIntegrationHealth {
    <#
        .SYNOPSIS
        Reports legacy vRO integration enumeration evidence without claiming current health.
        .DESCRIPTION
        Reuses the bounded authenticated IaaS inventory reader with its required legacy API
        date. Returns one result per target, preserving earlier known failures after later-page
        errors. Complete empty or non-vRO-only inventory skips. FINISHED warns because no
        confirmed observation timestamp or current reachability is available. FAILED fails;
        unknown/missing/malformed states or incomplete inventory Fail unless a known failure
        takes precedence. Collection is scoped to the authenticated API caller, not all tenants.
        .PARAMETER Context
        Current check context and configured legacy Automation endpoints.
        .PARAMETER DisplayName
        Optional friendly result name.
        .EXAMPLE
        Test-VcfAriaAutomationVroIntegrationHealth -Context $context
        .NOTES
        VCF 5/vSphere only. Does not enumerate on demand, execute workflows or alter bindings.
        .OUTPUTS
        [Object[]] One result per configured target.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_vro_integration_health'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy enumeration state does not establish VCF 9.0 tenant integration or target workflow readiness.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $results = foreach ($target in $targets) {
        $resultDisplayName = $DisplayName
        if ($targets.Count -gt 1) { $resultDisplayName = "$DisplayName ($($target.Name))" }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Component $component -DisplayName $resultDisplayName `
                -TargetComponent $target.Fqdn -Exception $target.ConnectError -StartedAt $startedAt -CompletedAt (Get-Date)
            continue
        }
        $inventory = Get-VcfUpgradePrecheckAriaAutomationInventory -CredentialInfo $target.CredentialInfo -Path '/iaas/api/integrations?apiVersion=2021-07-15'
        $rows = @($inventory.Rows | ForEach-Object { ConvertTo-VcfUpgradePrecheckAriaVroIntegrationRow -Integration $_ })
        $failed = @($rows | Where-Object Status -eq 'Fail')
        $unknown = @($rows | Where-Object Status -eq 'Unknown')
        $vroCount = @($rows | Where-Object IntegrationType -eq 'vro').Count
        $status = 'Skipped'
        $detail = 'No vRO Orchestrator integration is configured.'
        $exception = ''
        if ($failed.Count -gt 0) {
            $status = 'Fail'
            $detail = ($failed | ForEach-Object { "$($_.Name): last vRO enumeration reported FAILED." }) -join '; '
        } elseif (-not $inventory.Complete -or $unknown.Count -gt 0) {
            $status = 'Fail'
            $detail = 'Integration enumeration evidence is incomplete or unrecognized; validated observations are retained.'
            $exception = 'Failed to query Aria Automation integrations completely or validate their enumeration states.'
        } elseif ($vroCount -gt 0) {
            $status = 'Warning'
            $detail = 'Every vRO integration last reported a successful enumeration; its age and current endpoint reachability are unknown.'
        } elseif ($rows.Count -eq 0) { $detail = 'No integrations are configured in Aria Automation.' }
        if ($failed.Count -gt 0 -and $unknown.Count -gt 0) { $detail = "$detail Other integration evidence is unavailable." }
        if (-not $inventory.Complete) { $detail = "$detail $($inventory.Detail)" }
        $skipReasonTag = ''
        if ($status -eq 'Skipped') { $skipReasonTag = 'no vRO integration' }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -Component $component -DisplayName $resultDisplayName `
            -TargetComponent $target.Fqdn -Detail $detail -Exception $exception -SkipReasonTag $skipReasonTag `
            -Rows @($rows | Sort-Object -Property Name) -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    return @($results)
}
#endregion
