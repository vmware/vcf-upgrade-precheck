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
function Test-VcfAriaAutomationCloudAccountHealth {

    <#
        .SYNOPSIS
        Verifies that every Aria Automation cloud account reports a healthy connection to its
        underlying cloud provider.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to the configured Aria Automation
        instance (calling GET /iaas/api/cloud-accounts) returning one result per target. A
        cloud account is flagged when its Healthy property is $false - per the IaaS API
        schema this means there is no connectivity to the cloud provider or the stored
        credentials are invalid. A cloud account in maintenance mode is noted in its row
        but does not on its own ail the check, since maintenance mode is an intentional
        administrative state.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Automation instance or cloud account is configured.
        - Pass: Returns 'Pass' for a target if every cloud account reports Healthy = true.
        - Fail: Returns 'Fail' for a target if one or more cloud accounts report Healthy = false.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        Builds a detailed breakdown table ('Rows') of every cloud account's Name,
        CloudAccountType, Healthy, and InMaintenanceMode.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationCloudAccountHealth -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        Reads all bounded pages for the authenticated scope, not every tenant. Boolean
        false fails; missing or malformed health is Fail. Known failures survive incomplete
        later pages. Maintenance mode is displayed independently and may be Unknown.
        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_cloud_account_health'
    $component = 'Aria Automation'

    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component `
            -Detail 'This legacy API check does not establish VCF 9.0 tenant and organization coverage.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'cloud accounts' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaAutomationInventory -CredentialInfo $Target.CredentialInfo -Path '/iaas/api/cloud-accounts'
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $inventory = $QueryResult

            $cloudAccounts = @($inventory.Rows)
            if (-not $inventory.Complete -and $cloudAccounts.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Fail `
                    -Exception "Failed to query $component for cloud accounts: $($inventory.Detail)" -CompletedAt (Get-Date)
                return
            }
            if ($cloudAccounts.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Skipped `
                    -Detail "No cloud accounts are configured in $component." -SkipReasonTag 'no cloud accounts' -CompletedAt (Get-Date)
                return
            }

            Write-LogMessage -Type DEBUG -Message "Found $($cloudAccounts.Count) cloud account(s) on `"$($Target.Fqdn)`": $(($cloudAccounts | ForEach-Object { $_.name }) -join ', ')"

            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
            $flagged = [System.Collections.Generic.List[String]]::new()

            $hasUnknown = -not $inventory.Complete
            foreach ($cloudAccount in $cloudAccounts) {
                $name = [String]$cloudAccount.name
                if ([String]::IsNullOrWhiteSpace($name)) { $name = [String]$cloudAccount.id }
                $healthValue = 'Unknown'; $maintenanceValue = 'Unknown'; $rowStatus = 'Fail'
                if ($cloudAccount.healthy -is [Bool]) {
                    $healthValue = $cloudAccount.healthy
                    $rowStatus = 'Pass'
                    if (-not $cloudAccount.healthy) { $rowStatus = 'Fail'; $flagged.Add("${name}: no connectivity to the cloud provider or invalid credentials") }
                } else { $hasUnknown = $true }
                if ($cloudAccount.inMaintenanceMode -is [Bool]) { $maintenanceValue = $cloudAccount.inMaintenanceMode }
                $rows.Add([PSCustomObject]@{ Name = $name; CloudAccountType = [String]$cloudAccount.cloudAccountType; Healthy = $healthValue; InMaintenanceMode = $maintenanceValue; Status = $rowStatus })
            }
            if ($flagged.Count -gt 0) { $status = 'Fail'; $detail = $flagged.ToArray() -join '; ' }
            elseif ($hasUnknown) { $status = 'Fail'; $detail = 'Cloud-account health or complete inventory is unavailable. Verify API access and Boolean health evidence.' }
            else { $status = 'Pass'; $detail = "All $($cloudAccounts.Count) $component cloud account(s) report a healthy connection to their cloud provider." }
            if ($hasUnknown -and $flagged.Count -gt 0) { $detail += ' Additional health or inventory evidence is incomplete.' }

            New-VcfUpgradePrecheckResult @ResultParameters -Status $status `
                -Detail $detail -Rows ($rows.ToArray() | Sort-Object -Property Name) -CompletedAt (Get-Date)
        }
}
#endregion
