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
function Test-VcfAriaAutomationProjectZoneConfiguration {

    <#
        .SYNOPSIS
        Verifies that every Aria Automation project has at least one Cloud Zone assigned.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance (the SDDC-Manager-known one, plus any standalone endpoint declared on the
        environment - see Private/AriaAutomationHelpers.ps1) and calls GET /iaas/api/projects
        against each, returning one result per target. A project is flagged when its Zones
        property is empty - per the IaaS API schema, a project with no Cloud Zone assignment
        cannot place any workload and blocks every deployment attempt against it.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Automation instance or project is configured.
        - Pass: Returns 'Pass' for a target if every project has at least one Cloud Zone assigned.
        - Fail: Returns 'Fail' for a target if one or more projects have zero Cloud Zones
          assigned.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails.

        Builds a detailed breakdown table ('Rows') of every project's Name, ZoneCount, and
        AdministratorCount.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationProjectZoneConfiguration -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        Reads bounded pages for the authenticated scope. Explicit empty zone arrays fail;
        missing, null or malformed assignments report Fail. Preserves known failures
        beside incomplete later pages. This does not establish resource availability.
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
    $checkId = 'aria_automation_project_zone_configuration'
    $component = 'Aria Automation'

    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component `
            -Detail 'This legacy API check does not establish VCF 9.0 tenant and organization coverage.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context

    return Invoke-VcfUpgradePrecheckPerTargetCheck -CheckId $checkId -Component $component -DisplayName $DisplayName -StartedAt $startedAt -Target $targets `
        -QueryDescription 'projects' `
        -Query {
            param($Target)
            Get-VcfUpgradePrecheckAriaAutomationInventory -CredentialInfo $Target.CredentialInfo -Path '/iaas/api/projects'
        } `
        -Evaluate {
            param($Target, $QueryResult, $ResultParameters)
            $inventory = $QueryResult

            $projects = @($inventory.Rows)
            if (-not $inventory.Complete -and $projects.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Fail `
                    -Exception "Failed to query $component for projects: $($inventory.Detail)" -CompletedAt (Get-Date)
                return
            }
            if ($projects.Count -eq 0) {
                New-VcfUpgradePrecheckResult @ResultParameters -Status Skipped `
                    -Detail "No projects are configured in $component." -SkipReasonTag 'no projects' -CompletedAt (Get-Date)
                return
            }

            Write-LogMessage -Type DEBUG -Message "Found $($projects.Count) project(s) on `"$($Target.Fqdn)`": $(($projects | ForEach-Object { $_.name }) -join ', ')"

            $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
            $flagged = [System.Collections.Generic.List[String]]::new()

            $hasUnknown = -not $inventory.Complete
            foreach ($project in $projects) {
                $name = [String]$project.name
                if ([String]::IsNullOrWhiteSpace($name)) { $name = [String]$project.id }
                $zoneCount = 'Unknown'; $administratorCount = 'Unknown'; $rowStatus = 'Fail'
                $zoneIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
                $validZones = $project.zones -is [Collections.IList]
                if ($validZones) {
                    foreach ($zone in $project.zones) {
                        if ($null -eq $zone -or $zone.zoneId -isnot [String] -or [String]::IsNullOrWhiteSpace($zone.zoneId) -or -not $zoneIds.Add($zone.zoneId)) { $validZones = $false; break }
                    }
                }
                if ($validZones) {
                    $zoneCount = $project.zones.Count; $rowStatus = 'Pass'
                    if ($zoneCount -eq 0) { $rowStatus = 'Fail'; $flagged.Add("${name}: no Cloud Zone assigned") }
                } else { $hasUnknown = $true }
                if ($project.administrators -is [Collections.IList]) { $administratorCount = $project.administrators.Count }
                $rows.Add([PSCustomObject]@{ Name = $name; ZoneCount = $zoneCount; AdministratorCount = $administratorCount; Status = $rowStatus })
            }
            if ($flagged.Count -gt 0) { $status = 'Fail'; $detail = $flagged.ToArray() -join '; ' }
            elseif ($hasUnknown) { $status = 'Fail'; $detail = 'Project assignments or complete inventory are unavailable. Verify API access and zone-list evidence.' }
            else { $status = 'Pass'; $detail = "All $($projects.Count) $component project(s) have at least one Cloud Zone assigned." }
            if ($hasUnknown -and $flagged.Count -gt 0) { $detail += ' Additional assignment or inventory evidence is incomplete.' }

            New-VcfUpgradePrecheckResult @ResultParameters -Status $status `
                -Detail $detail -Rows ($rows.ToArray() | Sort-Object -Property Name) -CompletedAt (Get-Date)
        }
}
#endregion
