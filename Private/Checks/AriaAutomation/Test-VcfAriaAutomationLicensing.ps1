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
function ConvertFrom-VcfUpgradePrecheckVracliLicenseTable {

    <#
        .SYNOPSIS
        Parses the fixed-width table printed by `vracli license --detailed`.

        .DESCRIPTION
        Helper for Test-VcfAriaAutomationLicensing. `vracli license --detailed` has no `--json`
        output mode; it prints a header row, a dashed separator row, and zero or more data rows.
        Column boundaries are derived from the separator row's dash groups rather than by
        splitting on whitespace, because cell values (e.g. Expiration, Last Seen) contain
        internal spaces. Empty/whitespace-only input and a table with a header but no data rows
        both mean no license is active, and both return an empty array.

        .PARAMETER Output
        The raw stdout of `vracli license --detailed`.

        .OUTPUTS
        [Object[]] One object per data row, with properties named after the table's column headers.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    if ([String]::IsNullOrWhiteSpace($Output)) {
        return @()
    }

    $lines = $Output -split "`r?`n" | Where-Object { $_.Trim() -ne '' }
    if ($lines.Count -lt 2 -or $lines[1] -notmatch '^-+(\s+-+)*$') {
        throw [System.InvalidOperationException]::new('Output is not a recognized "vracli license --detailed" table (missing header/dash separator row).')
    }

    $headerLine = $lines[0]
    $columns = [Regex]::Matches($lines[1], '-+') | ForEach-Object {
        [PSCustomObject]@{
            Name  = $headerLine.Substring($_.Index, [Math]::Min($_.Length, [Math]::Max($headerLine.Length - $_.Index, 0))).Trim()
            Start = $_.Index
        }
    }

    if ($lines.Count -eq 2) {
        return @()
    }

    $rows = for ($lineIndex = 2; $lineIndex -lt $lines.Count; $lineIndex++) {
        $line = $lines[$lineIndex]
        $row = [ordered]@{}
        for ($colIndex = 0; $colIndex -lt $columns.Count; $colIndex++) {
            $start = $columns[$colIndex].Start
            if ($start -ge $line.Length) {
                $row[$columns[$colIndex].Name] = ''
                continue
            }
            $end = if ($colIndex -lt $columns.Count - 1) { [Math]::Min($columns[$colIndex + 1].Start, $line.Length) } else { $line.Length }
            $row[$columns[$colIndex].Name] = $line.Substring($start, $end - $start).Trim()
        }
        [PSCustomObject]$row
    }

    return @($rows)
}
function Get-VcfUpgradePrecheckAriaAutomationLicenseWarning {
    <#
        .SYNOPSIS
        Formats expiration warnings for valid Aria Automation licenses.
        .DESCRIPTION
        Reports expired licenses and licenses expiring within the configured warning period.
        .PARAMETER Now
        Current time used for comparisons.
        .PARAMETER ValidRows
        Parsed rows whose Valid property is True.
        .PARAMETER WarningThresholdDays
        Days before expiration at which to warn.
        .OUTPUTS
        [Object[]] of warning strings.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaAutomationLicenseWarning -Now (Get-Date) -ValidRows @() -WarningThresholdDays 90
        .NOTES
        Expiration strings use the invariant culture format returned by vracli.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$ValidRows,
        [Parameter(Mandatory = $true)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays
    )

    $flagged = [System.Collections.Generic.List[String]]::new()
    foreach ($row in $validRows) {
        $expirationDate = $null
        if (-not [String]::IsNullOrWhiteSpace($row.Expiration)) {
            $expirationDate = [DateTime]::Parse($row.Expiration, [System.Globalization.CultureInfo]::InvariantCulture)
        }
        if (-not $expirationDate) {
            continue
        }
        $daysRemaining = [Math]::Floor(($expirationDate - $now).TotalDays)
        if ($expirationDate -lt $now) {
            $flagged.Add("License `"$($row.Product)`" expired on $($row.Expiration)")
        } elseif ($expirationDate -lt $now.AddDays($WarningThresholdDays)) {
            $flagged.Add("License `"$($row.Product)`" expires on $($row.Expiration) ($daysRemaining day(s) remaining)")
        }
    }

    return $flagged.ToArray()
}
function Test-VcfAriaAutomationLicensing {

    <#
        .SYNOPSIS
        Reports Aria Automation's active license entitlement and flags a missing/invalid license.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs `vracli license --detailed` via
        Invoke-VcfApplianceCommand against a single appliance node (license state is a
        cluster-wide Kubernetes custom object in Aria Automation, not per-node, so unlike
        Test-VcfAriaAutomationApplianceHealth this does not fan out across every VmNames entry).
        `vracli license` has no `--json` output mode, so the command's fixed-width table is
        parsed with ConvertFrom-VcfUpgradePrecheckVracliLicenseTable. No REST equivalent exists - Aria
        The inspected legacy IaaS specification has no licensing path; this collector uses the
        existing guest command. That absence does not establish every API or VCF 9 behavior. `vracli license --detailed` has been observed to exit non-zero
        (e.g. code 61) while still printing a valid header-only table for an unlicensed system,
        so a non-zero exit code with output present is still parsed rather than treated as a
        hard failure; only a non-zero exit code with no output is reported as a Fail.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or the guestOS command failed with no usable output
          (VMware Tools not running, VM not found, non-zero exit code with empty output,
          unrecognized table output, etc.).
        - Fail: The table has no rows (Aria Automation is unlicensed), or none of its rows has
          Valid = 'True'.
        - Warning: At least one license row has Valid = 'True', but a valid row's Expiration is
          expired or expires within WarningThresholdDays. A blank Expiration (no expiry date
          reported) is treated as never expiring and never raises a Warning on its own.
        - Pass: At least one license row has Valid = 'True', and no valid row is expired or
          expiring within WarningThresholdDays.

        The parsed table rows (minus the license Key column) are reported via the result's Rows
        property, matching the breakdown-table presentation used by the other Aria Suite
        licensing checks, rather than being embedded as preformatted text in Detail.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry to raise a Warning instead of a Pass, for a valid license
        with a parsable Expiration date. Default 90, matching the other Aria Suite licensing
        checks.

        .EXAMPLE
        Test-VcfAriaAutomationLicensing -Context $context
        .NOTES
        VCF 5/vSphere only; VCF 9 calls stop before legacy discovery and guest operations.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance with guestOS
        checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(90, 365)] [Int]$WarningThresholdDays = 90
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_licensing'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId 'aria_automation_licensing' -Status Skipped -Component 'Aria Automation' -DisplayName $DisplayName `
            -Detail 'VCF 9.0 licensing evidence must come from Operations; this legacy product licensing collector is excluded.' -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $licenseCommand = 'vracli license --detailed'

    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $now = Get-Date

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'the licensing check' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaAutomationEndpoints) -StartedAt $startedAt -Target $target -SingleNode
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $endpoint = $prepared.Endpoint
        $rootCredential = $prepared.Credential

        $vmName = $endpoint.VmNames[0]
        $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $endpoint.VCenterFqdn -Credential $rootCredential -ScriptText $licenseCommand

        $hasParsableOutput = $commandResult.ErrorCategory -eq 'NonZeroExitCode' -and -not [String]::IsNullOrWhiteSpace($commandResult.ScriptOutput)
        if (-not $commandResult.Success -and -not $hasParsableOutput) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $licenseRows = ConvertFrom-VcfUpgradePrecheckVracliLicenseTable -Output $commandResult.ScriptOutput
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Exception "`"$licenseCommand`" on `"$vmName`" returned output that could not be parsed: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if ($licenseRows.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Detail "$component has no active license." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        foreach ($row in $licenseRows) {
            if ($row.PSObject.Properties.Name -contains 'Key') {
                $row.PSObject.Properties.Remove('Key')
            }
        }
        $validRows = @($licenseRows | Where-Object { $_.Valid -eq 'True' })

        if ($validRows.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Detail "$component has no valid license active." -Rows $licenseRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $flagged = @(Get-VcfUpgradePrecheckAriaAutomationLicenseWarning -Now $now -ValidRows $validRows -WarningThresholdDays $WarningThresholdDays)
        if ($flagged.Count -gt 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning `
                -TargetComponent $target.Fqdn -Detail ($flagged -join '; ') -Rows $licenseRows `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
            -TargetComponent $target.Fqdn -Detail "$component has $($validRows.Count) active license(s)." -Rows $licenseRows `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
