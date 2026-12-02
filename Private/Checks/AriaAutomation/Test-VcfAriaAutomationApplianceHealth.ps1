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
function Test-VcfUpgradePrecheckAriaAutomationNodeHealth {

    <#
        .SYNOPSIS
        Runs and evaluates `vracli health check` for a single Aria Automation appliance node.

        .DESCRIPTION
        Helper for Test-VcfAriaAutomationApplianceHealth. Runs
        `vracli health check --json --checks-location /opt/health/default-specs/ --profile default`
        on the named VM via Invoke-VcfApplianceCommand (guest operations through vCenter, not a
        direct SSH session) and parses the JSON array of per-check results it returns.

        Each check reports a status. Passed diagnostics produce Pass. Explicit failed
        diagnostics produce Fail during 9.1 preparation and Warning for other targets.
        Other nonempty states remain Warning. Empty or malformed arrays and rows fail;
        validated rows remain visible beside those errors.

        .PARAMETER UpgradeTo91
        Preserves failed appliance diagnostics as failures during 9.1 preparation.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS root credential to authenticate the guest operation.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaAutomationNodeHealth -Credential $credential -VCenterFqdn 'vc.example.com' -VmName 'automation-node'
        .NOTES
        Legacy profile evidence only; collection success does not establish target compatibility.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Warning'/'Fail'), Detail, and Checks
        (parsed vracli output, empty on failure) properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter()] [Switch]$UpgradeTo91,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $healthCommand = 'vracli health check --json --checks-location /opt/health/default-specs/ --profile default'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $healthCommand

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Fail'
            Detail   = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
            Checks   = @()
        }
    }

    try {
        $checks = ConvertFrom-Json -InputObject $commandResult.ScriptOutput -NoEnumerate -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Fail'
            Detail   = "`"$healthCommand`" on `"$VmName`" returned output that could not be parsed as JSON: $($_.Exception.Message)"
            Checks   = @()
        }
    }

    if ($checks -isnot [Array] -or $checks.Count -eq 0) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = 'Health evidence must be a nonempty JSON array.'; Checks = @() }
    }
    $checkRows = [Collections.Generic.List[Object]]::new()
    $hasInvalidEvidence = $false
    foreach ($check in $checks) {
        $title = 'Unknown check'
        $observedStatus = 'Unknown'
        $resource = ''
        $description = ''
        $rowStatus = 'Unknown'
        $isValid = $check -is [PSCustomObject] -and $check.title -is [String] -and
            -not [String]::IsNullOrWhiteSpace($check.title) -and $check.status -is [String] -and
            -not [String]::IsNullOrWhiteSpace($check.status)
        if ($isValid) {
            $title = $check.title
            $observedStatus = $check.status
            if ($check.status -ceq 'passed') { $rowStatus = 'Pass' }
            elseif ($check.status -ceq 'failed') { $rowStatus = 'Fail' }
            else { $rowStatus = 'Warning' }
        } else { $hasInvalidEvidence = $true }
        if ($check.resource -is [String]) { $resource = $check.resource }
        if ($check.description -is [String]) { $description = $check.description }
        $checkRows.Add([PSCustomObject]@{ Title = $title; Resource = $resource; Description = $description; Status = $rowStatus; ObservedStatus = $observedStatus })
    }
    $problemChecks = @($checkRows | Where-Object { $_.Status -ne 'Pass' })
    $nodeStatus = 'Pass'
    $detail = "All $($checkRows.Count) vracli health check(s) passed on `"$VmName`"."
    if ($hasInvalidEvidence) {
        $nodeStatus = 'Fail'
        $detail = 'Health evidence contains malformed rows; validated observations are retained.'
    } elseif ($problemChecks.Count -gt 0) {
        $nodeStatus = 'Warning'
        if ($UpgradeTo91 -and @($problemChecks | Where-Object Status -eq 'Fail').Count -gt 0) { $nodeStatus = 'Fail' }
        $detail = ($problemChecks | ForEach-Object { "$($_.Title): $($_.Status)" }) -join '; '
    }
    return [PSCustomObject]@{ HostName = $VmName; Status = $nodeStatus; Detail = $detail; Checks = $checkRows.ToArray() }
}
function Test-VcfAriaAutomationApplianceHealth {

    <#
        .SYNOPSIS
        Runs `vracli health check` on every Aria Automation appliance node and flags any node
        reporting a failing self-check.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs Test-VcfUpgradePrecheckAriaAutomationNodeHealth
        against every VM name configured on the endpoint (Private/Environments.ps1's VmNames
        field). Aria Automation is commonly deployed as a load-balanced multi-node cluster, so
        VM names must be configured explicitly. Reports per-node sub-progress via
        Write-VcfUpgradePrecheckSubProgress as each node is checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed (VMware Tools not
          running, VM not found, non-zero exit code, unparsable output), or health evidence is
          empty or contains malformed rows.
        - Fail: A node reports a failed diagnostic during 9.1 preparation.
        - Warning: Other non-passed diagnostic states, or failed diagnostics for other targets.
        - Pass: Every health check on every node reports 'passed'.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER VcfDestinationRelease
        Selected target; failed diagnostics remain Fail for 9.1 preparation.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationApplianceHealth -Context $context
        .NOTES
        VCF 5/vSphere only; VCF 9 calls stop before discovery and guest preparation.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance with guestOS
        checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_appliance_health'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy vracli health profiles do not establish VCF 9.0 management-service upgrade readiness.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $upgradeTo91 = Test-VcfUpgradePrecheckAutomation91Destination -Destination $VcfDestinationRelease
    $severityByStatus = @{ Fail = 3; Warning = 2; Pass = 1 }

    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance health checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaAutomationEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $endpoint = $prepared.Endpoint
        $rootCredential = $prepared.Credential

        $nodeNames = @($endpoint.VmNames)
        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $rootCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaAutomationNodeHealth' `
            -NodeNames $nodeNames -NodeParameters @{ UpgradeTo91 = $upgradeTo91 })

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
