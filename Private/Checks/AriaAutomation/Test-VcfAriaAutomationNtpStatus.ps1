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
function Test-VcfUpgradePrecheckAriaAutomationNodeNtpStatus {

    <#
        .SYNOPSIS
        Runs and evaluates `vracli ntp status --local` for a single Aria Automation appliance node.

        .DESCRIPTION
        Helper for Test-VcfAriaAutomationNtpStatus. Runs `vracli ntp status --local` on the named
        VM via Invoke-VcfApplianceCommand (guest operations through vCenter, not a direct SSH
        session) and parses the "System clock synchronized" and "NTP service" lines from its
        plain-text output (there is no JSON option for this vracli subcommand). Passes only when
        exactly one local clock line reports "yes" and one service line reports "active".
        An explicit "no" or "inactive" fails independently of unavailable companion evidence;
        missing, duplicate or unrecognized fields remain Unknown/Fail.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS root credential to authenticate the guest operation.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaAutomationNodeNtpStatus -Credential $credential -VCenterFqdn 'vc.example.com' -VmName 'automation-node'
        .NOTES
        Observes the existing local status command; never starts synchronization or changes time.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Fail'), and Detail properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $ntpCommand = 'vracli ntp status --local'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $ntpCommand

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Fail'
            Detail   = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
        }
    }

    $output = [String]$commandResult.ScriptOutput
    $syncMatches = [Regex]::Matches($output, '(?m)^[\t ]*System clock synchronized:[\t ]*([^\r\n]*)\r?$')
    $serviceMatches = [Regex]::Matches($output, '(?m)^[\t ]*NTP service:[\t ]*([^\r\n]*)\r?$')
    $synchronized = 'Unknown'
    $ntpService = 'Unknown'
    if ($syncMatches.Count -eq 1) {
        $syncValue = $syncMatches[0].Groups[1].Value.Trim()
        if ($syncValue -cin @('yes', 'no')) { $synchronized = $syncValue }
    }
    if ($serviceMatches.Count -eq 1) {
        $serviceValue = $serviceMatches[0].Groups[1].Value.Trim()
        if ($serviceValue -cin @('active', 'inactive')) { $ntpService = $serviceValue }
    }
    $nodeStatus = 'Pass'
    $detail = "System clock synchronized: $synchronized, NTP service: $ntpService."
    if ($synchronized -ceq 'no' -or $ntpService -ceq 'inactive') { $nodeStatus = 'Fail' }
    elseif ($synchronized -ceq 'Unknown' -or $ntpService -ceq 'Unknown') {
        $nodeStatus = 'Fail'
        $detail = "NTP status could not be parsed as complete, unique supported evidence. $detail"
    }
    return [PSCustomObject]@{ HostName = $VmName; Status = $nodeStatus; Detail = $detail }
}
function Test-VcfAriaAutomationNtpStatus {

    <#
        .SYNOPSIS
        Runs `vracli ntp status --local` on every Aria Automation appliance node and flags any
        node whose clock is not synchronized or whose NTP service is not active.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs Test-VcfUpgradePrecheckAriaAutomationNodeNtpStatus
        against every VM name configured on the endpoint (Private/Environments.ps1's VmNames
        field). Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress as each node is
        checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a node's guestOS command failed or returned unparsable
          output, missing/duplicate status lines or unknown states without an independent failure.
        - Fail: A node's clock is not synchronized or its NTP service is not active.
        - Pass: Every node's clock is synchronized and its NTP service is active.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationNtpStatus -Context $context
        .NOTES
        VCF 5/vSphere only; native VCF 9 node coverage and command applicability remain open.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Automation instance with guestOS
        checks enabled.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_ntp_status'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy vracli NTP status does not establish VCF 9.0 management-service upgrade readiness.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }

    $targets = Get-VcfUpgradePrecheckAriaAutomationTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance NTP checks' -CheckId $checkId `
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
            -Credential $rootCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaAutomationNodeNtpStatus' `
            -NodeNames $nodeNames)

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked NTP status on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
