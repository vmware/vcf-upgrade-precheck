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
#region AriaOps
function Test-VcfUpgradePrecheckAriaOpsNodeNtpStatus {

    <#
        .SYNOPSIS
        Measures the selected NTP peer offset on one Aria Operations node.

        .DESCRIPTION
        Runs systemctl and ntpq through vCenter guest operations, then evaluates the selected
        peer with the shared NTP peer parser and verdict. A selected local clock fails.
        The external peer offset is reported for diagnosis.

        .PARAMETER VmName
        Appliance VM name in vCenter.

        .PARAMETER VCenterFqdn
        Connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        Appliance root credential for guest operations.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaOpsNodeNtpStatus -VmName 'ops01' -VCenterFqdn 'vc.example.com' -Credential (Get-Credential)

        .NOTES
        Broadcom documents ntpq and the ntpd service for Aria Operations 8.x. A selected local fallback clock is not synchronized to an external time server.

        .OUTPUTS
        [PSCustomObject] with node status, selected peer, and offset.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $ntpCommand = 'echo "NTP_SERVICE: $(systemctl is-active ntpd ntp 2>&1 | tr "\n" " ")"; ntpq -pn 2>&1; true'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $ntpCommand
    if (-not $commandResult.Success) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)" }
    }

    $output = $commandResult.ScriptOutput | Out-String
    $serviceMatch = [Regex]::Match($output, 'NTP_SERVICE:[ \t]*(?<states>[^\r\n]*)')
    $serviceStates = if ($serviceMatch.Success) { @($serviceMatch.Groups['states'].Value -split '\s+' | Where-Object { $_ }) } else { @() }
    if ($serviceStates.Count -eq 0) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = "systemctl on `"$VmName`" returned no NTP service state." }
    }

    $peers = @(ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput -Text $output)
    $localClockAddresses = @('127.127.1.0', '127.0.0.1', 'LOCAL(0)')
    $externalPeers = @($peers | Where-Object { $_.Remote -notin $localClockAddresses })
    $localClockSelected = @($peers | Where-Object { $_.IsSystemPeer -and $_.Remote -in $localClockAddresses }).Count -gt 0
    $verdict = Get-VcfUpgradePrecheckAriaOpsForNetworksNtpVerdict -VmName $VmName -ServiceActive ($serviceStates -contains 'active') -Peer $externalPeers
    if ($localClockSelected) {
        $verdict.Status = 'Fail'
        $verdict.FailureReasons = 'The selected NTP peer is the local fallback clock, not an external time server.'
    }
    return $verdict
}
function Test-VcfAriaOpsNtpStatus {

    <#
        .SYNOPSIS
        Checks NTP synchronization on every configured Aria Operations appliance node.

        .DESCRIPTION
        Uses vCenter guest operations on every configured Aria Operations VM. Skips
        targets without GuestOS settings. Inactive NTP, no selected peer, or a selected local
        clock fails. Unreachable external peers warn. The selected-peer offset is diagnostic.
        Command failures and unparseable output return Fail.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly check name.

        .EXAMPLE
        Test-VcfAriaOpsNtpStatus -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        Aria Operations Cluster Upgrade Readiness compares clock skew between nodes.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per known Aria Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_ntp_status'
    $component = 'Aria Operations'
    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }
    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance NTP synchronization checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaOpsEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }

        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $prepared.Credential -Endpoint $prepared.Endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaOpsNodeNtpStatus' `
            -NodeNames @($prepared.NodeNames))
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked NTP synchronization on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
