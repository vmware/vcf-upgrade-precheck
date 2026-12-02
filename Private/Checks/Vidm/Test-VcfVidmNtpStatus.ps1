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
#region Vidm
function Test-VcfUpgradePrecheckVidmNodeNtpStatus {

    <#
        .SYNOPSIS
        Checks time synchronization on one VMware Identity Manager (vIDM) node.

        .DESCRIPTION
        vIDM syncs with the ESXi host by default, so the node passes when VMware Tools time sync is
        enabled. Otherwise it falls back to the shared NTP peer evaluation in
        Test-VcfUpgradePrecheckAriaOpsForLogsNodeNtpStatus. Live-verified 2026-10-29: a node on Host Time
        refuses ntpq connections because ntpd is not running.

        .PARAMETER VmName
        Appliance VM name in vCenter.

        .PARAMETER VCenterFqdn
        Connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        Appliance root credential for guest operations.

        .PARAMETER OffsetWarningMilliseconds
        Absolute selected-peer offset that raises a Warning. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute selected-peer offset that raises a Fail. Default 1000.

        .OUTPUTS
        [PSCustomObject] with node status, active time source, and offset.

        .EXAMPLE
        Test-VcfUpgradePrecheckVidmNodeNtpStatus -VmName 'idm01' -VCenterFqdn 'vc.example.com' -Credential (Get-Credential)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $syncResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText 'vmware-toolbox-cmd timesync status 2>&1; true'
    if ($syncResult.Success -and ($syncResult.ScriptOutput | Out-String) -match '(?im)^\s*Enabled\s*$') {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Pass'; ActiveSource = 'ESXi host time (VMware Tools)'; OffsetMilliseconds = 'N/A'; FailureReasons = 'N/A' }
    }
    return Test-VcfUpgradePrecheckAriaOpsForLogsNodeNtpStatus @PSBoundParameters
}
function Test-VcfVidmNtpStatus {

    <#
        .SYNOPSIS
        Checks time synchronization on every VMware Identity Manager (vIDM) node.

        .DESCRIPTION
        For each endpoint with guestOS checks enabled (a VCenterFqdn configured), runs the node
        evaluator Test-VcfUpgradePrecheckVidmNodeNtpStatus through vCenter guest operations as root on every
        configured VM name. A node passes when VMware Tools syncs its time with the ESXi host, which
        is the vIDM default. Otherwise the node fails if NTP is inactive, no peer is selected, or the
        selected-peer offset reaches 1000 ms. It warns at 100 ms, when a peer is unreachable, or when
        fewer than two distinct time servers are reported.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER OffsetWarningMilliseconds
        Absolute selected-peer offset that raises a Warning. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute selected-peer offset that raises a Fail. Default 1000.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per vIDM endpoint.

        .EXAMPLE
        Test-VcfVidmNtpStatus -Context $context

        .NOTES
        The selected-peer offset measures node-to-peer skew, not direct skew between nodes.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100
    )

    $startedAt = Get-Date
    $checkId = 'vidm_ntp_status'
    $component = 'VMware Identity Manager (vIDM)'
    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }
    $nodeParameters = @{ OffsetWarningMilliseconds = $OffsetWarningMilliseconds; OffsetFailMilliseconds = $OffsetFailMilliseconds }
    $targets = @(Get-VcfUpgradePrecheckVidmGuestOsTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance NTP synchronization checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.VidmEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }

        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $prepared.Credential -Endpoint $prepared.Endpoint -NodeCommand 'Test-VcfUpgradePrecheckVidmNodeNtpStatus' `
            -NodeNames @($prepared.NodeNames) -NodeParameters $nodeParameters)
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked NTP synchronization on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
