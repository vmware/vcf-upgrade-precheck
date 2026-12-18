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
#region AriaSshHelpers
function Test-VcfUpgradePrecheckAriaNodeSshServerStatus {
    <#
        .SYNOPSIS
        Evaluates the SSH service state on one Aria appliance VM.
        .DESCRIPTION
        Uses the standard sshd unit for Aria Operations, Logs, and Automation. Networks uses
        the support account and checks all three SSH service units. Standard and Networks warn
        when SSH is active. AutomationUpgrade requires active SSH for the VCF 9.1 migration.
        .PARAMETER Credential
        GuestOS credential for the appliance VM.
        .PARAMETER Profile
        Selects the appliance command, output format, and upgrade SSH requirement.
        .PARAMETER VCenterFqdn
        vCenter managing the appliance VM.
        .PARAMETER VmName
        Configured vCenter inventory VM name.
        .OUTPUTS
        [PSCustomObject] with HostName, Status, and Detail.
        .EXAMPLE
        Test-VcfUpgradePrecheckAriaNodeSshServerStatus -Credential $credential -Profile Standard -VCenterFqdn 'vc.example.com' -VmName 'aria01'
        .NOTES
        Called by Invoke-VcfUpgradePrecheckAriaSshServerStatus.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateSet('Standard', 'Networks', 'AutomationUpgrade')] [String]$Profile,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    if ($Profile -eq 'Networks') {
        $sshStatusCommand = 'sudo systemctl is-active ssh.service sshd.service ssh.socket 2>&1; true'
    } else {
        $sshStatusCommand = 'systemctl is-active sshd || true'
    }
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $sshStatusCommand
    if (-not $commandResult.Success) {
        if ($Profile -eq 'AutomationUpgrade') {
            if ($commandResult.ErrorCategory -in 'ToolsNotRunning', 'VmNotFound', 'VmAmbiguous', 'VmLookupFailed', 'GuestAuthenticationFailed', 'TlsConnectionFailed') {
                return [PSCustomObject]@{ HostName = $VmName; Status = 'Warning'; Detail = 'SSH service state could not be verified. Check VMware Tools and guest access, then rerun the check.' }
            }
            return [PSCustomObject]@{ HostName = $VmName; Status = 'Error'; Detail = 'SSH service state could not be read. Verify guest access and rerun.' }
        }
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Fail'
            Detail   = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
        }
    }

    if ($Profile -eq 'Networks') {
        $sshStates = @(($commandResult.ScriptOutput | Out-String) -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $recognizedStates = @('active', 'inactive', 'failed', 'unknown', 'activating', 'deactivating')
        $unrecognizedStates = @($sshStates | Where-Object { $_ -notin $recognizedStates })
        if ($sshStates.Count -eq 0 -or $unrecognizedStates.Count -gt 0) {
            return [PSCustomObject]@{
                HostName = $VmName
                Status   = 'Fail'
                Detail   = "systemctl on `"$VmName`" returned an unrecognized SSH state: `"$($sshStates -join ' ')`"."
            }
        }
        if ($sshStates -contains 'active') {
            return [PSCustomObject]@{
                HostName = $VmName
                Status   = 'Warning'
                Detail   = 'SSH service is active - disable it when not needed for troubleshooting.'
            }
        }
        if ($sshStates.Count -ne 3 -or 'activating' -in $sshStates -or 'deactivating' -in $sshStates -or
            @($sshStates | Where-Object { $_ -in @('inactive','failed') }).Count -eq 0) {
            return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = 'Networks SSH service evidence is incomplete, transient, or unavailable. Verify ssh-service status in the appliance CLI.' }
        }
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Pass'
            Detail   = 'SSH service is inactive.'
        }
    }

    $sshState = ($commandResult.ScriptOutput | Out-String).Trim()
    if ($Profile -eq 'AutomationUpgrade') {
        switch ($sshState) {
            'active' {
                return [PSCustomObject]@{ HostName = $VmName; Status = 'Pass'; Detail = 'SSH is active on this source node.' }
            }
            { $_ -in 'inactive', 'failed' } {
                return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = "SSH is $sshState on this source node. Enable SSH, then rerun this check." }
            }
            default {
                return [PSCustomObject]@{ HostName = $VmName; Status = 'Warning'; Detail = 'SSH service state is unknown or transitional. Verify the service state and rerun.' }
            }
        }
    }
    if ($sshState -eq 'inactive') {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Pass'
            Detail   = 'SSH server (sshd) is inactive.'
        }
    }
    if ($sshState -eq 'active') {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Warning'
            Detail   = 'SSH server (sshd) is active - disable it when not needed for troubleshooting.'
        }
    }
    return [PSCustomObject]@{
        HostName = $VmName
        Status   = 'Fail'
        Detail   = "`"$sshStatusCommand`" on `"$VmName`" returned an unrecognized sshd state: `"$sshState`"."
    }
}
function Invoke-VcfUpgradePrecheckAriaSshServerStatus {
    <#
        .SYNOPSIS
        Checks SSH service state across the configured nodes of each Aria target.
        .DESCRIPTION
        Produces one VcfUpgradePrecheck.Result per target and one HostDetails row per configured VM.
        A target without a vCenter or VM name is skipped before resolving guest credentials.
        .PARAMETER CheckId
        Catalog check ID.
        .PARAMETER Component
        Product display name.
        .PARAMETER Context
        Current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional friendly result name.
        .PARAMETER Endpoints
        Product endpoints from the context.
        .PARAMETER Profile
        Standard root, Networks support-account, or AutomationUpgrade root SSH check.
        .PARAMETER Targets
        Connected product targets.
        .OUTPUTS
        [Object[]] of VcfUpgradePrecheck.Result objects.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaSshServerStatus -CheckId 'aria_ops_ssh_server_status' -Component 'Aria Operations' -Context $context -DisplayName '' -Endpoints $context.AriaOpsEndpoints -Profile Standard -Targets $targets
        .NOTES
        Keeps product connection handling in each product's target helper.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Endpoints,
        [Parameter(Mandatory = $true)] [ValidateSet('Standard', 'Networks', 'AutomationUpgrade')] [String]$Profile,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Targets
    )

    $startedAt = Get-Date
    if ($Targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$Component is not deployed in this environment." -SkipReasonTag "$Component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $severityByStatus = @{ Fail = 4; Error = 3; Warning = 2; Pass = 1 }
    $credentialUsername = if ($Profile -eq 'Networks') { 'support' } else { 'root' }
    $serviceName = if ($Profile -eq 'Networks') { 'SSH service' } else { 'SSH server' }
    $results = foreach ($target in $Targets) {
        $resultDisplayName = if ($Targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription "appliance $serviceName checks" `
            -CheckId $CheckId -Component $Component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints $Endpoints -StartedAt $startedAt -Target $target -Username $credentialUsername
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $endpoint = $prepared.Endpoint
        $credential = $prepared.Credential
        $nodeNames = @($prepared.NodeNames)
        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $Component -Context $Context `
            -Credential $credential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaNodeSshServerStatus' `
            -NodeNames $nodeNames -NodeParameters @{ Profile = $Profile })

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $CheckId -Component $Component `
            -DetailPrefix "Checked $serviceName status on" -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }
    return @($results)
}
#endregion
