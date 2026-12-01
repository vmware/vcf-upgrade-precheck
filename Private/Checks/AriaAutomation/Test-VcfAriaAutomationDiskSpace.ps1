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
function ConvertFrom-VcfUpgradePrecheckAriaAutomationDiskOutput {
    <#
        .SYNOPSIS
        Parses every reported legacy Automation disk block without dropping malformed evidence.
        .DESCRIPTION
        Requires unique absolute mount names and one total/free line per device block. Free
        percentage must be an invariant decimal from zero through100; invalid blocks retain
        Fail rows beside valid observations. Does not infer unreported expected mounts.
        .PARAMETER Text
        Output of the existing local vracli disk-mgr command.
        .EXAMPLE
        $mounts = @(ConvertFrom-VcfUpgradePrecheckAriaAutomationDiskOutput -Text $output)
        .NOTES
        Uses the existing80%-used warning and100%-used full thresholds for legacy appliances.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    $headers = [Regex]::Matches($Text, '(?m)^/dev/[^\r\n]*')
    $headerPattern = [Regex]::new('^/dev/\S+\((/[^)\r\n]*)\):[\t ]*$')
    $totalPattern = [Regex]::new('(?m)^[\t ]*Total size:[\t ]*([^\r\n]*)\r?$')
    $freePattern = [Regex]::new('(?m)^[\t ]*Free:[\t ]*([^\r\n]*)\r?$')
    $percentPattern = [Regex]::new('^\S+\(([0-9]+(?:\.[0-9]+)?)%\)$')
    $mounts = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $rows = [Collections.Generic.List[Object]]::new()
    for ($index = 0; $index -lt $headers.Count; $index++) {
        $header = $headers[$index]
        $end = $Text.Length
        if ($index + 1 -lt $headers.Count) { $end = $headers[$index + 1].Index }
        $block = $Text.Substring($header.Index, $end - $header.Index)
        $identity = $headerPattern.Match($header.Value)
        $mountPath = 'Unknown mount'
        $totalSize = 'Unknown'
        $usedPercent = 'Unknown'
        $mountStatus = 'Fail'
        $totalMatches = $totalPattern.Matches($block)
        $freeMatches = $freePattern.Matches($block)
        if ($identity.Success) { $mountPath = $identity.Groups[1].Value }
        $isValid = $identity.Success -and $mounts.Add($mountPath) -and $totalMatches.Count -eq 1 -and $freeMatches.Count -eq 1
        if ($isValid) {
            $totalSize = $totalMatches[0].Groups[1].Value.Trim()
            $free = $percentPattern.Match($freeMatches[0].Groups[1].Value.Trim())
            $freePercent = 0.0
            $isValid = -not [String]::IsNullOrWhiteSpace($totalSize) -and $free.Success -and
                [Double]::TryParse($free.Groups[1].Value, [Globalization.NumberStyles]::AllowDecimalPoint, [Globalization.CultureInfo]::InvariantCulture, [Ref]$freePercent) -and
                -not [Double]::IsInfinity($freePercent) -and $freePercent -ge 0 -and $freePercent -le 100
            if ($isValid) {
                $usedPercent = [Math]::Round(100 - $freePercent, 1)
                $mountStatus = 'Pass'
                if ($usedPercent -ge 100) { $mountStatus = 'Full' }
                elseif ($usedPercent -gt 80) { $mountStatus = 'Warning' }
            }
        }
        $rows.Add([PSCustomObject]@{ Mount = $mountPath; TotalSize = $totalSize; UsedPercent = $usedPercent; Status = $mountStatus })
    }
    return $rows.ToArray()
}
function Test-VcfUpgradePrecheckAriaAutomationNodeDiskSpace {

    <#
        .SYNOPSIS
        Runs and evaluates `vracli disk-mgr` for a single Aria Automation appliance node.

        .DESCRIPTION
        Helper for Test-VcfAriaAutomationDiskSpace. Runs `vracli disk-mgr` on the named VM via
        Invoke-VcfApplianceCommand (guest operations through vCenter, not a direct SSH session)
        and parses its plain-text, per-mount output (there is no JSON option for this vracli
        subcommand) into a used-percent figure per mount. Every mount warns above 80% used
        (less than 20% free) and reports Full at 100% used. Every reported device block must
        provide unique mount identity and valid free-space evidence; invalid blocks remain
        Fail beside valid rows. Missing expected mounts are not independently discovered.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS root credential to authenticate the guest operation.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaAutomationNodeDiskSpace -Credential $credential -VCenterFqdn 'vc.example.com' -VmName 'automation-node'
        .NOTES
        Reads current local utilization only; does not resize filesystems or certify target capacity.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Warning'/'Fail'), Detail, and Mounts
        (parsed per-mount usage, empty on failure) properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $diskCommand = 'vracli disk-mgr'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $diskCommand

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            HostName = $VmName
            Status   = 'Fail'
            Detail   = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
            Mounts   = @()
        }
    }

    $mountRows = @(ConvertFrom-VcfUpgradePrecheckAriaAutomationDiskOutput -Text ([String]$commandResult.ScriptOutput))
    if ($mountRows.Count -eq 0) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = "`"$diskCommand`" returned no parseable disk usage data."; Mounts = @() }
    }
    $nodeStatus = 'Pass'
    if (@($mountRows | Where-Object { $_.Status -in @('Fail','Full') }).Count -gt 0) { $nodeStatus = 'Fail' }
    elseif (@($mountRows | Where-Object { $_.Status -eq 'Warning' }).Count -gt 0) { $nodeStatus = 'Warning' }
    $mountSummary = ($mountRows | ForEach-Object { "$($_.Mount): $($_.UsedPercent)% used ($($_.Status))" }) -join ', '
    return [PSCustomObject]@{ HostName = $VmName; Status = $nodeStatus; Detail = $mountSummary; Mounts = $mountRows }
}
function Test-VcfAriaAutomationDiskSpace {

    <#
        .SYNOPSIS
        Runs `vracli disk-mgr` on every Aria Automation appliance node and flags any node with a
        mount approaching or at capacity.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaAutomationTarget to connect to every known Aria Automation
        instance, then for each target with guestOS checks enabled (a VCenterFqdn configured on
        its endpoint) connects to that vCenter and runs Test-VcfUpgradePrecheckAriaAutomationNodeDiskSpace
        against every VM name configured on the endpoint (Private/Environments.ps1's VmNames
        field). Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress as
        each node is checked.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node):
        - Skipped: Returns 'Skipped' if no Aria Automation instance is known at all, or if a
          target has no VCenterFqdn configured (guestOS checks not enabled for that endpoint).
        - Error: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, a node's guestOS command failed or returned unparsable
          output, or a mount is full (100% used).
        - Warning: Any mount is above 80% used but below 100% used.
        - Pass: Every mount on every node is at or below 80% used. Database-export space
          is assessed separately by Test-VcfAriaAutomationExportCapacity.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER VcfDestinationRelease
        Selected target. For 9.1, points to the separate database-export capacity check.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .EXAMPLE
        Test-VcfAriaAutomationDiskSpace -Context $context
        .NOTES
        VCF 5/vSphere only; native VCF 9 runtime scope remains under review.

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
    $checkId = 'aria_automation_disk_space'
    $component = 'Aria Automation'
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -Component $component -DisplayName $DisplayName `
            -Detail 'Legacy appliance disk data does not establish VCF 9.0 source and target runtime capacity.' `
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

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance disk space checks' -CheckId $checkId `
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
            -Credential $rootCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaAutomationNodeDiskSpace' `
            -NodeNames $nodeNames)

        if ($upgradeTo91) {
            foreach ($node in $hostDetails) { $node.Detail = "$($node.Detail) Database-export space is assessed by Aria Automation Database Export Capacity." }
        }
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked disk space on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
