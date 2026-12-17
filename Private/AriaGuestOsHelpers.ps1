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
#region AriaGuestOsHelpers
function Get-VcfUpgradePrecheckAriaEndpointVmName {
    <#
        .SYNOPSIS
        Resolves an Aria endpoint's VM names across its configured tiers.
        .PARAMETER Endpoint
        Saved Aria endpoint.
        .PARAMETER IntegrationType
        Aria integration type.
        .OUTPUTS
        [String[]] of distinct VM names in tier order.
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [String]$IntegrationType
    )

    $tierKeys = switch ($IntegrationType) {
        'AriaAutomation' { @('VmNamesApplicationNodes') }
        'AriaOperations' { @('VmNamesClusterNodes', 'VmNamesCloudProxies') }
        'AriaOpsForLogs' { @('VmNamesPrimaryWorkerNodes', 'VmNamesLogForwarders') }
        'AriaOpsForNetworks' { @('VmNamesPlatformAppliances', 'VmNamesCollectorAppliances') }
        'Vidm' { @('VmNamesApplianceNodes') }
        default { @() }
    }
    $configuredTiers = @($tierKeys | Where-Object { $Endpoint.PSObject.Properties.Name -contains $_ })
    $sources = @()
    if ($configuredTiers.Count -gt 0) {
        $sources = @($configuredTiers | ForEach-Object { $Endpoint.PSObject.Properties[$_].Value })
    } else {
        $sources = @($Endpoint.VmNames)
    }
    $names = [System.Collections.Generic.List[String]]::new()
    foreach ($source in $sources) {
        foreach ($name in @([String]$source -split ',')) {
            $trimmed = $name.Trim()
            if ($trimmed -and -not $names.Contains($trimmed)) {
                $names.Add($trimmed)
            }
        }
    }
    return $names.ToArray()
}
function Get-VcfUpgradePrecheckAriaGuestVmGroup {
    <#
        .SYNOPSIS
        Lists the hosting vCenters and appliance VM names for an Aria endpoint.
        .DESCRIPTION
        Exposes the default inventory followed by each configured proxy or collector inventory.
        .PARAMETER Endpoint
        Resolved Aria endpoint.
        .OUTPUTS
        [PSCustomObject[]] with VCenterFqdn, VCenterUsername and VmNames.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $endpoint
        .NOTES
        VCenterUsername is supplied only for explicit proxy or collector assignments.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint
    )

    [PSCustomObject]@{ VCenterFqdn = $Endpoint.VCenterFqdn; VCenterUsername = ''; VmNames = @($Endpoint.VmNames | Where-Object { $_ }) }
    foreach ($group in $Endpoint.ProxyVCenterGroups) {
        [PSCustomObject]@{ VCenterFqdn = $group.VCenterFqdn; VCenterUsername = $group.VCenterUsername; VmNames = @($group.VmNames) }
    }
}
function Get-VcfUpgradePrecheckAriaGuestOsTarget {
    <#
        .SYNOPSIS
        Prepares a configured Aria target for guestOS checks.
        .DESCRIPTION
        Resolves its endpoint and VM names, connects to vCenter, and obtains the requested guest
        credential. Returns a VcfUpgradePrecheck.Result in Result when the target cannot be checked.
        .PARAMETER CheckDescription
        Phrase used to identify the check when guestOS is unavailable.
        .PARAMETER CheckId
        Catalog check ID.
        .PARAMETER Component
        Product display name.
        .PARAMETER Context
        Current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Result display name for this target.
        .PARAMETER Endpoints
        Product endpoints from the context.
        .PARAMETER SingleNode
        Prepares the first configured VM and resolves its guest credential for checks that read one node.
        .PARAMETER SortVmNames
        Sorts and deduplicates VM names before selecting the nodes and resolving their credentials.
        .PARAMETER StartedAt
        Start time of the check.
        .PARAMETER Target
        Connected product target.
        .PARAMETER Username
        Appliance guest account, root or support.
        .OUTPUTS
        [PSCustomObject] with Endpoint, Credential, NodeNames, and Result.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance health checks' -CheckId 'aria_automation_appliance_health' -Component 'Aria Automation' -Context (New-VcfUpgradePrecheckContext) -DisplayName '' -Endpoints @() -StartedAt (Get-Date) -Target ([PSCustomObject]@{ Fqdn = 'aria.example.com'; ConnectError = 'offline' })
        .NOTES
        Callers emit Result and continue when it is present.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckDescription,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Endpoints,
        [Parameter(Mandatory = $false)] [Switch]$SingleNode,
        [Parameter(Mandatory = $false)] [Switch]$SortVmNames,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [PSObject]$Target,
        [Parameter(Mandatory = $false)] [ValidateSet('root', 'support')] [String]$Username = 'root'
    )

    $result = $null
    $endpoint = $null
    $credential = $null
    $nodeNames = @()
    if ($Target.ConnectError) {
        $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
            -TargetComponent $Target.Fqdn -Exception $Target.ConnectError `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    } else {
        $fqdnKey = ([String]$Target.Fqdn).TrimEnd('.')
        $matchingEndpoints = @($Endpoints | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -eq $fqdnKey })
        $endpoint = $matchingEndpoints[0]
        if ($matchingEndpoints.Count -gt 1) {
            $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail -TargetComponent $Target.Fqdn `
                -Exception "Multiple $Component endpoints reference `"$($Target.Fqdn)`". Correct the duplicate endpoint configuration." `
                -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
        } elseif (-not $endpoint -or [String]::IsNullOrWhiteSpace($endpoint.VCenterFqdn)) {
            $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
                -TargetComponent $Target.Fqdn `
                -Detail "GuestOS checks are not enabled for `"$($Target.Fqdn)`" - a vCenter FQDN must be configured on this endpoint to run $CheckDescription." `
                -SkipReasonTag 'GuestOS checks not enabled' `
                -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
        } else {
            $nodeNames = @($endpoint.VmNames)
            if ($endpoint.ProxyVCenterGroups -and -not $SingleNode) {
                $nodeNames = @(Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $endpoint | ForEach-Object { $_.VmNames })
                $credential = [PSCredential]::Empty
            } elseif ($nodeNames.Count -eq 0) {
                if ($SingleNode) {
                    $detail = "No VM name is configured for `"$($Target.Fqdn)`" - guestOS checks never guess a VM name, since a wrong guess could silently check the wrong node; add one in the environment editor to run this check."
                    $skipReasonTag = 'VM name not configured'
                } else {
                    $detail = "No VM name(s) are configured for `"$($Target.Fqdn)`" - guestOS checks never guess a VM name, since a wrong guess could silently check only one node of a multi-node deployment; add the VM name(s) in the environment editor to run this check."
                    $skipReasonTag = 'VM name(s) not configured'
                }
                $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
                    -TargetComponent $Target.Fqdn -Detail $detail -SkipReasonTag $skipReasonTag `
                    -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
            } else {
                if ($SortVmNames) { $nodeNames = @($nodeNames | Sort-Object -Unique) }
                if ($SingleNode) { $nodeNames = @($nodeNames[0]) }
                try {
                    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $endpoint.VCenterFqdn
                    $credential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $endpoint.VCenterFqdn -VmName $nodeNames -Username $Username
                } catch {
                    $result = New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
                        -TargetComponent $Target.Fqdn -Exception "Failed to prepare guestOS checks against `"$($endpoint.VCenterFqdn)`": $($_.Exception.Message)" `
                        -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
                }
            }
        }
    }
    return [PSCustomObject]@{ Endpoint = $endpoint; Credential = $credential; NodeNames = $nodeNames; Result = $result }
}
function Invoke-VcfUpgradePrecheckAriaGuestOsGroup {
    <#
        .SYNOPSIS
        Runs the appliance evaluator against each configured vCenter inventory.
        .DESCRIPTION
        Keeps failures local to the affected inventory and labels every returned row with its vCenter.
        .PARAMETER Component
        Product display name for progress.
        .PARAMETER Context
        Current scan context.
        .PARAMETER Endpoint
        Resolved product endpoint with proxy or collector assignments.
        .PARAMETER NodeCommand
        Evaluator for one appliance VM.
        .PARAMETER NodeParameters
        Additional named parameters for the evaluator.
        .OUTPUTS
        [Object[]] of node or account rows.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaGuestOsGroup -Component 'Aria Operations' -Context $context -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaNodeSshServerStatus' -NodeParameters @{ Profile = 'Standard' }
        .NOTES
        Each guest operation remains scoped to the vCenter assigned to the VM.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [String]$NodeCommand,
        [Parameter(Mandatory = $true)] [Hashtable]$NodeParameters
    )

    foreach ($group in Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $Endpoint) {
        if ($group.VmNames.Count -eq 0) { continue }
        $server = $group.VCenterFqdn
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server -AriaVCenterUsername $group.VCenterUsername
            $guestCredential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $server `
                -VmName $group.VmNames -Username $Endpoint.GuestUsername
            $inventory = @{ VCenterFqdn = $server; GuestUsername = $Endpoint.GuestUsername }
            foreach ($row in Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $Component -Context $Context -Credential $guestCredential `
                -Endpoint $inventory -NodeCommand $NodeCommand -NodeNames $group.VmNames -NodeParameters $NodeParameters) {
                $row | Add-Member -NotePropertyName VCenterFqdn -NotePropertyValue $server -Force -PassThru
            }
        } catch {
            $detail = "Guest OS access failed on vCenter `"$server`": $($_.Exception.Message)"
            foreach ($vmName in $group.VmNames) {
                [PSCustomObject]@{ HostName = $vmName; Status = 'Fail'; Detail = $detail; VCenterFqdn = $server }
            }
        }
    }
}
function Invoke-VcfUpgradePrecheckAriaGuestOsNode {
    <#
        .SYNOPSIS
        Runs one guestOS evaluator for every configured Aria appliance VM.
        .DESCRIPTION
        Resolves VM-scoped credentials, reports per-node progress, and flattens evaluators that return multiple account rows.
        .PARAMETER Component
        Product display name for progress.
        .PARAMETER Context
        Current VcfUpgradePrecheck context.
        .PARAMETER Credential
        Shared GuestOS credential used when no VM-scoped credential is registered.
        .PARAMETER Endpoint
        Product endpoint with VCenterFqdn.
        .PARAMETER NodeCommand
        Module function that evaluates one appliance VM.
        .PARAMETER NodeNames
        Configured vCenter inventory VM names.
        .PARAMETER NodeParameters
        Additional named parameters for the node evaluator.
        .OUTPUTS
        [Object[]] of projected node or account rows.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component 'Aria Operations' -Context (New-VcfUpgradePrecheckContext) -Credential (Get-Credential) -Endpoint ([PSCustomObject]@{ VCenterFqdn = 'vc.example.com' }) -NodeCommand 'Test-VcfUpgradePrecheckAriaNodeSshServerStatus' -NodeNames @('ops01') -NodeParameters @{ Profile = 'Standard' }
        .NOTES
        The caller validates the endpoint and VM names before invoking this function.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$NodeCommand,
        [Parameter(Mandatory = $true)] [Object[]]$NodeNames,
        [Parameter(Mandatory = $false)] [Hashtable]$NodeParameters = @{}
    )

    if ($Endpoint.ProxyVCenterGroups) {
        return Invoke-VcfUpgradePrecheckAriaGuestOsGroup -Component $Component -Context $Context -Endpoint $Endpoint `
            -NodeCommand $NodeCommand -NodeParameters $NodeParameters
    }
    $hostDetails = [System.Collections.Generic.List[PSCustomObject]]::new()
    $nodeIndex = 0
    $username = $Endpoint.GuestUsername
    if (-not $username) { $username = $Credential.UserName }
    if (-not $username) { $username = 'root' }
    $scopedCredentials = @{}
    foreach ($vmName in $NodeNames) {
        $scopedCredentials[$vmName] = Get-VcfUpgradePrecheckAriaVmGuestCredential -Context $Context -Fqdn $Endpoint.VCenterFqdn -Username $username -VmName $vmName
    }
    foreach ($vmName in $NodeNames) {
        $nodeIndex++
        Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $nodeIndex -Total $NodeNames.Count `
            -Label $vmName -Unit "$Component nodes"
        $nodeCredential = $scopedCredentials[$vmName] ?? $Credential
        $parameters = @{ Credential = $nodeCredential; VCenterFqdn = $Endpoint.VCenterFqdn; VmName = $vmName }
        foreach ($name in $NodeParameters.Keys) {
            $parameters[$name] = $NodeParameters[$name]
        }
        $hostDetails.AddRange([PSCustomObject[]]@(& $NodeCommand @parameters))
    }
    return $hostDetails.ToArray()
}
function New-VcfUpgradePrecheckAriaGuestOsNodeResult {
    <#
        .SYNOPSIS
        Builds a per-target result from Aria guestOS node rows.
        .DESCRIPTION
        Preserves the caller's severity order and reports the count of each node status.
        .PARAMETER CheckId
        Catalog check ID.
        .PARAMETER Component
        Product display name.
        .PARAMETER DetailPrefix
        Text preceding the node count in the result detail.
        .PARAMETER DisplayName
        Friendly result name for the target.
        .PARAMETER HostDetails
        Projected node or account rows.
        .PARAMETER HostDetailsLabel
        Report label for the rows.
        .PARAMETER NodeCount
        Number of appliance VMs checked.
        .PARAMETER SeverityByStatus
        Status names and their severity ranks.
        .PARAMETER StartedAt
        Start time of the check.
        .PARAMETER TargetFqdn
        Product endpoint FQDN.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck.Result object.
        .EXAMPLE
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId 'aria_automation_ntp_status' -Component 'Aria Automation' -DetailPrefix 'Checked NTP status on' -DisplayName '' -HostDetails @([PSCustomObject]@{ Status = 'Pass' }) -HostDetailsLabel 'Appliance Nodes' -NodeCount 1 -SeverityByStatus @{ Error = 3; Warning = 2; Pass = 1 } -StartedAt (Get-Date) -TargetFqdn 'aria.example.com'
        .NOTES
        NodeCount can differ from HostDetails.Count when each node yields account rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DetailPrefix,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [Object[]]$HostDetails,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostDetailsLabel,
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$NodeCount,
        [Parameter(Mandatory = $true)] [Hashtable]$SeverityByStatus,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$TargetFqdn
    )

    $targetStatus = ($HostDetails | Sort-Object -Property { $SeverityByStatus[$_.Status] } -Descending | Select-Object -First 1).Status
    $statusCounts = $HostDetails | Group-Object -Property Status
    $detail = "$DetailPrefix $NodeCount $Component node(s) on `"$TargetFqdn`": $(($statusCounts | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', ')."
    return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status $targetStatus `
        -TargetComponent $TargetFqdn -Detail $detail -HostDetails $HostDetails -HostDetailsLabel $HostDetailsLabel `
        -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
}
#endregion
