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
#region ESX parallel host reads
function Get-VcfUpgradePrecheckEsxHostRead {
    <#
        .SYNOPSIS
        Performs one independent ESX inventory read in a host worker.
        .DESCRIPTION
        Returns indexed evidence or an explicit collection error. Each operation is read-only.
        .PARAMETER Operation
        The host read to perform.
        .PARAMETER Server
        Explicit owning vCenter for exception-user queries.
        .PARAMETER WorkItem
        Indexed object containing VMHost.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostRead -Operation ImageProfile -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Service-account names and cluster-wide metadata are resolved by the caller.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('ImageProfile', 'LockdownExceptions')] [String]$Operation,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $value = @()
    $errorMessage = ''
    try {
        switch ($Operation) {
            'ImageProfile' {
                $imageProfile = Get-VcfUpgradePrecheckEsxImageProfileForHost -VMHost $WorkItem.VMHost
                if ($null -ne $imageProfile) { $value = @([PSCustomObject]@{ Name = [String]$imageProfile.Name; Vendor = [String]$imageProfile.Vendor; AcceptanceLevel = [String]$imageProfile.AcceptanceLevel }) }
            }
            'LockdownExceptions' { $value = @(Get-VcfUpgradePrecheckHostLockdownExceptionUser -VMHost $WorkItem.VMHost -Server $Server) }
        }
    } catch { $errorMessage = $_.Exception.Message; $value = @() }
    return [PSCustomObject]@{ Index = $WorkItem.Index; Value = $value; Error = $errorMessage }
}
function Invoke-VcfUpgradePrecheckEsxHostRead {
    <#
        .SYNOPSIS
        Runs independent indexed host reads with the shared worker pool.
        .DESCRIPTION
        Preserves input order and emits explicit errors for omitted or duplicate worker results.
        A singleton or concurrency of one executes in the caller's runspace.
        .PARAMETER Context
        Current manager and vCenter connection state.
        .PARAMETER MaxConcurrentHosts
        Shared host scan parallelism, 1 through 50.
        .PARAMETER Operation
        The read operation dispatched to each host.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER WorkItem
        Indexed host items; an empty set performs no connection or worker operation.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckEsxHostRead -Context $context -MaxConcurrentHosts 10 -Operation ImageProfile -Server 'vc.example.com' -WorkItem $items
        .NOTES
        Worker findings are interpreted by the existing check's policy.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts,
        [Parameter(Mandatory = $true)] [ValidateSet('ImageProfile', 'LockdownExceptions')] [String]$Operation,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$WorkItem
    )

    if ($WorkItem.Count -eq 0) { return @() }
    $evidence = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $Server -WorkItem $WorkItem `
        -CommandName 'Get-VcfUpgradePrecheckEsxHostRead' -CommandParameters @{ Operation = $Operation; Server = $Server } -MaxConcurrentHosts $MaxConcurrentHosts)
    return @($WorkItem | ForEach-Object {
        $item = $_
        $matchedItem = @($evidence | Where-Object { $_.Index -eq $item.Index })
        if ($matchedItem.Count -eq 1) { $matchedItem[0] }
        else { [PSCustomObject]@{ Index = $item.Index; Value = @(); Error = "Host worker evidence is missing or duplicated for '$($item.VMHost.Name)'." } }
    })
}
#endregion
