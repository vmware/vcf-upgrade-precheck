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
function Test-VcfSddcClusterResourceUtilization {

    <#
        .SYNOPSIS
        Checks CPU, memory, and vSAN storage utilization for the management domain's primary cluster.

        .DESCRIPTION
        Warns when the management domain's primary cluster has 20% or less free CPU, memory,
        or storage capacity.

        Identifies the management domain's primary cluster by locating the host where the SDDC
        Manager appliance VM resides on the management vCenter. Falls back from inventory names
        to VMware Tools guest IP and full hostname so renamed appliance VMs can be located.

        Computes utilization directly via PowerCLI: CPU and memory metrics are aggregated across
        every ESX host in the cluster, and storage capacity is aggregated across all datastores
        associated with those hosts. Free vSAN space is specifically calculated in tebibytes (TiB)
        for datastores of type 'vsan'.

        Reports CPU %, Memory %, Storage %, Free Memory (GB), and Free vSAN (TiB) in a structured
        breakdown table ('Rows').

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] A single VcfUpgradePrecheck.Result object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_cluster_resource_utilization'
    $freePercentThreshold = 20
    $usedPercentThreshold = 100 - $freePercentThreshold

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn

        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
        $resolution = Resolve-VcfUpgradePrecheckApplianceVm -VmName $vmName -Server $vcenterFqdn -Fqdn $Context.SddcManagerFqdn -Context $Context
        if (-not $resolution.Vm) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $vcenterFqdn `
                -Detail "Could not find a unique SDDC Manager appliance VM for `"$($Context.SddcManagerFqdn)`" on the management vCenter - cannot determine the management domain's primary cluster. Attempts: $($resolution.Attempts -join '; ')." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $vmHost = Get-VcfUpgradePrecheckVMHostForVM -VM $resolution.Vm -Server $vcenterFqdn
        $cluster = Get-VcfUpgradePrecheckClusterForVMHost -VMHost $vmHost -Server $vcenterFqdn
        if (-not $cluster) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $vcenterFqdn `
                -Detail "The SDDC Manager appliance's host (`"$($vmHost.Name)`") is not part of a cluster - cannot evaluate the management domain's primary cluster." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $hosts = @(Get-VcfUpgradePrecheckClusterVMHostInventory -Server $vcenterFqdn -Cluster $cluster)
        if ($hosts.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $vcenterFqdn `
                -Detail "Primary cluster `"$($cluster.Name)`" has no hosts." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $datastores = @(Get-VcfUpgradePrecheckClusterDatastoreInventory -Server $vcenterFqdn -VMHost $hosts)

        $totalCpuMhz = ($hosts | Measure-Object -Property CpuTotalMhz -Sum).Sum
        $usedCpuMhz = ($hosts | Measure-Object -Property CpuUsageMhz -Sum).Sum
        $totalMemoryGB = ($hosts | Measure-Object -Property MemoryTotalGB -Sum).Sum
        $usedMemoryGB = ($hosts | Measure-Object -Property MemoryUsageGB -Sum).Sum
        $totalCapacityGB = ($datastores | Measure-Object -Property CapacityGB -Sum).Sum
        $totalFreeGB = ($datastores | Measure-Object -Property FreeSpaceGB -Sum).Sum

        $vsanDatastores = @($datastores | Where-Object { $_.Type -eq 'vsan' })
        $vsanFreeGB = if ($vsanDatastores.Count -gt 0) { ($vsanDatastores | Measure-Object -Property FreeSpaceGB -Sum).Sum } else { $null }

        $cpuPercent = $null
        $memoryPercent = $null
        $storagePercent = $null
        $freeMemoryGB = $null
        $freeVsanTiB = $null
        $isFlagged = $false

        if ($totalCpuMhz -gt 0) {
            $cpuPercent = ($usedCpuMhz / $totalCpuMhz) * 100
            if ($cpuPercent -ge $usedPercentThreshold) { $isFlagged = $true }
            $cpuPercent = [Math]::Round($cpuPercent, 1)
        }
        if ($totalMemoryGB -gt 0) {
            $memoryPercent = ($usedMemoryGB / $totalMemoryGB) * 100
            if ($memoryPercent -ge $usedPercentThreshold) { $isFlagged = $true }
            $memoryPercent = [Math]::Round($memoryPercent, 1)
            $freeMemoryGB = [Math]::Round($totalMemoryGB - $usedMemoryGB, 1)
        }
        if ($totalCapacityGB -gt 0) {
            $storagePercent = (($totalCapacityGB - $totalFreeGB) / $totalCapacityGB) * 100
            if ($storagePercent -ge $usedPercentThreshold) { $isFlagged = $true }
            $storagePercent = [Math]::Round($storagePercent, 1)
        }
        if ($null -ne $vsanFreeGB) {
            $freeVsanTiB = [Math]::Round($vsanFreeGB / 1024, 2)
        }

        $status = if ($isFlagged) { 'Warning' } else { 'Pass' }
        $detail = if ($isFlagged) {
            "Primary cluster `"$($cluster.Name)`" (hosts the SDDC Manager appliance) has $freePercentThreshold% or less free CPU, memory, or storage capacity."
        } else {
            "Each measured resource on primary cluster `"$($cluster.Name)`" (hosts the SDDC Manager appliance) has more than $freePercentThreshold% free capacity."
        }

        $rows = @([PSCustomObject]@{
                Cluster            = $cluster.Name
                'CPU %'            = $cpuPercent
                'Memory %'         = $memoryPercent
                'Storage %'        = $storagePercent
                'Free Memory (GB)' = $freeMemoryGB
                'Free vSAN (TiB)'  = $freeVsanTiB
                Status             = $status
            })

        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status `
            -TargetComponent $vcenterFqdn -Detail $detail `
            -Rows $rows -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        Write-LogMessage -Type DEBUG -Message "Cluster resource utilization check failed: $($detail.FullDetail) ExceptionTypes=$($detail.ExceptionTypes)"
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -Exception $detail.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
}
