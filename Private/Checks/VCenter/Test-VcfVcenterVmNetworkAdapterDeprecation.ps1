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
#region DeprecatedVmNetworkAdapters
function Test-VcfVcenterVmNetworkAdapterDeprecation {
    <#
        .SYNOPSIS
        Reviews virtual network adapters across the selected vCenters.
        .DESCRIPTION
        Checks virtual hardware for VMs in every power state. Reports each affected adapter
        by cluster and VM with its device label and network backing.
        .PARAMETER Context
        Run context with the selected workload-domain scope.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER WarnOnE1000Adapters
        Report advisory performance warnings for E1000 and E1000e adapters.
        .EXAMPLE
        Test-VcfVcenterVmNetworkAdapterDeprecation -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [Switch]$WarnOnE1000Adapters
    )

    $results = Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_deprecated_vm_network_adapters' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)

        $adapterTypes = @{
            VirtualPCNet32 = 'VLANCE / Flexible'
            VirtualVmxnet = 'VMXNET'
            VirtualVmxnet2 = 'VMXNET2 (Enhanced VMXNET)'
        }
        if ($WarnOnE1000Adapters) {
            $adapterTypes.VirtualE1000 = 'E1000'
            $adapterTypes.VirtualE1000e = 'E1000e'
        }
        $counts = @{ VMs = 0; AffectedVMs = 0; PerformanceAdapters = 0; UnverifiedVMs = 0 }
        $rows = [Collections.Generic.List[PSObject]]::new()
        $details = [Collections.Generic.List[PSObject]]::new()
        $placement = Get-VcfUpgradePrecheckVmClusterPlacement -Server $VCenterFqdn
        $coverage = @{}
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $VCenterFqdn -ForVmNetworkAdapters -Coverage $coverage | ForEach-Object {
            $vm = $_
            $vmRows = [Collections.Generic.List[PSObject]]::new()
            $missingPaths = $vm.MissingPaths
            $devices = @($vm.Devices)
            if ('config.hardware.device' -notin $missingPaths -and
                $devices.Where({ $_ -isnot [VMware.Vim.VirtualDevice] }, 'First').Count -gt 0) {
                $missingPaths += 'config.hardware.device (malformed device records)'
            }
            if ($missingPaths) {
                $counts.UnverifiedVMs++
                $row = [Ordered]@{
                    'VM' = $vm.Name
                    'VM ID' = $vm.Id
                    'Adapter' = ''
                    'Adapter Type' = 'Unverified'
                    'Network' = ''
                    'Inventory detail' = "Could not read VM properties: $($missingPaths -join ', ')."
                }
                if ($WarnOnE1000Adapters) { $row.Finding = 'Incomplete VM inventory' }
                $vmRows.Add([PSCustomObject]$row)
            }
            if ('config.template' -in $missingPaths -or 'config.hardware.device' -in $missingPaths) {
                $devices = @()
            } else {
                $counts.VMs++
            }
            $affected = $false
            foreach ($device in $devices) {
                if ($device -isnot [VMware.Vim.VirtualDevice]) { continue }
                $type = $adapterTypes[$device.GetType().Name]
                if (-not $type) { continue }
                $affected = $true
                $network = switch ($device.Backing) {
                    { $_ -is [VMware.Vim.VirtualEthernetCardNetworkBackingInfo] } { $_.DeviceName }
                    { $_ -is [VMware.Vim.VirtualEthernetCardDistributedVirtualPortBackingInfo] } { $_.Port.PortgroupKey ?? $_.Port.PortKey }
                    { $_ -is [VMware.Vim.VirtualEthernetCardOpaqueNetworkBackingInfo] } { $_.OpaqueNetworkId }
                }
                $row = [Ordered]@{
                    'VM' = $vm.Name
                    'VM ID' = $vm.Id
                    'Adapter' = $device.DeviceInfo.Label ?? "Device $($device.Key)"
                    'Adapter Type' = $type
                    'Network' = $network
                }
                if ($WarnOnE1000Adapters) {
                    $row.Finding = 'Legacy adapter'
                    if ($type -in 'E1000', 'E1000e') {
                        $row.Finding = 'Performance review'
                        $counts.PerformanceAdapters++
                    }
                }
                $vmRows.Add([PSCustomObject]$row)
            }
            if ($affected) { $counts.AffectedVMs++ }
            $rows.AddRange($vmRows)
            $hostId = [String]$vm.HostId
            $vmStatus = if ($vmRows.Count) { 'Warning' } else { 'Pass' }
            $detail = [Ordered]@{
                HostName = $vm.Name
                ClusterId = $placement.IdByHost[$hostId]
                ClusterName = $placement.ByHost[$hostId] ?? 'VMs without a verified cluster'
                'VM ID' = $vm.Id
                Status = $vmStatus
                'Flagged adapters' = @($vmRows | Select-Object -Property * -ExcludeProperty 'VM', 'VM ID')
            }
            if ($vmStatus -eq 'Pass') { $detail.Detail = 'The check found no flagged adapters.' }
            $details.Add([PSCustomObject]$detail)
        }
        if ($counts.VMs -eq 0 -and $counts.UnverifiedVMs -eq 0 -and -not $coverage.PageError) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'vCenter returned no visible VMs other than templates.'; SkipReasonTag = 'No visible VMs'; Rows = @() }
        }
        $status = 'Pass'
        $vmCount = if ($counts.VMs -eq 1) { '1 VM' } else { "$($counts.VMs) VMs" }
        $detail = "The check assessed $vmCount and found no legacy adapters."
        $adapterCount = $rows.Count - $counts.UnverifiedVMs
        $deprecationDetail = 'VLANCE and VMXNET2 remain supported in VCF 9.0 and VCF 9.1. They are deprecated and will be removed in future versions.'
        if ($adapterCount) {
            $status = 'Warning'
            $detail = "Found legacy network adapters ($adapterCount total) on $($counts.AffectedVMs) of the scanned VMs ($($counts.VMs) total). $deprecationDetail"
        }
        if ($WarnOnE1000Adapters -and $adapterCount) {
            $performanceCount = $counts.PerformanceAdapters
            $legacyCount = $adapterCount - $performanceCount
            $detail = "Found $adapterCount flagged adapters ($legacyCount legacy, $performanceCount E1000 or E1000e). Affected VMs ($($counts.AffectedVMs)) out of all scanned VMs ($($counts.VMs))."
            if ($legacyCount) { $detail += " $deprecationDetail" }
            if ($performanceCount) { $detail += ' Review E1000 and E1000e adapters for possible performance improvements.' }
        } elseif ($WarnOnE1000Adapters) {
            $detail = "The check assessed $vmCount and found no legacy, E1000, or E1000e adapters."
        }
        if ($counts.UnverifiedVMs) {
            $status = 'Warning'
            $detail = "$detail Inventory was incomplete for $($counts.UnverifiedVMs) VM(s). Review the affected properties in the report and verify vCenter inventory permissions."
        }
        if ($coverage.PageError) {
            $status = 'Error'
            $detail = "VM inventory was incomplete after a page request failed. $($coverage.PageError) Reviewed $($counts.VMs) VM(s) and retained $adapterCount adapter finding(s)."
        }
        [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows.ToArray(); HostDetails = $details.ToArray(); HostDetailsLabel = 'VMs' }
    }
    $reviewSummary = if ($WarnOnE1000Adapters) {
        'E1000 and E1000e warnings are on for this scan. The check flags both adapter types for performance review. These warnings are advisory.'
    } else {
        'E1000 and E1000e warnings are off for this scan.'
    }
    foreach ($result in $results) {
        $result.Summary = $reviewSummary
        if ($WarnOnE1000Adapters) {
            $result.Information = "$($result.Information) vSphere 9.1 supports E1000 and E1000e for compatibility. [E1000 and E1000e support (KB 447191)](https://knowledge.broadcom.com/external/article/447191)"
            if ($result.Status -eq 'Warning' -and $result.Rows.Finding -contains 'Performance review') {
                $performanceRemediation = 'For E1000 and E1000e, consider VMXNET3 where the guest operating system supports it. [Change the virtual network adapter configuration](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/vsphere-virtual-machine-administration/configuring-virtual-machine-hardware/virtual-machine-network-configuration/change-the-virtual-network-adapter-nic-configuration.html)'
                $result.Remediation = if ($result.Rows.Finding -contains 'Legacy adapter') { "$($result.Remediation) $performanceRemediation" } else { $performanceRemediation }
            }
        }
        $result
    }
}
#endregion
