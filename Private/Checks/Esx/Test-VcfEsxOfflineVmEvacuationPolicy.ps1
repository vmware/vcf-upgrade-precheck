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
#region ESX offline VM evacuation policy
function Test-VcfEsxOfflineVmEvacuationPolicy {

    <#
        .SYNOPSIS
        Checks the effective Evacuate Offline VMs setting before vSphere import.
        .DESCRIPTION
        Compares the vCenter setting with the SDDC Manager default documented in Broadcom KB 409568.
        The effective policy includes settings inherited from Lifecycle Manager.
        .PARAMETER Context
        Run context containing the selected vCenters and inventory cache.
        .PARAMETER DisplayName
        Optional report label.
        .EXAMPLE
        Test-VcfEsxOfflineVmEvacuationPolicy -Context $context
        .NOTES
        The effective image policy API accepts one cluster ID per request.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $checkId = 'esx_offline_vm_evacuation_policy'
    if ($Context.Mode -ne 'vSphere' -or $Context.MigrationPath -ne 'Import') {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -DisplayName $DisplayName `
            -Detail 'This check applies to vSphere 8 environments with Import selected.' -SkipReasonTag 'vSphere import only'
    }

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId $checkId -Area 'ESX' -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)

        $clusters = @(Get-View -ViewType ([VMware.Vim.ClusterComputeResource]) -Property Name, Host -Server $VCenterFqdn -ErrorAction Stop |
            Where-Object { $_.Host.Count -gt 0 })
        $clusterIds = @($clusters | ForEach-Object { $_.MoRef.Value })
        $modes = Get-VcfUpgradePrecheckClusterImageBasedByMoRef -Context $Context -ClusterId $clusterIds -Server $VCenterFqdn
        $policyReadFailed = $false
        $rows = @(
            foreach ($cluster in $clusters) {
                $clusterId = [String]$cluster.MoRef.Value
                if (-not $modes.ContainsKey($clusterId)) {
                    [PSCustomObject]@{ Object = $cluster.Name; Status = 'Error'; Detail = 'Could not verify whether the cluster uses a Lifecycle Manager image.' }
                    continue
                }
                if (-not $modes[$clusterId]) { continue }
                if ($policyReadFailed) {
                    [PSCustomObject]@{ Object = $cluster.Name; Status = 'Error'; Detail = 'An earlier policy read failed. Rerun the check to verify this cluster.' }
                    continue
                }

                try {
                    $policies = @(Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $VCenterFqdn -Request {
                        Invoke-GetClusterPoliciesApplyEffective -Cluster $clusterId -Server $VCenterFqdn -ErrorAction Stop
                    })
                    if ($policies.Count -ne 1 -or $policies[0].EvacuateOfflineVms -isnot [Bool]) {
                        throw [IO.InvalidDataException]::new('Expected one effective policy with a Boolean Evacuate Offline VMs value.')
                    }

                    $status = 'Pass'
                    $detail = 'Evacuate Offline VMs matches the SDDC Manager default (true).'
                    if (-not $policies[0].EvacuateOfflineVms) {
                        $status = 'Warning'
                        $detail = 'Evacuate Offline VMs is false in vCenter. The SDDC Manager default is true.'
                    }
                    [PSCustomObject]@{ Object = $cluster.Name; Status = $status; Detail = $detail }
                } catch {
                    $policyReadFailed = $true
                    Write-LogMessage -Type DEBUG -Message "Could not read the effective image remediation policy for cluster '$clusterId' on $VCenterFqdn. $($_.Exception.Message)"
                    [PSCustomObject]@{ Object = $cluster.Name; Status = 'Error'; Detail = 'Could not read the effective image remediation policy. Verify Lifecycle Manager read access and rerun the check.' }
                }
            }
        )

        if ($rows.Count -eq 0) {
            return [PSCustomObject]@{
                Status = 'Skipped'
                Detail = 'No image-managed clusters with hosts are in scope.'
                SkipReasonTag = 'No eligible clusters'
                Rows = $rows
            }
        }

        $status = 'Pass'
        $detail = 'Evacuate Offline VMs matches the SDDC Manager default on every image-managed cluster checked.'
        if ('Error' -in $rows.Status) {
            $status = 'Error'
            $detail = 'Could not verify the policy for every cluster in scope. Review the cluster results.'
        } elseif ('Warning' -in $rows.Status) {
            $status = 'Warning'
            $detail = 'One or more image-managed clusters disable Evacuate Offline VMs. The SDDC Manager default is true.'
        }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
    }
}
#endregion
