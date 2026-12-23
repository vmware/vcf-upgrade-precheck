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
function Get-VcfUpgradePrecheckEsxLockdownAccountName {

    <#
        .SYNOPSIS
        Resolves a managed host's actual service-account name from SDDC Manager.
        .DESCRIPTION
        Requires one unambiguous SERVICE record for the host. Does not infer a username prefix
        or return credential secrets. SDK failures are sanitized before reaching reports.
        .PARAMETER Fqdn
        Exact managed host FQDN used as the server-side resource-name filter.
        .OUTPUTS
        [String] Registered service-account username.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxLockdownAccountName -Fqdn 'esx01.example.com'
        .NOTES
        Requires the owning SDDC Manager connection.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    try {
        $response = Invoke-VcfGetCredentials -ResourceName $Fqdn -AccountType SERVICE -ErrorAction Stop
        $records = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response -MaximumRecords 1)
        if ($records.Count -ne 1) {
            throw [System.InvalidOperationException]::new('Service-account identity is missing or ambiguous.')
        }
        return [String]$records[0].Username
    } catch {
        throw [System.InvalidOperationException]::new("Could not identify a unique SDDC Manager service account for host '$Fqdn'. Verify its credential inventory and API access.")
    } finally {
        $records = $null
        $response = $null
    }
}
function ConvertTo-VcfUpgradePrecheckLockdownClusterRow {

    <#
        .SYNOPSIS
        Summarizes hosts that share lockdown and service-account states within a cluster.
        .PARAMETER ClusterGroup
        Host findings grouped by cluster.
        .OUTPUTS
        [Object[]] Cluster summary or individual host rows.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckLockdownClusterRow -ClusterGroup $grouped
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$ClusterGroup
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($group in $ClusterGroup) {
        $hosts = @($group.Group)
        $states = @($hosts | ForEach-Object { "$($_.Status)|$($_.ServiceAccount)" } | Select-Object -Unique)
        if ($hosts.Count -gt 1 -and $states.Count -eq 1 -and 'Error' -notin $hosts.Result -and 'Skipped' -notin $hosts.Result) {
            $count = $hosts.Count
            $rows.Add([PSCustomObject]@{
                Cluster = $hosts[0].Cluster
                ClusterId = $hosts[0].ClusterId
                Hostname = "All $count host$(if ($count -ne 1) { 's' }) in the cluster have an identical lockdown mode"
                HostId = $null; Status = $hosts[0].Status; ServiceAccount = $hosts[0].ServiceAccount; Result = $hosts[0].Result; Detail = ''
            })
        } else {
            foreach ($hostFinding in @($hosts | Sort-Object Hostname | Select-Object Cluster, ClusterId, Hostname, HostId, Status, ServiceAccount, Result, Detail)) { $rows.Add($hostFinding) }
        }
    }
    return @($rows | Sort-Object Cluster)
}
function Get-VcfUpgradePrecheckEsxLockdownExceptionEvidence {
    <#
        .SYNOPSIS
        Resolves service-account names before parallel vCenter exception-user reads.
        .DESCRIPTION
        Account names use the caller's SDDC Manager session. Only enabled managed hosts need
        exception-user reads; vSphere and disabled hosts retain batched inventory behavior.
        .PARAMETER Context
        Current environment and manager context.
        .PARAMETER Hosts
        Connected host inventory.
        .PARAMETER IsVSphere
        Standalone vSphere mode, where managed service accounts are inapplicable.
        .PARAMETER MaxConcurrentHosts
        Shared host scan parallelism.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxLockdownExceptionEvidence -Context $context -Hosts $hosts -MaxConcurrentHosts 10 -Server 'vc.example.com'
        .NOTES
        Returns per-inventory-item account and exception-user evidence, including read errors.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Hosts,
        [Parameter(Mandatory = $false)] [Switch]$IsVSphere,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $evidence = @{}
    $items = [System.Collections.Generic.List[Object]]::new()
    for ($index = 0; $index -lt $Hosts.Count; $index++) {
        $vmHost = $Hosts[$index]
        $item = [PSCustomObject]@{ Mode = ''; Account = ''; Users = @(); Error = '' }
        $evidence[$index] = $item
        try { $item.Mode = [String]$vmHost.ExtensionData.Config.LockdownMode }
        catch { $item.Error = 'Lockdown Mode is unavailable or unrecognized.' }
        if ($IsVSphere -or $item.Mode -notin @('lockdownNormal', 'lockdownStrict')) { continue }
        try {
            $item.Account = Get-VcfUpgradePrecheckEsxLockdownAccountName -Fqdn $vmHost.Name
            $item.Error = 'Lockdown exception-user inventory is unavailable.'
            $items.Add([PSCustomObject]@{ Index = $index; VMHost = $vmHost })
        } catch {
            $item.Error = $_.Exception.Message
        }
    }
    try {
        $reads = @(Invoke-VcfUpgradePrecheckEsxHostRead -Context $Context -MaxConcurrentHosts $MaxConcurrentHosts -Operation LockdownExceptions -Server $Server -WorkItem $items.ToArray())
        foreach ($read in $reads) {
            $item = $evidence[$read.Index]
            $item.Users = @($read.Value)
            $item.Error = [String]$read.Error
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not collect Lockdown Mode exception users from $Server."
    }
    return [PSCustomObject]@{ ByIndex = $evidence }
}
function Test-VcfEsxLockdownStatus {

    <#
        .SYNOPSIS
        Reports lockdown mode status for ESX hosts, applying vSphere onboarding or SDDC Manager
        service-account requirements according to the scan mode.

        .DESCRIPTION
        Retrieves ESX host inventory for each connected vCenter domain using Get-VcfUpgradePrecheckVMHostInventory
        and checks the ExtensionData.Config.LockdownMode API property (HostConfigInfo.lockdownMode).
        Reports each disconnected or nonresponding host as skipped because its HostAccessManager
        is unavailable. Continues checking hosts that vCenter can reach.

        In vSphere mode, enabled Lockdown Mode warns that VCF import cannot create its service
        accounts until Lockdown Mode is temporarily disabled. Standalone hosts do not yet have
        those accounts, so the check does not query their Exception Users list.

        In managed VCF modes, ESX can be upgraded while Lockdown Mode is enabled as long as the host's
        actual registered VCF service account is present in that host's Lockdown Mode
        Exception Users list. For the VCF5 failure scenario, see
        https://knowledge.broadcom.com/external/article/435394/esxi-update-fails-with-error-upgrade-is.html.
        For each managed host with Lockdown Mode enabled ('lockdownNormal' or 'lockdownStrict'),
        queries that list via Get-VcfUpgradePrecheckHostLockdownExceptionUser and reports the host Fail if
        its service account is absent. Hosts with Lockdown Mode disabled always Pass.

        Rolls up results at the cluster level: if all hosts were assessed and share the same lockdown
        mode and service-account status, shows a single aggregated row ("X hosts in the cluster have an
        identical lockdown mode"); otherwise expands to show each host individually. Builds a
        per-vCenter table containing Cluster, Hostname, Status, ServiceAccount, and Result.

        Returns 'Warning' for a vSphere vCenter with Lockdown Mode enabled, or 'Fail' for a managed
        vCenter domain if any host has Lockdown Mode enabled without its VCF
        service account authorized in the Exception Users list, since SDDC Manager cannot update that
        host - the Detail field then names every affected account/host pair directly, rather than
        requiring the reader to cross-reference the Rows table to find which host needs fixing.
        Host evidence errors retain other verified results. A confirmed missing account
        remains a Fail even when another host could not be assessed.

        Iterates through all vCenters in the environment and delegates output generation to
        New-VcfUpgradePrecheckPerDomainResult to return results grouped per vCenter domain.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object for the active environment.

        .PARAMETER DisplayName
        Optional friendly name for the check, used when returning top-level error results.

        .PARAMETER MaxConcurrentHosts
        Maximum independent host reads per vCenter, from 1 through 50; defaults to 10.
        Uses the shared Host scan parallelism setting. Cluster-wide reads remain batched.
        .OUTPUTS
        [PSObject[]] Array of per-domain result objects generated by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $startedAt = Get-Date
    $checkId = 'esx_lockdown_status'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $isVSphere = $Context.Mode -eq 'vSphere'
    $skipReason = if ($isVSphere) { 'unable to assess its Lockdown Mode status' } else { 'unable to query its Lockdown Mode exception users' }

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $inventory = @(Get-VcfUpgradePrecheckVMHostInventory -Server $vcenterFqdn)
            $unavailable = [System.Collections.Generic.List[Object]]::new()
            $unavailableAccount = if ($isVSphere) { 'N/A' } else { 'Unknown' }
            $hosts = @(foreach ($inventoryHost in $inventory) {
                if (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $vcenterFqdn -VMHost $inventoryHost) {
                    $inventoryHost
                    continue
                }
                $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $inventoryHost
                $unavailable.Add([PSCustomObject]@{
                    Cluster = $inventoryHost.Parent.Name; ClusterId = $identity.ClusterId; GroupKey = "id:$($identity.ClusterId)"
                    Hostname = $inventoryHost.Name; HostId = $identity.HostId; Status = 'Unknown'
                    ServiceAccount = $unavailableAccount; Result = 'Skipped'
                    Detail = Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -Server $vcenterFqdn -VMHost $inventoryHost
                })
                Write-LogMessage -Type WARNING -Message "Skipping disconnected/not-responding ESX host `"$($inventoryHost.Name)`" (ConnectionState: $($inventoryHost.ConnectionState)) - $skipReason."
            })
            $exceptionEvidence = Get-VcfUpgradePrecheckEsxLockdownExceptionEvidence -Context $Context -Hosts $hosts -IsVSphere:$isVSphere -MaxConcurrentHosts $MaxConcurrentHosts -Server $vcenterFqdn
            $missingAccounts = [System.Collections.Generic.List[String]]::new()
            $lockedHosts = [System.Collections.Generic.List[String]]::new()
            $errors = [System.Collections.Generic.List[String]]::new()
            $hostRows = @(for ($index = 0; $index -lt $hosts.Count; $index++) {
                $vmHost = $hosts[$index]
                $evidence = $exceptionEvidence.ByIndex[$index]
                $modeStatus = 'Unknown'
                $serviceAccount = 'N/A'
                $result = 'Pass'
                $errorDetail = ''
                switch ($evidence.Mode) {
                    'lockdownDisabled' { $modeStatus = 'Disabled' }
                    { $_ -in @('lockdownNormal', 'lockdownStrict') } {
                        $modeStatus = 'Enabled'
                        if ($isVSphere) {
                            $lockedHosts.Add($vmHost.Name)
                            $result = 'Warning'
                        } elseif ($evidence.Error -or -not $evidence.Account) {
                            $serviceAccount = 'Unknown'
                            $result = 'Error'
                            $errorDetail = [String]$evidence.Error
                        } elseif ($evidence.Users -icontains $evidence.Account) {
                            $serviceAccount = 'Present'
                        } else {
                            $serviceAccount = 'Missing'
                            $result = 'Fail'
                            $missingAccounts.Add("`"$($evidence.Account)`" is missing from the Exception Users list on `"$($vmHost.Name)`"")
                        }
                    }
                    default {
                        $result = 'Error'
                        $errorDetail = 'Lockdown Mode is unavailable or unrecognized.'
                    }
                }
                if ($result -eq 'Error') { $errors.Add("$($vmHost.Name): $errorDetail") }
                $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $vmHost
                $clusterId = $identity.ClusterId
                $groupKey = if ($clusterId) { "id:$clusterId" } else { "host:$index" }
                [PSCustomObject]@{
                    Cluster = $vmHost.Parent.Name; ClusterId = $clusterId; GroupKey = $groupKey
                    Hostname = $vmHost.Name; HostId = $identity.HostId
                    Status = $modeStatus; ServiceAccount = $serviceAccount; Result = $result; Detail = $errorDetail
                }
            }) + $unavailable.ToArray()
            $rows = @(ConvertTo-VcfUpgradePrecheckLockdownClusterRow -ClusterGroup @($hostRows | Group-Object -Property GroupKey))
            $details = @($missingAccounts) + @($errors)
            if ($lockedHosts.Count -gt 0) {
                $details += "Lockdown Mode is enabled on $($lockedHosts -join ', '). Disable it before VCF import so the workflow can create host service accounts."
            }
            if ($unavailable.Count -gt 0) {
                $hostNames = ($unavailable.Hostname | Sort-Object) -join ', '
                $details += "Lockdown Mode could not be assessed on $hostNames due to host connectivity. See ESX Host Connectivity."
            } elseif ($inventory.Count -eq 0) {
                $details += 'No ESX host inventory was returned.'
            }
            $detail = $details -join ' '
            $status = Resolve-VcfUpgradePrecheckEvidenceStatus -Status @($hostRows | ForEach-Object Result)
            [PSCustomObject]@{
                VCenterFqdn = $vcenterFqdn
                Status      = $status
                Detail      = $detail
                Rows        = $rows
            }
        } catch {
            [PSCustomObject]@{
                VCenterFqdn = $vcenterFqdn
                Status      = 'Fail'
                Detail      = $_.Exception.Message
                Rows        = @()
            }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -DisplayName $displayName -Remediation $remediation -StartedAt $startedAt
}
