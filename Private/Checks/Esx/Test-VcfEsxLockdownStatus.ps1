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
        $records = @($response.Elements | Where-Object { $null -ne $_ })
        if ($records.Count -ne 1 -or [String]::IsNullOrWhiteSpace([String]$records[0].Username)) {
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
        if ($states.Count -eq 1) {
            $count = $hosts.Count
            $rows.Add([PSCustomObject]@{
                Cluster = $group.Name
                Hostname = "All $count host$(if ($count -ne 1) { 's' }) in the cluster have an identical lockdown mode"
                Status = $hosts[0].Status; ServiceAccount = $hosts[0].ServiceAccount; Result = $hosts[0].Result
            })
        } else {
            foreach ($hostFinding in @($hosts | Sort-Object Hostname)) { $rows.Add($hostFinding) }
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
        Returns only account-name and exception-user maps; no account secrets.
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

    $accountsByHost = @{}
    $exceptionsByHost = @{}
    $items = [System.Collections.Generic.List[Object]]::new()
    foreach ($vmHost in $hosts) {
        if (-not $IsVSphere -and $vmHost.ExtensionData.Config.LockdownMode -in @('lockdownNormal', 'lockdownStrict')) {
            $accountsByHost[$vmHost.Name] = Get-VcfUpgradePrecheckEsxLockdownAccountName -Fqdn $vmHost.Name
            $items.Add([PSCustomObject]@{ Index = $items.Count; VMHost = $vmHost })
        }
    }
    $reads = @(Invoke-VcfUpgradePrecheckEsxHostRead -Context $Context -MaxConcurrentHosts $MaxConcurrentHosts -Operation LockdownExceptions -Server $Server -WorkItem $items.ToArray())
    foreach ($read in $reads) {
        if ($read.Error) { throw [System.InvalidOperationException]::new($read.Error) }
        $exceptionsByHost[$items[$read.Index].VMHost.Name] = @($read.Value)
    }
    return [PSCustomObject]@{ AccountsByHost = $accountsByHost; ExceptionsByHost = $exceptionsByHost }
}
function Test-VcfEsxLockdownStatus {

    <#
        .SYNOPSIS
        Reports lockdown mode status for ESX hosts, applying vSphere onboarding or SDDC Manager
        service-account requirements according to the scan mode.

        .DESCRIPTION
        Retrieves ESX host inventory for each connected vCenter domain using Get-VcfUpgradePrecheckVMHostInventory
        and checks the ExtensionData.Config.LockdownMode API property (HostConfigInfo.lockdownMode).
        Skips any host that is disconnected or not responding (its HostAccessManager is not resolvable)
        and logs the skipped hostname, rather than failing the whole check.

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

        Rolls up results at the cluster level: if all hosts in a cluster share the same lockdown mode
        and service-account status, shows a single aggregated row ("X hosts in the cluster have an
        identical lockdown mode"); otherwise expands to show each host individually. Builds a
        per-vCenter table containing Cluster, Hostname, Status, ServiceAccount, and Result.

        Returns 'Warning' for a vSphere vCenter with Lockdown Mode enabled, or 'Fail' for a managed
        vCenter domain if any host has Lockdown Mode enabled without its VCF
        service account authorized in the Exception Users list, since SDDC Manager cannot update that
        host - the Detail field then names every affected account/host pair directly, rather than
        requiring the reader to cross-reference the Rows table to find which host needs fixing.
        Returns an 'Error' status for a domain only if an execution failure occurs (e.g., unable to
        retrieve vCenter FQDNs, connect to a vCenter, or fetch inventory).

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
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $vcenterFqdn)
            foreach ($skippedHost in @($hosts | Where-Object { -not (Test-VcfUpgradePrecheckVMHostIsResponding -VMHost $_) })) {
                Write-LogMessage -Type WARNING -Message "Skipping disconnected/not-responding ESX host `"$($skippedHost.Name)`" (ConnectionState: $($skippedHost.ConnectionState)) - $skipReason."
            }
            $hosts = @($hosts | Where-Object { Test-VcfUpgradePrecheckVMHostIsResponding -VMHost $_ })
            $exceptionEvidence = Get-VcfUpgradePrecheckEsxLockdownExceptionEvidence -Context $Context -Hosts $hosts -IsVSphere:$isVSphere -MaxConcurrentHosts $MaxConcurrentHosts -Server $vcenterFqdn
            $accountsByHost = $exceptionEvidence.AccountsByHost
            $exceptionsByHost = $exceptionEvidence.ExceptionsByHost

            $missingAccounts = [System.Collections.Generic.List[String]]::new()
            $lockedHosts = [System.Collections.Generic.List[String]]::new()
            $hostsByCluster = @($hosts | ForEach-Object {
                $mode = [String]$_.ExtensionData.Config.LockdownMode
                if ($mode -notin @('lockdownDisabled', 'lockdownNormal', 'lockdownStrict')) {
                    throw [System.FormatException]::new("Lockdown Mode is unavailable or unrecognized on '$($_.Name)'.")
                }
                $lockdownEnabled = $mode -ne 'lockdownDisabled'
                $serviceAccount = 'N/A'
                if ($lockdownEnabled) {
                    if ($isVSphere) {
                        $lockedHosts.Add($_.Name)
                    } else {
                        $expectedAccount = $accountsByHost[$_.Name]
                        $exceptionUsers = @($exceptionsByHost[$_.Name])
                        $serviceAccount = if ($exceptionUsers -icontains $expectedAccount) { 'Present' } else { 'Missing' }
                        if ($serviceAccount -eq 'Missing') {
                            $missingAccounts.Add("`"$expectedAccount`" is missing from the Exception Users list on `"$($_.Name)`"")
                        }
                    }
                }
                [PSCustomObject]@{
                    Cluster        = $_.Parent.Name
                    Hostname       = $_.Name
                    Status         = if ($lockdownEnabled) { 'Enabled' } else { 'Disabled' }
                    ServiceAccount = $serviceAccount
                    Result         = if ($serviceAccount -eq 'Missing') { 'Fail' } elseif ($isVSphere -and $lockdownEnabled) { 'Warning' } else { 'Pass' }
                }
            } | Group-Object -Property Cluster)

            $rows = @(ConvertTo-VcfUpgradePrecheckLockdownClusterRow -ClusterGroup $hostsByCluster)

            $detail = $null
            if ($missingAccounts.Count -gt 0) {
                $detail = $missingAccounts -join '; '
            } elseif ($lockedHosts.Count -gt 0) {
                $detail = "Lockdown Mode is enabled on $($lockedHosts -join ', '). Disable it before VCF import so the workflow can create host service accounts."
            }

            $status = 'Pass'
            if ($missingAccounts.Count -gt 0) {
                $status = 'Fail'
            } elseif ($lockedHosts.Count -gt 0) {
                $status = 'Warning'
            }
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
