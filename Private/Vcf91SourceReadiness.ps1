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
#region VCF 9.1 source readiness
function Test-VcfUpgradePrecheckAutomation91Placement {

    <#
        .SYNOPSIS
        Checks the source Automation appliance placement for a VCF 9.1 upgrade.
        .DESCRIPTION
        Uses managed object IDs from the management vCenter and the selected target configuration.
        .PARAMETER AllowDatastorePassthrough
        Use only when the native Fleet upgrade plan configures datastore passthrough.
        .PARAMETER DatastoreId
        Target datastore ID, for example datastore-101.
        .PARAMETER ManagementClusterId
        Target management cluster ID, for example domain-c101.
        .PARAMETER Server
        Connected management vCenter.
        .PARAMETER SourceVersion
        Installed Automation release.
        .PARAMETER VmId
        Managed object IDs of every source appliance VM on the management vCenter.
        .EXAMPLE
        Test-VcfUpgradePrecheckAutomation91Placement -DatastoreId 'datastore-101' -ManagementClusterId 'domain-c101' -Server 'vc.example.com' -SourceVersion '9.0.2.0' -VmId 'vm-101'
        .OUTPUTS
        [PSCustomObject] Placement and datastore findings.
        .NOTES
        Verify the selected management cluster and source appliance IDs before running this check.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowDatastorePassthrough,
        [Parameter(Mandatory = $true)] [ValidatePattern('^datastore-\d+$')] [String]$DatastoreId,
        [Parameter(Mandatory = $true)] [ValidatePattern('^domain-c\d+$')] [String]$ManagementClusterId,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?(?:-\d+)?$')] [String]$SourceVersion,
        [Parameter(Mandatory = $true)] [ValidatePattern('^vm-\d+$')] [String[]]$VmId
    )

    if ($SourceVersion -notmatch '^9\.0\.') {
        return [PSCustomObject]@{ Status = 'Skipped'; Finding = 'This placement check applies to VCF Automation 9.0 sources.' }
    }
    $ids = @($VmId | Sort-Object -Unique)
    $viewIds = @($ids | ForEach-Object { "VirtualMachine-$_" })
    try {
        $cluster = Get-View -Id "ClusterComputeResource-$ManagementClusterId" -Property Host -Server $Server -ErrorAction Stop
        $datastore = Get-View -Id "Datastore-$DatastoreId" -Property Host -Server $Server -ErrorAction Stop
        $vms = @(Get-View -Id $viewIds -Property Name, Runtime.Host, Datastore -Server $Server -ErrorAction Stop)
        if ($vms.Count -ne $ids.Count -or @($vms.MoRef.Value | Sort-Object -Unique).Count -ne $ids.Count -or
            $cluster.Host.Count -eq 0 -or $cluster.MoRef.Value -ne $ManagementClusterId -or $datastore.MoRef.Value -ne $DatastoreId) {
            throw [IO.InvalidDataException]::new('vCenter did not return all selected placement objects.')
        }
    } catch {
        return [PSCustomObject]@{ Status = 'Error'; Finding = 'Could not read the selected VMs, cluster, and datastore. Verify their IDs and inventory permissions.' }
    }
    $clusterHosts = @($cluster.Host.Value)
    $writableHosts = @($datastore.Host | Where-Object { $_.MountInfo.Mounted -eq $true -and $_.MountInfo.Accessible -eq $true -and $_.MountInfo.AccessMode -eq 'readWrite' } | ForEach-Object { $_.Key.Value })
    foreach ($vm in $vms) {
        $sourceDatastore = @($vm.Datastore.Value | Sort-Object -Unique)
        $status = 'Pass'
        $finding = 'This VM meets the selected cluster and datastore placement requirements.'
        if ($vm.MoRef.Value -notin $ids -or -not $vm.Runtime.Host.Value -or $sourceDatastore.Count -eq 0) {
            $status = 'Error'
            $finding = 'Could not verify the VM host or datastore.'
        } elseif ($vm.Runtime.Host.Value -notin $clusterHosts) {
            $status = 'Fail'
            $finding = 'This VM is outside the selected management cluster. See KB 456004.'
        } elseif ($sourceDatastore.Count -ne 1 -or (-not $AllowDatastorePassthrough -and $sourceDatastore[0] -ne $DatastoreId)) {
            $status = 'Fail'
            $finding = 'Verify the source VM uses one datastore and matches the target datastore or has plan-configured passthrough. See KB 440045.'
        }
        [PSCustomObject]@{ VM = $vm.Name; SourceDatastore = $sourceDatastore -join ', '; TargetDatastore = $DatastoreId; Status = $status; Finding = $finding }
    }
    $missingHosts = @($clusterHosts | Where-Object { $_ -notin $writableHosts })
    if ($missingHosts.Count -gt 0) {
        [PSCustomObject]@{
            VM = ''; TargetDatastore = $DatastoreId; Status = 'Fail'
            Finding = "Verify that each management cluster host has writable access to the datastore. Check hosts $($missingHosts -join ', ')."
        }
    }
}
function Test-VcfUpgradePrecheckAutomation91Database {

    <#
        .SYNOPSIS
        Checks Automation 9.0 database primaries and EBS audit table size.
        .DESCRIPTION
        Reads the PostgreSQL pod roles and counts audit rows when a single primary exists.
        .PARAMETER Credential
        Source guest credential with access to kubectl through noninteractive sudo.
        .PARAMETER Server
        Connected vCenter hosting the Automation source VM.
        .PARAMETER SourceVersion
        Installed Automation release.
        .PARAMETER VmName
        Exact inventory name of one Automation source node.
        .EXAMPLE
        Test-VcfUpgradePrecheckAutomation91Database -Credential $guestCredential -Server 'vc.example.com' -SourceVersion '9.0.2.0' -VmName 'vcfa-01'
        .OUTPUTS
        [PSCustomObject] Primary count and audit table finding.
        .NOTES
        The native disk latency check uses a write workload. Review its saved result in Fleet Lifecycle.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?(?:-\d+)?$')] [String]$SourceVersion,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $row = [PSCustomObject]@{ VM = $VmName; PostgresPrimaries = $null; AuditRows = $null; Status = 'Skipped'; Finding = 'This database check applies to VCF Automation 9.0 sources targeting 9.1.' }
    if ($SourceVersion -notmatch '^9\.0\.') { return $row }
    $command = @'
set -euo pipefail
names=$(timeout 30 sudo -n -i kubectl -n prelude get pods -l application=spilo,spilo-role=master -o jsonpath='{.items[*].metadata.name}')
primaries=()
if [ -n "$names" ]; then read -r -a primaries <<< "$names"; fi
printf 'PRIMARIES=%s\n' "${#primaries[@]}"
if [ "${#primaries[@]}" -eq 1 ]; then
    count=$(timeout 60 sudo -n -i kubectl -n prelude exec "${primaries[0]}" -c postgres -- psql -X -v ON_ERROR_STOP=1 -U postgres -d ebs_db -Atc 'SELECT COUNT(*) FROM ebs_audit_log;')
    printf 'AUDIT_ROWS=%s\n' "$count"
fi
'@
    $evidence = Invoke-VcfApplianceCommand -Credential $Credential -Server $Server -ScriptText $command -VmName $VmName
    $data = [String]$evidence.ScriptOutput
    $row.Status = 'Error'
    $row.Finding = 'Could not verify the Automation database. Check guest access and PostgreSQL health.'
    $primaryCount = 0
    if (-not $evidence.Success -or $data -notmatch '(?m)^PRIMARIES=(?<count>\d+)\r?$' -or -not [Int]::TryParse($Matches.count, [Ref]$primaryCount)) { return $row }
    $row.PostgresPrimaries = $primaryCount
    if ($primaryCount -ne 1) {
        $row.Status = 'Fail'
        $row.Finding = 'Restore one PostgreSQL primary before upgrading. See KB 317721.'
        return $row
    }
    $auditCount = 0L
    if ($data -notmatch '(?m)^AUDIT_ROWS=(?<count>\d+)\r?$' -or -not [Long]::TryParse($Matches.count, [Ref]$auditCount)) { return $row }
    $row.AuditRows = $auditCount
    $auditWarningThreshold = 2000000
    if ($auditCount -ge $auditWarningThreshold) {
        $row.Status = 'Warning'
        $row.Finding = 'Review audit-log retention and cleanup before upgrading. See KB 450004.'
    } else {
        $row.Status = 'Pass'
        $row.Finding = 'One PostgreSQL primary is present and the audit row count is below the upgrade warning threshold.'
    }
    return $row
}
function Test-VcfUpgradePrecheckOperations91Resolver {

    <#
        .SYNOPSIS
        Checks the DNS resolver file before upgrading Operations 9.0 to 9.1.0.
        .DESCRIPTION
        Reads the resolver link on each supplied source node using VMware Tools.
        .PARAMETER Credential
        Guest credential for the Operations VMs.
        .PARAMETER Server
        Connected vCenter hosting the Operations VMs.
        .PARAMETER SourceVersion
        Installed Operations release.
        .PARAMETER TargetVersion
        Selected Operations release.
        .PARAMETER VmName
        Exact inventory names of the primary and replica VMs.
        .EXAMPLE
        Test-VcfUpgradePrecheckOperations91Resolver -Credential $rootCredential -Server 'vc.example.com' -SourceVersion '9.0.2.0' -TargetVersion '9.1.0.0' -VmName 'ops-primary','ops-replica'
        .OUTPUTS
        [PSCustomObject] Resolver finding per Operations VM.
        .NOTES
        KB 446752 describes the correction in Operations 9.1.1.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?(?:-\d+)?$')] [String]$SourceVersion,
        [Parameter(Mandatory = $true)] [ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?(?:-\d+)?$')] [String]$TargetVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$VmName
    )

    if ($SourceVersion -notmatch '^9\.0\.' -or $TargetVersion -notmatch '^9\.1\.0(?:[.-]|$)') {
        return [PSCustomObject]@{ Status = 'Skipped'; Finding = 'This resolver check applies to Operations 9.0 sources targeting 9.1.0.' }
    }
    $command = 'if [ -L /etc/resolv.conf ] && [ "$(readlink -f /etc/resolv.conf)" = "/run/systemd/resolve/resolv.conf" ] && [ -r /run/systemd/resolve/resolv.conf ]; then printf "EXPECTED\n"; else printf "UNEXPECTED\n"; fi'
    foreach ($name in @($VmName | Sort-Object -Unique)) {
        $evidence = Invoke-VcfApplianceCommand -Credential $Credential -Server $Server -ScriptText $command -VmName $name
        $state = ([String]$evidence.ScriptOutput).Trim()
        $status = 'Error'
        $finding = 'Could not read the DNS resolver link. Verify guest credentials and VMware Tools.'
        if ($evidence.Success -and $state -eq 'EXPECTED') {
            $status = 'Pass'
            $finding = 'The DNS resolver link resolves to the expected readable file.'
        } elseif ($evidence.Success -and $state -eq 'UNEXPECTED') {
            $status = 'Fail'
            $finding = 'Correct the systemd DNS resolver link before upgrading this VM. See KB 446752.'
        }
        [PSCustomObject]@{ VM = $name; Status = $status; Finding = $finding }
    }
}
#endregion VCF 9.1 source readiness
