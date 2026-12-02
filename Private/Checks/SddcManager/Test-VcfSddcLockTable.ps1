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
function Get-VcfUpgradePrecheckPlatformLockRemediation {
    <#
        .SYNOPSIS
        Builds manual cleanup guidance for verified platform lock IDs.
        .DESCRIPTION
        Uses the collected client path and canonical UUIDs to describe targeted cleanup.
        Commands are guidance only and require workflow correlation and a powered-off snapshot.
        .PARAMETER PsqlPath
        Version-resolved PostgreSQL client path.
        .PARAMETER Rows
        Observed platform lock rows from the owning manager.
        .EXAMPLE
        Get-VcfUpgradePrecheckPlatformLockRemediation -PsqlPath $psqlPath -Rows $lockRows
        .NOTES
        Follows Broadcom KB 439473; never executes the cleanup commands.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$PsqlPath,
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $steps = [System.Collections.Generic.List[String]]::new()
    $steps.Add('On the affected SDDC Manager, confirm the locks are stale and no workflows are running or pending. Have Support review persistent locks and take a powered-off snapshot before database changes, following [KB 439473](https://knowledge.broadcom.com/external/article/439473). Log in via SSH as vcf and switch to root with su -. Delete only confirmed stale locks using the matching command below:')
    $seen = [System.Collections.Generic.HashSet[Guid]]::new()
    foreach ($row in $Rows) {
        $lockId = [String]$row.id
        if ($row.PSObject.Properties['LockId']) { $lockId = [String]$row.LockId }
        $id = [Guid]::Empty
        if ($lockId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -or
            -not [Guid]::TryParse($lockId, [Ref]$id) -or $id -eq [Guid]::Empty -or -not $seen.Add($id)) { continue }
        $steps.Add("$PsqlPath -h localhost -U postgres -d platform -c `"delete from lock where id='$id';`"")
    }
    if ($seen.Count -eq 0) { return 'Review observed locks with Support and follow [KB 439473](https://knowledge.broadcom.com/external/article/439473). No cleanup command was generated because a canonical nonzero lock UUID could not be verified.' }
    $steps.Add('After cleanup, restart SDDC Manager services: /opt/vmware/vcf/operationsmanager/scripts/cli/sddcmanager_restart_services.sh')
    $steps.Add('Verify with /opt/vmware/sddc-support/sos --health-check and rerun this check.')
    return $steps -join "`n`n"
}
function ConvertFrom-VcfUpgradePrecheckPlatformLockInventory {
    <#
        .SYNOPSIS
        Validates a bounded two-column platform lock inventory.
        .DESCRIPTION
        Requires the exact SQL header and unique nonzero UUIDs with known lock types.
        Empty output or truncated/invalid evidence throws without returning partial rows.
        .PARAMETER Output
        Successful psql output including its header and no footer.
        .OUTPUTS
        [Object[]] Verified lock IDs and types, without a staleness verdict.
        .EXAMPLE
        $rows = @(ConvertFrom-VcfUpgradePrecheckPlatformLockInventory -Output $command.ScriptOutput)
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $lines = @($Output -split '\r?\n' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -eq 0 -or $lines[0].Trim() -cne 'id|resource_lock_type' -or $lines.Count -gt 1001) {
        throw [IO.InvalidDataException]::new('Platform lock inventory header or completeness could not be verified.')
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $seen = [System.Collections.Generic.HashSet[Guid]]::new()
    foreach ($line in ($lines | Select-Object -Skip 1)) {
        $fields = @($line.Split('|'))
        $id = [Guid]::Empty
        if ($fields.Count -ne 2 -or -not [Guid]::TryParse($fields[0], [Ref]$id) -or $id -eq [Guid]::Empty -or
            -not $seen.Add($id) -or $fields[1] -cnotin @('EXCLUSIVE', 'LIMITED')) {
            throw [IO.InvalidDataException]::new('Platform lock identity or type could not be verified.')
        }
        $rows.Add([PSCustomObject]@{ LockId = $id.ToString(); LockType = $fields[1] })
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVcf9PlatformLockResult {
    <#
        .SYNOPSIS
        Reads VCF9.0 platform locks with a read-only PostgreSQL session.
        .DESCRIPTION
        Queries bounded nonsecret lock fields through the existing root/VMware Tools path.
        Existing locks warn pending workflow correlation; malformed or unavailable evidence errors.
        .PARAMETER Context
        Owning manager context with its authorized root credential.
        .PARAMETER DisplayName
        Optional result name.
        .OUTPUTS
        [PSObject] A manager-scoped platform lock finding.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9PlatformLockResult -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $resultArgs = @{ CheckId = 'sddc_lock_table'; TargetComponent = $Context.SddcManagerFqdn; EnvironmentType = 'VCF9'; StartedAt = (Get-Date); DisplayName = $DisplayName }
    $resultArgs.ValidationCriteria = 'The read-only platform lock inventory is complete and valid. Existing locks require correlation with running or pending workflows before staleness can be established.'
    try {
        if ($Context.SddcManagerRootCredential -isnot [PSCredential] -or $Context.SddcManagerRootCredential.UserName -cne 'root') {
            throw [ArgumentException]::new('This check requires the owning manager root credential.')
        }
        $server = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $psql = Get-VcfUpgradePrecheckPsqlExecutablePath -VcfVersion (Get-VcfUpgradePrecheckVcfVersion -Context $Context)
        if ($psql -ne '/usr/pgsql/15/bin/psql') { throw [InvalidOperationException]::new('The VCF9.0 database client could not be verified.') }
        $scriptText = "PGOPTIONS='-c default_transaction_read_only=on' $psql -X -v ON_ERROR_STOP=1 -h localhost -U postgres -d platform -A -F '|' -P footer=off -c `"SELECT id,resource_lock_type FROM lock LIMIT 1001;`""
        $command = Invoke-VcfApplianceCommand -VmName ($Context.SddcManagerFqdn.Split('.')[0]) -Fqdn $Context.SddcManagerFqdn `
            -Server $server -Credential $credential -ScriptText $scriptText
        if (-not $command.Success) {
            $safeFailure = [PSCustomObject]@{ ErrorCategory = $command.ErrorCategory; ErrorMessage = 'The read-only platform lock query could not run. Verify appliance access and VMware Tools, then rerun.' }
            $failure = New-VcfUpgradePrecheckApplianceCommandFailureResult -CommandResult $safeFailure -CheckId 'sddc_lock_table' `
                -DisplayName $DisplayName -TargetComponent $Context.SddcManagerFqdn -StartedAt $resultArgs.StartedAt -ValidationCriteria $resultArgs.ValidationCriteria
            $failure.Remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry (Get-VcfUpgradePrecheckCatalog)['sddc_lock_table'] -EnvironmentType VCF9
            return $failure
        }
        $rows = @(ConvertFrom-VcfUpgradePrecheckPlatformLockInventory -Output ([String]$command.ScriptOutput))
        $status = 'Pass'; $detail = 'No platform locks were present at the time of the read-only query.'
        if ($rows.Count -gt 0) {
            $resultArgs.Remediation = Get-VcfUpgradePrecheckPlatformLockRemediation -PsqlPath $psql -Rows $rows
            $status = 'Warning'; $detail = "Observed $($rows.Count) platform lock(s). Correlate them with running or pending workflows and rerun when those workflows finish. Persistent locks require Support review before cleanup."
        }
        return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Detail $detail -Rows $rows -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not verify the complete platform lock inventory. Check appliance access and database availability, then rerun.'
    }
}
function Test-VcfSddcLockTable {

    <#
        .SYNOPSIS
        Checks SDDC Manager's internal platform.lock table for stale/held locks.

        .DESCRIPTION
        Queries SDDC Manager's internal Postgres database (`platform` DB, `lock` table) via
        Invoke-VcfApplianceCommand using vCenter guest operations against the SDDC Manager VM.

        Resolves the appropriate `psql` binary path via Get-VcfUpgradePrecheckPsqlExecutablePath and connects
        as user `postgres` over TCP loopback to execute `SELECT * FROM lock;`.

        VCF9.0 uses a bounded read-only two-column query. Existing locks warn until correlated
        with workflow activity; the legacy VCF5 path below reports populated tables as Fail.

        Evaluation logic (VCF5):
        - Pass: No rows found in the platform.lock table.
        - Fail: One or more rows found in the platform.lock table, indicating an active or stale LCM lock.
        - Fail: Database error output is returned, so lock state cannot be verified.

        On Fail, populates the result's `Rows` table with all column fields from each retrieved lock row
        to assist in identifying the locked resource or operation.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result. On Fail, Rows contains one object per platform.lock row,
        with a property per database column.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    if ($Context.Mode -eq 'VCF9') { return Get-VcfUpgradePrecheckVcf9PlatformLockResult -Context $Context -DisplayName $DisplayName }

    $startedAt = Get-Date
    $checkId = 'sddc_lock_table'

    try {
        $vcenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        $rootCredential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
        $psqlPath = Get-VcfUpgradePrecheckPsqlExecutablePath -VcfVersion (Get-VcfUpgradePrecheckVcfVersion -Context $Context)

        $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenterFqdn -Fqdn $Context.SddcManagerFqdn -Context $Context -Credential $rootCredential `
            -ScriptText "$psqlPath -h localhost -U postgres -d platform -A -F '|' -P footer=off -c `"SELECT * FROM lock;`""

        if (-not $commandResult.Success) {
            return New-VcfUpgradePrecheckApplianceCommandFailureResult -CommandResult $commandResult -CheckId $checkId `
                -TargetComponent $vmName -StartedAt $startedAt
        }

        if ($commandResult.ScriptOutput -cmatch 'ERROR') {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
                -TargetComponent $vmName -Detail "Unexpected psql output: $($commandResult.ScriptOutput)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $outputLines = @($commandResult.ScriptOutput -split "`r?`n" | Where-Object { $_.Trim() })
        if ($outputLines.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass -Blocking `
                -TargetComponent $vmName -Detail 'No rows found in the platform.lock table.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        $columns = $outputLines[0] -split '\|'
        $epochMillisColumns = @('creation_time', 'modification_time')
        $lockRows = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($line in $outputLines | Select-Object -Skip 1) {
            $values = $line -split '\|'
            $row = [Ordered]@{}
            for ($i = 0; $i -lt $columns.Count; $i++) {
                $rawValue = if ($i -lt $values.Count) { $values[$i] } else { '' }
                [Int64]$epochMillis = 0
                if ($columns[$i] -in $epochMillisColumns -and [Int64]::TryParse($rawValue, [Ref]$epochMillis)) {
                    $row[$columns[$i]] = [DateTimeOffset]::FromUnixTimeMilliseconds($epochMillis).UtcDateTime.ToString('yyyy-MM-dd')
                } else {
                    $row[$columns[$i]] = $rawValue
                }
            }
            $lockRows.Add([PSCustomObject]$row)
        }

        if ($lockRows.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass -Blocking `
                -TargetComponent $vmName -Detail 'No rows found in the platform.lock table.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
        }

        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $vmName -Detail "$($lockRows.Count) row(s) found in the platform.lock table." `
            -Remediation (Get-VcfUpgradePrecheckPlatformLockRemediation -PsqlPath $psqlPath -Rows $lockRows.ToArray()) `
            -Rows @($lockRows) -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Blocking `
            -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
}
