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
#region VumDbConsistency
function Test-VcfVcenterVumDbConsistency {

    <#
        .SYNOPSIS
        Validates the VMware Update Manager database schema on each vCenter appliance.

        .DESCRIPTION
        Runs the read-only VUM_DB_Inconsistency_Checker.sql logic from Broadcom KB 455737
        against the appliance's local VCDB through GuestOS operations. SQL is supplied to psql
        through standard input; no SQL file is copied to the appliance. Returns a separate
        result for each vCenter and its VCF domain, or one result for a vSphere run.
        Checks vCenter 8.0 Update 3 and 9.0 sources for any destination. A schema defect
        blocks only upgrades to an affected 9.1 build.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context for a VCF or vSphere run.

        .PARAMETER DisplayName
        Optional display name override.

        .PARAMETER VcfDestinationRelease
        Exact vCenter destination release, VCF release family, or latest. Used to determine
        whether a confirmed schema defect blocks the upgrade.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results.

        .EXAMPLE
        Test-VcfVcenterVumDbConsistency -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        A failed command leaves readiness unverified. Unrecognized output raises a check error.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $checkId = 'vcenter_vum_db_consistency'
    $destination = $VcfDestinationRelease
    try {
        if ($destination -eq 'latest' -or $destination -match '^\d+\.\d+\.\d+$') {
            $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $destination -ErrorAction Stop
        }
        $targetVersion = [Version]::Parse($destination)
    } catch {
        $targetVersion = $null
    }
    $targetAffected = $null -ne $targetVersion -and $targetVersion -ge [Version]'9.1.0' -and $targetVersion -lt [Version]'9.1.1.0100'

    $sql = @'
WITH targets(kind, tbl, obj, parent) AS (
    VALUES
        ('column', 'system_vms_cluster_solution_spec_vm_placement_policies', 'vm_placement_policy', NULL),
        ('pk',     'system_vms_cluster_solution_spec_vm_placement_policies', NULL,                  NULL),
        ('fk',     'system_vms_cluster_solution_spec_vm_placement_policies', NULL,                  'system_vms_cluster_solution_spec'),
        ('fk',     'system_vms_cluster_solution_spec_vm_networks',           NULL,                  'system_vms_cluster_solution_spec'),
        ('fk',     'system_vms_cluster_solution_spec_vm_datastores',         NULL,                  'system_vms_cluster_solution_spec')
)
SELECT CASE
    WHEN NOT EXISTS (
        SELECT 1 FROM targets t
        WHERE
            (t.kind = 'column' AND NOT EXISTS (
                SELECT 1 FROM information_schema.columns c
                WHERE c.table_schema = 'vumdbc' AND c.table_name = t.tbl AND c.column_name = t.obj))
            OR (t.kind = 'pk' AND NOT EXISTS (
                SELECT 1 FROM information_schema.table_constraints tc
                WHERE tc.table_schema = 'vumdbc' AND tc.table_name = t.tbl AND tc.constraint_type = 'PRIMARY KEY'))
            OR (t.kind = 'fk' AND NOT EXISTS (
                SELECT 1 FROM information_schema.table_constraints tc
                JOIN information_schema.constraint_table_usage ctu
                  ON ctu.constraint_schema = tc.constraint_schema AND ctu.constraint_name = tc.constraint_name
                WHERE tc.table_schema = 'vumdbc' AND tc.table_name = t.tbl AND tc.constraint_type = 'FOREIGN KEY' AND ctu.table_name = t.parent))
    )
    THEN 'VUM DB SCHEMA VALID'
    ELSE 'VUM DB SCHEMA FIX REQUIRED'
END AS lccm_schema_status;
'@
    $scriptText = New-VcfUpgradePrecheckReadOnlyVcdbScript -Query $sql

    return Invoke-VcfUpgradePrecheckVCenterApplianceCliCheck -Context $Context -CheckId $checkId -DisplayName $DisplayName `
        -ScriptText $scriptText -UnverifiedOnCommandFailure -AssessTarget {
            param($Fqdn)
            $source = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $Fqdn
            if ([String]::IsNullOrWhiteSpace($source)) {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Fqdn
                $source = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $Fqdn
            }
            if ($source -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?: build \d+)?$') {
                return [PSCustomObject]@{
                    Status = 'Warning'; Detail = 'Could not verify the source vCenter release.'
                    Remediation = 'Verify the scan account can read the installed vCenter release, then rerun this check.'
                }
            }
            if ($source -notmatch '^(?:8\.0\.3|9\.0\.\d+)(?:\.| |$)') {
                return [PSCustomObject]@{ Status = 'Skipped'; Detail = "vCenter $source is outside the affected source releases in Broadcom KB 455737."; SkipReasonTag = 'Source outside affected releases' }
            }
        } -ParseOutcome {
            param($CommandResult)

            $schemaStatus = ([String]$CommandResult.ScriptOutput).Trim()
            if ($schemaStatus -ceq 'VUM DB SCHEMA VALID') {
                return [PSCustomObject]@{ Status = 'Pass'; Detail = $schemaStatus; Rows = @([PSCustomObject]@{ SchemaStatus = $schemaStatus }) }
            }
            if ($schemaStatus -ceq 'VUM DB SCHEMA FIX REQUIRED') {
                $status = 'Warning'
                $detail = "$schemaStatus. vCenter $destination is outside the affected target releases in Broadcom KB 455737."
                if ($targetAffected) {
                    $status = 'Fail'
                    $detail = $schemaStatus
                } elseif ($null -eq $targetVersion) {
                    $detail = "$schemaStatus. Could not resolve the exact vCenter target for $VcfDestinationRelease. Verify the target build against Broadcom KB 455737."
                }
                return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = @([PSCustomObject]@{ SchemaStatus = $schemaStatus }) }
            }

            throw [IO.InvalidDataException]::new('The VUM DB checker returned unrecognized output. Verify the guest command and rerun.')
        }
}
#endregion VumDbConsistency
