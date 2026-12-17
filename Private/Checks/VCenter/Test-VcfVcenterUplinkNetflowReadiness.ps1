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
#region UplinkNetflowReadiness
function Get-VcfUpgradePrecheckUplinkNetflowOutcome {
    <#
        .SYNOPSIS
        Validates bounded native uplink NetFlow findings without accepting partial output.
        .DESCRIPTION
        Requires a completed JSON envelope and unique positive port-group IDs. A complete empty
        result passes; one or more affected uplinks fail. Invalid evidence reports Fail.
        .PARAMETER Output
        Standard output from the read-only VCDB query.
        .EXAMPLE
        Get-VcfUpgradePrecheckUplinkNetflowOutcome -Output $command.ScriptOutput
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $errorOutcome = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify complete uplink NetFlow evidence. Check appliance access and rerun; do not change the database.'; Rows = @() }
    try {
        $evidence = ConvertFrom-VcfUpgradePrecheckVcdbJsonEnvelope -Output $Output
        $ids = [System.Collections.Generic.HashSet[Long]]::new()
        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($item in $evidence.rows) {
            if ($item -isnot [System.Collections.IDictionary] -or $item.Count -ne 2 -or
                $item.id -isnot [Long] -or $item.id -le 0 -or -not $ids.Add($item.id) -or
                $item.name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.name)) { return $errorOutcome }
            $rows.Add([PSCustomObject]@{ PortGroupId = $item.id; UplinkPortGroup = $item.name; Finding = 'NetFlow or NetFlow override policy requires remediation'; Status = 'Fail' })
        }
        if ($rows.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "$($rows.Count) uplink port group(s) match the vCenter 9.1 NetFlow precheck failure condition. Follow KB 441813 before upgrading vCenter."; Rows = @($rows.ToArray() | Sort-Object UplinkPortGroup, PortGroupId) }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'No uplink port groups match the vCenter 9.1 NetFlow precheck failure condition.'; Rows = @() }
    } catch { return $errorOutcome }
}
function Test-VcfVcenterUplinkNetflowReadiness {
    <#
        .SYNOPSIS
        Checks the native vCenter 9.1 uplink NetFlow upgrade condition.
        .DESCRIPTION
        Reads the native uplink-port-group predicate from VCDB through existing appliance GuestOS
        execution. Uses a read-only transaction, a statement timeout and bounded JSON output.
        Does not change NetFlow, port-group policy, services or database contents.
        .PARAMETER Context
        Owning VCF9 manager context and existing appliance access.
        .PARAMETER DisplayName
        Optional result display name.
        .EXAMPLE
        Test-VcfVcenterUplinkNetflowReadiness -Context $context
        .OUTPUTS
        [PSCustomObject[]] One finding per vCenter.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    $sql = @'
SELECT json_build_object('complete', true, 'rows', COALESCE(json_agg(matches), '[]'::json))
FROM (
    SELECT DISTINCT dvpg.ID AS id, dvpg.DVPORTGROUP_NAME AS name
    FROM VPX_DVPORT_SETTING dvport
    JOIN VPX_DVPORTGROUP dvpg ON dvport.DVPORTGROUP_ID = dvpg.ID
    WHERE (dvport.IPFIX_ENABLED = 1 OR dvport.IPFIX_OBJECT_FLG IS NULL OR dvpg.POLICY_IPFIX_OVERRIDE = 1)
      AND dvpg.UPLINK_PORTGROUP_FLG = 1
    ORDER BY dvpg.ID
    LIMIT 1001
) matches;
'@
    $scriptText = New-VcfUpgradePrecheckReadOnlyVcdbScript -Query $sql
    $results = Invoke-VcfUpgradePrecheckVCenterApplianceCliCheck -Context $Context -CheckId 'vcenter_uplink_netflow_readiness' -DisplayName $DisplayName `
        -ScriptText $scriptText -ParseOutcome {
            param($CommandResult)
            return Get-VcfUpgradePrecheckUplinkNetflowOutcome -Output ([String]$CommandResult.ScriptOutput)
        }
    foreach ($result in $results) {
        if ($result.Blocking -and $result.Status -eq 'Fail' -and $result.Rows.Count -gt 0) {
            $result.BlockedUpgradeSteps = @('vCenter upgrade')
        }
        $result
    }
}
#endregion
