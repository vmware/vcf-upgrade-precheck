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
#region Port mirroring uplink traffic
function Get-VcfUpgradePrecheckPortMirroringTrafficOutcome {
    <#
        .SYNOPSIS
        Evaluates complete native port-mirroring uplink traffic findings.
        .DESCRIPTION
        Requires stable switch/session identities and complete bounded query evidence.
        .PARAMETER Output
        Read-only VCDB JSON with stable switch/session identities and display names.
        .OUTPUTS
        [PSCustomObject] Check status, detail and scalar report rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckPortMirroringTrafficOutcome -Output $command.ScriptOutput
        .NOTES
        Malformed evidence cannot establish a verified failure.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $errorOutcome = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify complete port-mirroring uplink evidence. Check appliance access and rerun; do not change the database.'; Rows = @() }
    try {
        $evidence = ConvertFrom-VcfUpgradePrecheckVcdbJsonEnvelope -Output $Output
        $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $rows = [Collections.Generic.List[Object]]::new()
        foreach ($item in $evidence.rows) {
            if ($item -isnot [Collections.IDictionary] -or $item.Count -ne 4 -or
                $item.switch_id -isnot [Long] -or $item.switch_id -le 0 -or
                $item.session_id -isnot [String] -or [String]::IsNullOrWhiteSpace($item.session_id) -or
                $item.switch_name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.switch_name) -or
                $item.session_name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.session_name) -or
                -not $ids.Add("$($item.switch_id):$($item.session_id)")) { return $errorOutcome }
            $rows.Add([PSCustomObject]@{ Switch = $item.switch_name; Session = $item.session_name; SwitchId = $item.switch_id; SessionId = $item.session_id; Finding = 'Port mirroring disallows normal uplink traffic'; Status = 'Fail' })
        }
        if ($rows.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "$($rows.Count) port-mirroring session(s) match the vCenter 9.1 precheck condition that disallows normal uplink traffic. Review the named sessions before upgrading."; Rows = @($rows.ToArray() | Sort-Object Switch, Session, SwitchId, SessionId) }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'No port-mirroring sessions match the vCenter 9.1 normal-uplink-traffic precheck failure condition.'; Rows = @() }
    } catch { return $errorOutcome }
}
function Get-VcfUpgradePrecheckPortMirroringVlanOutcome {
    <#
        .SYNOPSIS
        Evaluates complete native mirror VLAN conflict evidence.
        .DESCRIPTION
        Preserves switch, session and port-group identities for each conflicting VLAN.
        .PARAMETER Output
        Complete read-only VCDB JSON envelope.
        .EXAMPLE
        Get-VcfUpgradePrecheckPortMirroringVlanOutcome -Output $output
        .NOTES
        Schema or collection uncertainty reports Fail without publishing partial evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $errorOutcome = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not verify complete port-mirroring VLAN conflict evidence. Check appliance access and rerun; do not change the database.'; Rows = @() }
    try {
        $evidence = ConvertFrom-VcfUpgradePrecheckVcdbJsonEnvelope -Output $Output
        $ids = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $rows = [Collections.Generic.List[Object]]::new()
        foreach ($item in $evidence.rows) {
            if ($item -isnot [Collections.IDictionary] -or $item.Count -ne 7 -or
                $item.switch_id -isnot [Long] -or $item.switch_id -le 0 -or
                $item.session_id -isnot [String] -or [String]::IsNullOrWhiteSpace($item.session_id) -or
                $item.switch_name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.switch_name) -or
                $item.session_name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.session_name) -or
                $item.portgroup_id -isnot [Long] -or $item.portgroup_id -le 0 -or
                $item.portgroup_name -isnot [String] -or [String]::IsNullOrWhiteSpace($item.portgroup_name) -or
                $item.vlan_id -isnot [Long] -or $item.vlan_id -lt 0 -or $item.vlan_id -gt 4094 -or
                -not $ids.Add("$($item.switch_id):$($item.session_id):$($item.portgroup_id):$($item.vlan_id)")) { return $errorOutcome }
            $rows.Add([PSCustomObject]@{ Switch = $item.switch_name; Session = $item.session_name; SwitchId = $item.switch_id; SessionId = $item.session_id; PortGroup = $item.portgroup_name; PortGroupId = $item.portgroup_id; VlanId = $item.vlan_id; Finding = 'Mirror VLAN conflicts with a standard distributed port group'; Status = 'Fail' })
        }
        if ($rows.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "$($rows.Count) mirror VLAN conflict(s) match the vCenter 9.1 precheck condition. Review each named session and port group before upgrading."; Rows = @($rows.ToArray() | Sort-Object SwitchId, SessionId, PortGroupId, VlanId) }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'No mirror VLANs match the vCenter 9.1 standard distributed port-group conflict condition.'; Rows = @() }
    } catch { return $errorOutcome }
}
function Get-VcfUpgradePrecheckPortMirroringOutcome {
    <#
        .SYNOPSIS
        Combines independent uplink traffic and mirror VLAN assessments.
        .DESCRIPTION
        Preserves a verified failure when the other assessment has incomplete evidence.
        .PARAMETER Output
        Bounded JSON containing traffic and vlan query envelopes.
        .EXAMPLE
        Get-VcfUpgradePrecheckPortMirroringOutcome -Output $command.ScriptOutput
        .NOTES
        Complete empty evidence passes; unavailable assessments remain visible.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $evidence = @{}
    try {
        if ($Output.Length -gt 2097152) { throw [IO.InvalidDataException]::new('Port-mirroring evidence exceeds its budget.') }
        $evidence = ConvertFrom-Json -InputObject $Output -AsHashtable -ErrorAction Stop
        if ($evidence -isnot [Collections.IDictionary] -or $evidence.Count -gt 2 -or @($evidence.Keys | Where-Object { $_ -cnotin @('traffic','vlan') }).Count -gt 0) { $evidence = @{} }
    } catch { $evidence = @{} }
    $traffic = Get-VcfUpgradePrecheckPortMirroringTrafficOutcome -Output (ConvertTo-Json -InputObject $evidence.traffic -Depth 10 -Compress)
    $vlan = Get-VcfUpgradePrecheckPortMirroringVlanOutcome -Output (ConvertTo-Json -InputObject $evidence.vlan -Depth 10 -Compress)
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($assessment in @($traffic, $vlan)) {
        foreach ($row in $assessment.Rows) {
            $rows.Add([PSCustomObject]@{ Switch = $row.Switch; Session = $row.Session; SwitchId = $row.SwitchId; SessionId = $row.SessionId; PortGroup = $row.PortGroup; PortGroupId = $row.PortGroupId; VlanId = $row.VlanId; Finding = $row.Finding; Status = $row.Status })
        }
        if ($assessment.Status -eq 'Fail' -and @($assessment.Rows).Count -eq 0) { $rows.Add([PSCustomObject]@{ Switch = ''; Session = ''; SwitchId = ''; SessionId = ''; PortGroup = ''; PortGroupId = ''; VlanId = ''; Finding = $assessment.Detail; Status = 'Fail' }) }
    }
    $status = 'Pass'
    if ('Fail' -in @($traffic.Status, $vlan.Status)) { $status = 'Fail' }
    return [PSCustomObject]@{ Status = $status; Detail = "$($traffic.Detail) $($vlan.Detail)"; Rows = @($rows.ToArray()) }
}
function Test-VcfVcenterPortMirroringUplinkTraffic {
    <#
        .SYNOPSIS
        Checks native vCenter 9.1 port-mirroring traffic and VLAN conflict conditions.
        .DESCRIPTION
        Reuses read-only VCDB command setup and existing appliance access. Uses the native
        session-port/uplink-teaming predicate without inferring safety from session names or
        configuration alone. Also checks mirror VLAN conflicts with standard port groups.
        Does not change traffic policy or VLAN configuration.
        .PARAMETER Context
        Owning manager context with existing root/GuestOS access.
        .PARAMETER DisplayName
        Optional display name override.
        .OUTPUTS
        [PSObject[]] One result per owning vCenter.
        .EXAMPLE
        Test-VcfVcenterPortMirroringUplinkTraffic -Context $context
        .NOTES
        Uses one read-only query; collection failure does not establish readiness.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    $sql = @'
WITH traffic_matches AS (
    SELECT DISTINCT dvs.ID AS switch_id, sessions.VSPAN_SESSION_KEY::text AS session_id,
           dvs.NAME AS switch_name, sessions.NAME AS session_name
    FROM VPX_DVS_VSPAN_SESSION sessions
    JOIN VPX_DVS_VSPAN_PORTS session_ports
      ON sessions.VSPAN_SESSION_KEY = session_ports.VSPAN_SESSION_KEY AND sessions.DVS_ID = session_ports.DVS_ID
     AND sessions.NORMAL_TRAFFIC_ALLOWED = 0 AND session_ports.PORT_IDENTIFIER_TYPE = 'UplinkPortName'
    JOIN VPX_UPLINK_TEAMING uplinks
      ON session_ports.PORT_IDENTIFIER_VALUE = uplinks.UPLINK_NAME
     AND (uplinks.DVPORT_KEY != ' ' OR uplinks.DVPORTGROUP_ID = 0) AND uplinks.DVS_ID = sessions.DVS_ID
    JOIN VPX_DVS dvs ON dvs.ID = sessions.DVS_ID
    ORDER BY switch_id, session_id
    LIMIT 1001
) ,
mirror_vlans AS (
    SELECT dvs_id, encapsulation_vlanid AS vlan_id, vspan_session_key
    FROM vpx_dvs_vspan_session WHERE encapsulation_vlanid IS NOT NULL
    UNION ALL
    SELECT dvs_id, vlan_id, vspan_session_key
    FROM vpx_dvs_vspan_ports WHERE vlan_id IS NOT NULL
),
vlan_conflicts AS (
    SELECT DISTINCT dvs.id AS switch_id, mv.vspan_session_key::text AS session_id,
           dvs.name AS switch_name, sessions.name AS session_name,
           pg.id AS portgroup_id, pg.dvportgroup_name AS portgroup_name, mv.vlan_id AS vlan_id
    FROM mirror_vlans mv
    LEFT JOIN vpx_dvs_vspan_session sessions
      ON mv.dvs_id = sessions.dvs_id AND mv.vspan_session_key = sessions.vspan_session_key
    JOIN vpx_dvportgroup pg ON pg.dvs_id = mv.dvs_id
    JOIN vpx_dvs dvs ON mv.dvs_id = dvs.id
    LEFT JOIN vpx_dvport_setting setting ON pg.id = setting.dvportgroup_id AND pg.dvs_id = setting.dvs_id
    LEFT JOIN vpx_dvport_vlan vlan
      ON pg.id = vlan.dvportgroup_id AND pg.dvs_id = vlan.dvs_id AND vlan.runtimeinfo_flg = 0
    WHERE (pg.uplink_portgroup_flg IS NULL OR pg.uplink_portgroup_flg = 0)
      AND pg.backing_type = 'standard'
      AND (mv.vlan_id = setting.vlan_id OR mv.vlan_id = setting.pvlan_id
           OR (mv.vlan_id BETWEEN vlan.vlan_id_start AND vlan.vlan_id_end))
    ORDER BY switch_id, session_id, portgroup_id, vlan_id
    LIMIT 1001
)
SELECT json_build_object(
    'traffic', json_build_object('complete', true, 'rows', COALESCE((SELECT json_agg(traffic_matches) FROM traffic_matches), '[]'::json)),
    'vlan', json_build_object('complete', true, 'rows', COALESCE((SELECT json_agg(vlan_conflicts) FROM vlan_conflicts), '[]'::json))
);
'@
    $scriptText = New-VcfUpgradePrecheckReadOnlyVcdbScript -Query $sql
    return Invoke-VcfUpgradePrecheckVCenterApplianceCliCheck -Context $Context -CheckId 'vcenter_port_mirroring_uplink_traffic' -DisplayName $DisplayName `
        -ScriptText $scriptText -ParseOutcome {
            param($CommandResult)
            return Get-VcfUpgradePrecheckPortMirroringOutcome -Output ([String]$CommandResult.ScriptOutput)
        }
}
#endregion
