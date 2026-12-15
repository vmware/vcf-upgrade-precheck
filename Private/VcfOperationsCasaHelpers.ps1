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
#region VcfOperationsHelpers
#region Operations CASA readiness queries
function Invoke-VcfUpgradePrecheckOperationsCasaGet {

    <#
        .SYNOPSIS
        Reads one Operations CASA endpoint with a session-only credential.
        .DESCRIPTION
        Uses Basic authentication with the same bare-then-qualified username convention as
        Operations discovery. Only authentication rejection permits a second attempt.
        .PARAMETER AllowInsecureTls
        Uses the operator's explicit certificate exception.
        .PARAMETER Credential
        Operations credential held in memory for the current scan.
        .PARAMETER Fqdn
        Operations appliance address.
        .PARAMETER Path
        Absolute CASA path on that appliance.
        .PARAMETER TimeoutSeconds
        Bounded request timeout in seconds.
        .OUTPUTS
        [Object] Parsed response, including arrays.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn 'ops.example.com' -Credential $credential -Path '/casa/config/cluster/ha'
        .NOTES
        Internal CASA contracts must be verified for each supported source version.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'CASA requires request-scoped Basic authentication.')]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidatePattern('^/casa/[A-Za-z0-9_/?=&.%-]+$')] [String]$Path,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 30
    )

    $plainPassword = ConvertFrom-SecureStringViaBstr -SecureString $Credential.Password
    $usernames = @($Credential.UserName)
    if ($Credential.UserName.Contains('@')) { $usernames = @($Credential.UserName.Split('@', 2)[0], $Credential.UserName) }
    try {
        foreach ($username in $usernames) {
            $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${username}:${plainPassword}"))
            $headers = @{ Authorization = "Basic $encoded"; Accept = 'application/json' }
            try {
                $response = Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "VCF Operations CASA read at $Fqdn" -ReadOnly -Request {
                    Invoke-RestMethod -Uri "https://$Fqdn$Path" -Headers $headers -Method Get -TimeoutSec $TimeoutSeconds `
                        -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
                }
                return $response
            } catch {
                if ($_.Exception.Response.StatusCode.value__ -eq 401 -and $username -ne $usernames[-1]) { continue }
                throw
            }
        }
    } finally {
        $headers = $null
        $encoded = $null
        $plainPassword = $null
    }
}
function Get-VcfUpgradePrecheckOperationsNodeIdentity {

    <#
        .SYNOPSIS
        Validates the complete CASA deployment node inventory.
        .DESCRIPTION
        Requires a unique UUID and address for every configured node without imposing a node count.
        .PARAMETER Inventory
        Deployment cluster inventory returned by CASA.
        .OUTPUTS
        [Object[]] Validated node records.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $nodes
        .NOTES
        Empty or ambiguous inventory cannot support a readiness verdict.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory
    )

    if ($Inventory.Count -eq 0) { throw [System.InvalidOperationException]::new('No Operations node inventory was reported.') }
    $seenIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenAddresses = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($node in $Inventory) {
        $address = [String]$node.slice_address
        $id = [Guid]::Empty
        if ($node.slice_address -isnot [String] -or [String]::IsNullOrWhiteSpace($address) -or
            $address -cne $address.Trim() -or [Uri]::CheckHostName($address) -eq [UriHostNameType]::Unknown -or
            -not [Guid]::TryParse([String]$node.slice_uuid, [Ref]$id) -or $id -eq [Guid]::Empty -or
            -not $seenIds.Add($id.ToString()) -or -not $seenAddresses.Add($address)) {
            throw [System.InvalidOperationException]::new('Operations node identities are incomplete or ambiguous.')
        }
    }
    return $Inventory
}
function Get-VcfUpgradePrecheckOperationsNodeReadinessRow {

    <#
        .SYNOPSIS
        Matches every configured Operations node to its reported online state.
        .DESCRIPTION
        Requires one inventory identity and exactly one state per address. Known native
        error states fail; OFFLINE warns; unknown or incomplete evidence reports Fail.
        .PARAMETER Inventory
        CASA deployment cluster inventory.
        .PARAMETER OnlineState
        CASA grouped online-state response.
        .OUTPUTS
        [Object[]] One row per configured node.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsNodeReadinessRow -Inventory $nodes -OnlineState $states
        .NOTES
        A single node is valid. Collector state alone does not establish node readiness.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory,
        [Parameter(Mandatory = $true)] [PSObject]$OnlineState
    )

    $nodes = @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $Inventory)
    $seenAddresses = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($node in $nodes) {
        $address = [String]$node.slice_address
        $null = $seenAddresses.Add($address)
        $matching = @($OnlineState.slice_online_states | Where-Object { $address -in @($_.sliceAddresses) })
        $state = 'Not reported'
        $status = 'Fail'
        if ($matching.Count -eq 1) {
            $state = [String]$matching[0].slice_online_state
            $status = switch ($state) {
                'ONLINE' { 'Pass' }
                'OFFLINE' { 'Warning' }
                default { 'Fail' }
            }
        }
        $rows.Add([PSCustomObject]@{ Node = $address; State = $state; Status = $status })
    }
    $unmatched = @($OnlineState.slice_online_states | ForEach-Object { $_.sliceAddresses } | Where-Object {
        -not [String]::IsNullOrWhiteSpace([String]$_) -and -not $seenAddresses.Contains([String]$_)
    } | Sort-Object -Unique)
    foreach ($address in $unmatched) {
        $rows.Add([PSCustomObject]@{ Node = [String]$address; State = 'Absent from deployment inventory'; Status = 'Fail' })
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckOperationsEnabledRoleName {

    <#
        .SYNOPSIS
        Parses verified node-role flags from CASA.
        .DESCRIPTION
        Requires a nonempty map of boolean role flags and returns the enabled role names.
        .PARAMETER RoleStatus
        Parsed CASA role-status response.
        .OUTPUTS
        [String[]] Enabled roles, including an empty collection when every flag is false.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsEnabledRoleName -RoleStatus $roleStatus
        .NOTES
        A string such as false does not establish a boolean role state.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$RoleStatus
    )

    $flags = @($RoleStatus.enabled.PSObject.Properties)
    if ($flags.Count -eq 0 -or @($flags | Where-Object { $_.Value -isnot [Bool] }).Count -gt 0) {
        throw [System.InvalidOperationException]::new('Node roles could not be verified.')
    }
    return @($flags | Where-Object { $_.Value } | ForEach-Object { [String]$_.Name })
}
function Get-VcfUpgradePrecheckOperationsHaReplicaRow {

    <#
        .SYNOPSIS
        Verifies the native replica prerequisite for an offline HA cluster.
        .DESCRIPTION
        Reads the declared admin/replica members and their verified role flags. Insufficient
        membership or a proven missing replica fails; incomplete evidence reports Fail.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for CASA reads.
        .PARAMETER Credential
        Session-only Operations credential.
        .PARAMETER Fqdn
        Configured Operations endpoint.
        .PARAMETER Inventory
        Validated deployment node inventory.
        .OUTPUTS
        [PSCustomObject] Replica topology readiness row.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsHaReplicaRow -Credential $credential -Fqdn 'ops.example.com' -Inventory $nodes
        .NOTES
        The caller must establish that the cluster is offline and HA is enabled first.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [Object[]]$Inventory
    )

    $queryArgs = @{ Fqdn = $Fqdn; Credential = $Credential; AllowInsecureTls = $AllowInsecureTls }
    $row = [PSCustomObject]@{ Node = 'HA replica topology'; State = 'Could not verify replica topology'; Status = 'Fail' }
    try {
        $status = Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path '/casa/deployment/slice/role/status'
        if ($status.is_ha_enabled -isnot [Bool] -or -not $status.is_ha_enabled -or
            $null -eq $status.admin_and_replica_slices) { return $row }
        $members = @($status.admin_and_replica_slices)
        $knownIds = @($Inventory | ForEach-Object { [String]$_.slice_uuid })
        $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($member in $members) {
            $id = [Guid]::Empty
            if (-not [Guid]::TryParse([String]$member, [Ref]$id) -or $id -eq [Guid]::Empty -or
                -not $seen.Add($id.ToString()) -or [String]$member -notin $knownIds) { return $row }
        }
        if ($members.Count -lt 2) {
            $row.State = 'Offline HA cluster has fewer than two admin/replica members'; $row.Status = 'Fail'
            return $row
        }
        $replicaFound = $false
        foreach ($member in $members) {
            $roles = Invoke-VcfUpgradePrecheckOperationsCasaGet @queryArgs -Path "/casa/deployment/slice/role/status/$member"
            if ('REPLICA' -in @(Get-VcfUpgradePrecheckOperationsEnabledRoleName -RoleStatus $roles)) { $replicaFound = $true }
        }
        $row.Status = 'Fail'; $row.State = 'Offline HA cluster has no member with the REPLICA role'
        if ($replicaFound) { $row.Status = 'Pass'; $row.State = 'Offline HA replica membership verified' }
        return $row
    } catch { return $row }
}
#endregion
