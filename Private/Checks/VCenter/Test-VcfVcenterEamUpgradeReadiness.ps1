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
#region vCenter EAM upgrade authorization
function Get-VcfUpgradePrecheckEamUpgradePermissionFinding {
    <#
        .SYNOPSIS
        Checks the local SSO Administrators group's role at the vCenter inventory root.
        .PARAMETER Context
        Run context for the owning vCenter connection.
        .PARAMETER Server
        Owning vCenter.
        .EXAMPLE
        Get-VcfUpgradePrecheckEamUpgradePermissionFinding -Context $context -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $groupCheckSetting = 'config.vpxd.sso.groupcheck.uri'
    $administratorRoleId = -1
    $row = [PSCustomObject]@{ Object = 'Local SSO Administrators'; Detail = ''; Status = 'Error' }
    try {
        $null = Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $Server -Request {
            $row.Object = 'Local SSO Administrators'
            $row.Detail = 'Could not read the vCenter SSO group check setting.'
            $setting = Get-VcfUpgradePrecheckVCenterAdvancedSetting -Server $Server -SettingName $groupCheckSetting
            $uri = $null
            if (-not [Uri]::TryCreate([String]$setting.Value, [UriKind]::Absolute, [Ref]$uri) -or
                $uri.Scheme -ne 'https' -or $uri.AbsolutePath -notmatch '^/sso-adminserver/sdk/([^/]+)/?$' -or
                -not (Test-VcfUpgradePrecheckSsoDomainName -Name $Matches[1])) {
                $row.Detail = 'The vCenter SSO group check setting did not identify a local SSO domain.'
                return
            }

            $row.Object = "$($Matches[1])\Administrators"
            $row.Detail = 'Could not read the vCenter root permissions.'
            $instance = Get-View -Id ServiceInstance -Server $Server -ErrorAction Stop
            $authorization = Get-View -Id $instance.Content.AuthorizationManager -Server $Server -ErrorAction Stop
            $permissions = @($authorization.RetrieveEntityPermissions($instance.Content.RootFolder, $false) |
                Where-Object { $_.Group -eq $true -and $_.Principal -ieq $row.Object })

            if ($permissions.Count -eq 0) {
                $row.Status = 'Warning'
                $row.Detail = 'No direct role assignment at the vCenter inventory root. Expected Administrator.'
                return
            }
            if ($permissions.Count -gt 1 -or $null -eq $permissions[0].RoleId) {
                $row.Detail = 'vCenter did not return a unique root role for this group.'
                return
            }

            $permission = $permissions[0]
            if ($permission.RoleId -eq $administratorRoleId) {
                $row.Status = 'Pass'
                $row.Detail = 'Administrator role assigned at the vCenter inventory root.'
                return
            }

            $role = $authorization.RoleList | Where-Object RoleId -eq $permission.RoleId
            $roleName = if ($role.Name) { "'$($role.Name)'" } else { "ID $($permission.RoleId)" }
            $row.Status = 'Warning'
            $row.Detail = "Role ${roleName} assigned at the vCenter inventory root. Expected Administrator."
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "EAM upgrade authorization read failed for vCenter '${Server}': $($_.Exception.Message)"
    }
    return $row
}
function Test-VcfVcenterEamUpgradeReadiness {
    <#
        .SYNOPSIS
        Checks the vCenter root role assignment that supports machine-account access to EAM.
        .PARAMETER Context
        Current vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .EXAMPLE
        Test-VcfVcenterEamUpgradeReadiness -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_eam_upgrade_readiness' -Area 'vCenter' -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        $row = Get-VcfUpgradePrecheckEamUpgradePermissionFinding -Context $Context -Server $VCenterFqdn
        $detail = switch ($row.Status) {
            'Pass' { 'Verified the local SSO Administrators group has the Administrator role at the vCenter inventory root.' }
            'Warning' { 'Assign the Administrator role to the reported group at the vCenter inventory root.' }
            'Error' { 'The local SSO Administrators group role could not be verified.' }
        }
        [PSCustomObject]@{ Status = $row.Status; Detail = $detail; Rows = @($row) }
    }
}
#endregion
