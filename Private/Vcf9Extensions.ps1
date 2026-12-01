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
#region VCF 9 partner extensions
# Runs validated partner packages inside a VCF 9 scan: management targets once per environment and
# SDDC Manager, vCenter and NSX Manager targets once per configured SDDC Manager.

function Resolve-VcfUpgradePrecheckVcf9ExtensionGroup {

    <#
        .SYNOPSIS
        Splits selected partner package IDs into manager-scoped and management-scoped groups.
        .DESCRIPTION
        Revalidates the selected packages and accepts only packages that declare VCF9 support.
        .PARAMETER ExtensionId
        Selected partner package IDs.
        .OUTPUTS
        [PSCustomObject] with Manager (package ID strings) and Management (package descriptors).
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcf9ExtensionGroup -ExtensionId 'custom.example.ops-collectors'
        .NOTES
        Packages that are invalid or do not support VCF9 reject the whole selection.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$ExtensionId
    )

    $response = Get-VcfUpgradePrecheckExtensionValidation -SelectedIds $ExtensionId
    if ($null -eq $response -or $response.settings.status -ne 'Valid') {
        throw [System.ArgumentException]::new('Selected partner checks could not be validated.')
    }
    $manager = [System.Collections.Generic.List[String]]::new()
    $management = [System.Collections.Generic.List[Object]]::new()
    foreach ($id in $ExtensionId) {
        $descriptor = @($response.validPackages | Where-Object { $_.id -ceq $id })[0]
        if ($null -eq $descriptor -or 'VCF9' -cnotin @($descriptor.supportedEnvironmentTypes)) {
            throw [System.ArgumentException]::new("Partner check '$id' is not enabled for VCF 9 execution.")
        }
        if ($descriptor.targetType -cin @('vcfOperations', 'fleetManager')) { $management.Add($descriptor) } else { $manager.Add($id) }
    }
    return [PSCustomObject]@{ Manager = $manager.ToArray(); Management = $management.ToArray() }
}
function New-VcfUpgradePrecheckVcf9ManagementTarget {

    <#
        .SYNOPSIS
        Builds the endpoint target for a VCF Operations or Fleet Manager partner package.
        .DESCRIPTION
        Binds the session-only credential and, for the Operations SDK engine, opens the SDK connection.
        Connection failures are recorded on the target so the package reports an error instead of running.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .PARAMETER Descriptor
        Validated partner package.
        .PARAMETER FleetManager
        Fleet Manager identity with a SecureString password.
        .PARAMETER Operations
        VCF Operations identity with a SecureString password.
        .OUTPUTS
        [PSCustomObject] Target with Fqdn, Name, ConnectError and the product session members.
        .EXAMPLE
        New-VcfUpgradePrecheckVcf9ManagementTarget -Descriptor $descriptor -Operations $operations -FleetManager $fleet
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Descriptor,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$FleetManager = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null
    )

    if ($Descriptor.targetType -ceq 'fleetManager') {
        if ($null -eq $FleetManager -or $FleetManager.Password -isnot [SecureString]) {
            throw [System.ArgumentException]::new('VCF Fleet Manager credentials are required for selected partner checks.')
        }
        $credential = [PSCredential]::new('admin@local', $FleetManager.Password)
        return [PSCustomObject]@{ Fqdn = [String]$FleetManager.Fqdn; Name = [String]$FleetManager.Fqdn; Credential = $credential; ConnectError = '' }
    }
    if ($null -eq $Operations -or $Operations.Password -isnot [SecureString]) {
        throw [System.ArgumentException]::new('VCF Operations credentials are required for selected partner checks.')
    }
    $fqdn = [String]$Operations.Fqdn
    $credential = [PSCredential]::new([String]$Operations.Username, $Operations.Password)
    $info = [PSCustomObject]@{ Fqdn = $fqdn; Credential = $credential; AllowInsecureTls = $AllowInsecureTls.IsPresent; ApiToken = $null }
    $target = [PSCustomObject]@{ Fqdn = $fqdn; Name = $fqdn; CredentialInfo = $info; Connection = $null; ConnectError = '' }
    if ($Descriptor.engines[0] -ceq 'vcfOperationsSdk') {
        try {
            $target.Connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $fqdn -Credential $credential -AllowInsecureTls:$AllowInsecureTls
        } catch {
            $target.ConnectError = 'Could not connect to VCF Operations. Check its network connection and credentials.'
        }
    }
    return $target
}
function Invoke-VcfUpgradePrecheckVcf9ManagementExtension {

    <#
        .SYNOPSIS
        Runs VCF Operations and Fleet Manager partner packages once for a VCF 9 environment.
        .DESCRIPTION
        Builds each package's endpoint target, invokes the package and releases the Operations SDK connection.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .PARAMETER Descriptor
        Validated management-scoped partner packages.
        .PARAMETER FleetManager
        Fleet Manager identity with a SecureString password.
        .PARAMETER Operations
        VCF Operations identity with a SecureString password.
        .OUTPUTS
        [Object[]] One result per package.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9ManagementExtension -Descriptor $groups.Management -Operations $operations -FleetManager $fleet
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Object[]]$Descriptor,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$FleetManager = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null
    )

    $root = Get-VcfUpgradePrecheckExtensionRoot
    $context = [PSCustomObject]@{ Mode = 'VCF9'; AllowInsecureTls = $AllowInsecureTls.IsPresent }
    foreach ($package in $Descriptor) {
        $packageName = if ([String]::IsNullOrWhiteSpace([String]$package.displayName)) { [String]$package.id } else { [String]$package.displayName }
        Write-VcfUpgradePrecheckVcf9CheckProgress -Check ([PSCustomObject]@{ Id = $package.id; DisplayName = $packageName })
        $target = New-VcfUpgradePrecheckVcf9ManagementTarget -Descriptor $package -FleetManager $FleetManager -Operations $Operations -AllowInsecureTls:$AllowInsecureTls
        try {
            Invoke-VcfUpgradePrecheckExtensionPackage -Descriptor $package -Root $root -Context $context -SddcManagerAddress $target.Fqdn -Target $target
        } finally {
            if ($null -ne $target.PSObject.Properties['Connection'] -and $null -ne $target.Connection) {
                try { Disconnect-VcfUpgradePrecheckVcfOperations -Connection $target.Connection } catch { Write-LogMessage -Type WARNING -Message 'VCF Operations disconnect did not complete.' }
            }
        }
    }
}
function Invoke-VcfUpgradePrecheckVcf9ManagerExtension {

    <#
        .SYNOPSIS
        Runs SDDC Manager, vCenter and NSX Manager partner packages for one VCF 9 manager.
        .DESCRIPTION
        Opens an isolated VCF9 context for the manager and labels each result with the owning manager instance.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .PARAMETER ExtensionId
        Manager-scoped partner package IDs.
        .PARAMETER Manager
        SDDC Manager endpoint and session-only credentials.
        .OUTPUTS
        [Object[]] Partner results for this manager.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9ManagerExtension -Manager $manager -ExtensionId 'custom.example.nsx-version'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$ExtensionId,
        [Parameter(Mandatory = $true)] [PSObject]$Manager
    )

    $context = New-VcfUpgradePrecheckContext
    $context.Mode = 'VCF9'
    $context.AllowInsecureTls = $AllowInsecureTls.IsPresent
    $instanceName = [String]$Manager.InstanceName
    if ([String]::IsNullOrWhiteSpace($instanceName)) { $instanceName = [String]$Manager.Fqdn }
    foreach ($id in $ExtensionId) {
        Write-VcfUpgradePrecheckVcf9CheckProgress -Check ([PSCustomObject]@{ Id = $id; DisplayName = $id })
    }
    try {
        Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $Manager.Fqdn -User $Manager.Username -Password $Manager.Password `
            -IgnoreInvalidCertificate:$AllowInsecureTls
        $run = Invoke-VcfUpgradePrecheckSelectedExtension -SelectedIds $ExtensionId -Context $context -SddcManagerAddress $Manager.Fqdn
        foreach ($result in @($run.Results)) {
            $label = [String]$result.Component
            if ([String]::IsNullOrWhiteSpace($label)) { $label = [String]$result.TargetType }
            $result.Component = "$label ($instanceName)"
            $result
        }
    } catch {
        Write-LogMessage -Type ERROR -Message "Partner checks could not run for SDDC Manager '$($Manager.Fqdn)'."
        foreach ($id in $ExtensionId) {
            New-VcfUpgradePrecheckResult -CheckId $id -Area Custom -DisplayName $id -Status Error -TargetComponent $Manager.Fqdn `
                -Component "SDDC Manager ($instanceName)" -EnvironmentType VCF9 `
                -Exception 'Could not connect to this SDDC Manager. Check its network connection and credentials.'
        }
    } finally {
        Disconnect-VcfUpgradePrecheckAll -Context $context
    }
}
#endregion VCF 9 partner extensions
