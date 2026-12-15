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
#region VCF 9.1 Operations for Networks appliance storage
function Get-VcfUpgradePrecheckFleet91NetworksDiskCapacity {

    <#
        .SYNOPSIS
        Totals provisioned virtual disk bytes from vCenter hardware evidence.
        .DESCRIPTION
        Requires capacity for every attached virtual disk and ignores non-disk devices.
        .PARAMETER View
        VM view containing its virtual hardware devices.
        .OUTPUTS
        [Decimal] Provisioned bytes, or no value when capacity is unavailable.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91NetworksDiskCapacity -View $vmView
        .NOTES
        CapacityInKB supports VM hardware records without CapacityInBytes.
    #>

    [CmdletBinding()]
    [OutputType([Decimal])]
    Param (
        [Parameter(Mandatory)] [PSObject]$View
    )

    $total = [Decimal]0
    foreach ($disk in $View.Config.Hardware.Device) {
        if ($disk -isnot [VMware.Vim.VirtualDisk]) { continue }
        if ($disk.CapacityInBytes -gt 0) {
            $total += $disk.CapacityInBytes
        } elseif ($disk.CapacityInKB -gt 0) {
            $total += [Decimal]$disk.CapacityInKB * 1KB
        } else {
            return
        }
    }
    if ($total -gt 0) { return $total }
}
function Get-VcfUpgradePrecheckFleet91NetworksStorageEvidence {

    <#
        .SYNOPSIS
        Resolves Networks platform identities and reads virtual disk inventory from their management vCenter.
        .DESCRIPTION
        Matches guest addresses and fetches hardware only for uniquely matched virtual machines.
        .PARAMETER Manager
        Owning SDDC Manager and its session credentials.
        .PARAMETER VCenter
        Management vCenter from the owning Fleet Lifecycle registration.
        .PARAMETER Candidate
        Platform identities and result rows to populate.
        .PARAMETER AllowInsecureTls
        Allows the configured TLS exception on manager and vCenter connections.
        .OUTPUTS
        None. Updates candidate rows in place.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91NetworksStorageEvidence -Manager $manager -VCenter $vcenter -Candidate $candidates
        .NOTES
        Disk capacity reflects virtual provisioning in vCenter.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [PSObject]$Manager,
        [Parameter(Mandatory)] [String]$VCenter,
        [Parameter(Mandatory)] [Object[]]$Candidate,
        [Parameter()] [Switch]$AllowInsecureTls
    )

    $context = New-VcfUpgradePrecheckContext
    $context.Mode = 'VCF9'
    $context.AllowInsecureTls = $AllowInsecureTls.IsPresent
    $identities = @{}
    $devices = @{}
    $coverage = @{}
    $unverifiedTemplates = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $targets = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Candidate) { $null = $targets.Add($item.Identity) }
    try {
        Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $Manager.Fqdn -User $Manager.Username -Password $Manager.Password `
            -IgnoreInvalidCertificate:$AllowInsecureTls
        Connect-VcfUpgradePrecheckVCenter -Context $context -Fqdn $VCenter -Quiet
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $VCenter -ForNetworksStorage -Coverage $coverage | ForEach-Object {
            $view = $_
            if ($view.Config.Template) { return }
            if ('guest.hostName' -in $view.MissingPaths -or 'guest.ipAddress' -in $view.MissingPaths -or 'guest.net' -in $view.MissingPaths) {
                $coverage.IdentityIncomplete = $true
            }
            $addresses = @($view.Guest.HostName) + @($view.Guest.IpAddress) + @($view.Guest.Net | ForEach-Object { $_.IpAddress })
            foreach ($address in @($addresses | Where-Object { $_ } | ForEach-Object { ([String]$_).TrimEnd('.') } | Sort-Object -Unique)) {
                if (-not $targets.Contains($address)) { continue }
                if ('config.template' -in $view.MissingPaths) { $null = $unverifiedTemplates.Add($address) }
                if ($identities.ContainsKey($address)) {
                    $identities[$address] = $null
                } else {
                    $identities[$address] = $view.MoRef
                }
            }
        }

        if ($coverage.IdentityIncomplete -or $coverage.PageError) {
            foreach ($item in $Candidate) { $item.Row.Finding = 'Could not verify unique VM identity because vCenter guest inventory was incomplete.' }
            return
        }
        $references = @{}
        foreach ($item in $Candidate) {
            if ($unverifiedTemplates.Contains($item.Identity)) {
                $item.Row.Finding = 'Could not verify unique VM identity because a matching record did not report its template status.'
                continue
            }
            $reference = $identities[$item.Identity]
            if ($null -eq $reference) { continue }
            $item.VmId = $reference.Value
            $references[$item.VmId] = $reference
            $item.Row.Finding = 'vCenter did not return hardware for the matching VM.'
        }
        $ids = @($references.Values)
        $batchSize = 50
        for ($index = 0; $index -lt $ids.Count; $index += $batchSize) {
            $end = [Math]::Min($index + $batchSize, $ids.Count) - 1
            foreach ($view in @(Get-View -Server $VCenter -Id $ids[$index..$end] -Property 'Config.Hardware.Device' -ErrorAction Stop)) {
                $devices[$view.MoRef.Value] = $view
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not collect Operations for Networks VM storage inventory from $VCenter ($($_.Exception.GetType().Name))."
        foreach ($item in $Candidate) { $item.Row.Finding = 'Could not read the management vCenter VM inventory.' }
    } finally {
        Disconnect-VcfUpgradePrecheckAll -Context $context
    }

    $minimumBytes = 2048 * 1GB
    $minimumDecimalBytes = 2048 * [Decimal]1e9
    foreach ($item in $Candidate) {
        if (-not $item.VmId) { continue }
        $view = $devices[$item.VmId]
        if ($null -eq $view) { continue }
        $item.Row.Finding = 'The matching VM did not report complete virtual disk capacity.'
        $bytes = Get-VcfUpgradePrecheckFleet91NetworksDiskCapacity -View $view
        if ($null -eq $bytes) { continue }
        $item.Row.'Provisioned GiB' = [Math]::Round($bytes / 1GB, 2)
        if ($bytes -lt $minimumDecimalBytes) {
            $item.Row.Status = 'Fail'
            $item.Row.Finding = 'The VM has less than 2048 GB of provisioned storage. Follow the additional disk guidance in KB 454602.'
        } elseif ($bytes -lt $minimumBytes) {
            $item.Row.Finding = 'Provisioned storage is between 2048 GB and 2048 GiB. Verify usable storage with the native precheck.'
        } else {
            $item.Row.Status = 'Pass'
            $item.Row.Finding = 'The VM has at least 2048 GiB of provisioned storage. Verify usable storage with the native precheck.'
        }
    }
}
function Test-VcfFleet91NetworksXlStorage {

    <#
        .SYNOPSIS
        Detects underprovisioned 9.1 Operations for Networks XL Platform appliances.
        .DESCRIPTION
        Uses Fleet Lifecycle topology to scope the disk capacity check described in Broadcom KB 454602.
        .PARAMETER Connection
        Authenticated management VSP session.
        .PARAMETER Instance
        Registered SDDC Lifecycle instances.
        .PARAMETER SddcManager
        Saved SDDC Manager identities and session credentials.
        .OUTPUTS
        [PSCustomObject[]] Appliance storage findings.
        .EXAMPLE
        Test-VcfFleet91NetworksXlStorage -Connection $connection -Instance $registrations -SddcManager $managers
        .NOTES
        Run the native appliance precheck to verify usable guest storage.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$Instance,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$SddcManager = @()
    )

    $components = @(Get-VcfUpgradePrecheckFleet91RegisteredComponent -Connection $Connection | Where-Object componentType -eq 'OPS_NETWORKS')
    $rows = [Collections.Generic.List[Object]]::new()
    $candidates = [Collections.Generic.List[Object]]::new()
    foreach ($component in $components) {
        $platforms = @($component.nodes | Where-Object { $_.nodeType -ne 'COLLECTOR' })
        if ($platforms.Count -eq 0) {
            $rows.Add([PSCustomObject]@{ Platform = [String]$component.fqdn; vCenter = ''; 'Provisioned GiB' = $null; Status = 'Warning'; Finding = 'Fleet Lifecycle did not report any Platform nodes.' })
        }
        foreach ($node in $platforms) {
            $identity = ([String]$node.ipAddress).TrimEnd('.')
            if (-not $identity) { $identity = ([String]$node.fqdn).TrimEnd('.') }
            $version = [String]$node.version
            if (-not $version) { $version = [String]$component.version }
            if ($node.nodeType -eq 'PLATFORM' -and $version -match '^\d+\.\d+' -and $version -notmatch '^9\.1(?!\d)') { continue }
            if ($node.nodeType -eq 'PLATFORM' -and $node.size -in @('small', 'medium', 'large', 'double_extra_large')) { continue }
            $row = [PSCustomObject]@{ Platform = $identity; vCenter = ''; 'Provisioned GiB' = $null; Status = 'Warning'; Finding = 'Verify the Platform role, size, or installed version in Fleet Lifecycle.' }
            $rows.Add($row)
            if ($node.nodeType -ne 'PLATFORM' -or $version -notmatch '^9\.1(?:\.|$)' -or $node.size -ne 'extra_large') { continue }
            $row.Finding = 'Fleet Lifecycle did not provide a Platform IP address or FQDN.'
            if (-not $identity) { continue }
            $registrationId = [String]$node.sddcLcmId
            if (-not $registrationId) { $registrationId = [String]$component.sddcLcmId }
            $candidates.Add([PSCustomObject]@{ RegistrationId = $registrationId; Identity = $identity; VmId = ''; Row = $row })
        }
    }
    foreach ($group in @($candidates | Group-Object RegistrationId)) {
        $registrations = @($Instance | Where-Object { $_.id -and $_.id -eq $group.Name })
        $owner = ([String]$registrations.sddcGroupFqdn).TrimEnd('.')
        $vcenter = ([String]$registrations.vcenter.fqdn).TrimEnd('.')
        $managers = @($SddcManager | Where-Object { $owner -and ([String]$_.Fqdn).TrimEnd('.') -eq $owner })
        foreach ($item in $group.Group) {
            $item.Row.vCenter = $vcenter
            $item.Row.Finding = 'Could not identify the owning SDDC Manager and management vCenter.'
        }
        if ($registrations.Count -ne 1 -or -not $vcenter -or $managers.Count -ne 1) { continue }
        foreach ($item in $group.Group) { $item.Row.Finding = 'Could not uniquely match the Platform identity to a VM on this vCenter.' }
        Get-VcfUpgradePrecheckFleet91NetworksStorageEvidence -Manager $managers[0] -VCenter $vcenter -Candidate $group.Group -AllowInsecureTls:$Connection.AllowInsecureTls
    }
    if ($rows.Count -eq 0) {
        $rows.Add([PSCustomObject]@{ Platform = ''; vCenter = ''; 'Provisioned GiB' = $null; Status = 'Skipped'; Finding = 'Fleet inventory contains no VCF Operations for Networks 9.1 XL Platform nodes.' })
    }
    return $rows.ToArray()
}
#endregion VCF 9.1 Operations for Networks appliance storage
