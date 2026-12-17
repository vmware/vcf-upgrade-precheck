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
#region vCenter datastore transfer advisory
function Get-VcfUpgradePrecheckVcenterNvramExposure {

    <#
        .SYNOPSIS
        Reads NVRAM file size evidence from the connected vCenter.
        .DESCRIPTION
        Streams bounded pages of VM file layout metadata and retains large NVRAM findings
        from completed pages if a continuation fails.
        .PARAMETER Server
        Connected vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] VM coverage counts and rows for NVRAM files above 256 KiB.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterNvramExposure -Server 'vcsa.example.com'
        .NOTES
        File layout is vCenter inventory evidence and may lag datastore changes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$Server
    )

    $limitBytes = 256KB
    $vmCount = 0
    $incompleteVmCount = 0
    $findings = [Collections.Generic.List[Object]]::new()
    $coverage = @{}
    try {
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -ForDatastoreTransfer -Coverage $coverage | ForEach-Object {
            $vmCount++
            $vm = $_
            $files = $vm.Files
            $incomplete = $files -isnot [Collections.IList] -or $files.Count -eq 0 -or !$vm.Name -or $vm.MissingPaths.Count -gt 0
            if ($files -isnot [Collections.IList]) { $files = @() }
            foreach ($file in $files) {
                if (!$file.Type) { $incomplete = $true; continue }
                if ($file.Type -ne 'nvram') { continue }
                if (($file.Size -isnot [Int64] -and $file.Size -isnot [Int]) -or $file.Size -le 0 -or !$file.Name) {
                    $incomplete = $true
                    continue
                }
                if ($file.Size -gt $limitBytes) {
                    $findings.Add([PSCustomObject]@{ VM = [String]$vm.Name; DatastoreFile = [String]$file.Name; SizeBytes = $file.Size; Status = 'Warning' })
                }
            }
            if ($incomplete) { $incompleteVmCount++ }
        }
    } catch {
        if ($vmCount -eq 0) { throw }
        $coverage.PageError = $_.Exception.Message
    }
    return [PSCustomObject]@{ VmCount = $vmCount; IncompleteVmCount = $incompleteVmCount; IsPartial = [Bool]$coverage.PageError; Rows = $findings.ToArray() }
}
function Test-VcfVcenterDatastoreTransferAdvisory {

    <#
        .SYNOPSIS
        Warns about datastore transfer exposure on vCenter 9.1.2.0 build 25946533.
        .DESCRIPTION
        Applies to the selected or installed affected build. Reports large NVRAM files
        from vCenter VM inventory for backup owners to verify.
        .PARAMETER Context
        Active scan context and vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination release, when available.
        .OUTPUTS
        [PSObject[]] One advisory result per vCenter.
        .EXAMPLE
        Test-VcfVcenterDatastoreTransferAdvisory -Context $context -VcfDestinationRelease '9.1.2'
        .NOTES
        VM file metadata cannot identify which backup products use the datastore HTTP endpoint.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $targetApplicability = Get-VcfUpgradePrecheckVcenter912GaTargetApplicability -VcfDestinationRelease $VcfDestinationRelease
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_datastore_transfer_advisory' -Area 'vCenter' -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $scope = 'Selected vCenter target'
        if ($targetApplicability -ne 'Affected') {
            $version = @()
            try {
                $version = @(Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $VCenterFqdn -Request {
                    Invoke-GetSystemVersion -Server $VCenterFqdn -ErrorAction Stop
                })
            } catch {
                Write-LogMessage -Type DEBUG -Message 'Could not read the installed vCenter build for the datastore transfer advisory.'
            }
            if ($version.Count -ne 1 -or [String]$version[0].Build -notmatch '^\d{7,}$') {
                return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify the installed vCenter build for the datastore transfer advisory.' }
            }
            if ([String]$version[0].Build -ne '25946533') {
                if ($targetApplicability -eq 'Unknown') {
                    return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not resolve the selected vCenter target for the datastore transfer advisory.' }
                }
                return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'This advisory applies to vCenter build 25946533.'; SkipReasonTag = 'Affected vCenter build not in scope' }
            }
            $scope = 'Installed vCenter'
        }

        $detail = "$scope build 25946533 can fail datastore HTTP transfers. Verify backups and datastore uploads that use the /folder endpoint."
        try {
            $evidence = Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $VCenterFqdn -Request {
                Get-VcfUpgradePrecheckVcenterNvramExposure -Server $VCenterFqdn
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message 'Could not read vCenter VM file layout for the datastore transfer advisory.'
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "$detail VM NVRAM size evidence is unavailable." }
        }
        $coverage = "Found $($evidence.Rows.Count) NVRAM file(s) above 256 KiB across $($evidence.VmCount) inventoried VM(s)."
        if ($evidence.IsPartial) { $coverage = "VM inventory is partial. $coverage" }
        if ($evidence.IncompleteVmCount -gt 0) {
            $coverage = "$coverage File layout evidence was incomplete for $($evidence.IncompleteVmCount) VM(s)."
        }
        return [PSCustomObject]@{ Status = 'Warning'; Detail = "$detail $coverage"; Rows = $evidence.Rows }
    }
}
#endregion
