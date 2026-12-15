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
#region Host evidence recovery
function New-VcfUpgradePrecheckHostCheckpointScope {
    <#
        .SYNOPSIS
        Creates a private evidence scope for resumable hardware assessments.
        .DESCRIPTION
        Restricts recovery to known data-only commands in a supervised run. Manager, vCenter,
        check, command and destination versions partition evidence within that run.
        .PARAMETER CommandName
        Known per-host hardware assessment command.
        .PARAMETER CommandParameters
        Assessment parameters containing the target version; credentials are never serialized.
        .PARAMETER Context
        Scan context identifying the manager.
        .PARAMETER VCenterFqdn
        Owning vCenter identity.
        .OUTPUTS
        [String] Private scope directory, or an empty string when recovery is disabled.
        .EXAMPLE
        $directory = New-VcfUpgradePrecheckHostCheckpointScope -Context $context -VCenterFqdn vc.example.com -CommandName Get-VcfUpgradePrecheckVsanHclHostDetail -CommandParameters @{EsxVersion='9.1'}
        .NOTES
        The supervisor supplies a unique root per run; only complete atomic records are reused.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [String]$CommandName,
        [Parameter(Mandatory)] [Hashtable]$CommandParameters,
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$VCenterFqdn
    )

    if (-not $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -or -not $env:VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT -or $CommandName -cnotin @('Get-VcfUpgradePrecheckEsxHostCpuCompatibility','Get-VcfUpgradePrecheckEsxIoDeviceHostDetail','Get-VcfUpgradePrecheckVsanHclHostDetail')) { return '' }
    $identity = @($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN, $Context.SddcManagerFqdn, $VCenterFqdn.ToLowerInvariant(), $Script:VcfUpgradePrecheckCurrentCheckId, $CommandName, $CommandParameters.EsxDestinationVersion, $CommandParameters.EsxVersion) | ConvertTo-Json -Compress
    $scope = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
    $root = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $env:VCF_UPGRADE_PRECHECK_HOST_CHECKPOINT_ROOT -Force
    return (New-VcfUpgradePrecheckOwnerOnlyDirectory -Path (Join-Path -Path $root.FullName -ChildPath $scope) -Force).FullName
}
function Assert-VcfUpgradePrecheckHostEvidence {
    <#
        .SYNOPSIS
        Rejects incomplete host assessment records before reuse.
        .DESCRIPTION
        Requires the report fields returned by each supported hardware command, including
        empty device collections. A hostname alone never establishes a completed assessment.
        .PARAMETER CommandName
        Supported data-only assessment command.
        .PARAMETER Evidence
        Single completed host result.
        .EXAMPLE
        Assert-VcfUpgradePrecheckHostEvidence -CommandName Get-VcfUpgradePrecheckEsxIoDeviceHostDetail -Evidence $detail
        .NOTES
        Findings and handled collection errors remain valid completed outcomes.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory)] [String]$CommandName,
        [Parameter(Mandatory)] [PSObject]$Evidence
    )

    $required = @('HostName')
    switch -CaseSensitive ($CommandName) {
        'Get-VcfUpgradePrecheckEsxHostCpuCompatibility' { $required += @('CpuCompatibility') }
        'Get-VcfUpgradePrecheckEsxIoDeviceHostDetail' { $required += @('Status', 'Devices', 'DeviceCount') }
        'Get-VcfUpgradePrecheckVsanHclHostDetail' { $required += @('Components', 'NotListedComponents', 'NotVerifiableOfflineComponents', 'FirmwareNotCertifiedComponents', 'VsanModeNotCertifiedComponents', 'IncompatibleWithTargetReleaseComponents', 'NoCommonFirmwareComponents') }
        default { throw [IO.InvalidDataException]::new('Host recovery command is not supported.') }
    }
    foreach ($property in $required) {
        if (-not $Evidence.PSObject.Properties[$property]) { throw [IO.InvalidDataException]::new("Host recovery evidence is missing $property.") }
    }
}
function Invoke-VcfUpgradePrecheckHostCommand {
    <#
        .SYNOPSIS
        Reuses or atomically commits a completed plain hardware host assessment.
        .DESCRIPTION
        Host ID, name and installed release identify evidence within the invocation scope.
        Empty or malformed records stop recovery rather than establishing a false all-clear.
        .PARAMETER CommandName
        Module command to invoke when complete evidence is unavailable.
        .PARAMETER Directory
        Private scope directory, or empty to preserve ordinary command execution.
        .PARAMETER Item
        Host inventory object supplied to the command.
        .PARAMETER Parameters
        Complete command parameter splat, including the work item.
        .OUTPUTS
        [Object[]] Original or recovered plain command output, including genuine findings and errors.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHostCommand -CommandName Get-VcfUpgradePrecheckEsxHostCpuCompatibility -Directory '' -Item $hostEntry -Parameters @{VMHost=$hostEntry;Context=$context}
        .NOTES
        Writes only after a command returns; thrown exceptions never create a completion record.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory)] [String]$CommandName,
        [Parameter()] [AllowEmptyString()] [String]$Directory = '',
        [Parameter(Mandatory)] [PSObject]$Item,
        [Parameter(Mandatory)] [Hashtable]$Parameters
    )

    if (-not $Directory) { return & $CommandName @Parameters }
    if ([String]::IsNullOrWhiteSpace($Item.Id)) { throw [IO.InvalidDataException]::new('Host recovery requires a stable host ID.') }
    $identity = @([String]$Item.Id, [String]$Item.Name, [String]$Item.Version, [String]$Item.Build) | ConvertTo-Json -Compress
    $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
    $path = Join-Path -Path $Directory -ChildPath "$key.json"
    if (Test-Path -LiteralPath $path) {
        $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 16MB) { throw [IO.InvalidDataException]::new('Host recovery evidence is linked or exceeds the record limit.') }
        $record = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 32 -ErrorAction Stop
        if ($record.Version -ne 1 -or $record.Identity -cne $identity -or @($record.Output).Count -ne 1 -or $record.Output[0].HostName -cne $Item.Name) { throw [IO.InvalidDataException]::new('Host recovery evidence is incomplete or mismatched.') }
        Assert-VcfUpgradePrecheckHostEvidence -CommandName $CommandName -Evidence $record.Output[0]
        return $record.Output
    }
    $output = @(& $CommandName @Parameters)
    if ($output.Count -ne 1 -or $output[0].HostName -cne $Item.Name) { throw [IO.InvalidDataException]::new('Host assessment did not return one identified evidence record.') }
    Assert-VcfUpgradePrecheckHostEvidence -CommandName $CommandName -Evidence $output[0]
    $json = @{Version=1;Identity=$identity;Output=$output} | ConvertTo-Json -Depth 32 -Compress -WarningAction Stop -ErrorAction Stop
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 16MB) { throw [IO.InvalidDataException]::new('Host assessment exceeds the recovery record limit.') }
    $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $path -Value $json -CommittedLength 0 -Reset
    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and $Parameters.Context) {
        $cacheKey = Get-VcfUpgradePrecheckHardwareCacheKey -Section Devices -VMHost $Item
        if ($cacheKey) { $null = $Parameters.Context.EsxHostHardwareDetailCache.TryRemove($cacheKey, [Ref]$null) }
    }
    return $output
}
#endregion
