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
#region SddcBundleRepositoryAccess
function Get-VcfUpgradePrecheckBundleRepositoryProbeScript {
    <#
        .SYNOPSIS
        Loads repository evidence collection, read-only unless temporary I/O is explicitly enabled.
        .DESCRIPTION
        Encodes the shipped Python probe to preserve backslashes through guest-script transport.
        Executes it in memory with bytecode writes disabled.
        Paths and service credentials are discovered in the guest, never interpolated into shell code.
        .PARAMETER PerformWriteProbe
        Explicitly enables a temporary create/read/delete probe as the LCM service identity.
        .EXAMPLE
        Get-VcfUpgradePrecheckBundleRepositoryProbeScript
        .NOTES
        Read-only by default; optional I/O creates a temporary file and verifies its removal.
        Requires Python 3 and procfs on the SDDC Manager appliance.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $false)] [Switch]$PerformWriteProbe)

    $path = Join-Path -Path $PSScriptRoot -ChildPath '../../../Tools/Probes/SddcBundleRepositoryProbe.py'
    $source = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
    $encodedSource = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($source))
    $probeArgs = "['SddcBundleRepositoryProbe.py']"
    if ($PerformWriteProbe) { $probeArgs = "['SddcBundleRepositoryProbe.py', '--write-probe']" }
    return "python3 -B - <<'VCF_REPOSITORY_PROBE'`nimport base64,sys`nsys.argv=$probeArgs`nexec(compile(base64.b64decode('$encodedSource'), 'SddcBundleRepositoryProbe.py', 'exec'))`nVCF_REPOSITORY_PROBE"
}
function ConvertTo-VcfUpgradePrecheckBundleRepositoryAssessment {
    <#
        .SYNOPSIS
        Evaluates read-only mount and LCM service-credential permission evidence.
        .DESCRIPTION
        Proven missing mounts, read-only filesystems, or denied permissions fail. Incomplete or
        inconsistent evidence reports Fail. A read/write mount with the required LCM account
        permissions reports Pass.
        .PARAMETER AllowWriteProbe
        Accepts explicitly requested write/read/delete evidence; otherwise write evidence is rejected.
        .PARAMETER Evidence
        JSON-decoded guest collector evidence for the current manager.
        .PARAMETER Fqdn
        Expected manager identity used to reject evidence from a different appliance.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckBundleRepositoryAssessment -Evidence $evidence -Fqdn 'sddc.example.com'
        .NOTES
        Does not repeat free-space or depot-account checks and does not trigger a native assessment.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowWriteProbe,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $observedUtc = [String]$Evidence.ObservedUtc
    if ($Evidence.ObservedUtc -is [DateTime] -or $Evidence.ObservedUtc -is [DateTimeOffset]) {
        $observedUtc = $Evidence.ObservedUtc.ToUniversalTime().ToString('o')
    }
    $row = [PSCustomObject]@{
        ConfiguredMount = [String]$Evidence.ConfiguredPath; ResolvedMount = [String]$Evidence.ResolvedPath
        FilesystemType = [String]$Evidence.FilesystemType; ServiceUser = [String]$Evidence.ServiceUser
        ServiceUid = $Evidence.ServiceUid; MountPresent = $Evidence.MountPresent; MountWritable = $Evidence.MountWritable
        ReadAllowed = $Evidence.ReadAllowed; WriteAllowed = $Evidence.WriteAllowed; SearchAllowed = $Evidence.SearchAllowed
        ObservedUtc = $observedUtc; WriteProbe = 'Not performed'; Status = 'Fail'
        CollectionErrorCode = [String]$Evidence.CollectionErrorCode
    }
    $detail = 'Repository evidence is incomplete or inconsistent. Verify LCM service identity, configuration, and guest collection.'
    if ($Evidence.CollectionErrorCode) {
        $reason = switch ([String]$Evidence.CollectionErrorCode) {
            'LCM_NOT_RUNNING' { 'The LCM service is not active or has no running main process. Check systemctl status lcm.service.' }
            'AMBIGUOUS_OR_MISSING_CONFIG' { 'The LCM configuration does not identify exactly one repository path. Check nfs.mount.dir in /opt/vmware/vcf/lcm/lcm-app/conf/application*.properties.' }
            'CONFIG_NEWER_THAN_LCM_PROCESS' { 'Repository configuration changed after LCM started. Confirm the running service loaded the intended configuration.' }
            'PROBE_UNAVAILABLE' { 'The collector could not read service evidence or complete its systemctl/permission query. Check lcm.service, procfs access, and appliance Python 3.' }
            'LCM_PROCESS_CHANGED_DURING_PROBE' { 'LCM restarted or changed credentials during collection. Rerun this check once the service is stable.' }
            default { 'The collector cannot verify the running LCM configuration or security context. Review the reported code and the LCM service configuration.' }
        }
        $detail = "Repository evidence collection failed [$($row.CollectionErrorCode)]: $reason"
    }
    $applianceName = [String]$Evidence.ApplianceName
    $validNames = @($Fqdn.TrimEnd('.'), ($Fqdn -split '\.')[0])
    if ($null -eq $Evidence -or $Evidence.SchemaVersion -ne 1 -or $applianceName.TrimEnd('.') -notin $validNames -or
        $Evidence.WriteProbePerformed -isnot [Bool] -or ($Evidence.WriteProbePerformed -and -not $AllowWriteProbe) -or $Evidence.CollectionErrorCode) {
        if ($null -eq $Evidence) { $detail = 'The repository collector returned no evidence.' }
        elseif ($Evidence.SchemaVersion -ne 1) { $detail = "Repository evidence schema '$($Evidence.SchemaVersion)' is unsupported; expected 1." }
        elseif ($applianceName.TrimEnd('.') -notin $validNames) { $detail = "Repository evidence is from '$applianceName'; expected '$Fqdn'. Verify the target appliance identity." }
        elseif ($Evidence.WriteProbePerformed -isnot [Bool] -or $Evidence.WriteProbePerformed) { $detail = 'The collector returned an invalid write-probe flag; this check requires read-only evidence.' }
        return [PSCustomObject]@{ Status = 'Fail'; Rows = @($row); Detail = $detail }
    }
    if (-not $row.ConfiguredMount.StartsWith('/') -or $row.ConfiguredMount -eq '/' -or
        [String]::IsNullOrWhiteSpace($row.ServiceUser) -or $null -eq $row.ServiceUid -or $row.ServiceUid -lt 0) {
        $detail = "Repository path or LCM account is invalid: path='$($row.ConfiguredMount)', account='$($row.ServiceUser)', UID='$($row.ServiceUid)'. Expected an absolute non-root path and a running service account."
        return [PSCustomObject]@{ Status = 'Fail'; Rows = @($row); Detail = $detail }
    }
    if ($Evidence.MountPresent -is [Bool] -and -not $Evidence.MountPresent) {
        $row.Status = 'Fail'; $detail = "Repository '$($row.ConfiguredMount)' (resolved to '$($row.ResolvedMount)') is not a distinct mounted filesystem. Restore its configured mount before rerunning this check."
    } elseif ($Evidence.MountPresent -is [Bool] -and $Evidence.MountPresent -and $Evidence.MountWritable -is [Bool] -and -not $Evidence.MountWritable) {
        $row.Status = 'Fail'; $detail = "Repository '$($row.ConfiguredMount)' uses a read-only $($row.FilesystemType) mount or filesystem superblock. Restore read/write mount access."
    } else {
        $flags = @('MountPresent', 'MountWritable', 'ReadAllowed', 'WriteAllowed', 'SearchAllowed')
        $missing = @($flags | Where-Object { $Evidence.$_ -isnot [Bool] })
        $detail = "Repository '$($row.ConfiguredMount)' has missing or invalid evidence: $($missing -join ', '). Rerun collection and verify LCM service access."
        if ($missing.Count -eq 0) {
            $row.Status = 'Pass'
            $detail = "Repository '$($row.ConfiguredMount)' is read/write ($($row.FilesystemType)); LCM '$($row.ServiceUser)' (UID $($row.ServiceUid)) has required permissions."
            if (-not $Evidence.ReadAllowed -or -not $Evidence.WriteAllowed -or -not $Evidence.SearchAllowed) {
                $denied = @('ReadAllowed', 'WriteAllowed', 'SearchAllowed' | Where-Object { -not $Evidence.$_ })
                $row.Status = 'Fail'; $detail = "LCM account '$($row.ServiceUser)' (UID $($row.ServiceUid)) cannot access repository '$($row.ConfiguredMount)': $($denied -join ', ') = false. Restore these permissions for the service account."
            }
        }
    }
    if ($AllowWriteProbe -and $Evidence.WriteProbePerformed -eq $true -and -not $Evidence.CollectionErrorCode) {
        $row.WriteProbe = 'Performed with explicit opt-in'
        if ($Evidence.WriteProbeSucceeded -isnot [Bool] -or $Evidence.WriteProbeCleanupVerified -isnot [Bool]) {
            $row.Status = 'Fail'
            $detail += ' Write/read/delete evidence is incomplete.'
        } elseif (-not $Evidence.WriteProbeSucceeded) {
            $row.Status = 'Fail'; $detail += ' The temporary repository create/write/read operation failed.'
        } elseif (-not $Evidence.WriteProbeCleanupVerified) {
            $row.Status = 'Fail'
            $detail += ' Removing the temporary probe file could not be verified.'
        } elseif ($row.Status -eq 'Pass') {
            $row.Status = 'Pass'; $detail = 'Repository prerequisites and an explicitly requested create/write/read/delete probe succeeded under the running LCM service identity.'
        }
    }
    return [PSCustomObject]@{ Status = $row.Status; Rows = @($row); Detail = $detail }
}
function Test-VcfSddcBundleRepositoryAccess {
    <#
        .SYNOPSIS
        Checks configured bundle repository mount and service-account access prerequisites.
        .DESCRIPTION
        Uses existing management-vCenter guest operations and the root credential gate to collect
        read-only evidence by default. PerformWriteProbe explicitly opts in to one temporary
        service-owned file that is read back and removed. Does not invoke the native assessment. Read-only
        prerequisites pass; proven faults fail and unavailable evidence reports Fail.
        .PARAMETER Context
        Current manager identity, management vCenter, and root credential flow.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER PerformWriteProbe
        Explicit opt-in to create, verify, and delete one temporary repository file as the LCM identity.
        .EXAMPLE
        Test-VcfSddcBundleRepositoryAccess -Context $context
        .NOTES
        VCF 5.x and VCF 9. Complements free-space, depot-account, and native pre-upgrade checks.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [Switch]$PerformWriteProbe
    )

    $startedAt = Get-Date
    $arguments = @{ CheckId = 'sddc_bundle_repository_access'; TargetComponent = [String]$Context.SddcManagerFqdn; StartedAt = $startedAt; DisplayName = $DisplayName }
    $stage = 'management vCenter connection'
    try {
        $vcenter = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
        $stage = 'SDDC Manager root credential retrieval'
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
        $scriptText = Get-VcfUpgradePrecheckBundleRepositoryProbeScript -PerformWriteProbe:$PerformWriteProbe
        $stage = 'repository guest collection'
        $command = Invoke-VcfApplianceCommand -VmName $vmName -Fqdn $Context.SddcManagerFqdn -Server $vcenter -Credential $credential -ScriptText $scriptText
        if (-not $command.Success) {
            $detail = "Repository collection on '$($Context.SddcManagerFqdn)' via '$vcenter' failed [$($command.ErrorCategory)] (exit code $($command.ExitCode)): $($command.ErrorMessage)"
            return New-VcfUpgradePrecheckResult @arguments -Status Fail -Detail $detail -CompletedAt (Get-Date)
        }
        $stage = 'repository evidence JSON parsing'
        $evidence = $command.ScriptOutput | ConvertFrom-Json -ErrorAction Stop
        if (@($evidence).Count -ne 1) { throw [System.InvalidOperationException]::new('Expected one repository evidence object.') }
        $stage = 'repository evidence assessment'
        $assessment = ConvertTo-VcfUpgradePrecheckBundleRepositoryAssessment -Evidence $evidence -Fqdn $Context.SddcManagerFqdn -AllowWriteProbe:$PerformWriteProbe
        return New-VcfUpgradePrecheckResult @arguments -Status $assessment.Status -Rows $assessment.Rows -Detail $assessment.Detail -CompletedAt (Get-Date)
    } catch {
        $detail = "Repository check on '$($Context.SddcManagerFqdn)' failed during ${stage}: $($_.Exception.Message)"
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Detail $detail -CompletedAt (Get-Date)
    }
}
#endregion
