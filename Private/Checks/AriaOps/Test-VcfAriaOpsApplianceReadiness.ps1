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
#region Aria Operations appliance readiness
function Get-VcfUpgradePrecheckOperationsPackageRequirement {
    <#
        .SYNOPSIS
        Reads the full-package capacity requirement from an Operations manifest.
        .PARAMETER PackageManifest
        Parsed manifest for the selected Operations installer.
        .OUTPUTS
        [Int64] Total required bytes.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPackageRequirement -PackageManifest $manifest
    #>

    [CmdletBinding()]
    [OutputType([Int64])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$PackageManifest
    )

    $totalMiB = 0L
    foreach ($key in @('storage_db_disk_space_required', 'storage_log_disk_space_required', 'storage_core_disk_space_required', 'binaries_disk_space_required')) {
        $value = 0
        if (-not [Int]::TryParse([String]$PackageManifest.$key, [Ref]$value) -or $value -le 0) {
            throw [IO.InvalidDataException]::new("Missing or invalid package manifest property: $key.")
        }
        $totalMiB += $value
    }
    return $totalMiB * 1MB
}
function Test-VcfUpgradePrecheckAriaOpsApplianceNode {
    <#
        .SYNOPSIS
        Reads database filesystem capacity and validates local upgrade prerequisites through VMware Tools.
        .DESCRIPTION
        Sends the probe as a single command because guest operations joins script lines with semicolons.
        .PARAMETER Credential
        Guest OS credential.
        .PARAMETER PackageBaseline
        Lower capacity bound in bytes for the inspected target release families.
        .PARAMETER PackageRequirement
        Selected installer requirement in bytes. Zero indicates that the manifest was unavailable.
        .PARAMETER VCenterFqdn
        vCenter managing the appliance.
        .PARAMETER VmName
        Configured appliance VM name.
        .OUTPUTS
        [PSCustomObject] Appliance health and package capacity evidence.
        .EXAMPLE
        Test-VcfUpgradePrecheckAriaOpsApplianceNode -Credential $guest -PackageRequirement 8GB -VCenterFqdn 'vc.example.com' -VmName 'ops01'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$PackageBaseline = 0,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int64]::MaxValue)] [Int64]$PackageRequirement,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $command = @'
set -euo pipefail
export LC_ALL=C
if [ -f /storage/db/vmware-vrops-cprc/configuration/cprc.configuration ]; then
  proxy_service_state() {
    if systemctl is-active --quiet "$1"; then printf active; else printf inactive; fi
  }
  printf 'OPS_PROXY %s %s %s\n' "$(proxy_service_state haproxy)" "$(proxy_service_state httpd-north)" "$(proxy_service_state httpd-south)"
  exit 0
fi
free=$(df -B1 --output=avail /storage/db | tail -n 1 | tr -d ' ')
tmp=$(find /tmp -mindepth 1 -maxdepth 1 -printf . | wc -c | tr -d ' ')
bootstrap=absent
if [ -f /storage/db/vcops/recovery.conf.bootstrap ]; then bootstrap=present; fi
httpd=unhealthy
if /usr/sbin/httpd -t >/dev/null 2>&1 && /sbin/service httpd status >/dev/null 2>&1; then httpd=healthy; fi
pg_probe() {
  if [ ! -x /opt/vmware/vpostgres/current/bin/pg_isready ]; then
    printf unknown
  elif /opt/vmware/vpostgres/current/bin/pg_isready -q -t 2 -p "$1"; then
    printf accepting
  else
    status=$?
    case "$status" in
      1|2) printf unavailable ;;
      *) printf unknown ;;
    esac
  fi
}
data_db=unknown
if [ "$(systemctl show -p LoadState --value vpostgres.service 2>/dev/null || true)" = loaded ]; then
  data_db=$(pg_probe 5432)
fi
repl_db=unknown
properties=/usr/lib/vmware-vcops/user/conf/persistence/persistence.properties
if [ -r "$properties" ]; then
  role=$(awk -F= '$1 ~ /^[[:space:]]*repl[.]db[.]role[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); r=$2 } END { print r }' "$properties")
  case "$role" in
    MASTER|REPLICA) repl_db=$(pg_probe 5433) ;;
    CLIENT) repl_db=client ;;
  esac
fi
printf 'OPS_READY %s %s %s %s %s %s\n' "$free" "$tmp" "$bootstrap" "$httpd" "$data_db" "$repl_db"
'@
    $encodedScript = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($command.Replace("`r`n", "`n")))
    $scriptText = "set -o pipefail; printf '%s' '$encodedScript' | base64 -d | bash"
    $result = Invoke-VcfApplianceCommand -Credential $Credential -ScriptText $scriptText -Server $VCenterFqdn -VmName $VmName
    return ConvertTo-VcfUpgradePrecheckAriaOpsApplianceReadinessRow -Output ($result.ScriptOutput -join "`n") `
        -PackageBaseline $PackageBaseline -PackageRequirement $PackageRequirement -Success:$result.Success -VmName $VmName
}
function ConvertTo-VcfUpgradePrecheckAriaOpsApplianceReadinessRow {
    <#
        .SYNOPSIS
        Evaluates readiness evidence from the appliance guest.
        .PARAMETER Output
        Tagged evidence from the guest command.
        .PARAMETER PackageBaseline
        Lower capacity bound for the reviewed target release families.
        .PARAMETER PackageRequirement
        Required bytes from the selected package manifest, when available.
        .PARAMETER Success
        Indicates that the guest command ran successfully.
        .PARAMETER VmName
        Appliance VM name.
        .OUTPUTS
        [PSCustomObject] Appliance readiness result.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAriaOpsApplianceReadinessRow -Output $evidence -PackageBaseline 7GB -PackageRequirement 0 -Success -VmName 'ops01'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output,
        [Parameter(Mandatory = $true)] [Int64]$PackageBaseline,
        [Parameter(Mandatory = $true)] [Int64]$PackageRequirement,
        [Parameter(Mandatory = $false)] [Switch]$Success,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $proxy = [Regex]::Match($output, '(?m)^OPS_PROXY (active|inactive) (active|inactive) (active|inactive)\r?$')
    if ($Success -and $proxy.Success) {
        $status = 'Pass'
        $issues = ''
        if ('inactive' -in @($proxy.Groups[1].Value, $proxy.Groups[2].Value, $proxy.Groups[3].Value)) {
            $status = 'Warning'
            $issues = 'Restore the inactive Cloud Proxy services. Proxy upgrade or Fleet registration can stall when the proxy cannot communicate.'
        }
        return [PSCustomObject]@{
            HostName = $VmName; 'HAProxy' = $proxy.Groups[1].Value; 'HTTPD north' = $proxy.Groups[2].Value
            'HTTPD south' = $proxy.Groups[3].Value; Status = $status; FailureReasons = $issues
        }
    }
    $match = [Regex]::Match($output, '(?m)^OPS_READY (\d+) (\d+) (present|absent) (healthy|unhealthy) (accepting|unavailable|unknown) (accepting|unavailable|unknown|client)\r?$')
    if (-not $Success -or -not $match.Success) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; FailureReasons = 'Check VMware Tools and guest access. The command returned no usable appliance health evidence.' }
    }

    $available = [Int64]$match.Groups[1].Value
    $tmpCount = [Int64]$match.Groups[2].Value
    $bootstrap = $match.Groups[3].Value
    $httpd = $match.Groups[4].Value
    $status = 'Pass'
    $issues = [System.Collections.Generic.List[String]]::new()
    if ($httpd -eq 'unhealthy') {
        $status = 'Warning'
        $issues.Add('Check HTTPD configuration and service status. An HTTPD fault can prevent the upgrade from completing.')
    }
    $dataDb = $match.Groups[5].Value
    $replicationDb = $match.Groups[6].Value
    if ('unavailable' -in @($dataDb, $replicationDb)) {
        $status = 'Warning'
        $issues.Add('An expected PostgreSQL service did not accept connections. If the node should be online, restore database health before upgrading.')
    } elseif ('unknown' -in @($dataDb, $replicationDb)) {
        $status = 'Warning'
        $issues.Add('Could not verify all expected PostgreSQL services. Check the database role and service status on the node.')
    }
    if ($PackageRequirement -gt 0 -and $available -le $PackageRequirement) {
        $status = 'Fail'
        $issues.Add('/storage/db needs more free space for the selected upgrade package. Reclaim space or add a supported data disk before upgrading.')
    } elseif ($PackageRequirement -eq 0 -and $PackageBaseline -gt 0 -and $available -le $PackageBaseline) {
        $status = 'Fail'
        $issues.Add("/storage/db needs more than $($PackageBaseline / 1GB) GiB of free space. Check the installer manifest for the exact requirement, then reclaim space or add a supported data disk.")
    } elseif ($PackageRequirement -eq 0) {
        $status = 'Warning'
        if ($PackageBaseline -gt 0) {
            $issues.Add("/storage/db has more than $($PackageBaseline / 1GB) GiB free. Check the installer manifest to confirm this is enough for the selected upgrade package.")
        } else {
            $issues.Add('Check the installer manifest to confirm how much free space the selected upgrade package needs on /storage/db.')
        }
    }
    if ($tmpCount -gt 30000) {
        $status = 'Fail'
        $issues.Add('/tmp contains more than 30,000 immediate entries. Identify what created them and remove confirmed stale entries before upgrading.')
    }
    if ($bootstrap -eq 'present') {
        $status = 'Fail'
        $issues.Add('The database recovery bootstrap file is present. Resolve the replication state before upgrading.')
    }
    $databaseLabels = @{
        accepting = 'Accepting connections'
        unavailable = 'Unavailable'
        unknown = 'Unverified'
        client = 'Replication service not expected'
    }
    return [PSCustomObject]@{
        HostName = $VmName; 'DB free bytes' = $available
        'Package requirement bytes' = $(if ($PackageRequirement) { $PackageRequirement } else { 'Unverified' })
        '/tmp entries' = $tmpCount; 'Recovery bootstrap' = $bootstrap; HTTPD = $httpd
        'PostgreSQL data' = $databaseLabels[$dataDb]; 'PostgreSQL replication' = $databaseLabels[$replicationDb]
        Status = $status; FailureReasons = $issues -join ' '
    }
}
function Test-VcfAriaOpsApplianceReadiness {
    <#
        .SYNOPSIS
        Verifies Aria Operations guest prerequisites before an upgrade.
        .PARAMETER Context
        The current scan context.
        .PARAMETER DisplayName
        Optional result name.
        .PARAMETER PackageManifest
        Optional parsed installer manifest for exact capacity validation.
        .PARAMETER VcfDestinationRelease
        Selected target release.
        .OUTPUTS
        [Object[]] One result per Aria Operations appliance cluster.
        .EXAMPLE
        Test-VcfAriaOpsApplianceReadiness -Context $context -PackageManifest $manifest
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [PSObject]$PackageManifest,
        [Parameter(Mandatory = $false)] [String]$VcfDestinationRelease = 'latest'
    )

    $component = 'Aria Operations'
    $checkId = 'aria_ops_appliance_readiness'
    $startedAt = Get-Date
    $targets = @(Get-VcfUpgradePrecheckAriaOpsReadinessTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Component $component -DisplayName $DisplayName `
            -Status Skipped -SkipReasonTag 'Aria Operations not deployed' -Detail 'Aria Operations is not deployed.'
    }

    $requirement = 0L
    if ($PSBoundParameters.ContainsKey('PackageManifest')) {
        try { $requirement = Get-VcfUpgradePrecheckOperationsPackageRequirement -PackageManifest $PackageManifest } catch {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Component $component -DisplayName $DisplayName `
                -Status Fail -Exception 'The supplied Operations package manifest does not provide valid capacity requirements.'
        }
    }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family 'latest'
    }
    $baseline = 0L
    if ($destination -match '^9\.[01]\.') { $baseline = 7GB }
    $severity = @{ Fail = 4; Warning = 2; Pass = 1 }
    foreach ($target in $targets) {
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'Operations upgrade prerequisites' `
            -CheckId $checkId -Component $component -Context $Context -DisplayName $DisplayName `
            -Endpoints @($Context.AriaOpsEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $rows = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context -Credential $prepared.Credential `
            -Endpoint $prepared.Endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaOpsApplianceNode' `
            -NodeNames @($prepared.NodeNames) -NodeParameters @{ PackageBaseline = $baseline; PackageRequirement = $requirement })
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component -DisplayName $DisplayName `
            -DetailPrefix "Checked guest prerequisites for $VcfDestinationRelease on" -HostDetails $rows -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $rows.Count -SeverityByStatus $severity -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }
}
#endregion
