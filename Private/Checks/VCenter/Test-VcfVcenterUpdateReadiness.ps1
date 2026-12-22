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
#region vCenter update and migration readiness
function Get-VcfUpgradePrecheckVcenterMigrationStatus {
    <#
        .SYNOPSIS
        Reads the current migration upgrade status for the selected vCenter.
        .DESCRIPTION
        Uses the lifecycle endpoint on 8.0 Update 3 and the Automation API on 9.x.
        .PARAMETER Context
        Active scan context and TLS policy.
        .PARAMETER Server
        Connected owning vCenter.
        .PARAMETER SourceVersion
        Current vCenter version observation.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterMigrationStatus -Context $context -Server 'vc.example.com' -SourceVersion '8.0.3'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$SourceVersion
    )

    if ($SourceVersion -match '^9\.\d+\.\d+(?:[.\-]|$)') {
        return Invoke-VcenterLcmDeploymentMigrationUpgradeStatusGet -Server $Server -ErrorAction Stop
    }
    if ($SourceVersion -notmatch '^8\.0\.3(?:[.\-]|$)') {
        throw [NotSupportedException]::new('Could not identify an applicable vCenter migration status endpoint.')
    }

    $credential = $null
    if ($Server -ieq $Context.ManagementVCenterFqdn) { $credential = $Context.VCenterRootCredential }
    if ($null -eq $credential) {
        $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Server
    }

    $endpoint = [UriBuilder]::new('https', $Server, 443, '/lcm/rest/vcenter/lcm/deployment/migration-upgrade/status').Uri
    $result = Invoke-RestMethod -Uri $endpoint -Method Get -Credential $credential -Authentication Basic -MaximumRedirection 0 `
        -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
    if ($null -ne $result.PSObject.Properties['value']) { $result = $result.value }
    return [PSCustomObject]@{ Status = $result.status; CurrentState = $result.current_state; DesiredState = $result.desired_state }
}
function Get-VcfUpgradePrecheckVcenterUpdateStateRow {
    <#
        .SYNOPSIS
        Classifies the appliance update or migration observation.
        .PARAMETER Evidence
        One update status response.
        .PARAMETER Operation
        Appliance patching or migration upgrade.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $status -Operation Migration
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateSet('Appliance', 'Migration')] [String]$Operation
    )

    $row = [PSCustomObject]@{ Operation = 'Appliance update'; State = 'Unknown'; Status = 'Fail'; Detail = 'Could not verify the appliance update state. Review update status in the vCenter appliance management interface.' }
    if ($Operation -eq 'Appliance') {
        $state = [String]$Evidence.State
        if ($state -ceq 'UP_TO_DATE') {
            $row.State = $state
            $row.Status = 'Pass'
            $row.Detail = 'The appliance reports no update in progress.'
        } elseif ($state -cin @('STAGE_IN_PROGRESS', 'INSTALL_IN_PROGRESS', 'ROLLBACK_IN_PROGRESS', 'INSTALL_FAILED', 'UPDATES_PENDING', 'ROLLBACK_FAILED', 'ROLLBACK_SUCCEEDED')) {
            $row.State = $state
            $row.Detail = 'The appliance update is active or has an unresolved update state. Finish or resolve the existing operation before starting a migration upgrade.'
        }
        return $row
    }

    $row.Operation = 'Reduced Downtime Upgrade'
    $row.Detail = 'Could not verify the migration status. Check lifecycle permissions for the connected account and review the existing upgrade in vCenter.'
    $state = [String]$Evidence.Status
    $phase = [String]$Evidence.CurrentState
    $knownPhases = @('', 'CANCELED', 'CANCELING', 'INITIALIZED', 'INITIALIZING', 'PREPARED', 'PREPARING', 'STAGED', 'STAGING', 'SWITCHOVER', 'UPGRADED')
    if ($state -cnotin @('PENDING', 'RUNNING', 'BLOCKED', 'SUCCEEDED', 'FAILED', 'CANCELED') -or $phase -cnotin $knownPhases) { return $row }

    $row.State = $state
    if ($state -cin @('RUNNING', 'BLOCKED') -or
        ($state -ceq 'FAILED' -and $Evidence.DesiredState -ceq 'CANCELED') -or
        ($state -cin @('PENDING', 'SUCCEEDED') -and $phase -cnotin @('', 'CANCELED', 'UPGRADED'))) {
        $row.Detail = 'An existing migration can block the next upgrade. Review its status and resolve the current operation before retrying.'
    } elseif ($state -ceq 'FAILED') {
        $row.Status = 'Warning'
        $row.Detail = 'The previous migration failed. Review its failure before retrying.'
    } else {
        $row.Status = 'Pass'
        $row.Detail = 'vCenter reports no active migration upgrade.'
    }
    return $row
}
function Get-VcfUpgradePrecheckVcenterPatcherVersionFinding {
    <#
        .SYNOPSIS
        Compares the source vCenter lifecycle component with the selected migration destination.
        .PARAMETER Context
        Current connection and TLS policy.
        .PARAMETER Server
        Owning vCenter.
        .PARAMETER Target
        Resolved target vCenter release.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPatcherVersionFinding -Context $context -Server 'vc.example.com' -Target '9.1.0.0100'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Target
    )

    $row = [PSCustomObject]@{ Operation = 'Migration lifecycle component'; State = 'Not verified'; Status = 'Warning'; Detail = 'Confirm the installed vCenter lifecycle component version and exact target build before retrying Reduced Downtime Upgrade.' }
    try {
        $credential = $null
        if ($Server -ieq $Context.ManagementVCenterFqdn) { $credential = $Context.VCenterRootCredential }
        if ($null -eq $credential) {
            $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Server
        }
        $endpoint = [UriBuilder]::new('https', $Server, 443, '/lcm/rest/vcenter/lcm/patcher/version').Uri
        $reply = Invoke-RestMethod -Uri $endpoint -Method Get -Credential $credential -Authentication Basic -MaximumRedirection 0 `
            -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        $installed = $null
        $targetVersion = $null
        if (-not [Version]::TryParse([String]$reply.version, [Ref]$installed) -or
            -not [Version]::TryParse($Target, [Ref]$targetVersion)) { return $row }

        $row.State = $installed.ToString()
        if ([String]$reply.build_number -match '^[0-9]+$') { $row.State += " (build $($reply.build_number))" }
        if ($installed -lt [Version]'9.1') {
            $row.Status = 'Pass'
            $row.Detail = 'The installed lifecycle component is below 9.1.'
        } elseif ($installed -ne $targetVersion) {
            $row.Detail = "The lifecycle component is already on $installed and the resolved target is $Target. Verify the exact bundle version before retrying Reduced Downtime Upgrade."
        } else {
            $row.Detail = "The lifecycle component reports release $installed. Confirm its build matches the selected upgrade bundle."
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Could not read the installed vCenter lifecycle component version.'
    }
    return $row
}
function Test-VcfVcenterUpdateReadiness {
    <#
        .SYNOPSIS
        Checks for vCenter operations that can conflict with an upgrade.
        .PARAMETER Context
        Active scan context and vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination release.
        .EXAMPLE
        Test-VcfVcenterUpdateReadiness -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $target = ''
    if ($Context.Mode -in 'VCF5', 'VCF9' -and ($VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^9\.1(?:\.|$)')) {
        $target = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $VcfDestinationRelease
    }
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_update_readiness' -Area 'vCenter' -DisplayName $DisplayName -Body {
        Param($Context, $VCenterFqdn)
        $update = @()
        try { $update = @(Invoke-GetUpdate -Server $VCenterFqdn -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter appliance update state.' }

        $version = @()
        try { $version = @(Invoke-GetSystemVersion -Server $VCenterFqdn -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter source version for migration status.' }

        $migration = @()
        if ($version.Count -eq 1) {
            try {
                $migration = @(Get-VcfUpgradePrecheckVcenterMigrationStatus -Context $Context -Server $VCenterFqdn -SourceVersion ([String]$version[0].Version))
            } catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter migration upgrade state.' }
        }

        $rows = @(
            Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $(if ($update.Count -eq 1) { $update[0] }) -Operation Appliance
            Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $(if ($migration.Count -eq 1) { $migration[0] }) -Operation Migration
            if ($target -match '^9\.1(?:\.|$)' -and $version.Count -eq 1 -and $version[0].Version -match '^(8\.0\.3|9\.0\.\d+)(?:[.-]|$)') {
                Get-VcfUpgradePrecheckVcenterPatcherVersionFinding -Context $Context -Server $VCenterFqdn -Target $target
            }
        )
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        elseif ('Warning' -in $rows.Status) { $status = 'Warning' }
        return [PSCustomObject]@{ Status = $status; Detail = 'Review the appliance update and migration status before starting another upgrade.'; Rows = $rows }
    }
}
function Test-VcfVcenterPatchTimeZone {
    <#
        .SYNOPSIS
        Checks the vCenter appliance time zone for the 9.1.1.0 precheck in KB 455439.
        .PARAMETER Context
        Current scan context.
        .PARAMETER VcfDestinationRelease
        Selected destination release.
        .EXAMPLE
        Test-VcfVcenterPatchTimeZone -Context $context -VcfDestinationRelease '9.1.1.0'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [String]$VcfDestinationRelease = 'latest'
    )

    $checkId = 'vcenter_patch_timezone'
    $target = $VcfDestinationRelease
    if ($target -in @('latest', '9.1.1')) {
        $target = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $target
        if (-not $target) {
            $now = Get-Date
            return New-VcfUpgradePrecheckResult -CheckId $checkId -EnvironmentType $Context.Mode -Status Warning `
                -Detail 'Could not resolve the selected vCenter destination release. Select the exact destination release, then rerun the check.' -StartedAt $now -CompletedAt $now
        }
    }
    if ($target -notmatch '\A9\.1\.1(?:\.0)?(?:[.-]\d{7,10})?\z') {
        $now = Get-Date
        return New-VcfUpgradePrecheckResult -CheckId $checkId -EnvironmentType $Context.Mode -Status Skipped `
            -SkipReasonTag 'Outside affected destination' `
            -Detail 'This check applies when patching from vCenter Server 9.0.x or 9.1.0.x to 9.1.1.0 (build 25712839).' `
            -StartedAt $now -CompletedAt $now
    }
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId $checkId -Area vCenter -Body {
        param($Context, $VCenterFqdn)

        $version = Get-VcfUpgradePrecheckObservedVCenterVersion -Server $VCenterFqdn
        if ($version -notmatch '\A\d+\.\d+\.\d+(?:\.\d+)?(?:[.-]\d{7,10})?\z') {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify the installed vCenter release. Verify vCenter inventory access, then rerun the check.' }
        }
        if ($version -notmatch '\A9\.(?:0\.\d+|1\.0)(?:\.\d+)?(?:[.-]\d{7,10})?\z') {
            return [PSCustomObject]@{ Status = 'Skipped'; SkipReasonTag = 'Outside affected source'; Detail = "vCenter $version is outside the source releases in KB 455439." }
        }

        try {
            $timeZone = (Invoke-GetSystemTime -Server $VCenterFqdn -ErrorAction Stop).Timezone
        } catch {
            if (-not (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) { throw }
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not read the vCenter appliance time zone. Check access to the appliance time API.' }
        }
        $zone = $null
        if ($timeZone -isnot [String] -or -not [TimeZoneInfo]::TryFindSystemTimeZoneById($timeZone, [Ref]$zone)) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'The appliance API returned no usable time zone. Verify the appliance time zone before patching.' }
        }
        $status = 'Pass'
        $detail = "The vCenter appliance time zone is $timeZone."
        if ($timeZone -cnotin @('UTC', 'Etc/UTC', 'Etc/GMT', 'GMT')) {
            $status = 'Fail'
            $detail = "vCenter uses $timeZone. Set the appliance time zone to UTC before retrying the 9.1.1.0 patch precheck."
        }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = @([PSCustomObject]@{
            VCenter = $VCenterFqdn; SourceVersion = $version; TargetVersion = '9.1.1.0'; TimeZone = $timeZone; Status = $status
        }) }
    }
}
function Get-VcfUpgradePrecheckVcenterLicenseOrderFinding {

    <#
        .SYNOPSIS
        Evaluates vCenter licensing and Operations registration for a standalone 9.1 upgrade.
        .DESCRIPTION
        Reads only the relevant license edition and registered Operations version.
        .PARAMETER Context
        The connected scan context.
        .PARAMETER VCenterFqdn
        The vCenter to assess.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterLicenseOrderFinding -Context $context -VCenterFqdn 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$VCenterFqdn
    )

    $row = [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify the vCenter source release.'; SourceVersion = ''; SourceBuild = ''; InstanceUuid = ''; LicenseState = 'Unverified'; OperationsVersion = '' }
    $service = Get-View -Server $VCenterFqdn -Id ServiceInstance -Property Content.About, Content.LicenseManager -ErrorAction Stop
    $row.SourceVersion = [String]$service.Content.About.Version
    $row.SourceBuild = [String]$service.Content.About.Build
    $row.InstanceUuid = [String]$service.Content.About.InstanceUuid
    $source = $null
    if (-not [Version]::TryParse($row.SourceVersion, [Ref]$source)) { return $row }
    if ($source.Major -ne 9) {
        $row.Status = 'Skipped'
        $row.Detail = 'The licensing sequence check applies to vCenter 9.x sources.'
        return $row
    }

    $row.Detail = 'Could not verify a unique assigned vCenter license edition.'
    $uuid = $row.InstanceUuid
    if (-not $uuid -or -not $service.Content.LicenseManager) { return $row }
    $manager = Get-View -Server $VCenterFqdn -Id $service.Content.LicenseManager -Property LicenseAssignmentManager -ErrorAction Stop
    if (-not $manager.LicenseAssignmentManager) { return $row }
    $assignments = Get-View -Server $VCenterFqdn -Id $manager.LicenseAssignmentManager -ErrorAction Stop
    $assigned = @($assignments.QueryAssignedLicenses($uuid) | Where-Object EntityId -EQ $uuid)
    if ($assigned.Count -ne 1 -or -not $assigned[0].AssignedLicense.EditionKey) { return $row }
    if ($assigned[0].AssignedLicense.EditionKey -ieq 'eval') {
        $row.LicenseState = 'Evaluation'
        $row.Status = 'Skipped'
        $row.Detail = 'vCenter is in evaluation mode.'
        return $row
    }

    $row.LicenseState = 'Assigned'
    $registration = @(Get-VcfUpgradePrecheckVCenterExtension -Context $Context -Server $VCenterFqdn |
        Where-Object Key -CEQ 'com.vmware.vrops.license.managed')
    if ($registration.Count -eq 0) {
        $row.Detail = 'vCenter has an assigned license and no Operations licensing registration. Verify the intended Operations and License Server before upgrading.'
        return $row
    }
    $row.Detail = 'Could not verify a unique Operations version from the vCenter licensing registration.'
    if ($registration.Count -ne 1) { return $row }
    $row.OperationsVersion = [String]$registration[0].Version
    $operationsVersion = $null
    if (-not [Version]::TryParse($row.OperationsVersion, [Ref]$operationsVersion)) { return $row }
    $row.Detail = 'Upgrade the registered VCF Operations instance to 9.1 before the standalone vCenter upgrade.'
    if ($operationsVersion -ge [Version]'9.1') {
        $row.Status = 'Pass'
        $row.Detail = 'The vCenter licensing registration reports Operations 9.1 or later.'
    }
    return $row
}
function Get-VcfUpgradePrecheckVcenterLicenseUuidFinding {

    <#
        .SYNOPSIS
        Checks the case of the vCenter identifier used by Operations licensing.
        .DESCRIPTION
        Queries the matching vCenter by ID on affected 9.1.0 builds with an uppercase UUID.
        .PARAMETER Context
        The scan context and TLS policy.
        .PARAMETER Operations
        The configured Operations endpoint and credential.
        .PARAMETER OperationsSession
        The shared Operations session for this check invocation.
        .PARAMETER Order
        Source build and instance UUID returned by vCenter.
        .PARAMETER VCenterFqdn
        The vCenter that owns the UUID.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterLicenseUuidFinding -Context $context -OperationsSession $session -Order $order -VCenterFqdn 'vc.example.com'
        .NOTES
        Operations must return the same UUID and host before a case mismatch can be reported.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [AllowNull()] [PSObject]$Operations,
        [Parameter(Mandatory)] [Hashtable]$OperationsSession,
        [Parameter(Mandatory)] [PSObject]$Order,
        [Parameter(Mandatory)] [String]$VCenterFqdn
    )

    if ($Order.SourceVersion -notmatch '^9\.1\.0(?:\.\d+)?$') { return }
    $build = 0
    $hasBuild = [Int]::TryParse($Order.SourceBuild, [Ref]$build) -and $build -gt 0
    if ($hasBuild -and $build -ge 25573614) { return }
    $uuid = [String]$Order.InstanceUuid
    $guid = [Guid]::Empty
    if (-not [Guid]::TryParseExact($uuid, 'D', [Ref]$guid) -or $guid -eq [Guid]::Empty -or $uuid -cnotmatch '[A-F]') { return }

    $row = [PSCustomObject]@{
        VCenter = $VCenterFqdn; Check = 'Licensing UUID case'; Status = 'Warning'
        Finding = 'vCenter reports uppercase letters in its instance UUID. Verify the installed build and compare the UUID with the matching Operations licensing record. [Check the affected build (KB 440982)](https://knowledge.broadcom.com/external/article/440982)'
    }
    if (-not $hasBuild -or $null -eq $Operations -or -not $Operations.Fqdn -or -not $Operations.Username -or -not $Operations.Password) { return $row }
    try {
        if (-not $OperationsSession.Attempted) {
            $OperationsSession.Attempted = $true
            $credential = [PSCredential]::new($Operations.Username, $Operations.Password)
            $OperationsSession.Connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Operations.Fqdn -Credential $credential -AllowInsecureTls:$Context.AllowInsecureTls
        }
        $connection = $OperationsSession.Connection
        if (-not $connection) { return $row }
        $request = @{
            Uri = [Uri]::new([Uri]$connection.ServiceUri, '/suite-api/internal/extension/vcf-entitlement/vcenter-systems/query?page=0&pageSize=2')
            Method = 'Post'; ContentType = 'application/json'; MaximumRedirection = 0; TimeoutSec = 30; ErrorAction = 'Stop'
            SkipCertificateCheck = $Context.AllowInsecureTls
            Headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $connection
            Body = @{ filter = @{ vcenterId = $guid.ToString('D') } } | ConvertTo-Json -Compress
        }
        $request.Headers['X-Ops-API-use-unsupported'] = 'true'
        $response = Invoke-RestMethod @request
        $records = @($response.vcenterSystems)
        if ($response.pageInfo.totalCount -eq 1 -and $records.Count -eq 1 -and
            $records[0].host -is [String] -and $records[0].host.TrimEnd('.') -ieq $VCenterFqdn.TrimEnd('.') -and
            $records[0].id -is [String] -and $records[0].id -ieq $uuid) {
            if ($records[0].id -ceq $uuid) { return }
            $row.Finding = 'The vCenter and Operations licensing UUIDs differ only in letter case. Upgrade vCenter to 9.1.0.0200, build 25573614, or later. Review the impact on VMware Live Recovery before using the workaround. [Resolve the licensing UUID mismatch (KB 440982)](https://knowledge.broadcom.com/external/article/440982)'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify the Operations licensing UUID for $VCenterFqdn."
    }
    return $row
}
function Get-VcfUpgradePrecheckVcenterLicenseProbeScript {

    <#
        .SYNOPSIS
        Returns the read-only License Server probe run from the vCenter appliance.
        .DESCRIPTION
        The probe returns bounded, sanitized licensing observations from the appliance.
        .EXAMPLE
        $source = Get-VcfUpgradePrecheckVcenterLicenseProbeScript
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    return @'
import datetime
import email.utils
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

target = sys.argv[1]
observed = {"Dns": "Unknown", "Tcp": "Unknown", "Tls": "Unknown", "ClockOffsetSeconds": None, "ClockUncertaintySeconds": None, "ObservedServer": "", "ObservedAt": ""}
try:
    path = Path("/var/log/vmware/cis-license/license.log")
    with path.open("rb") as log:
        end = log.seek(0, 2)
        log.seek(max(0, end - 131072))
        lines = log.read(131072).decode("utf-8", errors="replace").splitlines()
    for line in reversed(lines):
        match = re.search(r"Failed to get Entitlements.*? with URL \[([^\]]{1,512})\]", line)
        route = re.search(r"/external-vecs/http1/([a-zA-Z0-9.-]{1,253})/443/lsc/entitlements\b", line)
        if not (match or route):
            continue
        try:
            timestamp = datetime.datetime.fromisoformat(line.split()[0])
            current = datetime.datetime.now(datetime.timezone.utc)
            if timestamp.tzinfo is None or not datetime.timedelta(0) <= current - timestamp <= datetime.timedelta(days=7):
                continue
            if match:
                value = match[1]
                url = urlsplit(value if "://" in value else "//" + value)
                if url.scheme not in ("", "https") or url.username or url.password or url.port not in (None, 443):
                    continue
                hostname = url.hostname or ""
            else:
                hostname = route[1]
        except (ValueError, IndexError):
            continue
        if re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", hostname):
            observed["ObservedServer"] = hostname.rstrip(".")
            observed["ObservedAt"] = timestamp.isoformat()
            break
except OSError:
    pass

try:
    ipaddress.ip_address(target)
    observed["Dns"] = "IP address supplied"
except ValueError:
    try:
        socket.getaddrinfo(target, 443, type=socket.SOCK_STREAM)
        observed["Dns"] = "Resolved"
    except socket.gaierror:
        observed["Dns"] = "Failed"
if observed["Dns"] != "Failed":
    try:
        with socket.create_connection((target, 443), timeout=5):
            observed["Tcp"] = "Reachable"
    except OSError:
        observed["Tcp"] = "Failed"
if observed["Tcp"] == "Reachable":
    conn = http.client.HTTPSConnection(target, 443, timeout=5, context=ssl.create_default_context())
    try:
        conn.connect()
        observed["Tls"] = "Trusted"
        started = time.time()
        conn.request("HEAD", "/", headers={"Cache-Control": "no-cache"})
        response = conn.getresponse()
        date = response.getheader("Date")
        if date:
            timestamp = email.utils.parsedate_to_datetime(date)
            if timestamp.tzinfo:
                completed = time.time()
                observed["ClockOffsetSeconds"] = round(timestamp.timestamp() - (started + completed) / 2)
                observed["ClockUncertaintySeconds"] = round((completed - started) / 2 + 2, 3)
    except ssl.SSLCertVerificationError:
        observed["Tls"] = "Certificate validation failed"
    except (OSError, ValueError, http.client.HTTPException):
        pass
    finally:
        conn.close()
print(json.dumps(observed))
'@
}
function Test-VcfUpgradePrecheckVcenterLicenseServerConnection {

    <#
        .SYNOPSIS
        Checks the intended License Server from the target vCenter appliance.
        .DESCRIPTION
        Separates DNS, TCP, TLS, the HTTPS clock sample, and recent native entitlement endpoint evidence.
        .PARAMETER Context
        The connected scan context.
        .PARAMETER LicenseServer
        The intended License Server hostname or IP address.
        .PARAMETER VCenterFqdn
        The vCenter that will use the License Server.
        .EXAMPLE
        Test-VcfUpgradePrecheckVcenterLicenseServerConnection -Context $context -LicenseServer 'license.example.com' -VCenterFqdn 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$LicenseServer,
        [Parameter(Mandatory)] [String]$VCenterFqdn
    )

    $row = [PSCustomObject]@{
        Status = 'Warning'; Detail = 'Could not verify License Server connectivity from the vCenter appliance.'
        Dns = 'Unknown'; Tcp = 'Unknown'; Tls = 'Unknown'; ClockOffsetSeconds = $null; ClockUncertaintySeconds = $null; ObservedServer = ''; ObservedAt = ''
    }
    if ($LicenseServer -notmatch '\A[a-zA-Z0-9.:-]{1,253}\z' -or [Uri]::CheckHostName($LicenseServer) -eq 'Unknown') { return $row }
    try {
        $management = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        $root = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username root
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $management
        $probeSource = Get-VcfUpgradePrecheckVcenterLicenseProbeScript
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($probeSource))
        $scriptText = "set -o pipefail; printf '%s' '$encoded' | base64 -d | timeout 25 python3 - '$LicenseServer'"
        $probe = Invoke-VcfApplianceCommand -Context $Context -VmName ($VCenterFqdn -split '\.' )[0] -Fqdn $VCenterFqdn -Server $management -Credential $root -ScriptText $scriptText
        if ($probe.Success -ne $true -or $probe.ExitCode -ne 0) { return $row }
        $report = ConvertFrom-Json -InputObject ([String]$probe.ScriptOutput) -ErrorAction Stop
        if ($report.Dns -cnotin @('Resolved', 'Failed', 'IP address supplied') -or $report.Tcp -cnotin @('Reachable', 'Failed', 'Unknown') -or
            $report.Tls -cnotin @('Trusted', 'Certificate validation failed', 'Unknown')) { return $row }
        $row.Dns = $report.Dns
        $row.Tcp = $report.Tcp
        $row.Tls = $report.Tls
        if ($report.ClockOffsetSeconds -is [ValueType]) { $row.ClockOffsetSeconds = $report.ClockOffsetSeconds }
        if ($report.ClockUncertaintySeconds -is [ValueType]) { $row.ClockUncertaintySeconds = $report.ClockUncertaintySeconds }
        if ($report.ObservedAt -and $report.ObservedServer -match '\A[a-zA-Z0-9.:-]{1,253}\z') {
            $row.ObservedServer = $report.ObservedServer
            $row.ObservedAt = $report.ObservedAt
        }
        if ($row.ObservedServer -and $row.ObservedServer.TrimEnd('.') -ine $LicenseServer.TrimEnd('.')) {
            $row.Detail = 'A recent vCenter entitlement request used a different hostname. Verify the registered License Server endpoint in VCF Operations. [Correct the License Server endpoint (KB 442564)](https://knowledge.broadcom.com/external/article/442564)'
        } elseif ($row.Dns -eq 'Failed') {
            $row.Detail = 'The vCenter appliance could not resolve the intended License Server hostname. Check its DNS records and resolver. [Troubleshoot licensing DNS (KB 424533)](https://knowledge.broadcom.com/external/article/424533)'
        } elseif ($row.Tcp -eq 'Failed') {
            $row.Detail = 'The vCenter appliance could not connect to the License Server on TCP 443. Check routing and firewall rules.'
        } elseif ($row.Tls -eq 'Certificate validation failed') {
            $row.Detail = 'The vCenter appliance could not validate the License Server certificate. Check its chain, hostname, and validity period.'
        } elseif ($row.Tls -eq 'Trusted') {
            $row.Detail = 'The appliance probe completed trusted HTTPS. The clock offset, when available, comes from the HTTP Date header.'
            if ($row.ObservedServer) { $row.Status = 'Pass' }
            else { $row.Detail += ' Verify the entitlement endpoint in VCF Operations. No recent endpoint was available in the local licensing log.' }
        }
        if ($null -ne $row.ClockOffsetSeconds -and $row.ClockUncertaintySeconds -ge 0 -and
            $null -ne $row.ClockUncertaintySeconds -and ([Math]::Abs($row.ClockOffsetSeconds) - $row.ClockUncertaintySeconds) -gt 30) {
            $row.Status = 'Warning'
            $row.Detail += ' The HTTPS clock sample differs by more than 30 seconds after accounting for round-trip time. Verify NTP on vCenter, VCF Operations, and the License Server host. [Troubleshoot clock drift (KB 424533)](https://knowledge.broadcom.com/external/article/424533)'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify the License Server path ($($_.Exception.GetType().Name))."
    }
    return $row
}
function Test-VcfVcenterLicenseUpgradeReadiness {

    <#
        .SYNOPSIS
        Checks the Operations licensing dependency for standalone vCenter upgrades to 9.1.
        .DESCRIPTION
        Reports the upgrade ordering evidence and can check an explicit License Server from each appliance.
        .PARAMETER Context
        The connected scan context.
        .PARAMETER DisplayName
        Optional report label.
        .PARAMETER LicenseServerByVCenter
        Optional mapping of vCenter FQDNs to their intended License Server endpoints. Requires guest access.
        .PARAMETER Operations
        Optional Operations endpoint and credential for verifying the licensing UUID.
        .PARAMETER VcfDestinationRelease
        Selected vCenter release family or latest.
        .EXAMPLE
        Test-VcfVcenterLicenseUpgradeReadiness -Context $context -VcfDestinationRelease '9.1.2'
    #>

    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory, Position = 0)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Position = 1)] [Hashtable]$LicenseServerByVCenter = @{},
        [Parameter()] [AllowNull()] [PSObject]$Operations,
        [Parameter(Position = 2)] [String]$VcfDestinationRelease = 'latest'
    )

    $target = $VcfDestinationRelease
    if ($target -eq 'latest') {
        $target = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family 'latest'
    }
    $operationsSession = @{ Attempted = $false; Connection = $null }
    $body = {
        param($Context, $VCenterFqdn)

        if ($target -notmatch '^9\.1\.\d+(?:[.-]\d+)*$') {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'Select a vCenter 9.1.x target to run this check.'; SkipReasonTag = 'Outside affected destination' }
        }
        $order = Get-VcfUpgradePrecheckVcenterLicenseOrderFinding -Context $Context -VCenterFqdn $VCenterFqdn
        $rows = @([PSCustomObject]@{
            VCenter = $VCenterFqdn
            Check = 'Operations licensing registration'
            SourceVersion = $order.SourceVersion
            TargetVersion = $target
            LicenseState = $order.LicenseState
            OperationsVersion = $order.OperationsVersion
            Finding = $order.Detail
            Status = $order.Status
        })
        $detail = $order.Detail
        $status = $order.Status
        $endpoint = [String]$LicenseServerByVCenter[$VCenterFqdn]
        if ($endpoint) {
            $connectivity = Test-VcfUpgradePrecheckVcenterLicenseServerConnection -Context $Context -LicenseServer $endpoint -VCenterFqdn $VCenterFqdn
            $rows += [PSCustomObject]@{
                VCenter = $VCenterFqdn
                Check = 'License Server connectivity'
                LicenseServer = $endpoint
                Port = 443
                ProbeOrigin = 'vCenter appliance'
                Dns = $connectivity.Dns
                Tcp = $connectivity.Tcp
                Tls = $connectivity.Tls
                ClockOffsetSeconds = $connectivity.ClockOffsetSeconds
                ClockUncertaintySeconds = $connectivity.ClockUncertaintySeconds
                RecentEntitlementServer = $connectivity.ObservedServer
                ObservedAt = $connectivity.ObservedAt
                Finding = $connectivity.Detail
                Status = $connectivity.Status
            }
            if ($connectivity.Status -eq 'Warning' -or $status -eq 'Skipped') { $status = $connectivity.Status }
        } elseif ($status -ne 'Skipped') {
            $connectivityDetail = 'No License Server address was supplied. Verify TCP 443 connectivity from the vCenter appliance.'
            $rows += [PSCustomObject]@{
                VCenter = $VCenterFqdn
                Check = 'License Server connectivity'
                Finding = $connectivityDetail
                Status = 'Warning'
            }
            $detail = "$connectivityDetail $detail"
            $status = 'Warning'
        }
        $uuidFinding = Get-VcfUpgradePrecheckVcenterLicenseUuidFinding -Context $Context -Operations $Operations -OperationsSession $operationsSession -Order $order -VCenterFqdn $VCenterFqdn
        if ($uuidFinding) {
            $rows += $uuidFinding
            if ($status -in @('Pass', 'Skipped')) { $status = 'Warning' }
            $detail = "$detail $($uuidFinding.Finding)"
        }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
    }
    try {
        return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_license_upgrade_readiness' -Area vCenter -DisplayName $DisplayName -Body $body
    } finally {
        if ($operationsSession.Connection) { Disconnect-VcfUpgradePrecheckVcfOperations -Connection $operationsSession.Connection }
    }
}
#endregion
