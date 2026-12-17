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
function Get-VcfReplicationCollectionScript {
    <#
        .SYNOPSIS
        Builds bounded local directory-replication reads with appliance identity proof.
        .DESCRIPTION
        Checks PNID, reads configured partners before and after partner status, and emits completion boundaries only after successful commands. Compound statements stay on one line because guest operations joins script lines with semicolons. Authenticates with the bare SSO account name, falling back to the full user principal name when the bare name is rejected. The password is supplied on stdin.
        .PARAMETER Credential
        Target vCenter SSO credential.
        .PARAMETER Fqdn
        Expected appliance PNID.
        .EXAMPLE
        Get-VcfReplicationCollectionScript -Credential $credential -Fqdn 'vc.example.com'
        .NOTES
        The guest script contains sensitive session input and must never be logged or persisted.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $password = ConvertFrom-SecureStringViaBstr -SecureString $Credential.Password
    try {
        if ($password -match '[\r\n\x00]' -or [String]::IsNullOrEmpty($password)) { throw [InvalidOperationException]::new('SSO password is unsupported by the native stdin reader.') }
        $encodedPassword = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($password))
        $username = ($Credential.UserName -split '@', 2)[0]
        if ([String]::IsNullOrWhiteSpace($username)) { throw [InvalidOperationException]::new('SSO account name is empty.') }
        $encodedUser = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($username))
        $encodedUpn = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Credential.UserName))
        $encodedHost = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Fqdn.TrimEnd('.').ToLowerInvariant()))
        $template = @'
set +x
export LC_ALL=C
expected=$(printf '%s' '__HOST__' | base64 -d) || exit 10
actual=$(/usr/lib/vmware-vmafd/bin/vmafd-cli get-pnid --server-name localhost) || exit 11
actual=$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')
[ "${actual%.}" = "$expected" ] || exit 12
echo '===VCF_REPLICATION_PNID_OK==='
password=$(printf '%s' '__PASSWORD__' | base64 -d) || exit 13
candidates=$(printf '%s' '__USER__' | base64 -d) || exit 14
upn=$(printf '%s' '__UPN__' | base64 -d) || exit 14
username=''
for candidate in "$candidates" "$upn"; do printf '%s\n' "$password" | timeout 60 /usr/lib/vmware-vmdir/bin/vdcrepadmin -f showpartners -h localhost -u "$candidate" >/dev/null 2>&1 && { username=$candidate; break; }; done
[ -n "$username" ] || { unset password; exit 15; }
index=0
for operation in showpartners showpartnerstatus showpartners; do index=$((index + 1)); echo "===VCF_REPLICATION_BEGIN:$index==="; printf '%s\n' "$password" | timeout 60 /usr/lib/vmware-vmdir/bin/vdcrepadmin -f "$operation" -h localhost -u "$username" 2>/dev/null; result=$?; if [ "$result" -ne 0 ]; then unset password; echo "===VCF_REPLICATION_FAILED:$operation==="; exit "$result"; fi; echo "===VCF_REPLICATION_END:$index==="; done
unset password username
echo '===VCF_REPLICATION_COMPLETE==='
'@
        return $template.Replace('__PASSWORD__', $encodedPassword).Replace('__USER__', $encodedUser).Replace('__UPN__', $encodedUpn).Replace('__HOST__', $encodedHost)
    } finally { Remove-Variable password,encodedPassword,encodedUpn -ErrorAction SilentlyContinue }
}
function ConvertTo-VcfReplicationPartnerName {
    <#
        .SYNOPSIS
        Normalizes a native partner hostname or LDAP agreement URI.
        .DESCRIPTION
        Rejects credentials, paths and malformed identities instead of inferring a partner from arbitrary output.
        .PARAMETER Value
        Native identity text.
        .PARAMETER Agreement
        Input is a configured LDAP or LDAPS agreement URI.
        .EXAMPLE
        ConvertTo-VcfReplicationPartnerName -Value 'ldap://peer.example.com' -Agreement
        .NOTES
        Names are compared case-insensitively with trailing DNS dots removed; aliases are not inferred.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [Switch]$Agreement,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Value
    )

    $name = $Value.Trim()
    if ($Agreement) {
        $uri = $null
        if (-not [Uri]::TryCreate($name, [UriKind]::Absolute, [Ref]$uri) -or $uri.Scheme -notin @('ldap','ldaps') -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -notin @('','/')) { return '' }
        $name = $uri.DnsSafeHost
    }
    $name = $name.TrimEnd('.').Trim('[',']').ToLowerInvariant()
    if ([Uri]::CheckHostName($name) -eq [UriHostNameType]::Unknown) { return '' }
    return $name
}
function ConvertFrom-VcfReplicationPartnerList {
    <#
        .SYNOPSIS
        Parses all native agreement URIs without accepting diagnostic text as inventory.
        .DESCRIPTION
        Empty successful output is a valid empty local agreement list. Duplicate host identities remain a coverage error.
        .PARAMETER Output
        Completed showpartners output.
        .EXAMPLE
        ConvertFrom-VcfReplicationPartnerList -Output 'ldap://peer.example.com'
        .NOTES
        No URI credentials or raw diagnostic lines enter report rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $names = [Collections.Generic.List[String]]::new()
    $errors = [Collections.Generic.List[String]]::new()
    foreach ($line in @($Output -split '\r?\n' | Where-Object { $_.Trim() })) {
        $name = ConvertTo-VcfReplicationPartnerName -Value $line -Agreement
        if (-not $name) { $errors.Add('Configured partner inventory contains an unreadable agreement.'); continue }
        if ($name -in $names) { $errors.Add('Configured partner inventory contains duplicate partner identities.'); continue }
        $names.Add($name)
    }
    return [PSCustomObject]@{ Names=$names.ToArray(); Errors=$errors.ToArray() }
}
function ConvertFrom-VcfReplicationPartnerStatus {
    <#
        .SYNOPSIS
        Parses bounded per-partner native replication fields.
        .DESCRIPTION
        Retains each partner independently and records duplicate identities or unknown lines as incomplete evidence.
        .PARAMETER Output
        Completed showpartnerstatus output.
        .EXAMPLE
        ConvertFrom-VcfReplicationPartnerStatus -Output $nativeOutput
        .NOTES
        Status blocks deliberately remain separate from configured agreement inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $blocks = @{}
    $errors = [Collections.Generic.List[String]]::new()
    $current = $null
    $patterns = [Ordered]@{ HostAvailable='^Host available:\s*(Yes|No)$'; StatusAvailable='^Status available:\s*(Yes|No)$'; LocalChange='^My last change number:\s*(\d+)$'; PartnerChange='^Partner has seen my change number:\s*(\d+)$'; ChangesBehind='^Partner is (-?\d+) changes behind\.$' }
    foreach ($line in @($Output -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($line -cmatch '^Partner:\s*(.+)$') {
            $name = ConvertTo-VcfReplicationPartnerName -Value $Matches[1]
            if (-not $name) { $current=$null; $errors.Add('Partner status contains an invalid identity.'); continue }
            if ($blocks.ContainsKey($name)) { $blocks[$name].Invalid=$true; $current=$null; $errors.Add('Partner status contains duplicate identities.'); continue }
            $current = @{ Invalid=$false }
            $blocks[$name] = $current
            continue
        }
        $recognized = $false
        foreach ($field in $patterns.Keys) {
            if ($line -cmatch $patterns[$field] -and $null -ne $current) {
                if ($current.ContainsKey($field)) { $current.Invalid=$true }
                $current[$field] = $Matches[1]
                $recognized=$true
                break
            }
        }
        if (-not $recognized) { $errors.Add('Partner status contains unreadable or unattributed evidence.'); if ($null -ne $current) { $current.Invalid=$true } }
    }
    return [PSCustomObject]@{ Blocks=$blocks; Errors=$errors.ToArray() }
}
function New-VcfReplicationPartnerRow {
    <#
        .SYNOPSIS
        Evaluates one configured partner's native availability and change counters.
        .DESCRIPTION
        Missing or contradictory evidence errors. Explicit host unavailability and positive lag warn; available current peers pass their health row.
        .PARAMETER Block
        Parsed native fields, or null when status is missing.
        .PARAMETER Partner
        Normalized configured partner identity.
        .EXAMPLE
        New-VcfReplicationPartnerRow -Block $block -Partner 'peer.example.com'
        .NOTES
        Lag is a point-in-time advisory, not a proven persistent replication failure or upgrade blocker.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$Block,
        [Parameter(Mandatory = $true)] [String]$Partner
    )

    $row = [PSCustomObject]@{ Partner=$Partner; HostAvailable='Unknown'; StatusAvailable='Unknown'; LocalChange=$null; PartnerChange=$null; ChangesBehind=$null; Status='Fail'; Message='Complete replication status is unavailable for this configured partner.' }
    if ($null -eq $Block -or $Block.Invalid) { return $row }
    if ($Block.HostAvailable -notin @('Yes','No')) { return $row }
    $row.HostAvailable = $Block.HostAvailable
    if ($Block.HostAvailable -eq 'No') {
        if ($Block.Count -ne 2) { $row.Message='Host unavailability contradicts additional native status fields.'; return $row }
        $row.Status='Warning'; $row.Message='Native replication reports that the partner host is unavailable.'; return $row
    }
    if ($Block.StatusAvailable -notin @('Yes','No')) { return $row }
    $row.StatusAvailable = $Block.StatusAvailable
    if ($Block.StatusAvailable -eq 'No') { $row.Message='Partner is reachable but native replication status is unavailable.'; return $row }
    $numbers = @{}
    foreach ($field in @('LocalChange','PartnerChange','ChangesBehind')) {
        $value = 0L
        if (-not $Block.ContainsKey($field) -or -not [Int64]::TryParse($Block[$field], [Ref]$value) -or $value -lt 0) { $row.Message='Native replication counters are missing, invalid or outside the supported range.'; return $row }
        $numbers[$field] = $value
    }
    if ($numbers.PartnerChange -gt $numbers.LocalChange -or ($numbers.LocalChange - $numbers.PartnerChange) -ne $numbers.ChangesBehind) { $row.Message='Native change counters and reported lag are inconsistent.'; return $row }
    foreach ($field in $numbers.Keys) { $row.$field=$numbers[$field] }
    $row.Status='Pass'; $row.Message='Replication is currently healthy: zero changes behind this local node.'
    if ($row.ChangesBehind -gt 0) { $row.Status='Warning'; $row.Message='Replication has outstanding changes; recheck to determine whether lag persists.' }
    return $row
}
function Get-VcfReplicationEvidenceOutcome {
    <#
        .SYNOPSIS
        Reconciles complete local partner inventory with independent status rows.
        .DESCRIPTION
        Requires PNID proof and all collection boundaries. Unknown evidence fails while known partner advisories remain visible.
        .PARAMETER Output
        Native bounded collection output.
        .EXAMPLE
        Get-VcfReplicationEvidenceOutcome -Output $output
        .NOTES
        No local agreements does not prove global SSO-domain topology health or evaluate VCF Linking.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $pattern = '\A===VCF_REPLICATION_PNID_OK===\r?\n===VCF_REPLICATION_BEGIN:1===\r?\n(?<before>.*?)===VCF_REPLICATION_END:1===\r?\n===VCF_REPLICATION_BEGIN:2===\r?\n(?<status>.*?)===VCF_REPLICATION_END:2===\r?\n===VCF_REPLICATION_BEGIN:3===\r?\n(?<after>.*?)===VCF_REPLICATION_END:3===\r?\n===VCF_REPLICATION_COMPLETE===\s*\z'
    $match = [Regex]::Match($Output, $pattern, [Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $match.Success) { return [PSCustomObject]@{Status='Fail';Detail='Replication collection or appliance identity proof is incomplete.';Rows=@()} }
    $before = ConvertFrom-VcfReplicationPartnerList -Output $match.Groups['before'].Value
    $after = ConvertFrom-VcfReplicationPartnerList -Output $match.Groups['after'].Value
    $status = ConvertFrom-VcfReplicationPartnerStatus -Output $match.Groups['status'].Value
    $errors = @($before.Errors) + @($after.Errors) + @($status.Errors)
    if ((($before.Names | Sort-Object) -join ';') -cne (($after.Names | Sort-Object) -join ';')) { $errors += 'Configured replication topology changed during collection; retry the check.' }
    if (@($status.Blocks.Keys | Where-Object { $_ -notin $before.Names }).Count) { $errors += 'Status contains partners absent from the configured local agreement inventory.' }
    $rows = @(foreach ($partner in $before.Names) { New-VcfReplicationPartnerRow -Partner $partner -Block $status.Blocks[$partner] })
    foreach ($message in $errors) { $rows += [PSCustomObject]@{Partner='Collection coverage';HostAvailable='Unknown';StatusAvailable='Unknown';LocalChange=$null;PartnerChange=$null;ChangesBehind=$null;Status='Fail';Message=$message} }
    $verdict = 'Pass'
    if ($before.Names.Count) { $verdict='Warning' }
    if (@($rows | Where-Object Status -EQ Fail).Count) { $verdict='Fail' }
    $detail = 'No configured local replication partners were found in two successful reads. This does not certify global SSO-domain topology health.'
    if ($before.Names.Count) {
        $detail = 'This vCenter has configured ELM agreements. Review the ELM topology before adopting VCF Single Sign-On (SSO).'
    }
    if ($verdict -eq 'Fail') {
        $detail += ' Replication evidence is incomplete. Review the partner and coverage rows.'
    } elseif ($verdict -eq 'Warning' -and -not ($rows | Where-Object Status -EQ Warning)) {
        $detail += ' All configured partners passed the replication health checks.'
    }
    return [PSCustomObject]@{Status=$verdict;Detail=$detail;Rows=$rows}
}
function Get-VcfVcenterReplicationOutcome {
    <#
        .SYNOPSIS
        Reads replication evidence from the intended appliance through its owning manager.
        .DESCRIPTION
        Reuses root and SSO credential resolution and existing guest execution; preserves Tools-not-running behavior and sanitizes failures.
        .PARAMETER Context
        Current owning-manager context.
        .PARAMETER VCenterFqdn
        Selected exact vCenter identity.
        .EXAMPLE
        Get-VcfVcenterReplicationOutcome -Context $context -VCenterFqdn 'vc.example.com'
        .NOTES
        Performs no directory, topology, credential or appliance configuration changes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    try {
        $management = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $management
        $root = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username root
        $sso = Get-VcfUpgradePrecheckVCenterSsoCredential -Context $Context -Fqdn $VCenterFqdn
        $scriptText = Get-VcfReplicationCollectionScript -Credential $sso -Fqdn $VCenterFqdn
        $result = Invoke-VcfApplianceCommand -Context $Context -VmName ($VCenterFqdn -split '\.')[0] -Fqdn $VCenterFqdn -Server $management -Credential $root -ScriptText $scriptText -SensitiveScript
        if ($result.Success -isnot [Bool] -or -not $result.Success -or $null -eq $result.ExitCode -or $result.ExitCode -ne 0) {
            if ($result.ErrorCategory -eq 'ToolsNotRunning') { return [PSCustomObject]@{Status='Skipped';Detail='VMware Tools is not running on the target appliance.';SkipReasonTag='VMware Tools not running';Rows=@()} }
            $category = 'Unknown'
            if ($result.ErrorCategory -in @('VmNotFound','VmAmbiguous','VmLookupFailed','GuestAuthenticationFailed','TlsConnectionFailed','NonZeroExitCode')) { $category = $result.ErrorCategory }
            $exitCode = 0
            $exitDetail = 'unavailable'
            if ([Int]::TryParse([String]$result.ExitCode, [Ref]$exitCode)) { $exitDetail = [String]$exitCode }
            $stepMatch = [Regex]::Match([String]$result.ScriptOutput, '===VCF_REPLICATION_FAILED:(showpartners|showpartnerstatus)===')
            $stepDetail = ''
            if ($stepMatch.Success) { $stepDetail = "; failed operation: $($stepMatch.Groups[1].Value)" }
            return [PSCustomObject]@{Status='Fail';Detail="Native replication command failed (category: $category; exit code: $exitDetail$stepDetail); verify appliance identity, guest operations and directory credentials.";Rows=@()}
        }
        return Get-VcfReplicationEvidenceOutcome -Output ([String]$result.ScriptOutput)
    } catch { return [PSCustomObject]@{Status='Fail';Detail='Could not collect replication evidence from the intended appliance; verify owning-manager connectivity, credentials and directory health.';Rows=@()} }
    finally { Remove-Variable scriptText,sso -ErrorAction SilentlyContinue }
}
function Test-VcfVcenterCheckReplication {
    <#
        .SYNOPSIS
        Checks local ELM agreements and per-partner directory replication health.
        .DESCRIPTION
        Reconciles two complete agreement inventories with native partner availability and counters. ELM membership remains advisory; unreadable or incomplete evidence errors.
        .PARAMETER Context
        Current context and selected-domain scope.
        .PARAMETER DisplayName
        Optional check display name.
        .EXAMPLE
        Test-VcfVcenterCheckReplication -Context $context
        .NOTES
        Existing appliance-root/GuestOS gating applies. No break-elm or other repair operation is performed.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_check_replication' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context,$VCenterFqdn)
        Get-VcfVcenterReplicationOutcome -Context $Context -VCenterFqdn $VCenterFqdn
    }
}
