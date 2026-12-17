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
#region Automation 9.1 migration evidence
function Test-VcfUpgradePrecheckAutomationMigrationInteger {
    <#
        .SYNOPSIS
        Validates a nonnegative integer returned by the guest probe.
        .DESCRIPTION
        Rejects Boolean, fractional, missing, and oversized evidence before arithmetic.
        .PARAMETER Value
        Parsed JSON value.
        .EXAMPLE
        Test-VcfUpgradePrecheckAutomationMigrationInteger -Value 100
        .NOTES
        No conversion is performed.
        .OUTPUTS
        [Bool] Whether the value is a supported integer.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter()] [AllowNull()] [Object]$Value
    )

    return ($Value -is [Int] -or $Value -is [Long]) -and $Value -ge 0
}
function ConvertFrom-VcfUpgradePrecheckAutomationMigrationEvidence {
    <#
        .SYNOPSIS
        Projects guest evidence into a safe migration finding.
        .DESCRIPTION
        Validates the envelope and numeric fields, applies native thresholds, and withholds
        raw output and errors. Known database-primary failures survive missing audit counts.
        .PARAMETER Kind
        Selected migration predicate.
        .PARAMETER Output
        Guest JSON output.
        .PARAMETER VmName
        Configured source VM name.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckAutomationMigrationEvidence -Kind ExportCapacity -Output '{}' -VmName 'vra01'
        .NOTES
        Export calculations use native integer MiB arithmetic and strict greater-than comparison.
        .OUTPUTS
        [PSCustomObject] Node finding with scalar evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('DatabaseHealth', 'ExportCapacity', 'VidmConnectivity', 'ImportSizing')] [String]$Kind,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $row = [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = 'The source probe returned invalid measurements. No readiness conclusion is available; review the native precheck.' }
    try {
        if ([String]::IsNullOrWhiteSpace($Output)) { $row.Detail = 'The guest command completed without a probe response. No measurements were collected; check Python execution on the appliance.'; return $row }
        if ($Output.Length -gt 65536) { $row.Detail = 'The source probe response exceeded the size limit. No measurements were accepted; review the native precheck.'; return $row }
        $probe = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Output -AsHashtable:$false -NoEnumerate -ErrorAction Stop
        if ($probe -is [Array] -or $probe -isnot [PSCustomObject]) { $row.Detail = 'The source probe response was not a JSON object. No measurements were accepted; review the native precheck.'; return $row }
        if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $probe.schemaVersion) -or $probe.schemaVersion -ne 1 -or $probe.kind -cne $Kind -or $probe.ok -isnot [Bool]) { $row.Detail = 'The source probe response did not match the expected protocol. Reload the current module and rerun the check.'; return $row }
        if (-not $probe.ok) {
            if ($probe.reason -is [String] -and $probe.reason -ceq 'source_version') {
                $row.Detail = 'Migration measurements were not collected. Could not validate the detected source version; check vracli version and rerun. This check requires an Aria Automation 8.x source at version 8.18.1 or later for upgrade to VCF Automation 9.1.'
                if ($probe.sourceVersion -is [String] -and $probe.sourceVersion -cmatch '\A[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:\.[0-9]{1,9})?\z') {
                    $detected = [Version]$probe.sourceVersion
                    if ($detected.Major -eq 8 -and $detected -ge [Version]'8.18.1') { return $row }
                    $row.Status = 'Skipped'
                    $row | Add-Member -NotePropertyName SourceVersion -NotePropertyValue $probe.sourceVersion
                    $row.Detail = "Migration measurements were not collected: detected Aria Automation version $($probe.sourceVersion) is outside the supported source range. This check requires an Aria Automation 8.x source at version 8.18.1 or later for upgrade to VCF Automation 9.1. Review the lifecycle check for upgrade-version compatibility."
                }
                return $row
            }
            $guidance = @{
                source_identity = 'Could not verify that this node runs Aria Automation 8.x. Check its identity and vracli version output.'
                source_nodes = 'Could not verify the source Kubernetes node count. Check cluster access and complete node inventory.'
                source_memory = 'Could not read valid guest MemTotal evidence. Check /proc/meminfo on the source appliance.'
                source_sizing = 'Could not verify source import sizing. Check Kubernetes node inventory and guest memory evidence.'
                database_inventory = 'Could not find a PostgreSQL pod. Check the source Kubernetes cluster and database deployment.'
                database_roles = 'Could not read valid PostgreSQL role evidence. Review repmgr cluster show on the source.'
                database_audit = 'Could not read the EBS audit-log row count. Check database access and native precheck logs.'
                database_evidence = 'Could not verify database health. Check Kubernetes access, repmgr, and PostgreSQL availability.'
                export_space = 'Could not measure export capacity. Check access to /data, /data/db/live, and /data/db/backup.'
                vidm_config = 'Stored vIDM settings are missing or invalid. Verify the URL and certificate in the source appliance configuration.'
                vidm_certificate = 'The vIDM certificate does not match the certificate stored in vRA. Verify trust before upgrading.'
                vidm_connection = 'Could not verify the stored vIDM health endpoint with its configured trust. Check DNS, connectivity, and the stored certificate.'
                dependency = 'A required Python library is unavailable on the source. Verify the appliance software and dependencies with Broadcom Support.'
                timeout = 'The source probe timed out. Check appliance load and connectivity, then rerun the check.'
            }
            if ($probe.reason -is [String] -and $guidance.ContainsKey($probe.reason)) { $row.Detail = $guidance[$probe.reason] }
            return $row
        }
        $data = $probe.data
        if ($data -is [Array] -or $data -isnot [PSCustomObject]) { return $row }
        if ($Kind -eq 'ImportSizing') {
            if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.nodeCount) -or $data.nodeCount -eq 0) { return $row }
            $row | Add-Member -NotePropertyName NodeCount -NotePropertyValue $data.nodeCount
            if ($data.nodeCount -notin @(1, 3)) { $row.Detail = "The source has $($data.nodeCount) Kubernetes nodes; the importer supports one or three."; return $row }
            if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.memTotalKiB) -or $data.memTotalKiB -eq 0) { return $row }
            $xlThresholdKiB = [Long]94 * 1024 * 1024
            $legacyProfile = 'medium'
            if ($data.memTotalKiB -gt $xlThresholdKiB) { $legacyProfile = 'xl' }
            $row | Add-Member -NotePropertyMembers @{ MemTotalKiB = $data.memTotalKiB; LegacyProfile = $legacyProfile }
            if ($data.nodeCount -eq 1 -and $legacyProfile -eq 'xl') {
                $row.Detail = 'A single-node Aria Automation source with guest memory above 94 GiB is classified as XL. The VCF Automation 9.1 importer rejects this combination. Follow KB 458362 before retrying.'
                return $row
            }
            $row.Status = 'Pass'
            $row.Detail = "The importer accepts $($data.nodeCount) source node(s) with legacy profile $legacyProfile. Other migration prerequisites are assessed separately."
        } elseif ($Kind -eq 'DatabaseHealth') {
            if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.primaryCount)) { return $row }
            $audit = 'Unknown'
            if (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.auditRowCount) { $audit = $data.auditRowCount }
            $row | Add-Member -NotePropertyName PrimaryCount -NotePropertyValue $data.primaryCount
            $row | Add-Member -NotePropertyName AuditRowCount -NotePropertyValue $audit
            if ($data.primaryCount -ne 1) { $row.Detail = "Expected one PostgreSQL primary; found $($data.primaryCount). Resolve the database topology before upgrading."; return $row }
            if ($audit -is [String]) { $row.Detail = 'One PostgreSQL primary was found, but the EBS audit-log count could not be verified.'; return $row }
            $row.Status = 'Pass'; $row.Detail = "One PostgreSQL primary was found; the EBS audit log contains $audit rows. Replication lag and disk latency are not assessed."
            if ($audit -ge 2000000) { $row.Status = 'Warning'; $row.Detail = "The EBS audit log contains $audit rows. Clean it up through the supported procedure before upgrading; the native warning threshold is 2,000,000 rows." }
        } elseif ($Kind -eq 'ExportCapacity') {
            foreach ($field in @('freeMB', 'backupMB', 'liveMB')) { if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.$field)) { return $row } }
            if ($data.backupMissing -isnot [Bool] -or ($data.backupMissing -and $data.backupMB -ne 0)) { return $row }
            $available = [Decimal]$data.freeMB + [Decimal]$data.backupMB
            $required = [Decimal]$data.liveMB * 2 + [Math]::Floor([Decimal]$data.liveMB / 5)
            $row | Add-Member -NotePropertyMembers @{ FreeMiB = $data.freeMB; BackupMiB = $data.backupMB; LiveMiB = $data.liveMB; AvailableMiB = $available; RequiredMiB = $required }
            $row.Detail = "Export space: $available MiB available; more than $required MiB required."
            if ($data.backupMissing) { $row.Detail = "$($row.Detail) No backup directory was found; reclaimable backup space is zero." }
            if ($available -gt $required) { $row.Status = 'Pass' }
        } else {
            if (-not (Test-VcfUpgradePrecheckAutomationMigrationInteger -Value $data.httpStatus) -or $data.httpStatus -gt 599 -or $data.httpStatus -lt 100 -or $data.trustMode -isnot [String] -or $data.trustMode -cnotin @('ca', 'fingerprint')) { return $row }
            $row | Add-Member -NotePropertyMembers @{ HttpStatus = $data.httpStatus; TrustMode = $data.trustMode }
            $row.Detail = "Stored vIDM health endpoint returned HTTP $($data.httpStatus) using $($data.trustMode) trust."
            if ($data.httpStatus -ge 200 -and $data.httpStatus -lt 300) { $row.Status = 'Pass' }
        }
    } catch { $row.Status = 'Fail'; $row.Detail = 'Could not parse or validate the source probe response. No readiness conclusion is available; run the native precheck.' }
    return $row
}
function Invoke-VcfUpgradePrecheckAutomationMigrationNode {
    <#
        .SYNOPSIS
        Runs one read-only migration probe through VMware Tools.
        .DESCRIPTION
        Loads the shipped collector, selects a fixed probe, and suppresses raw guest errors.
        The source validates its own product identity before collecting evidence.
        .PARAMETER Credential
        Appliance guest credential.
        .PARAMETER Kind
        Selected migration predicate.
        .PARAMETER VCenterFqdn
        Connected vCenter managing the source node.
        .PARAMETER VmName
        Configured source VM name.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAutomationMigrationNode -Credential (Get-Credential) -Kind DatabaseHealth -VCenterFqdn 'vc.example.com' -VmName 'vra01'
        .NOTES
        Does not send vIDM credentials or stored certificates back to the caller.
        .OUTPUTS
        [PSCustomObject] Safe node finding.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateSet('DatabaseHealth', 'ExportCapacity', 'VidmConnectivity', 'ImportSizing')] [String]$Kind,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $failure = [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; Detail = 'Could not run the source probe. Verify VMware Tools, guest credentials, and required appliance commands.' }
    try {
        $path = Join-Path -Path $PSScriptRoot -ChildPath 'AriaAutomationMigrationProbe.py'
        $collector = [IO.File]::ReadAllText($path)
        $encodedCollector = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($collector))
        $scriptText = "python3 -c `"import base64; exec(compile(base64.b64decode('$encodedCollector'), 'AriaAutomationMigrationProbe.py', 'exec'))`" '$Kind'"
        $command = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $scriptText -SensitiveScript
        if ($command.Success) {
            $output = [String]$command.ScriptOutput
            $row = ConvertFrom-VcfUpgradePrecheckAutomationMigrationEvidence -Kind $Kind -Output $output -VmName $VmName
            Write-LogMessage -Type DEBUG -Message "Migration probe $Kind on $VmName returned $($output.Length) character(s). $($row.Detail)"
            return $row
        }
    } catch { return $failure }
    return $failure
}
function Invoke-VcfUpgradePrecheckAutomationMigrationCheck {
    <#
        .SYNOPSIS
        Assesses one native migration prerequisite on configured vRA sources.
        .DESCRIPTION
        Applies only to 8.x sources preparing for 9.1. Database, import sizing, and stored vIDM settings are
        read once per source endpoint. Export space is measured on each distinct configured VM.
        .PARAMETER CheckId
        Catalog identity.
        .PARAMETER Context
        Current scan context.
        .PARAMETER DisplayName
        Optional report title.
        .PARAMETER Kind
        Selected migration predicate.
        .PARAMETER VcfDestinationRelease
        Selected destination release or latest.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAutomationMigrationCheck -CheckId 'aria_automation_database_health' -Context (New-VcfUpgradePrecheckContext) -Kind DatabaseHealth -VcfDestinationRelease '9.1.0'
        .NOTES
        Mixed export capacity warns until a qualifying source export node is selected.
        .OUTPUTS
        [Object[]] One result per configured endpoint.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [ValidateSet('DatabaseHealth', 'ExportCapacity', 'VidmConnectivity', 'ImportSizing')] [String]$Kind,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $startedAt = Get-Date
    $argsForResult = @{ CheckId = $CheckId; Area = 'Aria Suite'; Component = 'Aria Automation'; DisplayName = $DisplayName; StartedAt = $startedAt }
    if ($Context.Mode -eq 'VCF9') { return New-VcfUpgradePrecheckResult @argsForResult -Status Skipped -Detail 'This check applies to vRA 8.x sources preparing for Automation 9.1.' -SkipReasonTag 'vRA 8.x migration only' }
    $destination = Resolve-VcfUpgradePrecheckAutomationDestination -Destination $VcfDestinationRelease
    if ([String]::IsNullOrWhiteSpace($destination)) {
        return New-VcfUpgradePrecheckResult @argsForResult -Status Fail -Detail 'Could not resolve the upgrade target. Select a 9.1 release before assessing vRA migration readiness.'
    }
    if (-not (Test-VcfUpgradePrecheckAutomation91Destination -Destination $destination)) {
        return New-VcfUpgradePrecheckResult @argsForResult -Status Skipped -Detail 'This check applies to an Automation 9.1 upgrade target.' -SkipReasonTag 'Automation 9.1 target only'
    }
    $endpoints = @($Context.AriaAutomationEndpoints | Where-Object { $null -ne $_ })
    if ($endpoints.Count -eq 0) { return New-VcfUpgradePrecheckResult @argsForResult -Status Skipped -Detail 'No vRA source endpoint is configured.' -SkipReasonTag 'Aria Automation not deployed' }
    $singleNode = $Kind -ne 'ExportCapacity'
    foreach ($endpoint in $endpoints) {
        $target = [PSCustomObject]@{ Fqdn = $endpoint.Fqdn; ConnectError = $null }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'the 9.1 migration prerequisite' -CheckId $CheckId -Component 'Aria Automation' `
            -Context $Context -DisplayName $DisplayName -Endpoints @($endpoint) -SingleNode:$singleNode -SortVmNames -StartedAt $startedAt -Target $target
        if ($prepared.Result) { $prepared.Result; continue }
        $nodes = $prepared.NodeNames
        $rows = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component 'Aria Automation' -Context $Context -Credential $prepared.Credential -Endpoint $endpoint -NodeCommand 'Invoke-VcfUpgradePrecheckAutomationMigrationNode' -NodeNames $nodes -NodeParameters @{ Kind = $Kind })
        $status = 'Pass'
        $failed = @($rows | Where-Object Status -eq 'Fail').Count
        $passed = @($rows | Where-Object Status -eq 'Pass').Count
        $detail = switch ($Kind) {
            DatabaseHealth { "Collection scope: cluster-wide PostgreSQL roles and the shared EBS audit log, queried once through $($nodes[0]). Other nodes are not queried separately." }
            ImportSizing { "Collection scope: Kubernetes cluster node count and local guest memory, queried through $($nodes[0]) only. Memory on other appliances is not assessed." }
            VidmConnectivity { "Collection scope: stored vIDM settings and connectivity from $($nodes[0]) only. Connectivity from other appliance nodes is not tested." }
            ExportCapacity { '' }
        }
        if ($rows.Count -ne $nodes.Count -or $rows.Count -eq 0) { $status = 'Fail'; $detail = 'Source evidence is incomplete. Verify the configured source VMs and rerun.' }
        elseif ($failed -gt 0) { $status = 'Fail' }
        elseif (@($rows | Where-Object Status -eq 'Warning').Count -gt 0) { $status = 'Warning' }
        if ($Kind -eq 'ExportCapacity') {
            $detail = 'Export capacity is reported per configured node. Confirm the selected export node with the native migration precheck; target datastore capacity is assessed separately.'
            if ($failed -gt 0 -and $passed -gt 0 -and $rows.Count -eq $nodes.Count) { $status = 'Warning'; $detail = "$detail Some nodes lack space or could not be checked. Select a node with a verified Pass before export." }
        }
        $resultOptions = @{}
        $skipped = @($rows | Where-Object Status -eq 'Skipped').Count
        if ($skipped -gt 0 -and $rows.Count -eq $nodes.Count) {
            if ($skipped -eq $rows.Count) {
                $status = 'Skipped'
                $detail = 'Migration measurements were not collected because the detected source versions are outside the supported range. See the source-version details in Results.'
                $resultOptions = @{ Blocking = $false; SkipReasonTag = 'Source version outside migration check scope'; Remediation = 'Review vracli version and the Aria Automation lifecycle check for a supported upgrade path, then rerun these checks on an eligible source.' }
            } elseif ($failed -eq 0) { $status = 'Warning' }
        }
        if ($status -eq 'Fail') { $detail = "$detail A Fail can indicate unavailable evidence; confirm the row detail before applying condition-specific remediation." }
        New-VcfUpgradePrecheckResult @argsForResult @resultOptions -Status $status -TargetComponent $endpoint.Fqdn -Rows $rows -Detail $detail -CompletedAt (Get-Date)
    }
}
#endregion
