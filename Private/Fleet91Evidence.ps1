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
#region VCF 9.1 Fleet Lifecycle evidence
function Get-VcfUpgradePrecheckFleet91PlanComponent {

    <#
        .SYNOPSIS
        Reads a complete Fleet Lifecycle component inventory.
        .DESCRIPTION
        Uses the documented component pagination. Stops on incomplete or inconsistent pages.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Origin
        HTTPS Fleet Lifecycle origin.
        .PARAMETER PlanId
        Optional Fleet Lifecycle upgrade plan ID. Omit to read registered components.
        .PARAMETER Token
        Fleet Lifecycle bearer token.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91PlanComponent -Origin 'https://fleet.example.com' -PlanId $planId -Token $token
        .OUTPUTS
        [PSObject[]] Plan components.
        .NOTES
        Plan and registered component lists use different response fields.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [Uri]$Origin,
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    $components = [Collections.Generic.List[PSObject]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $pageSize = 100
    $maxPages = 50
    $total = $null
    for ($page = 1; $page -le $maxPages; $page++) {
        $path = "/fleet-lcm/v1/components?pageNumber=$page&pageSize=$pageSize"
        if ($PlanId -ne [Guid]::Empty) {
            $path = "/fleet-lcm/v1/upgrade-plans/$($PlanId.ToString('D'))?componentsPageNumber=$page&componentsPageSize=$pageSize"
        }
        $response = Invoke-RestMethod -Uri ([Uri]::new($Origin, $path)) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        $elements = $response.components
        $metadata = $response.pageMetadata
        if ($PlanId -ne [Guid]::Empty) {
            if ($response.id -isnot [String] -or $response.id -ne $PlanId.ToString('D')) {
                throw [IO.InvalidDataException]::new('Fleet Lifecycle returned a different upgrade plan.')
            }
            $elements = $response.components.elements
            $metadata = $response.components.pageMetadata
        }
        if ($elements -isnot [Collections.IList] -or
            ($metadata.pageNumber -isnot [Int] -and $metadata.pageNumber -isnot [Long]) -or
            $metadata.pageNumber -ne $page -or ($metadata.totalElements -isnot [Int] -and $metadata.totalElements -isnot [Long]) -or
            $metadata.totalElements -lt 0 -or $metadata.totalElements -gt $pageSize * $maxPages) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned invalid component pagination.')
        }
        if ($null -eq $total) { $total = $metadata.totalElements }
        if ($metadata.totalElements -ne $total -or $elements.Count -gt $pageSize) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle component pagination changed during collection.')
        }
        foreach ($component in $elements) {
            if ($component.id -isnot [String] -or [String]::IsNullOrWhiteSpace($component.id) -or -not $seen.Add($component.id)) {
                throw [IO.InvalidDataException]::new('Fleet Lifecycle returned missing or repeated component IDs.')
            }
            $components.Add($component)
        }
        if ($components.Count -eq $total) { return $components.ToArray() }
        if ($components.Count -gt $total -or $elements.Count -eq 0) { break }
    }
    throw [IO.InvalidDataException]::new('Fleet Lifecycle returned an incomplete component list.')
}
function Get-VcfUpgradePrecheckFleet91StagingFinding {

    <#
        .SYNOPSIS
        Explains a package retrieval or template upload failure from a saved task.
        .PARAMETER ComponentType
        Native type of the selected upgrade component.
        .PARAMETER DiagnosticId
        Native identifiers from the failed task message.
        .PARAMETER Message
        Text from the same native finding.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91StagingFinding -ComponentType VSP -DiagnosticId 'VCFMS-PUSH-TEMPLATE-001'
        .NOTES
        Exposes only validated artifact filenames. The caller verifies the failed task and selected plan.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$ComponentType,
        [Parameter()] [AllowEmptyCollection()] [String[]]$DiagnosticId = @(),
        [Parameter()] [AllowEmptyString()] [String]$Message = ''
    )

    if ($ComponentType -eq 'VSP' -and ('VCFMS-PUSH-TEMPLATE-001' -in $DiagnosticId -or
        $Message -match '\bFailed to upload the template to vCenter\b[^\r\n]{0,200}\[VCFMS-PUSH-TEMPLATE-001\]')) {
        return 'The saved Runtime task could not upload its template to vCenter. From the Runtime control-plane node, verify TCP port 443 to the ESX hosts in its hosting cluster. Correct the failed network path, then retry staging. [Open a Broadcom Support case and reference KB 453406](https://knowledge.broadcom.com/external/article/142884)'
    }
    if ($ComponentType -eq 'OPS' -and $Message -match '(?i)(?<![\w.-])(?<Artifact>APUAT-for-[0-9][0-9.-]{1,100}\.pak)\b') {
        $artifact = $Matches.Artifact
        if ($Message -match '\bHTTP(?: status(?: code)?)?\s*:?\s*404\b|\b404 Not Found\b') {
            return "The saved Operations precheck could not retrieve $artifact. Verify that the required assessment package is in the configured depot. Mirror the missing package and repeat the precheck. [Restore the assessment package (KB 456189)](https://knowledge.broadcom.com/external/article/456189)"
        }
    }
    if ($ComponentType -eq 'OPS_NETWORKS' -and $Message -match '(?i)\bError downloading binary:\s*(?<Artifact>VCF-Operations-for-networks\.[0-9][0-9.-]{1,80}\.precheck\.bundle)\b') {
        $artifact = $Matches.Artifact
        return "The saved Networks precheck could not download $artifact. Verify the package at the configured depot. If you use IIS and the file exists, check the .bundle MIME type before retrying. [Restore Networks precheck downloads (KB 457040)](https://knowledge.broadcom.com/external/article/457040)"
    }
}
function Get-VcfUpgradePrecheckFleet91BackupFinding {
    <#
        .SYNOPSIS
        Identifies documented backup failures in a failed Fleet precheck or subtask.
        .PARAMETER ComponentType
        Component type from the selected plan.
        .PARAMETER DiagnosticId
        Native IDs from the same failure.
        .PARAMETER Message
        Native message text from the same failure.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91BackupFinding -ComponentType VCD_MIGRATOR -DiagnosticId 'com.vmware.vcfms.backup.SftpNotConfigured'
        .NOTES
        The caller verifies the task and error status. Returns static guidance without backup paths or credentials.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyString()] [String]$ComponentType,
        [Parameter()] [AllowEmptyCollection()] [String[]]$DiagnosticId = @(),
        [Parameter()] [AllowEmptyString()] [String]$Message = ''
    )

    if ($ComponentType -ceq 'VIDB' -and
        $Message -match '\b(?:no alternative certificate subject name matches target hostname|certificate is not valid for)\s+[''"]?pgbackup-vidb-postgres-instance\.vidb-external\.svc\.cluster\.local(?![\w.-])') {
        return 'The Identity Broker database backup reports a certificate name mismatch. Verify the certificate presented by the PostgreSQL backup service. Follow the supported certificate rotation procedure, then confirm a successful backup. [Restore Identity Broker database backups (KB 443584)](https://knowledge.broadcom.com/external/article/443584/database-backup-failed-for-component-vid.html)'
    }
    if ($ComponentType -ceq 'VCD_MIGRATOR' -and 'com.vmware.vcfms.backup.SftpNotConfigured' -cin $DiagnosticId) {
        return 'The Migration Service Engine backup reports an invalid SFTP destination. Correct the destination in VCF Management > Backup & Restore. Verify that an Automation backup completes. If the Migration Service Engine upgrade remains unavailable, contact Broadcom Support. [Open a Broadcom Support case and reference KB 467147](https://knowledge.broadcom.com/external/article/142884)'
    }
    if ($ComponentType -cnotin 'VSP', 'VCFA', 'VCF_SDDC_LCM', 'VCF_FLEET_LCM', 'VIDB', 'VCD_MIGRATOR', 'OPS_LOGS') { return }
    if (('com.vmware.vcfms.system.precheck.backup.FailedCopyTestFile' -cin $DiagnosticId -or
            $Message -match '\[VCFMS-PRECHECK-BACKUP-CONFIG-002\]') -and $Message -match '\bknownhosts:\s*key mismatch\b') {
        return 'The backup precheck reports that the SFTP host key differs from the trusted key. Verify the destination and its host key with your backup administrator. Use the verified destination and confirm a successful backup. [Resolve the SFTP host-key mismatch (KB 454215)](https://knowledge.broadcom.com/external/article/454215/error-vcfmsprecheckbackupconfig002-durin.html)'
    }
    if ($Message -match '\bno common algorithm for key exchange\b' -and
        ('VSP-PRECHECK-BACKUP-CONFIG-008' -cin $DiagnosticId -or $Message -match '\[VSP-PRECHECK-BACKUP-CONFIG-008\]')) {
        return 'The backup precheck reports that the Runtime and SFTP server could not agree on a key exchange algorithm. Ask your backup administrator to configure a supported SSH key exchange algorithm. Confirm a successful backup before retrying the upgrade. [Open a Broadcom Support case and reference KB 464272](https://knowledge.broadcom.com/external/article/142884)'
    }
}
function Get-VcfUpgradePrecheckFleet91KnownBlocker {

    <#
        .SYNOPSIS
        Identifies documented blockers in a failed native Fleet precheck.
        .DESCRIPTION
        Uses exact health check and failure signatures. Returns static remediation without exposing native message arguments.
        .PARAMETER ComponentType
        Native component type of the failed plan step.
        .PARAMETER Check
        Native precheck entries collected from the selected task.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91KnownBlocker -ComponentType VSP -Check $checks
        .NOTES
        The caller verifies the selected plan, task identity, and terminal task state.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Check,
        [Parameter()] [AllowEmptyString()] [String]$ComponentType
    )

    $stage = @{
        VSP = 'VCF Services Runtime'; VCFA = 'VCF Automation'; VCF_SDDC_LCM = 'SDDC Lifecycle'
        VCF_FLEET_LCM = 'Fleet Lifecycle'; OPS = 'VCF Operations'; OPS_NETWORKS = 'VCF Operations for Networks'
        VCD_MIGRATOR = 'Migration service engine'; OPS_LOGS = 'Log Management'; VIDB = 'Identity Broker'
    }[$ComponentType]
    if (-not $stage) { return }
    $postgresDiskFailure = '^Database disk usage \([^\r\n]{1,160}\) exceeds the maximum allowed threshold \(10% free\)\. \[VSP-PRECHECK-POSTGRES-DISK-002\]\.?$'
    foreach ($entry in $Check) {
        if ($entry.status -ne 'FAILED' -or $entry.issue.type -ne 'ERROR') { continue }
        $message = $entry.issue.message
        $details = @($entry.id, $entry.issue.id, $message.defaultMessage, $message.localizedMessage, $message.default, $message.localized)
        if ($message.args -is [Collections.IDictionary]) { $details += @($message.args.Values) }
        elseif ($message.args -is [PSCustomObject]) { $details += @($message.args.PSObject.Properties.Value) }
        elseif ($message.args -is [Collections.IList]) { $details += @($message.args) }
        $text = ($details | Where-Object { $_ -is [String] -and $_.Length -le 4096 }) -join ' '
        $nativeIds = @($entry.id, $entry.issue.id, $message.id)
        $backup = Get-VcfUpgradePrecheckFleet91BackupFinding -ComponentType $ComponentType -DiagnosticId $nativeIds -Message $text
        if ($backup) { [PSCustomObject]@{ Stage = $stage; Finding = $backup } }
        $staging = Get-VcfUpgradePrecheckFleet91StagingFinding -ComponentType $ComponentType -DiagnosticId $nativeIds -Message $text
        if ($staging) { [PSCustomObject]@{ Stage = $stage; Finding = $staging } }
        if ($ComponentType -eq 'VCFA') {
            if ('com.broadcom.vcfa.upgrade.90.application.check.test-application-01-9x-fips' -in $nativeIds) {
                [PSCustomObject]@{ Stage = $stage; Finding = 'The native precheck reports that an external integration failed Federal Information Processing Standards (FIPS) validation. Open the saved result to identify the integration. Correct its endpoint or certificate validation, then rerun the native precheck. [Resolve Automation integration validation (KB 446198)](https://knowledge.broadcom.com/external/article/446198/vcf-automation-upgrade-to-9x-fails-fips.html)' }
            }
            if ('com.vmware.vcfms.infrastructure.ipam.PoolExhausted' -in $nativeIds -or
                ('VCFMS-HEALTH-002' -in $nativeIds -and $text -match "\bIP address pool '[^']{1,128}' is exhausted\b")) {
                [PSCustomObject]@{ Stage = $stage; Finding = 'The saved Automation precheck reports that the node IP pool ran out of addresses. Check current allocations and exclusions. Expand the pool if it has no free address for the temporary upgrade node, then rerun the native precheck. [Restore Automation node IP capacity (KB 459549)](https://knowledge.broadcom.com/external/article/459549)' }
            }
        }
        if ($ComponentType -in @('VSP', 'VCFA', 'VCF_SDDC_LCM', 'VCF_FLEET_LCM') -and
            $text -match '\b(?:VCFMS-HEALTH-002|LCMVMSP10035)\b' -and
            $text -match '\blogging-operator-fluentd(?:-\d+)?\b[\s:''"]*(?:wrong resource state|(?:readiness probe|readiness check) failed)') {
            $article = if ($ComponentType -eq 'VCFA') { '438093' } else { '449078' }
            [PSCustomObject]@{ Stage = $stage; Finding = "The native precheck reports that Fluentd is not ready. Check the affected workload’s buffer count and log destination. Follow the KB if you confirm buffer exhaustion, then rerun the native precheck. [Restore Fluentd readiness (KB $article)](https://knowledge.broadcom.com/external/article/$article)" }
        }
        if ($ComponentType -in 'VSP', 'VCF_SDDC_LCM', 'VCF_FLEET_LCM' -and
            $text -match '\bplatform-vmsp-platform-validate-resources-vsphere-resources\b') {
            if ($text -match '\b(?:vim\.)?ResourcePool:resgroup-\d+\b[\s''"]*(?:has already been deleted|has not been completely created|\bManagedObjectNotFound\b)') {
                [PSCustomObject]@{ Stage = $stage; Finding = 'Native precheck confirmed a stale Runtime resource-pool reference. In the owning vCenter, recreate the intended pool and record its new object ID. Back up the Runtime configuration and follow the KB to update the reference. Wait for the node rollout to finish, then rerun the precheck. [Repair the Runtime resource-pool reference (KB 453436)](https://knowledge.broadcom.com/external/article/453436)' }
            }
            if ($text -match '\b(?:vim\.)?Datastore:datastore-\d+\b[\s''"]*(?:has already been deleted|has not been completely created|\bManagedObjectNotFound\b)') {
                [PSCustomObject]@{ Stage = $stage; Finding = 'Native precheck confirmed a stale Runtime datastore reference. Verify the intended datastore and Runtime template in the owning vCenter. Back up the Runtime configuration and use the KB to update the reference. Wait for rollout to complete, then rerun the precheck. [Repair the Runtime datastore reference (KB 450221)](https://knowledge.broadcom.com/external/article/450221)' }
            }
            if ($text -match '\b(?:ClusterComputeResource:domain-c\d+|DistributedVirtualPortgroup:dvportgroup-\d+)\b[\s''"]*(?:has already been deleted|has not been completely created|\bManagedObjectNotFound\b)') {
                [PSCustomObject]@{ Stage = $stage; Finding = 'Native precheck confirmed a stale Runtime cluster or distributed port-group reference. Verify the intended objects in the owning vCenter, back up the Runtime configuration, and follow the KB to correct the placement references. Wait for rollout to complete, then rerun the precheck. [Repair Runtime placement references (KB 452124)](https://knowledge.broadcom.com/external/article/452124)' }
            }
        }
        if ($ComponentType -eq 'VCD_MIGRATOR' -and
            ('VSP-PRECHECK-POSTGRES-DISK-002' -cin $nativeIds -or ($details -cmatch $postgresDiskFailure))) {
            [PSCustomObject]@{ Stage = $stage; Finding = 'The saved Migration Service Engine precheck reports that PostgreSQL failed the 10% free-space requirement. Check free space on the PostgreSQL data volume. Back up the deployment and confirm that the storage class supports expansion before increasing capacity. Verify database health, then rerun the precheck. [Restore PostgreSQL free space (KB 467384)](https://knowledge.broadcom.com/external/article/467384)' }
        }
        if ($ComponentType -in 'VCD_MIGRATOR', 'OPS_LOGS' -and
            $text -match '\bplatform-vmsp-platform-platform-snapshots-snapshot\b' -and
            $text -match '\b(?:vim\.)?VirtualMachine:vm-\d+\b[\s''"]*(?:has already been deleted|has not been completely created|\bManagedObjectNotFound\b)') {
            [PSCustomObject]@{ Stage = $stage; Finding = 'Native snapshot validation confirmed a stale VM reference. In the owning vCenter, verify the current VM identity and compare it with the Runtime snapshot reference. Review KB 457117 with Broadcom Support before correcting the reference, then rerun the native precheck. [Open a Broadcom Support case and reference KB 457117](https://knowledge.broadcom.com/external/article/142884)' }
        }
        if ($text -match '\bsvc-vcf-sddc-lcm-(?<AccountTarget>VCENTER|SDDC_MANAGER)-[A-Za-z0-9-]+\b') {
            $accountTarget = if ($Matches.AccountTarget -eq 'VCENTER') { 'vCenter' } else { 'SDDC Manager' }
            if ($text -match '\bInvalidLogin\b|incorrect user name or password|\bpassword\s+(?:expired|has expired)\b|\b401 Unauthorized\b') {
                [PSCustomObject]@{ Stage = $stage; Finding = "Native precheck confirmed that the SDDC Lifecycle service account cannot authenticate to $accountTarget. Contact Broadcom Support for the $accountTarget recovery procedure in KB 450375. After recovery, verify the integration and rerun the native precheck." }
            }
        } elseif ($ComponentType -in @('VSP', 'VCFA') -and $text -match '\b(?:platform-vmsp-platform-)?platform-vc-serviceaccount-http\b' -and
            $text -match 'Unexpected status code:\s*401\s+expected:\s*200|\b401 Unauthorized\b') {
            [PSCustomObject]@{ Stage = $stage; Finding = "Native precheck confirmed that $stage cannot authenticate its vCenter service account. Verify the account and certificate identity, then use the KB remediation procedure on the affected deployment. Rerun the native precheck. [Verify or repair the vCenter service account (KB 448804)](https://knowledge.broadcom.com/external/article/448804)" }
        }
    }
}
function Test-VcfUpgradePrecheckFleet91Downgrade {
    <#
        .SYNOPSIS
        Determines whether comparable component versions select an older 9.1 target.
        .PARAMETER SourceVersion
        Current version of the selected plan component.
        .PARAMETER TargetVersion
        Target version of the same plan component.
        .EXAMPLE
        Test-VcfUpgradePrecheckFleet91Downgrade -SourceVersion '9.1.1.0200.25801981' -TargetVersion '9.1.1.0.25713940'
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$SourceVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$TargetVersion
    )

    $pattern = [Regex]'\A(?<Release>9\.1\.\d{1,3}\.\d{1,6})(?:[.-](?<Build>\d{7,10}))?\z'
    $source = $pattern.Match($SourceVersion)
    $target = $pattern.Match($TargetVersion)
    if (-not $source.Success -or -not $target.Success) { return $false }
    $sourceRelease = [Version]$source.Groups['Release'].Value
    $targetRelease = [Version]$target.Groups['Release'].Value
    if ($targetRelease -ne $sourceRelease) { return ($targetRelease -lt $sourceRelease) }
    return ($target.Groups['Build'].Success -and $source.Groups['Build'].Success -and
        [Int64]$target.Groups['Build'].Value -lt [Int64]$source.Groups['Build'].Value)
}
function Get-VcfUpgradePrecheckFleet91SavedUpgradeBackup {
    <#
        .SYNOPSIS
        Reads backup errors from a failed upgrade referenced by the selected Fleet plan.
        .PARAMETER Component
        Component record from the selected plan.
        .PARAMETER Connection
        Authenticated Fleet Lifecycle session.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91SavedUpgradeBackup -Component $component -Connection $connection
        .NOTES
        Reads only failed Migration Service Engine and Identity Broker upgrade tasks referenced by the plan.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Component,
        [Parameter(Mandatory)] [PSObject]$Connection
    )

    $type = [String]$Component.type
    if ($type -cnotin 'VCD_MIGRATOR', 'VIDB' -or $Component.upgrade.status -cne 'FAILED') { return }
    $taskId = [Guid]::Empty
    if (-not [Guid]::TryParse([String]$Component.upgrade.taskId, [Ref]$taskId) -or
        $taskId -eq [Guid]::Empty -or $taskId.ToString('D') -ieq $Component.precheck.taskId) { return }
    $row = [PSCustomObject]@{
        Component = $type; Fqdn = [String]$Component.fqdn
        SourceVersion = [String]$Component.version; TargetVersion = [String]$Component.targetVersion
        TaskId = $taskId.ToString('D'); NativeState = 'Unverified'; Status = 'Warning'
        Finding = 'Could not verify backup evidence in the saved upgrade task. Check the task in Fleet Lifecycle.'
    }
    try {
        $task = Invoke-VcfUpgradePrecheckFleet91Get -Connection $Connection -Path "/fleet-lcm/v1/tasks/$taskId"
        if ($task.id -ine $row.TaskId -or $task.status -cne 'FAILED' -or
            ($task.resourceId -and $Component.id -and $task.resourceId -ine $Component.id)) { return $row }
    } catch {
        return $row
    }
    $findings = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $pending = [Collections.Generic.Queue[PSObject]]::new()
    $pending.Enqueue($task)
    for ($visited = 0; $pending.Count -gt 0 -and $visited -lt 5000; $visited++) {
        $current = $pending.Dequeue()
        if ($current.status -cne 'FAILED') { continue }
        foreach ($child in (@($current.subTasks) + @($current.steps))) {
            if ($null -ne $child) { $pending.Enqueue($child) }
        }
        foreach ($message in @($current.messages | Where-Object level -CEQ 'ERROR')) {
            $descriptions = @($message.message.defaultMessage, $message.message.localizedMessage) |
                Where-Object { $_ -is [String] -and $_.Length -le 4096 }
            $finding = Get-VcfUpgradePrecheckFleet91BackupFinding -ComponentType $type -DiagnosticId @([String]$message.message.id) -Message ($descriptions -join ' ')
            if ($finding) { [Void]$findings.Add($finding) }
        }
    }
    if ($findings.Count -eq 0) {
        if ($pending.Count -gt 0) {
            $row.Finding = 'Could not verify every backup result in the saved upgrade task. Open the task for the full report.'
            return $row
        }
        return
    }
    $row.NativeState = 'Upgrade failed'
    $row.Status = 'Fail'
    $row.Finding = ($findings | Sort-Object) -join ' '
    $stage = if ($type -ceq 'VIDB') { 'Identity Broker' } else { 'Migration service engine' }
    $row | Add-Member -NotePropertyName BlockedUpgradeSteps -NotePropertyValue @($stage)
    return $row
}
function Get-VcfUpgradePrecheckFleet91NativeFinding {

    <#
        .SYNOPSIS
        Reads a component precheck referenced by the selected upgrade plan.
        .DESCRIPTION
        Reports native failures and warnings for the selected plan. Missing results stay unverified.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when explicitly selected.
        .PARAMETER Component
        Component record from the selected plan.
        .PARAMETER Origin
        HTTPS Fleet Lifecycle origin.
        .PARAMETER Service
        Owning native Fleet or SDDC Lifecycle API.
        .PARAMETER Token
        Lifecycle bearer token.
        .EXAMPLE
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin 'https://fleet.example.com' -Token $token
        .OUTPUTS
        [PSCustomObject] Component precheck evidence.
        .NOTES
        The report includes the native finding IDs and omits raw workflow inputs.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Component,
        [Parameter(Mandatory = $true)] [Uri]$Origin,
        [Parameter()] [ValidateSet('fleet-lcm', 'sddc-lcm')] [String]$Service = 'fleet-lcm',
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    $row = [PSCustomObject]@{
        Component = [String]$Component.type; Fqdn = [String]$Component.fqdn
        SourceVersion = [String]$Component.version; TargetVersion = [String]$Component.targetVersion
        TaskId = ''; NativeState = 'Unverified'; Status = 'Warning'; Finding = 'Run the precheck for this component in the selected plan.'
    }
    if ($Service -eq 'fleet-lcm' -and $Component.status -ne 'ON_TARGET' -and
        (Test-VcfUpgradePrecheckFleet91Downgrade -SourceVersion $row.SourceVersion -TargetVersion $row.TargetVersion)) {
        $row.Status = 'Fail'
        $row.NativeState = 'Older target selected'
        $row.Finding = 'Open the selected plan in Build > Lifecycle > VCF Management > Upgrade. In Customize Patch Versions, choose a supported forward upgrade for this component. Save the plan and rerun its native precheck. [Correct an older Fleet patch target (KB 454286)](https://knowledge.broadcom.com/external/article/454286)'
        return $row
    }
    if ($Component.status -eq 'INELIGIBLE') {
        $row.Status = 'Fail'
        $row.Finding = 'Fleet Lifecycle marks the component ineligible. Review the plan before upgrading.'
        return $row
    }
    if ($Component.status -eq 'ON_TARGET') {
        $row.NativeState = 'On target'
        $row.Finding = 'The plan reports that this component is on target.'
        $row.Status = 'Pass'
        return $row
    }
    $taskId = [Guid]::Empty
    if (-not [Guid]::TryParse([String]$Component.precheck.taskId, [Ref]$taskId)) {
        if ($Component.type -eq 'OPS_LOGS' -and $Component.version -match '^9\.0\.') {
            $row.Finding = 'Review the inline Log Management validation during deployment. See KB 442588.'
        }
        return $row
    }

    $row.TaskId = $taskId.ToString('D')
    try {
        $task = Invoke-RestMethod -Uri ([Uri]::new($Origin, "/$Service/v1/tasks/$($row.TaskId)")) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 -SkipCertificateCheck:$AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        if ($task.id -ne $row.TaskId -or $task.status -notin @('PENDING', 'SCHEDULED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELED') -or
            ($Component.precheck.status -and $task.status -ne $Component.precheck.status) -or
            ($Service -eq 'sddc-lcm' -and $Component.type -ne 'Fleet import' -and $task.type -ne 'PRECHECK') -or
            ($Component.type -eq 'Fleet import' -and $task.type -ne 'IMPORT' -and $task.name -notmatch '(?i)^import(?:_|$)')) {
            throw [IO.InvalidDataException]::new('Fleet Lifecycle returned a different precheck task or state.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Origin.Host -Evidence "saved precheck task $($row.TaskId)"
        if ($outage) {
            $row.Status = $outage.Status
            $row.Finding = "$($outage.Detail) $($outage.Remediation)"
        } else {
            $row.Status = 'Error'
            $row.Finding = 'Could not verify the saved precheck task. Refresh the selected plan and retry.'
        }
        return $row
    }
    $row.NativeState = $task.status
    $nativeTasks = [Collections.Generic.Queue[PSObject]]::new()
    $nativeTasks.Enqueue($task)
    $nativeChecks = [Collections.Generic.List[PSObject]]::new()
    $failedTaskChecks = [Collections.Generic.List[PSObject]]::new()
    $messageIds = [Collections.Generic.List[String]]::new()
    $stageFailures = [Collections.Generic.List[String]]::new()
    $stagingFindings = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $backupFindings = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $maxNativeTasks = 5000
    $visited = 0
    $hasFailedTask = $false
    while ($nativeTasks.Count -gt 0 -and $visited -lt $maxNativeTasks) {
        $current = $nativeTasks.Dequeue()
        $visited++
        if ($current.status -eq 'FAILED') { $hasFailedTask = $true }
        foreach ($child in @($current.subTasks | Where-Object { $_ })) { $nativeTasks.Enqueue($child) }
        foreach ($check in @($current.result.precheckGroups | ForEach-Object { $_.prechecks } | Where-Object { $_ })) {
            $nativeChecks.Add($check)
            if ($current.status -eq 'FAILED') { $failedTaskChecks.Add($check) }
        }
        foreach ($message in @($current.messages | Where-Object level -in @('WARN', 'WARNING', 'ERROR'))) {
            if ($message.message.id) { $messageIds.Add([String]$message.message.id) }
            if ($task.status -eq 'FAILED' -and $current.status -eq 'FAILED' -and $message.level -eq 'ERROR') {
                $messageText = ''
                if ($message.message.defaultMessage -is [String] -and $message.message.defaultMessage.Length -le 4096) {
                    $messageText = $message.message.defaultMessage
                    $stageFailures.Add($messageText)
                }
                $staging = Get-VcfUpgradePrecheckFleet91StagingFinding -ComponentType $row.Component -DiagnosticId @([String]$message.message.id) -Message $messageText
                if ($staging) { $null = $stagingFindings.Add($staging) }
                $backup = Get-VcfUpgradePrecheckFleet91BackupFinding -ComponentType $row.Component -DiagnosticId @([String]$message.message.id) -Message $messageText
                if ($backup) { $null = $backupFindings.Add($backup) }
            }
        }
    }
    $checks = $nativeChecks.ToArray()
    $issues = @($checks | ForEach-Object { $_.issue } | Where-Object { $_ })
    $ids = @((@($issues.id) + $messageIds.ToArray()) | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,160}$' } | Select-Object -Unique -First 15)
    if ($hasFailedTask -or $checks.status -contains 'FAILED' -or $issues.type -contains 'ERROR') { $row.Status = 'Fail' }
    elseif ($task.status -eq 'SUCCEEDED' -and ($checks.Count -gt 0 -or $Component.type -eq 'Fleet import') -and $issues.Count -eq 0 -and $messageIds.Count -eq 0 -and $nativeTasks.Count -eq 0 -and @($checks | Where-Object status -ne 'SUCCEEDED').Count -eq 0) { $row.Status = 'Pass' }
    $row.Finding = 'Open the saved task to review component findings and remediation.'
    if ($nativeTasks.Count -gt 0) {
        $row.Finding = 'The saved task contains more results than this check can verify. Open the task for the full report.'
    }
    if ($ids.Count -gt 0) { $row.Finding = $ids -join ', ' }
    if ($task.status -eq 'FAILED' -and $row.Status -eq 'Fail') {
        $blockers = @(Get-VcfUpgradePrecheckFleet91KnownBlocker -Check $failedTaskChecks.ToArray() -ComponentType $row.Component)
        if ($blockers.Count -gt 0) {
            $row.Finding = "$($row.Finding) $(@($blockers.Finding | Select-Object -Unique) -join ' ')"
            $row | Add-Member -NotePropertyName BlockedUpgradeSteps -NotePropertyValue @($blockers.Stage | Select-Object -Unique)
        }
        $additionalStaging = @((@($stagingFindings) + @($backupFindings)) | Where-Object { $_ -cnotin $blockers.Finding } | Sort-Object -Unique | Select-Object -First 15)
        if ($additionalStaging.Count -gt 0) { $row.Finding += " $($additionalStaging -join ' ')" }
        if ($row.Component -eq 'Fleet import') {
            $row.Finding += " $(Get-VcfUpgradePrecheckFleet91ImportFailure -Message $stageFailures.ToArray() -Service $Service)"
        }
        if ($row.Component -eq 'VCFA' -and $stageFailures -match '(?i)maximum number of allowed instances\s*\(1\)\s*for component type VCFA already exists in inventory') {
            $row.Finding += ' The saved task reports an existing Automation inventory entry. Confirm that the entry is stale and contact Broadcom Support before cleanup. [Recover Automation inventory sync (KB 458154)](https://knowledge.broadcom.com/external/article/458154)'
        }
    }
    if ($Component.type -eq 'OPS_NETWORKS' -and $row.Status -eq 'Fail') {
        if ($ids -contains 'JournalNodeSyncCheckTask' -or $ids -contains 'HBaseHdfsHealthCheckTask') {
            $row.Finding += '. Review HBase, HDFS, and JournalNode health on the affected platform nodes. Verify the cluster is healthy before rerunning the native precheck.'
        }
        if ($ids -contains 'BootPartitionSizeCheckTask') {
            $row.Finding += '. Verify /boot capacity on the affected node and contact Broadcom Support if the legacy boot partition is undersized (KB 372215).'
        }
        if ($ids -contains 'DiskCheckTask' -or $ids -contains 'DiskUtilizationCheckTask') {
            $row.Finding += '. Identify the full or undersized guest filesystem in the saved result. Review appliance storage and verify free space on the affected node (KB 464295).'
        }
        if ($ids -contains 'system.health.status.check') {
            $row.Finding += '. Review Settings > Infrastructure and Support. If a 9.1 XL platform reports insufficient storage, verify its disk capacity (KB 454602).'
        }
    }
    return $row
}
function Invoke-VcfUpgradePrecheckFleet91Evidence {

    <#
        .SYNOPSIS
        Reviews existing VCF 9.1 Fleet Lifecycle component registrations and prechecks.
        .DESCRIPTION
        Compares saved VCF 9.0 import identities with the Fleet inventory and reads results for an exact upgrade plan.
        Reports 9.1.2 patch order when the plan selects a 9.1.2 destination for a 9.1.0.x or 9.1.1.x component.
        Applies the resolved PowerCLI TLS policy to all evidence requests.
        .PARAMETER ExpectedComponent
        Rows from the VCF Fleet Manager Import Readiness check in the same fleet. New rows include the import endpoint.
        .PARAMETER FleetUri
        HTTPS origin for the VCF 9.1 lifecycle service.
        .PARAMETER ImportTaskId
        Optional exact Fleet Lifecycle import task ID.
        .PARAMETER ImportTaskService
        Service that owns the import task. For SDDC Lifecycle, use its HTTPS origin and review the import task separately.
        .PARAMETER PlanId
        Optional Fleet Lifecycle upgrade plan ID.
        .PARAMETER SddcTaskId
        Exact saved SDDC Lifecycle precheck task ID. Use the SDDC Lifecycle origin for this mode.
        .PARAMETER Token
        Fleet Lifecycle bearer token with read access.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckFleet91Evidence -FleetUri 'https://fleet.example.com' -PlanId $planId -Token $token
        .OUTPUTS
        [PSCustomObject] One row per expected import or planned component and applicable plan guidance.
        .NOTES
        The command reads saved results. The plan must already exist and prechecks must run in Fleet Lifecycle.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [PSObject[]]$ExpectedComponent = @(),
        [Parameter(Mandatory = $true)] [Uri]$FleetUri,
        [Parameter()] [Guid]$ImportTaskId = [Guid]::Empty,
        [Parameter()] [ValidateSet('fleet-lcm', 'sddc-lcm')] [String]$ImportTaskService = 'fleet-lcm',
        [Parameter()] [Guid]$PlanId = [Guid]::Empty,
        [Parameter()] [Guid]$SddcTaskId = [Guid]::Empty,
        [Parameter(Mandatory = $true)] [SecureString]$Token
    )

    if (-not $FleetUri.IsAbsoluteUri -or $FleetUri.Scheme -ne 'https' -or $FleetUri.UserInfo -or
        $FleetUri.AbsolutePath -ne '/' -or $FleetUri.Query -or $FleetUri.Fragment) {
        throw [ArgumentException]::new('Enter the HTTPS Fleet Lifecycle origin without a path, query, or credentials.')
    }
    $hasFleetSelection = $ExpectedComponent.Count -gt 0 -or $PlanId -ne [Guid]::Empty -or $ImportTaskId -ne [Guid]::Empty
    if ($SddcTaskId -ne [Guid]::Empty -and $hasFleetSelection) {
        throw [ArgumentException]::new('Run the SDDC task review separately from Fleet plan and registration reviews.')
    }
    if ($SddcTaskId -eq [Guid]::Empty -and -not $hasFleetSelection) {
        throw [ArgumentException]::new('Supply a lifecycle task ID, an upgrade plan ID, or expected Fleet component rows.')
    }
    if ($ImportTaskService -eq 'sddc-lcm' -and ($ImportTaskId -eq [Guid]::Empty -or $PlanId -ne [Guid]::Empty -or $ExpectedComponent.Count -gt 0)) {
        throw [ArgumentException]::new('Review the SDDC Lifecycle import task separately from Fleet plans and registrations.')
    }

    $allowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls
    if ($SddcTaskId -ne [Guid]::Empty) {
        $component = [PSCustomObject]@{ type = 'SDDC Lifecycle'; precheck = @{ taskId = $SddcTaskId } }
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Service 'sddc-lcm' -Token $Token -AllowInsecureTls:$allowInsecureTls
        return
    }
    if ($ImportTaskId -ne [Guid]::Empty) {
        $component = [PSCustomObject]@{ type = 'Fleet import'; precheck = @{ taskId = $ImportTaskId } }
        Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Service $ImportTaskService -Token $Token -AllowInsecureTls:$allowInsecureTls
    }
    if ($ExpectedComponent.Count -gt 0) {
        $inventory = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $FleetUri -Token $Token -AllowInsecureTls:$allowInsecureTls)
        $expectedKeys = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($expected in $ExpectedComponent) {
            $fqdn = ([String]$expected.Fqdn).TrimEnd('.')
            $importEndpoint = ([String]$expected.ImportEndpoint).TrimEnd('.')
            if (-not $importEndpoint) { $importEndpoint = $fqdn }
            $type = [String]$expected.ComponentType
            $address = $null
            if ([Net.IPAddress]::TryParse($importEndpoint, [Ref]$address)) { $importEndpoint = $address.ToString() }
            if ($type -notin @('OPS', 'VCFA', 'OPS_NETWORKS', 'OPS_LOGS', 'VIDB') -or
                [Uri]::CheckHostName($importEndpoint) -eq 'Unknown' -or -not $expectedKeys.Add("$type/$importEndpoint")) {
                throw [ArgumentException]::new('Each expected component needs a unique Fleet component type and import endpoint.')
            }
            $registered = @($inventory | Where-Object {
                if ($_.componentType -ne $type) { return $false }
                if (([String]$_.fqdn).TrimEnd('.') -ieq $importEndpoint) { return $true }
                if (-not $expected.ImportEndpoint) { return $false }
                foreach ($node in @($_.nodes)) {
                    if (([String]$node.fqdn).TrimEnd('.') -ieq $importEndpoint) { return $true }
                    $nodeAddress = $null
                    if ($address -and [Net.IPAddress]::TryParse([String]$node.ipAddress, [Ref]$nodeAddress) -and $address.Equals($nodeAddress)) { return $true }
                }
                return $false
            })
            $status = 'Pass'
            $finding = 'Registered in Fleet Lifecycle.'
            if ($registered.Count -ne 1) {
                $status = 'Fail'
                $finding = 'Fleet Lifecycle reports a missing or repeated registration. Review the component import task. See KB 441858.'
            }
            if ($registered.Count -eq 1 -and $type -eq 'OPS_NETWORKS') {
                $versions = @($registered[0].nodes | ForEach-Object { $_.version } | Where-Object { $_ } | Sort-Object -Unique)
                if ($versions.Count -gt 1) {
                    $status = 'Fail'
                    $finding = 'Networks platform or collector builds differ. See KB 450312.'
                } elseif ($versions.Count -eq 0 -or @($registered[0].nodes | Where-Object { -not $_.version }).Count -gt 0) {
                    $status = 'Warning'
                    $finding = 'Could not verify all Networks node builds from Fleet Lifecycle.'
                }
            }
            if ($registered.Count -eq 1 -and $type -eq 'OPS_LOGS') {
                $componentId = [Guid]::Empty
                try {
                    if (-not [Guid]::TryParse([String]$registered[0].id, [Ref]$componentId)) {
                        throw [IO.InvalidDataException]::new('Fleet Lifecycle did not return a Logs component ID.')
                    }
                    $path = "/fleet-lcm/v1/components/$($componentId.ToString('D'))/status"
                    $health = Invoke-RestMethod -Uri ([Uri]::new($FleetUri, $path)) -Method Get -Authentication Bearer -Token $Token -MaximumRedirection 0 `
                        -SkipCertificateCheck:$allowInsecureTls -TimeoutSec 30 -ErrorAction Stop
                    if ($health.id -ne $componentId.ToString('D') -or $health.status -notin @('Unknown', 'NotRunning', 'Running')) {
                        throw [IO.InvalidDataException]::new('Fleet Lifecycle did not return the expected Logs status.')
                    }
                    if ($health.status -ne 'Running') {
                        $status = 'Warning'
                        $finding = 'Fleet Lifecycle cannot confirm that Logs is running. Restore Logs before Networks inventory sync. See KB 452169.'
                    }
                } catch {
                    $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $FleetUri.Host -Evidence "Logs health for $fqdn"
                    if ($outage) {
                        $status = $outage.Status
                        $finding = "$($outage.Detail) $($outage.Remediation)"
                    } else {
                        $status = 'Error'
                        $finding = 'Could not verify Logs health from Fleet Lifecycle. See KB 452169.'
                    }
                }
            }
            [PSCustomObject]@{ Component = $type; Fqdn = $fqdn; ImportEndpoint = $importEndpoint; Status = $status; Finding = $finding }
        }
    }
    if ($PlanId -ne [Guid]::Empty) {
        $components = @(Get-VcfUpgradePrecheckFleet91PlanComponent -Origin $FleetUri -PlanId $PlanId -Token $Token -AllowInsecureTls:$allowInsecureTls)
        $selected = @($components | Where-Object { $_.targetVersion -match '^9\.1(?:\.|$)' })
        if ($selected.Count -eq 0) {
            [PSCustomObject]@{ Component = 'Fleet Lifecycle'; Status = 'Warning'; Finding = 'The selected plan reports no component targets in the 9.1 release family.' }
        }
        foreach ($component in $selected) {
            Get-VcfUpgradePrecheckFleet91NativeFinding -Component $component -Origin $FleetUri -Token $Token -AllowInsecureTls:$allowInsecureTls
        }
        $patchSource = $selected | Where-Object {
            $_.targetVersion -match '^9\.1\.2(?:\.\d+)?$' -and $_.version -match '^9\.1\.[01](?:\.\d+)?(?:-\d+)?$'
        } | Sort-Object -Property version | Select-Object -First 1
        if ($patchSource) {
            [PSCustomObject]@{
                Component = 'VCF 9.1.2 patch order'; Fqdn = ''
                SourceVersion = [String]$patchSource.version; TargetVersion = [String]$patchSource.targetVersion
                TaskId = ''; NativeState = 'Planning guidance'; Status = 'Warning'
                Finding = Get-VcfUpgradePrecheckVcf912PatchOrderGuidance -SourceVersion $patchSource.version
            }
        }
    }
}
function Get-VcfUpgradePrecheckSddcInteropFinding {
    <#
        .SYNOPSIS
        Formats exact product pairs rejected by SDDC Manager's interoperability validator.
        .PARAMETER PairList
        Native comma-separated cross-product pairs.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcInteropFinding -PairList 'NSX_T_MANAGER 9.0.2.0.25150386 -> VCENTER 8.0.3.00700-25092719'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$PairList
    )

    if ($PairList.Length -gt 2048) { return }
    $version = '\d{1,10}(?:\.\d{1,10}){2,5}(?:-\d{1,12})?'
    $pairPattern = "^(?<Left>[A-Z][A-Z0-9_]{1,39}) (?<LeftVersion>$version) -> (?<Right>[A-Z][A-Z0-9_]{1,39}) (?<RightVersion>$version)$"
    $productNames = @{ NSX_T_MANAGER = 'NSX Manager'; VCENTER = 'vCenter'; ESX = 'ESX'; SDDC_MANAGER = 'SDDC Manager' }
    $pairs = @(foreach ($pair in ($PairList -split ',')) {
        if ($pair.Trim() -cnotmatch $pairPattern) { return }
        if ($Matches.Left -ceq $Matches.Right) { return }
        $left = $productNames[$Matches.Left] ?? $Matches.Left
        $right = $productNames[$Matches.Right] ?? $Matches.Right
        "$left $($Matches.LeftVersion) with $right $($Matches.RightVersion)"
    })
    if ($pairs.Count -eq 0) { return }

    $reportedPairs = ($pairs | Select-Object -Unique) -join '; '
    return "SDDC Manager rejected these product versions for the upgrade. $reportedPairs. Verify each pair in the Broadcom Product Interoperability Matrix. If the matrix lists all pairs as compatible, contact Broadcom Support for the compatibility data refresh procedure. Rerun the precheck after the refresh. [Open a Broadcom Support case and reference KB 433069](https://knowledge.broadcom.com/external/article/142884)"
}
function Get-VcfUpgradePrecheckSddcSavedPrecheck {

    <#
        .SYNOPSIS
        Reads an earlier SDDC Manager's saved component upgrade precheck.
        .DESCRIPTION
        Reads the exact precheck task for the selected upgrade on the owning SDDC Manager.
        .PARAMETER Connection
        Existing PowerCLI SDDC Manager server connection.
        .PARAMETER PrecheckId
        ID of the saved precheck for the selected upgrade.
        .PARAMETER UpgradeId
        ID of the selected component upgrade.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcSavedPrecheck -Connection $connection -PrecheckId $precheckId -UpgradeId $upgradeId
        .OUTPUTS
        [PSCustomObject] One row for the task and each subtask.
        .NOTES
        Use this endpoint on earlier SDDC Manager releases that expose the saved upgrade task.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$PrecheckId,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')] [String]$UpgradeId
    )

    try {
        $response = @(Invoke-VcfGetUpgradePrecheckByID -Server $Connection -UpgradeId $UpgradeId -PrecheckId $PrecheckId -ErrorAction Stop)
        if ($response.Count -ne 1 -or $response[0].Id -ne $PrecheckId -or -not $response[0].Status) {
            throw [IO.InvalidDataException]::new('SDDC Manager did not return the selected precheck.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target ([String]$Connection.Name) -Evidence "saved SDDC Manager precheck $PrecheckId"
        if ($outage) {
            return [PSCustomObject]@{ UpgradeId = $UpgradeId; TaskId = $PrecheckId; Status = $outage.Status; Finding = "$($outage.Detail) $($outage.Remediation)" }
        }
        return [PSCustomObject]@{ UpgradeId = $UpgradeId; TaskId = $PrecheckId; Status = 'Error'; Finding = 'Could not read the saved precheck from the owning SDDC Manager.' }
    }
    $manifestEvidence = @{}
    $manifestSignature = 'VCF Release (?<Build>9\.1\.(?:1\.0\.25713928|2\.0\.25936686)) not found in LCM Manifest'
    foreach ($item in @($response[0]) + @($response[0].SubTasks | Where-Object { $_ })) {
        $status = switch -Regex ([String]$item.Status) {
            '^(FAILED|TIMED[ _]OUT)$' { 'Fail'; break }
            '^SUCCESSFUL$' { 'Pass'; break }
            default { 'Warning' }
        }
        $codes = @($item.Errors.ErrorCode | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,160}$' } | Select-Object -Unique -First 15)
        $finding = ''
        $signature = (@($item.Errors.Message) -cmatch $manifestSignature | Select-Object -First 1)
        if ($status -eq 'Fail' -and $signature -cmatch $manifestSignature) {
            $build = $Matches.Build
            $release = $build.Substring(0, $build.LastIndexOf('.'))
            $kb = if ($release -eq '9.1.1.0') { '458864' } else { '464005' }
            if (-not $manifestEvidence.ContainsKey($build)) {
                $manifestEvidence[$build] = Get-VcfUpgradePrecheckSddcManifestKeyEvidence -Connection $Connection -Build $build -Release $release
            }
            $finding = switch ($manifestEvidence[$build]) {
                'Release key and component build present' { 'The saved precheck looked up the component build as a VCF release key. Confirm the supported upgrade workflow with Broadcom Support.' }
                'Top-level VCF release missing' { "Refresh the active manifest and verify that it lists VCF $release before retrying." }
                default { 'Verify the VCF release and SDDC Manager build in the active manifest before retrying.' }
            }
            $finding += " [Troubleshoot the SDDC Manager compatibility precheck (KB $kb)](https://knowledge.broadcom.com/external/article/$kb)."
        }
        if ($item.Status -ceq 'FAILED') {
            if ('VCENTER_PATCH_STORE' -cin $codes -or 'SDDC Manager depot url is not configured in vCenter' -iin @($item.Errors.Message)) {
                $depotFinding = 'The saved precheck reports that vCenter lacks the required SDDC Manager depot source. In vSphere Client, open Lifecycle Manager > Settings > Download Sources. Add or enable the owning SDDC Manager source, then rerun the precheck. [Restore the SDDC Manager depot source (KB 402522)](https://knowledge.broadcom.com/external/article/402522/precheck-in-sddc-manager-fails-with-erro.html)'
                $finding = "$finding $depotFinding".Trim()
            }
            $interopPattern = '^Cannot upgrade to VCF version [0-9.]+ for (?:shared )?domain [^\r\n]+? in a compatible way: not upgradable:[^\r\n]*?; not interoperable:[ \t]*(?<Pairs>[^\r\n]*)\.$'
            $interopFindings = @(foreach ($message in @($item.Errors.Message)) {
                if ($message -is [String] -and $message.Length -le 4096 -and $message -cmatch $interopPattern) {
                    Get-VcfUpgradePrecheckSddcInteropFinding -PairList $Matches.Pairs
                }
            })
            $finding = (@($finding) + @($interopFindings | Select-Object -Unique) | Where-Object { $_ }) -join ' '
        }
        [PSCustomObject]@{
            UpgradeId = $UpgradeId; TaskId = $PrecheckId; Check = Protect-VcfUpgradePrecheckLogMessage -Message ([String]$item.Name)
            NativeState = [String]$item.Status; Status = $status; DiagnosticCode = $codes -join ', '; Finding = $finding
        }
    }
}
#endregion VCF 9.1 Fleet Lifecycle evidence
