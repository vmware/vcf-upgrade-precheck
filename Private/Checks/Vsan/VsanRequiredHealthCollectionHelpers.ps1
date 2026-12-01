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
#region Native vSAN required health collection
function Resolve-VcfUpgradePrecheckVsanHealthProfile {
    <#
        .SYNOPSIS
        Selects an audited reference profile without guessing an unsupported 5.x version.
        .DESCRIPTION
        Modern and standalone scans use the released 9.0 reference. VCF5 uses its
        owning manager version unless an explicit profile was selected.
        .PARAMETER Context
        Current scan context.
        .PARAMETER HealthProfile
        Optional explicit reference profile.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVsanHealthProfile -Context $context -HealthProfile ''
        .NOTES
        A reference profile does not certify the selected upgrade target.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$HealthProfile = ''
    )

    if ($HealthProfile) { return $HealthProfile }
    if ($Context.Mode -ne 'VCF5') { return 'VCF9.0' }
    $version = [String]$Context.VcfVersion
    if (-not $version) { try { $version = Get-VcfUpgradePrecheckVcfVersion -Context $Context } catch { return 'Unknown' } }
    if ($version -match '^5\.0(?:\.|$)') { return 'VCF5.0' }
    if ($version -match '^5\.1(?:\.|$)') { return 'VCF5.1' }
    if ($version -match '^5\.2\.5(?:\.|-|$)') { return 'VCF5.2.5' }
    return 'Unknown'
}
function Get-VcfUpgradePrecheckVsanWorkflowExpectation {
    <#
        .SYNOPSIS
        Reads independent expected topology/storage from the owning manager's domain.
        .DESCRIPTION
        Validates complete bounded domain and cluster pages, matching native object IDs.
        Missing schema fields remain unknown; observed vSAN topology is never substituted.
        .PARAMETER Context
        Current owning manager context.
        .PARAMETER Server
        Exact owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanWorkflowExpectation -Context $context -Server 'vc.example.com'
        .NOTES
        Returns an empty map when ownership or complete inventory cannot be established.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $map = @{}
    if ($null -eq $Context.SddcManagerConnection) { return $map }
    try {
        $page = Invoke-VcfGetDomains -Server $Context.SddcManagerConnection -VcFqdn $Server -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
        $domains = @($page.Elements | Where-Object { @($_.Vcenters | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -ieq $Server.TrimEnd('.') }).Count -eq 1 })
        if ($domains.Count -ne 1 -or -not $domains[0].Id) { return $map }
        $page = Invoke-VcfGetClusters -Server $Context.SddcManagerConnection -DomainId $domains[0].Id -ErrorAction Stop
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
        $groups = @($page.Elements | Group-Object ManagedObjectReferenceId)
        foreach ($group in $groups) {
            if ($group.Count -ne 1 -or -not $group.Name -or $group.Name -notmatch '^domain-c.+') { continue }
            $cluster = $group.Group[0]
            $map[$group.Name] = [PSCustomObject]@{ DatastoreType = $cluster.PrimaryDatastoreType; ExpectedStretched = $cluster.IsStretched }
        }
    } catch { return @{} }
    return $map
}
function Get-VcfUpgradePrecheckVsanNativeTestEvidence {
    <#
        .SYNOPSIS
        Projects bounded scalar diagnostics from a native health test.
        .DESCRIPTION
        Retains descriptions, risks and result table labels and values for nonhealthy tests.
        Limits output to 4096 characters without serializing SDK objects or invoking actions.
        .PARAMETER Test
        Native health test returned in a summary group.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanNativeTestEvidence -Test $test
        .NOTES
        Nested tables and remediation actions are not traversed.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Test
    )

    if ($Test.TestHealth -cin @('green','info')) { return '' }
    $parts = [Collections.Generic.List[String]]::new()
    foreach ($field in @('TestName','TestDescription','RiskIfNotFix')) {
        $value = [String]$Test.$field
        if ($value) { $parts.Add("${field}: $($value.Substring(0, [Math]::Min(1024, $value.Length)))") }
    }
    $sections = @($Test.TestDetails | Where-Object { $null -ne $_ } | Select-Object -First 8)
    foreach ($section in $sections) {
        if ($section.Label) { $label = [String]$section.Label; $parts.Add($label.Substring(0, [Math]::Min(256, $label.Length))) }
        $columns = @($section.Columns | Select-Object -First 10)
        $rowCount = 0
        foreach ($row in @($section.Rows | Select-Object -First 20)) {
            $cells = [Collections.Generic.List[String]]::new()
            $values = @($row.Values | Select-Object -First 10)
            for ($index = 0; $index -lt $values.Count; $index++) {
                $value = [String]$values[$index]
                $label = "Column $($index + 1)"
                if ($index -lt $columns.Count -and $columns[$index].Label) { $label = [String]$columns[$index].Label }
                $label = $label.Substring(0, [Math]::Min(256, $label.Length))
                $cells.Add("${label}: $($value.Substring(0, [Math]::Min(256, $value.Length)))")
            }
            $parts.Add($cells -join '; ')
            if ($row.NestedRows) { $parts.Add('[Nested rows omitted]') }
            $rowCount++
        }
        if (@($section.Rows).Count -gt $rowCount) { $parts.Add('[Additional rows omitted]') }
    }
    if (@($Test.TestDetails).Count -gt $sections.Count) { $parts.Add('[Additional detail sections omitted]') }
    $text = Protect-VcfUpgradePrecheckLogMessage -Message ($parts -join ' | ')
    if ($text.Length -gt 4096) { return "$($text.Substring(0, 4050)) [Additional evidence omitted]" }
    return $text
}
function Get-VcfUpgradePrecheckVsanNativeHealthQuery {
    <#
        .SYNOPSIS
        Reads current native health with one diagnostic cached fallback on failure.
        .DESCRIPTION
        Returns the current summary or a separately labeled cached response. Exceptions
        retain sanitized inner messages and error IDs. Cached data never supplies rule verdicts.
        .PARAMETER HealthView
        Health service view from the owning vCenter.
        .PARAMETER Reference
        Validated owning cluster reference.
        .PARAMETER Server
        Owning vCenter name for diagnostic logging.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanNativeHealthQuery -HealthView $views.Health -Reference $reference -Server $server
        .NOTES
        Uses the installed seven-parameter overload. No retries or remediation tasks run.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$HealthView,
        [Parameter(Mandatory = $true)] [PSObject]$Reference,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result = [PSCustomObject]@{ Summary = $null; Source = 'Current query'; FailureDetail = '' }
    if ($null -eq $HealthView) { $result.FailureDetail = 'Native health service view is unavailable; no health requests were sent.'; return $result }
    $fields = @('groups','timestamp','cluster','overallHealth','overallHealthDescription','limitHealth','networkHealth','encryptionHealth')
    try {
        $result.Summary = $HealthView.VsanQueryVcClusterHealthSummary($Reference, $null, $null, $false, $fields, $false, 'defaultView')
        if ($null -eq $result.Summary) { throw [InvalidOperationException]::new('Current native health query returned no summary.') }
        return $result
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        $result.FailureDetail = Protect-VcfUpgradePrecheckLogMessage -Message "Current native health query failed [$($detail.ExceptionTypes)]: $($detail.FullDetail). Error ID: $($_.FullyQualifiedErrorId)."
        Write-LogMessage -Type DEBUG -Message "[$Server/$($Reference.Value)] $($result.FailureDetail)"
    }
    $result.Source = 'Cached diagnostic only'
    try {
        $result.Summary = $HealthView.VsanQueryVcClusterHealthSummary($Reference, $null, $null, $false, $fields, $true, 'defaultView')
        if ($null -eq $result.Summary) { throw [InvalidOperationException]::new('Cached native health query returned no summary.') }
    } catch {
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        $result.FailureDetail = Protect-VcfUpgradePrecheckLogMessage -Message "$($result.FailureDetail) Cached query failed [$($detail.ExceptionTypes)]: $($detail.FullDetail). Error ID: $($_.FullyQualifiedErrorId)."
        Write-LogMessage -Type DEBUG -Message "[$Server/$($Reference.Value)] $($result.FailureDetail)"
        $result.Summary = $null
    }
    return $result
}
function ConvertFrom-VcfUpgradePrecheckVsanRequiredSnapshot {
    <#
        .SYNOPSIS
        Projects bounded native health IDs while preserving partial failure evidence.
        .DESCRIPTION
        Missing timestamps, malformed or duplicate records and query budgets prevent
        complete coverage. Known test health is retained for independent assessment.
        .PARAMETER Summary
        Native VsanClusterHealthSummary from the selected cluster.
        .PARAMETER ClusterId
        Requested native cluster ID.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckVsanRequiredSnapshot -Summary $summary -ClusterId 'domain-c1'
        .NOTES
        No cached timestamp is treated as proof of freshness.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter()] [AllowNull()] [PSObject]$Summary
    )

    $result = [PSCustomObject]@{ Complete = $false; Timestamp = ''; Rows = @(); Summary = $Summary }
    if ($null -eq $Summary) { return $result }
    if ($null -ne $Summary.Cluster -and ($Summary.Cluster.Type -cne 'ClusterComputeResource' -or $Summary.Cluster.Value -cne $ClusterId)) { $result.Summary = $null; return $result }
    $result.Complete = $true
    if ($Summary.Timestamp -is [DateTime] -and $Summary.Timestamp.Year -ge 1970) { $result.Timestamp = $Summary.Timestamp.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    else { $result.Complete = $false }
    if ($Summary.Groups -isnot [Collections.IList] -or $Summary.Groups.Count -eq 0) { $result.Complete = $false; return $result }
    if ($Summary.Groups.Count -gt 128) { $result.Complete = $false }
    $rows = [Collections.Generic.List[Object]]::new()
    $seenGroups = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $testCount = 0
    $evidenceCharacters = 0
    $evidenceBudget = 65536
    $groupLimit = [Math]::Min(128, $Summary.Groups.Count)
    for ($groupIndex = 0; $groupIndex -lt $groupLimit; $groupIndex++) {
        $group = $Summary.Groups[$groupIndex]
        if ($null -eq $group -or $group.GroupId -isnot [String] -or [String]::IsNullOrWhiteSpace($group.GroupId) -or $group.GroupTests -isnot [Collections.IList]) { $result.Complete = $false; continue }
        if (-not $seenGroups.Add($group.GroupId)) { $result.Complete = $false }
        $seenTests = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($test in $group.GroupTests) {
            if ($testCount -ge 5000) { $result.Complete = $false; break }
            $testCount++
            if ($null -eq $test -or $test.TestId -isnot [String] -or $test.TestHealth -isnot [String] -or [String]::IsNullOrWhiteSpace($test.TestId) -or [String]::IsNullOrWhiteSpace($test.TestHealth)) { $result.Complete = $false; continue }
            if (-not $seenTests.Add($test.TestId)) { $result.Complete = $false }
            $evidence = ''
            if ($evidenceCharacters -lt $evidenceBudget) {
                $evidence = Get-VcfUpgradePrecheckVsanNativeTestEvidence -Test $test
                $remaining = $evidenceBudget - $evidenceCharacters
                if ($evidence.Length -gt $remaining) { $evidence = '[Snapshot evidence budget reached]'; $evidenceCharacters = $evidenceBudget }
                $evidenceCharacters += $evidence.Length
            } elseif ($test.TestHealth -cnotin @('green','info')) { $evidence = '[Snapshot evidence budget reached]' }
            $rows.Add([PSCustomObject]@{ GroupId = [String]$group.GroupId; TestId = [String]$test.TestId; ReportedHealth = [String]$test.TestHealth; NativeEvidence = $evidence })
        }
    }
    $result.Rows = $rows.ToArray()
    return $result
}
function Get-VcfUpgradePrecheckVsanRequiredConfiguration {
    <#
        .SYNOPSIS
        Projects native applicability properties from a successful configuration read.
        .DESCRIPTION
        Optional null fields follow the native disabled defaults. Missing configuration
        remains unknown. Expected workflow topology stays independent of observed topology.
        .PARAMETER Config
        Native ConfigInfoEx, or null after a failed query.
        .PARAMETER Expectation
        Independently declared workflow storage and stretched topology.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRequiredConfiguration -Config $config -Expectation $expected
        .NOTES
        The lifecycle and observed witness properties are collected separately when needed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Config,
        [Parameter()] [AllowNull()] [PSObject]$Expectation
    )

    $result = [PSCustomObject]@{ Enabled = $null; ComputeOnly = $null; Esa = $null; Max = $null; Rdma = $null; Encryption = $null; Remote = $null; Xvc = $null; ImageManaged = $null; ObservedStretched = $null; ExpectedStretched = $null; DatastoreType = '' }
    if ($Expectation.ExpectedStretched -is [Bool]) { $result.ExpectedStretched = $Expectation.ExpectedStretched }
    if ($Expectation.DatastoreType -cin @('VSAN','VSAN_ESA','VSAN_MAX','VSAN_REMOTE','NFS','FC','VVOL_FC','VVOL_ISCSI','VVOL_NFS','VMFS','VVOL')) { $result.DatastoreType = $Expectation.DatastoreType }
    if ($null -eq $Config) { return $result }
    if ($Config.Enabled -is [Bool]) { $result.Enabled = $Config.Enabled }
    if ($null -ne $Config.PSObject.Properties['Mode'] -and ($null -eq $Config.Mode -or $Config.Mode -cin @('Mode_Compute','Mode_Storage',''))) {
        $result.ComputeOnly = $Config.Mode -ceq 'Mode_Compute'; $result.Max = $Config.Mode -ceq 'Mode_Storage'
    }
    if ($Config.VsanEsaEnabled -is [Bool]) { $result.Esa = $Config.VsanEsaEnabled }
    elseif ($null -ne $Config.PSObject.Properties['VsanEsaEnabled'] -and $null -eq $Config.VsanEsaEnabled) { $result.Esa = $false }
    if ($null -eq $Config.RdmaConfig) { $result.Rdma = $false }
    elseif ($Config.RdmaConfig.RdmaEnabled -is [Bool]) { $result.Rdma = $Config.RdmaConfig.RdmaEnabled }
    if ($null -eq $Config.DataEncryptionConfig) { $result.Encryption = $false }
    elseif ($Config.DataEncryptionConfig.EncryptionEnabled -is [Bool]) { $result.Encryption = $Config.DataEncryptionConfig.EncryptionEnabled }
    $result.Remote = @($Config.DatastoreConfig.RemoteDatastores | Where-Object { $null -ne $_ }).Count -gt 0
    $result.Xvc = @($Config.XvcDatastoreConfig.XvcDatastores | Where-Object { $null -ne $_ }).Count -gt 0
    return $result
}
function Get-VcfUpgradePrecheckVsanRequiredClusterRow {
    <#
        .SYNOPSIS
        Reads one cluster's required-test evidence through explicitly owned native views.
        .DESCRIPTION
        Requests current health without a VM-creation timeout or remediation operation.
        Configuration, witness and health failures remain independent.
        .PARAMETER Cluster
        Cluster with its owning SDK client and managed object reference.
        .PARAMETER Expectation
        Independently declared storage and stretched topology.
        .PARAMETER Rules
        Selected reference rules.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER Views
        Owning native health/configuration/witness views.
        .PARAMETER VcfDestinationRelease
        Selected upgrade destination.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRequiredClusterRow -Cluster $cluster -Expectation $expectation -Rules $rules -Server $server -Views $views
        .NOTES
        Uses the installed seven-parameter read overload; a failed current query permits one cached diagnostic query.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter()] [AllowNull()] [PSObject]$Expectation,
        [Parameter(Mandatory = $true)] [Object[]]$Rules,
        [Parameter()] [String]$VcfDestinationRelease = '',
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Hashtable]$Views
    )

    $reference = $Cluster.ExtensionData.MoRef
    try {
        $owner = [Uri]$Cluster.ExtensionData.Client.ServiceUrl
        if ($owner.Scheme -ne 'https' -or $owner.Host.TrimEnd('.') -ine $Server.TrimEnd('.') -or $reference.Type -cne 'ClusterComputeResource' -or -not $reference.Value) { throw [ArgumentException]::new('Cluster owner mismatch.') }
    } catch { return New-VcfUpgradePrecheckVsanRequiredRow -Cluster $Cluster -Rule @{ Id = 'Cluster ownership' } -Status Fail -Detail 'Cluster identity or owning vCenter SDK endpoint is unavailable or inconsistent.' }
    $config = $null
    try { $config = $Views.Config.VsanClusterGetConfig($reference) } catch { Write-LogMessage -Type DEBUG -Message "[$Server] vSAN cluster configuration is unavailable for '$($reference.Value)'." }
    $configuration = Get-VcfUpgradePrecheckVsanRequiredConfiguration -Config $config -Expectation $Expectation
    if ($configuration.Enabled -eq $false -and $configuration.ComputeOnly -eq $false -and $configuration.DatastoreType -notlike 'VSAN*') {
        return New-VcfUpgradePrecheckVsanRequiredRow -Cluster $Cluster -Rule @{ Id = 'Cluster scope' } -Status Skipped -Detail 'Cluster is neither vSAN-enabled nor compute-only; vSAN required-test rules are not applicable.'
    }
    if (($VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^9\.1(?:\.|$)') -and $config.FileServiceConfig.Enabled -eq $true) {
        New-VcfUpgradePrecheckVsanRequiredRow -Cluster $Cluster -Rule @{ Id = 'File Services upgrade readiness' } -Status Warning -Detail 'File Services is enabled. Verify that the File Services version supports host evacuation across the source and target ESX versions.'
    }
    if ($configuration.ExpectedStretched -is [Bool]) {
        try {
            $witnesses = @($Views.Witness.VSANVcGetWitnessHosts($reference) | Where-Object { $null -ne $_ })
            $configuration.ObservedStretched = $witnesses.Count -gt 0
        } catch { Write-LogMessage -Type DEBUG -Message "[$Server] vSAN witness observation is unavailable for '$($reference.Value)'." }
    }
    if ($configuration.Esa -eq $true -or $configuration.Max -eq $true) {
        try {
            $images = Get-VcfUpgradePrecheckClusterImageBasedByMoRef -ClusterId @($reference.Value) -Server $Server
            if ($images[$reference.Value] -is [Bool]) { $configuration.ImageManaged = $images[$reference.Value] }
        } catch { Write-LogMessage -Type DEBUG -Message "[$Server] Image management is unavailable for '$($reference.Value)'." }
    }
    $query = Get-VcfUpgradePrecheckVsanNativeHealthQuery -HealthView $Views.Health -Reference $reference -Server $Server
    $snapshot = ConvertFrom-VcfUpgradePrecheckVsanRequiredSnapshot -ClusterId $reference.Value -Summary $query.Summary
    if ($query.FailureDetail) {
        $diagnostic = $query.FailureDetail
        if ($snapshot.Summary) {
            $timestamp = $snapshot.Timestamp
            if (-not $timestamp) { $timestamp = 'Unknown' }
            $diagnostic = "$diagnostic Cached diagnostic only; snapshot timestamp: $timestamp; overall health: $($snapshot.Summary.OverallHealth). Cached evidence does not establish current health."
            $findings = @($snapshot.Rows | Where-Object { $_.ReportedHealth -cnotin @('green','info') } | Select-Object -First 20)
            foreach ($finding in $findings) { $diagnostic = "$diagnostic | $($finding.GroupId)/$($finding.TestId) [$($finding.ReportedHealth)]: $($finding.NativeEvidence)" }
        } elseif ($query.Summary) { $diagnostic = "$diagnostic Cached cluster identity was inconsistent; cached evidence rejected." }
        if ($diagnostic.Length -gt 16384) { $diagnostic = "$($diagnostic.Substring(0, 16300)) [Additional diagnostic evidence omitted]" }
        $failureRow = New-VcfUpgradePrecheckVsanRequiredRow -Cluster $Cluster -Rule @{ Id = 'Native health collection' } -Status Fail -Detail $diagnostic -Timestamp $snapshot.Timestamp
        $failureRow | Add-Member -NotePropertyName EvidenceSource -NotePropertyValue $query.Source
        $failureRow
        $snapshot = ConvertFrom-VcfUpgradePrecheckVsanRequiredSnapshot -ClusterId $reference.Value -Summary $null
    }
    foreach ($row in @(Get-VcfUpgradePrecheckVsanRequiredTestRow -Cluster $Cluster -Configuration $configuration -Rules $Rules -Snapshot $snapshot)) {
        $row | Add-Member -NotePropertyName EvidenceSource -NotePropertyValue $query.Source
        $row
    }
}
function Get-VcfUpgradePrecheckVsanRequiredOutcome {
    <#
        .SYNOPSIS
        Collects required vSAN predicates once per owning vCenter invocation.
        .DESCRIPTION
        Reuses cluster inventory, declared expectations and native views. Individual
        cluster failures cannot discard other verified findings.
        .PARAMETER ClusterExpectations
        Optional exact Server/ClusterId keys for independently declared workflow metadata.
        .PARAMETER Context
        Current manager and selected-domain context.
        .PARAMETER HealthProfile
        Optional audited reference profile override.
        .PARAMETER Server
        Explicit owning vCenter.
        .PARAMETER VcfDestinationRelease
        Selected upgrade destination.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRequiredOutcome -ClusterExpectations @{} -Context $context -HealthProfile '' -Server 'vc.example.com'
        .NOTES
        No summary response or applicability state is reused across check invocations.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$ClusterExpectations,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$HealthProfile = '',
        [Parameter()] [String]$VcfDestinationRelease = '',
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $profileName = Resolve-VcfUpgradePrecheckVsanHealthProfile -Context $Context -HealthProfile $HealthProfile
    $rows = [Collections.Generic.List[Object]]::new()
    if ($profileName -eq 'Unknown') {
        $rows.Add((New-VcfUpgradePrecheckVsanRequiredRow -Cluster @{ Name = $Server } -Rule @{ Id = 'Supplemental coverage' } -Status Skipped -Detail 'No reviewed native-health reference profile matches this VCF version. Overall Skyline Health is assessed independently; target-specific upgrade readiness remains unverified.'))
    } else {
        $rules = @(Get-VcfUpgradePrecheckVsanRequiredRule -Profile $profileName)
        $clusters = @(Get-Cluster -Server $Server -ErrorAction Stop)
        $expectations = Get-VcfUpgradePrecheckVsanWorkflowExpectation -Context $Context -Server $Server
        $views = @{}
        if ($clusters.Count) {
            foreach ($entry in @{ Health = 'VsanVcClusterHealthSystem-vsan-cluster-health-system'; Config = 'VsanVcClusterConfigSystem-vsan-cluster-config-system'; Witness = 'VimClusterVsanVcStretchedClusterSystem-vsan-stretched-cluster-system' }.GetEnumerator()) {
                try { $values = @(Get-VsanView -Id $entry.Value -Server $Server -ErrorAction Stop); if ($values.Count -eq 1) { $views[$entry.Key] = $values[0] } } catch { Write-LogMessage -Type DEBUG -Message "[$Server] Native vSAN '$($entry.Key)' view is unavailable." }
            }
        }
        foreach ($cluster in $clusters) {
            $id = [String]$cluster.ExtensionData.MoRef.Value
            $expectation = $expectations[$id]
            if ($ClusterExpectations.ContainsKey("$Server/$id")) { $expectation = $ClusterExpectations["$Server/$id"] }
            try {
                foreach ($row in @(Get-VcfUpgradePrecheckVsanRequiredClusterRow -Cluster $cluster -Expectation $expectation -Rules $rules -Server $Server -Views $views -VcfDestinationRelease $VcfDestinationRelease)) { $rows.Add($row) }
            } catch {
                $rows.Add((New-VcfUpgradePrecheckVsanRequiredRow -Cluster $cluster -Rule @{ Id = 'Cluster collection' } -Status Fail -Detail 'Required-test collection failed for this cluster; other cluster findings are retained.'))
            }
        }
    }
    $statuses = @($rows | ForEach-Object Status)
    $status = 'Skipped'
    if ('Fail' -in $statuses) { $status = 'Fail' } elseif ('Warning' -in $statuses) { $status = 'Warning' } elseif ('Pass' -in $statuses) { $status = 'Pass' }
    return [PSCustomObject]@{ Status = $status; Rows = $rows.ToArray(); Profile = $profileName }
}
function New-VcfUpgradePrecheckVsanCombinedHealthOutcome {
    <#
        .SYNOPSIS
        Combines independent aggregate and required-test evidence without hiding failures.
        .DESCRIPTION
        Normalizes report columns and preserves category details and summary language.
        Supplemental coverage gaps remain visible without changing overall health.
        Verified native failures and warnings retain precedence.
        .PARAMETER Aggregate
        Existing overall/category health outcome.
        .PARAMETER Native
        Independent native required-test outcome.
        .PARAMETER VcfDestinationRelease
        Requested target selection for context; native rules do not certify target readiness.
        .EXAMPLE
        New-VcfUpgradePrecheckVsanCombinedHealthOutcome -Aggregate $aggregate -Native $native
        .NOTES
        Report tables derive their columns from the first row, so every row uses the same keys.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Aggregate,
        [Parameter(Mandatory = $true)] [PSObject]$Native,
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    if (@($Native.Rows).Count -eq 0 -and $Native.Status -eq 'Skipped' -and ($Aggregate.Status -notin @('Fail','Error') -or @($Aggregate.Rows).Count -gt 0) -and -not $Aggregate.CollectionErrors) { return $Aggregate }
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($row in @($Aggregate.Rows)) {
        $rows.Add([PSCustomObject]@{
            ClusterName = $row.ClusterName; ClusterId = ''; Assessment = 'Overall/category health'; GroupId = ''; TestId = ''
            ReportedHealth = [String]$row.OverallHealthStatus; AcceptedHealth = 'Existing overall health policy'; SnapshotTimestamp = ''
            NativeEvidence = ''; EvidenceSource = ''
            Status = ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel -Status $row.OverallHealthStatus
            Detail = [String]$row.OverallHealthDescription; ApplicabilityRationale = ''; SubTasks = $row.SubTasks
        })
    }
    foreach ($errorRow in @($Aggregate.CollectionErrors | Where-Object { $null -ne $_ })) {
        $rows.Add([PSCustomObject]@{ ClusterName = $errorRow.ClusterName; ClusterId = $errorRow.ClusterId; Assessment = 'Overall/category collection'; GroupId = ''; TestId = ''; ReportedHealth = ''; AcceptedHealth = ''; SnapshotTimestamp = ''; NativeEvidence = ''; EvidenceSource = ''; Status = $errorRow.Status; Detail = $errorRow.Detail; ApplicabilityRationale = ''; SubTasks = @() })
    }
    if ($Aggregate.Status -in @('Fail','Error') -and @($Aggregate.Rows).Count -eq 0 -and -not $Aggregate.CollectionErrors) {
        $rows.Add([PSCustomObject]@{ ClusterName = ''; ClusterId = ''; Assessment = 'Overall/category collection'; GroupId = ''; TestId = ''; ReportedHealth = ''; AcceptedHealth = ''; SnapshotTimestamp = ''; NativeEvidence = ''; EvidenceSource = ''; Status = $Aggregate.Status; Detail = $Aggregate.Detail; ApplicabilityRationale = ''; SubTasks = @() })
    }
    foreach ($row in @($Native.Rows)) {
        $rows.Add([PSCustomObject]@{
            ClusterName = $row.ClusterName; ClusterId = $row.ClusterId; Assessment = $row.Assessment; GroupId = $row.GroupId; TestId = $row.TestId
            ReportedHealth = $row.ReportedHealth; AcceptedHealth = $row.AcceptedHealth; SnapshotTimestamp = $row.SnapshotTimestamp
            NativeEvidence = [String]$row.NativeEvidence; EvidenceSource = [String]$row.EvidenceSource
            Status = $row.Status; Detail = $row.Detail; ApplicabilityRationale = [String]$row.ApplicabilityRationale; SubTasks = @()
        })
    }
    if ($Native.Status -eq 'Fail' -and @($Native.Rows).Count -eq 0) {
        $rows.Add([PSCustomObject]@{ ClusterName = ''; ClusterId = ''; Assessment = 'Supplemental coverage'; GroupId = ''; TestId = ''; ReportedHealth = ''; AcceptedHealth = ''; SnapshotTimestamp = ''; NativeEvidence = ''; EvidenceSource = ''; Status = 'Fail'; Detail = 'Supplemental native health collection is unavailable. Check owning vCenter, manager metadata and API access. Overall Skyline Health is assessed independently.'; ApplicabilityRationale = ''; SubTasks = @() })
    }
    $targetSelection = $VcfDestinationRelease
    if ([String]::IsNullOrWhiteSpace($targetSelection)) { $targetSelection = 'Not specified' }
    $referenceProfile = [String]$Native.Profile
    if (-not $referenceProfile) { $referenceProfile = 'Unknown' }
    foreach ($row in $rows) {
        $row | Add-Member -NotePropertyName ReferenceProfile -NotePropertyValue $referenceProfile
        $row | Add-Member -NotePropertyName TargetRelease -NotePropertyValue $targetSelection
    }
    $states = @($Aggregate.Status) + @($rows | Where-Object { $_.Assessment -eq 'Overall/category health' } | ForEach-Object { $_.Status }) + @($Native.Status | Where-Object { $_ -in @('Fail','Warning') }) + @($Native.Rows | Where-Object { $_.Status -in @('Fail','Warning') } | ForEach-Object { $_.Status })
    $status = 'Skipped'
    foreach ($candidate in @('Fail','Error','Warning','Pass')) { if ($candidate -in $states) { $status = $candidate; break } }
    $detail = $Aggregate.Detail
    if ($status -ne $Aggregate.Status -and $status -in @('Fail','Warning')) {
        $detail = "$detail vSAN health findings reported $status. Review the findings in Results."
    }
    return [PSCustomObject]@{
        Status = $status; Rows = $rows.ToArray(); HostDetails = @($Aggregate.HostDetails); HostDetailsLabel = 'vSAN Cluster Health Details'
        Detail = $detail
    }
}
#endregion
