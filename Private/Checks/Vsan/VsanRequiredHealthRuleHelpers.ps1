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
#region Required vSAN health rule evaluation
function Get-VcfUpgradePrecheckVsanRequiredRule {
    <#
        .SYNOPSIS
        Loads the shipped, source-pinned required-test profile.
        .DESCRIPTION
        Selects reviewed declarative rules without evaluating source expressions as code.
        .PARAMETER Profile
        Explicit audited assessment reference profile.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRequiredRule -Profile 'VCF9.0'
        .NOTES
        Profile versions identify reference rules, not a target-version certification.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VCF5.0','VCF5.1','VCF5.2.5','VCF9.0')] [String]$Profile
    )

    $path = Join-Path -Path $PSScriptRoot -ChildPath '../../../Data/VsanRequiredHealthRules.json'
    $data = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    return @($data.Profiles.$Profile)
}
function Get-VcfUpgradePrecheckVsanRuleGate {
    <#
        .SYNOPSIS
        Evaluates reviewed applicability gates with explicit unknown states.
        .DESCRIPTION
        A known false gate excludes a rule; missing evidence never becomes false.
        .PARAMETER Configuration
        Observed configuration and independent workflow expectations.
        .PARAMETER Rule
        Declarative required-test rule.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRuleGate -Configuration $configuration -Rule $rule
        .NOTES
        Expected stretched topology is never inferred from observed witnesses.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Configuration,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    $factors = [Collections.Generic.List[Object]]::new()
    if ($Configuration.DatastoreType -and $Configuration.DatastoreType -notlike 'VSAN*') { return 'NotApplicable' }
    foreach ($gate in $Rule.Gates) {
        $value = $null
        switch ($gate) {
            StorageHosts { if ($Configuration.ComputeOnly -is [Bool]) { $value = -not $Configuration.ComputeOnly } }
            Osa {
                if ($Configuration.DatastoreType) { $value = $Configuration.DatastoreType -ceq 'VSAN' }
                elseif ($Configuration.Esa -is [Bool]) { $value = -not $Configuration.Esa }
            }
            Rdma { $value = $Configuration.Rdma }
            Encryption { $value = $Configuration.Encryption }
            Stretched { $value = $Configuration.ExpectedStretched }
            NonStretched { if ($Configuration.ExpectedStretched -is [Bool]) { $value = -not $Configuration.ExpectedStretched } }
            Xvc { $value = $Configuration.Xvc }
            Remote {
                if ($Configuration.Remote -eq $true -or $Configuration.Xvc -eq $true) { $value = $true }
                elseif ($Configuration.Remote -is [Bool] -and $Configuration.Xvc -is [Bool]) { $value = $false }
            }
            EsaBaseline {
                if ($Configuration.Esa -eq $false -or $Configuration.ImageManaged -eq $true) { $value = $false }
                elseif ($Configuration.Esa -is [Bool] -and $Configuration.ImageManaged -is [Bool]) { $value = $true }
            }
            EsaMaxBaseline {
                if ($Configuration.ImageManaged -eq $true -or ($Configuration.Esa -eq $false -and $Configuration.Max -eq $false)) { $value = $false }
                elseif (($Configuration.Esa -eq $true -or $Configuration.Max -eq $true) -and $Configuration.ImageManaged -is [Bool]) { $value = -not $Configuration.ImageManaged }
            }
            default { return 'Unknown' }
        }
        $factors.Add($value)
    }
    if (@($factors | Where-Object { $_ -is [Bool] -and -not $_ }).Count) { return 'NotApplicable' }
    if (@($factors | Where-Object { $_ -isnot [Bool] }).Count) { return 'Unknown' }
    return 'Applicable'
}
function Get-VcfUpgradePrecheckVsanApplicabilityRationale {
    <#
        .SYNOPSIS
        Explains the evaluated applicability gates for a reviewed native rule.
        .DESCRIPTION
        Uses the same gate evaluator as the verdict and preserves unknown evidence.
        .PARAMETER Configuration
        Observed configuration and independent workflow expectations.
        .PARAMETER Rule
        Reviewed applicability requirements.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanApplicabilityRationale -Configuration $configuration -Rule $rule
        .NOTES
        Applicability does not establish target-release readiness.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Configuration,
        [Parameter(Mandatory = $true)] [PSObject]$Rule
    )

    $gate = Get-VcfUpgradePrecheckVsanRuleGate -Configuration $Configuration -Rule $Rule
    $labels = @{
        StorageHosts = 'Storage hosts required'; Osa = 'OSA storage required'; Rdma = 'RDMA enabled'
        Encryption = 'Encryption enabled'; Stretched = 'Expected stretched topology'
        NonStretched = 'Expected nonstretched topology'; Xvc = 'Cross-vCenter datastore'
        Remote = 'Remote or cross-vCenter datastore'; EsaBaseline = 'ESA with baseline lifecycle management'
        EsaMaxBaseline = 'ESA or MAX with baseline lifecycle management'
    }
    $evidence = [Collections.Generic.List[String]]::new()
    foreach ($requirement in $Rule.Gates) {
        $label = $labels[$requirement]
        if (-not $label) { $label = $requirement }
        $state = Get-VcfUpgradePrecheckVsanRuleGate -Configuration $Configuration -Rule @{ Gates = @($requirement) }
        $evidence.Add("${label}: $state")
    }
    if ($evidence.Count -eq 0) { $evidence.Add('No configuration or workflow gates') }
    $storageType = [String]$Configuration.DatastoreType
    if (-not $storageType) { $storageType = 'Unknown' }
    return "$gate. Storage type: $storageType. $($evidence -join '; ')."
}
function New-VcfUpgradePrecheckVsanRequiredRow {
    <#
        .SYNOPSIS
        Creates a uniform required-test report row.
        .DESCRIPTION
        Preserves scalar identity, timestamp, allowed health and applicability evidence.
        .PARAMETER ApplicabilityRationale
        Evaluated configuration and workflow requirements.
        .PARAMETER Cluster
        Exact cluster name and managed object reference.
        .PARAMETER Detail
        User-facing evidence or remediation context.
        .PARAMETER Health
        Observed native health string.
        .PARAMETER Rule
        Declarative identity and allowed values.
        .PARAMETER Status
        Assessment verdict.
        .PARAMETER Timestamp
        Reported health snapshot timestamp.
        .EXAMPLE
        New-VcfUpgradePrecheckVsanRequiredRow -Cluster $cluster -Rule $rule -Status Fail -Detail 'Required test missing.'
        .NOTES
        All rows use the same keys so report renderers retain later findings.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$ApplicabilityRationale = '',
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Detail,
        [Parameter()] [AllowEmptyString()] [String]$Health = '',
        [Parameter(Mandatory = $true)] [PSObject]$Rule,
        [Parameter(Mandatory = $true)] [ValidateSet('Pass','Fail','Warning','Error','Skipped')] [String]$Status,
        [Parameter()] [AllowEmptyString()] [String]$Timestamp = ''
    )

    return [PSCustomObject]@{
        ClusterName = [String]$Cluster.Name; ClusterId = [String]$Cluster.ExtensionData.MoRef.Value
        Assessment = [String]$Rule.Id; GroupId = [String]$Rule.GroupId; TestId = [String]$Rule.TestId
        ReportedHealth = $Health; AcceptedHealth = @($Rule.Accepted) -join ', '; SnapshotTimestamp = $Timestamp
        Status = $Status; Detail = $Detail; ApplicabilityRationale = $ApplicabilityRationale
    }
}
function Get-VcfUpgradePrecheckVsanRequiredTestRow {
    <#
        .SYNOPSIS
        Evaluates native test identities using exact profile-specific allowed states.
        .DESCRIPTION
        Missing required tests and unknown configuration gates report Fail. Rules whose
        applicability depends on an undeclared storage type or expected topology, null-guarded
        absent tests and inapplicable rules are Skipped. Silenced or skipped tests are Skipped.
        .PARAMETER Cluster
        Current owning cluster identity.
        .PARAMETER Configuration
        Observed and independently declared applicability evidence.
        .PARAMETER Rules
        Reviewed reference-profile rules.
        .PARAMETER Snapshot
        Native health rows and completeness metadata.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanRequiredTestRow -Cluster $cluster -Configuration $configuration -Rules $rules -Snapshot $snapshot
        .NOTES
        Known failures survive independent snapshot-completeness errors.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [PSObject]$Configuration,
        [Parameter(Mandatory = $true)] [Object[]]$Rules,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    foreach ($rule in $Rules) {
        $status = 'Fail'; $detail = 'Required health or applicability evidence is missing, malformed or ambiguous.'; $health = ''
        $gate = Get-VcfUpgradePrecheckVsanRuleGate -Configuration $Configuration -Rule $rule
        $observedGates = @($rule.Gates | Where-Object { $_ -cnotin @('Osa','Stretched','NonStretched') })
        $declaredOnly = @($observedGates | Where-Object { (Get-VcfUpgradePrecheckVsanRuleGate -Configuration $Configuration -Rule @{ Gates = @($_) }) -eq 'Unknown' }).Count -eq 0
        $nativeRows = @()
        if ($rule.Kind -eq 'Test') { $nativeRows = @($Snapshot.Rows | Where-Object { $_.GroupId -ceq $rule.GroupId -and $_.TestId -ceq $rule.TestId }) }
        if ($nativeRows.Count -eq 1) { $health = [String]$nativeRows[0].ReportedHealth }
        if ($gate -eq 'NotApplicable') { $status = 'Skipped'; $detail = 'Rule is not applicable to the verified cluster configuration or workflow.' }
        elseif ($gate -eq 'Unknown' -and $declaredOnly -and $rule.Gates.Count) { $status = 'Skipped'; $detail = 'Not assessed: the cluster storage type or expected topology is not declared by the owning manager.' }
        elseif ($rule.Optional -and $nativeRows.Count -eq 0 -and $Snapshot.Complete) { $status = 'Skipped'; $detail = 'Optional native test is absent; the source rule has an explicit null guard.' }
        elseif ($gate -eq 'Applicable') {
            if ($rule.Kind -eq 'Configuration') {
                if ($Configuration.Enabled -is [Bool]) {
                    $health = [String]$Configuration.Enabled; $status = 'Fail'
                    if ($Configuration.Enabled) { $status = 'Pass' }
                    $detail = 'Observed vSAN enablement compared with the required enabled state.'
                }
            } elseif ($rule.Kind -eq 'Topology') {
                if ($Configuration.ObservedStretched -is [Bool]) {
                    $health = [String]$Configuration.ObservedStretched; $status = 'Fail'
                    if ($Configuration.ObservedStretched -eq $rule.Expected) { $status = 'Pass' }
                    $detail = 'Observed witness topology compared with independently declared expected topology.'
                }
            } else {
                if ($rule.Kind -eq 'Summary') {
                    $value = $Snapshot.Summary
                    foreach ($segment in $rule.Path.Split('.')) { $value = $value.$segment }
                    if ($rule.Transform -eq 'InvertIssue' -and $value -is [Bool]) {
                        $health = 'green'; if ($value) { $health = 'red' }
                    } elseif ($value -is [String]) { $health = $value }
                } elseif ($nativeRows.Count -eq 1) { $health = [String]$nativeRows[0].ReportedHealth }
                if ($health -cin @('skipped','silenced')) { $status = 'Skipped'; $detail = 'Required test is silenced or skipped, so it is not assessed.' }
                elseif ($health -cin @('green','info','yellow','red')) {
                    $status = 'Fail'
                    if ($health -cin $rule.Accepted) { $status = 'Pass' }
                    elseif ($rule.Severity -eq 'WARNING' -or ($rule.YellowWarn -and $health -ceq 'yellow')) { $status = 'Warning' }
                    $detail = 'Native health compared with the reference rule allowed states; review nonpassing findings in Skyline Health.'
                }
            }
        }
        $rationale = Get-VcfUpgradePrecheckVsanApplicabilityRationale -Configuration $Configuration -Rule $rule
        $row = New-VcfUpgradePrecheckVsanRequiredRow -ApplicabilityRationale $rationale -Cluster $Cluster -Rule $rule -Health $health -Status $status -Detail $detail -Timestamp $Snapshot.Timestamp
        $evidence = ''
        if ($nativeRows.Count -eq 1) { $evidence = [String]$nativeRows[0].NativeEvidence }
        $row | Add-Member -NotePropertyName NativeEvidence -NotePropertyValue $evidence
        $row
    }
    if (-not $Snapshot.Complete) {
        New-VcfUpgradePrecheckVsanRequiredRow -Cluster $Cluster -Rule @{ Id = 'Collection and workflow coverage' } -Status Fail -Detail 'Native health collection is incomplete; known rule findings are retained.' -Timestamp $Snapshot.Timestamp
    }
}
#endregion
