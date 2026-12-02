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
function Get-VcfUpgradePrecheckSupervisorHealthRow {

    <#
        .SYNOPSIS
        Evaluates one Supervisor's status values and conditions.

        .DESCRIPTION
        - Fail: Configuration or Kubernetes status is ERROR, a status is unrecognized, or a condition that is not TRUE has ERROR severity.
        - Warning: Configuration status is CONFIGURING or REMOVING, Kubernetes status is WARNING, or a condition that is not TRUE has WARNING severity.
        - Pass: Every status is healthy and no condition is failing.

        .PARAMETER Health
        A record returned by Get-VcfUpgradePrecheckSupervisorHealth.

        .OUTPUTS
        [PSCustomObject] The Supervisor row with Status and Notes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Health
    )

    $configStatus = $Health.ConfigStatus.Trim().ToUpperInvariant()
    $kubernetesStatus = $Health.KubernetesStatus.Trim().ToUpperInvariant()
    $notes = [System.Collections.Generic.List[String]]::new()
    $failed = $false
    $warned = $false

    switch ($configStatus) {
        'RUNNING' { }
        { $_ -in @('CONFIGURING', 'REMOVING') } { $warned = $true; $notes.Add("Configuration status is $configStatus.") }
        'ERROR' { $failed = $true; $notes.Add('Configuration status is ERROR.') }
        default { $failed = $true; $notes.Add("Configuration status '$configStatus' is missing or unrecognized.") }
    }
    switch ($kubernetesStatus) {
        'READY' { }
        'WARNING' { $warned = $true; $notes.Add('Kubernetes status is WARNING.') }
        'ERROR' { $failed = $true; $notes.Add('Kubernetes status is ERROR.') }
        default { $failed = $true; $notes.Add("Kubernetes status '$kubernetesStatus' is missing or unrecognized.") }
    }
    foreach ($condition in @($Health.Conditions | Where-Object { $_.Status -ine 'TRUE' })) {
        $detail = "Condition $($condition.Type) is $($condition.Status) ($($condition.Reason))"
        if (-not [String]::IsNullOrWhiteSpace($condition.Message)) { $detail = "${detail}: $($condition.Message)" }
        if ($condition.Severity -ieq 'ERROR') { $failed = $true; $notes.Add($detail) }
        elseif ($condition.Severity -ieq 'WARNING') { $warned = $true; $notes.Add($detail) }
    }

    $status = 'Pass'
    if ($failed) { $status = 'Fail' }
    elseif ($warned) { $status = 'Warning' }
    return [PSCustomObject]@{
        Supervisor       = $Health.Supervisor
        SupervisorName   = $Health.SupervisorName
        ConfigStatus     = $configStatus
        KubernetesStatus = $kubernetesStatus
        Status           = $status
        Notes            = ($notes -join ' ')
    }
}
function Get-VcfUpgradePrecheckSupervisorSavedPrecheck {
    <#
        .SYNOPSIS
        Reads saved Supervisor upgrade prechecks for the product-reported target versions.
        .PARAMETER Server
        Owning vCenter.
        .PARAMETER Supervisor
        Supervisor identifier.
        .EXAMPLE
        Get-VcfUpgradePrecheckSupervisorSavedPrecheck -Server 'vc.example.com' -Supervisor 'supervisor-id'
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Supervisor
    )

    try {
        $result = Invoke-GetSupervisorSoftwarePrechecks -Server $Server -Supervisor $Supervisor -ErrorAction Stop
        foreach ($entry in @($result.PrecheckResults | Where-Object TargetVersion)) {
            $findings = @($entry.Conditions | Where-Object {
                $_.Status -ne 'TRUE' -and $_.Severity -in 'ERROR', 'WARNING'
            } | ForEach-Object {
                $message = ($_.Messages.DefaultMessage | Where-Object { $_ }) -join ' '
                Protect-VcfUpgradePrecheckLogMessage -Message "$($_.Type) ($($_.Status)). $message"
            })
            $state = [String]$entry.Status
            if (-not $state) { $state = 'Not verified' }
            $line = "$($entry.TargetVersion) ($state)"
            if ($findings.Count) { $line += '. ' + ($findings -join ' ') }
            $line
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Saved Supervisor upgrade prechecks are unavailable.'
    }
}
function Test-VcfVcenterSupervisorHealth {

    <#
        .SYNOPSIS
        Reports Supervisor configuration, Kubernetes and condition health on each vCenter.

        .DESCRIPTION
        Reads each Supervisor's configuration status, Kubernetes status and conditions using
        Get-VcfUpgradePrecheckSupervisorHealth. These are the values vSphere Client shows as
        Configuration Status and Kubernetes Status on the Supervisor Summary tab.

        - Skipped: No Supervisor is enabled on the vCenter.
        - Pass: Every Supervisor is RUNNING and READY with no failing condition.
        - Warning: A Supervisor is CONFIGURING, REMOVING, or reports a WARNING status or condition.
        - Fail: A Supervisor reports an ERROR status or condition, or a status is unrecognized.

        Reports saved upgrade prechecks for their recorded Supervisor targets.
        Delegates per-vCenter execution and outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER VcfDestinationRelease
        Selected VCF destination. Supervisor targets retain their own recorded versions.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_supervisor_health' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        if ($Context.Mode -in 'VCF5', 'vSphere') {
            $source = Invoke-GetSystemVersion -Server $VCenterFqdn -ErrorAction Stop
            $sourceVersion = $null
            if (-not [Version]::TryParse([String]$source.Version, [Ref]$sourceVersion)) {
                return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify that the source vCenter supports the Supervisor precheck API.'; Rows = @() }
            }
            if ($sourceVersion -lt [Version]'8.0.3') {
                return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'Supervisor precheck reporting requires vCenter 8.0 Update 3 or later.'; Rows = @() }
            }
        }
        $healthRecords = @(Get-VcfUpgradePrecheckSupervisorHealth -Server $VCenterFqdn)
        if ($healthRecords.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No Supervisor/Workload Management cluster is enabled.'; SkipReasonTag = 'Supervisor Service not installed'; Rows = @() }
        }

        $rows = @($healthRecords | ForEach-Object { Get-VcfUpgradePrecheckSupervisorHealthRow -Health $_ })
        if (@($rows | Where-Object { -not [String]::IsNullOrWhiteSpace($_.Notes) }).Count -eq 0) {
            foreach ($row in $rows) { $row.PSObject.Properties.Remove('Notes') }
        }
        if ($VcfDestinationRelease) {
            foreach ($row in $rows) {
                $saved = @(Get-VcfUpgradePrecheckSupervisorSavedPrecheck -Server $VCenterFqdn -Supervisor $row.Supervisor)
                $evidence = 'Not verified'
                if ($saved.Count) { $evidence = $saved -join "`n" }
                $row | Add-Member -NotePropertyName 'Saved upgrade prechecks' -NotePropertyValue $evidence
            }
        }
        $failedRows = @($rows | Where-Object { $_.Status -eq 'Fail' })
        $warningRows = @($rows | Where-Object { $_.Status -eq 'Warning' })
        if ($failedRows.Count -gt 0) {
            $lines = $failedRows | ForEach-Object { "$($_.SupervisorName) ($($_.Supervisor)): $($_.Notes)" }
            return [PSCustomObject]@{ Status = 'Fail'; Detail = ($lines -join "`n"); Rows = $rows }
        }
        if ($warningRows.Count -gt 0) {
            $lines = $warningRows | ForEach-Object { "$($_.SupervisorName) ($($_.Supervisor)): $($_.Notes)" }
            return [PSCustomObject]@{ Status = 'Warning'; Detail = ($lines -join "`n"); Rows = $rows }
        }
        if ($VcfDestinationRelease) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Supervisor health passed. Upgrade readiness for the intended Supervisor version is unverified.'; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'Every Supervisor is RUNNING and READY with no failing condition.'; Rows = $rows }
    }
}
