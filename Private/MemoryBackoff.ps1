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
#region Emergency host memory backoff
$Script:VcfUpgradePrecheckMemoryPressureState = $null
function Get-VcfUpgradePrecheckMemoryPressureState {
    <#
        .SYNOPSIS
        Gets the shared pressure signal for the current launcher attempt.
        .DESCRIPTION
        Attempt-specific paths prevent state from leaking into another scan or retry.
        .OUTPUTS
        [Hashtable] Active attempt state, or null when pressure recovery is disabled.
        .EXAMPLE
        $state = Get-VcfUpgradePrecheckMemoryPressureState
        .NOTES
        Workers attach the caller's synchronized state before opening sessions.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    $state = $Script:VcfUpgradePrecheckMemoryPressureState
    if ($state -and $state.RunId -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and $state.Path -ceq $env:VCF_UPGRADE_PRECHECK_MEMORY_PRESSURE_PATH -and ($state.Requested -or $state.CheckId -ceq $Script:VcfUpgradePrecheckCurrentCheckId)) { return $state }
    return $null
}
function Initialize-VcfUpgradePrecheckMemoryPressureState {
    <#
        .SYNOPSIS
        Enables emergency recovery only for checkpointed hardware assessments.
        .DESCRIPTION
        Retains one shared pressure request across vCenters in this launcher attempt.
        .PARAMETER CheckpointDirectory
        Validated private checkpoint scope; empty disables memory recovery.
        .PARAMETER Workers
        Requested workers, updated to admitted workers before parallel execution.
        .OUTPUTS
        [Hashtable] Synchronized attempt state, or null when disabled.
        .EXAMPLE
        $state = Initialize-VcfUpgradePrecheckMemoryPressureState -CheckpointDirectory $directory -Workers 10
        .NOTES
        Contains execution metadata only, never credentials or SDK objects.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$CheckpointDirectory = '',
        [Parameter(Mandatory)] [ValidateRange(1,50)] [Int]$Workers
    )

    if (-not $CheckpointDirectory -or -not $env:VCF_UPGRADE_PRECHECK_MEMORY_PRESSURE_PATH -or -not $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) { return $null }
    if ($Script:VcfUpgradePrecheckCurrentCheckId -cnotin @('esx_hardware_detail','esx_io_device_compatibility','vsan_hcl_compliance','esx_boot_storage_readiness')) { return $null }
    $state = Get-VcfUpgradePrecheckMemoryPressureState
    if ($null -eq $state -or ($state.CheckId -cne $Script:VcfUpgradePrecheckCurrentCheckId -and -not $state.Requested)) {
        $state = [Hashtable]::Synchronized(@{RunId=$env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN;Path=$env:VCF_UPGRADE_PRECHECK_MEMORY_PRESSURE_PATH;CheckId=$Script:VcfUpgradePrecheckCurrentCheckId;Requested=$false;Workers=$Workers;DetectedAt=[DateTime]::MaxValue})
        $Script:VcfUpgradePrecheckMemoryPressureState = $state
    }
    if (-not $state.Requested) { $state.Workers = $Workers }
    return $state
}
function Assert-VcfUpgradePrecheckNoMemoryPressure {
    <#
        .SYNOPSIS
        Prevents further endpoint work after a hardware memory pause.
        .DESCRIPTION
        Cleanup remains permitted; new connections and assessments stop in this attempt.
        .EXAMPLE
        Assert-VcfUpgradePrecheckNoMemoryPressure
        .NOTES
        The supervisor validates the durable signal before permitting one recovery attempt.
    #>

    [CmdletBinding()]
    Param ()

    $state = Get-VcfUpgradePrecheckMemoryPressureState
    if ($state -and $state.Requested) {
        $exception = [InsufficientMemoryException]::new('Hardware collection paused for memory pressure. Completed host checkpoints are retained; unfinished hosts require a fresh process.')
        $exception.Data['VcfMemoryPressure'] = $true
        throw $exception
    }
}
function Request-VcfUpgradePrecheckMemoryRecovery {
    <#
        .SYNOPSIS
        Requests a durable pause after an identified hardware allocation failure.
        .DESCRIPTION
        Signals once after an allocation failure without sampling or estimating memory headroom.
        .PARAMETER State
        Shared attempt state, or null for ordinary collection guards.
        .OUTPUTS
        [Bool] Whether this attempt requested a memory pause.
        .EXAMPLE
        $pause = Request-VcfUpgradePrecheckMemoryRecovery -State $state
        .NOTES
        A failed signal write stops collection without authorizing a retry.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$State
    )

    if ($null -eq $State) { return $false }
    if ($State.Requested) { return $true }
    [Threading.Monitor]::Enter($State.SyncRoot)
    try {
        if (-not $State.Requested) {
            $State.Requested = $true
            $State.DetectedAt = [DateTime]::UtcNow
            $record = @{Version=1;RunId=$State.RunId;CheckId=$State.CheckId;ProcessId=$PID;Workers=[Int]$State.Workers;Reason='allocation-failure'}
            $null = Add-VcfUpgradePrecheckReportJournalRecord -LiteralPath $State.Path -Value ($record | ConvertTo-Json -Compress) -CommittedLength 0 -Reset
            Write-LogMessage -Type WARNING -Message "Hardware allocation failed; a fresh process with fewer workers is required. Committed hosts are preserved ($($State.Workers) workers)."
        }
    } finally { [Threading.Monitor]::Exit($State.SyncRoot) }
    return $true
}
function Get-VcfUpgradePrecheckEmergencyHostLimit {
    <#
        .SYNOPSIS
        Applies a supervised run's temporary emergency hardware concurrency ceiling.
        .DESCRIPTION
        Preserves the saved setting and ignores invalid or standalone overrides.
        .PARAMETER Requested
        Configured hardware concurrency.
        .OUTPUTS
        [Int] Concurrency for this invocation.
        .EXAMPLE
        Get-VcfUpgradePrecheckEmergencyHostLimit -Requested 10
        .NOTES
        A later independent scan receives a fresh ceiling from the supervisor.
    #>

    [CmdletBinding()]
    [OutputType([Int])]
    Param ([Parameter(Mandatory)] [ValidateRange(1,50)] [Int]$Requested)

    $ceiling = 0
    if ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and [Int]::TryParse($env:VCF_UPGRADE_PRECHECK_HOST_WORKER_CEILING,[Ref]$ceiling) -and $ceiling -ge 1 -and $ceiling -le 50) { return [Math]::Min($Requested,$ceiling) }
    return $Requested
}
#endregion
