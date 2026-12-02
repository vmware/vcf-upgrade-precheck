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
#region Partner check
function Invoke-PartnerCheck {

    <# .SYNOPSIS Reports collector state and adapter instance health for every adapter that VCF Operations runs. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Invocation)

    $endpointId = $Invocation.target.endpointId
    $staleMinutes = 30
    if ($Invocation.PSObject.Properties['parameters'] -and $null -ne $Invocation.parameters.staleMinutes) { $staleMinutes = [Int32]$Invocation.parameters.staleMinutes }
    $collectors = @((Invoke-VcfUpgradePrecheckExtensionRestPagedGet -EndpointId $endpointId -Path '/suite-api/api/collectors' -ItemProperty collector).items)
    $adapters = @((Invoke-VcfUpgradePrecheckExtensionRestPagedGet -EndpointId $endpointId -Path '/suite-api/api/adapters' -ItemProperty adapterInstancesInfoDto).items)
    if ($collectors.Count -eq 0 -or $adapters.Count -eq 0) {
        throw [System.InvalidOperationException]::new('VCF Operations returned no collectors or no adapter instances.')
    }
    $resourcesByKind = @{}
    foreach ($kind in @($adapters | ForEach-Object { "$($_.resourceKey.adapterKindKey)|$($_.resourceKey.resourceKindKey)" } | Select-Object -Unique)) {
        $adapterKind, $resourceKind = $kind -split '\|', 2
        $path = '/suite-api/api/resources?adapterKind=' + [Uri]::EscapeDataString($adapterKind) + '&resourceKind=' + [Uri]::EscapeDataString($resourceKind)
        $byName = @{}
        foreach ($resource in @((Invoke-VcfUpgradePrecheckExtensionRestPagedGet -EndpointId $endpointId -Path $path -ItemProperty resourceList).items)) { $byName[[String]$resource.resourceKey.name] = $resource }
        $resourcesByKind[$kind] = $byName
    }

    $collectorNames = @{}
    foreach ($collector in $collectors) { $collectorNames[[String]$collector.id] = [String]$collector.name }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $rows = [System.Collections.Generic.List[Object]]::new()
    $worst = 0
    $problems = 0
    foreach ($collector in $collectors) {
        $rank = 0
        $detail = ''
        if ([String]$collector.state -cne 'UP') { $rank = 2; $detail = 'Collector is not UP.' }
        $age = $null
        if ($collector.lastHeartbeat) { $age = [Math]::Round(($now - [Int64]$collector.lastHeartbeat) / 60000, 1) }
        $rows.Add([PSCustomObject]@{ name = [String]$collector.name; type = "Collector ($($collector.type))"; state = [String]$collector.state; health = ''; minutesSinceCollection = $age; detail = $detail })
        if ($rank -gt 0) { $problems++ }
        if ($rank -gt $worst) { $worst = $rank }
    }
    foreach ($adapter in $adapters) {
        $name = [String]$adapter.resourceKey.name
        $resource = $resourcesByKind["$($adapter.resourceKey.adapterKindKey)|$($adapter.resourceKey.resourceKindKey)"][$name]
        $reasons = [System.Collections.Generic.List[String]]::new()
        $rank = 0
        $state = 'NO RESOURCE'
        $health = ''
        if ($null -ne $resource) {
            $health = [String]$resource.resourceHealth
            $states = @($resource.resourceStatusStates.resourceState | Select-Object -Unique)
            $state = $states -join '/'
            if ($health -ceq 'RED') {
                $rank = 2
                $reasons.Add('Adapter instance health is RED.')
            } elseif ($health -cne 'GREEN') {
                $rank = 1
                $reasons.Add("Adapter instance health is $health.")
            }
            if ($states | Where-Object { $_ -cne 'STARTED' }) { $rank = [Math]::Max($rank, 1); $reasons.Add('Adapter instance is not STARTED.') }
            if (@($resource.resourceStatusStates.resourceStatus) -ccontains 'NO_DATA_RECEIVING') { $rank = [Math]::Max($rank, 1); $reasons.Add('Adapter instance reports NO_DATA_RECEIVING.') }
        }
        $age = $null
        if ($adapter.lastCollected) {
            $age = [Math]::Round(($now - [Int64]$adapter.lastCollected) / 60000, 1)
            if ($age -gt $staleMinutes) { $rank = [Math]::Max($rank, 1); $reasons.Add("No collection for $age minutes.") }
        }
        if (-not [String]::IsNullOrWhiteSpace([String]$adapter.messageFromAdapterInstance)) { $reasons.Add([String]$adapter.messageFromAdapterInstance) }
        if ($rank -gt 0) {
            $collectorName = $collectorNames[[String]$adapter.collectorId]
            if ([String]::IsNullOrEmpty($collectorName)) { $collectorName = [String]$adapter.collectorId }
            $identifiers = @("Adapter instance ID: $($adapter.id).", "Collector: $collectorName.")
            if ($null -ne $resource) { $identifiers = @("Resource ID: $($resource.identifier).") + $identifiers }
            $reasons.Add($identifiers -join ' ')
        }
        $rows.Add([PSCustomObject]@{ name = $name; type = "Adapter ($($adapter.resourceKey.adapterKindKey))"; state = $state; health = $health; minutesSinceCollection = $age; detail = ($reasons -join ' ') })
        if ($rank -gt 0) { $problems++ }
        if ($rank -gt $worst) { $worst = $rank }
    }
    return [PSCustomObject]@{
        status = @('Pass', 'Warning', 'Fail')[$worst]
        summary = "$problems of $($rows.Count) VCF Operations collector(s) and adapter instance(s) report a problem."
        table = [PSCustomObject]@{
            columns = @(
                [PSCustomObject]@{ key = 'name'; label = 'Name' }
                [PSCustomObject]@{ key = 'type'; label = 'Type' }
                [PSCustomObject]@{ key = 'state'; label = 'State' }
                [PSCustomObject]@{ key = 'health'; label = 'Health' }
                [PSCustomObject]@{ key = 'minutesSinceCollection'; label = 'Minutes since last collection' }
                [PSCustomObject]@{ key = 'detail'; label = 'Detail' }
            )
            rows = $rows.ToArray()
        }
    }
}
#endregion Partner check
