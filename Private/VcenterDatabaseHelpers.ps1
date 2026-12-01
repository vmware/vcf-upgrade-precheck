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
#region Read-only vCenter database commands
function New-VcfUpgradePrecheckReadOnlyVcdbScript {
    <#
        .SYNOPSIS
        Builds a bounded read-only VCDB command for an internal static query.
        .DESCRIPTION
        Delivers UTF8 SQL through encoded standard input without writing an appliance file.
        Disables psql startup files, stops on SQL errors and applies a 30-second statement
        timeout. The existing appliance driver owns authentication and command execution.
        .PARAMETER Query
        Internal static SQL, including its own result-count limit where applicable.
        .OUTPUTS
        [String] Appliance shell command.
        .EXAMPLE
        New-VcfUpgradePrecheckReadOnlyVcdbScript -Query 'SELECT 1;'
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Query
    )

    $encodedSql = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Query))
    return "set -e; export PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=30000'; printf '%s' '$encodedSql' | base64 -d | /opt/vmware/vpostgres/current/bin/psql -h /var/run/vpostgres -X -q -A -t -v ON_ERROR_STOP=1 -U postgres -d VCDB"
}
function ConvertFrom-VcfUpgradePrecheckVcdbJsonEnvelope {
    <#
        .SYNOPSIS
        Rejects incomplete or oversized native database query envelopes.
        .PARAMETER Output
        Complete JSON object containing only complete and rows properties.
        .OUTPUTS
        [Hashtable] Validated envelope; row schemas remain the caller's responsibility.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckVcdbJsonEnvelope -Output $command.ScriptOutput
    #>
    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    if ($Output.Length -gt 1048576) { throw [IO.InvalidDataException]::new('Database evidence exceeds the output budget.') }
    $evidence = ConvertFrom-Json -InputObject $Output -AsHashtable -NoEnumerate -ErrorAction Stop
    if ($evidence -isnot [Collections.IDictionary] -or $evidence.Count -ne 2 -or
        $evidence.complete -isnot [Bool] -or -not $evidence.complete -or
        $evidence.rows -isnot [Array] -or $evidence.rows.Count -gt 1000) {
        throw [IO.InvalidDataException]::new('Database evidence is incomplete or exceeds the finding budget.')
    }
    return $evidence
}
#endregion
