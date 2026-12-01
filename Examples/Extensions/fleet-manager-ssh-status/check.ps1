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

    <# .SYNOPSIS Warns when SSH is enabled on VCF Fleet Manager. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Invocation)

    $response = Invoke-VcfUpgradePrecheckExtensionRestRequest -EndpointId $Invocation.target.endpointId -Method GET -Path '/lcm/lcops/api/v2/settings/ssh'
    if ($null -eq $response.json -or $response.json.sshEnabled -isnot [Boolean]) {
        throw [System.InvalidOperationException]::new('VCF Fleet Manager did not return a Boolean sshEnabled value.')
    }
    $enabled = [Boolean]$response.json.sshEnabled
    $status = 'Pass'
    $summary = 'SSH is disabled on VCF Fleet Manager.'
    if ($enabled) {
        $status = 'Warning'
        $summary = 'SSH is enabled on VCF Fleet Manager. Disable it in Fleet Management > Lifecycle > VCF Management > Settings > System Details when remote access is not needed.'
    }
    return [PSCustomObject]@{
        status = $status
        summary = $summary
        table = [PSCustomObject]@{
            columns = @(
                [PSCustomObject]@{ key = 'setting'; label = 'Setting' }
                [PSCustomObject]@{ key = 'value'; label = 'Value' }
            )
            rows = @([PSCustomObject]@{ setting = 'SSH Enabled'; value = $enabled.ToString() })
        }
    }
}
#endregion Partner check
