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
"""Launch a server-selected PowerShell script with parameters passed as data."""

import json

_SCRIPT_PATH_ENV = "VCF_UPGRADE_PRECHECK_SCRIPT_PATH"
_SCRIPT_PARAMETERS_ENV = "VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS"
POWERSHELL_SCRIPT_COMMAND = ("pwsh", "-NoProfile", "-NonInteractive", "-Command", """
$scriptPath = $env:VCF_UPGRADE_PRECHECK_SCRIPT_PATH
$parameters = ConvertFrom-Json -InputObject $env:VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS -AsHashtable -ErrorAction Stop
$env:VCF_UPGRADE_PRECHECK_SCRIPT_PATH = $null
$env:VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS = $null
& $scriptPath @parameters
if ($?) { exit 0 }
if ($LASTEXITCODE) { exit $LASTEXITCODE }
exit 1
""")


def powershell_script_env(environment, script, parameters):
    return {
        **environment,
        _SCRIPT_PATH_ENV: str(script),
        _SCRIPT_PARAMETERS_ENV: json.dumps(parameters),
    }
