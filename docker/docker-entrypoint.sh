#!/bin/sh
# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# Runs Initialize-VcfUpgradePrecheck non-interactively (the module's own -BaseDirectory parameter
# skips its interactive Resolve-VcfUpgradePrecheckBaseDirectory prompt) against the mounted /data
# volume, then starts the report viewer in the foreground so Docker owns its lifecycle.
#
# VcfUpgradePrecheck has no TLS-bypass setting of its own - it reads PowerCLI's own
# InvalidCertificateAction (see Resolve-VcfUpgradePrecheckAllowInsecureTls in Private/Settings.ps1),
# and normally an operator sets that themselves with Set-PowerCLIConfiguration. A container
# has no interactive shell to run that in ahead of time, so VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS is
# the container-only equivalent - it is translated to a fixed, known-safe literal value
# below (Ignore/Fail) rather than interpolated, and defaults to the secure Fail. Scope
# User so it applies to every `pwsh -File` subprocess run by the container account.
set -e

if [ ! -w /data ] || [ "$(stat -c %u /data)" != "$(id -u)" ]; then
    echo 'The VCF Upgrade PreCheck workspace at /data must be writable and owned by the container user (UID 10001). See the Docker workspace upgrade instructions.' >&2
    exit 1
fi

if [ "${VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS:-false}" = "true" ]; then
    cert_action=Ignore
else
    cert_action=Fail
fi

pwsh -NoProfile -NonInteractive -Command "
    \$ErrorActionPreference = 'Stop'
    Import-Module VcfUpgradePrecheck -ErrorAction Stop
    Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction $cert_action -DefaultVIServerMode Multiple -Confirm:\$false | Out-Null
    if (-not (Initialize-VcfUpgradePrecheck -BaseDirectory /data)) { exit 1 }
"

exec python3 Start-VcfUpgradePrecheckServer.py --base-directory /data --port 8766 "$@"
