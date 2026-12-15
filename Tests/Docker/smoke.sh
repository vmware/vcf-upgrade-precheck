#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
export PRECHECK_SMOKE_IMAGE=${1:?Pass the local image tag to test}
export VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS=false
export VCF_UPGRADE_PRECHECK_DOCKER_PORT=18766
export VCF_UPGRADE_PRECHECK_CPUS=2 VCF_UPGRADE_PRECHECK_MEMORY=2g VCF_UPGRADE_PRECHECK_PIDS=256
project="precheck-smoke-$$-$RANDOM"
compose=(docker compose -p "$project" -f "$repo/docker/docker-compose.yml"
    -f "$repo/docker/compose.resource-limits.yml" -f "$repo/Tests/Docker/compose.smoke.yml")
service=vcf-upgrade-precheck
container=

cleanup() {
    if [[ $1 != 0 ]]; then "${compose[@]}" logs "$service" >&2 || true; fi
    "${compose[@]}" down --volumes >/dev/null || true
}
trap 'cleanup "$?"' EXIT

start() {
    "${compose[@]}" up -d --no-build --pull never
    container=$("${compose[@]}" ps -q "$service")
    test "$(docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' "$container")" \
        = 'none true 2000000000 2147483648 256'
    docker exec -i "$container" python3 - < "$repo/Tests/Docker/check-runtime.py"
    docker exec --user 10002:10002 "$container" test ! -r /data/Run/server.token
    docker exec -e "EXPECTED_TLS=$1" "$container" pwsh -NoProfile -NonInteractive -Command '
        $ErrorActionPreference = "Stop"
        Import-Module VMware.VimAutomation.Core
        $config = Get-PowerCLIConfiguration -Scope User
        if ($config.InvalidCertificateAction -ne $env:EXPECTED_TLS -or $config.DefaultVIServerMode -ne "Multiple") { exit 1 }
    '
}

workspace_identity() {
    docker exec "$container" python3 -c '
import os
from vcf_upgrade_precheck_server.telemetry import _identity_path, _random_identity
path = _identity_path(os.environ)
assert path.is_relative_to("/data/Config")
print(_random_identity(path))
'
}

start Fail
docker exec "$container" sh -ec 'printf "%s\n" lifecycle > /data/Findings/smoke.txt'
original_token_digest=$(docker exec "$container" sha256sum /data/Run/server.token)
original_identity=$(workspace_identity)
export VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS=true
start Ignore
test "$(docker exec "$container" cat /data/Findings/smoke.txt)" = lifecycle
test "$(docker exec "$container" sha256sum /data/Run/server.token)" != "$original_token_digest"
test "$(workspace_identity)" = "$original_identity"
