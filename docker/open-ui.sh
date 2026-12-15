#!/usr/bin/env bash
# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.

set +x
set -euo pipefail
export LC_ALL=C

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

command -v docker >/dev/null || fail 'Install Docker and make the Docker CLI available on PATH.'
command -v curl >/dev/null || fail 'Install curl and make it available on PATH.'

if [[ -n ${DOCKER_CONTEXT:-} || -z ${DOCKER_HOST:-} ]]; then
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}') ||
        fail 'Could not inspect the active Docker context.'
else
    endpoint=$DOCKER_HOST
fi

local_endpoint_pattern='^unix:///[^[:cntrl:]]+$'
[[ $endpoint =~ $local_endpoint_pattern ]] ||
    fail 'Select a local Docker context before opening the browser.'

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
container_id_pattern='^[0-9a-f]{12,64}$'
if ! container=$(docker compose -f "$script_dir/docker-compose.yml" ps -q vcf-upgrade-precheck) ||
    [[ ! $container =~ $container_id_pattern ]]; then
    fail 'Start the VCF Upgrade PreCheck container with Docker Compose first.'
fi

binding_pattern='^([1-9][0-9]{0,4})/tcp[[:blank:]]+->[[:blank:]]+127\.0\.0\.1:([1-9][0-9]{0,4})$'
if ! binding=$(docker port "$container") || [[ ! $binding =~ $binding_pattern ]] ||
    [[ ${BASH_REMATCH[1]} != "${BASH_REMATCH[2]}" ]] || (( BASH_REMATCH[1] > 65535 )); then
    fail 'VCF Upgrade PreCheck must publish its browser port on 127.0.0.1.'
fi
url="http://127.0.0.1:${BASH_REMATCH[1]}"

curl_options=(--noproxy '*' --silent --output /dev/null --write-out '%{http_code}')
SECONDS=0
until status=$(curl -q "${curl_options[@]}" --connect-timeout 2 --max-time 2 "$url/ui/session-auth.js") &&
    [[ $status == 200 ]]; do
    (( SECONDS < 30 )) || fail 'VCF Upgrade PreCheck did not respond. Check its Docker Compose logs.'
    sleep 1
done

token_pattern='^[A-Za-z0-9_-]+$'
if ! token=$(docker exec "$container" cat /data/Run/server.token) || [[ ! $token =~ $token_pattern ]]; then
    fail 'Could not read the VCF Upgrade PreCheck sign-in token. Check its Docker Compose logs.'
fi

sign_in_url="$url/?token=$token"
# Pass the sign-in URL through stdin to keep the token out of curl's process parameters.
if ! status=$(printf 'url = "%s"\n' "$sign_in_url" |
    curl -q "${curl_options[@]}" --connect-timeout 5 --max-time 5 --config -) || [[ $status != 200 ]]; then
    fail "The server at $url did not accept the container sign-in token. Check for another service on that port or rerun the launcher after VCF Upgrade PreCheck restarts."
fi

case $(uname -s) in
    Darwin) opener=open ;;
    *) opener=xdg-open ;;
esac

"$opener" "$sign_in_url" >/dev/null 2>&1 ||
    fail 'Could not open the default browser. Check that a browser is configured and that you are running from a desktop session.'
