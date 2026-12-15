#!/usr/bin/env bash
set -euo pipefail

directory=$(cd -- "${1:?Pass the archive directory}" && pwd)
architecture=${2:?Pass amd64 or arm64}
case $architecture in amd64|arm64) ;; *) exit 2 ;; esac
archive="$directory/vcf-upgrade-precheck-docker-linux-$architecture.tar.gz"
test -f "$archive"
output_directory=${3:-"$directory"}
mkdir -p -- "$output_directory"
staging=$(mktemp -d "$output_directory/.scan.XXXXXXXX")
trap 'rm -rf -- "$staging"' EXIT

scanner=ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
docker run --rm -i --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --entrypoint /bin/sh "$scanner" -ec '
        cat >/tmp/image.tar.gz
        trivy image --input /tmp/image.tar.gz --cache-dir /tmp/trivy --scanners vuln --list-all-pkgs \
            --no-progress --format json --output /tmp/scan.json
        trivy image --input /tmp/image.tar.gz --cache-dir /tmp/trivy --scanners vuln --skip-db-update \
            --no-progress --format cyclonedx --output /tmp/sbom.json
        tar -cf - -C /tmp scan.json sbom.json
    ' < "$archive" > "$staging/evidence.tar"
tar -xOf "$staging/evidence.tar" scan.json > "$staging/scan.json"
tar -xOf "$staging/evidence.tar" sbom.json > "$staging/sbom.json"
mv -f -- "$staging/scan.json" "$output_directory/$architecture.trivy.json"
mv -f -- "$staging/sbom.json" "$output_directory/$architecture.cdx.json"
