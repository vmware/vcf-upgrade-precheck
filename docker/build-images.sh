#!/usr/bin/env bash
set -euo pipefail

usage="Usage: $0 [output-directory] [amd64|arm64]"
case ${1:-} in
    -h|--help) printf '%s\n' "$usage"; exit 0 ;;
esac
if [[ $# -gt 2 ]]; then
    printf '%s\n' "$usage" >&2
    exit 2
fi

case ${2:-} in
    '') architectures=(amd64 arm64) ;;
    amd64|arm64) architectures=("$2") ;;
    *) printf '%s\n' "$usage" >&2; exit 2 ;;
esac

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output_dir=${1:-"$repo_root/dist"}
if ! revision=$(git -C "$repo_root" rev-parse --verify HEAD 2>/dev/null) ||
    ! git -C "$repo_root" diff --quiet "$revision" --; then
    revision=uncommitted
fi
if command -v sha256sum >/dev/null; then
    checksum_command=(sha256sum)
elif command -v shasum >/dev/null; then
    checksum_command=(shasum -a 256)
else
    printf '%s\n' 'Install sha256sum or shasum to generate Docker archive checksums.' >&2
    exit 1
fi
docker buildx version >/dev/null
mkdir -p -- "$output_dir"
staging_dir=$(mktemp -d "$output_dir/.build.XXXXXXXX")
trap 'rm -rf -- "$staging_dir"' EXIT

for arch in "${architectures[@]}"; do
    image="vcf-upgrade-precheck:$arch"
    archive="vcf-upgrade-precheck-docker-linux-$arch.tar.gz"

    docker buildx build --platform "linux/$arch" \
        --file "$repo_root/docker/Dockerfile" --tag "$image" \
        --label "org.opencontainers.image.revision=$revision" \
        --no-cache --provenance=false --sbom=false --load "$repo_root"
    docker image save "$image" | gzip -n > "$staging_dir/$archive"
    (cd -- "$staging_dir" && "${checksum_command[@]}" "$archive") > "$staging_dir/$archive.SHA256"
done

for arch in "${architectures[@]}"; do
    archive="vcf-upgrade-precheck-docker-linux-$arch.tar.gz"
    mv -f -- "$staging_dir/$archive" "$output_dir/$archive"
    mv -f -- "$staging_dir/$archive.SHA256" "$output_dir/$archive.SHA256"
    ls -lh -- "$output_dir/$archive" "$output_dir/$archive.SHA256"
done
