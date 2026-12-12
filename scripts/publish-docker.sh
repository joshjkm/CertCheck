#!/usr/bin/env bash
# Builds release archives for Windows, macOS and Linux inside Docker into ./publish/dist.
# See scripts/publish-docker.ps1 for what is produced.
#
# Environment overrides (all optional):
#   OUTPUT                 output folder (default: <repo>/publish/dist)
#   RIDS                   space-separated runtime identifiers
#   VERSION                version for file names (default: <Version> in Directory.Build.props)
#   BUNDLE_ID              macOS CFBundleIdentifier
#   OPENSSL_WIN_VERSION    Win64 OpenSSL installer version to bundle (needs OPENSSL_WIN_SHA256 too)
#   OPENSSL_WIN_SHA256
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${OUTPUT:-$root/publish/dist}"
mkdir -p "$output"

if [[ -n "${OPENSSL_WIN_VERSION:-}" && -z "${OPENSSL_WIN_SHA256:-}" ]] || [[ -z "${OPENSSL_WIN_VERSION:-}" && -n "${OPENSSL_WIN_SHA256:-}" ]]; then
    echo "OPENSSL_WIN_VERSION and OPENSSL_WIN_SHA256 must be set together." >&2
    exit 1
fi

args=(build --target artifacts --output "type=local,dest=$output")
[[ -n "${RIDS:-}" ]]      && args+=(--build-arg "RIDS=$RIDS")
[[ -n "${VERSION:-}" ]]   && args+=(--build-arg "VERSION=$VERSION")
[[ -n "${BUNDLE_ID:-}" ]] && args+=(--build-arg "BUNDLE_ID=$BUNDLE_ID")
[[ -n "${OPENSSL_WIN_VERSION:-}" ]] && args+=(--build-arg "OPENSSL_WIN_VERSION=$OPENSSL_WIN_VERSION" --build-arg "OPENSSL_WIN_SHA256=$OPENSSL_WIN_SHA256")

docker "${args[@]}" "$root"

echo
echo "Archives in $output:"
ls -lh "$output"
