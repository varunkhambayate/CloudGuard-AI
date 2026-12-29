#!/usr/bin/env bash
# Install the pinned Linux amd64 release into the provided bin directory.
set -euo pipefail
version=0.77.0
dest="${1:?Pass an install directory}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
archive="trivy_${version}_Linux-64bit.tar.gz"
base="https://github.com/aquasecurity/trivy/releases/download/v$version"
curl --fail --silent --show-error --location --retry 3 "$base/$archive" -o "$archive"
# SHA-256 from the official v0.77.0 checksums, verified locally.
printf '%s  %s\n' 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' "$archive" | sha256sum --check -
tar -xzf "$archive" trivy
install -m 0755 trivy "$dest/trivy"
"$dest/trivy" --version
