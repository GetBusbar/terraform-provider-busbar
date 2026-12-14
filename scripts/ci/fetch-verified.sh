#!/bin/sh
# fetch-verified.sh URL SHA256 DEST [ARCHIVE]: download a pinned tarball, check its SHA-256, unpack it into DEST (created
# if missing). Shared by the Go and Rust toolchain installs in .gitlab-ci.yml. Without ARCHIVE the tarball is removed
# after unpacking. With ARCHIVE it is kept there (a path inside a CI cache): it is downloaded only when the kept copy is
# missing or fails its SHA-256, and checked before every use; other files beside it (an old version) are removed.
set -eu
url="$1" sha="$2" dest="$3" keep="${4:-}"
mkdir -p "$dest"
tgz="${keep:-$dest/.download.tgz}"
mkdir -p "$(dirname "$tgz")"
if [ -n "$keep" ]; then find "$(dirname "$tgz")" -type f ! -name "$(basename "$tgz")" -delete; fi
if ! echo "$sha  $tgz" | shasum -a 256 -c - >/dev/null 2>&1; then
  curl -fsSL --retry 3 --connect-timeout 30 --max-time 300 --retry-max-time 600 -o "$tgz" "$url"
  echo "$sha  $tgz" | shasum -a 256 -c -
fi
tar -xzf "$tgz" -C "$dest"
if [ -z "$keep" ]; then rm -f "$tgz"; fi
