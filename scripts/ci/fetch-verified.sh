#!/bin/sh
# fetch-verified.sh URL SHA256 DEST: download a pinned tarball, check its SHA-256, unpack it into DEST (created if
# missing) and remove the tarball. Shared by the Go toolchain and CPython installs in .gitlab-ci.yml.
set -eu
url="$1" sha="$2" dest="$3"
mkdir -p "$dest"
tgz="$dest/.download.tgz"
curl -fsSL --retry 3 -o "$tgz" "$url"
echo "$sha  $tgz" | shasum -a 256 -c -
tar -xzf "$tgz" -C "$dest"
rm -f "$tgz"
