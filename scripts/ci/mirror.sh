#!/bin/sh
# Scrubbed one-way GitHub mirror via prebuilt busbar-release (pinned SHA256).
set -eu

# Lock PATH to read-only system directories so unprotected jobs on the shared Mac host
# cannot shadow curl, shasum, uname, mktemp, or chmod before verifying busbar-release.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

REV="6668cb005492f9c8c6e6feb3a223c5ff0c7c2ec8"
case "$(uname -sm)" in
  "Darwin arm64")                 target="aarch64-apple-darwin";     sum="4bacf67ac8b5866e278ba3892bfa1441fc65c780d3a818601f4ee42c6a6d391b" ;;
  "Darwin x86_64")                target="x86_64-apple-darwin";      sum="42de2dccb988e34d8a3c801545744c94422d6200a20cedc24cbe13f3c6aa0d91" ;;
  "Linux aarch64"|"Linux arm64")  target="aarch64-unknown-linux-gnu"; sum="c6d65e55e8b8585bdd59fb64acde7c77b08b6f4b540e113b90aaae2342df0353" ;;
  "Linux x86_64")                 target="x86_64-unknown-linux-gnu"; sum="88a85eec54e8a8f5b094c73457fb63c3d4183ee4bc5d093198a6422b8381bf93" ;;
  *) echo "mirror: unsupported host $(uname -sm)" >&2; exit 1 ;;
esac

work=
cleanup() { if [ -n "$work" ]; then rm -rf "$work"; fi; }
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
work=$(mktemp -d "${TMPDIR:-/tmp}/busbar-mirror-XXXXXX")
chmod 700 "$work"
hdr="$work/job-token.h"

(umask 077; printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$hdr")
bin="busbar-release-$target"
url="$CI_API_V4_URL/projects/29/packages/generic/busbar-release-tools/$REV/$bin"

MAX_BYTES=104857600
echo "mirror: fetching $bin @ $REV"
if ! curl --disable -fsS -m 300 --proto =https --max-filesize "$MAX_BYTES" \
  --retry 3 --retry-all-errors --retry-delay 2 --retry-max-time 600 \
  -H @"$hdr" -o "$work/$bin" "$url"; then
  echo "mirror: download failed or exceeded $MAX_BYTES bytes" >&2
  exit 1
fi
if ! bytes=$(wc -c < "$work/$bin") || ! [ "$bytes" -le "$MAX_BYTES" ]; then
  echo "mirror: download failed or exceeded $MAX_BYTES bytes" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$sum" "$work/$bin" | sha256sum -c -
else
  printf '%s  %s\n' "$sum" "$work/$bin" | shasum -a 256 -c -
fi

chmod 755 "$work/$bin"
rm -f "$hdr"
"$work/$bin" mirror
