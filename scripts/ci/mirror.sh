#!/bin/sh
# Scrubbed one-way GitHub mirror via prebuilt busbar-release (pinned SHA256).
set -eu

REV="8d69b83abc22dcabf9cb21b1082e25a61e309dd4"
case "$(uname -sm)" in
  "Darwin arm64")                 target="aarch64-apple-darwin";     sum="55b552b5d3894dfeb48146b0427b8271d7f5c6b1f1389c499170a4d33db50ba1" ;;
  "Darwin x86_64")                target="x86_64-apple-darwin";      sum="73b76a5532a889747b8a48af27bdf2585077ad79e1755f7f38b71bf69e68d154" ;;
  "Linux aarch64"|"Linux arm64")  target="aarch64-unknown-linux-gnu"; sum="604f609663309c56636eb02c04b2d57f2dcc8e2e47dff8ddec4590d7a9c9d2a7" ;;
  "Linux x86_64")                 target="x86_64-unknown-linux-gnu"; sum="634f76915dbd76510577887d22a1d9f94f6c0c6dbc4a219ce1352f07cbca6b70" ;;
  *) echo "mirror: unsupported host $(uname -sm)" >&2; exit 1 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/busbar-mirror-XXXXXX")
hdr="${TMPDIR:-/tmp}/job-token-${CI_JOB_ID:-$$}.h"
cleanup() { rm -rf "$work" "$hdr"; }
trap cleanup EXIT INT TERM

(umask 077; printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$hdr")
bin="busbar-release-$target"
url="$CI_API_V4_URL/projects/29/packages/generic/busbar-release-tools/$REV/$bin"

echo "mirror: fetching $bin @ $REV"
curl -fsS -m 300 --proto =https --retry 3 --retry-all-errors --retry-delay 2 --retry-max-time 600 \
  -H @"$hdr" -o "$work/$bin" "$url"

if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$sum" "$work/$bin" | sha256sum -c -
else
  printf '%s  %s\n' "$sum" "$work/$bin" | shasum -a 256 -c -
fi

chmod 755 "$work/$bin"
rm -f "$hdr"
"$work/$bin" mirror
