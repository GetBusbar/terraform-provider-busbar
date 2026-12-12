#!/bin/sh
# Scrubbed one-way GitHub mirror via prebuilt busbar-release (pinned SHA256).
set -eu

REV="8c2b8c9251e9c92d0d4f822cba462fb47dd1b63e"
case "$(uname -sm)" in
  "Darwin arm64")                 target="aarch64-apple-darwin";     sum="28581a307360dabeb76c26ac017effa445e2fd64bedea0b1dd7672703a20eeca" ;;
  "Darwin x86_64")                target="x86_64-apple-darwin";      sum="4ea55584c5c897d582adab754d4c1c58ea7879f21b983f6ab42b64c30d84a93c" ;;
  "Linux aarch64"|"Linux arm64")  target="aarch64-unknown-linux-gnu"; sum="c67f0d5683f6866a0d06e93878a6cd81de4a7598dbdbfb556fb45cff369a117c" ;;
  "Linux x86_64")                 target="x86_64-unknown-linux-gnu"; sum="3afd7f6ad8c5ff780fbe7f5c1ffb3254fbf08aae4fca8d3f1b514f043daaa0a0" ;;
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
