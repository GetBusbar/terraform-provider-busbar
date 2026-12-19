#!/bin/sh
# Runner pool tag guard (invoked by ci-pool-tags). Verifies that:
#  - ci-pool-tags runs on the base native class;
#  - default.tags declares a clean base tag;
#  - no retired -protected runner tags or BUSBAR_POOL_SUFFIX/BUSBAR_POOL_GUARD_TAG variables remain.
set -eu
f="${1:-.gitlab-ci.yml}"

awk '
  /^ci-pool-tags:/ { guard = 1; next }
  /^[^[:space:]#]/ { guard = 0 }
  guard && /^  tags: \["native"\]/ { routed = 1 }
  END { if (!routed) { print "FAIL: ci-pool-tags requires the base native runner tag"; exit 1 } }
' "$f"

default_tags=$(awk '
  /^default:/ { active = 1; next }
  /^[^[:space:]#]/ { active = 0 }
  active && /^[[:space:]]*tags:[[:space:]]*\[/ {
    sub(/^[[:space:]]*tags:[[:space:]]*\[/, "")
    sub(/\].*$/, "")
    print
    found = 1
    exit
  }
  END { if (!found) exit 1 }
' "$f") || { echo "FAIL: default: does not declare tags"; exit 1; }

case "$default_tags" in
  *"-protected"*|*"BUSBAR_POOL_SUFFIX"*|*"BUSBAR_POOL_GUARD_TAG"*)
    echo "FAIL: default build tags must not use retired -protected or pool-suffix variables: [$default_tags]"
    exit 1
    ;;
esac

# Refuse retired -protected runner tags or pool-suffix variables anywhere in CI YAML.
bad=$(awk '
  {
    line = $0
    sub(/[[:space:]]+#.*/, "", line)
    sub(/[[:space:]]+$/, "", line)
    if (line ~ /^[[:space:]]*$/) next
    match(line, /^ */)
    indent = RLENGTH
    if (in_tags && indent <= tags_indent && line !~ /^[[:space:]]*-/) {
      in_tags = 0
    }
    if (line ~ /^[[:space:]]*tags:/) {
      if (line ~ /(-protected|BUSBAR_POOL_SUFFIX|BUSBAR_POOL_GUARD_TAG)/) {
        print FILENAME":"FNR": "$0
      }
      if (line ~ /^[[:space:]]*tags:[[:space:]]*$/) {
        in_tags = 1
        tags_indent = indent
      } else {
        in_tags = 0
      }
      next
    }
    if (in_tags) {
      if (line ~ /^[[:space:]]*-/) {
        if (line ~ /(-protected|BUSBAR_POOL_SUFFIX|BUSBAR_POOL_GUARD_TAG)/) {
          print FILENAME":"FNR": "$0
        }
        next
      }
      in_tags = 0
    }
  }
' "$f")
if [ -n "$bad" ]; then
  echo "FAIL: retired -protected runner tags or pool-suffix variables found:"
  echo "$bad"
  exit 1
fi

if grep -qE 'BUSBAR_POOL_SUFFIX|BUSBAR_POOL_GUARD_TAG|protected-pool-guard\.yml' "$f"; then
  echo "FAIL: .gitlab-ci.yml must not reference BUSBAR_POOL_SUFFIX, BUSBAR_POOL_GUARD_TAG, or protected-pool-guard.yml"
  exit 1
fi
