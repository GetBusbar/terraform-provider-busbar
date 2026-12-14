#!/bin/sh
# Runtime protected-pool guard (invoked by ci-pool-tags). Verifies that:
#  - ci-pool-tags routes through BUSBAR_POOL_GUARD_TAG and runs on the expected class for this ref;
#  - on protected non-MR refs, BUSBAR_POOL_SUFFIX resolves build jobs (default.tags) to a -protected pool
#    even if the protected group variable is missing;
#  - no literal unprotected class tags appear in .gitlab-ci.yml.
set -eu
f="${1:-.gitlab-ci.yml}"

awk '
  /^ci-pool-tags:/ { guard = 1; next }
  /^[^[:space:]#]/ { guard = 0 }
  guard && /^  tags: \["\$\{BUSBAR_POOL_GUARD_TAG\}"\]/ { routed = 1 }
  END { if (!routed) { print "FAIL: ci-pool-tags requires the pool tag for its ref"; exit 1 } }
' "$f"

expected_guard=nix
expected_suffix=""
if [ "${CI_COMMIT_REF_PROTECTED:-}" = true ] && [ "${CI_PIPELINE_SOURCE:-}" != merge_request_event ]; then
  expected_guard=mac-protected
  expected_suffix=-protected
fi

if [ "${BUSBAR_POOL_GUARD_TAG:-}" != "$expected_guard" ]; then
  echo "FAIL: ci-pool-tags requires BUSBAR_POOL_GUARD_TAG=$expected_guard for this ref (got '${BUSBAR_POOL_GUARD_TAG:-}')"
  exit 1
fi

if [ "${BUSBAR_POOL_SUFFIX:-}" != "$expected_suffix" ]; then
  echo "FAIL: build jobs require BUSBAR_POOL_SUFFIX=$expected_suffix for this ref (got '${BUSBAR_POOL_SUFFIX:-}')"
  exit 1
fi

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

resolved_tags=$(printf '%s\n' "$default_tags" | sed "s/\${BUSBAR_POOL_SUFFIX}/${BUSBAR_POOL_SUFFIX:-}/g")
if [ "$expected_suffix" = "-protected" ]; then
  case "$resolved_tags" in
    *"-protected"*) ;;
    *)
      echo "FAIL: resolved default build tags do not target a protected pool: [$resolved_tags]"
      exit 1
      ;;
  esac
fi

# Refuse literal unprotected class tags in the CI YAML.
bad=$(awk '/^[[:space:]]*tags:[[:space:]]*\[["\047]?(mac|native|nix|linux|x86)([^-[:alnum:]_$]|$)/ {print FILENAME":"FNR": "$0}' "$f")
if [ -n "$bad" ]; then
  echo "FAIL: protected-ref pipelines would run these on an unprotected runner (write the tag with the BUSBAR_POOL_SUFFIX suffix):"
  echo "$bad"
  exit 1
fi

grep -q '^  BUSBAR_POOL_SUFFIX: ""' "$f" || {
  echo 'FAIL: .gitlab-ci.yml does not declare the default BUSBAR_POOL_SUFFIX: "" under variables:'
  exit 1
}
