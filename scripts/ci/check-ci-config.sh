#!/bin/sh
# Static self-check of .gitlab-ci.yml (run by go-check). Fails when the pipeline config regresses on:
#  - branch pipelines: a push to a branch with no open MR must get a pipeline, and a push to a branch that has one
#    must not (the MR pipeline covers it), via $CI_OPEN_MERGE_REQUESTS;
#  - retry: a job that hits its timeout must fail, not be retried (a hang must not cost 3x the timeout);
#  - every job runs under an explicit timeout;
#  - the go archive (owner, 1 Dec: no per-job WAN pull of modules or the toolchain): go-check extends busbar-ci
#    .trusted-go-cache (one archive per go.sum on the MinIO cache, read everywhere, written only by the dev pipeline),
#    GOPATH and GOCACHE are its paths, and the toolchain archive lives in it, downloaded only on a miss.
set -eu
f="${1:-.gitlab-ci.yml}"
rc=0
fail() { echo "FAIL: $*"; rc=1; }
# Match the rules together with their actions, in first-match order.
workflow=$(awk '
  /^workflow:/ { workflow = 1; next }
  workflow && /^[^[:space:]#]/ { exit }
  workflow && /^[[:space:]]*($|#)/ { next }
  workflow { sub(/ #.*/, ""); print }
' "$f")
# The protected release rule can also be supplied by the mirror job change.
mirror_rule="    - if: '\$CI_COMMIT_REF_PROTECTED == \"true\" && \$CI_COMMIT_TAG =~ /^v[0-9]/'"
workflow=$(printf '%s\n' "$workflow" | awk -v rule="$mirror_rule" '$0 != rule')
expected=$(cat <<'RULES'
  rules:
    - if: '$CI_COMMIT_TAG && $CI_COMMIT_TAG !~ /^v[0-9]/'
      when: never
    - if: '$CI_COMMIT_TAG && $CI_PIPELINE_SOURCE == "push"'
    - if: '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH && $CI_COMMIT_BRANCH !~ /^(dev|qa|main|train\/.+)$/'
      when: never
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
      variables: {CACHE_POLICY: pull-push}
    - if: '$CI_OPEN_MERGE_REQUESTS && $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH !~ /^(dev|qa|main)$/'
      when: never
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH && $CI_PIPELINE_SOURCE == "push"'
    - if: '$CI_PIPELINE_SOURCE == "web"'
RULES
)
[ "$workflow" = "$expected" ] ||
  fail "workflow rules changed: expected release pushes, the default-branch exception, and qa pushes only when no MR is open"
for job in go-check ci-checks ci-pool-tags; do
  awk -v job="$job" '
    $0 == job ":" { active = 1; next }
    /^[^[:space:]#]/ { active = 0 }
    active && /^  timeout: 3h[[:space:]]*$/ { timeout = 1 }
    END { exit !timeout }
  ' "$f" || fail "$job must explicitly set timeout: 3h"
done
awk '
  function reason(value) {
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
    if (value !~ /^(runner_system_failure|scheduler_failure|api_failure)$/) bad = 1
    reasons++
  }
  function inline_reasons(value, parts, count, i) {
    if (value !~ /^\[[^][]+\]$/) { bad = 1; return }
    count = split(substr(value, 2, length(value) - 2), parts, ",")
    for (i = 1; i <= count; i++) reason(parts[i])
  }
  function finish_retry() {
    if (retry && (seen_when != 1 || !reasons)) bad = 1
    retry = seen_when = reasons = list = 0
  }
  {
    sub(/[[:space:]]+#.*/, "")
    sub(/[[:space:]]+$/, "")
    if ($0 ~ /^[[:space:]]*($|#)/) next
    match($0, /^ */)
    indent = RLENGTH
    if (retry && indent <= retry_indent) finish_retry()
    if ($0 ~ /^ *retry *:/) {
      finish_retry()
      retry = 1
      retry_indent = indent
      value = $0
      sub(/^ *retry *: */, "", value)
      if (value != "") {
        # The flow mapping must contain only the retry count and reason list.
        if (value ~ /^\{ *max *: *[0-9]+ *, *when *: *\[[^][]+\] *\}$/) {
          sub(/^\{ *max *: *[0-9]+ *, *when *: */, "", value)
          sub(/ *\}$/, "", value)
        } else if (value ~ /^\{ *when *: *\[[^][]+\] *, *max *: *[0-9]+ *\}$/) {
          sub(/^\{ *when *: */, "", value)
          sub(/ *, *max *: *[0-9]+ *\}$/, "", value)
        } else {
          bad = 1
        }
        inline_reasons(value)
        seen_when = 1
        finish_retry()
      }
    } else if (retry && $0 ~ /^ *when *:/) {
      seen_when++
      value = $0
      sub(/^ *when *: */, "", value)
      list = (value == "")
      when_indent = indent
      if (!list) inline_reasons(value)
    } else if (retry && list && indent >= when_indent && $0 ~ /^ *- +/) {
      value = $0
      sub(/^ *- +/, "", value)
      reason(value)
    } else if (retry) {
      list = 0
      if ($0 !~ /^ *max *: *[0-9]+$/) bad = 1
    }
  }
  END { finish_retry(); exit bad }
' "$f" || fail "retry.when must explicitly list only transient runner or system failures"
awk '
  /^default:/ { active = 1; next }
  /^[^[:space:]#]/ { active = 0 }
  active && /^  timeout: 3h[[:space:]]*$/ { timeout = 1 }
  END { exit !timeout }
' "$f" || fail "default: must set timeout: 3h"
grep -Eq "file: templates/cache.yml" "$f" || fail "busbar-ci templates/cache.yml is not included"
grep -Eq "^  extends: \[\.go-setup, \.trusted-go-cache\]" "$f" || fail "go-check does not extend .trusted-go-cache (modules, build cache and toolchain from the WAN on every job)"
[ "$(grep -c "CACHE_POLICY: pull-push" "$f")" -eq 1 ] || fail "the go archive is written by more than the dev pipeline (or by none)"
grep -Eq "^  CACHE_POLICY: pull( |$)" "$f" || fail "the default CACHE_POLICY is not read-only"
grep -q 'GOPATH="$CI_PROJECT_DIR/.cache/go" GOCACHE="$CI_PROJECT_DIR/.cache/go-build"' "$f" || fail "GOPATH and GOCACHE are not the .trusted-go-cache paths"
grep -q '"$GO_JOB_DIR/tool" "$CI_PROJECT_DIR/.cache/go/pkg/mod/cache/dl/' "$f" || fail "the Go toolchain archive is not kept in the go archive"
awk '
  /^if ! .*shasum -a 256 -c - >\/dev\/null 2>&1; then$/ { section = 1; next }
  section == 1 && /^  curl / { section = 2; next }
  section == 2 && /^  .*shasum -a 256 -c -$/ { section = 3; next }
  section == 3 && /^fi$/ { section = 4; next }
  /shasum -a 256|curl -/ { bad = 1 }
  END { exit (section != 4 || bad) }
' "$(dirname "$0")/fetch-verified.sh" || fail "fetch-verified.sh must download and reverify only after a cache miss"
grep -q 'sh scripts/ci/check-pool-tags.sh \.gitlab-ci\.yml' "$f" || fail "ci-pool-tags must invoke scripts/ci/check-pool-tags.sh"
if CI_COMMIT_REF_PROTECTED=true CI_PIPELINE_SOURCE=push BUSBAR_POOL_GUARD_TAG=mac-protected BUSBAR_POOL_SUFFIX="" \
  sh "$(dirname "$0")/check-pool-tags.sh" "$f" >/dev/null 2>&1; then
  fail "check-pool-tags.sh passed on a protected ref when BUSBAR_POOL_SUFFIX was empty"
fi
CI_COMMIT_REF_PROTECTED=true CI_PIPELINE_SOURCE=push BUSBAR_POOL_GUARD_TAG=mac-protected BUSBAR_POOL_SUFFIX="-protected" \
  sh "$(dirname "$0")/check-pool-tags.sh" "$f" >/dev/null || fail "check-pool-tags.sh failed on a valid protected ref"
CI_COMMIT_REF_PROTECTED=false CI_PIPELINE_SOURCE=merge_request_event BUSBAR_POOL_GUARD_TAG=nix BUSBAR_POOL_SUFFIX="" \
  sh "$(dirname "$0")/check-pool-tags.sh" "$f" >/dev/null || fail "check-pool-tags.sh failed on a valid MR ref"
[ "$rc" -eq 0 ] && echo "OK: $f workflow, retry, timeout and go archive rules"
exit "$rc"
