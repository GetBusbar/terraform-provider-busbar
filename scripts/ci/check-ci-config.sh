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
grep -Eq "^ *- if: '\\\$CI_OPEN_MERGE_REQUESTS && \\\$CI_PIPELINE_SOURCE == \"push\"'" "$f" ||
  fail "workflow:rules lacks the '\$CI_OPEN_MERGE_REQUESTS && push -> never' rule (duplicate pipelines on MR branches)"
grep -Eq "^ *- if: '\\\$CI_COMMIT_BRANCH && \\\$CI_PIPELINE_SOURCE == \"push\"'" "$f" ||
  fail "workflow:rules lacks a branch push rule (a push to a branch with no open MR gets no pipeline)"
grep -Fq -- "- if: '\$CI_PIPELINE_SOURCE == \"push\" && \$CI_COMMIT_BRANCH && \$CI_COMMIT_BRANCH !~ /^(dev|qa|main|train\\/.+)\$/'" "$f" ||
  fail "workflow:rules lacks the never-guard for pushes to branches other than dev, qa, main and train/* (owner directive #50)"
grep -Fq -- "- if: '\$CI_COMMIT_TAG && \$CI_COMMIT_TAG !~ /^v[0-9]/'" "$f" ||
  fail "workflow:rules lacks the never-guard for tags other than v* releases (owner directive #50)"
grep -Eq '^ *retry:.*stuck_or_timeout_failure' "$f" && fail "retry.when includes stuck_or_timeout_failure"
grep -Eq '^  timeout: ([3-9]|[1-9][0-9]+) ?h' "$f" || fail "default: sets no job timeout >= 3h"
grep -Eq "file: templates/cache.yml" "$f" || fail "busbar-ci templates/cache.yml is not included"
grep -Eq "^  extends: \[\.go-setup, \.trusted-go-cache\]" "$f" || fail "go-check does not extend .trusted-go-cache (modules, build cache and toolchain from the WAN on every job)"
[ "$(grep -c "CACHE_POLICY: pull-push" "$f")" -eq 1 ] || fail "the go archive is written by more than the dev pipeline (or by none)"
grep -Eq "^  CACHE_POLICY: pull( |$)" "$f" || fail "the default CACHE_POLICY is not read-only"
grep -q 'GOPATH="$CI_PROJECT_DIR/.cache/go" GOCACHE="$CI_PROJECT_DIR/.cache/go-build"' "$f" || fail "GOPATH and GOCACHE are not the .trusted-go-cache paths"
grep -q '"$GO_JOB_DIR/tool" "$CI_PROJECT_DIR/.cache/go/pkg/mod/cache/dl/' "$f" || fail "the Go toolchain archive is not kept in the go archive"
grep -q "shasum -a 256 -c - >/dev/null 2>&1 || curl" "$(dirname "$0")/fetch-verified.sh" || fail "fetch-verified.sh downloads a kept archive on every job, not only on a miss"
[ "$rc" -eq 0 ] && echo "OK: $f workflow, retry, timeout and go archive rules"
exit "$rc"
