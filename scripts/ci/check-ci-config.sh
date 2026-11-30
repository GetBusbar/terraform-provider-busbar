#!/bin/sh
# Static self-check of .gitlab-ci.yml (run by go-check). Fails when the pipeline config regresses on:
#  - branch pipelines: a push to a branch with no open MR must get a pipeline, and a push to a branch that has one
#    must not (the MR pipeline covers it), via $CI_OPEN_MERGE_REQUESTS;
#  - retry: a job that hits its timeout must fail, not be retried (a hang must not cost 3x the timeout);
#  - every job runs under an explicit timeout.
set -eu
f="${1:-.gitlab-ci.yml}"
rc=0
fail() { echo "FAIL: $*"; rc=1; }
grep -Eq "^ *- if: '\\\$CI_OPEN_MERGE_REQUESTS && \\\$CI_PIPELINE_SOURCE == \"push\"'" "$f" ||
  fail "workflow:rules lacks the '\$CI_OPEN_MERGE_REQUESTS && push -> never' rule (duplicate pipelines on MR branches)"
grep -Eq "^ *- if: '\\\$CI_COMMIT_BRANCH && \\\$CI_PIPELINE_SOURCE == \"push\"'" "$f" ||
  fail "workflow:rules lacks a branch push rule (a push to a branch with no open MR gets no pipeline)"
grep -Eq '^ *retry:.*stuck_or_timeout_failure' "$f" && fail "retry.when includes stuck_or_timeout_failure"
grep -Eq '^  timeout: [0-9]+ ?m' "$f" || fail "default: sets no job timeout"
[ "$rc" -eq 0 ] && echo "OK: $f workflow, retry and timeout rules"
exit "$rc"
