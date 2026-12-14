#!/usr/bin/env bash
set -euo pipefail
: "${BUSBAR_TEST_HOOK_MODULE:?signed gate fixture was not installed}"
: "${TF_ACC:?TF_ACC must be enabled}"
log_dir=${RUNNER_TEMP:-}
if [ -z "$log_dir" ]; then
  log_dir=$(mktemp -d "${TMPDIR:-/tmp}/busbar-acceptance.XXXXXX")
  trap 'rm -rf -- "$log_dir"' EXIT
fi
log="$log_dir/acceptance.log"
go test ./internal/provider/ -run TestAcc -count=1 -v -timeout 30m 2>&1 | tee "$log"
# A green job must exercise every selected lifecycle, including the hook.
if grep -Eq -- '--- SKIP: TestAcc' "$log"; then
  echo 'acceptance tests must not skip in CI' >&2
  exit 1
fi
for test in TestAccConfigResource TestAccHookResource TestAccInfoDataSource TestAccVirtualKeyResource; do
  if ! grep -Eq -- "^--- PASS: $test " "$log"; then
    echo "$test did not report a pass" >&2
    exit 1
  fi
done
