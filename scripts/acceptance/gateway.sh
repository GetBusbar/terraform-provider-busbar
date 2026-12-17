#!/usr/bin/env bash
# Only run against a disposable upstream checkout. The fixture is an example of
# that checkout's contract crate so it uses exactly the gateway's SDK and lockfile.
set -euo pipefail
mode=${1:?build or boot}
source_dir=$(cd "${2:?busbar checkout}" && pwd)
state_dir=${3:?absolute output directory}
case "$state_dir" in /*) ;; *) echo 'output directory must be absolute' >&2; exit 1 ;; esac
script_dir=$(cd "$(dirname "$0")" && pwd)
target_dir=${CARGO_TARGET_DIR:-$source_dir/target}
case "$target_dir" in /*) ;; *) target_dir="$source_dir/$target_dir" ;; esac
pack="$target_dir/release/busbar-plugin-pack"
gateway="$target_dir/release/busbar"
module=tfacc-gate
mkdir -p "$state_dir/plugins"

case "$mode" in
  build)
    os=$(uname -s)
    case "$os" in
      Darwin) library_ext=dylib ;;
      Linux) library_ext=so ;;
      *) printf 'unsupported OS for acceptance fixture build: %s\n' "$os" >&2; exit 1 ;;
    esac
    manifest="$source_dir/crates/busbar-contract/Cargo.toml"
    if [[ ! -f "$manifest" || ! -f "$source_dir/dist/default/Cargo.toml" ]]; then
      echo 'acceptance fixture requires the current busbar-contract SDK and default distribution' >&2
      exit 1
    fi
    fixture_path=$(jq -n --arg path "$script_dir/gate.rs" '$path')
    # Reuse only the exact stanza this script installs. Other references to
    # tfacc_gate may define a conflicting target in the disposable checkout.
    if grep -Fq tfacc_gate "$manifest"; then
      if ! FIXTURE_PATH="path = $fixture_path" awk '
        /tfacc_gate/ {
          if (++matches != 1 || previous != "[[example]]" || $0 != "name = \"tfacc_gate\"")
            exit 1
          if ((getline) != 1 || $0 != ENVIRON["FIXTURE_PATH"] ||
              (getline) != 1 || $0 != "crate-type = [\"cdylib\"]")
            exit 1
          while ((getline) > 0) {
            if ($0 ~ /^[[:space:]]*\[/) break
            if ($0 !~ /^[[:space:]]*(#|$)/) exit 1
          }
        }
        { previous = $0 }
        END { if (matches != 1) exit 1 }
      ' "$manifest"; then
        echo 'conflicting tfacc_gate example in upstream checkout' >&2
        exit 1
      fi
    else
      printf '\n[[example]]\nname = "tfacc_gate"\npath = %s\ncrate-type = ["cdylib"]\n' \
        "$fixture_path" >> "$manifest"
    fi
    (
      cd "$source_dir"
      cargo build --locked --release --target-dir "$target_dir" \
        -p busbar-plugin-loader --features pack --bin busbar-plugin-pack
      keys=$("$pack" keygen)
      private=$(printf '%s\n' "$keys" | sed -n 's/^private.*: //p')
      public=$(printf '%s\n' "$keys" | sed -n 's/^public.*: //p')
      [[ "$private" =~ ^[0-9a-fA-F]{64}$ && "$public" =~ ^[0-9a-fA-F]{64}$ ]] || {
        echo 'unparseable ephemeral signing keypair' >&2; exit 1;
      }
      printf '%s\n' "$public" > "$state_dir/release-public-key.txt"
      BUSBAR_RELEASE_PUBKEY="$public" cargo build --locked --release \
        --manifest-path dist/default/Cargo.toml --target-dir "$target_dir" --bin busbar
      cargo build --locked --release --target-dir "$target_dir" \
        -p busbar-contract --example tfacc_gate
      library="$target_dir/release/examples/libtfacc_gate.$library_ext"
      test -s "$library"
      BUSBAR_SIGN_KEY="$private" "$pack" pack --lib "$library" \
        --name "$module" --alias "$module" --kind hook \
        --publisher busbar --license Apache-2.0 --out "$state_dir/plugins/$module.tar.gz"
      test -s "$state_dir/plugins/$module.tar.gz"
      "$pack" verify "$state_dir/plugins/$module.tar.gz" --keys "$public" \
        --name "$module" > "$state_dir/plugin-verification.txt"
    )
    ;;
  boot)
    test -s "$state_dir/plugins/$module.tar.gz"
    (
      umask 077
      signing_tmp=$(mktemp "$state_dir/.signing.key.XXXXXX")
      trap 'rm -f -- "$signing_tmp"' EXIT
      "$gateway" --generate-signing-key > "$signing_tmp"
      chmod 600 "$signing_tmp"
      mv -f -- "$signing_tmp" "$state_dir/signing.key"
    )
    # JSON is also YAML; the config acceptance test reuses this exact boot
    # document so applying it cannot erase plugin loading or admin identity.
    jq -n '{anthropic: {protocol: "anthropic", base_url: "https://api.anthropic.com"}}' \
      > "$state_dir/providers.json"
    jq -n --arg state "$state_dir" --arg module "$module" '{
      config_version: 1,
      providers_file: ($state + "/providers.json"),
      listen: "127.0.0.1:8080",
      admin_listen: "127.0.0.1:8081",
      admin_require_mtls: false,
      store: {module: "memory"},
      plugins: {enabled: true, dir: ($state + "/plugins")},
      "identity-providers": {
        "admin-tokens": {module: "admin-tokens", settings: {sha256: "${BUSBAR_ADMIN_TOKEN_SHA256}"}}
      },
      auth: {
        chain: ["keys"],
        signing_key: {file: ($state + "/signing.key")},
        admin_auth: ["admin-tokens"]
      },
      providers: {anthropic: {api_key: {env: "ANTHROPIC_API_KEY"}}},
      pools: {models: {"test-model": {provider: "anthropic", max_concurrent: 1}}},
      hooks: {"tfacc-fixture-proof": {kind: "gate", module: $module, settings: {threshold: 0.5}}}
    }' > "$state_dir/config.yaml"
    # Per-run admin credential, generated here and never committed.
    if command -v openssl >/dev/null 2>&1; then
      admin_token=$(openssl rand -hex 32)
    else
      admin_token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      admin_token_sha256=$(printf '%s' "$admin_token" | sha256sum | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
      admin_token_sha256=$(printf '%s' "$admin_token" | shasum -a 256 | awk '{print $1}')
    else
      admin_token_sha256=$(printf '%s' "$admin_token" | openssl dgst -sha256 -r | awk '{print $1}')
    fi
    admin_header_file=$(
      umask 077
      file=$(mktemp "$state_dir/.admin-header.XXXXXX")
      chmod 600 "$file"
      printf 'Authorization: Bearer %s\n' "$admin_token" > "$file"
      printf '%s\n' "$file"
    )
    ANTHROPIC_API_KEY=dummy BUSBAR_ADMIN_TOKEN_SHA256="$admin_token_sha256" \
      BUSBAR_CONFIG="$state_dir/config.yaml" \
      "$gateway" > "$state_dir/busbar.log" 2>&1 &
    pid=$!
    cleanup_failed_boot() {
      boot_status=$?
      trap - EXIT INT TERM HUP
      rm -f -- "$admin_header_file" || true
      # This disposable fixture must not outlive a failed initialization. KILL
      # also bounds cleanup when the gateway ignores TERM.
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      if [ "$(cat "$state_dir/pid" 2>/dev/null)" = "$pid" ]; then
        rm -f "$state_dir/pid" || true
      fi
      exit "$boot_status"
    }
    trap cleanup_failed_boot EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    echo "$pid" > "$state_dir/pid"
    ready=false
    for _ in $(seq 1 30); do
      if curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:8081/api/v1/admin/hooks/tfacc-fixture-proof \
        -H "@$admin_header_file" > "$state_dir/hook.json"; then
        ready=true; break
      fi
      kill -0 "$pid" 2>/dev/null || break
      sleep 2
    done
    if [ "$ready" != true ]; then
      cat "$state_dir/busbar.log" >&2
      exit 1
    fi
    curl -fsS --noproxy '*' --max-time 10 http://127.0.0.1:8081/api/v1/admin/hooks/tfacc-fixture-proof/health \
      -H "@$admin_header_file" > "$state_dir/hook-health.json"
    rm -f -- "$admin_header_file"
    if ! jq -e -s --arg module "$module" \
      'length == 1 and (.[0] | .kind == "gate" and .transport.target == $module)' \
      "$state_dir/hook.json" > /dev/null; then
      echo 'gateway did not expose the expected gate definition' >&2
      exit 1
    fi
    if ! jq -e -s --arg module "$module" \
      'length == 1 and (.[0] | .reachable == true and .transport.kind == "plugin" and .transport.target == $module)' \
      "$state_dir/hook-health.json" > /dev/null; then
      echo 'gateway did not resolve the signed gate fixture to a loaded plugin' >&2
      exit 1
    fi
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      echo "::add-mask::$admin_token"
    fi
    (
      umask 077
      env_file=${GITHUB_ENV:?GITHUB_ENV required}
      touch "$env_file"
      chmod 600 "$env_file"
      printf '%s\n' "BUSBAR_ADMIN_TOKEN=$admin_token" \
        "BUSBAR_TEST_CONFIG_FILE=$state_dir/config.yaml" \
        "BUSBAR_TEST_HOOK_MODULE=$module" \
        "BUSBAR_ENDPOINT=http://127.0.0.1:8081" >> "$env_file"
    )
    trap - EXIT INT TERM HUP
    ;;
  *) echo "unknown mode: $mode" >&2; exit 1 ;;
esac
