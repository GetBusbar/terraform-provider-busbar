//! Targeted wiring/command regressions for scripts/acceptance/{gateway,test}.sh;
//! no compiler or live gateway required (cargo, the packer, curl, go and the gateway are fakes).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

// Serialised: writing an executable and exec'ing it from parallel threads can hit ETXTBSY.
static SERIAL: Mutex<()> = Mutex::new(());

const PRIVATE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PUBLIC: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const FAKE_CARGO: &str = r#"#!/bin/sh
printf '%s|%s\n' "$*" "${BUSBAR_RELEASE_PUBKEY:-}" >> "$CALLS"
case " $* " in
  *' tfacc_gate '*)
    if [ -z "${OMIT_LIBRARY:-}" ]; then
      case "$(uname -s)" in
        Darwin) extension=dylib ;;
        Linux) extension=so ;;
        *) exit 2 ;;
      esac
      printf fixture > "$CARGO_TARGET_DIR/release/examples/libtfacc_gate.$extension"
    fi;;
esac
"#;

const FAKE_PACK: &str = r#"#!/bin/sh
arg_after() {
  want=$1; shift
  while [ $# -gt 1 ]; do
    if [ "$1" = "$want" ]; then printf '%s' "$2"; return; fi
    shift
  done
}
case "$1" in
  keygen)
    if [ -n "${BAD_KEYS:-}" ]; then echo "private key: bad"; else echo "private key: @PRIVATE@"; fi
    echo "public key: @PUBLIC@"
    ;;
  verify)
    [ "$(arg_after --keys "$@")" = "@PUBLIC@" ] || exit 1
    [ "$(arg_after --name "$@")" = "tfacc-gate" ] || exit 1
    [ -z "${BAD_VERIFY:-}" ] || exit 1
    echo "VERIFIED tfacc-gate"
    ;;
  *)
    [ "${BUSBAR_SIGN_KEY:-}" = "@PRIVATE@" ] || exit 1
    [ "$(arg_after --kind "$@")" = "hook" ] || exit 1
    library=$(arg_after --lib "$@")
    [ -s "$library" ] || exit 1
    printf '%s\n' "$library" > "$CARGO_TARGET_DIR/packed-library"
    for a in "$@"; do [ "$a" != "--allow-unsigned" ] || exit 1; done
    printf 'signed fixture' > "$(arg_after --out "$@")"
    ;;
esac
"#;

const FAKE_GATEWAY: &str = r#"#!/usr/bin/env bash
if [ "${1:-}" = --generate-signing-key ]; then echo test-key; exit; fi
set -eu
: "${BUSBAR_ADMIN_TOKEN_SHA256:?}"
printf '%s\n' "$BUSBAR_ADMIN_TOKEN_SHA256" > "$CHILD_PID_FILE.token_sha256"
printf '%s\n' "$$" > "$CHILD_PID_FILE.pending"
mv "$CHILD_PID_FILE.pending" "$CHILD_PID_FILE"
exec sleep 120
"#;

const FAKE_CURL: &str = r#"#!/bin/sh
set -eu
limit= header= url= bypass=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -fsS) shift ;;
    --max-time) limit=$2; shift 2 ;;
    --noproxy) [ -z "$bypass" ] && [ "$2" = '*' ] || exit 22; bypass=$2; shift 2 ;;
    -H)
      [ -z "$header" ] || exit 22
      case "$2" in
        @*)
          header_file=${2#@}
          [ -f "$header_file" ] || exit 22
          header=$(cat "$header_file")
          ;;
        *) exit 22 ;;
      esac
      shift 2
      ;;
    http://*) [ -z "$url" ] || exit 22; url=$1; shift ;;
    *) exit 22 ;;
  esac
done
[ "$bypass" = '*' ] || exit 22
case "$url" in
  http://127.0.0.1:8081/api/v1/admin/hooks/tfacc-fixture-proof) document=$DEFINITION_FILE ;;
  http://127.0.0.1:8081/api/v1/admin/hooks/tfacc-fixture-proof/health) document=$HEALTH_FILE ;;
  *) exit 22 ;;
esac
[ -n "$limit" ] && [ "$limit" -gt 0 ] || exit 22
while [ ! -s "$CHILD_PID_FILE" ] && [ "$limit" -gt 0 ]; do
  sleep 1
  limit=$((limit - 1))
done
[ -s "$CHILD_PID_FILE" ] || exit 22
kill -0 "$(cat "$CHILD_PID_FILE")" || exit 22
token=${header#"Authorization: Bearer "}
[ "$token" != "$header" ] || exit 22
if command -v sha256sum >/dev/null 2>&1; then
  got_sha256=$(printf '%s' "$token" | sha256sum | awk '{print $1}')
else
  got_sha256=$(printf '%s' "$token" | shasum -a 256 | awk '{print $1}')
fi
[ "$got_sha256" = "$(cat "$CHILD_PID_FILE.token_sha256")" ] || exit 22
cat "$document"
"#;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn acceptance() -> PathBuf {
    repo().join("scripts/acceptance")
}

fn executable(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn alive(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

struct GatewayCleanup(PathBuf);

impl Drop for GatewayCleanup {
    fn drop(&mut self) {
        let pid = fs::read_to_string(&self.0)
            .or_else(|_| fs::read_to_string(self.0.with_extension("pending")));
        if let Ok(pid) = pid {
            let pid = pid.trim();
            if pid.parse::<u32>().is_ok_and(|value| value > 1) {
                let _ = Command::new("kill")
                    .args(["-TERM", pid])
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    state: PathBuf,
    bin: PathBuf,
    manifest: PathBuf,
    env: BTreeMap<String, String>,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("ci-checks-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let source = root.join("core");
        let state = root.join("state");
        let bin = root.join("bin");
        let target = root.join("target");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(target.join("release/examples")).unwrap();
        fs::create_dir_all(source.join("dist/default")).unwrap();
        fs::write(source.join("dist/default/Cargo.toml"), "").unwrap();
        let manifest = source.join("crates/busbar-contract/Cargo.toml");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(
            &manifest,
            "[package]\nname = \"busbar-contract\"\nversion = \"1.6.0\"\n",
        )
        .unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let mut env = BTreeMap::new();
        let mut set = |k: &str, v: &Path| {
            env.insert(k.to_string(), v.to_string_lossy().into_owned());
        };
        set("CARGO_TARGET_DIR", &target);
        set("RUNNER_TEMP", &root);
        set("TMPDIR", &root);
        set("GITHUB_ENV", &root.join("env"));
        set("CALLS", &root.join("calls"));
        set("CHILD_PID_FILE", &root.join("child-pid"));
        set("DEFINITION_FILE", &root.join("definition.json"));
        set("HEALTH_FILE", &root.join("health.json"));
        env.insert("PATH".into(), path);
        env.insert("TF_ACC".into(), "1".into());
        env.insert("BUSBAR_TEST_HOOK_MODULE".into(), "tfacc-gate".into());
        executable(&bin.join("cargo"), FAKE_CARGO);
        executable(
            &target.join("release/busbar-plugin-pack"),
            &FAKE_PACK
                .replace("@PRIVATE@", PRIVATE)
                .replace("@PUBLIC@", PUBLIC),
        );
        executable(&target.join("release/busbar"), FAKE_GATEWAY);
        Fixture {
            root,
            source,
            state,
            bin,
            manifest,
            env,
        }
    }

    fn run(&self, script: &str, args: &[&Path]) -> Output {
        Command::new("bash")
            .arg(acceptance().join(script))
            .args(args)
            .env_remove("RUNNER_TEMP")
            .env_remove("BUSBAR_TEST_HOOK_MODULE")
            .envs(&self.env)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn gateway(&self, mode: &str) -> Output {
        let mut command = Command::new("bash");
        command
            .arg(acceptance().join("gateway.sh"))
            .arg(mode)
            .arg(&self.source)
            .arg(&self.state)
            .env_remove("GITHUB_ACTIONS")
            .envs(&self.env)
            .stdin(Stdio::null());
        command.output().unwrap()
    }

    fn calls(&self) -> Vec<(String, String)> {
        fs::read_to_string(self.root.join("calls"))
            .unwrap()
            .lines()
            .map(|line| {
                let (args, public) = line.split_once('|').unwrap();
                (args.to_string(), public.to_string())
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn has_word(args: &str, word: &str) -> bool {
    args.split_whitespace().any(|a| a == word)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn strip_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn build_signs_fixture_for_same_keyed_default_distribution() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("build");
    let result = f.gateway("build");
    assert!(result.status.success(), "{}", stderr(&result));
    let calls = f.calls();
    assert_eq!(calls.len(), 3);
    assert!(has_word(&calls[0].0, "busbar-plugin-loader"));
    assert!(has_word(&calls[0].0, "pack"));
    assert!(has_word(&calls[1].0, "dist/default/Cargo.toml"));
    assert_eq!(calls[1].1, PUBLIC);
    assert!(has_word(&calls[2].0, "busbar-contract"));
    assert!(calls.iter().all(|(args, _)| has_word(args, "--locked")));
    assert!(f.state.join("plugins/tfacc-gate.tar.gz").is_file());
    assert_eq!(
        fs::read_to_string(f.state.join("release-public-key.txt")).unwrap(),
        format!("{}\n", PUBLIC)
    );
    assert_eq!(
        fs::read_to_string(f.state.join("plugin-verification.txt")).unwrap(),
        "VERIFIED tfacc-gate\n"
    );
    let gate = acceptance().join("gate.rs");
    let manifest = fs::read_to_string(&f.manifest).unwrap();
    assert!(manifest.contains(gate.to_str().unwrap()));
    assert!(f.gateway("build").status.success());
    let manifest = fs::read_to_string(&f.manifest).unwrap();
    assert_eq!(manifest.matches("name = \"tfacc_gate\"").count(), 1);
}

#[test]
fn build_packs_the_platform_shared_library() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (os, extension) in [("Darwin", "dylib"), ("Linux", "so"), ("FreeBSD", "")] {
        let f = Fixture::new(os);
        executable(
            &f.bin.join("uname"),
            &format!("#!/bin/sh\n[ \"$*\" = '-s' ] || exit 2\nprintf '%s\\n' '{os}'\n"),
        );
        let result = f.gateway("build");
        if extension.is_empty() {
            assert!(!result.status.success());
            assert!(
                stderr(&result).contains("unsupported OS for acceptance fixture build: FreeBSD")
            );
            assert!(!f.root.join("calls").exists());
            continue;
        }

        assert!(result.status.success(), "{}", stderr(&result));
        let target = f.root.join("target");
        let library = target.join(format!("release/examples/libtfacc_gate.{extension}"));
        assert!(library.is_file());
        assert_eq!(
            fs::read_to_string(target.join("packed-library"))
                .unwrap()
                .trim_end(),
            library.to_str().unwrap()
        );
    }
}

#[test]
fn build_rejects_missing_library_and_malformed_keys() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = Fixture::new("reject");
    for variable in ["OMIT_LIBRARY", "BAD_KEYS", "BAD_VERIFY"] {
        f.env.insert(variable.into(), "1".into());
        assert!(!f.gateway("build").status.success(), "{}", variable);
        f.env.remove(variable);
    }
}

#[test]
fn unsupported_candidate_fails_without_fallback() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("unsupported");
    fs::remove_file(&f.manifest).unwrap();
    assert!(!f.gateway("build").status.success());
    assert!(!f.root.join("calls").exists());
}

#[test]
fn boot_requires_archive_and_checks_live_module() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = Fixture::new("boot");
    assert!(!f.gateway("boot").status.success());
    assert!(f.gateway("build").status.success());
    let plugin = r#""transport": {"kind": "plugin", "target": "tfacc-gate"}"#;
    // (module, kind, health document, expected exit status)
    let cases: Vec<(&str, &str, String, bool)> = vec![
        (
            "different",
            "gate",
            format!(r#"{{"reachable": true, {}}}"#, plugin),
            false,
        ),
        (
            "tfacc-gate",
            "tap",
            format!(r#"{{"reachable": true, {}}}"#, plugin),
            false,
        ),
        (
            "tfacc-gate",
            "gate",
            format!(r#"{{"reachable": false, {}}}"#, plugin),
            false,
        ),
        ("tfacc-gate", "gate", format!("{{{}}}", plugin), false),
        (
            "tfacc-gate",
            "gate",
            r#"{"reachable": true, "transport": {"kind": "none", "target": "tfacc-gate"}}"#.into(),
            false,
        ),
        (
            "tfacc-gate",
            "gate",
            r#"{"reachable": true, "transport": {"kind": "plugin", "target": "different"}}"#.into(),
            false,
        ),
        (
            "tfacc-gate",
            "gate",
            format!(r#"{{"reachable": true, {}}}"#, plugin),
            true,
        ),
    ];
    executable(&f.bin.join("curl"), FAKE_CURL);
    for (index, (module, kind, health, expect_ok)) in cases.into_iter().enumerate() {
        let pid_file = f.root.join(format!("child-{index}"));
        f.env.insert(
            "CHILD_PID_FILE".into(),
            pid_file.to_string_lossy().into_owned(),
        );
        let _cleanup = GatewayCleanup(pid_file.clone());
        fs::write(
            f.root.join("definition.json"),
            format!(
                r#"{{"kind": "{}", "transport": {{"target": "{}"}}}}"#,
                kind, module
            ),
        )
        .unwrap();
        fs::write(f.root.join("health.json"), &health).unwrap();
        let signing_key = f.state.join("signing.key");
        fs::write(&signing_key, "previous key").unwrap();
        fs::set_permissions(&signing_key, fs::Permissions::from_mode(0o644)).unwrap();
        let result = f.gateway("boot");
        assert_eq!(
            fs::metadata(&signing_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(signing_key).unwrap(), "test-key\n");
        let pid = fs::read_to_string(&pid_file).unwrap().trim().to_string();
        {
            assert_eq!(
                result.status.success(),
                expect_ok,
                "{} {} {}: {}",
                module,
                kind,
                health,
                stderr(&result)
            );
            if expect_ok {
                assert_eq!(fs::read_to_string(f.state.join("pid")).unwrap().trim(), pid);
                assert!(alive(&pid));
            } else {
                assert!(!alive(&pid));
                assert!(!f.state.join("pid").exists());
            }
        }
    }
    let env = fs::read_to_string(f.root.join("env")).unwrap();
    let lines: Vec<&str> = env.lines().collect();
    assert_eq!(lines.len(), 4);
    let (name, token) = lines[0].split_once('=').unwrap();
    assert_eq!(name, "BUSBAR_ADMIN_TOKEN");
    assert_eq!(token.len(), 64);
    assert_eq!(
        lines[1],
        format!("BUSBAR_TEST_CONFIG_FILE={}/config.yaml", f.state.display())
    );
    assert_eq!(lines[2], "BUSBAR_TEST_HOOK_MODULE=tfacc-gate");
    assert_eq!(lines[3], "BUSBAR_ENDPOINT=http://127.0.0.1:8081");
    let config = fs::read_to_string(f.state.join("config.yaml")).unwrap();
    assert!(!config.contains("allow_unsigned"));
    let compact = strip_whitespace(&config);
    assert!(compact.contains(r#""config_version":1"#));
    assert!(compact.contains(r#""admin_require_mtls":false"#));
    assert!(compact.contains(r#""settings":{"sha256":"${BUSBAR_ADMIN_TOKEN_SHA256}"}"#));
    assert!(compact.contains(r#""admin_auth":["admin-tokens"]"#));
    assert!(compact.contains(r#""pools":{"models":{"test-model":"#));
    assert!(compact.contains(&format!(
        r#""providers_file":"{}/providers.json""#,
        f.state.display()
    )));
    assert_eq!(
        fs::read_to_string(f.state.join("providers.json")).unwrap(),
        "{\n  \"anthropic\": {\n    \"protocol\": \"anthropic\",\n    \"base_url\": \"https://api.anthropic.com\"\n  }\n}\n"
    );
}

#[test]
fn boot_masks_admin_token_only_on_github_actions() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for github_actions in [false, true] {
        let mut f = Fixture::new(if github_actions {
            "boot-github"
        } else {
            "boot-standalone"
        });
        if github_actions {
            f.env.insert("GITHUB_ACTIONS".into(), "true".into());
        }
        executable(&f.bin.join("curl"), FAKE_CURL);
        fs::create_dir_all(f.state.join("plugins")).unwrap();
        fs::write(f.state.join("plugins/tfacc-gate.tar.gz"), "signed fixture").unwrap();
        fs::write(
            f.root.join("definition.json"),
            r#"{"kind":"gate","transport":{"target":"tfacc-gate"}}"#,
        )
        .unwrap();
        fs::write(
            f.root.join("health.json"),
            r#"{"reachable":true,"transport":{"kind":"plugin","target":"tfacc-gate"}}"#,
        )
        .unwrap();
        let env_file = f.root.join("env");
        fs::write(&env_file, "").unwrap();
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o644)).unwrap();
        let _cleanup = GatewayCleanup(f.root.join("child-pid"));

        let output = f.gateway("boot");
        assert!(output.status.success(), "boot failed");
        assert!(fs::read_dir(&f.state).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".admin-header.")
        }));
        assert_eq!(
            fs::metadata(&env_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let env = fs::read_to_string(&env_file).unwrap();
        let token = env
            .lines()
            .find_map(|line| line.strip_prefix("BUSBAR_ADMIN_TOKEN="))
            .unwrap();
        assert_eq!(token.len(), 64);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("::add-mask::") && !stderr.contains(token));
        if github_actions {
            assert!(stdout
                .lines()
                .any(|line| line == format!("::add-mask::{token}")));
        } else {
            assert!(!stdout.contains("::add-mask::") && !stdout.contains(token));
        }
    }
}

#[test]
fn runner_rejects_skips_missing_module_and_failed_tests() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = Fixture::new("runner");
    let suite = concat!(
        "--- PASS: TestAccConfigResource (0.1s)\n",
        "--- PASS: TestAccHookResource (0.1s)\n",
        "--- PASS: TestAccInfoDataSource (0.1s)\n",
        "--- PASS: TestAccVirtualKeyResource (0.1s)"
    );
    let suite_with_skip = format!("{suite}\n--- SKIP: TestAccOther (0.1s)");
    let cases = [
        (suite, 0, true),
        ("--- PASS: TestAccHookResource (0.1s)", 0, false),
        ("--- SKIP: TestAccHookResource (0.1s)", 0, false),
        (
            "--- PASS: TestAccHookResource (0.1s)\n--- SKIP: TestAccOther (0.1s)",
            0,
            false,
        ),
        (suite_with_skip.as_str(), 0, false),
        ("--- PASS: TestAccOther (0.1s)", 0, false),
        (suite, 1, false),
    ];
    let cases = cases
        .into_iter()
        .map(|(output, code, expect_ok)| (output, code, expect_ok, true))
        .chain([(suite, 0, true, false)]);
    for (output, code, expect_ok, runner_temp_set) in cases {
        executable(
            &f.bin.join("go"),
            &format!(
                "#!/bin/sh\n[ \"$*\" = 'test ./internal/provider/ -run TestAcc -count=1 -v -timeout 30m' ] || exit 2\ncat <<'EOF'\n{}\nEOF\nexit {}\n",
                output, code
            ),
        );
        if !runner_temp_set {
            f.env.remove("RUNNER_TEMP");
        }
        let result = f.run("test.sh", &[]);
        assert_eq!(
            result.status.success(),
            expect_ok,
            "{output}, RUNNER_TEMP set: {runner_temp_set}, stderr: {}",
            stderr(&result)
        );
    }
    assert!(fs::read_dir(&f.root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("busbar-acceptance.")
    }));
    f.env.remove("BUSBAR_TEST_HOOK_MODULE");
    assert!(!f.run("test.sh", &[]).status.success());
}

#[test]
fn acceptance_hook_refuses_missing_required_configuration() {
    let hook = fs::read_to_string(repo().join("internal/provider/hook_resource_test.go")).unwrap();
    assert!(hook.contains("if os.Getenv(\"TF_ACC\") != \"\" {\n\t\t\tt.Fatal("));
}

#[test]
fn ci_config_rejects_workflow_rule_changes_and_missing_job_timeout() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("ci-config");
    let repo = repo();
    let original = fs::read_to_string(repo.join(".gitlab-ci.yml")).unwrap();
    let config = f.root.join("gitlab-ci.yml");
    let run = |contents: &str| {
        fs::write(&config, contents).unwrap();
        Command::new("sh")
            .arg(repo.join("scripts/ci/check-ci-config.sh"))
            .arg(&config)
            .output()
            .unwrap()
    };
    let result = run(&original);
    assert!(result.status.success(), "{:?}", result);

    let unconditional = original.replacen("  rules:\n", "  rules:\n    - when: always\n", 1);
    let extra_key = original.replacen(
        "      when: never\n",
        "      when: never\n      allow_failure: true\n",
        1,
    );
    for mutated in [unconditional, extra_key] {
        let result = run(&mutated);
        assert!(!result.status.success(), "{:?}", result);
        assert!(String::from_utf8_lossy(&result.stdout).contains("workflow rules changed"));
    }

    let suppression = "    - if: '$CI_OPEN_MERGE_REQUESTS && $CI_PIPELINE_SOURCE == \"push\" && $CI_COMMIT_BRANCH !~ /^(dev|qa|main)$/'\n      when: never\n";
    let dev = "    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'\n      variables: {CACHE_POLICY: pull-push}";
    let no_action = original.replace(suppression, suppression.lines().next().unwrap());
    assert!(!run(&no_action).status.success());
    let wrong_order = original
        .replace(suppression, "")
        .replace(dev, &format!("{suppression}{dev}"));
    assert!(!run(&wrong_order).status.success());
    let inline_retry =
        "  retry: { max: 2, when: [runner_system_failure, scheduler_failure, api_failure] }";
    assert!(original.contains(inline_retry));
    let block_retry = "  retry:\n    max: 2\n    when:\n      - runner_system_failure\n      - scheduler_failure\n      - api_failure";
    assert!(run(&original.replace(inline_retry, block_retry))
        .status
        .success());
    for retry in [
        format!("{block_retry}\n      - stuck_or_timeout_failure"),
        inline_retry.replace("api_failure]", "stuck_or_timeout_failure]"),
        format!("{block_retry}\n      - always"),
        inline_retry.replace(
            "[runner_system_failure, scheduler_failure, api_failure]",
            "[always]",
        ),
        "  retry: { max: 2 }".to_owned(),
    ] {
        let result = run(&original.replace(inline_retry, &retry));
        assert!(!result.status.success(), "{:?}", result);
        assert!(String::from_utf8_lossy(&result.stdout)
            .contains("retry.when must explicitly list only transient runner or system failures"));
    }

    let no_timeout = original.replace("ci-checks:\n  timeout: 3h\n", "ci-checks:\n");
    assert!(!run(&no_timeout).status.success());
}

#[test]
fn fetch_verified_prunes_only_sibling_toolchain_archives() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = Fixture::new("fetch-verified");
    let cache = f.root.join("pkg/mod/cache/dl");
    let module = cache.join("download/github.com/example/@v/v1.0.0.zip");
    fs::create_dir_all(module.parent().unwrap()).unwrap();
    fs::write(&module, "module fixture").unwrap();
    let unrelated = cache.join("terraform_1.0.0_linux_amd64.zip");
    fs::write(&unrelated, "unrelated archive").unwrap();
    let linter = cache.join("golangci-lint-2.1.6-linux-amd64.tar.gz");
    fs::write(&linter, "linter archive").unwrap();
    let old = cache.join("go1.25.0.linux-amd64.tar.gz");
    fs::write(&old, "old toolchain").unwrap();

    let archive = cache.join("go1.26.11.linux-amd64.tar.gz");
    fs::write(f.root.join("fixture"), "toolchain fixture").unwrap();
    assert!(Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("fixture")
        .current_dir(&f.root)
        .status()
        .unwrap()
        .success());
    let checksum = Command::new("shasum")
        .args(["-a", "256"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(checksum.status.success(), "{}", stderr(&checksum));
    let checksum = String::from_utf8(checksum.stdout).unwrap();
    let sha = checksum.split_whitespace().next().unwrap();

    executable(&f.bin.join("curl"), "#!/bin/sh\nexit 99\n");
    let dest = f.root.join("tool");
    let result = Command::new("sh")
        .arg(repo().join("scripts/ci/fetch-verified.sh"))
        .args(["https://example.invalid/toolchain", sha])
        .arg(&dest)
        .arg(&archive)
        .envs(&f.env)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert!(!old.exists());
    assert!(archive.is_file());
    assert_eq!(fs::read_to_string(module).unwrap(), "module fixture");
    assert_eq!(fs::read_to_string(unrelated).unwrap(), "unrelated archive");
    assert_eq!(fs::read_to_string(linter).unwrap(), "linter archive");
    assert_eq!(
        fs::read_to_string(dest.join("fixture")).unwrap(),
        "toolchain fixture"
    );

    // A wrong-hash download must fail verification and leave dest empty.
    let bad_archive = f.root.join("bad.tar.gz");
    fs::write(f.root.join("bad-fixture"), "tampered").unwrap();
    assert!(Command::new("tar")
        .arg("-czf")
        .arg(&bad_archive)
        .arg("bad-fixture")
        .current_dir(&f.root)
        .status()
        .unwrap()
        .success());
    executable(
        &f.bin.join("curl"),
        &format!(
            "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then out=$2; shift 2; continue; fi\n  shift\ndone\ncp '{}' \"$out\"\n",
            bad_archive.display()
        ),
    );
    let wrong_hash_dest = f.root.join("wrong-hash-dest");
    let wrong_hash = Command::new("sh")
        .arg(repo().join("scripts/ci/fetch-verified.sh"))
        .args(["https://example.invalid/toolchain", sha])
        .arg(&wrong_hash_dest)
        .envs(&f.env)
        .output()
        .unwrap();
    assert!(
        !wrong_hash.status.success(),
        "wrong-hash download unexpectedly succeeded"
    );
    assert!(!wrong_hash_dest.join("bad-fixture").exists());

    // A poisoned cached archive whose re-download also fails checksum must fail
    // without unpacking into dest.
    let poisoned_cache = cache.join("go1.26.11.linux-arm64.tar.gz");
    fs::copy(&bad_archive, &poisoned_cache).unwrap();
    let poisoned_dest = f.root.join("poisoned-dest");
    let poisoned = Command::new("sh")
        .arg(repo().join("scripts/ci/fetch-verified.sh"))
        .args(["https://example.invalid/toolchain", sha])
        .arg(&poisoned_dest)
        .arg(&poisoned_cache)
        .envs(&f.env)
        .output()
        .unwrap();
    assert!(
        !poisoned.status.success(),
        "poisoned cache archive unexpectedly succeeded"
    );
    assert!(!poisoned_dest.join("bad-fixture").exists());
}
