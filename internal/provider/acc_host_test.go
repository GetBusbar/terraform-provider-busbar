package provider

// The live acceptance host. With TF_ACC set and no BUSBAR_ENDPOINT given, TestMain boots a
// disposable busbar from the engine's published latest-green binaries (BUSBAR_HOST_BIN, the
// test-harness build, and BUSBAR_PLUGIN_PACK), with the fixture plugins named in
// BUSBAR_FIXTURES packed and signed by a key made for this run, then runs every test against
// it and stops it. A run that names BUSBAR_ENDPOINT uses that gateway instead.
//
// BUSBAR_FIXTURES is a space-separated list of kind:name:alias:path entries, one per plugin
// image (path is the built cdylib). The host needs an auth (admin-tokens), a store (memory)
// and a secret (env) plugin; a hook plugin is the hook acceptance fixture.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The disposable host's config, as JSON (JSON is YAML). The config acceptance test applies
// this exact document, so applying it keeps the plugins and the operator credential.
const envHostConfig = "BUSBAR_TEST_CONFIG_FILE"

// The run's throwaway publisher: the fixtures are signed with a key made for the run and admitted as an
// allowlisted third-party publisher (plugins.trust.publishers), scoped to exactly the fixture names.
const accPublisher = "busbar-acc"

type fixture struct{ kind, name, alias, path string }

func TestMain(m *testing.M) {
	if os.Getenv("TF_ACC") == "" || os.Getenv(envEndpoint) != "" {
		os.Exit(m.Run())
	}
	stop, err := bootHost()
	if err != nil {
		fmt.Fprintln(os.Stderr, "acceptance host:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := stop(); err != nil {
		fmt.Fprintln(os.Stderr, "acceptance host:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func parseFixtures(spec string) ([]fixture, error) {
	var out []fixture
	for _, entry := range strings.Fields(spec) {
		parts := strings.SplitN(entry, ":", 4)
		if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
			return nil, fmt.Errorf("BUSBAR_FIXTURES entry %q is not kind:name:alias:path", entry)
		}
		out = append(out, fixture{kind: parts[0], name: parts[1], alias: parts[2], path: parts[3]})
	}
	return out, nil
}

func requireEnv(names ...string) (map[string]string, error) {
	values := make(map[string]string, len(names))
	for _, name := range names {
		value := os.Getenv(name)
		if value == "" {
			return nil, fmt.Errorf("%s must be set to boot the acceptance host (or set %s to use a running gateway)", name, envEndpoint)
		}
		values[name] = value
	}
	return values, nil
}

func freePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// keygen runs busbar-plugin-pack keygen and returns the private and public halves.
func keygen(pack string) (string, string, error) {
	out, err := exec.Command(pack, "keygen").Output()
	if err != nil {
		return "", "", fmt.Errorf("busbar-plugin-pack keygen: %w", err)
	}
	var private, public string
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		label, value, ok := strings.Cut(scanner.Text(), ": ")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(label, "private"):
			private = strings.TrimSpace(value)
		case strings.HasPrefix(label, "public"):
			public = strings.TrimSpace(value)
		}
	}
	if len(private) != 64 || len(public) != 64 {
		return "", "", fmt.Errorf("busbar-plugin-pack keygen printed no ed25519 keypair")
	}
	return private, public, nil
}

// signingKey asks the host binary for a fresh virtual-key signing key (64 hex on stdout).
func signingKey(host string) (string, error) {
	out, err := exec.Command(host, "--generate-signing-key").Output()
	if err != nil {
		return "", fmt.Errorf("busbar --generate-signing-key: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 64 {
			if _, err := hex.DecodeString(line); err == nil {
				return line, nil
			}
		}
	}
	return "", fmt.Errorf("busbar --generate-signing-key printed no key")
}

func bootHost() (func() error, error) {
	env, err := requireEnv("BUSBAR_HOST_BIN", "BUSBAR_PLUGIN_PACK", "BUSBAR_FIXTURES")
	if err != nil {
		return nil, err
	}
	fixtures, err := parseFixtures(env["BUSBAR_FIXTURES"])
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "busbar-acc-")
	if err != nil {
		return nil, err
	}
	plugins := filepath.Join(work, "plugins")
	if err := os.MkdirAll(plugins, 0o700); err != nil {
		return nil, err
	}
	private, public, err := keygen(env["BUSBAR_PLUGIN_PACK"])
	if err != nil {
		return nil, err
	}

	var names []string
	var fetch []map[string]string
	hookModule := ""
	for _, f := range fixtures {
		file := f.alias + ".tar.gz"
		out := filepath.Join(plugins, file)
		cmd := exec.Command(env["BUSBAR_PLUGIN_PACK"], "pack", "--native", "--lib", f.path,
			"--name", f.name, "--alias", f.alias, "--kind", f.kind,
			"--publisher", accPublisher, "--license", "Apache-2.0", "--out", out)
		cmd.Env = append(os.Environ(), "BUSBAR_SIGN_KEY="+private)
		if text, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("pack %s: %w\n%s", f.name, err, text)
		}
		archive, err := os.ReadFile(out)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(archive)
		fetch = append(fetch, map[string]string{"url": "https://plugins.example/" + file, "sha256": hex.EncodeToString(sum[:])})
		names = append(names, f.name)
		if f.kind == "hook" {
			hookModule = f.alias
		}
	}

	adminToken, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(adminToken))
	signing, err := signingKey(env["BUSBAR_HOST_BIN"])
	if err != nil {
		return nil, err
	}
	dataPort, err := freePort()
	if err != nil {
		return nil, err
	}
	adminPort, err := freePort()
	if err != nil {
		return nil, err
	}
	config := map[string]any{
		"config_version":            1,
		"listen":                    fmt.Sprintf("127.0.0.1:%d", dataPort),
		"listen_insecure_transport": map[string]any{"accept": []string{"plaintext"}, "reason": "disposable acceptance host on loopback"},
		"admin_listen":              fmt.Sprintf("127.0.0.1:%d", adminPort),
		"plugins": map[string]any{"enabled": true, "dir": plugins, "fetch": fetch, "trust": map[string]any{
			"publishers": []any{map[string]any{"name": accPublisher, "plugins": names, "keys": []any{map[string]any{"public_key": public}}}},
		}},
		"identity-providers": map[string]any{
			"admin-tokens": map[string]any{"module": "admin-tokens", "settings": map[string]any{"sha256": hex.EncodeToString(digest[:])}},
		},
		"auth": map[string]any{
			"signing_key": map[string]any{"env": "BUSBAR_SIGNING_KEY"},
			"chain":       []string{"keys"},
			"admin_auth":  []string{"admin-tokens"},
		},
		"store": map[string]any{"module": "memory"},
	}
	document, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	configPath := filepath.Join(work, "config.yaml")
	if err := os.WriteFile(configPath, append(document, '\n'), 0o600); err != nil {
		return nil, err
	}

	logPath := filepath.Join(work, "busbar.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	host := exec.Command(env["BUSBAR_HOST_BIN"], "-c", configPath)
	host.Dir = work
	host.Stdout, host.Stderr = logFile, logFile
	host.Env = append(os.Environ(),
		"BUSBAR_SIGNING_KEY="+signing,
	)
	if err := host.Start(); err != nil {
		return nil, fmt.Errorf("start busbar: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- host.Wait() }()

	dumpLog := func() string {
		text, _ := os.ReadFile(logPath)
		return string(text)
	}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d", adminPort)
	if err := waitReady(endpoint, adminToken, exited); err != nil {
		_ = host.Process.Kill()
		return nil, fmt.Errorf("%w\n--- busbar log ---\n%s", err, dumpLog())
	}
	for key, value := range map[string]string{
		envEndpoint:               endpoint,
		envToken:                  adminToken,
		envHostConfig:             configPath,
		"BUSBAR_TEST_HOOK_MODULE": hookModule,
	} {
		if err := os.Setenv(key, value); err != nil {
			return nil, err
		}
	}
	fmt.Fprintf(os.Stderr, "acceptance host: busbar up on %s with %d fixture plugins\n", endpoint, len(fixtures))

	return func() error {
		defer os.RemoveAll(work)
		defer logFile.Close()
		select {
		case err := <-exited:
			return fmt.Errorf("busbar exited during the run: %v\n--- busbar log ---\n%s", err, dumpLog())
		default:
		}
		_ = host.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			_ = host.Process.Kill()
			<-exited
		}
		if os.Getenv("BUSBAR_ACC_LOG") != "" {
			fmt.Fprintf(os.Stderr, "--- busbar log ---\n%s", dumpLog())
		}
		return nil
	}, nil
}

// waitReady polls the admin info endpoint until the operator credential is accepted.
func waitReady(endpoint, token string, exited <-chan error) error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			return fmt.Errorf("busbar exited before it was ready: %v", err)
		default:
		}
		req, _ := http.NewRequest(http.MethodGet, endpoint+adminPrefix+"/info", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("busbar admin API not ready within 90s")
}

// adminGet reads one admin resource from the acceptance gateway, outside the provider, so a
// test asserts on the gateway's own state rather than on what the provider recorded.
func adminGet(path string, into any) (int, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(os.Getenv(envEndpoint), "/")+adminPrefix+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv(envToken))
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && into != nil {
		if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}
