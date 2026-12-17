package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestIsLoopbackHost(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST.", true},
		{"::1", true},
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"localhost.evil.example", false},
		{"127.0.0.1.nip.io", false},
		{"192.0.2.1", false},
		{"", false},
	} {
		if got := isLoopbackHost(tc.host); got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestDialLoopbackRejectsNonLoopbackAddress(t *testing.T) {
	for _, address := range []string{
		"192.0.2.1:8081",
		"[2001:db8::1]:8081",
		"localhost.evil.example:8081",
		"127.0.0.1.nip.io:8081",
	} {
		conn, err := dialLoopback(context.Background(), "tcp", address)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "plaintext admin endpoint must dial loopback") {
			t.Fatalf("dialLoopback(%q) = (%v, %v), want loopback rejection", address, conn, err)
		}
	}
}

func TestPlaintextEndpointClientPinsDialLoopback(t *testing.T) {
	for _, endpoint := range []string{
		"http://localhost:8081",
		"http://LOCALHOST.:8081",
		"http://127.0.0.1:8081",
		"http://127.0.0.2:8081",
		"http://[::1]:8081",
	} {
		var diagnostics diag.Diagnostics
		client := buildEndpointHTTPClient(endpoint, busbarProviderModel{}, &diagnostics)
		if diagnostics.HasError() {
			t.Fatalf("buildEndpointHTTPClient(%q) unexpected diagnostics: %v", endpoint, diagnostics)
		}
		transport, ok := client.Transport.(*http.Transport)
		if !ok || transport == nil {
			t.Fatalf("buildEndpointHTTPClient(%q) did not configure *http.Transport: %T", endpoint, client.Transport)
		}
		if transport.Proxy != nil {
			t.Fatalf("buildEndpointHTTPClient(%q) left Proxy non-nil on plaintext loopback transport", endpoint)
		}
		if transport.DialContext == nil ||
			reflect.ValueOf(transport.DialContext).Pointer() != reflect.ValueOf(dialLoopback).Pointer() {
			t.Fatalf("buildEndpointHTTPClient(%q) did not pin DialContext to dialLoopback", endpoint)
		}
		if conn, err := transport.DialContext(context.Background(), "tcp", "192.0.2.1:8081"); err == nil ||
			!strings.Contains(err.Error(), "plaintext admin endpoint must dial loopback") {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("pinned transport for %q allowed non-loopback dial: conn=%v err=%v", endpoint, conn, err)
		}
	}

	var diagnostics diag.Diagnostics
	nonLoopback := buildEndpointHTTPClient("http://admin.example.com:8081", busbarProviderModel{Insecure: types.BoolValue(true)}, &diagnostics)
	if diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics for insecure non-loopback client: %v", diagnostics)
	}
	if transport, ok := nonLoopback.Transport.(*http.Transport); ok && transport != nil && transport.DialContext != nil &&
		reflect.ValueOf(transport.DialContext).Pointer() == reflect.ValueOf(dialLoopback).Pointer() {
		t.Fatal("non-loopback insecure client unexpectedly pinned dialLoopback")
	}
}

func TestDestroyCheckBypassesProxyForUppercaseLocalhost(t *testing.T) {
	var direct, proxied atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		direct.Add(1)
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_destroyed" ||
			req.Header.Get("Authorization") != "Bearer teardown-test-token" {
			t.Error("unexpected teardown request")
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"code":"not_found","reason":"unknown_resource","message":"key not found"}}`)
	}))
	defer gateway.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv(envEndpoint, strings.Replace(gateway.URL, "127.0.0.1", "LOCALHOST", 1))
	t.Setenv(envToken, "teardown-test-token")
	t.Setenv("HTTP_PROXY", proxy.URL)
	// Avoid ProxyFromEnvironment's process-wide cached environment in this test.
	original := http.DefaultTransport
	transport := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(os.Getenv("HTTP_PROXY")) },
	}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = original
		transport.CloseIdleConnections()
	})
	state := terraform.NewState()
	state.RootModule().Resources["busbar_virtual_key.test"] = &terraform.ResourceState{
		Type:    "busbar_virtual_key",
		Primary: &terraform.InstanceState{Attributes: map[string]string{"id": "vk_destroyed"}},
	}
	if err := testAccCheckDestroyed("busbar_virtual_key", "keys", "id", true)(state); err != nil {
		t.Fatal(err)
	}
	if direct.Load() != 1 || proxied.Load() != 0 {
		t.Fatalf("teardown requests: %d direct, %d proxied", direct.Load(), proxied.Load())
	}
}

func testAccCheckDestroyed(resourceType, collection, identity string, tombstones bool) resource.TestCheckFunc {
	return func(state *terraform.State) error {
		endpoint := os.Getenv(envEndpoint)
		var diagnostics diag.Diagnostics
		client := buildEndpointHTTPClient(endpoint, busbarProviderModel{}, &diagnostics)
		if diagnostics.HasError() {
			first := diagnostics.Errors()[0]
			return fmt.Errorf("%s: %s", first.Summary(), first.Detail())
		}
		defer client.CloseIdleConnections()
		admin := newAdminClient(endpoint, os.Getenv(envToken), client)
		checked := false
		for _, item := range state.RootModule().Resources {
			if item.Type != resourceType || item.Primary == nil {
				continue
			}
			id := item.Primary.Attributes[identity]
			if id == "" {
				return fmt.Errorf("destroy check has no resource identity")
			}
			checked = true
			response, err := admin.do(context.Background(), http.MethodGet, "/"+collection+"/"+url.PathEscape(id), nil)
			if err != nil {
				return err
			}
			if response.StatusCode == http.StatusNotFound {
				if response.errorReason() == "unknown_resource" {
					continue
				}
				return fmt.Errorf("%s destroy check got 404 without reason unknown_resource (reason=%q): %s", resourceType, response.errorReason(), response.errorMessage())
			}
			if tombstones && response.StatusCode == http.StatusOK {
				var view struct {
					ID    string `json:"id"`
					State string `json:"state"`
				}
				if err := response.decode(&view); err != nil {
					return err
				}
				if view.State == "tombstoned" && view.ID == id {
					continue
				}
			}
			return fmt.Errorf("%s still exists after destroy (HTTP %d)", resourceType, response.StatusCode)
		}
		if !checked {
			return fmt.Errorf("destroy check found no %s identity in prior state", resourceType)
		}
		return nil
	}
}
