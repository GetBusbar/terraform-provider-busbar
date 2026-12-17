package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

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
					State string `json:"state"`
				}
				if err := response.decode(&view); err != nil {
					return err
				}
				if view.State == "tombstoned" {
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
