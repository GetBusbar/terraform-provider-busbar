package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

func TestConfigApplyRestartWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response string
		warnings int
	}{
		{"restart required", `{"applied":true,"config_version":42,"note":"applied","reload_to_apply":["admin","metrics"]}`, 1},
		{"empty list", `{"applied":true,"config_version":42,"note":"applied","reload_to_apply":[]}`, 0},
		{"missing list", `{"applied":true,"config_version":42,"note":"applied"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/config" {
					w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.41"`)
					_, _ = io.WriteString(w, `{}`)
					return
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/v1/admin/config/apply" {
					t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.42"`)
				_, _ = io.WriteString(w, tc.response)
			}))
			defer server.Close()
			r := &configResource{}
			r.client = newAdminClient(server.URL, "token", server.Client())
			var diagnostics diag.Diagnostics
			version, _, ok := r.apply(context.Background(), `{"config":{}}`, "", true, &diagnostics)
			if !ok || diagnostics.HasError() || version.ValueInt64() != 42 {
				t.Fatalf("apply should succeed and retain version 42: ok=%v version=%v diagnostics=%v", ok, version, diagnostics)
			}
			warnings := diagnostics.Warnings()
			if len(warnings) != tc.warnings {
				t.Fatalf("got %d warnings, want %d: %v", len(warnings), tc.warnings, diagnostics)
			}
			if len(warnings) != 0 {
				explanation := strings.ToLower(warnings[0].Summary() + " " + warnings[0].Detail())
				if !strings.Contains(explanation, "restart") {
					t.Errorf("warning must explain that a restart is required: %s", explanation)
				}
			}
		})
	}
}
