package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
)

func TestInfoReadbackProjectsInfoView(t *testing.T) {
	for _, tc := range []struct {
		name, generation, startedAt string
		validated, wantError        bool
	}{
		{"nullable_start", "7", "null", false, false},
		{"exact_signed_limit", "9223372036854775807", "9007199254740993", true, false},
		{"missing_fields", "", "", false, true},
		{"unsigned_overflow", "18446744073709551615", "null", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/info" || req.Header.Get("Authorization") != "Bearer credential" {
					t.Errorf("unexpected info request: %s %s", req.Method, req.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.name == "missing_fields" {
					_, _ = w.Write([]byte(`{}`))
					return
				}
				_, _ = fmt.Fprintf(w, `{"version":"1.6.0","api_revision":1,"build":{"auth_modules":["admin-tokens"],"hook_plugins":["ranking"],"weighted_floor":true},"incarnation":null,"node_id":"node_0123456789abcdef","deployment_id":null,"started_at_ms":%s,"config_generation":%s,"warnings":[{"code":"overlay_ignored","message":"m","since_ms":1}],"crypto":{"validated_mode":%t,"validation":null}}`, tc.startedAt, tc.generation, tc.validated)
			}))
			defer server.Close()
			var d infoDataSource
			d.client = newAdminClient(server.URL, "credential", server.Client())
			var schemaResponse datasource.SchemaResponse
			d.Schema(ctx, datasource.SchemaRequest{}, &schemaResponse)
			response := datasource.ReadResponse{State: tfsdk.State{Schema: schemaResponse.Schema}}
			d.Read(ctx, datasource.ReadRequest{}, &response)
			if response.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("info diagnostics: %v", response.Diagnostics)
			}
			if tc.wantError {
				return
			}
			var state infoModel
			if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			if state.Version.ValueString() != "1.6.0" || state.APIRevision.ValueInt64() != 1 || !state.WeightedFloor.ValueBool() || state.ConfigGeneration.String() != tc.generation {
				t.Fatalf("info state changed: %+v", state)
			}
			if state.NodeID.ValueString() != "node_0123456789abcdef" || !state.DeploymentID.IsNull() || !state.Incarnation.IsNull() || !state.CryptoValidation.IsNull() {
				t.Fatalf("nullable identity changed: %+v", state)
			}
			if state.ValidatedCrypto.IsNull() || state.ValidatedCrypto.ValueBool() != tc.validated {
				t.Fatalf("validated crypto = %s, want %t", state.ValidatedCrypto, tc.validated)
			}
			if !state.WarningCodes.Equal(stringList([]string{"overlay_ignored"})) {
				t.Fatalf("warning codes lost: %s", state.WarningCodes)
			}
			if tc.startedAt == "null" {
				if !state.StartedAtMS.IsNull() {
					t.Fatalf("null start changed: %s", state.StartedAtMS)
				}
			} else if state.StartedAtMS.ValueInt64() != 9007199254740993 {
				t.Fatalf("exact start changed: %s", state.StartedAtMS)
			}
		})
	}
}
