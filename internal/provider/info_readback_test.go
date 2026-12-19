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
		apiRevision                 uint32
		deploymentID, incarnation   string
		cryptoValidation            string
		validated, wantError        bool
	}{
		{"nullable_start", "7", "null", 1, "null", "null", "null", false, false},
		{"zero_api_revision", "7", "null", 0, "null", "null", "null", false, true},
		{"exact_signed_limit", "9223372036854775807", "9007199254740993", 1, "null", "null", "null", true, false},
		{"populated_identity_and_validation", "42", "1700000000000", 1, `"dep_prod_01"`, `"inc_0123456789abcdef"`, `"fips-140-3"`, true, false},
		{"missing_fields", "", "", 1, "", "", "", false, true},
		{"unsigned_overflow", "18446744073709551615", "null", 1, "null", "null", "null", false, true},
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
				_, _ = fmt.Fprintf(w, `{"version":"1.6.0","api_revision":%d,"build":{"auth_modules":["admin-tokens"],"hook_plugins":["ranking"],"weighted_floor":true},"incarnation":%s,"node_id":"node_0123456789abcdef","deployment_id":%s,"started_at_ms":%s,"config_generation":%s,"warnings":[{"code":"overlay_ignored","message":"m","since_ms":1}],"crypto":{"validated_mode":%t,"validation":%s}}`, tc.apiRevision, tc.incarnation, tc.deploymentID, tc.startedAt, tc.generation, tc.validated, tc.cryptoValidation)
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
			if !state.AuthModules.Equal(stringList([]string{"admin-tokens"})) {
				t.Fatalf("auth modules lost: %s", state.AuthModules)
			}
			if !state.HookPlugins.Equal(stringList([]string{"ranking"})) {
				t.Fatalf("hook plugins lost: %s", state.HookPlugins)
			}
			if state.NodeID.ValueString() != "node_0123456789abcdef" {
				t.Fatalf("node_id changed: %+v", state)
			}
			if tc.deploymentID == "null" {
				if !state.DeploymentID.IsNull() || !state.Incarnation.IsNull() || !state.CryptoValidation.IsNull() {
					t.Fatalf("nullable identity changed: %+v", state)
				}
			} else if state.DeploymentID.ValueString() != "dep_prod_01" || state.Incarnation.ValueString() != "inc_0123456789abcdef" || state.CryptoValidation.ValueString() != "fips-140-3" {
				t.Fatalf("populated identity/validation changed: %+v", state)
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
			} else if tc.startedAt == "9007199254740993" && state.StartedAtMS.ValueInt64() != 9007199254740993 {
				t.Fatalf("exact start changed: %s", state.StartedAtMS)
			} else if tc.startedAt == "1700000000000" && state.StartedAtMS.ValueInt64() != 1700000000000 {
				t.Fatalf("populated start changed: %s", state.StartedAtMS)
			}
		})
	}
}
