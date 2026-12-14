package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// An unrelated change makes an omitted Optional+Computed settings attribute
// unknown in the framework plan. Only configuration distinguishes that case
// from an expression whose value really is still unknown.
func TestHookUpdateUnknownSettings(t *testing.T) {
	const priorJSON = `{ "threshold": 0.5, "credential": "private" }`
	const originalVersion = `"dep_0123456789abcdef0123456789abcdef.7"`
	const nextVersion = `"dep_0123456789abcdef0123456789abcdef.8"`
	for _, tc := range []struct {
		name         string
		configured   types.String
		planned      types.String
		remoteKeys   string
		liveVersion  string
		writtenAt    string
		wantSettings string
		wantError    string
		wantPuts     int32
	}{
		{"omitted_preserves_prior", types.StringNull(), types.StringUnknown(), `["credential","threshold"]`, originalVersion, originalVersion, priorJSON, "", 1},
		{"omitted_remote_keys_changed", types.StringNull(), types.StringUnknown(), `["credential","new_key"]`, originalVersion, originalVersion, "", "Hook settings cannot be preserved", 0},
		{"same_keys_new_generation", types.StringNull(), types.StringUnknown(), `["credential","threshold"]`, nextVersion, originalVersion, "", "Hook settings generation changed", 0},
		{"same_keys_unknown_generation", types.StringNull(), types.StringUnknown(), `["credential","threshold"]`, originalVersion, "", "", "Hook settings generation changed", 0},
		{"unknown_expression", types.StringUnknown(), types.StringUnknown(), `["credential","threshold"]`, originalVersion, originalVersion, "", "Unknown hook settings", 0},
		{"explicit_empty_clears", types.StringValue(`{}`), types.StringValue(`{}`), `["credential","threshold"]`, nextVersion, originalVersion, `{}`, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var puts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected path %s", req.URL.Path)
				}
				switch req.Method {
				case http.MethodGet:
					w.Header().Set("ETag", tc.liveVersion)
					_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"attachments":[],"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"phase":[],"groups":[],"signals":[],"settings_keys":`+tc.remoteKeys+`}`)
				case http.MethodPut:
					puts.Add(1)
					var body struct {
						Config struct {
							Settings json.RawMessage `json:"settings"`
							Priority int64           `json:"priority"`
						} `json:"config"`
					}
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					var got, want any
					if err := json.Unmarshal(body.Config.Settings, &got); err != nil {
						t.Error(err)
					}
					if tc.wantSettings == "" {
						t.Error("unexpected mutation")
					} else if err := json.Unmarshal([]byte(tc.wantSettings), &want); err != nil {
						t.Error(err)
					}
					if !reflect.DeepEqual(got, want) || body.Config.Priority != 9 {
						t.Errorf("PUT config settings=%s priority=%d", body.Config.Settings, body.Config.Priority)
					}
					keys := tc.remoteKeys
					if tc.wantSettings == "{}" {
						keys = "[]"
					}
					w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.9"`)
					_, _ = io.WriteString(w, `{"prompt":"no","user":"no","on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"groups":[],"signals":[],"attachments":[],"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"phase":[],"priority":9,"settings_keys":`+keys+`}`)
				default:
					t.Errorf("unexpected method %s", req.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "credential", server.Client())
			var schemaResponse resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
			if schemaResponse.Diagnostics.HasError() {
				t.Fatal(schemaResponse.Diagnostics)
			}
			prior := nullHookModel("observer")
			prior.Kind = types.StringValue("gate")
			prior.Module = types.StringValue("observer")
			prior.Settings = types.StringValue(priorJSON)
			prior.Priority = types.Int64Value(3)
			state := tfsdk.State{Schema: schemaResponse.Schema}
			if diagnostics := state.Set(ctx, &prior); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			planned := prior
			planned.Settings = tc.planned
			planned.Priority = types.Int64Value(9)
			plan := tfsdk.Plan{Schema: schemaResponse.Schema}
			if diagnostics := plan.Set(ctx, &planned); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			configured := planned
			configured.Settings = tc.configured
			// Config uses the same object type as Plan/State; retain its schema while
			// constructing the raw configuration value through the framework model.
			configValue := tfsdk.State{Schema: schemaResponse.Schema}
			if diagnostics := configValue.Set(ctx, &configured); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			config := tfsdk.Config{Schema: schemaResponse.Schema, Raw: configValue.Raw}
			response := resource.UpdateResponse{State: state}
			initializePrivate(&response.Private)
			if diags := response.Private.SetKey(ctx, hookETagState, encodeETag(tc.liveVersion)); diags.HasError() {
				t.Fatal(diags)
			}
			if diags := response.Private.SetKey(ctx, hookSettingsETagState, encodeETag(tc.writtenAt)); diags.HasError() {
				t.Fatal(diags)
			}
			if tc.name == "same_keys_new_generation" {
				refreshed := resource.ReadResponse{State: state, Private: response.Private}
				r.Read(ctx, resource.ReadRequest{State: state, Private: response.Private}, &refreshed)
				if refreshed.Diagnostics.HasError() {
					t.Fatal(refreshed.Diagnostics)
				}
				state = refreshed.State
			}
			r.Update(ctx, resource.UpdateRequest{Config: config, State: state, Plan: plan, Private: response.Private}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if tc.wantError == "" {
				for _, key := range []string{hookSettingsETagState, hookETagState} {
					got, diags := response.Private.GetKey(ctx, key)
					if diags.HasError() || string(got) != string(encodeETag(`"dep_0123456789abcdef0123456789abcdef.9"`)) {
						t.Fatalf("%s = %s, diagnostics %v", key, got, diags)
					}
				}
			}
			if puts.Load() != tc.wantPuts {
				t.Fatalf("PUT requests=%d, want %d", puts.Load(), tc.wantPuts)
			}
			if tc.wantError != "" {
				return
			}
			var updated hookModel
			if diagnostics := response.State.Get(ctx, &updated); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			if updated.Settings.IsUnknown() || updated.Settings.IsNull() || updated.Settings.ValueString() != tc.wantSettings {
				t.Fatalf("settings state=%s, want exact %q", updated.Settings, tc.wantSettings)
			}
		})
	}
}
