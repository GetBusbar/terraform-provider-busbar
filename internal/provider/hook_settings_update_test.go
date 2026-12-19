package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestHookSettingsLimits(t *testing.T) {
	ctx := context.Background()
	var r hookResource
	var schema resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schema)
	const prefix = `{"credential":"private`
	padding := strings.Repeat("x", (64<<10)-len(prefix)-len(`"}`))
	keys := make([]string, 257)
	for i := range keys {
		keys[i] = fmt.Sprintf(`"private%d":true`, i)
	}
	for _, tc := range []struct {
		name      string
		settings  string
		wantError string
	}{
		{"64 KiB", prefix + padding + `"}`, ""},
		{"64 KiB plus one byte", prefix + padding + `x"}`, "Invalid hook configuration"},
		{"256 keys", "{" + strings.Join(keys[:256], ",") + "}", ""},
		{"257 keys", "{" + strings.Join(keys, ",") + "}", "Invalid hook configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := nullHookModel("observer")
			model.Module = types.StringValue("observer")
			model.Kind = types.StringValue("gate")
			model.Settings = types.StringValue(tc.settings)
			state := tfsdk.State{Schema: schema.Schema}
			assertDiagnostic(t, state.Set(ctx, &model), "")
			config := tfsdk.Config{Schema: state.Schema, Raw: state.Raw}
			var response resource.ValidateConfigResponse
			r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: config}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			for _, diagnostic := range response.Diagnostics {
				if strings.Contains(diagnostic.Detail(), "private") {
					t.Fatal("diagnostic exposed sensitive settings")
				}
			}
			cfg, err := r.buildCfg(&model)
			if tc.wantError != "" {
				if err == nil || cfg.Settings != nil || strings.Contains(err.Error(), "private") {
					t.Fatal("expected rejection without exposing settings")
				}
			} else if err != nil || string(cfg.Settings) != tc.settings {
				t.Fatal("expected settings at the limit to be preserved")
			}
		})
	}
}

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
		{"omitted_oversized_prior", types.StringNull(), types.StringUnknown(), `["credential","threshold"]`, originalVersion, originalVersion, "", "Hook settings cannot be preserved", 0},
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
			if tc.name == "omitted_oversized_prior" {
				prior.Settings = types.StringValue(strings.Replace(priorJSON, "private", strings.Repeat("x", 64<<10), 1))
			}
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

func TestHookUpdateRecoversUnusableResponseAndPreservesSettings(t *testing.T) {
	for _, tc := range []struct {
		name          string
		contentLength string
		body          string
	}{
		{name: "truncated body", contentLength: "100", body: `{"name":`},
		{name: "empty body", contentLength: "0"},
		{name: "incomplete projection", body: `{"name":"observer"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHookUpdateRecovery(t, tc.contentLength, tc.body)
		})
	}
}

func testHookUpdateRecovery(t *testing.T, contentLength, responseBody string) {
	t.Helper()
	const settings = `{"credential":"private"}`
	version := func(generation int32) string {
		return fmt.Sprintf(`"dep_0123456789abcdef0123456789abcdef.%d"`, generation)
	}
	var generation, reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		current := generation.Load()
		if req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/hooks" {
			w.Header().Set("ETag", version(current))
			_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
			return
		}
		status := http.StatusOK
		switch {
		case req.Method == http.MethodPost && req.URL.Path == adminPrefix+"/hooks":
			var body registerHookReq
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil ||
				body.Name != "observer" || string(body.Config.Settings) != settings || req.Header.Get("If-Match") != version(0) {
				t.Error("unexpected hook registration")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			current = generation.Add(1)
			status = http.StatusCreated
		case req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/hooks/observer":
			reads.Add(1)
		case req.Method == http.MethodPut && req.URL.Path == adminPrefix+"/hooks/observer":
			var body putHookReq
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.Config.Priority == nil ||
				*body.Config.Priority != int64(current+1) || string(body.Config.Settings) != settings ||
				req.Header.Get("If-Match") != version(current) {
				t.Error("PUT did not carry forward the settings or use the expected priority and version")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			current = generation.Add(1)
			if current == 2 {
				w.Header().Set("ETag", version(current))
				if contentLength != "" {
					w.Header().Set("Content-Length", contentLength)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, responseBody)
				return
			}
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("ETag", version(current))
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"prompt":"no","user":"no","priority":%d,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"phase":[],"groups":[],"signals":[],"fires_at":[],"attachments":[],"settings_keys":["credential"]}`, current)
	}))
	defer server.Close()

	ctx := context.Background()
	r := hookResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	assertDiagnostic(t, schemaResp.Diagnostics, "")
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	model := nullHookModel("observer")
	model.Kind = types.StringValue("gate")
	model.Module = types.StringValue("observer")
	model.Settings = types.StringValue(settings)
	model.Priority = types.Int64Value(1)
	assertDiagnostic(t, plan.Set(ctx, &model), "")
	created := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	initializePrivate(&created.Private)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	assertDiagnostic(t, created.Diagnostics, "")

	state := created.State
	for priority := int32(2); priority <= 3; priority++ {
		assertDiagnostic(t, state.Get(ctx, &model), "")
		model.Priority = types.Int64Value(int64(priority))
		model.Settings = types.StringNull()
		configValue := tfsdk.State{Schema: schemaResp.Schema}
		assertDiagnostic(t, configValue.Set(ctx, &model), "")
		config := tfsdk.Config{Schema: schemaResp.Schema, Raw: configValue.Raw}
		model.Settings = types.StringUnknown()
		assertDiagnostic(t, plan.Set(ctx, &model), "")
		response := resource.UpdateResponse{State: state, Private: created.Private}
		r.Update(ctx, resource.UpdateRequest{State: state, Config: config, Plan: plan, Private: created.Private}, &response)
		assertDiagnostic(t, response.Diagnostics, "")
		for _, key := range []string{hookETagState, hookSettingsETagState} {
			raw, diags := response.Private.GetKey(ctx, key)
			if diags.HasError() || string(raw) != string(encodeETag(version(priority))) {
				t.Fatalf("priority %d: %s = %s, diagnostics %v", priority, key, raw, diags)
			}
		}
		state = response.State
		assertDiagnostic(t, state.Get(ctx, &model), "")
		if model.Settings.ValueString() != settings || model.Priority.ValueInt64() != int64(priority) {
			t.Fatalf("priority %d: update did not save the new priority and preserved settings", priority)
		}
	}
	if generation.Load() != 3 || reads.Load() != 3 {
		t.Fatalf("generation = %d, hook reads = %d, want 3 each", generation.Load(), reads.Load())
	}
}
