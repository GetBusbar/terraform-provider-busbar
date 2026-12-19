package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestHookUpdateReadBeforeReplace(t *testing.T) {
	for _, tc := range []struct {
		name       string
		getStatus  int
		getBody    string
		etag       string
		settings   types.String
		putStatus  int
		wantPut    bool
		wantError  bool
		savedETag  string
		advanced   bool
		diagnostic string
	}{
		{name: "get_failure", getStatus: 503, getBody: `{}`, settings: types.StringValue(`{}`), wantError: true},
		{name: "malformed_get", getStatus: 200, getBody: `{`, etag: hookGeneration7, settings: types.StringValue(`{}`), wantError: true, diagnostic: "Failed to decode hook before update"},
		{name: "missing_groups", getStatus: 200, getBody: strings.Replace(observerView, `"groups":[],`, "", 1), etag: hookGeneration7, settings: types.StringValue(`{}`), wantError: true, diagnostic: "Incomplete hook read before update"},
		{name: "missing_signals", getStatus: 200, getBody: strings.Replace(observerView, `"signals":[],`, "", 1), etag: hookGeneration7, settings: types.StringValue(`{}`), wantError: true, diagnostic: "Incomplete hook read before update"},
		{name: "missing_settings_keys", getStatus: 200, getBody: strings.Replace(observerView, `"settings_keys":["threshold"],`, "", 1), etag: hookGeneration7, settings: types.StringValue(`{}`), wantError: true, diagnostic: "Incomplete hook read before update"},
		{name: "stale_version_no_retry", getStatus: 200, etag: `"dep_0123456789abcdef0123456789abcdef.7"`, settings: types.StringValue(`{}`), putStatus: 409, wantPut: true, wantError: true, diagnostic: "Hook changed since planning"},
		{name: "precondition_failed", getStatus: 200, etag: hookGeneration7, settings: types.StringValue(`{}`), putStatus: http.StatusPreconditionFailed, wantPut: true, wantError: true, diagnostic: "Hook changed since planning"},
		{name: "external_edit_before_get", getStatus: 200, etag: hookGeneration8, savedETag: hookGeneration7, settings: types.StringValue(`{}`), wantError: true, diagnostic: "Hook changed since planning"},
		{name: "same_client_advance", getStatus: 200, etag: hookGeneration8, savedETag: hookGeneration7, advanced: true, settings: types.StringValue(`{}`), wantPut: true},
		{name: "import_null_settings", getStatus: 200, etag: hookGeneration7, getBody: `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"phase":[],"fires_at":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringNull(), wantError: true},
		{name: "import_unknown_settings", getStatus: 200, etag: hookGeneration7, getBody: `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"phase":[],"fires_at":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringUnknown(), wantError: true},
		{name: "explicit_empty_settings_clears", getStatus: 200, etag: `"dep_0123456789abcdef0123456789abcdef.7"`, getBody: `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"phase":[],"fires_at":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringValue(`{}`), putStatus: 200, wantPut: true},
		{name: "absent_etag", getStatus: 200, settings: types.StringValue(`{}`), wantError: true},
		{name: "wildcard_etag", getStatus: 200, etag: "*", settings: types.StringValue("{}"), wantError: true},
		{name: "weak_etag", getStatus: 200, etag: `W/"generation"`, settings: types.StringValue("{}"), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			calls := []string{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls = append(calls, req.Method)
				if req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected path %q", req.URL.Path)
				}
				switch req.Method {
				case http.MethodGet:
					if len(calls) != 1 {
						t.Errorf("unexpected repeated GET")
					}
					if tc.etag != "" {
						w.Header().Set("ETag", tc.etag)
					}
					w.WriteHeader(tc.getStatus)
					body := tc.getBody
					if body == "" {
						body = `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[],"groups":[],"signals":[],"settings_keys":[]}`
					}
					_, _ = io.WriteString(w, body)
				case http.MethodPut:
					if !tc.wantPut {
						t.Error("PUT must be suppressed")
					}
					if got := req.Header.Get("If-Match"); got != tc.etag {
						t.Errorf("If-Match = %q, want %q", got, tc.etag)
					}
					var payload struct {
						Config map[string]json.RawMessage `json:"config"`
					}
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Error(err)
					}
					if tc.settings.ValueString() == "{}" && string(payload.Config["settings"]) != "{}" {
						t.Errorf("explicit settings clear missing: %s", payload.Config["settings"])
					}
					status := tc.putStatus
					if status == 0 {
						status = 200
					}
					w.WriteHeader(status)
					if status == http.StatusPreconditionFailed {
						_, _ = io.WriteString(w, `{"error":{"code":"conflict"}}`)
						return
					}
					if status == 409 {
						_, _ = io.WriteString(w, `{"error":{"code":"version_conflict"}}`)
						return
					}
					_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[]}`)
				default:
					t.Errorf("unexpected method %s", req.Method)
					w.WriteHeader(405)
				}
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			if tc.advanced {
				r.client.recordConfigTransition(tc.savedETag, tc.etag)
			}
			var schemaResponse resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
			model := hookModel{Name: types.StringValue("observer"), Kind: types.StringValue("tap"), Module: types.StringValue("observer"), Phase: hookPhaseValue(), Settings: tc.settings}
			plan := tfsdk.Plan{Schema: schemaResponse.Schema}
			if diagnostics := plan.Set(ctx, &model); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			state := tfsdk.State{Schema: schemaResponse.Schema}
			if diagnostics := state.Set(ctx, &model); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			response := resource.UpdateResponse{State: state}
			initializePrivate(&response.Private)
			saved := tc.savedETag
			if saved == "" {
				saved = hookGeneration7
			}
			if diags := response.Private.SetKey(ctx, hookETagState, encodeETag(saved)); diags.HasError() {
				t.Fatal(diags)
			}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Private: response.Private}, &response)
			if response.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("diagnostics = %v, want error %t", response.Diagnostics, tc.wantError)
			}
			if tc.diagnostic != "" {
				assertDiagnostic(t, response.Diagnostics, tc.diagnostic)
			}
			wantCalls := []string{http.MethodGet}
			if tc.wantPut {
				wantCalls = append(wantCalls, http.MethodPut)
			}
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("calls = %v, want %v", calls, wantCalls)
			}
		})
	}
}

func TestHookUpdatePreservesOmittedOptions(t *testing.T) {
	const live = `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"prompt":"no","user":"no","timeout_ms":2500,"on_error":"reject","priority":7,"phase":["request"],"on_empty":"first","global":true,"default":true,"groups":[],"signals":[],"settings_keys":[],"fires_at":[],"attachments":[]}`
	for _, name := range []string{"unknown", "null", "explicit overrides"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls = append(calls, req.Method)
				if req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected path %q", req.URL.Path)
				}
				switch req.Method {
				case http.MethodGet:
					w.Header().Set("ETag", hookGeneration7)
					_, _ = io.WriteString(w, live)
				case http.MethodPut:
					if req.Header.Get("If-Match") != hookGeneration7 {
						t.Error("replacement did not use the live ETag")
					}
					reqOptions := `"timeout_ms":2500,"on_error":"reject","priority":7,"phase":["request"],"on_empty":"first","global":true,"default":true`
					respOptions := reqOptions
					switch name {
					case "null":
						reqOptions = `"timeout_ms":1,"on_error":"nothing","priority":0,"phase":[],"global":true,"default":false`
						respOptions = `"timeout_ms":1,"on_error":"nothing","priority":0,"phase":[],"on_empty":null,"global":true,"default":false`
					case "explicit overrides":
						reqOptions = `"timeout_ms":2500,"on_error":"nothing","priority":0,"phase":["request"],"on_empty":"first","global":false,"default":true`
						respOptions = reqOptions
					}
					assertJSONBody(t, req, `{"config":{"kind":"gate","module":"replacement","prompt":"no","user":"no","groups":[],"signals":[],`+reqOptions+`}}`)
					w.Header().Set("ETag", hookGeneration8)
					_, _ = io.WriteString(w, `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"replacement"},"prompt":"no","user":"no","groups":[],"signals":[],"settings_keys":[],"fires_at":[],"attachments":[],`+respOptions+`}`)
				default:
					t.Errorf("unexpected method %s", req.Method)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			var schemaResponse resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
			var view hookView
			if err := json.Unmarshal([]byte(live), &view); err != nil {
				t.Fatal(err)
			}
			prior := nullHookModel("observer")
			applyHookView(&prior, &view)
			state := tfsdk.State{Schema: schemaResponse.Schema}
			if diags := state.Set(ctx, &prior); diags.HasError() {
				t.Fatal(diags)
			}
			model := nullHookModel("observer")
			model.Kind, model.Module = prior.Kind, types.StringValue("replacement")
			config := tfsdk.Plan{Schema: schemaResponse.Schema}
			if name == "explicit overrides" {
				model.Global = types.BoolValue(false)
				model.Priority = types.Int64Value(0)
				model.OnError = types.StringValue("nothing")
			}
			if diags := config.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			if name != "null" {
				model.TimeoutMS = types.NumberUnknown()
				model.Phase = types.ListUnknown(types.StringType)
				model.OnEmpty = types.StringUnknown()
				model.Default = types.BoolUnknown()
				if name == "unknown" {
					model.OnError = types.StringUnknown()
					model.Priority = types.Int64Unknown()
					model.Global = types.BoolUnknown()
				}
			}
			plan := tfsdk.Plan{Schema: schemaResponse.Schema}
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.UpdateResponse{State: state}
			initializePrivate(&response.Private)
			if diags := response.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
				t.Fatal(diags)
			}
			r.Update(ctx, resource.UpdateRequest{
				Config: tfsdk.Config{Raw: config.Raw, Schema: config.Schema},
				Plan:   plan, State: state, Private: response.Private,
			}, &response)
			assertDiagnostic(t, response.Diagnostics, "")
			if !reflect.DeepEqual(calls, []string{http.MethodGet, http.MethodPut}) {
				t.Fatalf("unexpected requests: %v", calls)
			}
		})
	}
}

func TestHookReplacementRequiresRefreshForLegacySignalState(t *testing.T) {
	ctx := context.Background()
	var req planmodifier.StringRequest
	initializePrivate(&req.Private)
	assertDiagnostic(t, req.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)), "")
	assertDiagnostic(t, req.Private.SetKey(ctx, hookReplacementState, []byte(`{"has_groups":false,"has_settings":false}`)), "")
	var resp stringplanmodifier.RequiresReplaceIfFuncResponse
	requireHookReplacement(ctx, req, &resp)
	assertDiagnostic(t, resp.Diagnostics, "Missing hook replacement information")
}

func TestHookGrantPlanModifiers(t *testing.T) {
	ctx := context.Background()
	var schemaResponse resource.SchemaResponse
	(&hookResource{}).Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
	state := tfsdk.State{Schema: schemaResponse.Schema}
	prior := nullHookModel("observer")
	prior.Prompt, prior.User = types.StringValue("ro"), types.StringValue("ro")
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	for _, attribute := range []string{"prompt", "user"} {
		for _, tc := range []struct {
			name               string
			config, plan, want types.String
			replace            bool
		}{
			{"omitted", types.StringNull(), types.StringUnknown(), types.StringValue("ro"), false},
			{"explicit change", types.StringValue("no"), types.StringValue("no"), types.StringValue("no"), true},
		} {
			t.Run(attribute+"/"+tc.name, func(t *testing.T) {
				req := planmodifier.StringRequest{
					Path:        path.Root(attribute),
					State:       state,
					StateValue:  types.StringValue("ro"),
					ConfigValue: tc.config,
					PlanValue:   tc.plan,
					Plan:        tfsdk.Plan{Raw: state.Raw, Schema: schemaResponse.Schema},
				}
				var replaced bool
				for _, modifier := range schemaResponse.Schema.Attributes[attribute].(schema.StringAttribute).PlanModifiers {
					resp := planmodifier.StringResponse{PlanValue: req.PlanValue}
					modifier.PlanModifyString(ctx, req, &resp)
					if resp.Diagnostics.HasError() {
						t.Fatal(resp.Diagnostics)
					}
					req.PlanValue = resp.PlanValue
					replaced = replaced || resp.RequiresReplace
				}
				if replaced != tc.replace || !req.PlanValue.Equal(tc.want) {
					t.Fatalf("planned %s, replacement %t", req.PlanValue, replaced)
				}
			})
		}
	}
}

func TestHookCreateRejectsExistingName(t *testing.T) {
	ctx := context.Background()
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks" {
			posts++
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.7"`)
		if req.URL.Query().Get("cursor") == "" {
			_, _ = io.WriteString(w, `{"items":[{"name":"first"}],"next_cursor":"next"}`)
			return
		}
		_, _ = io.WriteString(w, `{"items":[{"name":"observer"}],"next_cursor":null}`)
	}))
	defer server.Close()

	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var schemaResponse resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
	model := nullHookModel("observer")
	model.Kind, model.Module = types.StringValue("tap"), types.StringValue("observer")
	plan := tfsdk.Plan{Schema: schemaResponse.Schema}
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.CreateResponse{State: tfsdk.State{Schema: schemaResponse.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	if posts != 0 || !response.Diagnostics.HasError() || !strings.Contains(response.Diagnostics[0].Detail(), "import") {
		t.Fatalf("collision did not produce an import diagnostic without writing: %v", response.Diagnostics)
	}
}

func TestHookUpdatePreservesSettingsAcrossSiblingUpdates(t *testing.T) {
	for _, tc := range []struct {
		name, secondHook, wantError               string
		fullApply, externalChange, generationJump bool
	}{
		{name: "different hooks", secondHook: "second"},
		{name: "same hook", secondHook: "first", wantError: "Hook settings generation changed"},
		{name: "full config apply", secondHook: "second", fullApply: true, wantError: "Hook settings generation changed"},
		{name: "external change to second hook", secondHook: "second", externalChange: true, wantError: "Hook changed since planning"},
		{name: "non-successor update ETag", secondHook: "second", generationJump: true, wantError: "Hook changed since planning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			generation := hookGeneration7
			puts := 0
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				name := strings.TrimPrefix(req.URL.Path, adminPrefix+"/hooks/")
				body := `{"name":"` + name + `","kind":"tap","transport":{"kind":"plugin","target":"observer"},"prompt":"no","user":"no","timeout_ms":1,"on_error":"nothing","priority":0,"phase":[],"on_empty":null,"global":false,"default":false,"groups":[],"signals":[],"settings_keys":["credential"],"fires_at":[],"attachments":[]}`
				switch {
				case req.Method == http.MethodPut:
					puts++
					if req.Header.Get("If-Match") != generation {
						t.Error("hook update did not use the live ETag")
					}
					var payload putHookReq
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil ||
						string(payload.Config.Settings) != `{"credential":"`+name+`"}` {
						t.Error("hook update did not preserve its own settings")
					}
					if puts == 1 && !tc.generationJump {
						generation = hookGeneration8
					} else {
						generation = hookGeneration9
					}
				case req.URL.Path == adminPrefix+"/config" && req.Method == http.MethodGet:
					body = "{}"
				case req.URL.Path == adminPrefix+"/config/apply" && req.Method == http.MethodPost:
					if req.Header.Get("If-Match") != generation {
						t.Error("config apply did not use the preflight ETag")
					}
					generation = hookGeneration9
					body = `{"applied":true}`
				case req.Method == http.MethodGet && (name == "first" || name == "second"):
				default:
					t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				header := make(http.Header)
				header.Set("ETag", generation)
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			var r hookResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			r.client.hookNamesETag = hookGeneration7
			r.client.hookNames = map[string]struct{}{"first": {}, "second": {}}

			var schemaResponse resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
			update := func(name, wantError string) {
				t.Helper()
				model := nullHookModel(name)
				model.Kind = types.StringValue("tap")
				model.Module = types.StringValue("observer")
				plan := tfsdk.Plan{Schema: schemaResponse.Schema}
				if diags := plan.Set(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
				model.Settings = types.StringValue(`{"credential":"` + name + `"}`)
				state := tfsdk.State{Schema: schemaResponse.Schema}
				if diags := state.Set(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
				response := resource.UpdateResponse{State: state}
				initializePrivate(&response.Private)
				for _, key := range []string{hookETagState, hookSettingsETagState} {
					if diags := response.Private.SetKey(ctx, key, encodeETag(hookGeneration7)); diags.HasError() {
						t.Fatal(diags)
					}
				}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Private: response.Private}, &response)
				assertDiagnostic(t, response.Diagnostics, wantError)
			}

			update("first", "")
			if tc.generationJump {
				if r.client.hookNamesETag != "" || r.client.hookNames != nil {
					t.Fatal("PUT with a non-successor ETag retained the hook-name index")
				}
			} else if r.client.hookNamesETag != hookGeneration8 || len(r.client.hookNames) != 2 {
				t.Fatal("PUT did not advance the hook-name index")
			}
			if tc.fullApply {
				var config configResource
				config.client = r.client
				plan := configPlan(t, &config)
				response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
				config.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
				assertDiagnostic(t, response.Diagnostics, "")
			}
			if tc.externalChange {
				generation = hookGeneration9
			}
			update(tc.secondHook, tc.wantError)
			if tc.wantError == "" {
				if puts != 2 || r.client.hookNamesETag != hookGeneration9 || len(r.client.hookNames) != 2 {
					t.Fatal("both updates must succeed and advance the hook-name index")
				}
			} else if puts != 1 {
				t.Fatal("update wrote settings after losing proof of their generation")
			}
		})
	}
}

func TestHookGlobalAttachmentLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name                string
		prior, live, want   bool
		update              bool
		planned, configured types.Bool
	}{
		{"refresh detects attachment", false, true, true, false, types.BoolNull(), types.BoolNull()},
		{"refresh detects detachment", true, false, false, false, types.BoolNull(), types.BoolNull()},
		{"omitted global uses live attachment", false, true, true, true, types.BoolUnknown(), types.BoolNull()},
		{"omitted global uses live attachment with stale planned value", false, true, true, true, types.BoolValue(false), types.BoolNull()},
		{"explicit false detaches", true, true, false, true, types.BoolValue(false), types.BoolValue(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			live := observerView
			if tc.live {
				live = strings.Replace(live, `"global":false`, `"global":true`, 1)
			}
			var puts int
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				header.Set("ETag", hookGeneration7)
				body := live
				if req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected path %s", req.URL.Path)
				}
				switch req.Method {
				case http.MethodGet:
				case http.MethodPut:
					puts++
					var wire putHookReq
					if err := json.NewDecoder(req.Body).Decode(&wire); err != nil ||
						wire.Config.Global == nil || *wire.Config.Global != tc.want || wire.Config.Priority == nil || *wire.Config.Priority != 10 {
						t.Errorf("PUT must set global=%t and priority=10: %+v, %v", tc.want, wire.Config, err)
					}
					header.Set("ETag", hookGeneration8)
					body = strings.Replace(live, `"priority":9`, `"priority":10`, 1)
					if !tc.want {
						body = strings.Replace(body, `"global":true`, `"global":false`, 1)
					}
				default:
					t.Errorf("unexpected method %s", req.Method)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			r := hookResource{}
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			state := observerState(t, &r)
			var model hookModel
			if diags := state.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			model.Global = types.BoolValue(tc.prior)
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			refreshed := resource.ReadResponse{State: state}
			initializePrivate(&refreshed.Private)
			r.Read(ctx, resource.ReadRequest{State: state, Private: refreshed.Private}, &refreshed)
			assertDiagnostic(t, refreshed.Diagnostics, "")
			if diags := refreshed.State.Get(ctx, &model); diags.HasError() || !model.Global.Equal(types.BoolValue(tc.live)) {
				t.Fatalf("Read global = %v, want %t: %v", model.Global, tc.live, diags)
			}
			if !tc.update {
				return
			}
			model.Global = tc.planned
			model.Priority = types.Int64Value(10)
			plan := tfsdk.Plan{Schema: state.Schema}
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			model.Global = tc.configured
			configState := tfsdk.State{Schema: state.Schema}
			if diags := configState.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			config := tfsdk.Config{Schema: state.Schema, Raw: configState.Raw}
			response := resource.UpdateResponse{State: state, Private: refreshed.Private}
			r.Update(ctx, resource.UpdateRequest{Config: config, Plan: plan, State: state, Private: refreshed.Private}, &response)
			assertDiagnostic(t, response.Diagnostics, "")
			if diags := response.State.Get(ctx, &model); diags.HasError() || !model.Global.Equal(types.BoolValue(tc.want)) ||
				model.Priority.ValueInt64() != 10 || puts != 1 {
				t.Fatalf("Update returned global=%v and priority=%v after %d PUTs: %v", model.Global, model.Priority, puts, diags)
			}
		})
	}
}

func TestHookUpdateOutcomeClassificationClearsUncertainSettings(t *testing.T) {
	const priorSettings = `{"threshold":0.5}`
	const nextSettings = `{"threshold":0.9}`
	for _, tc := range []struct {
		name                string
		putStatus           int
		dropPut             bool
		putBody             string
		wantSummary         string
		wantAmbiguous       bool
		wantSettingsCleared bool
	}{
		{
			name:                "400_rejected_preserves_settings",
			putStatus:           http.StatusBadRequest,
			putBody:             `{"error":{"code":"invalid_request","message":"bad threshold"}}`,
			wantSummary:         "busbar rejected the hook update",
			wantAmbiguous:       false,
			wantSettingsCleared: false,
		},
		{
			name:                "422_rejected_preserves_settings",
			putStatus:           http.StatusUnprocessableEntity,
			putBody:             `{"error":{"code":"invalid_request","message":"unprocessable"}}`,
			wantSummary:         "busbar rejected the hook update",
			wantAmbiguous:       false,
			wantSettingsCleared: false,
		},
		{
			name:                "502_ambiguous_clears_settings",
			putStatus:           http.StatusBadGateway,
			putBody:             `bad gateway`,
			wantSummary:         "Failed to update hook",
			wantAmbiguous:       true,
			wantSettingsCleared: true,
		},
		{
			name:                "504_ambiguous_clears_settings",
			putStatus:           http.StatusGatewayTimeout,
			putBody:             `{"error":{"code":"unavailable","message":"timed out"}}`,
			wantSummary:         "Failed to update hook",
			wantAmbiguous:       true,
			wantSettingsCleared: true,
		},
		{
			name:                "lost_response_ambiguous_clears_settings",
			dropPut:             true,
			wantSummary:         "Failed to update hook",
			wantAmbiguous:       true,
			wantSettingsCleared: true,
		},
		{
			name:                "unrecovered_200_clears_settings",
			putStatus:           http.StatusOK,
			putBody:             `{`,
			wantSummary:         "Failed to decode hook update response",
			wantAmbiguous:       true,
			wantSettingsCleared: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/hooks/observer":
					header.Set("ETag", hookGeneration7)
					return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(observerView))}, nil
				case "PUT " + adminPrefix + "/hooks/observer":
					if tc.dropPut {
						return nil, io.ErrUnexpectedEOF
					}
					return &http.Response{StatusCode: tc.putStatus, Header: header, Body: io.NopCloser(strings.NewReader(tc.putBody))}, nil
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
			})

			var r hookResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			var schemaResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

			prior := nullHookModel("observer")
			prior.Kind = types.StringValue("gate")
			prior.Module = types.StringValue("observer")
			prior.Prompt = types.StringValue("ro")
			prior.User = types.StringValue("no")
			prior.Priority = types.Int64Value(9)
			prior.Settings = types.StringValue(priorSettings)

			planned := prior
			planned.Settings = types.StringValue(nextSettings)

			state := tfsdk.State{Schema: schemaResp.Schema}
			if diags := state.Set(ctx, &prior); diags.HasError() {
				t.Fatal(diags)
			}
			plan := tfsdk.Plan{Schema: schemaResp.Schema}
			if diags := plan.Set(ctx, &planned); diags.HasError() {
				t.Fatal(diags)
			}
			cfgVal := tfsdk.State{Schema: schemaResp.Schema}
			if diags := cfgVal.Set(ctx, &planned); diags.HasError() {
				t.Fatal(diags)
			}
			cfg := tfsdk.Config{Schema: schemaResp.Schema, Raw: cfgVal.Raw}

			response := resource.UpdateResponse{State: state}
			initializePrivate(&response.Private)
			for _, key := range []string{hookETagState, hookSettingsETagState} {
				if diags := response.Private.SetKey(ctx, key, encodeETag(hookGeneration7)); diags.HasError() {
					t.Fatal(diags)
				}
			}

			r.Update(ctx, resource.UpdateRequest{Config: cfg, Plan: plan, State: state, Private: response.Private}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantSummary)
			detail := response.Diagnostics.Errors()[0].Detail()
			if strings.Contains(detail, "may already have applied") != tc.wantAmbiguous {
				t.Fatalf("detail = %q, want ambiguous=%t", detail, tc.wantAmbiguous)
			}

			var got hookModel
			if diags := response.State.Get(ctx, &got); diags.HasError() {
				t.Fatal(diags)
			}
			if tc.wantSettingsCleared {
				if !got.Settings.IsNull() {
					t.Fatalf("settings = %s, want null so next plan rewrites them", got.Settings)
				}
				if raw, diags := response.Private.GetKey(ctx, hookSettingsETagState); diags.HasError() || len(raw) != 0 {
					t.Fatalf("hookSettingsETagState = %s, want empty (%v)", raw, diags)
				}
			} else {
				if got.Settings.ValueString() != priorSettings {
					t.Fatalf("settings = %s, want preserved %s", got.Settings, priorSettings)
				}
				if raw, diags := response.Private.GetKey(ctx, hookSettingsETagState); diags.HasError() || string(raw) != string(encodeETag(hookGeneration7)) {
					t.Fatalf("hookSettingsETagState = %s, want preserved ETag (%v)", raw, diags)
				}
			}
		})
	}
}
