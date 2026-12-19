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

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestHookPhaseSchema(t *testing.T) {
	var response resource.SchemaResponse
	(&hookResource{}).Schema(context.Background(), resource.SchemaRequest{}, &response)
	if _, exists := response.Schema.Attributes["at"]; exists {
		t.Fatal("retired at attribute remains in the resource schema")
	}
	phase, ok := response.Schema.Attributes["phase"].(schema.ListAttribute)
	if !ok || !phase.Optional || !phase.Computed || !phase.ElementType.Equal(types.StringType) {
		t.Fatal("phase must be an optional/computed list of strings")
	}
}

func hookPhaseValue(stages ...string) types.List {
	values := make([]attr.Value, 0, len(stages))
	for _, stage := range stages {
		values = append(values, types.StringValue(stage))
	}
	return types.ListValueMust(types.StringType, values)
}

// Exercise real resource operations and the HTTP JSON seam. phase is the configured
// list; fires_at may differ in ordering/deduplication or expand an empty default.
func TestHookPhaseRequestsAndReadback(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		for _, tc := range []struct {
			name          string
			phase         types.List
			configJSON    string
			phaseJSON     string
			firesJSON     string
			wantPhase     types.List
			readPhaseJSON string
			readFiresJSON string
			wantReadPhase types.List
		}{
			{
				name:       "configured",
				phase:      hookPhaseValue("response", "request", "response"),
				configJSON: `{"kind":"tap","module":"observer","phase":["response","request","response"]}`,
				phaseJSON:  `["response","request","response"]`,
				firesJSON:  `["request","response"]`,
				wantPhase:  hookPhaseValue("response", "request", "response"),
			},
			{
				name:          "drift_to_different_phase",
				phase:         hookPhaseValue("request"),
				configJSON:    `{"kind":"tap","module":"observer","phase":["request"]}`,
				phaseJSON:     `["request"]`,
				firesJSON:     `["request"]`,
				wantPhase:     hookPhaseValue("request"),
				readPhaseJSON: `["response","candidate","response"]`,
				readFiresJSON: `["candidate","response"]`,
				wantReadPhase: hookPhaseValue("response", "candidate", "response"),
			},
			{
				name:          "drift_to_empty_phase",
				phase:         hookPhaseValue("response"),
				configJSON:    `{"kind":"tap","module":"observer","phase":["response"]}`,
				phaseJSON:     `["response"]`,
				firesJSON:     `["response"]`,
				wantPhase:     hookPhaseValue("response"),
				readPhaseJSON: `[]`,
				readFiresJSON: `["request","candidate","routing","response"]`,
				wantReadPhase: hookPhaseValue(),
			},
			{
				name:       "empty",
				phase:      hookPhaseValue(),
				configJSON: `{"kind":"tap","module":"observer","phase":[]}`,
				phaseJSON:  `[]`,
				firesJSON:  `["request","candidate","routing","response"]`,
				wantPhase:  hookPhaseValue(),
			},
			{
				name:       "omitted",
				phase:      types.ListNull(types.StringType),
				configJSON: `{"kind":"tap","module":"observer"}`,
				phaseJSON:  `[]`,
				firesJSON:  `["request","candidate","routing","response"]`,
				wantPhase:  hookPhaseValue(),
			},
			{
				name:       "computed",
				phase:      types.ListUnknown(types.StringType),
				configJSON: `{"kind":"tap","module":"observer"}`,
				phaseJSON:  `[]`,
				firesJSON:  `["request","candidate","routing","response"]`,
				wantPhase:  hookPhaseValue(),
			},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					calls++
					if method == http.MethodPost && calls == 1 {
						if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks" {
							t.Errorf("preliminary request = %s %s, want registry GET", req.Method, req.URL.Path)
						}
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.7"`)
						_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
						return
					}
					if method == http.MethodPut && calls == 1 {
						if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks/observer" {
							t.Errorf("preliminary request = %s %s, want hook GET", req.Method, req.URL.Path)
						}
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.7"`)
						_, _ = io.WriteString(w, `{"priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"prompt":"ro","user":"ro","phase":[],"groups":["team-a","team-b"],"signals":["candidate_latency_p95_ms","candidate_route_cost"],"settings_keys":[]}`)
						return
					}
					const mutationCall = 2
					wantPath := adminPrefix + "/hooks/observer"
					if calls == mutationCall && method == http.MethodPost {
						wantPath = adminPrefix + "/hooks"
						if req.Header.Get("If-Match") != `"dep_0123456789abcdef0123456789abcdef.7"` {
							t.Error("hook creation lost its registry ETag")
						}
					}
					if req.URL.Path != wantPath {
						t.Errorf("path = %q, want %q", req.URL.Path, wantPath)
					}
					if calls == mutationCall {
						if req.Method != method {
							t.Errorf("method = %q, want %q", req.Method, method)
						}
						raw, err := io.ReadAll(req.Body)
						if err != nil {
							t.Error(err)
						}
						configJSON := tc.configJSON
						if method == http.MethodPut {
							defaultsAndPreserved := `,"timeout_ms":1,"on_error":"nothing","priority":0,"global":false,"default":false,"prompt":"ro","user":"ro","groups":["team-a","team-b"],"signals":["candidate_latency_p95_ms","candidate_route_cost"]`
							if !strings.Contains(configJSON, `"phase"`) {
								defaultsAndPreserved += `,"phase":[]`
							}
							configJSON = configJSON[:len(configJSON)-1] + defaultsAndPreserved + `}`
							if got := req.Header.Get("If-Match"); got != `"dep_0123456789abcdef0123456789abcdef.7"` {
								t.Errorf("If-Match = %q, want exact prior ETag", got)
							}
						}
						want := `{"config":` + configJSON + `}`
						if method == http.MethodPost {
							want = `{"name":"observer","config":` + tc.configJSON + `}`
						}
						var gotJSON, wantJSON any
						if err := json.Unmarshal(raw, &gotJSON); err != nil {
							t.Error(err)
						}
						if err := json.Unmarshal([]byte(want), &wantJSON); err != nil {
							t.Fatal(err)
						}
						if !reflect.DeepEqual(gotJSON, wantJSON) {
							t.Errorf("request = %s, want %s", raw, want)
						}
					} else if req.Method != http.MethodGet {
						t.Errorf("refresh method = %q, want GET", req.Method)
					}
					if calls == mutationCall && method == http.MethodPost {
						w.Header().Set("ETag", hookGeneration8)
						w.WriteHeader(http.StatusCreated)
					}
					phaseJSON, firesJSON := tc.phaseJSON, tc.firesJSON
					if calls > mutationCall && tc.readPhaseJSON != "" {
						phaseJSON, firesJSON = tc.readPhaseJSON, tc.readFiresJSON
					}
					groupsJSON, signalsJSON := `[]`, `[]`
					if method == http.MethodPut {
						groupsJSON = `["team-a","team-b"]`
						signalsJSON = `["candidate_latency_p95_ms","candidate_route_cost"]`
					}
					_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"groups":`+groupsJSON+`,"signals":`+signalsJSON+`,"settings_keys":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":`+phaseJSON+`,"fires_at":`+firesJSON+`}`)
				}))
				defer server.Close()
				var r hookResource
				r.client = newAdminClient(server.URL, "token", server.Client())
				var schemaResponse resource.SchemaResponse
				r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
				plan := tfsdk.Plan{Schema: schemaResponse.Schema}
				model := hookModel{Name: types.StringValue("observer"), Kind: types.StringValue("tap"), Module: types.StringValue("observer"), Phase: tc.phase}
				if diagnostics := plan.Set(ctx, &model); diagnostics.HasError() {
					t.Fatal(diagnostics)
				}
				state := tfsdk.State{Schema: schemaResponse.Schema}
				if method == http.MethodPost {
					response := resource.CreateResponse{State: state}
					r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
					if response.Diagnostics.HasError() {
						t.Fatal(response.Diagnostics)
					}
					state = response.State
				} else {
					response := resource.UpdateResponse{State: state}
					initializePrivate(&response.Private)
					if diags := response.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
						t.Fatal(diags)
					}
					r.Update(ctx, resource.UpdateRequest{Plan: plan, Private: response.Private}, &response)
					if response.Diagnostics.HasError() {
						t.Fatal(response.Diagnostics)
					}
					state = response.State
				}
				assertPhase := func(state tfsdk.State, want types.List) {
					t.Helper()
					var model hookModel
					if diagnostics := state.Get(ctx, &model); diagnostics.HasError() {
						t.Fatal(diagnostics)
					}
					if !model.Phase.Equal(want) {
						t.Fatalf("phase = %s, want %s", model.Phase, want)
					}
				}
				assertPhase(state, tc.wantPhase)
				readResponse := resource.ReadResponse{State: state}
				r.Read(ctx, resource.ReadRequest{State: state}, &readResponse)
				if readResponse.Diagnostics.HasError() {
					t.Fatal(readResponse.Diagnostics)
				}
				wantReadPhase := tc.wantPhase
				if tc.readPhaseJSON != "" {
					wantReadPhase = tc.wantReadPhase
				}
				assertPhase(readResponse.State, wantReadPhase)
				const wantCalls = 3
				if calls != wantCalls {
					t.Fatalf("HTTP requests = %d, want %d", calls, wantCalls)
				}
			})
		}
	}
}

func TestHookPhaseRejectsInvalidStages(t *testing.T) {
	for _, stage := range []types.String{types.StringNull(), types.StringUnknown(), types.StringValue("unknown"), types.StringValue("")} {
		model := hookModel{
			Kind:   types.StringValue("tap"),
			Module: types.StringValue("observer"),
			Phase:  types.ListValueMust(types.StringType, []attr.Value{stage}),
		}
		if _, err := (&hookResource{}).buildCfg(&model); err == nil {
			t.Fatalf("invalid phase stage %s accepted", stage)
		}
	}
}
