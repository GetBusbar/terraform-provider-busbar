package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestHookUpdateReadBeforeReplace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		getStatus int
		getBody   string
		etag      string
		settings  types.String
		putStatus int
		wantPut   bool
		wantError bool
	}{
		{name: "get_failure", getStatus: 503, getBody: `{}`, settings: types.StringValue(`{}`), wantError: true},
		{name: "malformed_get", getStatus: 200, getBody: `{`, settings: types.StringValue(`{}`), wantError: true},
		{name: "missing_groups", getStatus: 200, getBody: `{"name":"observer","signals":[],"settings_keys":[]}`, settings: types.StringValue(`{}`), wantError: true},
		{name: "missing_signals", getStatus: 200, getBody: `{"name":"observer","groups":[],"settings_keys":[]}`, settings: types.StringValue(`{}`), wantError: true},
		{name: "missing_settings_keys", getStatus: 200, getBody: `{"name":"observer","groups":[],"signals":[]}`, settings: types.StringValue(`{}`), wantError: true},
		{name: "stale_version_no_retry", getStatus: 200, etag: `"dep_0123456789abcdef0123456789abcdef.7"`, settings: types.StringValue(`{}`), putStatus: 409, wantPut: true, wantError: true},
		{name: "import_null_settings", getStatus: 200, getBody: `{"name":"observer","groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringNull(), wantError: true},
		{name: "import_unknown_settings", getStatus: 200, getBody: `{"name":"observer","groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringUnknown(), wantError: true},
		{name: "explicit_empty_settings_clears", getStatus: 200, getBody: `{"name":"observer","groups":[],"signals":[],"settings_keys":["credential"]}`, settings: types.StringValue(`{}`), putStatus: 200, wantPut: true},
		{name: "absent_etag", getStatus: 200, settings: types.StringValue(`{}`), putStatus: 200, wantPut: true},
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
						body = `{"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[],"groups":[],"signals":[],"settings_keys":[]}`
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
					if status == 409 {
						_, _ = io.WriteString(w, `{"error":{"code":"version_conflict"}}`)
						return
					}
					_, _ = io.WriteString(w, `{"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[]}`)
				default:
					t.Errorf("unexpected method %s", req.Method)
					w.WriteHeader(405)
				}
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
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
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state}, &response)
			if response.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("diagnostics = %v, want error %t", response.Diagnostics, tc.wantError)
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
