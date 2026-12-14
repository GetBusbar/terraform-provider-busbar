package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func configPlan(t *testing.T, r *configResource) tfsdk.Plan {
	t.Helper()
	ctx := context.Background()
	var schema resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schema)
	plan := tfsdk.Plan{Schema: schema.Schema}
	model := configModel{Document: types.StringValue(`{"config":{}}`), ConfigVersion: types.Int64Unknown()}
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	return plan
}

func TestConfigUpdateDiagnosesConflicts(t *testing.T) {
	for _, tc := range []struct {
		status  int
		code    string
		summary string
		refresh bool
	}{
		{http.StatusConflict, "version_conflict", "Config changed since planning", true},
		{http.StatusPreconditionFailed, "", "Config changed since planning", true},
		{http.StatusConflict, "conflict", "Config apply refused by gateway policy", false},
	} {
		t.Run(http.StatusText(tc.status)+"/"+tc.code, func(t *testing.T) {
			ctx := context.Background()
			var posts, writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodPost || req.URL.Path != adminPrefix+"/config/apply" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				posts.Add(1)
				switch got := req.Header.Get("If-Match"); got {
				case hookGeneration7:
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, `{"error":{"code":"`+tc.code+`","message":"private-gateway-detail"}}`)
				default:
					t.Errorf("If-Match = %q, want saved %q", got, hookGeneration7)
					writes.Add(1)
					_, _ = io.WriteString(w, `{"applied":true,"config_version":9}`)
				}
			}))
			defer server.Close()
			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			plan := configPlan(t, &r)
			prior := tfsdk.State{Schema: plan.Schema}
			if diags := prior.Set(ctx, &configModel{
				ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{"generation":7}}`),
				ConfigVersion: types.Int64Value(7),
			}); diags.HasError() {
				t.Fatal(diags)
			}
			request := resource.UpdateRequest{Plan: plan, State: prior}
			initializePrivate(&request.Private)
			if diags := request.Private.SetKey(ctx, configETagState, encodeETag(hookGeneration7)); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.UpdateResponse{State: prior, Private: request.Private}
			r.Update(ctx, request, &response)
			assertDiagnostic(t, response.Diagnostics, tc.summary)
			detail := response.Diagnostics.Errors()[0].Detail()
			if posts.Load() != 1 || writes.Load() != 0 || !response.State.Raw.Equal(prior.Raw) ||
				strings.Contains(detail, "Refresh and create a new plan") != tc.refresh || strings.Contains(detail, "private-gateway-detail") {
				t.Fatalf("config conflict was not handled cleanly: %v", response.Diagnostics)
			}
		})
	}
}

func TestConfigCreateReconcilesAcknowledgedApply(t *testing.T) {
	for _, tc := range []struct {
		name       string
		truncated  bool
		ackETag    string
		liveETag   string
		readStatus int
		wantError  string
	}{
		{"malformed", false, hookGeneration8, hookGeneration8, http.StatusOK, ""},
		{"truncated", true, hookGeneration8, hookGeneration8, http.StatusOK, ""},
		{"failed_readback", true, hookGeneration8, "", http.StatusServiceUnavailable, "Config apply acknowledged but readback could not confirm it"},
		{"different_generation", false, hookGeneration8, hookGeneration9, http.StatusOK, "Config apply acknowledged but readback could not confirm it"},
		{"no_acknowledged_etag", false, "", hookGeneration8, http.StatusOK, "Config apply acknowledged but readback could not confirm it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/config/apply":
					posts.Add(1)
					if got := req.Header.Get("If-Match"); got != "" {
						t.Errorf("first create unexpectedly sent If-Match %q", got)
					}
					if tc.truncated {
						w.Header().Set("Content-Length", "32")
					}
					w.Header().Set("ETag", tc.ackETag)
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "{")
				case "GET " + adminPrefix + "/config":
					reads.Add(1)
					w.Header().Set("ETag", tc.liveETag)
					w.WriteHeader(tc.readStatus)
					_, _ = io.WriteString(w, `{"version":1,"config_generation":42}`)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			ctx := context.Background()
			plan := configPlan(t, &r)
			response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			wantReads := int32(1)
			if tc.ackETag == "" {
				wantReads = 0
			}
			if posts.Load() != 1 || reads.Load() != wantReads {
				t.Fatalf("got %d POSTs and %d readbacks", posts.Load(), reads.Load())
			}
			if tc.wantError != "" {
				detail := response.Diagnostics.Errors()[0].Detail()
				if !response.State.Raw.IsNull() || !strings.Contains(detail, "HTTP 200") ||
					!strings.Contains(detail, "terraform refresh") || !strings.Contains(detail, "GET /api/v1/admin/config") {
					t.Fatalf("ambiguous apply was not reported with reconciliation instructions: %s", detail)
				}
				return
			}
			var model configModel
			if diags := response.State.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			raw, diags := response.Private.GetKey(ctx, configETagState)
			if model.ID.ValueString() != configSingletonID || model.ConfigVersion.ValueInt64() != 42 ||
				diags.HasError() || string(raw) != string(encodeETag(tc.ackETag)) {
				t.Fatalf("incorrect recovered state: %v, ETag %s, diagnostics %v", model, raw, diags)
			}
		})
	}
}

func TestConfigReadPrefersConfigGenerationOverSchemaVersion(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		want      int64
		wantError string
	}{
		{"busbar_1_6_generation", `{"version":1,"config_generation":42}`, 42, ""},
		{"legacy_1_5_fallback", `{"version":7}`, 7, ""},
		{"missing_both", `{}`, 0, "Failed to read config"},
		{"overflow_generation", `{"version":1,"config_generation":9223372036854775808}`, 0, "Failed to read config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/config" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("ETag", hookGeneration8)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			ctx := context.Background()
			plan := configPlan(t, &r)
			state := tfsdk.State{Schema: plan.Schema}
			prior := configModel{
				ID:            types.StringValue(configSingletonID),
				Document:      types.StringValue(`{"config":{}}`),
				ConfigVersion: types.Int64Value(1),
			}
			if diags := state.Set(ctx, &prior); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.ReadResponse{State: state}
			initializePrivate(&response.Private)
			r.Read(ctx, resource.ReadRequest{State: state}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if tc.wantError != "" {
				return
			}
			var got configModel
			if diags := response.State.Get(ctx, &got); diags.HasError() {
				t.Fatal(diags)
			}
			if got.ConfigVersion.ValueInt64() != tc.want {
				t.Fatalf("config_version = %d, want %d", got.ConfigVersion.ValueInt64(), tc.want)
			}
		})
	}
}
