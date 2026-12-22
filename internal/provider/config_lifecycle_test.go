package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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
		{"malformed", false, `"dep_0123456789abcdef0123456789abcdef.42"`, `"dep_0123456789abcdef0123456789abcdef.42"`, http.StatusOK, ""},
		{"truncated", true, `"dep_0123456789abcdef0123456789abcdef.42"`, `"dep_0123456789abcdef0123456789abcdef.42"`, http.StatusOK, ""},
		{"failed_readback", true, `"dep_0123456789abcdef0123456789abcdef.42"`, "", http.StatusServiceUnavailable, "Config apply acknowledged but readback could not confirm it"},
		{"different_generation", false, `"dep_0123456789abcdef0123456789abcdef.41"`, `"dep_0123456789abcdef0123456789abcdef.42"`, http.StatusOK, "Config apply acknowledged but readback could not confirm it"},
		{"unchanged_generation", false, `"dep_0123456789abcdef0123456789abcdef.41"`, `"dep_0123456789abcdef0123456789abcdef.41"`, http.StatusOK, "Config apply acknowledged but readback could not confirm it"},
		{"no_acknowledged_etag", false, "", `"dep_0123456789abcdef0123456789abcdef.42"`, http.StatusOK, "Config apply acknowledged but readback could not confirm it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/config/apply":
					posts.Add(1)
					if got := req.Header.Get("If-Match"); got != `"dep_0123456789abcdef0123456789abcdef.41"` {
						t.Errorf("create did not use the preflight ETag: %q", got)
					}
					if tc.truncated {
						w.Header().Set("Content-Length", "32")
					}
					w.Header().Set("ETag", tc.ackETag)
					w.WriteHeader(http.StatusOK)
					body := "{"
					if tc.name == "unchanged_generation" {
						body = "{}"
					}
					_, _ = io.WriteString(w, body)
				case "GET " + adminPrefix + "/config":
					reads.Add(1)
					if posts.Load() == 0 {
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.41"`)
						_, _ = io.WriteString(w, `{}`)
						return
					}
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
			wantReads := int32(2)
			if !nextConfigGeneration(`"dep_0123456789abcdef0123456789abcdef.41"`, tc.ackETag) {
				wantReads = 1
			}
			if posts.Load() != 1 || reads.Load() != wantReads {
				t.Fatalf("got %d POSTs and %d readbacks", posts.Load(), reads.Load())
			}
			if tc.wantError != "" {
				detail := response.Diagnostics.Errors()[0].Detail()
				if !response.State.Raw.IsNull() || !strings.Contains(detail, "HTTP 200") ||
					!strings.Contains(detail, "terraform import") || !strings.Contains(detail, "GET /api/v1/admin/config") {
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

func TestConfigApplyRejectsGenerationOutsideTerraformRange(t *testing.T) {
	for _, value := range []string{"-1", "9223372036854775808"} {
		t.Run(value, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/config" {
					if value != "-1" {
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.9223372036854775807"`)
						_, _ = io.WriteString(w, `{}`)
						return
					}
					w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.41"`)
					_, _ = io.WriteString(w, `{}`)
					return
				}
				if req.Method != http.MethodPost || req.URL.Path != adminPrefix+"/config/apply" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				posts.Add(1)
				if value != "-1" {
					w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.`+value+`"`)
					_, _ = io.WriteString(w, `{"applied":true,"config_version":3}`)
					return
				}
				_, _ = io.WriteString(w, `{"applied":true,"config_version":`+value+`}`)
			}))
			defer server.Close()

			ctx := context.Background()
			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			plan := configPlan(t, &r)
			response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			want := "Invalid config apply generation"
			if value == "-1" {
				want = "Config applied, but durable config_generation could not be confirmed"
			}
			assertDiagnostic(t, response.Diagnostics, want)
			if value != "-1" && (!response.State.Raw.IsNull() || posts.Load() != 0) {
				t.Fatalf("expected overflow preflight to abort before POST, got posts=%d stateNull=%t", posts.Load(), response.State.Raw.IsNull())
			}
		})
	}
}

func TestConfigApplyGenerationFallback(t *testing.T) {
	for _, tc := range []struct {
		name, etag, readETag, readBody string
		readStatus                     int
		want                           types.Int64
		wantError                      string
		wantReads                      int32
	}{
		{"strong ETag", `"dep_0123456789abcdef0123456789abcdef.42"`, "", `{"version":1,"config_generation":99}`, http.StatusOK, types.Int64Value(42), "", 1},
		{"wrong deployment acknowledgment", `"dep_fedcba9876543210fedcba9876543210.42"`, `"dep_fedcba9876543210fedcba9876543210.42"`, `{"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"wrong deployment acknowledgment with correlated readback", `"dep_fedcba9876543210fedcba9876543210.42"`, `"dep_0123456789abcdef0123456789abcdef.42"`, `{"config_generation":42}`, http.StatusOK, types.Int64Value(42), "", 2},
		{"unchanged acknowledgment", `"dep_0123456789abcdef0123456789abcdef.41"`, "", `{"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"skipped acknowledgment generation", `"dep_0123456789abcdef0123456789abcdef.99"`, `"dep_0123456789abcdef0123456789abcdef.99"`, `{"config_generation":99}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"missing ETag", "", "", `{"version":1,"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"weak ETag", `W/"dep_0123456789abcdef0123456789abcdef.99"`, "", `{"version":1,"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"opaque ETag", `"dep_0123456789abcdef0123456789abcdef.legacy"`, "", `{"version":1,"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"legacy GET", "", "", `{"version":1}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"unavailable GET", "", "", `{}`, http.StatusServiceUnavailable, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"next ETag", "", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"config_generation":42}`, http.StatusOK, types.Int64Value(42), "", 2},
		{"next ETag alone", "", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"version":1}`, http.StatusOK, types.Int64Value(42), "", 2},
		{"later ETag", "", `"dep_0123456789abcdef0123456789abcdef.43"`, `{"config_generation":43}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"later generation without ETag", "", "", `{"config_generation":43}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"different deployment", "", `"dep_fedcba9876543210fedcba9876543210.42"`, `{"config_generation":42}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"generation disagrees with ETag", "", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"config_generation":43}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
		{"missing generations", "", "", `{}`, http.StatusOK, types.Int64Null(), "Config applied, but durable config_generation could not be confirmed", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/config/apply":
					posts.Add(1)
					if tc.etag != "" {
						w.Header().Set("ETag", tc.etag)
					}
					_, _ = io.WriteString(w, `{"applied":true,"config_version":3}`)
				case "GET " + adminPrefix + "/config":
					read := reads.Add(1)
					if posts.Load() == 0 {
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.41"`)
						_, _ = io.WriteString(w, `{}`)
						return
					}
					if read > tc.wantReads && tc.readStatus == http.StatusServiceUnavailable {
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.42"`)
						_, _ = io.WriteString(w, `{"config_generation":42}`)
						return
					}
					w.Header().Set("ETag", tc.readETag)
					w.WriteHeader(tc.readStatus)
					_, _ = io.WriteString(w, tc.readBody)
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
			var model configModel
			if diags := response.State.Get(ctx, &model); diags.HasError() || !model.ConfigVersion.Equal(tc.want) || model.ID.ValueString() != configSingletonID || model.Document.ValueString() != `{"config":{}}` {
				t.Fatalf("config_version = %s, want %s: %v", model.ConfigVersion, tc.want, diags)
			}
			var wantETag string
			if !tc.want.IsNull() {
				wantETag = validETag(tc.etag)
				if tc.wantReads == 2 {
					wantETag = tc.readETag
				}
			}
			raw, diags := response.Private.GetKey(ctx, configETagState)
			if diags.HasError() || string(raw) != string(encodeETag(wantETag)) {
				t.Fatalf("stored ETag = %s, want %q: %v", raw, wantETag, diags)
			}
			wantResolved := `"dep_0123456789abcdef0123456789abcdef.41"`
			if wantETag != "" {
				wantResolved = wantETag
			}
			if r.client.resolveConfigETag(`"dep_0123456789abcdef0123456789abcdef.41"`) != wantResolved ||
				r.client.resolveHookSettingsETag(`"dep_0123456789abcdef0123456789abcdef.41"`, "observer") != `"dep_0123456789abcdef0123456789abcdef.41"` {
				t.Fatal("config apply did not record the expected transition")
			}
			if posts.Load() != 1 || reads.Load() != tc.wantReads {
				t.Fatalf("got %d applies and %d readbacks", posts.Load(), reads.Load())
			}
			if tc.readStatus == http.StatusServiceUnavailable {
				refreshed := resource.ReadResponse{State: response.State}
				r.Read(ctx, resource.ReadRequest{State: response.State}, &refreshed)
				assertDiagnostic(t, refreshed.Diagnostics, "")
				if diags := refreshed.State.Get(ctx, &model); diags.HasError() || model.ConfigVersion.ValueInt64() != 42 || posts.Load() != 1 {
					t.Fatalf("refresh did not confirm the generation without reapplying: %v", diags)
				}
			}
		})
	}
}

func TestConfigReadPrefersConfigGenerationOverSchemaVersion(t *testing.T) {
	const missingGeneration = "must return config_generation and a strong config-plane ETag"
	for _, tc := range []struct {
		name      string
		etag      string
		body      string
		want      int64
		wantError string
	}{
		{"matching generation", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"version":1,"config_generation":42}`, 42, ""},
		{"generation from ETag", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"version":1}`, 42, ""},
		{"null generation", `"dep_0123456789abcdef0123456789abcdef.0"`, `{"config_generation":null}`, 0, "config_generation must be an unsigned integer"},
		{"generation disagrees with ETag", `"dep_0123456789abcdef0123456789abcdef.42"`, `{"config_generation":99}`, 0, "gateway config_generation disagrees with config ETag"},
		{"body generation with opaque ETag", `"opaque.7"`, `{"version":1,"config_generation":42}`, 0, missingGeneration},
		{"body generation with short deployment ETag", `"dep_1.42"`, `{"version":1,"config_generation":42}`, 0, missingGeneration},
		{"body generation with untrusted deployment text", `"dep_evil\x1b[31m.42"`, `{"version":1,"config_generation":42}`, 0, missingGeneration},
		{"no generation with opaque ETag", `"opaque.7"`, `{"version":1}`, 0, missingGeneration},
		{"no generation with weak ETag", `W/"dep_0123456789abcdef0123456789abcdef.42"`, `{"version":1}`, 0, missingGeneration},
		{"headerless schema version", "", `{"version":0}`, 0, missingGeneration},
		{"body generation without ETag", "", `{"config_generation":42}`, 0, missingGeneration},
		{"body generation with weak ETag", `W/"dep_0123456789abcdef0123456789abcdef.42"`, `{"config_generation":42}`, 0, missingGeneration},
		{"missing both", "", `{}`, 0, missingGeneration},
		{"overflow generation", `"dep_0123456789abcdef0123456789abcdef.9223372036854775808"`, `{"version":1,"config_generation":9223372036854775808}`, 0, "config_generation exceeds the Terraform integer range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/config" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.etag != "" {
					w.Header().Set("ETag", tc.etag)
				}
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
				ConfigVersion: types.Int64Value(42),
			}
			if diags := state.Set(ctx, &prior); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.ReadResponse{State: state}
			initializePrivate(&response.Private)
			r.Read(ctx, resource.ReadRequest{State: state}, &response)
			if tc.wantError != "" {
				assertDiagnostic(t, response.Diagnostics, "Invalid config response")
				if got := response.Diagnostics.Errors()[0].Detail(); !strings.Contains(got, tc.wantError) {
					t.Fatalf("Read error = %q, want %q", got, tc.wantError)
				}
				if !response.State.Raw.Equal(state.Raw) {
					t.Fatal("invalid refresh changed prior config state")
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "")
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

func TestConfigReadWarnsOnOutOfBandChange(t *testing.T) {
	const deployment1 = "dep_0123456789abcdef0123456789abcdef"
	const deployment2 = "dep_fedcba9876543210fedcba9876543210"
	const priorETag = `"` + deployment1 + `.42"`
	const generationWarning = "Gateway config generation changed outside busbar_config"
	const deploymentWarning = "Gateway deployment changed outside busbar_config"
	for _, tc := range []struct {
		name         string
		prior        types.Int64
		applied      string
		deployment   string
		live         int64
		hookAdvanced bool
		wantWarning  string
	}{
		{"out of band", types.Int64Value(42), "42", deployment1, 43, false, generationWarning},
		{"unchanged", types.Int64Value(42), "42", deployment1, 42, false, ""},
		{"known hook write", types.Int64Value(42), "42", deployment1, 43, true, ""},
		{"external write after hook", types.Int64Value(42), "42", deployment1, 44, true, generationWarning},
		{"existing state without private baseline", types.Int64Value(42), "", deployment1, 43, false, generationWarning},
		{"first refresh after import", types.Int64Null(), "", deployment1, 43, false, ""},
		{"new deployment with lower generation", types.Int64Value(42), "42", deployment2, 1, false, deploymentWarning},
		{"new deployment with equal generation", types.Int64Value(42), "42", deployment2, 42, false, deploymentWarning},
		{"same deployment with lower generation", types.Int64Value(42), "42", deployment1, 1, false, generationWarning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			liveETag := fmt.Sprintf(`"%s.%d"`, tc.deployment, tc.live)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/config" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				w.Header().Set("ETag", liveETag)
				_, _ = fmt.Fprintf(w, `{"config_generation":%d}`, tc.live)
			}))
			defer server.Close()

			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			if tc.hookAdvanced {
				r.client.recordHookTransition(priorETag, `"`+deployment1+`.43"`, "observer")
			}

			model := configModel{ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{}}`), ConfigVersion: tc.prior}
			state := tfsdk.State{Schema: configPlan(t, &r).Schema}
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.ReadResponse{State: state}
			initializePrivate(&response.Private)
			if diags := response.Private.SetKey(ctx, configAppliedGenerationState, []byte(tc.applied)); diags.HasError() {
				t.Fatal(diags)
			}
			if !tc.prior.IsNull() {
				if diags := response.Private.SetKey(ctx, configETagState, encodeETag(priorETag)); diags.HasError() {
					t.Fatal(diags)
				}
			}
			r.Read(ctx, resource.ReadRequest{State: state, Private: response.Private}, &response)
			assertDiagnostic(t, response.Diagnostics, "")
			warnings := response.Diagnostics.Warnings()
			if tc.wantWarning != "" {
				if len(warnings) != 1 || warnings[0].Summary() != tc.wantWarning {
					t.Fatalf("expected warning %q, got %v", tc.wantWarning, warnings)
				}
				detail := warnings[0].Detail()
				parts := []string{fmt.Sprintf("from 42 to %d", tc.live), "redacted JSON", "busbar_hook"}
				if tc.wantWarning == deploymentWarning {
					parts = []string{deployment1 + " (generation 42)", fmt.Sprintf("%s (generation %d)", deployment2, tc.live), "Terraform document"}
				}
				for _, part := range parts {
					if !strings.Contains(detail, part) {
						t.Fatalf("missing warning detail %q in %q", part, detail)
					}
				}
			} else if len(warnings) != 0 {
				t.Fatalf("unexpected generation warning: %v", warnings)
			}
			var got configModel
			if diags := response.State.Get(ctx, &got); diags.HasError() || got.ConfigVersion.ValueInt64() != tc.live || !got.Document.Equal(model.Document) {
				t.Fatalf("refresh changed config incorrectly: %v, %v", got, diags)
			}
			wantApplied := tc.applied
			if wantApplied == "" {
				wantApplied = strconv.FormatInt(tc.live, 10)
			}
			if raw, diags := response.Private.GetKey(ctx, configAppliedGenerationState); diags.HasError() || string(raw) != wantApplied {
				t.Fatalf("applied baseline = %s, want %s: %v", raw, wantApplied, diags)
			}
			next := resource.ReadResponse{State: response.State, Private: response.Private}
			r.Read(ctx, resource.ReadRequest{State: response.State, Private: response.Private}, &next)
			if len(next.Diagnostics) != 0 {
				t.Fatalf("unchanged refresh returned diagnostics: %v", next.Diagnostics)
			}
		})
	}
}

func TestConfigApplyThenRefreshPreservesGeneration(t *testing.T) {
	const appliedETag = `"dep_0123456789abcdef0123456789abcdef.42"`
	for _, operation := range []string{"create", "update"} {
		t.Run(operation, func(t *testing.T) {
			var posts, reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/config/apply":
					posts.Add(1)
					w.Header().Set("ETag", appliedETag)
					_, _ = io.WriteString(w, `{"applied":true,"config_version":3}`)
				case "GET " + adminPrefix + "/config":
					reads.Add(1)
					if posts.Load() != 1 {
						w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.41"`)
						_, _ = io.WriteString(w, `{}`)
						return
					}
					w.Header().Set("ETag", appliedETag)
					_, _ = io.WriteString(w, `{"version":1,"config_generation":42}`)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			var r configResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			plan := configPlan(t, &r)
			created := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			initializePrivate(&created.Private)
			applied := created.State
			if operation == "create" {
				r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
				assertDiagnostic(t, created.Diagnostics, "")
				applied = created.State
			} else {
				if diags := applied.Set(ctx, &configModel{
					ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{}}`),
					ConfigVersion: types.Int64Value(41),
				}); diags.HasError() {
					t.Fatal(diags)
				}
				if diags := created.Private.SetKey(ctx, configETagState, encodeETag(`"dep_0123456789abcdef0123456789abcdef.41"`)); diags.HasError() {
					t.Fatal(diags)
				}
				updated := resource.UpdateResponse{State: applied, Private: created.Private}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: applied, Private: created.Private}, &updated)
				assertDiagnostic(t, updated.Diagnostics, "")
				applied = updated.State
			}

			assertGeneration := func(stage string, state tfsdk.State) {
				t.Helper()
				var model configModel
				if diags := state.Get(ctx, &model); diags.HasError() || !model.ConfigVersion.Equal(types.Int64Value(42)) {
					t.Fatalf("%s config_version = %v, want 42: %v", stage, model.ConfigVersion, diags)
				}
			}
			assertGeneration("applied", applied)
			if raw, diags := created.Private.GetKey(ctx, configETagState); diags.HasError() || string(raw) != string(encodeETag(appliedETag)) {
				t.Fatalf("apply did not save the acknowledged ETag: %s %v", raw, diags)
			}
			if raw, diags := created.Private.GetKey(ctx, configAppliedGenerationState); diags.HasError() || string(raw) != "42" {
				t.Fatalf("apply did not save generation 42: %s %v", raw, diags)
			}
			refreshed := resource.ReadResponse{State: applied, Private: created.Private}
			r.Read(ctx, resource.ReadRequest{State: applied, Private: created.Private}, &refreshed)
			assertDiagnostic(t, refreshed.Diagnostics, "")
			assertGeneration("refreshed", refreshed.State)
			wantReads := int32(1)
			if operation == "create" {
				wantReads++
			}
			if posts.Load() != 1 || reads.Load() != wantReads {
				t.Fatalf("got %d applies and %d refreshes", posts.Load(), reads.Load())
			}
		})
	}
}

func TestConfigCreateRequiresStrongPreflightETag(t *testing.T) {
	for _, tc := range []struct {
		name, etag string
		status     int
	}{
		{"transport error", "", 0},
		{"unavailable", `"dep_0123456789abcdef0123456789abcdef.1"`, http.StatusServiceUnavailable},
		{"missing", "", http.StatusOK},
		{"weak", `W/"dep_0123456789abcdef0123456789abcdef.1"`, http.StatusOK},
		{"wildcard", "*", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var reads, posts int
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/config" {
					posts++
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				reads++
				if tc.status == 0 {
					return nil, errors.New("gateway unreachable")
				}
				header := make(http.Header)
				header.Set("ETag", tc.etag)
				return &http.Response{StatusCode: tc.status, Header: header, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})
			r := configResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
			plan := configPlan(t, &r)
			response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			assertDiagnostic(t, response.Diagnostics, "Cannot establish config ETag before apply")
			if reads != 1 || posts != 0 || !response.State.Raw.IsNull() {
				t.Fatalf("invalid preflight produced %d reads, %d writes and state %v", reads, posts, response.State.Raw)
			}
		})
	}
}

func TestConfigPartialUpdateClearsSavedETag(t *testing.T) {
	ctx := context.Background()
	const priorETag = `"dep_0123456789abcdef0123456789abcdef.41"`
	var posts, reads int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		header := make(http.Header)
		body := "{}"
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/config/apply":
			posts++
			if req.Header.Get("If-Match") != priorETag {
				t.Errorf("If-Match = %q, want %q", req.Header.Get("If-Match"), priorETag)
			}
			header.Set("ETag", `"dep_fedcba9876543210fedcba9876543210.42"`)
			body = `{"applied":true}`
		case "GET " + adminPrefix + "/config":
			reads++
			header.Set("ETag", `"dep_0123456789abcdef0123456789abcdef.43"`)
			body = `{"config_generation":43}`
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	r := configResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	plan := configPlan(t, &r)
	state := tfsdk.State{Schema: plan.Schema}
	prior := configModel{
		ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{"previous":true}}`),
		ConfigVersion: types.Int64Value(41),
	}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.UpdateResponse{State: state}
	initializePrivate(&response.Private)
	if diags := response.Private.SetKey(ctx, configETagState, encodeETag(priorETag)); diags.HasError() {
		t.Fatal(diags)
	}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Private: response.Private}, &response)
	assertDiagnostic(t, response.Diagnostics, "Config applied, but durable config_generation could not be confirmed")
	var model configModel
	if diags := response.State.Get(ctx, &model); diags.HasError() || !model.ConfigVersion.IsNull() ||
		model.Document.ValueString() != `{"config":{}}` || posts != 1 || reads != 1 {
		t.Fatalf("unexpected partial update (POSTs=%d, GETs=%d): %v", posts, reads, diags)
	}
	if raw, diags := response.Private.GetKey(ctx, configETagState); diags.HasError() || len(raw) != 0 {
		t.Fatalf("partial update retained an ETag: %s %v", raw, diags)
	}
}

func TestConfigUnconfirmedUpdateClearsAppliedGeneration(t *testing.T) {
	ctx := context.Background()
	const priorETag = `"dep_0123456789abcdef0123456789abcdef.41"`
	var posts, reads int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		header := make(http.Header)
		status, body := http.StatusOK, "{}"
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/config/apply":
			posts++
			body = `{"applied":true}`
		case "GET " + adminPrefix + "/config":
			reads++
			if reads == 1 {
				status = http.StatusServiceUnavailable
				break
			}
			header.Set("ETag", `"dep_0123456789abcdef0123456789abcdef.42"`)
			body = `{"config_generation":42}`
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	r := configResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	plan := configPlan(t, &r)
	state := tfsdk.State{Schema: plan.Schema}
	prior := configModel{
		ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{"previous":true}}`),
		ConfigVersion: types.Int64Value(41),
	}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	updated := resource.UpdateResponse{State: state}
	initializePrivate(&updated.Private)
	if diags := updated.Private.SetKey(ctx, configETagState, encodeETag(priorETag)); diags.HasError() {
		t.Fatal(diags)
	}
	if diags := updated.Private.SetKey(ctx, configAppliedGenerationState, []byte("41")); diags.HasError() {
		t.Fatal(diags)
	}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Private: updated.Private}, &updated)
	assertDiagnostic(t, updated.Diagnostics, "Config applied, but durable config_generation could not be confirmed")
	for _, key := range []string{configETagState, configAppliedGenerationState} {
		if raw, diags := updated.Private.GetKey(ctx, key); diags.HasError() || len(raw) != 0 {
			t.Errorf("unconfirmed update retained private key %s: %s %v", key, raw, diags)
		}
	}

	refreshed := resource.ReadResponse{State: updated.State, Private: updated.Private}
	r.Read(ctx, resource.ReadRequest{State: updated.State, Private: updated.Private}, &refreshed)
	if len(refreshed.Diagnostics) != 0 {
		t.Errorf("refresh after the provider's own apply produced diagnostics: %v", refreshed.Diagnostics)
	}
	var model configModel
	if diags := refreshed.State.Get(ctx, &model); diags.HasError() || !model.ConfigVersion.Equal(types.Int64Value(42)) || posts != 1 || reads != 2 {
		t.Fatalf("refreshed config_version = %v (POSTs=%d, GETs=%d): %v", model.ConfigVersion, posts, reads, diags)
	}
	if raw, diags := refreshed.Private.GetKey(ctx, configAppliedGenerationState); diags.HasError() || string(raw) != "42" {
		t.Fatalf("refresh saved baseline generation %s, want 42: %v", raw, diags)
	}
}

func TestConfigAmbiguousAndLostResponsesDirectCorrectRecovery(t *testing.T) {
	const priorETag = `"dep_0123456789abcdef0123456789abcdef.41"`
	const unavailableBody = `{"error":{"code":"unavailable","message":"secret-backend-detail"}}`
	for _, tc := range []struct {
		name        string
		creating    bool
		dropPost    bool
		postStatus  int
		postBody    string
		wantSummary string
		wantStep    string
		forbidStep  string
	}{
		{"update_ambiguous_200", false, false, http.StatusOK, `{}`, "Config apply acknowledged but readback could not confirm it", "terraform refresh", "terraform import"},
		{"create_lost_post", true, true, 0, "", "Failed to apply config", "terraform import", "terraform refresh"},
		{"update_lost_post", false, true, 0, "", "Failed to apply config", "terraform refresh", "terraform import"},
		{"create_504_ambiguous", true, false, http.StatusGatewayTimeout, unavailableBody, "Failed to apply config", "terraform import", "terraform refresh"},
		{"update_503_ambiguous", false, false, http.StatusServiceUnavailable, unavailableBody, "Failed to apply config", "terraform refresh", "terraform import"},
		{"create_202_ambiguous", true, false, http.StatusAccepted, unavailableBody, "Failed to apply config", "terraform import", "terraform refresh"},
		{"create_400_rejected", true, false, http.StatusBadRequest, unavailableBody, "busbar rejected the config apply", "POST /api/v1/admin/config/apply returned 400", "may already have applied"},
		{"update_422_rejected", false, false, http.StatusUnprocessableEntity, unavailableBody, "busbar rejected the config apply", "POST /api/v1/admin/config/apply returned 422", "may already have applied"},
		{"create_409_reason_mutation_applied", true, false, http.StatusConflict, `{"error":{"code":"conflict","reason":"mutation_applied","message":"secret-backend-detail"}}`, "Failed to apply config", "terraform import", "terraform refresh"},
		{"update_409_reason_mutation_applied", false, false, http.StatusConflict, `{"error":{"code":"conflict","reason":"mutation_applied","message":"secret-backend-detail"}}`, "Failed to apply config", "terraform refresh", "terraform import"},
		{"create_409_code_mutation_applied", true, false, http.StatusConflict, `{"error":{"code":"mutation_applied"}}`, "Failed to apply config", "terraform import", "terraform refresh"},
		{"update_409_code_mutation_applied", false, false, http.StatusConflict, `{"error":{"code":"mutation_applied"}}`, "Failed to apply config", "terraform refresh", "terraform import"},
		{"create_409_without_code", true, false, http.StatusConflict, `{}`, "Failed to apply config", "terraform import", "terraform refresh"},
		{"update_409_without_code", false, false, http.StatusConflict, `{}`, "Failed to apply config", "terraform refresh", "terraform import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/config":
					header.Set("ETag", priorETag)
					return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(`{"version":1,"config_generation":41}`))}, nil
				case "POST " + adminPrefix + "/config/apply":
					if tc.dropPost {
						return nil, io.ErrUnexpectedEOF
					}
					if tc.postStatus == http.StatusOK {
						header.Set("ETag", priorETag)
					}
					return &http.Response{StatusCode: tc.postStatus, Header: header, Body: io.NopCloser(strings.NewReader(tc.postBody))}, nil
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
			})
			r := configResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
			plan := configPlan(t, &r)
			var diagnostics diag.Diagnostics
			if tc.creating {
				response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
				initializePrivate(&response.Private)
				r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
				diagnostics = response.Diagnostics
				if !response.State.Raw.IsNull() {
					t.Fatal("failed create unexpectedly saved state")
				}
			} else {
				state := tfsdk.State{Schema: plan.Schema}
				prior := configModel{ID: types.StringValue(configSingletonID), Document: types.StringValue(`{"config":{"previous":true}}`), ConfigVersion: types.Int64Value(41)}
				if diags := state.Set(ctx, &prior); diags.HasError() {
					t.Fatal(diags)
				}
				response := resource.UpdateResponse{State: state}
				initializePrivate(&response.Private)
				if diags := response.Private.SetKey(ctx, configETagState, encodeETag(priorETag)); diags.HasError() {
					t.Fatal(diags)
				}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state, Private: response.Private}, &response)
				diagnostics = response.Diagnostics
				if !response.State.Raw.Equal(state.Raw) {
					t.Fatal("failed update unexpectedly modified state")
				}
			}
			assertDiagnostic(t, diagnostics, tc.wantSummary)
			detail := diagnostics.Errors()[0].Detail()
			if tc.wantSummary == "Failed to apply config" && !strings.Contains(detail, "may already have applied") {
				t.Fatalf("missing ambiguous apply guidance in %q", detail)
			}
			if (tc.wantSummary == "Failed to apply config" && !strings.Contains(detail, "GET /api/v1/admin/config")) ||
				!strings.Contains(detail, tc.wantStep) || strings.Contains(detail, tc.forbidStep) ||
				strings.Contains(detail, "secret-backend-detail") {
				t.Fatalf("diagnostic detail = %q, want %q without %q", detail, tc.wantStep, tc.forbidStep)
			}
		})
	}
}
