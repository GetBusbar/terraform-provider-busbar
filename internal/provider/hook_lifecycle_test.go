package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	hookGeneration7  = `"dep_0123456789abcdef0123456789abcdef.7"`
	hookGeneration8  = `"dep_0123456789abcdef0123456789abcdef.8"`
	hookGeneration9  = `"dep_0123456789abcdef0123456789abcdef.9"`
	hookGeneration10 = `"dep_0123456789abcdef0123456789abcdef.10"`
	observerView     = `{"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"attachments":[],"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"prompt":"ro","user":"no","phase":[],"groups":[],"signals":[],"settings_keys":["threshold"],"priority":9}`
)

// The framework allocates private data in the server. Direct resource tests
// allocate the same type without importing the framework's internal package.
func initializePrivate[T any](value **T) {
	*value = new(T)
}

func assertDiagnostic(t *testing.T, diagnostics diag.Diagnostics, summary string) {
	t.Helper()
	if summary == "" && !diagnostics.HasError() {
		return
	}
	for _, diagnostic := range diagnostics.Errors() {
		if diagnostic.Summary() == summary {
			return
		}
	}
	t.Fatalf("wanted error summary %q, got %v", summary, diagnostics)
}

func observerState(t *testing.T, r *hookResource) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var schema resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schema)
	model := nullHookModel("observer")
	model.Module = types.StringValue("observer")
	model.Kind = types.StringValue("gate")
	model.Prompt = types.StringValue("ro")
	model.User = types.StringValue("no")
	model.Priority = types.Int64Unknown()
	model.Settings = types.StringValue(`{"threshold":0.5}`)
	state := tfsdk.State{Schema: schema.Schema}
	if diags := state.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	return state
}

func TestHookCreateReconcilesIncompleteRegistration(t *testing.T) {
	for _, tc := range []struct {
		name         string
		post         string
		readVersion  string
		readBody     string
		wantTracking bool
		wantVersion  string
		wantError    string
	}{
		{"acknowledged_valid_body", "valid", "", "", true, hookGeneration8, ""},
		{"omitted_global_with_attachment", "attached", "", "", true, hookGeneration8, ""},
		{"malformed_201", "malformed", hookGeneration8, observerView, true, hookGeneration8, ""},
		{"truncated_201", "truncated", hookGeneration8, observerView, true, hookGeneration8, ""},
		{"lost_post_response", "lost", hookGeneration8, observerView, false, "", "Hook registration could not be confirmed"},
		{"acknowledged_readback_unavailable", "malformed", "", "", true, hookGeneration8, "Hook registered but readback failed"},
		{"denied_registry_preflight", "", "", "", false, "", "Cannot create hook"},
		{"precondition_failed", "precondition", "", "", false, "", "Hook changed since planning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var posts, readbacks atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/hooks":
					if tc.post == "" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Header().Set("ETag", hookGeneration7)
					_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
				case "POST " + adminPrefix + "/hooks":
					posts.Add(1)
					if req.Header.Get("If-Match") != hookGeneration7 {
						t.Error("wrong registration generation")
					}
					if tc.post == "precondition" {
						w.WriteHeader(http.StatusPreconditionFailed)
						return
					}
					if tc.post == "lost" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					if tc.post == "truncated" {
						w.Header().Set("Content-Length", "32")
					}
					w.Header().Set("ETag", hookGeneration8)
					w.WriteHeader(http.StatusCreated)
					if tc.post == "valid" || tc.post == "attached" {
						body := observerView
						if tc.post == "attached" {
							body = strings.Replace(body, `"global":false`, `"global":true`, 1)
						}
						_, _ = io.WriteString(w, body)
						return
					}
					_, _ = io.WriteString(w, "{")
				case "GET " + adminPrefix + "/hooks/observer":
					readbacks.Add(1)
					if tc.readBody == "" {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("ETag", tc.readVersion)
					_, _ = io.WriteString(w, tc.readBody)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			planned := observerState(t, &r)
			if tc.post == "attached" {
				var model hookModel
				if diags := planned.Get(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
				model.Global = types.BoolUnknown()
				if diags := planned.Set(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
			}
			response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if tc.post == "" {
				if posts.Load() != 0 || readbacks.Load() != 0 || !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "get_hooks") {
					t.Fatalf("registry denial did not identify the missing verb: %v", response.Diagnostics)
				}
			} else {
				wantReadbacks := int32(1)
				if tc.post == "valid" || tc.post == "attached" || tc.post == "lost" || tc.post == "precondition" {
					wantReadbacks = 0
				}
				if posts.Load() != 1 || readbacks.Load() != wantReadbacks {
					t.Fatalf("POSTs = %d, readbacks = %d", posts.Load(), readbacks.Load())
				}
			}
			if tc.post == "lost" {
				detail := response.Diagnostics.Errors()[0].Detail()
				if !strings.Contains(detail, "ownership cannot be verified") || !strings.Contains(detail, "import") {
					t.Fatal(detail)
				}
			}
			if response.State.Raw.IsNull() == tc.wantTracking {
				t.Fatalf("unexpected registration state: %s", response.State.Raw)
			}
			gotETag, diags := response.Private.GetKey(ctx, hookETagState)
			if diags.HasError() || string(gotETag) != string(encodeETag(tc.wantVersion)) {
				t.Fatalf("observed ETag = %s, diagnostics %v", gotETag, diags)
			}
			if tc.wantTracking {
				var saved hookModel
				if diags := response.State.Get(ctx, &saved); diags.HasError() {
					t.Fatal(diags)
				}
				if !response.State.Raw.IsFullyKnown() || saved.Name.ValueString() != "observer" {
					t.Fatalf("registration identity was not preserved: %s", response.State.Raw)
				}
				if tc.post == "attached" && !saved.Global.Equal(types.BoolValue(true)) {
					t.Fatalf("gateway attachment saved as %v, want true", saved.Global)
				}
				if tc.wantError == "" {
					stamp, diags := response.Private.GetKey(ctx, hookSettingsETagState)
					if diags.HasError() || string(stamp) != string(gotETag) || saved.Priority.ValueInt64() != 9 {
						t.Fatalf("recovered state lacks readback or settings provenance: %s %v", stamp, diags)
					}
				}
			}
		})
	}
}

func TestHookCreateRejectsUnrequestedAccess(t *testing.T) {
	for _, tc := range []struct {
		grant string
		view  string
	}{
		{"prompt", observerView},
		{"user", strings.Replace(observerView, `"user":"no"`, `"user":"ro"`, 1)},
	} {
		t.Run(tc.grant, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/hooks":
					return round4Response(http.StatusOK, hookGeneration7, `{"items":[],"next_cursor":null}`), nil
				case "POST " + adminPrefix + "/hooks":
					return round4Response(http.StatusCreated, hookGeneration8, tc.view), nil
				}
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				return round4Response(http.StatusBadRequest, "", `{}`), nil
			})
			var r hookResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			planned := observerState(t, &r)
			assertDiagnostic(t, planned.SetAttribute(ctx, path.Root(tc.grant), types.StringUnknown()), "")
			response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
			assertDiagnostic(t, response.Diagnostics, "Hook registration mismatch")

			var saved hookModel
			assertDiagnostic(t, response.State.Get(ctx, &saved), "")
			if !response.State.Raw.IsFullyKnown() || saved.Name.ValueString() != "observer" {
				t.Fatalf("registration identity was not preserved: %s", response.State.Raw)
			}
			var grant types.String
			assertDiagnostic(t, response.State.GetAttribute(ctx, path.Root(tc.grant), &grant), "")
			if !grant.IsNull() {
				t.Fatalf("saved unrequested %s grant: %s", tc.grant, grant)
			}
			if raw, diags := response.Private.GetKey(ctx, hookETagState); diags.HasError() || string(raw) != string(encodeETag(hookGeneration8)) {
				t.Fatalf("hook ETag = %s, diagnostics %v", raw, diags)
			}
		})
	}
}

func TestHookDeleteGuardsSavedPlanAndLegacyState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		saved      bool
		live       string
		view       string
		deleteCode int
		errorCode  string
		wantError  string
	}{
		{"saved_precondition_failed", true, hookGeneration8, observerView, http.StatusPreconditionFailed, "", "Hook changed since planning"},
		{"saved_version_conflict", true, hookGeneration8, observerView, http.StatusConflict, "version_conflict", "Hook changed since planning"},
		{"base_defined", true, hookGeneration7, observerView, http.StatusConflict, "conflict", "Hook deletion refused by gateway policy"},
		{"legacy_without_etag", false, hookGeneration8, observerView, 0, "", "Missing or invalid stored hook ETag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var gets, deletes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected path %s", req.URL.Path)
				}
				switch req.Method {
				case http.MethodGet:
					version := tc.live
					if gets.Add(1) == 1 && tc.saved {
						version = hookGeneration7
					}
					w.Header().Set("ETag", version)
					_, _ = io.WriteString(w, tc.view)
				case http.MethodDelete:
					deletes.Add(1)
					want := tc.live
					if tc.saved {
						want = hookGeneration7
					}
					if req.Header.Get("If-Match") != want {
						t.Errorf("DELETE If-Match = %q, want %q", req.Header.Get("If-Match"), want)
					}
					if tc.deleteCode == 0 {
						t.Error("unexpected DELETE")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(tc.deleteCode)
					if tc.errorCode != "" {
						_, _ = io.WriteString(w, `{"error":{"code":"`+tc.errorCode+`","message":"private-gateway-detail"}}`)
					}
				default:
					t.Errorf("unexpected method %s", req.Method)
				}
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			request := resource.DeleteRequest{State: observerState(t, &r)}
			if tc.saved {
				refreshed := resource.ReadResponse{State: request.State}
				initializePrivate(&refreshed.Private)
				r.Read(ctx, resource.ReadRequest{State: request.State}, &refreshed)
				if refreshed.Diagnostics.HasError() {
					t.Fatal(refreshed.Diagnostics)
				}
				request.State, request.Private = refreshed.State, refreshed.Private
			}
			var response resource.DeleteResponse
			r.Delete(ctx, request, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if tc.errorCode == "conflict" {
				detail := response.Diagnostics.Errors()[0].Detail()
				if !strings.Contains(detail, "config.yaml") || strings.Contains(detail, "Refresh") || strings.Contains(detail, "private-gateway-detail") {
					t.Fatal("policy refusal diagnostic did not provide sanitized guidance")
				}
			}
			wantGets, wantDeletes := int32(0), int32(0)
			if tc.saved {
				wantGets = 1
			} else if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "Refresh and create a new plan") {
				t.Fatal(response.Diagnostics)
			}
			if tc.deleteCode != 0 {
				wantDeletes = 1
			}
			if gets.Load() != wantGets || deletes.Load() != wantDeletes {
				t.Fatalf("GETs = %d, DELETEs = %d, want %d and %d", gets.Load(), deletes.Load(), wantGets, wantDeletes)
			}
		})
	}
}

func TestHookDeleteAdvancesOnlyThroughVerifiedGenerations(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		deleteETag             bool
		externalBeforeDelete   bool
		externalDuringReadback bool
	}{
		{name: "response_etag", deleteETag: true},
		{name: "immediate_readback"},
		{name: "external_before_delete", externalBeforeDelete: true},
		{name: "external_during_readback", externalDuringReadback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var generation atomic.Int32
			var deleted atomic.Int32
			etags := []string{hookGeneration7, hookGeneration8, hookGeneration9, hookGeneration10}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method {
				case http.MethodGet:
					if req.URL.Path == adminPrefix+"/config" {
						if tc.externalDuringReadback {
							generation.Add(1)
						}
						w.Header().Set("ETag", etags[generation.Load()])
						_, _ = io.WriteString(w, `{"version":8}`)
						return
					}
					name := strings.TrimPrefix(req.URL.Path, adminPrefix+"/hooks/")
					w.Header().Set("ETag", etags[generation.Load()])
					_, _ = io.WriteString(w, strings.Replace(observerView, `"name":"observer"`, `"name":"`+name+`"`, 1))
				case http.MethodDelete:
					if req.Header.Get("If-Match") != etags[generation.Load()] {
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"error":{"code":"version_conflict"}}`)
						return
					}
					deleted.Add(1)
					next := etags[generation.Add(1)]
					if tc.deleteETag {
						w.Header().Set("ETag", next)
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected method %s", req.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()

			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			var requests []resource.DeleteRequest
			for _, name := range []string{"first", "second"} {
				state := observerState(t, &r)
				if diags := state.SetAttribute(ctx, path.Root("name"), types.StringValue(name)); diags.HasError() {
					t.Fatal(diags)
				}
				refreshed := resource.ReadResponse{State: state}
				initializePrivate(&refreshed.Private)
				r.Read(ctx, resource.ReadRequest{State: state}, &refreshed)
				assertDiagnostic(t, refreshed.Diagnostics, "")
				requests = append(requests, resource.DeleteRequest{State: refreshed.State, Private: refreshed.Private})
			}
			if tc.externalBeforeDelete {
				generation.Add(1)
			}
			for i, request := range requests {
				var response resource.DeleteResponse
				r.Delete(ctx, request, &response)
				wantError := ""
				if tc.externalBeforeDelete || (tc.externalDuringReadback && i == 1) {
					wantError = "Hook changed since planning"
				}
				assertDiagnostic(t, response.Diagnostics, wantError)
			}
			wantDeleted := int32(2)
			if tc.externalBeforeDelete {
				wantDeleted = 0
			} else if tc.externalDuringReadback {
				wantDeleted = 1
			}
			if deleted.Load() != wantDeleted {
				t.Fatalf("deleted %d hooks, want %d", deleted.Load(), wantDeleted)
			}
			if !tc.externalBeforeDelete && generation.Load() != 2 {
				t.Fatalf("final ETag = %s, want %s", etags[generation.Load()], hookGeneration9)
			}
		})
	}
}

func TestRecoveredHookCreateAdvancesIndependentSavedDelete(t *testing.T) {
	ctx := context.Background()
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + adminPrefix + "/hooks":
			w.Header().Set("ETag", hookGeneration7)
			_, _ = io.WriteString(w, `{"items":[{"name":"saved"}],"next_cursor":null}`)
		case "POST " + adminPrefix + "/hooks":
			if got := req.Header.Get("If-Match"); got != hookGeneration7 {
				t.Errorf("POST If-Match = %q, want %q", got, hookGeneration7)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, observerView)
		case "GET " + adminPrefix + "/hooks/observer":
			w.Header().Set("ETag", hookGeneration8)
			_, _ = io.WriteString(w, observerView)
		case "DELETE " + adminPrefix + "/hooks/saved":
			deletes.Add(1)
			if got := req.Header.Get("If-Match"); got != hookGeneration8 {
				t.Errorf("DELETE If-Match = %q, want recovered %q", got, hookGeneration8)
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			w.Header().Set("ETag", hookGeneration9)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	planned := observerState(t, &r)
	saved := resource.DeleteRequest{State: tfsdk.State{Schema: planned.Schema}}
	initializePrivate(&saved.Private)
	if diags := saved.State.Set(ctx, nullHookModel("saved")); diags.HasError() {
		t.Fatal(diags)
	}
	if diags := saved.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
		t.Fatal(diags)
	}

	created := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
	initializePrivate(&created.Private)
	r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &created)
	assertDiagnostic(t, created.Diagnostics, "")
	if warnings := created.Diagnostics.Warnings(); len(warnings) != 1 || warnings[0].Summary() != "Recovered hook registration" {
		t.Fatalf("expected registration recovery warning, got %v", created.Diagnostics)
	}
	raw, diags := created.Private.GetKey(ctx, hookETagState)
	if diags.HasError() || string(raw) != string(encodeETag(hookGeneration8)) {
		t.Fatalf("create did not persist recovered ETag: %s %v", raw, diags)
	}

	var deleted resource.DeleteResponse
	r.Delete(ctx, saved, &deleted)
	assertDiagnostic(t, deleted.Diagnostics, "")
	if deletes.Load() != 1 || r.client.hookNamesETag != hookGeneration9 {
		t.Fatal("saved delete did not advance through the recovered generation")
	}
	if _, exists := r.client.hookNames["saved"]; exists {
		t.Fatal("deleted hook remains in the name index")
	}
}

func TestHookCreateTreatsNon4xxNon201AsAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		name         string
		postStatus   int
		postETag     string
		readStatus   int
		readETag     string
		readBody     string
		wantTracking bool
		wantWarning  string
		wantError    string
		wantDetail   string
	}{
		{
			// A matching next-generation readback may be another writer's hook.
			name:         "504_unconfirmed_even_when_readback_matches",
			postStatus:   http.StatusGatewayTimeout,
			postETag:     hookGeneration8,
			readStatus:   http.StatusOK,
			readETag:     hookGeneration8,
			readBody:     observerView,
			wantTracking: false,
			wantError:    "Hook registration could not be confirmed",
			wantDetail:   "import",
		},
		{
			name:         "200_replaced_is_not_a_registration",
			postStatus:   http.StatusOK,
			readStatus:   http.StatusOK,
			readETag:     hookGeneration8,
			readBody:     observerView,
			wantTracking: false,
			wantError:    "Hook registration could not be confirmed",
			wantDetail:   "HTTP 201",
		},
		{
			name:         "502_unconfirmed_when_readback_unavailable",
			postStatus:   http.StatusBadGateway,
			readStatus:   http.StatusServiceUnavailable,
			wantTracking: false,
			wantError:    "Hook registration could not be confirmed",
			wantDetail:   "import",
		},
		{
			name:         "503_unconfirmed_when_generation_unchanged",
			postStatus:   http.StatusServiceUnavailable,
			readStatus:   http.StatusOK,
			readETag:     hookGeneration7,
			readBody:     observerView,
			wantTracking: false,
			wantError:    "Hook registration could not be confirmed",
			wantDetail:   "ownership cannot be verified",
		},
		{
			name:         "non_4xx_202_unconfirmed",
			postStatus:   http.StatusAccepted,
			readStatus:   http.StatusOK,
			readETag:     hookGeneration8,
			readBody:     observerView,
			wantTracking: false,
			wantError:    "Hook registration could not be confirmed",
		},
		{
			name:         "400_definite_rejection_skips_readback",
			postStatus:   http.StatusBadRequest,
			wantTracking: false,
			wantError:    "busbar rejected the hook registration",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var posts, readbacks atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/hooks":
					w.Header().Set("ETag", hookGeneration7)
					_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
				case "POST " + adminPrefix + "/hooks":
					posts.Add(1)
					if tc.postETag != "" {
						w.Header().Set("ETag", tc.postETag)
					}
					w.WriteHeader(tc.postStatus)
					_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"secret-backend-detail"}}`)
				case "GET " + adminPrefix + "/hooks/observer":
					readbacks.Add(1)
					if tc.readETag != "" {
						w.Header().Set("ETag", tc.readETag)
					}
					w.WriteHeader(tc.readStatus)
					_, _ = io.WriteString(w, tc.readBody)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			planned := observerState(t, &r)
			response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)

			// Without a 201 the provider never reads back to claim ownership.
			wantReadbacks := int32(0)
			if posts.Load() != 1 || readbacks.Load() != wantReadbacks {
				t.Fatalf("POSTs = %d, readbacks = %d, want 1 and %d", posts.Load(), readbacks.Load(), wantReadbacks)
			}
			if response.State.Raw.IsNull() == tc.wantTracking {
				t.Fatalf("unexpected state null=%v (wantTracking=%v)", response.State.Raw.IsNull(), tc.wantTracking)
			}
			if tc.wantWarning != "" {
				warnings := response.Diagnostics.Warnings()
				if len(warnings) != 1 || warnings[0].Summary() != tc.wantWarning {
					t.Fatalf("expected warning %q, got %v", tc.wantWarning, warnings)
				}
				raw, diags := response.Private.GetKey(ctx, hookETagState)
				if diags.HasError() || string(raw) != string(encodeETag(hookGeneration8)) {
					t.Fatalf("recovered ETag = %s, diagnostics %v", raw, diags)
				}
			}
			if tc.wantDetail != "" {
				detail := response.Diagnostics.Errors()[0].Detail()
				if !strings.Contains(detail, tc.wantDetail) || strings.Contains(detail, "secret-backend-detail") {
					t.Fatalf("unexpected diagnostic detail %q", detail)
				}
			}
		})
	}
}

func TestHookCreateReusesGenerationBoundNameIndex(t *testing.T) {
	ctx := context.Background()
	var pages, posts, generation atomic.Int32
	generation11 := strings.Replace(hookGeneration10, ".10", ".11", 1)
	generation12 := strings.Replace(hookGeneration10, ".10", ".12", 1)
	etags := []string{hookGeneration7, hookGeneration8, hookGeneration9, hookGeneration10, generation11, generation12}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != adminPrefix+"/hooks" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		current := generation.Load()
		switch req.Method {
		case http.MethodGet:
			pages.Add(1)
			w.Header().Set("ETag", etags[current])
			if req.URL.Query().Get("cursor") == "" {
				_, _ = io.WriteString(w, `{"items":[{"name":"existing"}],"next_cursor":"last"}`)
			} else if current == 4 {
				_, _ = io.WriteString(w, `{"items":[{"name":"first"},{"name":"second"},{"name":"external"}],"next_cursor":null}`)
			} else if current == 2 {
				_, _ = io.WriteString(w, `{"items":[{"name":"first"}],"next_cursor":null}`)
			} else {
				_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
			}
		case http.MethodPost:
			attempt := posts.Add(1)
			want := etags[current]
			switch attempt {
			case 2:
				want = hookGeneration8
			case 4:
				want = hookGeneration10
			}
			if got := req.Header.Get("If-Match"); got != want {
				t.Errorf("POST %d If-Match = %q, want %q", attempt, got, want)
			}
			if req.Header.Get("If-Match") != etags[current] {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			var body registerHookReq
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("ETag", etags[generation.Add(1)])
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, strings.Replace(observerView, `"name":"observer"`, `"name":"`+body.Name+`"`, 1))
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	create := func(name, wantError string) {
		t.Helper()
		planned := observerState(t, &r)
		var model hookModel
		if diags := planned.Get(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		model.Name = types.StringValue(name)
		if diags := planned.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
		assertDiagnostic(t, response.Diagnostics, wantError)
	}
	create("first", "")
	if pages.Load() != 2 || posts.Load() != 1 || r.client.hookNamesETag != hookGeneration8 {
		t.Fatal("first create did not advance the cached two-page registry snapshot")
	}
	generation.Add(1) // An unrelated external edit advances the registry to generation 9.
	create("second", "")
	if pages.Load() != 4 || posts.Load() != 3 || r.client.hookNamesETag != hookGeneration10 {
		t.Fatal("create did not refresh both registry pages and retry from generation 9")
	}
	if _, exists := r.client.hookNames["second"]; !exists {
		t.Fatal("acknowledged hook is missing from the name index")
	}

	generation.Add(1) // An external writer registers "external".
	create("external", "Cannot create hook")
	if pages.Load() != 6 || posts.Load() != 4 {
		t.Fatal("fresh registry did not detect the external hook before retrying POST")
	}
	create("third", "")
	if pages.Load() != 6 || posts.Load() != 5 || r.client.hookNamesETag != generation12 {
		t.Fatal("create did not reuse the refreshed index")
	}
}

func TestHookRegistryScanBounds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wantReads int
		wantError string
	}{
		{"endless cursors", maxHookRegistryPages, fmt.Sprintf("hook registry scan exceeded %d pages", maxHookRegistryPages)},
		{"too many names", 2, fmt.Sprintf("hook registry scan exceeded %d hooks", maxHookRegistryNames)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads int
			var deadline time.Time
			items := ""
			if tc.name == "too many names" {
				items = strings.Repeat(`{"name":"registered"},`, maxHookRegistryNames/2) + `{"name":"last"}`
			}
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks" || reads >= tc.wantReads {
					t.Fatalf("unexpected request %d: %s %s", reads+1, req.Method, req.URL)
				}
				got, ok := req.Context().Deadline()
				if reads == 0 {
					deadline = got
				}
				if !ok || !got.Equal(deadline) || got.After(time.Now().Add(hookRegistryScanTimeout)) {
					t.Errorf("request has deadline %v, want shared scan deadline %v within %v", got, deadline, hookRegistryScanTimeout)
				}
				reads++
				pageItems := items
				if tc.name == "endless cursors" {
					pageItems = fmt.Sprintf(`{"name":"hook-%d"}`, reads)
				}
				body := fmt.Sprintf(`{"items":[%s],"next_cursor":"page-%d"}`, pageItems, reads)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Etag": {hookGeneration7}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})
			var r hookResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			planned := observerState(t, &r)
			response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
			plan := tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, &response)
			assertDiagnostic(t, response.Diagnostics, "Cannot create hook")
			if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), tc.wantError) || reads != tc.wantReads {
				t.Fatalf("scan made %d reads and returned %v", reads, response.Diagnostics)
			}
			if r.client.hookNamesETag != "" || r.client.hookNames != nil {
				t.Fatal("scan cached an incomplete registry")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := r.client.lockConfigMutation(ctx); err != nil {
				t.Fatalf("failed scan held the mutation lock: %v", err)
			}
			r.client.unlockConfigMutation()
		})
	}
}
