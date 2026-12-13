package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	hookGeneration7 = `"dep_0123456789abcdef0123456789abcdef.7"`
	hookGeneration8 = `"dep_0123456789abcdef0123456789abcdef.8"`
	observerView    = `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"prompt":"ro","user":"no","phase":[],"groups":[],"signals":[],"settings_keys":["threshold"],"priority":9}`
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
		{"malformed_201", "malformed", hookGeneration8, observerView, true, hookGeneration8, ""},
		{"truncated_201", "truncated", hookGeneration8, observerView, true, hookGeneration8, ""},
		{"lost_post_response", "lost", hookGeneration8, observerView, true, hookGeneration8, ""},
		{"acknowledged_readback_unavailable", "malformed", "", "", true, hookGeneration8, "Hook registered but readback failed"},
		{"lost_response_old_generation", "lost", hookGeneration7, observerView, false, "", "Hook registration could not be confirmed"},
		{"lost_response_different_module", "lost", hookGeneration8, strings.Replace(observerView, `"target":"observer"`, `"target":"replacement"`, 1), false, "", "Hook registration could not be confirmed"},
		{"lost_response_different_grant", "lost", hookGeneration8, strings.Replace(observerView, `"prompt":"ro"`, `"prompt":"no"`, 1), false, "", "Hook registration could not be confirmed"},
		{"denied_registry_preflight", "", "", "", false, "", "Cannot create hook"},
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
					if tc.post == "valid" {
						_, _ = io.WriteString(w, observerView)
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
				if tc.post == "valid" {
					wantReadbacks = 0
				}
				if posts.Load() != 1 || readbacks.Load() != wantReadbacks {
					t.Fatalf("POSTs = %d, readbacks = %d", posts.Load(), readbacks.Load())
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

func TestHookDeleteGuardsSavedPlanAndLegacyState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		saved      bool
		live       string
		view       string
		deleteCode int
		wantError  string
	}{
		{"saved_precondition_failed", true, hookGeneration8, observerView, http.StatusPreconditionFailed, "Hook changed since planning"},
		{"saved_version_conflict", true, hookGeneration8, observerView, http.StatusConflict, "Hook changed since planning"},
		{"legacy_matching_hook", false, hookGeneration8, observerView, http.StatusNoContent, ""},
		{"legacy_replaced_hook", false, hookGeneration8, strings.Replace(observerView, `"target":"observer"`, `"target":"replacement"`, 1), 0, "Cannot verify hook before delete"},
		{"legacy_weak_etag", false, `W/"generation"`, observerView, 0, "Cannot verify hook before delete"},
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
			wantGets, wantDeletes := int32(1), int32(0)
			if tc.deleteCode != 0 {
				wantDeletes = 1
			}
			if gets.Load() != wantGets || deletes.Load() != wantDeletes {
				t.Fatalf("GETs = %d, DELETEs = %d, want %d and %d", gets.Load(), deletes.Load(), wantGets, wantDeletes)
			}
		})
	}
}
