package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// T1: Engine 1.6.0 omits allowed_pools when a key holds no pool grants.
func TestVirtualKeyAcceptsOmittedAllowedPools(t *testing.T) {
	const createdBody = `{"id":"vk_nopools","name":"no-pools","group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":null,"token":"signed-token"}`
	const liveBody = `{"id":"vk_nopools","name":"no-pools","group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":null}`
	const etag = `"vk_nopools.1"`

	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case http.MethodPost + " " + adminPrefix + "/keys":
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, createdBody)
		case http.MethodGet + " " + adminPrefix + "/keys/vk_nopools":
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, liveBody)
		case http.MethodDelete + " " + adminPrefix + "/keys/vk_nopools":
			deletes.Add(1)
			if got := r.Header.Get("If-Match"); got != etag {
				t.Errorf("DELETE If-Match = %q, want %q", got, etag)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())

	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	planModel := virtualKeyModel{
		Name:         types.StringValue("no-pools"),
		AllowedPools: types.ListNull(types.StringType),
		Group:        types.StringNull(),
		Labels:       types.MapNull(types.StringType),
		ExpiresIn:    types.StringNull(),
		ExpiresAt:    types.Int64Null(),
		Issue:        types.StringNull(),
		Enabled:      types.BoolValue(true),
	}
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	if diags := plan.Set(ctx, &planModel); diags.HasError() {
		t.Fatal(diags)
	}

	createResp := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	initializePrivate(&createResp.Private)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &createResp)
	if createResp.Diagnostics.HasError() {
		t.Fatalf("Create failed: %v", createResp.Diagnostics)
	}

	readResp := resource.ReadResponse{State: createResp.State}
	initializePrivate(&readResp.Private)
	r.Read(ctx, resource.ReadRequest{State: createResp.State, Private: createResp.Private}, &readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read failed: %v", readResp.Diagnostics)
	}
	var refreshed virtualKeyModel
	if diags := readResp.State.Get(ctx, &refreshed); diags.HasError() {
		t.Fatal(diags)
	}
	if !refreshed.AllowedPools.IsNull() {
		t.Fatalf("expected null allowed_pools, got %v", refreshed.AllowedPools)
	}

	var delResp resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: readResp.State, Private: readResp.Private}, &delResp)
	if delResp.Diagnostics.HasError() {
		t.Fatalf("Delete failed: %v", delResp.Diagnostics)
	}
	if deletes.Load() != 1 {
		t.Fatalf("expected 1 DELETE, got %d", deletes.Load())
	}
}

// U1: Hook delete succeeds without stored private ETag (e.g. Pulumi bridge) by
// reading the live hook first and verifying it matches planned state.
func TestHookDeleteWithoutStoredETag(t *testing.T) {
	ctx := context.Background()

	t.Run("matching_live_hook_deletes", func(t *testing.T) {
		var gets, deletes atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				gets.Add(1)
				w.Header().Set("ETag", hookGeneration8)
				_, _ = io.WriteString(w, observerView)
			case http.MethodDelete:
				deletes.Add(1)
				if got := r.Header.Get("If-Match"); got != hookGeneration8 {
					t.Errorf("DELETE If-Match = %q, want %q", got, hookGeneration8)
				}
				w.Header().Set("ETag", hookGeneration9)
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected method %s", r.Method)
			}
		}))
		defer server.Close()

		var r hookResource
		r.client = newAdminClient(server.URL, "token", server.Client())
		refreshed := resource.ReadResponse{State: observerState(t, &r)}
		initializePrivate(&refreshed.Private)
		r.Read(ctx, resource.ReadRequest{State: refreshed.State}, &refreshed)
		if refreshed.Diagnostics.HasError() {
			t.Fatal(refreshed.Diagnostics)
		}

		// Simulate Pulumi bridge: no private state passed on Delete.
		var delResp resource.DeleteResponse
		r.Delete(ctx, resource.DeleteRequest{State: refreshed.State, Private: nil}, &delResp)
		if delResp.Diagnostics.HasError() {
			t.Fatalf("Delete without private ETag failed: %v", delResp.Diagnostics)
		}
		if deletes.Load() != 1 {
			t.Fatalf("expected 1 DELETE, got %d", deletes.Load())
		}
	})

	t.Run("already_gone_returns_success", func(t *testing.T) {
		var deletes atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":"not_found","reason":"unknown_resource"}}`)
			case http.MethodDelete:
				deletes.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer server.Close()

		var r hookResource
		r.client = newAdminClient(server.URL, "token", server.Client())
		var delResp resource.DeleteResponse
		r.Delete(ctx, resource.DeleteRequest{State: observerState(t, &r), Private: nil}, &delResp)
		if delResp.Diagnostics.HasError() {
			t.Fatalf("Delete of already-gone hook failed: %v", delResp.Diagnostics)
		}
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 DELETEs, got %d", deletes.Load())
		}
	})

	t.Run("corrupt_stored_etag_rejected", func(t *testing.T) {
		var r hookResource
		r.client = newAdminClient("http://127.0.0.1:1", "token", &http.Client{})
		req := resource.DeleteRequest{State: observerState(t, &r)}
		initializePrivate(&req.Private)
		assertDiagnostic(t, req.Private.SetKey(ctx, hookETagState, encodeETag(`W/"weak"`)), "")
		var delResp resource.DeleteResponse
		r.Delete(ctx, req, &delResp)
		assertDiagnostic(t, delResp.Diagnostics, "Missing or invalid stored hook ETag")
	})
}

// T2: HTTP 429 retries honoring Retry-After, body replay, cap, and cancellation.
func TestAdminClientRetriesRateLimits(t *testing.T) {
	t.Run("honors_retry_after_seconds_and_replays_body", func(t *testing.T) {
		var attempts atomic.Int32
		var bodies []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(raw))
			if attempts.Add(1) <= 2 {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":{"code":"rate_limited"}}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer server.Close()

		var slept []time.Duration
		client := newAdminClient(server.URL, "token", server.Client())
		client.retrySleep = func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		}

		resp, err := client.do(context.Background(), http.MethodPost, "/keys", map[string]string{"name": "k1"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3", attempts.Load())
		}
		if len(slept) != 2 || slept[0] != 3*time.Second || slept[1] != 3*time.Second {
			t.Fatalf("slept = %v, want [3s 3s]", slept)
		}
		for i, b := range bodies {
			if b != `{"name":"k1"}` {
				t.Fatalf("attempt %d body = %q, want {\"name\":\"k1\"}", i, b)
			}
		}
	})

	t.Run("does_not_sleep_past_cap", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"rate_limited"}}`)
		}))
		defer server.Close()

		client := newAdminClient(server.URL, "token", server.Client())
		client.retrySleep = func(_ context.Context, d time.Duration) error {
			t.Fatalf("should not sleep when Retry-After (%v) exceeds cap", d)
			return nil
		}

		resp, err := client.do(context.Background(), http.MethodGet, "/keys", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", resp.StatusCode)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
	})

	t.Run("stops_on_context_cancel", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"rate_limited"}}`)
		}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		client := newAdminClient(server.URL, "token", server.Client())
		client.retrySleep = func(ctx context.Context, _ time.Duration) error {
			cancel()
			return ctx.Err()
		}

		_, err := client.do(ctx, http.MethodGet, "/keys", nil)
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("expected canceled error, got %v", err)
		}
	})
}

// T3: Pre-send transport errors (DNS, dial, TLS cert) do not save a pending
// placeholder in state, whereas post-send read errors still do.
func TestVirtualKeyCreatePreSendErrorsLeaveNoPlaceholder(t *testing.T) {
	for _, tc := range []struct {
		name            string
		err             error
		wantPlaceholder bool
	}{
		{"dns_error", &net.DNSError{Err: "no such host", Name: "bad.example"}, false},
		{"dial_error", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, false},
		{"unknown_ca", x509.UnknownAuthorityError{}, false},
		{"cert_verify", &tls.CertificateVerificationError{Err: x509.HostnameError{Host: "bad.example"}}, false},
		{"post_send_read_error", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(_ *http.Request) (*http.Response, error) {
				return nil, tc.err
			})
			var r virtualKeyResource
			r.client = newAdminClient("https://bad.example", "token", &http.Client{Transport: transport})

			var schemaResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
			planModel := virtualKeyModel{
				Name:         types.StringValue("k1"),
				AllowedPools: types.ListNull(types.StringType),
				Group:        types.StringNull(),
				Labels:       types.MapNull(types.StringType),
				ExpiresIn:    types.StringNull(),
				ExpiresAt:    types.Int64Null(),
				Issue:        types.StringNull(),
				Enabled:      types.BoolValue(true),
			}
			plan := tfsdk.Plan{Schema: schemaResp.Schema}
			if diags := plan.Set(ctx, &planModel); diags.HasError() {
				t.Fatal(diags)
			}

			resp := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			initializePrivate(&resp.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &resp)
			assertDiagnostic(t, resp.Diagnostics, "Failed to create virtual key")

			hasState := !resp.State.Raw.IsNull()
			if hasState != tc.wantPlaceholder {
				t.Fatalf("placeholder state saved = %v, want %v", hasState, tc.wantPlaceholder)
			}
		})
	}
}

// T4: Past expires_at is rejected in ModifyPlan on create and replace, but
// allowed on in-place update and destroy.
func TestVirtualKeyModifyPlanRejectsPastExpiresAtOnMint(t *testing.T) {
	ctx := context.Background()
	var r virtualKeyResource
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	past := time.Now().Unix() - 3600
	future := time.Now().Unix() + 3600

	makeModel := func(name string, enabled bool, exp int64) virtualKeyModel {
		return virtualKeyModel{
			ID:           types.StringValue("vk_1"),
			Name:         types.StringValue(name),
			AllowedPools: types.ListNull(types.StringType),
			Group:        types.StringNull(),
			Labels:       types.MapNull(types.StringType),
			ExpiresIn:    types.StringNull(),
			ExpiresAt:    types.Int64Value(exp),
			Issue:        types.StringNull(),
			Enabled:      types.BoolValue(enabled),
			State:        types.StringValue("active"),
			CreatedAt:    types.Int64Value(10),
		}
	}

	t.Run("create_past_rejected", func(t *testing.T) {
		plan := tfsdk.Plan{Schema: schemaResp.Schema}
		m := makeModel("k1", true, past)
		m.ID = types.StringUnknown()
		if diags := plan.Set(ctx, &m); diags.HasError() {
			t.Fatal(diags)
		}
		var resp resource.ModifyPlanResponse
		resp.Plan = plan
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			State: tfsdk.State{Schema: schemaResp.Schema},
			Plan:  plan,
		}, &resp)
		assertDiagnostic(t, resp.Diagnostics, "Invalid expires_at")
	})

	t.Run("create_future_allowed", func(t *testing.T) {
		plan := tfsdk.Plan{Schema: schemaResp.Schema}
		m := makeModel("k1", true, future)
		m.ID = types.StringUnknown()
		if diags := plan.Set(ctx, &m); diags.HasError() {
			t.Fatal(diags)
		}
		var resp resource.ModifyPlanResponse
		resp.Plan = plan
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			State: tfsdk.State{Schema: schemaResp.Schema},
			Plan:  plan,
		}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected error: %v", resp.Diagnostics)
		}
	})

	t.Run("replace_past_rejected", func(t *testing.T) {
		state := tfsdk.State{Schema: schemaResp.Schema}
		sm := makeModel("old-name", true, past)
		if diags := state.Set(ctx, &sm); diags.HasError() {
			t.Fatal(diags)
		}
		plan := tfsdk.Plan{Schema: schemaResp.Schema}
		pm := makeModel("new-name", true, past)
		if diags := plan.Set(ctx, &pm); diags.HasError() {
			t.Fatal(diags)
		}
		var resp resource.ModifyPlanResponse
		resp.Plan = plan
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: state, Plan: plan}, &resp)
		assertDiagnostic(t, resp.Diagnostics, "Invalid expires_at")
	})

	t.Run("in_place_update_past_allowed", func(t *testing.T) {
		state := tfsdk.State{Schema: schemaResp.Schema}
		sm := makeModel("k1", true, past)
		if diags := state.Set(ctx, &sm); diags.HasError() {
			t.Fatal(diags)
		}
		plan := tfsdk.Plan{Schema: schemaResp.Schema}
		pm := makeModel("k1", false, past)
		if diags := plan.Set(ctx, &pm); diags.HasError() {
			t.Fatal(diags)
		}
		var resp resource.ModifyPlanResponse
		resp.Plan = plan
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: state, Plan: plan}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("in-place update should not fail on past expires_at: %v", resp.Diagnostics)
		}
	})
}

// T5: Refresh of an expired virtual key emits a warning diagnostic.
func TestVirtualKeyReadWarnsOnExpired(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"vk_exp.1"`)
		_, _ = io.WriteString(w, `{"id":"vk_exp","name":"exp-key","group":null,"labels":{},"state":"expired","enabled":true,"created_at":10,"expires_at":20}`)
	}))
	defer server.Close()

	ctx := context.Background()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	state := tfsdk.State{Schema: schemaResp.Schema}
	prior := virtualKeyModel{
		ID:           types.StringValue("vk_exp"),
		AllowedPools: types.ListNull(types.StringType),
		Labels:       types.MapNull(types.StringType),
	}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	readResp := resource.ReadResponse{State: state}
	initializePrivate(&readResp.Private)
	r.Read(ctx, resource.ReadRequest{State: state}, &readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", readResp.Diagnostics)
	}
	warnings := readResp.Diagnostics.Warnings()
	if len(warnings) == 0 || warnings[0].Summary() != "Virtual key has expired" {
		t.Fatalf("expected expired key warning, got %v", warnings)
	}
}
