package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	tfprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const round4LiveKey = `{"id":"vk_1","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"labels":{},"expires_at":null}`

func round4Response(status int, etag, body string) *http.Response {
	header := make(http.Header)
	if etag != "" {
		header.Set("ETag", etag)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func round4KeyState(t *testing.T, model virtualKeyModel) tfsdk.State {
	t.Helper()
	state := tfsdk.State{Schema: keySchema(t).Schema}
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return state
}

func round4ActiveKey(id string) virtualKeyModel {
	model := nullKeyModel(id)
	model.Enabled = types.BoolValue(true)
	model.State = types.StringValue("active")
	model.CreatedAt = types.Int64Value(10)
	return model
}

// State without a usable saved version must never delete unconditionally.
func TestVirtualKeyDeleteWithoutSavedVersion(t *testing.T) {
	for _, tc := range []struct {
		name, savedETag, getETag, getBody, wantError string
		getStatus                                    int
		wantDelete                                   bool
	}{
		{name: "matching live key deletes conditionally", getStatus: 200, getETag: `"key.9"`, getBody: round4LiveKey, wantDelete: true},
		{name: "weak saved version uses live version", savedETag: `W/"key.1"`, getStatus: 200, getETag: `"key.9"`, getBody: round4LiveKey, wantDelete: true},
		{name: "changed live key is refused", getStatus: 200, getETag: `"key.9"`, getBody: strings.Replace(round4LiveKey, `"group":null`, `"group":"other"`, 1), wantError: "Virtual key changed since planning"},
		{name: "live key without version is refused", getStatus: 200, getBody: round4LiveKey, wantError: "No usable key version before delete"},
		{name: "unreadable key is refused", getStatus: 503, getBody: `{}`, wantError: "Failed to read key version before delete"},
		{name: "already deleted", getStatus: 404, getBody: `{"error":{"code":"not_found","reason":"unknown_resource"}}`},
		{name: "already tombstoned", getStatus: 200, getETag: `"key.9"`, getBody: `{"id":"vk_1","state":"tombstoned"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var deletes int
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/keys/vk_1":
					return round4Response(tc.getStatus, tc.getETag, tc.getBody), nil
				case "DELETE " + adminPrefix + "/keys/vk_1":
					deletes++
					if got := req.Header.Get("If-Match"); got != tc.getETag {
						t.Errorf("DELETE If-Match = %q, want live %q", got, tc.getETag)
					}
					return round4Response(http.StatusNoContent, "", ""), nil
				}
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				return round4Response(http.StatusBadRequest, "", `{}`), nil
			})
			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
			state := round4KeyState(t, round4ActiveKey("vk_1"))
			request := resource.DeleteRequest{State: state}
			initializePrivate(&request.Private)
			if diags := request.Private.SetKey(ctx, keyETagState, encodeETag(tc.savedETag)); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.DeleteResponse{State: state}
			r.Delete(ctx, request, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if (deletes == 1) != tc.wantDelete || deletes > 1 {
				t.Fatalf("sent %d DELETE requests, want delete=%t", deletes, tc.wantDelete)
			}
		})
	}
}

// An explicit pending:<action> placeholder must resolve its receipt on refresh,
// never be read as a literal gateway key ID.
func TestKeyReadResolvesExplicitPendingPlaceholder(t *testing.T) {
	ctx := context.Background()
	const action = pendingMintPrefix + "explicit"
	var receipts int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + adminPrefix + "/operations/" + action:
			receipts++
			return round4Response(http.StatusOK, "", `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":{"id":"vk_1","token":"signed"}}`), nil
		case "GET " + adminPrefix + "/keys/vk_1":
			return round4Response(http.StatusOK, `"key.1"`, round4LiveKey), nil
		}
		t.Errorf("unexpected request %s %s", req.Method, req.URL.EscapedPath())
		return round4Response(http.StatusNotFound, "", `{"error":{"code":"not_found","reason":"unknown_resource"}}`), nil
	})
	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	state := round4KeyState(t, nullKeyModel("pending:"+action))
	read := resource.ReadResponse{State: state}
	initializePrivate(&read.Private)
	r.Read(ctx, resource.ReadRequest{State: state, Private: read.Private}, &read)
	assertDiagnostic(t, read.Diagnostics, "")
	if read.State.Raw.IsNull() || receipts != 1 {
		t.Fatalf("refresh dropped the pending mint (receipts=%d)", receipts)
	}
	var got virtualKeyModel
	if diags := read.State.Get(ctx, &got); diags.HasError() || got.ID.ValueString() != "vk_1" || got.Token.ValueString() != "signed" {
		t.Fatalf("refresh did not adopt the minted key: %v", diags)
	}
}

// A rotation outside Terraform rejects the stored token, so refresh clears it.
func TestKeyReadClearsTokenAfterExternalRotation(t *testing.T) {
	withRotation := func(generation string) string {
		return round4LiveKey[:len(round4LiveKey)-1] + `,"rotation":{"generation":"` + generation + `","count":"0","rotated_at":null}}`
	}
	for _, tc := range []struct {
		name, saved, live string
		wantToken         bool
	}{
		{name: "same generation keeps token", saved: "1", live: "1", wantToken: true},
		{name: "legacy state adopts live generation", live: "2", wantToken: true},
		{name: "rotated generation clears token", saved: "1", live: "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				return round4Response(http.StatusOK, `"key.1"`, withRotation(tc.live)), nil
			})
			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
			model := round4ActiveKey("vk_1")
			model.Token = types.StringValue("signed")
			state := round4KeyState(t, model)
			read := resource.ReadResponse{State: state}
			initializePrivate(&read.Private)
			if diags := read.Private.SetKey(ctx, keyTokenGenState, encodeETag(tc.saved)); diags.HasError() {
				t.Fatal(diags)
			}
			r.Read(ctx, resource.ReadRequest{State: state, Private: read.Private}, &read)
			assertDiagnostic(t, read.Diagnostics, "")
			var got virtualKeyModel
			if diags := read.State.Get(ctx, &got); diags.HasError() {
				t.Fatal(diags)
			}
			if got.Token.IsNull() == tc.wantToken {
				t.Fatalf("token = %s, want kept=%t", got.Token, tc.wantToken)
			}
			warned := len(read.Diagnostics.Warnings()) == 1 && read.Diagnostics.Warnings()[0].Summary() == "Virtual key rotated outside Terraform"
			if warned == tc.wantToken {
				t.Fatalf("rotation warning = %t, want %t: %v", warned, !tc.wantToken, read.Diagnostics)
			}
			if raw, diags := read.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != string(encodeETag(tc.live)) {
				t.Fatalf("saved generation = %s, want %s", raw, tc.live)
			}
		})
	}

	t.Run("create records the minted generation", func(t *testing.T) {
		ctx := context.Background()
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodPost || req.URL.Path != adminPrefix+"/keys" {
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			}
			body := withRotation("3")
			return round4Response(http.StatusCreated, `"key.1"`, body[:len(body)-1]+`,"token":"signed"}`), nil
		})
		r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
		plan := tfsdk.Plan{Schema: keySchema(t).Schema}
		model := unknownKeyPlan()
		model.Name = types.StringValue("key")
		if diags := plan.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
		initializePrivate(&response.Private)
		r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
		assertDiagnostic(t, response.Diagnostics, "")
		if raw, diags := response.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != string(encodeETag("3")) {
			t.Fatalf("create saved generation %s, want 3", raw)
		}
	})
}

func TestKeyReadRejectsInvalidSavedTokenGeneration(t *testing.T) {
	ctx := context.Background()
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		body := strings.TrimSuffix(round4LiveKey, "}") + `,"rotation":{"generation":"2","count":"1","rotated_at":null}}`
		return round4Response(http.StatusOK, `"key.2"`, body), nil
	})
	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	model := round4ActiveKey("vk_1")
	model.Token = types.StringValue("signed")
	state := round4KeyState(t, model)
	for _, saved := range []string{`1`, `null`, `""`, `"invalid"`} {
		t.Run(saved, func(t *testing.T) {
			read := resource.ReadResponse{State: state}
			initializePrivate(&read.Private)
			if diags := read.Private.SetKey(ctx, keyTokenGenState, []byte(saved)); diags.HasError() {
				t.Fatal(diags)
			}
			r.Read(ctx, resource.ReadRequest{State: state, Private: read.Private}, &read)
			assertDiagnostic(t, read.Diagnostics, "Invalid stored token generation")
			if raw, diags := read.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != saved {
				t.Fatalf("saved generation = %s, want unchanged %s: %v", raw, saved, diags)
			}
		})
	}
}

// A rejection whose body is cut off is still a rejection: no replay, no receipt
// lookup and no pending placeholder.
func TestKeyMintTruncatedRejectionIsDefinite(t *testing.T) {
	ctx := context.Background()
	var posts, lookups int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodPost && req.URL.Path == adminPrefix+"/keys":
			posts++
			body := io.MultiReader(strings.NewReader(`{"error":`), iotest.ErrReader(errors.New("connection reset")))
			return &http.Response{StatusCode: http.StatusBadRequest, Header: make(http.Header), Body: io.NopCloser(body)}, nil
		case strings.HasPrefix(req.URL.Path, adminPrefix+"/operations/"):
			lookups++
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		return round4Response(http.StatusNotFound, "", `{}`), nil
	})
	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	plan := tfsdk.Plan{Schema: keySchema(t).Schema}
	model := unknownKeyPlan()
	model.Name = types.StringValue("key")
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
	initializePrivate(&response.Private)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	assertDiagnostic(t, response.Diagnostics, "Failed to create virtual key")
	if posts != 1 || lookups != 0 || !response.State.Raw.IsNull() {
		t.Fatalf("POSTs = %d, receipt lookups = %d, state null = %t; want 1, 0, true", posts, lookups, response.State.Raw.IsNull())
	}
}

// Known-invalid inputs fail validation, before a replacement can destroy anything.
func TestValidateConfigRejectsKnownInvalidInputs(t *testing.T) {
	ctx := context.Background()
	t.Run("negative expires_at", func(t *testing.T) {
		model := nullKeyModel("")
		model.ID = types.StringNull()
		model.ExpiresAt = types.Int64Value(-1)
		state := round4KeyState(t, model)
		var response resource.ValidateConfigResponse
		(&virtualKeyResource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: state.Schema, Raw: state.Raw}}, &response)
		assertDiagnostic(t, response.Diagnostics, "Invalid expires_at")
	})
	for _, tc := range []struct {
		name      string
		edit      func(*hookModel)
		wantError string
	}{
		{name: "valid", edit: func(*hookModel) {}},
		{name: "unknown module", edit: func(m *hookModel) { m.Module = types.StringUnknown() }},
		{name: "unknown phase element", edit: func(m *hookModel) {
			m.Phase = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown()})
		}},
		{name: "settings not an object", edit: func(m *hookModel) { m.Settings = types.StringValue(`[1]`) }, wantError: "Invalid hook configuration"},
		{name: "unknown phase stage", edit: func(m *hookModel) {
			m.Phase = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("egress")})
		}, wantError: "Invalid hook configuration"},
		{name: "removed socket", edit: func(m *hookModel) { m.Socket = types.StringValue("/run/hook.sock") }, wantError: "Invalid hook configuration"},
	} {
		t.Run("hook "+tc.name, func(t *testing.T) {
			var schema resource.SchemaResponse
			(&hookResource{}).Schema(ctx, resource.SchemaRequest{}, &schema)
			model := nullHookModel("observer")
			model.Module = types.StringValue("observer")
			model.Kind = types.StringValue("gate")
			tc.edit(&model)
			state := tfsdk.State{Schema: schema.Schema}
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var response resource.ValidateConfigResponse
			(&hookResource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: state.Schema, Raw: state.Raw}}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
		})
	}
}

// A success response contradicting the requested settings must not record them.
func TestHookWriteRejectsContradictedSettingsKeys(t *testing.T) {
	contradicted := strings.Replace(observerView, `"settings_keys":["threshold"]`, `"settings_keys":["other"]`, 1)
	t.Run("create", func(t *testing.T) {
		ctx := context.Background()
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			switch req.Method + " " + req.URL.Path {
			case "GET " + adminPrefix + "/hooks":
				return round4Response(http.StatusOK, hookGeneration7, `{"items":[],"next_cursor":null}`), nil
			case "POST " + adminPrefix + "/hooks":
				return round4Response(http.StatusCreated, hookGeneration8, contradicted), nil
			}
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			return round4Response(http.StatusBadRequest, "", `{}`), nil
		})
		var r hookResource
		r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
		planned := observerState(t, &r)
		response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
		initializePrivate(&response.Private)
		r.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
		assertDiagnostic(t, response.Diagnostics, "Hook settings not confirmed")
		var saved hookModel
		if diags := response.State.Get(ctx, &saved); diags.HasError() || saved.Name.ValueString() != "observer" || !saved.Settings.IsNull() {
			t.Fatalf("create must keep identity and clear contradicted settings: %v", diags)
		}
		if raw, _ := response.Private.GetKey(ctx, hookETagState); string(raw) != string(encodeETag(hookGeneration8)) {
			t.Fatalf("hook ETag = %s, want acknowledged generation", raw)
		}
		if raw, _ := response.Private.GetKey(ctx, hookSettingsETagState); len(raw) != 0 {
			t.Fatalf("settings provenance = %s, want none", raw)
		}
	})
	t.Run("update", func(t *testing.T) {
		ctx := context.Background()
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			switch req.Method + " " + req.URL.Path {
			case "GET " + adminPrefix + "/hooks/observer":
				return round4Response(http.StatusOK, hookGeneration7, observerView), nil
			case "PUT " + adminPrefix + "/hooks/observer":
				return round4Response(http.StatusOK, hookGeneration8, contradicted), nil
			}
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			return round4Response(http.StatusBadRequest, "", `{}`), nil
		})
		var r hookResource
		r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
		var schema resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &schema)
		prior := nullHookModel("observer")
		prior.Kind = types.StringValue("gate")
		prior.Module = types.StringValue("observer")
		prior.Prompt = types.StringValue("ro")
		prior.User = types.StringValue("no")
		prior.Priority = types.Int64Value(9)
		prior.Settings = types.StringValue(`{"threshold":1}`)
		planned := prior
		planned.Settings = types.StringValue(`{"threshold":2}`)
		state := tfsdk.State{Schema: schema.Schema}
		plan := tfsdk.Plan{Schema: schema.Schema}
		config := tfsdk.State{Schema: schema.Schema}
		if diags := state.Set(ctx, &prior); diags.HasError() {
			t.Fatal(diags)
		}
		if diags := plan.Set(ctx, &planned); diags.HasError() {
			t.Fatal(diags)
		}
		if diags := config.Set(ctx, &planned); diags.HasError() {
			t.Fatal(diags)
		}
		response := resource.UpdateResponse{State: state}
		initializePrivate(&response.Private)
		for _, key := range []string{hookETagState, hookSettingsETagState} {
			if diags := response.Private.SetKey(ctx, key, encodeETag(hookGeneration7)); diags.HasError() {
				t.Fatal(diags)
			}
		}
		r.Update(ctx, resource.UpdateRequest{Config: tfsdk.Config{Schema: schema.Schema, Raw: config.Raw}, Plan: plan, State: state, Private: response.Private}, &response)
		assertDiagnostic(t, response.Diagnostics, "Hook settings not confirmed")
		var saved hookModel
		if diags := response.State.Get(ctx, &saved); diags.HasError() || !saved.Settings.IsNull() {
			t.Fatalf("update must clear contradicted settings: %v", diags)
		}
		if raw, _ := response.Private.GetKey(ctx, hookSettingsETagState); len(raw) != 0 {
			t.Fatalf("settings provenance = %s, want none", raw)
		}
	})
}

// A duplicate on an early page ends the scan without caching a partial snapshot.
func TestHookCreateStopsScanAtDuplicate(t *testing.T) {
	var reads int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		reads++
		return round4Response(http.StatusOK, hookGeneration7, fmt.Sprintf(`{"items":[{"name":"observer"}],"next_cursor":"page-%d"}`, reads)), nil
	})
	var r hookResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	planned := observerState(t, &r)
	response := resource.CreateResponse{State: tfsdk.State{Schema: planned.Schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: planned.Schema, Raw: planned.Raw}}, &response)
	assertDiagnostic(t, response.Diagnostics, "Cannot create hook")
	if reads != 1 || !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "already exists") || r.client.hookNamesETag != "" {
		t.Fatalf("reads = %d, cached ETag = %q: %v", reads, r.client.hookNamesETag, response.Diagnostics)
	}
}

// Every credential-bearing attribute stays redacted from plan and apply output.
func TestCredentialAttributesSensitive(t *testing.T) {
	ctx := context.Background()
	var providerSchema tfprovider.SchemaResponse
	New("test")().Schema(ctx, tfprovider.SchemaRequest{}, &providerSchema)
	for _, name := range []string{"token", "client_key_pem"} {
		if !providerSchema.Schema.Attributes[name].IsSensitive() {
			t.Errorf("provider %s is not sensitive", name)
		}
	}
	for _, tc := range []struct {
		res   resource.Resource
		names []string
	}{
		{&virtualKeyResource{}, []string{"token", "issued_secret"}},
		{&hookResource{}, []string{"settings"}},
		{&configResource{}, []string{"document"}},
	} {
		var schema resource.SchemaResponse
		tc.res.Schema(ctx, resource.SchemaRequest{}, &schema)
		for _, name := range tc.names {
			if attribute, ok := schema.Schema.Attributes[name]; !ok || !attribute.IsSensitive() {
				t.Errorf("%T %s is not sensitive", tc.res, name)
			}
		}
	}
}

// group is documented as changed in place: rebinding must never replace the key.
func TestProtocolVirtualKeyGroupChangesInPlace(t *testing.T) {
	var group atomic.Value
	group.Store("null")
	var generation, posts, patches atomic.Int32
	view := func() string {
		return strings.Replace(round4LiveKey, `"group":null`, `"group":`+group.Load().(string), 1)
	}
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/keys":
			posts.Add(1)
			w.Header().Set("ETag", `"key.0"`)
			w.WriteHeader(http.StatusCreated)
			body := view()
			_, _ = io.WriteString(w, body[:len(body)-1]+`,"token":"signed-once"}`)
		case "PATCH " + adminPrefix + "/keys/vk_1":
			patches.Add(1)
			if got, want := req.Header.Get("If-Match"), `"key.`+strconv.Itoa(int(generation.Load()))+`"`; got != want {
				t.Errorf("PATCH If-Match = %q, want %q", got, want)
			}
			var body map[string]json.RawMessage
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil || len(body) != 1 || body["group"] == nil {
				t.Errorf("PATCH body must change only group: %v", body)
			}
			group.Store(string(body["group"]))
			w.Header().Set("ETag", `"key.`+strconv.Itoa(int(generation.Add(1)))+`"`)
			_, _ = io.WriteString(w, view())
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, protocolKeyType)
	null := protocolValue(t, typ, nil)
	createConfig := protocolObject(t, typ, map[string]any{"name": "key"}, nil)
	created := protocolApply(t, server, protocolKeyType, null, createConfig, protocolPlan(t, server, protocolKeyType, null, createConfig, createConfig, nil))
	original := protocolFields(t, typ, created.NewState)
	state, private := created.NewState, created.Private
	for _, next := range []string{"g", "h"} {
		configured := map[string]any{"name": "key", "group": next}
		config := protocolObject(t, typ, configured, nil)
		plan := protocolPlan(t, server, protocolKeyType, state, protocolObject(t, typ, configured, state), config, private)
		if len(plan.RequiresReplace) != 0 {
			t.Fatalf("changing group to %q requires replacement at %v", next, plan.RequiresReplace)
		}
		applied := protocolApply(t, server, protocolKeyType, state, config, plan)
		fields := protocolFields(t, typ, applied.NewState)
		if !fields["id"].Equal(original["id"]) || !fields["token"].Equal(original["token"]) ||
			!fields["group"].Equal(tftypes.NewValue(tftypes.String, next)) {
			t.Fatalf("group rebind to %q did not keep id and token", next)
		}
		state, private = applied.NewState, applied.Private
	}
	if posts.Load() != 1 || patches.Load() != 2 {
		t.Fatalf("POSTs = %d, PATCHes = %d, want 1 and 2", posts.Load(), patches.Load())
	}
}

func TestRevokedRefreshDiscardsCredentials(t *testing.T) {
	for _, tc := range []struct{ name, body, generation string }{
		{"minimal", `{"id":"vk_1","state":"revoked"}`, ""},
		{"rotated", `{"id":"vk_1","name":"key","enabled":false,"state":"revoked","created_at":10,"allowed_pools":null,"group":null,"expires_at":null,"labels":{},"rotation":{"generation":"2"}}`, "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				return round4Response(http.StatusOK, `"key.2"`, tc.body), nil
			})
			var r virtualKeyResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			model := round4ActiveKey("vk_1")
			model.Token = types.StringValue("signed")
			model.IssuedPublicID = types.StringValue("public")
			model.IssuedSecret = types.StringValue("secret")
			state := round4KeyState(t, model)
			read := resource.ReadResponse{State: state}
			initializePrivate(&read.Private)
			if diags := read.Private.SetKey(ctx, keyTokenGenState, encodeETag("1")); diags.HasError() {
				t.Fatal(diags)
			}
			r.Read(ctx, resource.ReadRequest{State: state, Private: read.Private}, &read)
			assertDiagnostic(t, read.Diagnostics, "")
			if diags := read.State.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			if !model.Token.IsNull() || !model.IssuedPublicID.IsNull() || !model.IssuedSecret.IsNull() {
				t.Error("revoked key retained credentials")
			}
			if model.ID.ValueString() != "vk_1" || model.State.ValueString() != "revoked" || !model.Enabled.Equal(types.BoolValue(false)) {
				t.Error("lost revoked key identity or disposition")
			}
			if raw, diags := read.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != string(encodeETag(tc.generation)) {
				t.Errorf("saved generation = %s, want %s", raw, tc.generation)
			}
			if tc.generation != "" {
				if warnings := read.Diagnostics.Warnings(); len(warnings) != 1 || warnings[0].Summary() != "Virtual key rotated outside Terraform" {
					t.Errorf("missing rotation warning: %v", warnings)
				}
			}
		})
	}
}

func TestUnknownHookTransportPreservesModule(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"name":"observer","kind":"gate","transport":{"kind":"future","target":"observer"},"prompt":"no","user":"no","priority":0,"on_error":"nothing","on_empty":null,"timeout_ms":1,"default":false,"global":false,"phase":[],"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[]}`)
	}))
	defer server.Close()
	ctx := context.Background()
	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	state := observerState(t, &r)
	read := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &read)
	assertDiagnostic(t, read.Diagnostics, "Incomplete hook response")
	if !read.State.Raw.Equal(state.Raw) {
		t.Fatal("unknown transport changed hook state")
	}
}
