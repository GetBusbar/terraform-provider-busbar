package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func keySchema(t *testing.T) resource.SchemaResponse {
	t.Helper()
	var response resource.SchemaResponse
	(&virtualKeyResource{}).Schema(context.Background(), resource.SchemaRequest{}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	return response
}

func assertJSONBody(t *testing.T, r *http.Request, want string) {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return
	}
	var got, expected any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Errorf("request body is not JSON: %v", err)
		return
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("request body = %s, want %s", raw, want)
	}
}

func TestKeyCreateSendsMintSpecAndCapturesIssuedCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != adminPrefix+"/keys" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		assertJSONBody(t, r, `{"name":"key","allowed_pools":["*"],"group":"eng","labels":{"team":"a"},"expires_in":"7d","issue":["sigv4"]}`)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"vk_1","name":"key","allowed_pools":["*"],"group":"eng","labels":{"team":"a"},"state":"active","enabled":true,"created_at":10,"expires_at":99,"token":"signed","issued":[{"kind":"sigv4","public_id":"AKIA1","secret":"private"}]}`)
	}))
	defer server.Close()
	ctx := context.Background()
	schemaResp := keySchema(t)
	m := unknownKeyPlan()
	m.AllowedPools = stringList([]string{"*"})
	m.Group = types.StringValue("eng")
	m.Labels = types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue("a")})
	m.ExpiresIn = types.StringValue("7d")
	m.Issue = types.StringValue("sigv4")
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	if diagnostics := plan.Set(ctx, &m); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	response := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	var state virtualKeyModel
	if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if state.ID.ValueString() != "vk_1" || state.Token.ValueString() != "signed" || state.IssuedPublicID.ValueString() != "AKIA1" || state.IssuedSecret.ValueString() != "private" {
		t.Fatalf("minted credentials lost: %+v", state)
	}
	if state.Group.ValueString() != "eng" || state.ExpiresAt.ValueInt64() != 99 || state.State.ValueString() != "active" || !state.Enabled.ValueBool() {
		t.Fatalf("key metadata lost: %+v", state)
	}
}

func TestKeyUpdatePatchesGroupBindingAndEnabled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != adminPrefix+"/keys/vk_1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		assertJSONBody(t, r, `{"group":null,"enabled":false}`)
		_, _ = io.WriteString(w, `{"id":"vk_1","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"disabled","enabled":false,"created_at":10,"expires_at":99}`)
	}))
	defer server.Close()
	ctx := context.Background()
	schemaResp := keySchema(t)

	prior := nullKeyModel("vk_1")
	prior.Group = types.StringValue("eng")
	prior.Enabled = types.BoolValue(true)
	prior.State = types.StringValue("active")
	prior.CreatedAt = types.Int64Value(10)
	prior.ExpiresAt = types.Int64Value(99)
	prior.Token = types.StringValue("signed")
	state := tfsdk.State{Schema: schemaResp.Schema}
	if diagnostics := state.Set(ctx, &prior); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	planned := prior
	planned.Group = types.StringNull()
	planned.Enabled = types.BoolValue(false)
	planned.State = types.StringUnknown()
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	if diagnostics := plan.Set(ctx, &planned); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}

	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	response := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	var updated virtualKeyModel
	if diagnostics := response.State.Get(ctx, &updated); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if !updated.Group.IsNull() || updated.Enabled.ValueBool() || updated.State.ValueString() != "disabled" || updated.Token.ValueString() != "signed" {
		t.Fatalf("update not applied: %+v", updated)
	}
}

func TestKeyStateUpgradeFromV0(t *testing.T) {
	ctx := context.Background()
	upgrader, ok := (&virtualKeyResource{}).UpgradeState(ctx)[0]
	if !ok {
		t.Fatal("no upgrader for schema version 0")
	}
	priorState := tfsdk.State{Schema: *upgrader.PriorSchema}
	prior := virtualKeyModelV0{
		ID:                 types.StringValue("vk_1"),
		Name:               types.StringValue("key"),
		AllowedPools:       types.ListNull(types.StringType),
		MaxBudgetCents:     types.Int64Null(),
		BudgetPeriod:       types.StringValue("total"),
		RPMLimit:           types.Int64Null(),
		TPMLimit:           types.Int64Null(),
		IssueAWSCredential: types.BoolValue(true),
		Enabled:            types.BoolValue(true),
		CreatedAt:          types.Int64Value(10),
		Secret:             types.StringValue("signed"),
		AWSAccessKeyID:     types.StringValue("AKIA1"),
		AWSSecretAccessKey: types.StringValue("private"),
	}
	if diagnostics := priorState.Set(ctx, &prior); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response := resource.UpgradeStateResponse{State: tfsdk.State{Schema: keySchema(t).Schema}}
	upgrader.StateUpgrader(ctx, resource.UpgradeStateRequest{State: &priorState}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	var upgraded virtualKeyModel
	if diagnostics := response.State.Get(ctx, &upgraded); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if upgraded.ID.ValueString() != "vk_1" || upgraded.Token.ValueString() != "signed" {
		t.Fatalf("key identity or token lost: %+v", upgraded)
	}
	if upgraded.Issue.ValueString() != sigv4IssuedKind || upgraded.IssuedPublicID.ValueString() != "AKIA1" || upgraded.IssuedSecret.ValueString() != "private" {
		t.Fatalf("AWS credential pair not carried as the sigv4 issued credential: %+v", upgraded)
	}
}

func TestKeyCreateDisabledRevokesKeyWhenDisablePatchFails(t *testing.T) {
	for name, tc := range map[string]struct {
		patchStatus     int
		patchBody       string
		deleteStatus    int
		wantStateAbsent bool
	}{
		"patch rejected and delete succeeds": {
			patchStatus:     http.StatusInternalServerError,
			patchBody:       `{"error":{"code":"internal_error","message":"boom"}}`,
			deleteStatus:    http.StatusNoContent,
			wantStateAbsent: true,
		},
		"patch leaves key enabled and delete succeeds": {
			patchStatus:     http.StatusOK,
			patchBody:       `{"id":"vk_disabled","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":99}`,
			deleteStatus:    http.StatusNoContent,
			wantStateAbsent: true,
		},
		"patch rejected and delete fails retains state for cleanup": {
			patchStatus:     http.StatusInternalServerError,
			patchBody:       `{"error":{"code":"internal_error","message":"boom"}}`,
			deleteStatus:    http.StatusInternalServerError,
			wantStateAbsent: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var methods []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				methods = append(methods, r.Method+" "+r.URL.Path)
				switch r.Method {
				case http.MethodPost:
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"id":"vk_disabled","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":99,"token":"signed"}`)
				case http.MethodPatch:
					assertJSONBody(t, r, `{"enabled":false}`)
					w.WriteHeader(tc.patchStatus)
					_, _ = io.WriteString(w, tc.patchBody)
				case http.MethodDelete:
					w.WriteHeader(tc.deleteStatus)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			schemaResp := keySchema(t)
			m := unknownKeyPlan()
			m.Enabled = types.BoolValue(false)
			plan := tfsdk.Plan{Schema: schemaResp.Schema}
			if diagnostics := plan.Set(ctx, &m); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}

			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			response := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			if !response.Diagnostics.HasError() {
				t.Fatal("expected create error when post-mint disable fails")
			}
			wantMethods := []string{
				http.MethodPost + " " + adminPrefix + "/keys",
				http.MethodPatch + " " + adminPrefix + "/keys/vk_disabled",
				http.MethodDelete + " " + adminPrefix + "/keys/vk_disabled",
			}
			if !reflect.DeepEqual(methods, wantMethods) {
				t.Fatalf("requests = %v, want %v", methods, wantMethods)
			}
			if tc.wantStateAbsent {
				if !response.State.Raw.IsNull() {
					t.Fatal("revoked key must be removed from state")
				}
			} else {
				var state virtualKeyModel
				if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
					t.Fatal(diagnostics)
				}
				if state.ID.ValueString() != "vk_disabled" {
					t.Fatalf("state ID = %q, want vk_disabled for cleanup when revoke fails", state.ID.ValueString())
				}
			}
		})
	}
}
