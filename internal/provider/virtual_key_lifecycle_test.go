package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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

func TestKeyReadValidatesRequiredMetadata(t *testing.T) {
	const complete = `{"id":"vk_1","name":"key","enabled":false,"state":"disabled","created_at":0,"allowed_pools":null,"group":null,"expires_at":null,"labels":{}}`
	for _, tc := range []struct {
		name, body string
		incomplete bool
	}{
		{"truncated projection", `{"id":"vk_1","enabled":true}`, true},
		{"missing nullable field", strings.Replace(complete, `"group":null,`, "", 1), true},
		{"null required timestamp", strings.Replace(complete, `"created_at":0`, `"created_at":null`, 1), true},
		{"null required labels", strings.Replace(complete, `"labels":{}`, `"labels":null`, 1), true},
		{"explicit null and zero values", complete, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			ctx := context.Background()
			prior := tfsdk.State{Schema: keySchema(t).Schema}
			model := nullKeyModel("vk_1")
			model.CreatedAt = types.Int64Value(10)
			model.Group = types.StringValue("eng")
			model.AllowedPools = stringList([]string{"*"})
			model.ExpiresAt = types.Int64Value(99)
			if diags := prior.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			response := resource.ReadResponse{State: prior}
			r.Read(ctx, resource.ReadRequest{State: prior}, &response)
			if tc.incomplete {
				assertDiagnostic(t, response.Diagnostics, "Failed to read virtual key")
				if !response.State.Raw.Equal(prior.Raw) {
					t.Fatal("incomplete metadata changed prior state")
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "")
			if diags := response.State.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			if !model.AllowedPools.Equal(stringList(nil)) || !model.Group.IsNull() || !model.ExpiresAt.IsNull() ||
				!model.Enabled.Equal(types.BoolValue(false)) || !model.CreatedAt.Equal(types.Int64Value(0)) {
				t.Fatal("read did not project valid null and zero values")
			}
		})
	}
}

func TestKeyPreservesExplicitEmptyAllowedPools(t *testing.T) {
	const live = `{"id":"vk_1","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"expires_at":null,"labels":{}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/keys":
			assertJSONBody(t, req, `{"name":"key","allowed_pools":[]}`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, strings.TrimSuffix(live, "}")+`,"token":"signed"}`)
		case "GET " + adminPrefix + "/keys/vk_1":
			_, _ = io.WriteString(w, live)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	plan := tfsdk.Plan{Schema: keySchema(t).Schema}
	model := unknownKeyPlan()
	model.AllowedPools = stringList(nil)
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	assertEmptyPools := func(operation string, state tfsdk.State) {
		t.Helper()
		var got virtualKeyModel
		if diags := state.Get(ctx, &got); diags.HasError() {
			t.Fatal(diags)
		}
		if !got.AllowedPools.Equal(stringList(nil)) {
			t.Errorf("%s allowed_pools = %s, want a known empty list", operation, got.AllowedPools)
		}
	}
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())

	created := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	assertDiagnostic(t, created.Diagnostics, "")
	assertEmptyPools("create", created.State)

	read := resource.ReadResponse{State: created.State}
	r.Read(ctx, resource.ReadRequest{State: created.State}, &read)
	assertDiagnostic(t, read.Diagnostics, "")
	assertEmptyPools("read", read.State)
}

func TestKeyCreateProjectionErrorPreservesKnownState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.Path != adminPrefix+"/keys" {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"vk_created","name":"key","allowed_pools":null,"group":null,"labels":{},"state":"active","enabled":true,"created_at":9223372036854775808,"expires_at":null,"token":"signed"}`)
	}))
	defer server.Close()
	ctx := context.Background()
	plan := tfsdk.Plan{Schema: keySchema(t).Schema}
	model := unknownKeyPlan()
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	assertDiagnostic(t, response.Diagnostics, "Invalid virtual key response")
	if diags := response.State.Get(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	if !response.State.Raw.IsFullyKnown() || model.ID.ValueString() != "vk_created" || !model.CreatedAt.IsNull() {
		t.Fatal("projection error did not preserve fully known state with the minted key ID")
	}
}

func TestKeyMintInputValidation(t *testing.T) {
	ctx := context.Background()
	var r virtualKeyResource
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		return round4Response(http.StatusBadRequest, "", `{}`), nil
	})
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})

	unknown := nullKeyModel("")
	unknown.ID = types.StringNull()
	unknown.Name, unknown.ExpiresIn = types.StringUnknown(), types.StringUnknown()
	state := round4KeyState(t, unknown)
	config := tfsdk.Config{Schema: state.Schema, Raw: state.Raw}
	var deferred resource.ValidateConfigResponse
	r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: config}, &deferred)
	assertDiagnostic(t, deferred.Diagnostics, "")

	for _, tc := range []struct {
		name, keyName, expiresIn, wantError string
	}{
		{"overlong name", strings.Repeat("a", 257), "7d", "Invalid name"},
		{"malformed duration", "key", "invalid", "Invalid expires_in"},
		{"missing unit", "key", "30", "Invalid expires_in"},
		{"unsupported unit", "key", "30ms", "Invalid expires_in"},
		{"overflowing number", "key", "18446744073709551616s", "Invalid expires_in"},
		{"overflowing days", "key", "213503982334602d", "Invalid expires_in"},
		{"overflowing hours", "key", "5124095576030432h", "Invalid expires_in"},
		{"overflowing minutes", "key", "307445734561825861m", "Invalid expires_in"},
		{"overflowing absolute expiry", "key", "9223372036854775807s", "Invalid expires_in"},
		{"zero duration", "key", "0s", "Invalid expires_in"},
		{"exceeds gateway max days", "key", "3651d", "Invalid expires_in"},
		{"max gateway duration", "key", "3650d", ""},
		{"multibyte over byte limit", strings.Repeat("é", 129), "7d", "Invalid name"},
		{"byte limit", strings.Repeat("é", 128), "7d", ""},
		{"hours", "key", "24h", ""},
		{"minutes", "key", "30m", ""},
		{"seconds", "key", "3600s", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := unknownKeyPlan()
			model.Name, model.ExpiresIn = types.StringValue(tc.keyName), types.StringValue(tc.expiresIn)
			plan := tfsdk.Plan{Schema: state.Schema}
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var validated resource.ValidateConfigResponse
			r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: plan.Schema, Raw: plan.Raw}}, &validated)
			assertDiagnostic(t, validated.Diagnostics, tc.wantError)
			// A value unknown during validation can resolve before replacement planning.
			planned := resource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: round4KeyState(t, round4ActiveKey("vk_1")), Plan: plan}, &planned)
			assertDiagnostic(t, planned.Diagnostics, tc.wantError)
			if tc.wantError != "" {
				created := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
				r.Create(ctx, resource.CreateRequest{Config: config, Plan: plan}, &created)
				assertDiagnostic(t, created.Diagnostics, tc.wantError)
			}
		})
	}
}

func TestKeyCreateSendsMintSpecAndCapturesIssuedCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != adminPrefix+"/keys" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Idempotency-Key") == "" {
			t.Error("mint lacks an action identity")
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
	for _, tc := range []struct {
		name           string
		priorGroup     types.String
		priorGroupJSON string
		planGroup      types.String
		wantGroupJSON  string
		wantPatchBody  string
		priorEnabled   bool
		planEnabled    bool
		wantState      string
	}{
		{
			name:           "clear_group_and_disable",
			priorGroup:     types.StringValue("eng"),
			priorGroupJSON: `"eng"`,
			planGroup:      types.StringNull(),
			wantGroupJSON:  `null`,
			wantPatchBody:  `{"group":null,"enabled":false}`,
			priorEnabled:   true,
			planEnabled:    false,
			wantState:      "disabled",
		},
		{
			name:           "assign_group_from_null",
			priorGroup:     types.StringNull(),
			priorGroupJSON: `null`,
			planGroup:      types.StringValue("eng"),
			wantGroupJSON:  `"eng"`,
			wantPatchBody:  `{"group":"eng"}`,
			priorEnabled:   true,
			planEnabled:    true,
			wantState:      "active",
		},
		{
			name:           "reassign_group",
			priorGroup:     types.StringValue("eng"),
			priorGroupJSON: `"eng"`,
			planGroup:      types.StringValue("sales"),
			wantGroupJSON:  `"sales"`,
			wantPatchBody:  `{"group":"sales"}`,
			priorEnabled:   true,
			planEnabled:    true,
			wantState:      "active",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Header().Set("ETag", `"key.1"`)
					_, _ = fmt.Fprintf(w, `{"id":"vk_1","name":"key","allowed_pools":null,"group":%s,"labels":{},"state":"active","enabled":%t,"created_at":10,"expires_at":99}`, tc.priorGroupJSON, tc.priorEnabled)
					return
				}
				if r.Header.Get("If-Match") != `"key.1"` {
					t.Error("patch lacks the baseline ETag")
				}
				if r.Method != http.MethodPatch || r.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				assertJSONBody(t, r, tc.wantPatchBody)
				_, _ = fmt.Fprintf(w, `{"id":"vk_1","name":"key","allowed_pools":[],"group":%s,"labels":{},"state":%q,"enabled":%t,"created_at":10,"expires_at":99}`, tc.wantGroupJSON, tc.wantState, tc.planEnabled)
			}))
			defer server.Close()
			ctx := context.Background()
			schemaResp := keySchema(t)

			prior := nullKeyModel("vk_1")
			prior.Group = tc.priorGroup
			prior.Enabled = types.BoolValue(tc.priorEnabled)
			prior.State = types.StringValue("active")
			prior.CreatedAt = types.Int64Value(10)
			prior.ExpiresAt = types.Int64Value(99)
			prior.Token = types.StringValue("signed")
			state := tfsdk.State{Schema: schemaResp.Schema}
			if diagnostics := state.Set(ctx, &prior); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			planned := prior
			planned.Group = tc.planGroup
			planned.Enabled = types.BoolValue(tc.planEnabled)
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
			if !updated.Group.Equal(tc.planGroup) || updated.Enabled.ValueBool() != tc.planEnabled || updated.State.ValueString() != tc.wantState || updated.Token.ValueString() != "signed" {
				t.Fatalf("update not applied: %+v", updated)
			}
		})
	}
}

func TestKeyUpdateRejectsChangedLegacyBaseline(t *testing.T) {
	ctx := context.Background()
	var gets, patches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != adminPrefix+"/keys/vk_1" {
			t.Errorf("unexpected path %s", req.URL.Path)
		}
		switch req.Method {
		case http.MethodGet:
			gets.Add(1)
			w.Header().Set("ETag", `"key.2"`)
			_, _ = io.WriteString(w, `{"id":"vk_1","name":"key","allowed_pools":null,"group":"other-team","labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":99}`)
		case http.MethodPatch:
			patches.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			t.Errorf("unexpected method %s", req.Method)
		}
	}))
	defer server.Close()
	schema := keySchema(t).Schema
	prior := nullKeyModel("vk_1")
	prior.Group = types.StringValue("eng")
	prior.Enabled = types.BoolValue(true)
	prior.State = types.StringValue("active")
	prior.CreatedAt = types.Int64Value(10)
	prior.ExpiresAt = types.Int64Value(99)
	state := tfsdk.State{Schema: schema}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	planned := prior
	planned.Enabled = types.BoolValue(false)
	plan := tfsdk.Plan{Schema: schema}
	if diags := plan.Set(ctx, &planned); diags.HasError() {
		t.Fatal(diags)
	}
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	response := resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{State: state, Plan: plan}, &response)
	assertDiagnostic(t, response.Diagnostics, "Virtual key changed since planning")
	if gets.Load() != 1 || patches.Load() != 0 {
		t.Fatalf("GETs = %d, PATCHes = %d", gets.Load(), patches.Load())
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
	if !upgraded.Enabled.ValueBool() || upgraded.CreatedAt.ValueInt64() != 10 {
		t.Fatalf("enabled or created_at lost on v0 upgrade: %+v", upgraded)
	}

	// Non-empty allowed_pools, enabled, and created_at must also carry over verbatim without re-minting.
	poolsList, listDiags := types.ListValueFrom(ctx, types.StringType, []string{"p1"})
	if listDiags.HasError() {
		t.Fatal(listDiags)
	}
	priorWithPools := prior
	priorWithPools.AllowedPools = poolsList
	priorState2 := tfsdk.State{Schema: *upgrader.PriorSchema}
	if diagnostics := priorState2.Set(ctx, &priorWithPools); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response2 := resource.UpgradeStateResponse{State: tfsdk.State{Schema: keySchema(t).Schema}}
	upgrader.StateUpgrader(ctx, resource.UpgradeStateRequest{State: &priorState2}, &response2)
	if response2.Diagnostics.HasError() {
		t.Fatal(response2.Diagnostics)
	}
	var upgraded2 virtualKeyModel
	if diagnostics := response2.State.Get(ctx, &upgraded2); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	var gotPools []string
	if diagnostics := upgraded2.AllowedPools.ElementsAs(ctx, &gotPools, false); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if !slices.Equal(gotPools, []string{"p1"}) || !upgraded2.Enabled.ValueBool() || upgraded2.CreatedAt.ValueInt64() != 10 {
		t.Fatalf("explicit pools/enabled/created_at not preserved on v0 upgrade: pools=%v enabled=%v created_at=%v", gotPools, upgraded2.Enabled, upgraded2.CreatedAt)
	}

	for _, tc := range []struct {
		name  string
		issue types.Bool
	}{
		{"issue_aws_credential_false", types.BoolValue(false)},
		{"issue_aws_credential_null", types.BoolNull()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priorNoAWS := prior
			priorNoAWS.IssueAWSCredential = tc.issue
			priorNoAWS.AWSAccessKeyID = types.StringNull()
			priorNoAWS.AWSSecretAccessKey = types.StringNull()
			priorNoAWSState := tfsdk.State{Schema: *upgrader.PriorSchema}
			if diagnostics := priorNoAWSState.Set(ctx, &priorNoAWS); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			resp := resource.UpgradeStateResponse{State: tfsdk.State{Schema: keySchema(t).Schema}}
			upgrader.StateUpgrader(ctx, resource.UpgradeStateRequest{State: &priorNoAWSState}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			var upgradedNoAWS virtualKeyModel
			if diagnostics := resp.State.Get(ctx, &upgradedNoAWS); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			if !upgradedNoAWS.Issue.IsNull() || !upgradedNoAWS.IssuedPublicID.IsNull() || !upgradedNoAWS.IssuedSecret.IsNull() {
				t.Fatalf("expected Issue, IssuedPublicID, and IssuedSecret to be null when %s, got: issue=%v id=%v secret=%v",
					tc.name, upgradedNoAWS.Issue, upgradedNoAWS.IssuedPublicID, upgradedNoAWS.IssuedSecret)
			}
		})
	}
}

const disabledKeyView = `{"id":"vk_disabled","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"disabled","enabled":false,"created_at":10,"expires_at":99}`

func TestKeyCreateDisabled(t *testing.T) {
	for name, tc := range map[string]struct {
		incompleteMint   bool
		versionReadback  string
		patchStatus      int
		patchBody        string
		truncated        bool
		dropped          bool
		wantReadback     bool
		staleDeleteState string
		deleteStatus     int
		wantStateAbsent  bool
		wantSuccess      bool
	}{
		"disable succeeds and retains minted credentials": {
			patchStatus: http.StatusOK,
			patchBody:   disabledKeyView,
			wantSuccess: true,
		},
		"committed disable with truncated body": {
			patchStatus:  http.StatusOK,
			patchBody:    `{"id":`,
			truncated:    true,
			wantReadback: true,
			wantSuccess:  true,
		},
		"committed disable with truncated conflict receipt": {
			patchStatus:  http.StatusConflict,
			patchBody:    `{"error":`,
			truncated:    true,
			wantReadback: true,
			wantSuccess:  true,
		},
		"committed disable with partial conflict receipt": {
			patchStatus:  http.StatusConflict,
			patchBody:    `{"error":{"code":"mutation_applied","message":"readback failed"}}`,
			wantReadback: true,
			wantSuccess:  true,
		},
		"committed disable with empty conflict body": {
			patchStatus:  http.StatusConflict,
			wantReadback: true,
			wantSuccess:  true,
		},
		"committed disable with malformed conflict body": {
			patchStatus:  http.StatusConflict,
			patchBody:    `{"error":`,
			wantReadback: true,
			wantSuccess:  true,
		},
		"structured conflict rejects disable": {
			patchStatus:     http.StatusConflict,
			patchBody:       `{"error":{"code":"already_exists"}}`,
			deleteStatus:    http.StatusNoContent,
			wantStateAbsent: true,
		},
		"stale DELETE retries for enabled key": {
			patchStatus:      http.StatusConflict,
			patchBody:        `{"error":{"code":"version_conflict"}}`,
			deleteStatus:     http.StatusNoContent,
			staleDeleteState: `"state":"active","enabled":true`,
			wantStateAbsent:  true,
		},
		"stale DELETE retries for disabled key": {
			patchStatus:      http.StatusConflict,
			patchBody:        `{"error":{"code":"version_conflict"}}`,
			deleteStatus:     http.StatusNoContent,
			staleDeleteState: `"state":"active","enabled":false`,
			wantStateAbsent:  true,
		},
		"stale DELETE retries for soft-revoked key": {
			patchStatus:      http.StatusConflict,
			patchBody:        `{"error":{"code":"version_conflict"}}`,
			deleteStatus:     http.StatusNoContent,
			staleDeleteState: `"state":"revoked","enabled":false`,
			wantStateAbsent:  true,
		},
		"committed disable with no response headers": {
			dropped:      true,
			wantReadback: true,
			wantSuccess:  true,
		},
		"patch rejected and delete succeeds": {
			patchStatus:     http.StatusInternalServerError,
			patchBody:       `{"error":{"code":"internal_error","message":"boom"}}`,
			deleteStatus:    http.StatusNoContent,
			wantStateAbsent: true,
		},
		"missing mint ETag and changed baseline retain state without rollback": {
			versionReadback: disabledKeyView,
		},
		"missing mint ETag and rejected patch use verified version for rollback": {
			versionReadback: strings.Replace(disabledKeyView, `"state":"disabled","enabled":false`, `"state":"active","enabled":true`, 1),
			patchStatus:     http.StatusBadRequest,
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
		"incomplete mint and delete succeeds": {
			incompleteMint:  true,
			deleteStatus:    http.StatusNoContent,
			wantStateAbsent: true,
		},
		"incomplete mint and delete fails retains state for cleanup": {
			incompleteMint: true,
			deleteStatus:   http.StatusServiceUnavailable,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var methods []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				methods = append(methods, r.Method+" "+r.URL.Path)
				switch r.Method {
				case http.MethodPost:
					if tc.versionReadback == "" {
						w.Header().Set("ETag", `"key.1"`)
					}
					w.WriteHeader(http.StatusCreated)
					if tc.incompleteMint {
						_, _ = io.WriteString(w, `{"id":"vk_disabled","token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":"private"}]}`)
						return
					}
					_, _ = io.WriteString(w, `{"id":"vk_disabled","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":99,"token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":"private"}]}`)
				case http.MethodPatch:
					assertJSONBody(t, r, `{"enabled":false}`)
					if tc.dropped {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					if tc.truncated {
						w.Header().Set("Content-Length", strconv.Itoa(len(disabledKeyView)))
					} else if tc.patchBody == "" {
						w.Header().Set("Content-Length", "0")
					}
					w.WriteHeader(tc.patchStatus)
					_, _ = io.WriteString(w, tc.patchBody)
				case http.MethodGet:
					if tc.incompleteMint {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					if !tc.wantReadback && tc.staleDeleteState == "" && tc.versionReadback == "" {
						t.Error("unexpected readback")
					}
					w.Header().Set("ETag", `"key.2"`)
					if tc.versionReadback != "" {
						_, _ = io.WriteString(w, tc.versionReadback)
						return
					}
					if tc.staleDeleteState != "" {
						_, _ = io.WriteString(w, strings.Replace(disabledKeyView, `"state":"disabled","enabled":false`, tc.staleDeleteState, 1))
						return
					}
					_, _ = io.WriteString(w, disabledKeyView)
				case http.MethodDelete:
					if got := r.Header.Get("If-Match"); tc.versionReadback != "" && got != `"key.2"` {
						t.Errorf("rollback If-Match = %q, want verified version", got)
					}
					if tc.staleDeleteState != "" {
						switch r.Header.Get("If-Match") {
						case `"key.1"`:
							w.WriteHeader(http.StatusPreconditionFailed)
							return
						case `"key.2"`:
						default:
							t.Errorf("unexpected DELETE If-Match: %q", r.Header.Get("If-Match"))
							w.WriteHeader(http.StatusBadRequest)
							return
						}
					}
					if tc.deleteStatus == 0 {
						t.Error("unexpected revoke")
						w.WriteHeader(http.StatusBadRequest)
					} else {
						w.WriteHeader(tc.deleteStatus)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			schemaResp := keySchema(t)
			m := unknownKeyPlan()
			m.Enabled = types.BoolValue(false)
			m.Issue = types.StringValue("sigv4")
			plan := tfsdk.Plan{Schema: schemaResp.Schema}
			if diagnostics := plan.Set(ctx, &m); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}

			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			response := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			if response.Diagnostics.HasError() == tc.wantSuccess {
				t.Fatalf("unexpected create diagnostics: %v", response.Diagnostics)
			}
			wantMethods := []string{http.MethodPost + " " + adminPrefix + "/keys"}
			if tc.incompleteMint || tc.versionReadback != "" {
				wantMethods = append(wantMethods, http.MethodGet+" "+adminPrefix+"/keys/vk_disabled")
			}
			if tc.incompleteMint {
				assertDiagnostic(t, response.Diagnostics, "Incomplete virtual key create response")
				if !tc.wantStateAbsent {
					assertDiagnostic(t, response.Diagnostics, "Failed to revoke virtual key after disable failure")
				}
			} else if tc.versionReadback != "" && tc.patchStatus == 0 {
				assertDiagnostic(t, response.Diagnostics, "Virtual key changed since planning")
				assertDiagnostic(t, response.Diagnostics, "Failed to revoke virtual key after disable failure")
			} else {
				wantMethods = append(wantMethods, http.MethodPatch+" "+adminPrefix+"/keys/vk_disabled")
			}
			if tc.wantReadback {
				wantMethods = append(wantMethods, http.MethodGet+" "+adminPrefix+"/keys/vk_disabled")
				if raw, diags := response.Private.GetKey(ctx, keyETagState); diags.HasError() || string(raw) != string(encodeETag(`"key.2"`)) {
					t.Fatal("disable readback did not save its ETag")
				}
			}
			if tc.deleteStatus != 0 {
				wantMethods = append(wantMethods, http.MethodDelete+" "+adminPrefix+"/keys/vk_disabled")
			}
			if tc.staleDeleteState != "" {
				assertDiagnostic(t, response.Diagnostics, "Virtual key revoked after disable failure")
				wantMethods = append(wantMethods, http.MethodGet+" "+adminPrefix+"/keys/vk_disabled", http.MethodDelete+" "+adminPrefix+"/keys/vk_disabled")
			}
			if !reflect.DeepEqual(methods, wantMethods) {
				t.Fatalf("requests = %v, want %v", methods, wantMethods)
			}
			if tc.wantStateAbsent {
				if !response.State.Raw.IsNull() {
					t.Fatal("revoked key must be removed from state")
				}
			} else {
				if !response.State.Raw.IsFullyKnown() {
					t.Fatal("create did not finalize the retained state")
				}
				var state virtualKeyModel
				if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
					t.Fatal(diagnostics)
				}
				if tc.wantSuccess && (!state.Enabled.Equal(types.BoolValue(false)) || state.Token.ValueString() != "signed" ||
					state.IssuedPublicID.ValueString() != "public" || state.IssuedSecret.ValueString() != "private") {
					t.Fatal("disabled create lost the disabled flag or minted credentials")
				}
				if state.ID.ValueString() != "vk_disabled" {
					t.Fatalf("state ID = %q, want vk_disabled for cleanup when revoke fails", state.ID.ValueString())
				}
			}
		})
	}
}

func TestKeyMutationAppliedReceipts(t *testing.T) {
	for _, tc := range []struct {
		name, view string
		operation  string
		wantOK     bool
	}{
		{"confirmed patch", `{"id":"vk_1","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"created_at":10,"enabled":false,"state":"disabled"}`, "key.patch", true},
		{"unconfirmed patch", `{"id":"vk_1","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"created_at":10,"enabled":true,"state":"active"}`, "key.patch", false},
		{"wrong key patch", `{"id":"vk_2","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"created_at":10,"enabled":false,"state":"disabled"}`, "key.patch", false},
		{"confirmed delete", `{"id":"vk_1","state":"tombstoned"}`, "key.delete", true},
		{"unconfirmed revoked delete", `{"id":"vk_1","state":"revoked"}`, "key.delete", false},
		{"unconfirmed delete", `{"id":"vk_1","enabled":false,"state":"disabled"}`, "key.delete", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet {
					_, _ = io.WriteString(w, tc.view)
					return
				}
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":{"code":"mutation_applied"},"effect":"applied","resource":"key:vk_1","operation":"`+tc.operation+`"}`)
			}))
			defer server.Close()
			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			ctx := context.Background()
			var ok bool
			if tc.operation == "key.patch" {
				_, ok = r.patch(ctx, "vk_1", `"key.1"`, updateKeyReq{Enabled: new(bool)}, func(string, string) {})
			} else {
				ok = r.deleteKey(ctx, "vk_1", `"key.1"`) == nil
			}
			if ok != tc.wantOK {
				t.Fatalf("mutation reconciled = %t, want %t", ok, tc.wantOK)
			}
		})
	}
}

func TestKeyPatchDiagnosesPreconditionFailed(t *testing.T) {
	ctx := context.Background()
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPatch || req.URL.Path != adminPrefix+"/keys/vk_1" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusPreconditionFailed, Body: http.NoBody}, nil
	})
	var r virtualKeyResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	enabled := false
	var diagnostics diag.Diagnostics
	if _, ok := r.patch(ctx, "vk_1", `"key.1"`, updateKeyReq{Enabled: &enabled}, diagnostics.AddError); ok {
		t.Fatal("patch unexpectedly succeeded")
	}
	assertDiagnostic(t, diagnostics, "Virtual key changed since planning")
	if detail := diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "Refresh and create a new plan") {
		t.Fatal(detail)
	}
}

func TestKeyRollbackAfterApplyCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodDelete || req.URL.Path != adminPrefix+"/keys/vk_minted" {
			t.Errorf("unexpected cleanup request: %s %s", req.Method, req.URL.Path)
		}
		if got := req.Header.Get("If-Match"); got != `"key.1"` {
			t.Errorf("cleanup If-Match = %q, want minted key version", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	if !r.revokeMintedKey(ctx, "vk_minted", `"key.1"`, func(summary, detail string) { t.Error(summary, detail) }) {
		t.Fatal("canceled apply prevented cleanup")
	}
}

func TestKeyMintRecoversAppliedReceipt(t *testing.T) {
	var requests []string
	var action string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests = append(requests, req.Method+" "+req.URL.Path)
		switch req.URL.Path {
		case adminPrefix + "/keys":
			got := req.Header.Get("Idempotency-Key")
			if action == "" {
				action = got
			}
			if got == "" || got != action {
				t.Error("mint replay changed the action identity")
			}
			assertJSONBody(t, req, `{"name":"key"}`)
			w.WriteHeader(http.StatusServiceUnavailable)
		case adminPrefix + "/operations/" + action:
			_, _ = io.WriteString(w, `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":{"id":"vk_recovered"}}`)
		case adminPrefix + "/keys/vk_recovered":
			_, _ = io.WriteString(w, `{"id":"vk_recovered","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"enabled":true,"state":"active","created_at":10}`)
		default:
			t.Errorf("unexpected recovery request: %s", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	plan := tfsdk.Plan{Schema: keySchema(t).Schema}
	model := unknownKeyPlan()
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("a durable receipt without the once-only token must report an error")
	}
	if diags := response.State.Get(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	if model.ID.ValueString() != "vk_recovered" || !model.Token.IsNull() || len(requests) != 4 {
		t.Fatalf("mint recovery lost its key identity or skipped readback: %v", requests)
	}
}

func TestKeyMintRecoveryKeepsTokenGeneration(t *testing.T) {
	const metadata = `,"name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"enabled":true,"state":"active","created_at":10`
	const issued = `,"issued":[{"kind":"sigv4","public_id":"public","secret":"secret"}]`
	const rotated = `,"rotation":{"generation":"2","count":"1"}`
	for _, tc := range []struct {
		name              string
		receipt           bool
		recoveredMetadata string
		readUnavailable   bool
	}{
		{"replay", false, metadata, false},
		{"replay without metadata", false, "", false},
		{"receipt", true, metadata, false},
		{"receipt without metadata", true, "", false},
		{"readback unavailable", false, metadata, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recovered := `{"id":"vk_rot"` + tc.recoveredMetadata + issued + rotated + `}`
			var posts, receipts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodPost && req.URL.Path == adminPrefix+"/keys":
					if posts.Add(1) == 1 {
						w.WriteHeader(http.StatusCreated)
						_, _ = io.WriteString(w, `{"id":"vk_rot"`+metadata+`,"token":"old-token","rotation":{"generation":"1","count":"0"}}`)
						return
					}
					if tc.receipt {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, recovered)
				case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, adminPrefix+"/operations/"):
					receipts.Add(1)
					action := strings.TrimPrefix(req.URL.Path, adminPrefix+"/operations/")
					_, _ = io.WriteString(w, `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":`+recovered+`}`)
				case req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/keys/vk_rot":
					if tc.readUnavailable {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("ETag", `"key.2"`)
					_, _ = io.WriteString(w, `{"id":"vk_rot"`+metadata+rotated+`}`)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			plan := tfsdk.Plan{Schema: keySchema(t).Schema}
			model := unknownKeyPlan()
			model.Issue = types.StringValue("sigv4")
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			if posts.Load() != 2 || (receipts.Load() == 1) != tc.receipt {
				t.Fatalf("got %d mint requests and %d receipt lookups", posts.Load(), receipts.Load())
			}
			if tc.readUnavailable {
				assertDiagnostic(t, response.Diagnostics, "Incomplete virtual key create response")
				raw, diags := response.Private.GetKey(ctx, keyPendingMintState)
				var pending pendingKeyMint
				if diags.HasError() || json.Unmarshal(raw, &pending) != nil {
					t.Fatalf("invalid pending mint state: %v", diags)
				}
				if pending.Token == nil || *pending.Token != "old-token" || pending.TokenGeneration != "1" {
					t.Fatalf("pending token generation = %q, want the generation the token was minted at (1)", pending.TokenGeneration)
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "")
			if warnings := response.Diagnostics.Warnings(); len(warnings) != 1 || warnings[0].Summary() != "Virtual key rotated outside Terraform" {
				t.Errorf("expected one rotation warning, got %v", response.Diagnostics)
			}
			if diags := response.State.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			if !model.Token.IsNull() || model.ID.ValueString() != "vk_rot" ||
				model.IssuedPublicID.ValueString() != "public" || model.IssuedSecret.ValueString() != "secret" {
				t.Errorf("recovery must clear only the rotated token: id=%s token_null=%t public_id=%s", model.ID, model.Token.IsNull(), model.IssuedPublicID)
			}
			if raw, diags := response.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != `"2"` {
				t.Errorf("saved token generation = %s, want 2: %v", raw, diags)
			}
		})
	}
}

func TestKeyMintVerifiesRecoveredKeyBeforeReturningCredentials(t *testing.T) {
	for _, source := range []string{"receipt", "replay"} {
		for name, status := range map[string]int{
			"missing":                     http.StatusNotFound,
			"tombstoned":                  http.StatusOK,
			"live":                        http.StatusOK,
			"revoked":                     http.StatusOK,
			"unavailable then live":       http.StatusServiceUnavailable,
			"live on retry":               http.StatusOK,
			"unavailable then missing":    http.StatusServiceUnavailable,
			"unavailable then revoked":    http.StatusServiceUnavailable,
			"unavailable then tombstoned": http.StatusServiceUnavailable,
		} {
			t.Run(source+"/"+name, func(t *testing.T) {
				const live = `{"id":"vk_gone","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"enabled":true,"state":"active","created_at":10}`
				const historical = `{"id":"vk_gone","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"enabled":true,"state":"active","created_at":9,"token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":"secret"}]}`
				var posts, receipts, reads, deletes atomic.Int32
				var original atomic.Value
				type mintRequest struct{ action, body string }
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					switch {
					case req.Method == http.MethodPost && req.URL.Path == adminPrefix+"/keys":
						body, err := io.ReadAll(req.Body)
						if err != nil {
							t.Error(err)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						request := mintRequest{req.Header.Get("Idempotency-Key"), string(body)}
						post := posts.Add(1)
						if post == 1 {
							if !strings.HasPrefix(request.action, pendingMintPrefix) {
								t.Error("missing mint action")
							}
							original.Store(request)
							conn, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
								return
							}
							_ = conn.Close()
							return
						}
						if request != original.Load().(mintRequest) {
							t.Error("replay changed the mint action or request body")
						}
						if post > 2 {
							t.Error("refresh must never POST /keys")
							w.WriteHeader(http.StatusCreated)
							_, _ = io.WriteString(w, `{"id":"vk_orphan","token":"unexpected"}`)
							return
						}
						if source != "receipt" {
							w.WriteHeader(http.StatusCreated)
							_, _ = io.WriteString(w, historical)
							return
						}
						w.WriteHeader(http.StatusServiceUnavailable)
					case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, adminPrefix+"/operations/"):
						receipts.Add(1)
						if reads.Load() != 0 {
							t.Error("verified pending credentials must not require a receipt")
							w.WriteHeader(http.StatusNotFound)
							return
						}
						action := strings.TrimPrefix(req.URL.Path, adminPrefix+"/operations/")
						_, _ = io.WriteString(w, `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":`+historical+`}`)
					case req.Method == http.MethodDelete && req.URL.Path == adminPrefix+"/keys/vk_gone" && name == "revoked":
						deletes.Add(1)
						if got := req.Header.Get("If-Match"); got != `"key.3"` {
							t.Errorf("DELETE If-Match = %q, want live revoked ETag", got)
							w.WriteHeader(http.StatusPreconditionFailed)
							return
						}
						w.WriteHeader(http.StatusNoContent)
					case req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/keys/vk_gone":
						read := reads.Add(1)
						outcome := name
						if name == "live on retry" {
							if read == 1 {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							outcome = "live"
						}
						if status == http.StatusServiceUnavailable {
							if read <= 2 {
								w.WriteHeader(status)
								return
							}
							outcome = strings.TrimPrefix(name, "unavailable then ")
						}
						switch outcome {
						case "missing":
							w.WriteHeader(http.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":{"code":"not_found","reason":"unknown_resource","message":"key not found"}}`)
						case "live":
							w.Header().Set("ETag", `"key.2"`)
							_, _ = io.WriteString(w, live)
						case "revoked", "tombstoned":
							w.Header().Set("ETag", `"key.3"`)
							_, _ = io.WriteString(w, `{"id":"vk_gone","state":"`+outcome+`"}`)
						}
					default:
						t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
						w.WriteHeader(http.StatusBadRequest)
					}
				}))
				defer server.Close()

				ctx := context.Background()
				plan := tfsdk.Plan{Schema: keySchema(t).Schema}
				model := unknownKeyPlan()
				model.Issue = types.StringValue("sigv4")
				if name == "revoked" && source == "receipt" {
					model.Enabled = types.BoolValue(false)
				}
				if diags := plan.Set(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
				var r virtualKeyResource
				r.client = newAdminClient(server.URL, "token", server.Client())
				response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
				initializePrivate(&response.Private)
				r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
				if name == "live" || name == "live on retry" {
					assertDiagnostic(t, response.Diagnostics, "")
					if diags := response.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_gone" ||
						model.CreatedAt.ValueInt64() != 10 || model.Token.ValueString() != "signed" ||
						model.IssuedPublicID.ValueString() != "public" || model.IssuedSecret.ValueString() != "secret" {
						t.Fatalf("verified recovery must use live metadata and keep the minted credentials: %v", diags)
					}
				} else if name == "revoked" {
					assertDiagnostic(t, response.Diagnostics, "Recovered virtual key is soft-revoked")
					if diags := response.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_gone" ||
						model.State.ValueString() != "revoked" || !model.Enabled.Equal(types.BoolValue(false)) ||
						!model.Token.IsNull() || !model.IssuedPublicID.IsNull() || !model.IssuedSecret.IsNull() {
						t.Fatalf("create did not retain the revoked key without credentials: %v", diags)
					}
					if raw, diags := response.Private.GetKey(ctx, keyETagState); diags.HasError() || string(raw) != string(encodeETag(`"key.3"`)) {
						t.Fatalf("create saved ETag %s, diagnostics %v", raw, diags)
					}
					if deletes.Load() != 0 {
						t.Fatal("create attempted to delete the recovered revoked key")
					}
					var deleted resource.DeleteResponse
					r.Delete(ctx, resource.DeleteRequest{State: response.State, Private: response.Private}, &deleted)
					assertDiagnostic(t, deleted.Diagnostics, "")
					if deletes.Load() != 1 {
						t.Fatalf("destroy sent %d DELETE requests, want 1", deletes.Load())
					}
				} else if status == http.StatusServiceUnavailable {
					if !response.Diagnostics.HasError() {
						t.Fatal("create must fail when live verification is unavailable")
					}
					if diags := response.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_gone" ||
						!model.Token.IsNull() || !model.IssuedPublicID.IsNull() || !model.IssuedSecret.IsNull() {
						t.Fatalf("unverified recovery must retain only identity and omit credentials: %v", diags)
					}
				} else {
					assertDiagnostic(t, response.Diagnostics, "Failed to create virtual key")
					if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "already tombstoned or missing on the gateway") || !response.State.Raw.IsNull() {
						t.Fatalf("expected absent state and a disappearance diagnostic: %v", response.Diagnostics)
					}
				}
				wantReceipts := int32(0)
				if source == "receipt" {
					wantReceipts = 1
				}
				wantReads := int32(1)
				if status == http.StatusServiceUnavailable || name == "live on retry" {
					wantReads = 2
				}
				if posts.Load() != 2 || receipts.Load() != wantReceipts || reads.Load() != wantReads {
					t.Fatalf("unexpected request counts (POSTs %d, receipts %d, reads %d)", posts.Load(), receipts.Load(), reads.Load())
				}
				saved, diags := response.Private.GetKey(ctx, keyPendingMintState)
				if diags.HasError() {
					t.Fatal(diags)
				}
				if status != http.StatusServiceUnavailable {
					if len(saved) != 0 {
						t.Fatal("completed recovery left a pending mint")
					}
					return
				}
				var pending pendingKeyMint
				request := original.Load().(mintRequest)
				if err := json.Unmarshal(saved, &pending); err != nil || pending.ActionID != request.action ||
					pending.KeyID != "vk_gone" || pending.DisableOnRecovery || strings.Contains(string(saved), "request_body") {
					t.Fatal("transient verification failure did not preserve the pending mint identity")
				}
				issued := issuedOfKind(pending.Issued, "sigv4")
				if pending.Token == nil || *pending.Token != "signed" || issued == nil || issued.PublicID != "public" || issued.Secret != "secret" {
					t.Fatal("transient verification failure discarded the replay credentials")
				}
				refreshed := resource.ReadResponse{State: response.State, Private: response.Private}
				r.Read(ctx, resource.ReadRequest{State: response.State, Private: response.Private}, &refreshed)
				assertDiagnostic(t, refreshed.Diagnostics, "")
				if name == "unavailable then live" {
					if diags := refreshed.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_gone" ||
						model.CreatedAt.ValueInt64() != 10 || model.Token.ValueString() != "signed" ||
						model.IssuedPublicID.ValueString() != "public" || model.IssuedSecret.ValueString() != "secret" {
						t.Fatalf("refresh did not restore live metadata and verified credentials: %v", diags)
					}
				} else if name == "unavailable then revoked" {
					if diags := refreshed.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_gone" ||
						model.State.ValueString() != "revoked" || !model.Enabled.Equal(types.BoolValue(false)) || !model.Token.IsNull() {
						t.Fatalf("refresh did not retain the revoked key without a credential: %v", diags)
					}
				} else if !refreshed.State.Raw.IsNull() {
					t.Fatal("refresh retained state for a missing or tombstoned key")
				}
				if saved, diags := refreshed.Private.GetKey(ctx, keyPendingMintState); diags.HasError() || len(saved) != 0 {
					t.Fatal("refresh retained a completed pending mint")
				}
				if posts.Load() != 2 || receipts.Load() != wantReceipts || reads.Load() != wantReads+1 {
					t.Fatal("refresh must verify the known key ID without minting or looking up a receipt")
				}
			})
		}
	}
}

func TestKeyReadDistinguishesNotFoundReasons(t *testing.T) {
	for _, tc := range []struct {
		name        string
		body        string
		wantDetails []string
	}{
		{"governance disabled", `{"error":{"code":"not_found","reason":"governance_off","message":"key not found (governance is not enabled on this server)"}}`, []string{"governance_off", "governance is not enabled", "preserving virtual key state"}},
		{"missing reason", `{"error":{"code":"not_found","message":"proxy 404"}}`, []string{"preserving virtual key state"}},
		{"unknown resource", `{"error":{"code":"not_found","reason":"unknown_resource","message":"key not found"}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests = append(requests, req.Method+" "+req.URL.RequestURI())
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()

			ctx := context.Background()
			model := nullKeyModel("vk_saved")
			model.State = types.StringValue("active")
			model.Enabled = types.BoolValue(true)
			model.Token = types.StringValue("signed")
			model.IssuedPublicID = types.StringValue("public")
			model.IssuedSecret = types.StringValue("secret")
			state := tfsdk.State{Schema: keySchema(t).Schema}
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			response := resource.ReadResponse{State: state}
			initializePrivate(&response.Private)
			etag := encodeETag(`"key.7"`)
			if diags := response.Private.SetKey(ctx, keyETagState, etag); diags.HasError() {
				t.Fatal(diags)
			}
			r.Read(ctx, resource.ReadRequest{State: state, Private: response.Private}, &response)
			want := []string{"GET " + adminPrefix + "/keys/vk_saved"}
			if !reflect.DeepEqual(requests, want) {
				t.Fatalf("requests = %v, want %v", requests, want)
			}
			if len(tc.wantDetails) == 0 {
				assertDiagnostic(t, response.Diagnostics, "")
				if !response.State.Raw.IsNull() {
					t.Fatal("read retained state for a confirmed missing key")
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "Failed to read virtual key")
			for _, detail := range tc.wantDetails {
				if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), detail) {
					t.Fatalf("expected diagnostic detail containing %q: %v", detail, response.Diagnostics)
				}
			}
			if !response.State.Raw.Equal(state.Raw) {
				t.Fatal("read changed the saved state or credentials")
			}
			if raw, diags := response.Private.GetKey(ctx, keyETagState); diags.HasError() || string(raw) != string(etag) {
				t.Fatalf("read changed the saved ETag: %s, %v", raw, diags)
			}
		})
	}
}

func TestKeyMintReconcilesPersistedPendingAction(t *testing.T) {
	for _, tc := range []struct {
		name          string
		receipt       string
		expectedID    string
		wantReadError string
		wantWarning   string
		wantDelete    int32
		receiptStatus int
	}{
		{"applied", `"state":"applied","status":201,"response":{"id":"vk_recovered","token":"signed"}`, "vk_recovered", "", "", 1, http.StatusOK},
		{"applied_missing_credential", `"state":"applied","status":201,"response":{"id":"vk_recovered"}`, "vk_recovered", "", "Recovered virtual key credential unavailable", 1, http.StatusOK},
		{"rejected", `"state":"rejected","status":400`, "", "", "", 0, http.StatusOK},
		{"in_flight", `"state":"in_flight"`, "", "Pending virtual key mint", "", 0, http.StatusOK},
		{"not_found", "", "", "Pending virtual key mint", "", 0, http.StatusNotFound},
		{"gone", "", "", "Pending virtual key mint", "", 0, http.StatusGone},
		{"unavailable", "", "", "Pending virtual key mint", "", 0, http.StatusServiceUnavailable},
		{"forbidden", "", "", "Pending virtual key mint", "", 0, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var posts, lookups, deletes atomic.Int32
			var action atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/keys":
					id := req.Header.Get("Idempotency-Key")
					if posts.Add(1) == 1 {
						action.Store(id)
					}
					if !strings.HasPrefix(id, pendingMintPrefix) || id != action.Load() {
						t.Errorf("POST did not reuse mint identity: %q", id)
					}
					w.WriteHeader(http.StatusServiceUnavailable)
				case "GET " + adminPrefix + "/keys/vk_recovered":
					w.Header().Set("ETag", `"key.1"`)
					_, _ = io.WriteString(w, `{"id":"vk_recovered","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"state":"active","enabled":true,"created_at":10}`)
				case "DELETE " + adminPrefix + "/keys/vk_recovered":
					deletes.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					id, ok := action.Load().(string)
					if !ok || req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/operations/"+id {
						t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if lookups.Add(1) == 1 {
						w.WriteHeader(http.StatusServiceUnavailable)
					} else if tc.receiptStatus != http.StatusOK {
						w.WriteHeader(tc.receiptStatus)
					} else {
						_, _ = io.WriteString(w, `{"idempotency_key":"`+id+`",`+tc.receipt+`}`)
					}
				}
			}))
			defer server.Close()

			schema := keySchema(t).Schema
			plan := tfsdk.Plan{Schema: schema}
			model := unknownKeyPlan()
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			created := resource.CreateResponse{State: tfsdk.State{Schema: schema}}
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
			assertDiagnostic(t, created.Diagnostics, "Failed to create virtual key")
			if created.State.Raw.IsNull() || !created.State.Raw.IsFullyKnown() {
				t.Fatal("failed mint did not return persistable pending state")
			}
			typ := schema.Type().TerraformType(ctx)
			encoded, err := created.State.Raw.MarshalMsgPack(typ)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tftypes.ValueFromMsgPack(encoded, typ)
			if err != nil {
				t.Fatal(err)
			}
			prior := tfsdk.State{Schema: schema, Raw: raw}
			if diags := prior.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != action.Load() {
				t.Fatalf("pending mint identity was lost: %s %v", model.ID, diags)
			}
			nextApply := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			read := resource.ReadResponse{State: prior}
			initializePrivate(&read.Private)
			nextApply.Read(ctx, resource.ReadRequest{State: prior}, &read)
			assertDiagnostic(t, read.Diagnostics, tc.wantReadError)
			if tc.receiptStatus == http.StatusForbidden {
				detail := read.Diagnostics.Errors()[0].Detail()
				if !strings.Contains(detail, "403 forbidden") || !strings.Contains(detail, "get_operations_key") {
					t.Fatalf("missing permission guidance in %q", detail)
				}
			}
			if tc.expectedID != "" {
				var recovered virtualKeyModel
				if diags := read.State.Get(ctx, &recovered); diags.HasError() || !read.State.Raw.IsFullyKnown() || recovered.ID.ValueString() != tc.expectedID || recovered.CreatedAt.ValueInt64() != 10 {
					t.Fatalf("receipt did not restore fully known key state: %v", diags)
				}
				raw, diags := read.Private.GetKey(ctx, keyETagState)
				if diags.HasError() || string(raw) != string(encodeETag(`"key.1"`)) {
					t.Fatalf("receipt recovery did not store the key ETag: %s %v", raw, diags)
				}
				if tc.wantWarning == "" {
					if recovered.Token.ValueString() != "signed" {
						t.Fatal("receipt did not restore the token")
					}
				} else {
					warnings := read.Diagnostics.Warnings()
					if len(warnings) != 1 || warnings[0].Summary() != tc.wantWarning {
						t.Fatalf("expected recovery warning, got %v", read.Diagnostics)
					}
					detail := warnings[0].Detail()
					if !recovered.Token.IsNull() || !strings.Contains(detail, "id=vk_recovered") || !strings.Contains(detail, "terraform apply -replace") {
						t.Fatal("missing credential did not preserve identity and explain how to recover")
					}
				}
			} else if tc.wantReadError != "" {
				if !read.State.Raw.Equal(prior.Raw) {
					t.Fatal("refresh discarded unresolved mint state")
				}
			} else {
				if !read.State.Raw.IsNull() {
					t.Fatal("rejected mint survived refresh")
				}
			}

			// A replacement with refresh disabled must also resolve the saved
			// action before Terraform can complete deletion and call Create. If
			// recovery returned the real ID with a warning, it can be deleted directly.
			deleteState := prior
			wantLookups := int32(3)
			if tc.wantWarning != "" {
				deleteState = read.State
				wantLookups = 2
			}
			if tc.receiptStatus == http.StatusGone {
				if diags := deleteState.SetAttribute(ctx, path.Root("id"), types.StringValue("pending:"+action.Load().(string))); diags.HasError() {
					t.Fatal(diags)
				}
			}
			deleted := resource.DeleteResponse{State: deleteState}
			nextApply.Delete(ctx, resource.DeleteRequest{State: deleteState}, &deleted)
			wantDeleteError := tc.wantReadError
			if tc.expectedID != "" {
				wantDeleteError = ""
			}
			missingReceipt := tc.receiptStatus == http.StatusNotFound || tc.receiptStatus == http.StatusGone
			if missingReceipt {
				wantDeleteError = "Pending virtual key mint receipt not found"
			}
			assertDiagnostic(t, deleted.Diagnostics, wantDeleteError)
			if missingReceipt {
				if !deleted.State.Raw.Equal(deleteState.Raw) {
					t.Fatal("delete discarded unresolved mint state")
				}
				detail := deleted.Diagnostics.Errors()[0].Detail()
				for _, guidance := range []string{action.Load().(string), "GET /api/v1/admin/keys", "terraform import", "terraform state rm"} {
					if !strings.Contains(detail, guidance) {
						t.Fatalf("missing recovery guidance %q in %q", guidance, detail)
					}
				}
			}
			if warnings := deleted.Diagnostics.Warnings(); len(warnings) != 0 {
				t.Fatalf("unexpected delete warnings: %v", warnings)
			}
			if posts.Load() != 2 || deletes.Load() != tc.wantDelete || lookups.Load() != wantLookups {
				t.Fatalf("POSTs = %d, DELETEs = %d, operation lookups = %d", posts.Load(), deletes.Load(), lookups.Load())
			}
		})
	}
}

func TestKeyDeleteReconcilesIncompleteConflict(t *testing.T) {
	for _, tc := range []struct {
		name, length, body, view, wantError string
		noReadback                          bool
	}{
		{name: "truncated conflict body", length: "100", body: `{"error":`},
		{name: "empty conflict body", length: "0"},
		{
			name: "partial mutation receipt with tombstoned readback",
			body: `{"error":{"code":"mutation_applied","message":"readback failed"}}`,
			view: `{"id":"vk_deleted","state":"tombstoned"}`,
		},
		{
			name:      "partial mutation receipt with revoked readback",
			body:      `{"error":{"code":"mutation_applied","message":"readback failed"}}`,
			view:      `{"id":"vk_deleted","state":"revoked"}`,
			wantError: "Failed to delete virtual key",
		},
		{
			name:       "structured conflict rejects delete",
			body:       `{"error":{"code":"conflict"}}`,
			wantError:  "Failed to delete virtual key",
			noReadback: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "vk_deleted"
			const originalETag, revokedETag = `"key.1"`, `"key.2"`
			revoked := tc.name == "partial mutation receipt with revoked readback"
			var methods []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != adminPrefix+"/keys/"+id {
					t.Errorf("unexpected path %s", req.URL.Path)
				}
				methods = append(methods, req.Method)
				switch req.Method {
				case http.MethodDelete:
					if revoked {
						if len(methods) > 1 {
							if got := req.Header.Get("If-Match"); got != revokedETag {
								t.Errorf("retry DELETE If-Match = %q, want %s", got, revokedETag)
								w.WriteHeader(http.StatusPreconditionFailed)
								return
							}
							w.WriteHeader(http.StatusNoContent)
							return
						}
						if got := req.Header.Get("If-Match"); got != originalETag {
							t.Errorf("initial DELETE If-Match = %q, want %s", got, originalETag)
						}
					}
					if tc.length != "" {
						w.Header().Set("Content-Length", tc.length)
					}
					w.WriteHeader(http.StatusConflict)
					_, _ = io.WriteString(w, tc.body)
				case http.MethodGet:
					if revoked {
						w.Header().Set("ETag", revokedETag)
					}
					if tc.view == "" {
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":{"code":"not_found","reason":"unknown_resource","message":"key not found"}}`)
					} else {
						_, _ = io.WriteString(w, tc.view)
					}
				default:
					t.Errorf("unexpected method %s", req.Method)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			model := nullKeyModel(id)
			model.State = types.StringValue("active")
			model.Enabled = types.BoolValue(true)
			state := tfsdk.State{Schema: keySchema(t).Schema}
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			refreshed := resource.ReadResponse{State: state}
			initializePrivate(&refreshed.Private)
			if diags := refreshed.Private.SetKey(ctx, keyETagState, encodeETag(originalETag)); diags.HasError() {
				t.Fatal(diags)
			}
			var response resource.DeleteResponse
			r.Delete(ctx, resource.DeleteRequest{State: state, Private: refreshed.Private}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			want := []string{http.MethodDelete}
			if !tc.noReadback {
				want = append(want, http.MethodGet)
			}
			if revoked {
				r.Read(ctx, resource.ReadRequest{State: state, Private: refreshed.Private}, &refreshed)
				assertDiagnostic(t, refreshed.Diagnostics, "")
				if diags := refreshed.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != id ||
					model.State.ValueString() != "revoked" || !model.Enabled.Equal(types.BoolValue(false)) {
					t.Fatalf("refresh did not retain the revoked key: %v", diags)
				}
				if raw, diags := refreshed.Private.GetKey(ctx, keyETagState); diags.HasError() || string(raw) != string(encodeETag(revokedETag)) {
					t.Fatalf("refresh saved ETag %s, diagnostics %v", raw, diags)
				}

				plan := tfsdk.Plan{Schema: state.Schema, Raw: refreshed.State.Raw}
				apply := resource.ModifyPlanResponse{Plan: plan}
				r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: refreshed.State, Plan: plan}, &apply)
				assertDiagnostic(t, apply.Diagnostics, "")
				if !apply.RequiresReplace.Contains(path.Root("state")) {
					t.Fatal("apply did not require replacement for the revoked key")
				}
				var plannedState types.String
				if diags := apply.Plan.GetAttribute(ctx, path.Root("state"), &plannedState); diags.HasError() || !plannedState.IsUnknown() {
					t.Fatalf("apply did not plan a new key disposition: %v", diags)
				}
				var destroy resource.ModifyPlanResponse
				r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: refreshed.State}, &destroy)
				assertDiagnostic(t, destroy.Diagnostics, "")
				if len(destroy.RequiresReplace) != 0 {
					t.Fatal("destroy unexpectedly required replacement")
				}
				var retry resource.DeleteResponse
				r.Delete(ctx, resource.DeleteRequest{State: refreshed.State, Private: refreshed.Private}, &retry)
				assertDiagnostic(t, retry.Diagnostics, "")
				want = append(want, http.MethodGet, http.MethodDelete)
			}
			if !reflect.DeepEqual(methods, want) {
				t.Fatalf("requests = %v, want %v", methods, want)
			}
		})
	}
}

func TestKeyDeleteRejectsStaleETag(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusPreconditionFailed, ""},
		{http.StatusConflict, `{"error":{"code":"version_conflict"}}`},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			const etag = `"key.1"`
			requests := 0
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodDelete || req.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				if got := req.Header.Get("If-Match"); got != etag {
					t.Errorf("If-Match = %q, want %q", got, etag)
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			var r virtualKeyResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			ctx := context.Background()
			state := tfsdk.State{Schema: keySchema(t).Schema}
			model := nullKeyModel("vk_1")
			if diags := state.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.DeleteResponse{State: state}
			initializePrivate(&response.Private)
			if diags := response.Private.SetKey(ctx, keyETagState, encodeETag(etag)); diags.HasError() {
				t.Fatal(diags)
			}

			r.Delete(ctx, resource.DeleteRequest{State: state, Private: response.Private}, &response)

			assertDiagnostic(t, response.Diagnostics, "Virtual key changed since planning")
			if got := response.Diagnostics.Errors()[0].Detail(); got != "Refresh and create a new plan before deleting this key." {
				t.Errorf("unexpected diagnostic detail: %s", got)
			}
			if !response.State.Raw.Equal(state.Raw) {
				t.Error("failed delete changed prior state")
			}
			if requests != 1 {
				t.Errorf("sent %d requests, want 1", requests)
			}
		})
	}
}

func TestKeyDeletePendingMintKeepsStateOnTransportFailure(t *testing.T) {
	ctx := context.Background()
	model := nullKeyModel(pendingMintPrefix + "transport-failure")
	state := tfsdk.State{Schema: keySchema(t).Schema}
	if diags := state.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/operations/"+model.ID.ValueString() {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		return nil, errors.New("connection lost")
	})
	var r virtualKeyResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	var response resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: state}, &response)
	assertDiagnostic(t, response.Diagnostics, "Pending virtual key mint")
	if len(response.Diagnostics.Warnings()) != 0 {
		t.Fatalf("transport failure was treated as a missing receipt: %v", response.Diagnostics)
	}
}

func TestKeyMintReconcilesIncompleteMetadata(t *testing.T) {
	for _, tc := range []struct {
		name              string
		replay, readFails bool
	}{
		{name: "initial response"},
		{name: "replayed response", replay: true},
		{name: "readback failure", readFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/keys":
					if posts.Add(1) == 1 && tc.replay {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"id":"vk_minted","name":"key","enabled":true,"token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":"private"}]}`)
				case "GET " + adminPrefix + "/keys/vk_minted":
					reads.Add(1)
					if tc.readFails {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("ETag", `"key.2"`)
					_, _ = io.WriteString(w, `{"id":"vk_minted","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"labels":{},"expires_at":99}`)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			model := unknownKeyPlan()
			model.Issue = types.StringValue("sigv4")
			plan := tfsdk.Plan{Schema: keySchema(t).Schema}
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			response := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			initializePrivate(&response.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
			if diags := response.State.Get(ctx, &model); diags.HasError() || !response.State.Raw.IsFullyKnown() {
				t.Fatalf("mint did not preserve fully known state: %v", diags)
			}
			if model.ID.ValueString() != "vk_minted" || model.Token.ValueString() != "signed" ||
				model.IssuedPublicID.ValueString() != "public" || model.IssuedSecret.ValueString() != "private" {
				t.Fatal("mint lost the ID or once-only credentials")
			}
			wantPosts := int32(1)
			if tc.replay {
				wantPosts++
			}
			if posts.Load() != wantPosts || reads.Load() != 1 {
				t.Fatalf("POSTs = %d, readbacks = %d", posts.Load(), reads.Load())
			}
			if tc.readFails {
				assertDiagnostic(t, response.Diagnostics, "Incomplete virtual key create response")
				if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "metadata readback failed") ||
					!model.CreatedAt.IsNull() || !model.State.IsNull() {
					t.Fatal("failed readback did not report the cause and leave missing metadata null")
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "")
			if model.CreatedAt.ValueInt64() != 10 || model.State.ValueString() != "active" || model.ExpiresAt.ValueInt64() != 99 {
				t.Fatal("mint did not apply readback metadata")
			}
			raw, diags := response.Private.GetKey(ctx, keyETagState)
			if diags.HasError() || string(raw) != string(encodeETag(`"key.2"`)) {
				t.Fatalf("mint did not retain readback ETag: %s %v", raw, diags)
			}
		})
	}
}

func TestKeyPendingDisableRecoveryLifecycle(t *testing.T) {
	const active = `{"id":"vk_disabled","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"active","enabled":true,"created_at":10,"expires_at":99}`
	for _, tc := range []struct {
		name      string
		readFails bool
		immediate bool
	}{
		{name: "refresh exposes drift for update"},
		{name: "failed refresh preserves pending state", readFails: true},
		{name: "create recovery disables immediately", immediate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, receipts, reads, patches, deletes atomic.Int32
			var action atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/keys":
					id := req.Header.Get("Idempotency-Key")
					if posts.Add(1) == 1 {
						action.Store(id)
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					if id != action.Load() {
						t.Error("replay changed the action ID")
					}
					w.WriteHeader(http.StatusServiceUnavailable)
				case "GET " + adminPrefix + "/keys/vk_disabled":
					if reads.Add(1) == 1 && tc.readFails {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("ETag", `"key.1"`)
					_, _ = io.WriteString(w, active)
				case "PATCH " + adminPrefix + "/keys/vk_disabled":
					assertJSONBody(t, req, `{"enabled":false}`)
					if got := req.Header.Get("If-Match"); got != `"key.1"` {
						t.Errorf("If-Match = %q", got)
					}
					patches.Add(1)
					w.Header().Set("ETag", `"key.2"`)
					_, _ = io.WriteString(w, disabledKeyView)
				case "DELETE " + adminPrefix + "/keys/vk_disabled":
					deletes.Add(1)
					t.Error("unexpected revoke")
					w.WriteHeader(http.StatusBadRequest)
				default:
					id, _ := action.Load().(string)
					if id == "" || req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/operations/"+id {
						t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if receipts.Add(1) == 1 && !tc.immediate {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					_, _ = io.WriteString(w, `{"idempotency_key":"`+id+`","state":"applied","status":201,"response":{"id":"vk_disabled","token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":"secret"}]}}`)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			plan := tfsdk.Plan{Schema: keySchema(t).Schema}
			model := unknownKeyPlan()
			model.Enabled = types.BoolValue(false)
			model.Issue = types.StringValue("sigv4")
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			var r virtualKeyResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			created := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
			initializePrivate(&created.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
			assertDisabled := func(state tfsdk.State) {
				t.Helper()
				var got virtualKeyModel
				if diags := state.Get(ctx, &got); diags.HasError() || got.ID.ValueString() != "vk_disabled" ||
					!got.Enabled.Equal(types.BoolValue(false)) || got.State.ValueString() != "disabled" || got.Token.ValueString() != "signed" ||
					got.IssuedPublicID.ValueString() != "public" || got.IssuedSecret.ValueString() != "secret" {
					t.Fatalf("expected the recovered key and token in disabled state: %v", diags)
				}
				etag, diags := created.Private.GetKey(ctx, keyETagState)
				if diags.HasError() || string(etag) != string(encodeETag(`"key.2"`)) {
					t.Fatalf("disabled key ETag = %s: %v", etag, diags)
				}
			}
			if posts.Load() != 2 || receipts.Load() != 1 {
				t.Fatalf("create sent %d POSTs and %d receipt lookups", posts.Load(), receipts.Load())
			}
			if tc.immediate {
				assertDiagnostic(t, created.Diagnostics, "")
				assertDisabled(created.State)
				if patches.Load() != 1 || reads.Load() != 1 || deletes.Load() != 0 {
					t.Fatal("create did not verify and disable the recovered key")
				}
				return
			}
			assertDiagnostic(t, created.Diagnostics, "Failed to create virtual key")
			pendingRaw, diags := created.Private.GetKey(ctx, keyPendingMintState)
			var pending pendingKeyMint
			if diags.HasError() || json.Unmarshal(pendingRaw, &pending) != nil ||
				!pending.DisableOnRecovery || pending.ActionID != action.Load() {
				t.Fatalf("create did not save the pending action and disable requirement: %s %v", pendingRaw, diags)
			}
			refresh := func(state tfsdk.State) resource.ReadResponse {
				response := resource.ReadResponse{State: state, Private: created.Private}
				r.Read(ctx, resource.ReadRequest{State: state, Private: created.Private}, &response)
				return response
			}
			read := refresh(created.State)
			if reads.Load() != 1 || receipts.Load() != 2 || patches.Load() != 0 || deletes.Load() != 0 {
				t.Fatalf("refresh sent %d reads, %d total receipt lookups, %d patches, and %d deletes",
					reads.Load(), receipts.Load(), patches.Load(), deletes.Load())
			}
			if tc.readFails {
				assertDiagnostic(t, read.Diagnostics, "")
				warnings := read.Diagnostics.Warnings()
				if len(warnings) != 1 || warnings[0].Summary() != "Virtual key receipt saved; live refresh pending" {
					t.Fatalf("expected receipt-saved warning without error so Terraform commits private state, got %v", read.Diagnostics)
				}
				saved, diags := read.Private.GetKey(ctx, keyPendingMintState)
				var savedPending pendingKeyMint
				if diags.HasError() || json.Unmarshal(saved, &savedPending) != nil ||
					savedPending.KeyID != "vk_disabled" || savedPending.Token == nil || *savedPending.Token != "signed" ||
					!savedPending.DisableOnRecovery || !read.State.Raw.Equal(created.State.Raw) {
					t.Fatalf("failed refresh did not preserve recovered receipt in pending state: %s %v", saved, diags)
				}
				read = refresh(read.State)
				if reads.Load() != 2 || receipts.Load() != 2 || patches.Load() != 0 || deletes.Load() != 0 {
					t.Fatal("retried refresh did not reuse preserved receipt without another receipt lookup")
				}
			}
			assertDiagnostic(t, read.Diagnostics, "")
			warnings := read.Diagnostics.Warnings()
			if len(warnings) != 1 || warnings[0].Summary() != "Recovered virtual key is still enabled" ||
				!strings.Contains(warnings[0].Detail(), "tainted") || !strings.Contains(warnings[0].Detail(), "terraform untaint") ||
				!strings.Contains(warnings[0].Detail(), "terraform apply") || !strings.Contains(warnings[0].Detail(), "terraform destroy") {
				t.Fatalf("missing actionable warning about recovered enabled key: %v", warnings)
			}
			if diags := read.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_disabled" ||
				!model.Enabled.Equal(types.BoolValue(true)) || model.State.ValueString() != "active" ||
				model.Token.ValueString() != "signed" ||
				model.IssuedPublicID.ValueString() != "public" || model.IssuedSecret.ValueString() != "secret" {
				t.Fatalf("refresh did not project the live key and recovered token: %v", diags)
			}
			if etag, diags := read.Private.GetKey(ctx, keyETagState); diags.HasError() || string(etag) != string(encodeETag(`"key.1"`)) {
				t.Fatalf("refreshed key ETag = %s: %v", etag, diags)
			}
			if saved, diags := read.Private.GetKey(ctx, keyPendingMintState); diags.HasError() || len(saved) != 0 {
				t.Fatalf("completed recovery retained the pending action: %s %v", saved, diags)
			}

			model.Enabled = types.BoolValue(false)
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			updated := resource.UpdateResponse{State: read.State, Private: read.Private}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State, Private: read.Private}, &updated)
			assertDiagnostic(t, updated.Diagnostics, "")
			assertDisabled(updated.State)
			if patches.Load() != 1 || deletes.Load() != 0 || posts.Load() != 2 {
				t.Fatal("apply did not disable the existing key in place")
			}
		})
	}
}

func TestKeyMintRetriesCredentialRecoveryOnRefresh(t *testing.T) {
	for _, tc := range []struct {
		name            string
		terminal        int
		forbidden       bool
		disable         bool
		deferredDisable bool
	}{
		{name: "recovers after transient failure"},
		{name: "refresh clears disable intent while credential recovery stays pending", deferredDisable: true},
		{name: "expired receipt clears pending", terminal: http.StatusNotFound},
		{name: "gone receipt clears pending", terminal: http.StatusGone},
		{name: "forbidden receipt preserves pending with permission guidance", forbidden: true},
		{name: "successful disable preserves pending", disable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const active = `{"id":"vk_1","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"expires_at":null,"labels":{}}`
			ctx := context.Background()
			var action string
			var posts, lookups, patches int
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				status, body := http.StatusOK, "{}"
				header := make(http.Header)
				header.Set("ETag", `"key.1"`)
				switch req.Method + " " + req.URL.Path {
				case "POST " + adminPrefix + "/keys":
					posts++
					if posts == 1 {
						action = req.Header.Get("Idempotency-Key")
						status, body = http.StatusCreated, active
					} else {
						if req.Header.Get("Idempotency-Key") != action {
							t.Error("mint replay changed the action ID")
						}
						status = http.StatusServiceUnavailable
					}
				case "GET " + adminPrefix + "/keys/vk_1":
					body = active
					if patches != 0 {
						body = strings.Replace(active, `"enabled":true,"state":"active"`, `"enabled":false,"state":"disabled"`, 1)
						header.Set("ETag", `"key.2"`)
					}
				case "PATCH " + adminPrefix + "/keys/vk_1":
					patches++
					assertJSONBody(t, req, `{"enabled":false}`)
					body = strings.Replace(active, `"enabled":true,"state":"active"`, `"enabled":false,"state":"disabled"`, 1)
					header.Set("ETag", `"key.2"`)
				case "GET " + adminPrefix + "/operations/" + action:
					lookups++
					switch {
					case lookups == 1:
						if tc.forbidden {
							status = http.StatusForbidden
						} else {
							status = http.StatusServiceUnavailable
						}
					case tc.terminal != 0:
						status = tc.terminal
					case lookups == 2:
						if tc.forbidden {
							status = http.StatusForbidden
						} else {
							status = http.StatusServiceUnavailable
						}
					default:
						body = `{"idempotency_key":"` + action + `","state":"applied","status":201,"response":{"id":"vk_1","token":"signed"}}`
					}
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					status = http.StatusBadRequest
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			r := virtualKeyResource{}
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			keySchema := keySchema(t).Schema
			plan := tfsdk.Plan{Schema: keySchema}
			model := unknownKeyPlan()
			if tc.disable {
				model.Enabled = types.BoolValue(false)
			}
			if diags := plan.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			created := resource.CreateResponse{State: tfsdk.State{Schema: keySchema}}
			initializePrivate(&created.Private)
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
			if tc.forbidden {
				assertDiagnostic(t, created.Diagnostics, "Virtual key receipt permission required")
				if !strings.Contains(created.Diagnostics.Errors()[0].Detail(), "get_operations_key") {
					t.Fatalf("expected get_operations_key guidance on create, got %v", created.Diagnostics)
				}
			} else {
				assertDiagnostic(t, created.Diagnostics, "Incomplete virtual key create response")
			}
			if diags := created.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_1" || !model.Token.IsNull() ||
				model.Enabled.ValueBool() == tc.disable || posts != 2 || lookups != 1 {
				t.Fatalf("unexpected create result (POSTs=%d, lookups=%d): %v", posts, lookups, diags)
			}
			assertPending := func(want bool) {
				t.Helper()
				raw, diags := created.Private.GetKey(ctx, keyPendingMintState)
				if diags.HasError() {
					t.Fatal(diags)
				}
				if !want {
					if len(raw) != 0 {
						t.Fatal("refresh did not clear pending mint")
					}
					return
				}
				var pending pendingKeyMint
				if err := json.Unmarshal(raw, &pending); err != nil || pending.ActionID == "" ||
					pending.ActionID != action || pending.KeyID != "vk_1" || pending.DisableOnRecovery {
					t.Fatalf("pending recovery identity was lost: %v (pending=%+v)", err, pending)
				}
			}
			assertPending(true)
			if tc.deferredDisable {
				raw, _ := json.Marshal(pendingKeyMint{ActionID: action, KeyID: "vk_1", DisableOnRecovery: true})
				if diags := created.Private.SetKey(ctx, keyPendingMintState, raw); diags.HasError() {
					t.Fatal(diags)
				}
			}
			refresh := func(state tfsdk.State, wantWarnings ...string) tfsdk.State {
				t.Helper()
				response := resource.ReadResponse{State: state, Private: created.Private}
				r.Read(ctx, resource.ReadRequest{State: state, Private: created.Private}, &response)
				assertDiagnostic(t, response.Diagnostics, "")
				warnings := response.Diagnostics.Warnings()
				if len(warnings) != len(wantWarnings) {
					t.Fatalf("expected warnings %v, got %v", wantWarnings, warnings)
				}
				for i, want := range wantWarnings {
					if warnings[i].Summary() != want {
						t.Fatalf("expected warning %q, got %v", want, warnings[i])
					}
					if want == "Virtual key receipt permission required" && !strings.Contains(warnings[i].Detail(), "get_operations_key") {
						t.Fatalf("expected get_operations_key detail in warning, got %v", warnings[i])
					}
				}
				if diags := response.State.Get(ctx, &model); diags.HasError() || model.ID.ValueString() != "vk_1" {
					t.Fatalf("refresh lost the verified key: %v", diags)
				}
				return response.State
			}
			if tc.terminal != 0 {
				refresh(created.State, "Recovered virtual key credential unavailable")
				assertPending(false)
				if !model.Token.IsNull() || lookups != 2 {
					t.Fatal("expired receipt unexpectedly provided credentials or was looked up again")
				}
			} else {
				wantWarnings := []string{"Virtual key receipt temporarily unavailable"}
				if tc.forbidden {
					wantWarnings = []string{"Virtual key receipt permission required"}
				}
				if tc.deferredDisable {
					wantWarnings = []string{"Recovered virtual key is still enabled", "Virtual key receipt temporarily unavailable"}
				}
				state := refresh(created.State, wantWarnings...)
				if tc.deferredDisable && !model.Enabled.Equal(types.BoolValue(true)) {
					t.Fatal("refresh did not record the enabled key while credentials were pending")
				}
				assertPending(true)
				if !model.Token.IsNull() || lookups != 2 {
					t.Fatal("first refresh did not leave credential recovery pending")
				}
				refresh(state)
				assertPending(false)
				if model.Token.ValueString() != "signed" || lookups != 3 {
					t.Fatal("second refresh did not recover the token")
				}
			}
			wantPatches := 0
			if tc.disable {
				wantPatches = 1
			}
			if posts != 2 || patches != wantPatches {
				t.Fatalf("refresh sent additional mutations: POSTs=%d, PATCHes=%d", posts, patches)
			}
		})
	}
}

func TestKeyCollectionReplacementModifiers(t *testing.T) {
	ctx := context.Background()
	resourceSchema := keySchema(t).Schema
	state := tfsdk.State{Schema: resourceSchema}
	model := nullKeyModel("vk_1")
	if diags := state.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	plan := tfsdk.Plan{Schema: resourceSchema, Raw: state.Raw}

	t.Run("allowed_pools", func(t *testing.T) {
		empty := types.ListValueMust(types.StringType, nil)
		nonempty := stringList([]string{"p1"})
		for _, tc := range []struct {
			name          string
			before, after types.List
			replace       bool
		}{
			{"null to empty", types.ListNull(types.StringType), empty, false},
			{"empty to null", empty, types.ListNull(types.StringType), false},
			{"add pool", empty, nonempty, true},
			{"remove pool", nonempty, empty, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := planmodifier.ListRequest{State: state, Plan: plan, StateValue: tc.before, PlanValue: tc.after}
				modifiers := resourceSchema.Attributes["allowed_pools"].(schema.ListAttribute).PlanModifiers
				var replaced bool
				for _, modifier := range modifiers {
					var resp planmodifier.ListResponse
					modifier.PlanModifyList(ctx, req, &resp)
					if resp.Diagnostics.HasError() {
						t.Fatal(resp.Diagnostics)
					}
					replaced = replaced || resp.RequiresReplace
				}
				if replaced != tc.replace {
					t.Fatalf("requires replace = %t, want %t", replaced, tc.replace)
				}
			})
		}
	})
	t.Run("labels", func(t *testing.T) {
		empty := types.MapValueMust(types.StringType, nil)
		nonempty := types.MapValueMust(types.StringType, map[string]attr.Value{"a": types.StringValue("b")})
		for _, tc := range []struct {
			name          string
			before, after types.Map
			replace       bool
		}{
			{"null to empty", types.MapNull(types.StringType), empty, false},
			{"empty to null", empty, types.MapNull(types.StringType), false},
			{"add label", empty, nonempty, true},
			{"remove label", nonempty, empty, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := planmodifier.MapRequest{State: state, Plan: plan, StateValue: tc.before, PlanValue: tc.after}
				modifiers := resourceSchema.Attributes["labels"].(schema.MapAttribute).PlanModifiers
				var replaced bool
				for _, modifier := range modifiers {
					var resp planmodifier.MapResponse
					modifier.PlanModifyMap(ctx, req, &resp)
					if resp.Diagnostics.HasError() {
						t.Fatal(resp.Diagnostics)
					}
					replaced = replaced || resp.RequiresReplace
				}
				if replaced != tc.replace {
					t.Fatalf("requires replace = %t, want %t", replaced, tc.replace)
				}
			})
		}
	})
}

func TestKeyMintDoesNotPersistMalformedGeneration(t *testing.T) {
	ctx := context.Background()
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			body := strings.TrimSuffix(round4LiveKey, "}") + `,"token":"signed","rotation":{"generation":"bad"}}`
			return round4Response(http.StatusCreated, `"key.1"`, body), nil
		}
		return round4Response(http.StatusServiceUnavailable, "", "{}"), nil
	})
	var r virtualKeyResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	plan := tfsdk.Plan{Schema: keySchema(t).Schema}
	model := unknownKeyPlan()
	assertDiagnostic(t, plan.Set(ctx, &model), "")
	created := resource.CreateResponse{State: tfsdk.State{Schema: plan.Schema}}
	initializePrivate(&created.Private)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	assertDiagnostic(t, created.Diagnostics, "Incomplete virtual key create response")
	assertDiagnostic(t, created.State.Get(ctx, &model), "")
	if model.ID.ValueString() != "vk_1" || model.Token.ValueString() != "signed" {
		t.Fatal("partial mint lost the key ID or the once-only token")
	}
	if raw, diags := created.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || raw != nil {
		t.Fatalf("partial mint saved generation %s: %v", raw, diags)
	}
}

func TestKeyRejectsMalformedPendingGeneration(t *testing.T) {
	ctx := context.Background()
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		body := strings.TrimSuffix(round4LiveKey, "}") + `,"rotation":{"generation":"1"}}`
		return round4Response(http.StatusOK, `"key.1"`, body), nil
	})
	var r virtualKeyResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	prior := round4KeyState(t, round4ActiveKey("vk_1"))
	read := resource.ReadResponse{State: prior}
	initializePrivate(&read.Private)
	pending := []byte(`{"key_id":"vk_1","token":"signed","token_generation":"bad"}`)
	assertDiagnostic(t, read.Private.SetKey(ctx, keyPendingMintState, pending), "")
	r.Read(ctx, resource.ReadRequest{State: prior, Private: read.Private}, &read)
	assertDiagnostic(t, read.Diagnostics, "Invalid pending virtual key mint")
	if raw, diags := read.Private.GetKey(ctx, keyPendingMintState); diags.HasError() || string(raw) != string(pending) {
		t.Fatal("refresh discarded the pending credential")
	}
}

func TestKeyRejectsMalformedLiveGeneration(t *testing.T) {
	for _, tc := range []struct {
		operation, generation, saved string
	}{
		{"refresh", "1x", "1"},
		{"legacy refresh", "bad", ""},
		{"empty generation", "", "1"},
		{"state-only update", "-2", "1"},
		{"patch", "2.0", "1"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			ctx := context.Background()
			model := round4ActiveKey("vk_1")
			model.Token = types.StringValue("signed")
			prior := round4KeyState(t, model)
			generation := tc.generation
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				body := strings.TrimSuffix(round4LiveKey, "}") + `,"rotation":{"generation":"` + generation + `"}}`
				if req.Method == http.MethodPatch {
					body = strings.Replace(body, `"group":null`, `"group":"eng"`, 1)
				}
				return round4Response(http.StatusOK, `"key.2"`, body), nil
			})
			var r virtualKeyResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			read := resource.ReadResponse{State: prior}
			initializePrivate(&read.Private)
			assertDiagnostic(t, read.Private.SetKey(ctx, keyTokenGenState, encodeETag(tc.saved)), "")
			assertDiagnostic(t, read.Private.SetKey(ctx, keyETagState, encodeETag(`"key.1"`)), "")
			if tc.operation == "state-only update" || tc.operation == "patch" {
				if tc.operation == "patch" {
					model.Group = types.StringValue("eng")
				}
				plan := tfsdk.Plan{Schema: prior.Schema}
				assertDiagnostic(t, plan.Set(ctx, &model), "")
				update := resource.UpdateResponse{State: prior, Private: read.Private}
				r.Update(ctx, resource.UpdateRequest{State: prior, Plan: plan, Private: read.Private}, &update)
				read.State, read.Diagnostics = update.State, update.Diagnostics
			} else {
				r.Read(ctx, resource.ReadRequest{State: prior, Private: read.Private}, &read)
			}
			if !read.Diagnostics.HasError() || len(read.Diagnostics.Warnings()) != 0 || !read.State.Raw.Equal(prior.Raw) {
				t.Fatalf("expected an error with unchanged state and no rotation warning, got %v", read.Diagnostics)
			}
			if raw, diags := read.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != string(encodeETag(tc.saved)) {
				t.Fatalf("malformed generation changed private state to %s: %v", raw, diags)
			}

			generation = "1"
			retry := resource.ReadResponse{State: read.State, Private: read.Private}
			r.Read(ctx, resource.ReadRequest{State: read.State, Private: read.Private}, &retry)
			assertDiagnostic(t, retry.Diagnostics, "")
			assertDiagnostic(t, retry.State.Get(ctx, &model), "")
			if model.Token.ValueString() != "signed" {
				t.Fatal("healthy refresh lost the original token")
			}
		})
	}
}

func TestKeyStateOnlyUpdateClearsTokenAfterRotation(t *testing.T) {
	ctx := context.Background()
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_1" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		body := strings.TrimSuffix(round4LiveKey, "}") + `,"rotation":{"generation":"2","count":"1"}}`
		return round4Response(http.StatusOK, `"key.2"`, body), nil
	})
	var r virtualKeyResource
	r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
	model := round4ActiveKey("vk_1")
	model.Token = types.StringValue("signed")
	prior := round4KeyState(t, model)
	model.AllowedPools = stringList(nil)
	plan := tfsdk.Plan{Schema: prior.Schema}
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.UpdateResponse{State: prior}
	initializePrivate(&response.Private)
	if diags := response.Private.SetKey(ctx, keyTokenGenState, encodeETag("1")); diags.HasError() {
		t.Fatal(diags)
	}
	r.Update(ctx, resource.UpdateRequest{State: prior, Plan: plan, Private: response.Private}, &response)
	assertDiagnostic(t, response.Diagnostics, "Virtual key rotated outside Terraform")
	var got virtualKeyModel
	if diags := response.State.Get(ctx, &got); diags.HasError() {
		t.Fatal(diags)
	}
	if !got.Token.IsNull() {
		t.Fatal("update retained the token rejected by the gateway")
	}
	if raw, diags := response.Private.GetKey(ctx, keyTokenGenState); diags.HasError() || string(raw) != string(encodeETag("2")) {
		t.Fatalf("saved generation = %s, want 2", raw)
	}
}

func TestKeyRevokedAfterPlanning(t *testing.T) {
	const revoked = `{"id":"vk_1","name":"key","enabled":false,"state":"revoked","created_at":10,"allowed_pools":null,"group":null,"expires_at":null,"labels":{}}`
	for _, operation := range []string{"refresh", "state-only update", "legacy update", "conditional update", "revoked prior state"} {
		t.Run(operation, func(t *testing.T) {
			requests := 0
			transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				wantMethod := http.MethodGet
				if operation == "conditional update" {
					wantMethod = http.MethodPatch
					if got := req.Header.Get("If-Match"); got != `"key.1"` {
						t.Errorf("If-Match = %q, want key version from state", got)
					}
				}
				if req.Method != wantMethod || req.URL.Path != adminPrefix+"/keys/vk_1" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Etag": {`"key.2"`}},
					Body:       io.NopCloser(strings.NewReader(revoked)),
				}, nil
			})
			var r virtualKeyResource
			r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
			ctx := context.Background()
			prior := tfsdk.State{Schema: keySchema(t).Schema}
			model := nullKeyModel("vk_1")
			model.Enabled = types.BoolValue(true)
			model.State = types.StringValue("active")
			if operation == "revoked prior state" {
				model.State = types.StringValue("revoked")
				model.Enabled = types.BoolValue(false)
			}
			if diags := prior.Set(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			if operation == "refresh" {
				response := resource.ReadResponse{State: prior}
				r.Read(ctx, resource.ReadRequest{State: prior}, &response)
				assertDiagnostic(t, response.Diagnostics, "")
				if diags := response.State.Get(ctx, &model); diags.HasError() ||
					model.State.ValueString() != "revoked" || !model.Enabled.Equal(types.BoolValue(false)) {
					t.Fatalf("refresh failed to retain the revoked key: %v", diags)
				}
			} else {
				wantError := "Virtual key no longer exists"
				if operation != "state-only update" {
					model.Enabled = types.BoolValue(false)
					wantError = "No usable key version before update"
				}
				if operation == "revoked prior state" {
					wantError = "Revoked virtual key requires replacement"
					model.Enabled = types.BoolValue(true)
				}
				plan := tfsdk.Plan{Schema: prior.Schema}
				if diags := plan.Set(ctx, &model); diags.HasError() {
					t.Fatal(diags)
				}
				response := resource.UpdateResponse{State: prior}
				initializePrivate(&response.Private)
				if operation == "conditional update" {
					if diags := response.Private.SetKey(ctx, keyETagState, encodeETag(`"key.1"`)); diags.HasError() {
						t.Fatal(diags)
					}
					wantError = "Virtual key update did not match the request"
				}
				r.Update(ctx, resource.UpdateRequest{State: prior, Plan: plan, Private: response.Private}, &response)
				assertDiagnostic(t, response.Diagnostics, wantError)
				if !response.State.Raw.Equal(prior.Raw) {
					t.Fatal("failed update wrote revoked key metadata to state")
				}
			}
			wantRequests := 1
			if operation == "revoked prior state" {
				wantRequests = 0
			}
			if requests != wantRequests {
				t.Fatalf("sent %d requests, want %d", requests, wantRequests)
			}
		})
	}
}

func TestKeyCreateOnlyReplacementModifiers(t *testing.T) {
	for _, attribute := range []struct {
		name, value, changed string
	}{
		{"expires_in", "24h", "90d"},
		{"issue", "sigv4", "other"},
	} {
		t.Run(attribute.name, func(t *testing.T) {
			ctx := context.Background()
			currentSchema := keySchema(t).Schema
			attrPath := path.Root(attribute.name)
			const live = `{"id":"vk_1","name":"key","enabled":true,"state":"active","created_at":10,"expires_at":null,"allowed_pools":[],"group":null,"labels":{}}`
			for _, origin := range []string{"create", "import"} {
				t.Run(origin, func(t *testing.T) {
					transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
						status, body := http.StatusOK, live
						switch req.Method + " " + req.URL.Path {
						case "GET " + adminPrefix + "/keys/vk_1":
						case "POST " + adminPrefix + "/keys":
							if origin != "create" {
								t.Error("adopting an existing key minted a new one")
							}
							status = http.StatusCreated
							body = strings.TrimSuffix(live, "}") + `,"token":"signed"}`
						default:
							t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
							status = http.StatusBadRequest
						}
						return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
					})
					r := virtualKeyResource{}
					r.client = newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})
					refreshed := resource.ReadResponse{State: tfsdk.State{Schema: currentSchema}}
					initializePrivate(&refreshed.Private)

					checkReplacement := func(state tfsdk.State, name string, before, after types.String, want bool) {
						t.Helper()
						attrPath := path.Root(name)
						if diags := state.SetAttribute(ctx, attrPath, before); diags.HasError() {
							t.Fatal(diags)
						}
						plan := tfsdk.Plan{Schema: currentSchema, Raw: state.Raw}
						if diags := plan.SetAttribute(ctx, attrPath, after); diags.HasError() {
							t.Fatal(diags)
						}
						req := planmodifier.StringRequest{
							State: state, Plan: plan, StateValue: before, PlanValue: after, Private: refreshed.Private,
						}
						modifier := currentSchema.Attributes[name].(schema.StringAttribute).PlanModifiers[0]
						var resp planmodifier.StringResponse
						modifier.PlanModifyString(ctx, req, &resp)
						if resp.Diagnostics.HasError() || resp.RequiresReplace != want {
							t.Fatalf("%s -> %s requires replacement = %t, want %t: %v", before, after, resp.RequiresReplace, want, resp.Diagnostics)
						}
					}

					switch origin {
					case "create":
						model := unknownKeyPlan()
						plan := tfsdk.Plan{Schema: currentSchema}
						if diags := plan.Set(ctx, &model); diags.HasError() {
							t.Fatal(diags)
						}
						created := resource.CreateResponse{State: refreshed.State, Private: refreshed.Private}
						r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
						assertDiagnostic(t, created.Diagnostics, "")
						refreshed.State = created.State
					case "import":
						empty := tftypes.NewValue(currentSchema.Type().TerraformType(ctx), nil)
						imported := resource.ImportStateResponse{
							State: tfsdk.State{Schema: currentSchema, Raw: empty}, Private: refreshed.Private,
						}
						r.ImportState(ctx, resource.ImportStateRequest{ID: "vk_1"}, &imported)
						assertDiagnostic(t, imported.Diagnostics, "")
						refreshed.State = imported.State
					}

					r.Read(ctx, resource.ReadRequest{State: refreshed.State, Private: refreshed.Private}, &refreshed)
					assertDiagnostic(t, refreshed.Diagnostics, "")
					unset, value := types.StringNull(), types.StringValue(attribute.value)
					var actual types.String
					if diags := refreshed.State.GetAttribute(ctx, attrPath, &actual); diags.HasError() || !actual.IsNull() {
						t.Fatalf("unconfigured setting = %s, want null: %v", actual, diags)
					}
					checkReplacement(refreshed.State, attribute.name, actual, unset, false)
					checkReplacement(refreshed.State, attribute.name, actual, value, true)
					checkReplacement(refreshed.State, attribute.name, value, types.StringValue(attribute.changed), true)
					checkReplacement(refreshed.State, attribute.name, value, unset, true)

					plan := tfsdk.Plan{Schema: currentSchema, Raw: refreshed.State.Raw}
					if diags := plan.SetAttribute(ctx, attrPath, value); diags.HasError() {
						t.Fatal(diags)
					}
					updated := resource.UpdateResponse{State: refreshed.State, Private: refreshed.Private}
					r.Update(ctx, resource.UpdateRequest{State: refreshed.State, Plan: plan, Private: refreshed.Private}, &updated)
					assertDiagnostic(t, updated.Diagnostics, "Mint-only virtual key settings require replacement")
					if !updated.State.Raw.Equal(refreshed.State.Raw) {
						t.Fatal("update recorded an unapplied mint-only setting")
					}
				})
			}
		})
	}
}

func TestKeyMintForbiddenReceiptReportedWhenKeyReadbackFails(t *testing.T) {
	ctx := context.Background()
	var action string
	var posts int
	transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, "{}"
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/keys":
			posts++
			if posts == 1 {
				action = req.Header.Get("Idempotency-Key")
				status, body = http.StatusCreated, `{"id":"vk_1"}`
			} else {
				status = http.StatusServiceUnavailable
			}
		case "GET " + adminPrefix + "/operations/" + action:
			status = http.StatusForbidden
		case "GET " + adminPrefix + "/keys/vk_1":
			status = http.StatusServiceUnavailable
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			status = http.StatusBadRequest
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
	schema := keySchema(t).Schema
	plan := tfsdk.Plan{Schema: schema}
	model := unknownKeyPlan()
	if diags := plan.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	created := resource.CreateResponse{State: tfsdk.State{Schema: schema}}
	initializePrivate(&created.Private)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	assertDiagnostic(t, created.Diagnostics, "Incomplete virtual key create response")
	assertDiagnostic(t, created.Diagnostics, "Virtual key receipt permission required")
	var foundCreateGuidance bool
	for _, d := range created.Diagnostics.Errors() {
		if d.Summary() == "Virtual key receipt permission required" && strings.Contains(d.Detail(), "get_operations_key") {
			foundCreateGuidance = true
		}
	}
	if !foundCreateGuidance {
		t.Fatalf("create diagnostics omitted get_operations_key guidance: %v", created.Diagnostics)
	}
	raw, diags := created.Private.GetKey(ctx, keyPendingMintState)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("create dropped pending recovery state: %v", diags)
	}

	refreshed := resource.ReadResponse{State: created.State, Private: created.Private}
	r.Read(ctx, resource.ReadRequest{State: created.State, Private: created.Private}, &refreshed)
	assertDiagnostic(t, refreshed.Diagnostics, "Failed to read virtual key")
	assertDiagnostic(t, refreshed.Diagnostics, "Virtual key receipt permission required")
	var foundReadGuidance bool
	for _, d := range refreshed.Diagnostics.Errors() {
		if d.Summary() == "Virtual key receipt permission required" && strings.Contains(d.Detail(), "get_operations_key") {
			foundReadGuidance = true
		}
	}
	if !foundReadGuidance {
		t.Fatalf("read diagnostics omitted get_operations_key guidance: %v", refreshed.Diagnostics)
	}
}

func TestKeyReadFailedGetSavesRecoveredReceiptAndProbesIncompleteIssued(t *testing.T) {
	ctx := context.Background()
	t.Run("known id saves receipt before expiry", func(t *testing.T) {
		var reads, receipts int
		var deleteIfMatch string
		const active = `{"id":"vk_1","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"expires_at":null,"labels":{}}`
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			header := make(http.Header)
			switch req.Method + " " + req.URL.Path {
			case "GET " + adminPrefix + "/keys/vk_1":
				reads++
				if reads <= 2 {
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
				header.Set("ETag", `"key.1"`)
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(active))}, nil
			case "GET " + adminPrefix + "/operations/pending-act":
				receipts++
				if receipts == 1 {
					return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(`{"idempotency_key":"pending-act","state":"applied","status":201,"response":{"id":"vk_1","etag":"\"key.1\"","token":"signed"}}`))}, nil
				}
				return &http.Response{StatusCode: http.StatusGone, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			case "DELETE " + adminPrefix + "/keys/vk_1":
				deleteIfMatch = req.Header.Get("If-Match")
				return &http.Response{StatusCode: http.StatusNoContent, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
			default:
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}
		})
		r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
		schema := keySchema(t).Schema
		model := nullKeyModel("vk_1")
		state := tfsdk.State{Schema: schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		first := resource.ReadResponse{State: state}
		initializePrivate(&first.Private)
		raw, _ := json.Marshal(pendingKeyMint{ActionID: "pending-act", KeyID: "vk_1"})
		if diags := first.Private.SetKey(ctx, keyPendingMintState, raw); diags.HasError() {
			t.Fatal(diags)
		}
		r.Read(ctx, resource.ReadRequest{State: state, Private: first.Private}, &first)
		assertDiagnostic(t, first.Diagnostics, "")
		if len(first.Diagnostics.Warnings()) != 1 || first.Diagnostics.Warnings()[0].Summary() != "Virtual key receipt saved; live refresh pending" {
			t.Fatalf("expected receipt-saved warning without error on first refresh, got %v", first.Diagnostics)
		}

		// Destroy from this state (real ID with no key_etag) must use the ETag persisted from the receipt.
		deleted := resource.DeleteResponse{State: first.State, Private: first.Private}
		r.Delete(ctx, resource.DeleteRequest{State: first.State, Private: first.Private}, &deleted)
		assertDiagnostic(t, deleted.Diagnostics, "")
		if deleteIfMatch != `"key.1"` {
			t.Fatalf("known-ID DELETE If-Match = %q, want %q", deleteIfMatch, `"key.1"`)
		}

		// Subsequent failed read with credentials already saved must return an error.
		stillFailing := resource.ReadResponse{State: first.State, Private: first.Private}
		r.Read(ctx, resource.ReadRequest{State: first.State, Private: first.Private}, &stillFailing)
		assertDiagnostic(t, stillFailing.Diagnostics, "Failed to read virtual key")

		second := resource.ReadResponse{State: first.State, Private: first.Private}
		r.Read(ctx, resource.ReadRequest{State: first.State, Private: first.Private}, &second)
		assertDiagnostic(t, second.Diagnostics, "")
		var got virtualKeyModel
		if diags := second.State.Get(ctx, &got); diags.HasError() || got.Token.ValueString() != "signed" || receipts != 1 {
			t.Fatalf("third refresh did not recover saved token (receipts=%d): %v", receipts, diags)
		}
	})

	t.Run("incomplete pending issued still probes receipt", func(t *testing.T) {
		var receipts int
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			header := make(http.Header)
			switch req.Method + " " + req.URL.Path {
			case "GET " + adminPrefix + "/keys/vk_1":
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			case "GET " + adminPrefix + "/operations/pending-act":
				receipts++
				return &http.Response{StatusCode: http.StatusForbidden, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			default:
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}
		})
		r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
		schema := keySchema(t).Schema
		model := nullKeyModel("vk_1")
		model.Issue = types.StringValue("sigv4")
		state := tfsdk.State{Schema: schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		tok := "signed"
		resp := resource.ReadResponse{State: state}
		initializePrivate(&resp.Private)
		raw, _ := json.Marshal(pendingKeyMint{
			ActionID: "pending-act", KeyID: "vk_1", Token: &tok,
			Issued: []issuedCredential{{Kind: "sigv4", PublicID: "public", Secret: ""}},
		})
		if diags := resp.Private.SetKey(ctx, keyPendingMintState, raw); diags.HasError() {
			t.Fatal(diags)
		}
		r.Read(ctx, resource.ReadRequest{State: state, Private: resp.Private}, &resp)
		assertDiagnostic(t, resp.Diagnostics, "Failed to read virtual key")
		assertDiagnostic(t, resp.Diagnostics, "Virtual key receipt permission required")
		if receipts != 1 {
			t.Fatalf("expected receipt probe for incomplete issued credential, got %d", receipts)
		}
	})

	t.Run("identical incomplete issued receipt does not warn and saved etag guards destroy", func(t *testing.T) {
		var deleteIfMatch string
		transport := mutationTestTransport(func(req *http.Request) (*http.Response, error) {
			header := make(http.Header)
			switch req.Method + " " + req.URL.Path {
			case "GET " + adminPrefix + "/keys/vk_1":
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			case "GET " + adminPrefix + "/operations/terraform-mint-act":
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(`{"idempotency_key":"terraform-mint-act","state":"applied","status":201,"response":{"id":"vk_1","etag":"\"key.1\"","token":"signed","issued":[{"kind":"sigv4","public_id":"public","secret":""}]}}`))}, nil
			case "DELETE " + adminPrefix + "/keys/vk_1":
				deleteIfMatch = req.Header.Get("If-Match")
				return &http.Response{StatusCode: http.StatusNoContent, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
			default:
				t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
				return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}
		})
		r := virtualKeyResource{managedResource: managedResource{client: newAdminClient("http://gateway.example", "token", &http.Client{Transport: transport})}}
		schema := keySchema(t).Schema
		model := nullKeyModel("terraform-mint-act")
		model.Issue = types.StringValue("sigv4")
		state := tfsdk.State{Schema: schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		tok := "signed"
		first := resource.ReadResponse{State: state}
		initializePrivate(&first.Private)
		raw, _ := json.Marshal(pendingKeyMint{
			ActionID: "terraform-mint-act", KeyID: "vk_1", Token: &tok,
			Issued: []issuedCredential{{Kind: "sigv4", PublicID: "public", Secret: ""}},
		})
		if diags := first.Private.SetKey(ctx, keyPendingMintState, raw); diags.HasError() {
			t.Fatal(diags)
		}
		// Read recovers the strong ETag from the receipt into private state without manual injection.
		r.Read(ctx, resource.ReadRequest{State: state, Private: first.Private}, &first)
		if first.Diagnostics.HasError() {
			t.Fatalf("Read recovering receipt ETag into private state should warn rather than error: %v", first.Diagnostics)
		}
		if len(first.Diagnostics.Warnings()) == 0 {
			t.Fatal("expected warning when Read persisted newly recovered ETag into private state")
		}

		// A second Read with the exact same incomplete receipt (now that ETag is saved) errors without warning.
		second := resource.ReadResponse{State: state}
		initializePrivate(&second.Private)
		if savedRaw, _ := first.Private.GetKey(ctx, keyPendingMintState); len(savedRaw) > 0 {
			if diags := second.Private.SetKey(ctx, keyPendingMintState, savedRaw); diags.HasError() {
				t.Fatal(diags)
			}
		}
		r.Read(ctx, resource.ReadRequest{State: state, Private: second.Private}, &second)
		assertDiagnostic(t, second.Diagnostics, "Failed to read virtual key")
		if len(second.Diagnostics.Warnings()) != 0 {
			t.Fatalf("identical incomplete receipt unexpectedly warned: %v", second.Diagnostics.Warnings())
		}

		// Placeholder destroy uses the ETag saved by Read without manual injection.
		deleted := resource.DeleteResponse{State: state, Private: first.Private}
		r.Delete(ctx, resource.DeleteRequest{State: state, Private: first.Private}, &deleted)
		assertDiagnostic(t, deleted.Diagnostics, "")
		if deleteIfMatch != `"key.1"` {
			t.Fatalf("DELETE If-Match = %q, want %q", deleteIfMatch, `"key.1"`)
		}
	})
}
