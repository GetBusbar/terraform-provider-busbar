package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestPendingMintDeleteRequiresStrongETagAndReconcilesLive(t *testing.T) {
	for _, tc := range []struct {
		name        string
		liveETag    string
		liveBody    string
		wantError   string
		wantDeletes int32
	}{
		{
			name:        "matching live key uses strong ETag",
			liveETag:    `"key.1"`,
			liveBody:    `{"id":"vk_pending","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"state":"active","enabled":true,"created_at":10}`,
			wantDeletes: 1,
		},
		{
			name:        "modified live key refuses delete",
			liveETag:    `"key.2"`,
			liveBody:    `{"id":"vk_pending","name":"key","allowed_pools":null,"group":"prod","labels":{},"expires_at":null,"state":"active","enabled":true,"created_at":10}`,
			wantError:   "Virtual key changed since planning",
			wantDeletes: 0,
		},
		{
			name:        "missing live ETag refuses delete",
			liveETag:    "",
			liveBody:    `{"id":"vk_pending","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"state":"active","enabled":true,"created_at":10}`,
			wantError:   "No usable key version before delete",
			wantDeletes: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const action = pendingMintPrefix + "act1"
			var deletes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET " + adminPrefix + "/operations/" + action:
					_, _ = io.WriteString(w, `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":{"id":"vk_pending","token":"signed"}}`)
				case "GET " + adminPrefix + "/keys/vk_pending":
					if tc.liveETag != "" {
						w.Header().Set("ETag", tc.liveETag)
					}
					_, _ = io.WriteString(w, tc.liveBody)
				case "DELETE " + adminPrefix + "/keys/vk_pending":
					deletes.Add(1)
					if got := req.Header.Get("If-Match"); got != tc.liveETag {
						t.Errorf("DELETE If-Match = %q, want %q", got, tc.liveETag)
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()

			ctx := context.Background()
			schema := keySchema(t).Schema
			state := tfsdk.State{Schema: schema}
			m := nullKeyModel(action)
			m.Enabled = types.BoolNull()
			m.State = types.StringNull()
			m.CreatedAt = types.Int64Null()
			m.ExpiresAt = types.Int64Null()
			m.Token = types.StringNull()
			m.IssuedPublicID = types.StringNull()
			m.IssuedSecret = types.StringNull()
			if diags := state.Set(ctx, &m); diags.HasError() {
				t.Fatal(diags)
			}

			r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
			resp := resource.DeleteResponse{State: state}
			r.Delete(ctx, resource.DeleteRequest{State: state}, &resp)
			assertDiagnostic(t, resp.Diagnostics, tc.wantError)
			if deletes.Load() != tc.wantDeletes {
				t.Fatalf("DELETE count = %d, want %d", deletes.Load(), tc.wantDeletes)
			}
		})
	}
}

func TestHookValidateConfigRejectsInvalidContracts(t *testing.T) {
	ctx := context.Background()
	var schema resource.SchemaResponse
	(&hookResource{}).Schema(ctx, resource.SchemaRequest{}, &schema)

	for _, tc := range []struct {
		name      string
		edit      func(*hookModel)
		wantError string
	}{
		{name: "valid gate rw", edit: func(m *hookModel) { m.Prompt = types.StringValue("rw") }},
		{name: "valid unknown phase with valid element", edit: func(m *hookModel) {
			m.Phase = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringValue("request")})
		}},
		{name: "invalid kind", edit: func(m *hookModel) { m.Kind = types.StringValue("rank") }, wantError: "Invalid hook configuration"},
		{name: "invalid prompt", edit: func(m *hookModel) { m.Prompt = types.StringValue("admin") }, wantError: "Invalid hook configuration"},
		{name: "invalid user", edit: func(m *hookModel) { m.User = types.StringValue("rw") }, wantError: "Invalid hook configuration"},
		{name: "tap with prompt rw", edit: func(m *hookModel) {
			m.Kind = types.StringValue("tap")
			m.Prompt = types.StringValue("rw")
		}, wantError: "Invalid hook configuration"},
		{name: "invalid on_empty", edit: func(m *hookModel) { m.OnEmpty = types.StringValue("ignore") }, wantError: "Invalid hook configuration"},
		{name: "negative priority", edit: func(m *hookModel) { m.Priority = types.Int64Value(-1) }, wantError: "Invalid hook configuration"},
		{name: "priority above uint16", edit: func(m *hookModel) { m.Priority = types.Int64Value(65536) }, wantError: "Invalid hook configuration"},
		{name: "reserved name", edit: func(m *hookModel) { m.Name = types.StringValue("weighted") }, wantError: "Invalid hook configuration"},
		{name: "overlong name", edit: func(m *hookModel) { m.Name = types.StringValue(strings.Repeat("a", 257)) }, wantError: "Invalid hook configuration"},
		{name: "unknown phase alongside invalid stage", edit: func(m *hookModel) {
			m.Phase = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringValue("egress")})
		}, wantError: "Invalid hook configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

func TestVirtualKeyValidateConfigRejectsNullCollectionElements(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		edit      func(*virtualKeyModel)
		wantError string
	}{
		{name: "null allowed_pools element", edit: func(m *virtualKeyModel) {
			m.AllowedPools = types.ListValueMust(types.StringType, []attr.Value{types.StringNull()})
		}, wantError: "Invalid allowed_pools"},
		{name: "unknown and null allowed_pools elements", edit: func(m *virtualKeyModel) {
			m.AllowedPools = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringNull()})
		}, wantError: "Invalid allowed_pools"},
		{name: "unknown and known allowed_pools elements", edit: func(m *virtualKeyModel) {
			m.AllowedPools = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown(), types.StringValue("pool-a")})
		}},
		{name: "null label value", edit: func(m *virtualKeyModel) {
			m.Labels = types.MapValueMust(types.StringType, map[string]attr.Value{"env": types.StringNull()})
		}, wantError: "Invalid labels"},
		{name: "unknown and null label values", edit: func(m *virtualKeyModel) {
			m.Labels = types.MapValueMust(types.StringType, map[string]attr.Value{"dyn": types.StringUnknown(), "env": types.StringNull()})
		}, wantError: "Invalid labels"},
		{name: "unknown and known label values", edit: func(m *virtualKeyModel) {
			m.Labels = types.MapValueMust(types.StringType, map[string]attr.Value{"dyn": types.StringUnknown(), "env": types.StringValue("prod")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := nullKeyModel("")
			model.ID = types.StringNull()
			tc.edit(&model)
			state := round4KeyState(t, model)
			var response resource.ValidateConfigResponse
			(&virtualKeyResource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: state.Schema, Raw: state.Raw}}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
		})
	}
}

func TestKeyMintRecoveryClearsRotatedHistoricalToken(t *testing.T) {
	const action = pendingMintPrefix + "rot1"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + adminPrefix + "/operations/" + action:
			_, _ = io.WriteString(w, `{"idempotency_key":"`+action+`","state":"applied","status":201,"response":{"id":"vk_rot","token":"old-token","rotation":{"generation":"1","count":"0"}}}`)
		case "GET " + adminPrefix + "/keys/vk_rot":
			w.Header().Set("ETag", `"key.2"`)
			_, _ = io.WriteString(w, `{"id":"vk_rot","name":"key","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"state":"active","enabled":true,"created_at":10,"rotation":{"generation":"2","count":"1"}}`)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	schema := keySchema(t).Schema
	prior := tfsdk.State{Schema: schema}
	m := nullKeyModel(action)
	m.Enabled = types.BoolNull()
	m.State = types.StringNull()
	m.CreatedAt = types.Int64Null()
	m.ExpiresAt = types.Int64Null()
	m.Token = types.StringNull()
	m.IssuedPublicID = types.StringNull()
	m.IssuedSecret = types.StringNull()
	if diags := prior.Set(ctx, &m); diags.HasError() {
		t.Fatal(diags)
	}

	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
	read := resource.ReadResponse{State: prior}
	initializePrivate(&read.Private)
	r.Read(ctx, resource.ReadRequest{State: prior}, &read)
	assertDiagnostic(t, read.Diagnostics, "")
	if warnings := read.Diagnostics.Warnings(); len(warnings) != 1 || warnings[0].Summary() != "Virtual key rotated outside Terraform" {
		t.Fatalf("expected rotation warning, got %v", read.Diagnostics)
	}
	var got virtualKeyModel
	if diags := read.State.Get(ctx, &got); diags.HasError() {
		t.Fatal(diags)
	}
	if !got.Token.IsNull() || got.ID.ValueString() != "vk_rot" {
		t.Fatalf("expected rotated historical token to be cleared, got token=%s id=%s", got.Token, got.ID)
	}
	rawGen, _ := read.Private.GetKey(ctx, keyTokenGenState)
	if string(rawGen) != `"2"` {
		t.Fatalf("saved token generation = %s, want %q", rawGen, "2")
	}

	next := resource.ReadResponse{State: read.State, Private: read.Private}
	r.Read(ctx, resource.ReadRequest{State: read.State, Private: read.Private}, &next)
	if len(next.Diagnostics) != 0 {
		t.Fatalf("subsequent read after cleared rotated token produced diagnostics: %v", next.Diagnostics)
	}
}

func TestGatewayKeyIDRejectsReservedPendingPrefixes(t *testing.T) {
	if gatewayKeyID("pending:example") {
		t.Fatal("gatewayKeyID accepted pending: prefix")
	}
	if gatewayKeyID("terraform-mint-abc") {
		t.Fatal("gatewayKeyID accepted terraform-mint- prefix")
	}
	if !gatewayKeyID("vk_123") {
		t.Fatal("gatewayKeyID rejected valid key ID")
	}
}

func TestHookViewRejectsNullOrEmptyPluginTarget(t *testing.T) {
	for _, targetJSON := range []string{"null", `""`} {
		t.Run(targetJSON, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				_, _ = io.WriteString(w, `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":`+targetJSON+`},"prompt":"no","user":"no","priority":0,"on_error":"nothing","on_empty":null,"timeout_ms":1,"default":false,"global":false,"phase":[],"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[]}`)
			}))
			defer server.Close()
			ctx := context.Background()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			state := observerState(t, &r)
			resp := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &resp)
			assertDiagnostic(t, resp.Diagnostics, "Incomplete hook response")
		})
	}
}

func TestResolveHookSettingsETagLinearCostAcrossManyHooks(t *testing.T) {
	client := newAdminClient("http://localhost", "token", http.DefaultClient)
	if err := client.lockConfigMutation(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.unlockConfigMutation()

	const transitions = 2000
	etag := func(gen int) string {
		return fmt.Sprintf(`"dep_0123456789abcdef0123456789abcdef.%d"`, gen)
	}
	for gen := 1; gen <= transitions; gen++ {
		if gen == 1800 {
			client.recordConfigTransition(etag(gen), etag(gen+1))
		} else {
			client.recordHookTransition(etag(gen), etag(gen+1), fmt.Sprintf("hook-%d", gen))
		}
	}
	if got := client.resolveHookSettingsETag(etag(1), "hook-1500"); got != etag(1500) {
		t.Fatalf("same-hook stop = %s, want %s", got, etag(1500))
	}
	if got := client.resolveHookSettingsETag(etag(1), "untouched"); got != etag(1800) {
		t.Fatalf("full-config stop = %s, want %s", got, etag(1800))
	}
	if got := client.resolveHookSettingsETag(etag(1801), "untouched"); got != etag(transitions+1) {
		t.Fatalf("tail resolution = %s, want %s", got, etag(transitions+1))
	}
}

func TestTestAccConfigDocumentsHandlesInitialConcurrencyTwo(t *testing.T) {
	dir := t.TempDir()
	providersPath := filepath.Join(dir, "providers.json")
	if err := os.WriteFile(providersPath, []byte(`{"anthropic":{"protocol":"anthropic","base_url":"https://api.anthropic.com"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	bootConfig := map[string]any{
		"providers_file": providersPath,
		"pools":          map[string]any{"models": map[string]any{"test-model": map[string]any{"provider": "anthropic", "max_concurrent": 2}}},
	}
	encoded, err := json.Marshal(bootConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TF_ACC", "1")
	t.Setenv("BUSBAR_TEST_CONFIG_FILE", configPath)

	initial, updated := testAccConfigDocuments(t)
	if initial == updated {
		t.Fatal("initial and updated documents must differ when initial max_concurrent is 2")
	}
}
