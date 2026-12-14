package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const protocolKeyType = "busbar_virtual_key"

func protocolResource(t *testing.T, endpoint, typeName string) (tfprotov6.ProviderServer, tftypes.Object) {
	t.Helper()
	ctx := context.Background()
	server := providerserver.NewProtocol6(New("test")())()
	schema, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, schema.Diagnostics)
	providerType := schema.Provider.ValueType().(tftypes.Object)
	config := protocolObject(t, providerType, map[string]any{"endpoint": endpoint, "token": "test-token"}, nil)
	configured, err := server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{
		TerraformVersion: "1.11.0", Config: config,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, configured.Diagnostics)
	return server, schema.ResourceSchemas[typeName].ValueType().(tftypes.Object)
}

// Build a config with typed nulls, or overlay configured changes on prior state
// to model Terraform's proposed state for these resources.
func protocolObject(t *testing.T, typ tftypes.Object, fields map[string]any, prior *tfprotov6.DynamicValue) *tfprotov6.DynamicValue {
	t.Helper()
	values := make(map[string]tftypes.Value, len(typ.AttributeTypes))
	if prior != nil {
		values = protocolFields(t, typ, prior)
	}
	for name, fieldType := range typ.AttributeTypes {
		field, configured := fields[name]
		if _, exists := values[name]; configured || !exists {
			values[name] = tftypes.NewValue(fieldType, field)
		}
	}
	return protocolValue(t, typ, values)
}

func protocolValue(t *testing.T, typ tftypes.Type, value any) *tfprotov6.DynamicValue {
	t.Helper()
	dynamic, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, value))
	if err != nil {
		t.Fatal(err)
	}
	return &dynamic
}

func protocolFields(t *testing.T, typ tftypes.Type, dynamic *tfprotov6.DynamicValue) map[string]tftypes.Value {
	t.Helper()
	value, err := dynamic.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	if value.IsNull() || !value.IsFullyKnown() {
		t.Fatalf("expected fully known resource state, got null=%t, known=%t", value.IsNull(), value.IsFullyKnown())
	}
	var fields map[string]tftypes.Value
	if err := value.As(&fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func requireProtocolSuccess(t *testing.T, diagnostics []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("%s: %s", diagnostic.Summary, diagnostic.Detail)
		}
	}
}

func protocolPlan(t *testing.T, server tfprotov6.ProviderServer, typeName string, prior, proposed, config *tfprotov6.DynamicValue, private []byte) *tfprotov6.PlanResourceChangeResponse {
	t.Helper()
	plan, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName: typeName, PriorState: prior, ProposedNewState: proposed, Config: config, PriorPrivate: private,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, plan.Diagnostics)
	return plan
}

func protocolApply(t *testing.T, server tfprotov6.ProviderServer, prior, config *tfprotov6.DynamicValue, plan *tfprotov6.PlanResourceChangeResponse) *tfprotov6.ApplyResourceChangeResponse {
	t.Helper()
	applied, err := server.ApplyResourceChange(context.Background(), &tfprotov6.ApplyResourceChangeRequest{
		TypeName: protocolKeyType, PriorState: prior, Config: config, PlannedState: plan.PlannedState,
		PlannedPrivate: plan.PlannedPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, applied.Diagnostics)
	return applied
}

func protocolReadKey(t *testing.T, server tfprotov6.ProviderServer, state *tfprotov6.DynamicValue, private []byte) *tfprotov6.ReadResourceResponse {
	t.Helper()
	read, err := server.ReadResource(context.Background(), &tfprotov6.ReadResourceRequest{
		TypeName: protocolKeyType, CurrentState: state, Private: private,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, read.Diagnostics)
	return read
}

func protocolDestroyKey(t *testing.T, server tfprotov6.ProviderServer, typ tftypes.Type, prior *tfprotov6.DynamicValue, private []byte) {
	t.Helper()
	null := protocolValue(t, typ, nil)
	plan := protocolPlan(t, server, protocolKeyType, prior, null, null, private)
	applied := protocolApply(t, server, prior, null, plan)
	state, err := applied.NewState.Unmarshal(typ)
	if err != nil || !state.IsNull() {
		t.Fatalf("destroy did not return null state: %v", err)
	}
}

func TestProtocolVirtualKeyLifecycle(t *testing.T) {
	const active = `{"id":"vk_protocol","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"labels":{},"expires_at":null}`
	const disabled = `{"id":"vk_protocol","name":"key","enabled":false,"state":"disabled","created_at":10,"allowed_pools":null,"group":null,"labels":{},"expires_at":null}`
	var posts, reads, patches, deletes atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "POST " + adminPrefix + "/keys":
			posts.Add(1)
			assertJSONBody(t, req, `{"name":"key"}`)
			w.Header().Set("ETag", `"key.1"`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, active[:len(active)-1]+`,"token":"signed-once"}`)
		case "GET " + adminPrefix + "/keys/vk_protocol":
			reads.Add(1)
			// Refresh has its own version to prove the plan/apply round trip
			// carries the private data returned by ReadResource.
			w.Header().Set("ETag", `"key.2"`)
			_, _ = io.WriteString(w, active)
		case "PATCH " + adminPrefix + "/keys/vk_protocol":
			patches.Add(1)
			assertJSONBody(t, req, `{"enabled":false}`)
			if got := req.Header.Get("If-Match"); got != `"key.2"` {
				t.Errorf("PATCH If-Match = %q, want refreshed ETag", got)
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			w.Header().Set("ETag", `"key.3"`)
			_, _ = io.WriteString(w, disabled)
		case "DELETE " + adminPrefix + "/keys/vk_protocol":
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, protocolKeyType)
	createConfig := protocolObject(t, typ, map[string]any{"name": "key", "enabled": true}, nil)
	null := protocolValue(t, typ, nil)
	created := protocolApply(t, server, null, createConfig, protocolPlan(t, server, protocolKeyType, null, createConfig, createConfig, nil))
	original := protocolFields(t, typ, created.NewState)
	if !original["id"].Equal(tftypes.NewValue(tftypes.String, "vk_protocol")) ||
		!original["token"].Equal(tftypes.NewValue(tftypes.String, "signed-once")) ||
		!original["enabled"].Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Fatal("create did not store the minted ID, credential, and enabled flag")
	}

	refreshed := protocolReadKey(t, server, created.NewState, created.Private)
	rename := map[string]any{"name": "renamed", "enabled": true}
	renamePlan := protocolPlan(t, server, protocolKeyType, refreshed.NewState,
		protocolObject(t, typ, rename, refreshed.NewState), protocolObject(t, typ, rename, nil), refreshed.Private)
	if len(renamePlan.RequiresReplace) != 1 ||
		!renamePlan.RequiresReplace[0].Equal(tftypes.NewAttributePath().WithAttributeName("name")) {
		t.Fatalf("changing name must require replacement, got %v", renamePlan.RequiresReplace)
	}

	disable := map[string]any{"name": "key", "enabled": false}
	disableConfig := protocolObject(t, typ, disable, nil)
	disablePlan := protocolPlan(t, server, protocolKeyType, refreshed.NewState,
		protocolObject(t, typ, disable, refreshed.NewState), disableConfig, refreshed.Private)
	if len(disablePlan.RequiresReplace) != 0 {
		t.Fatalf("disabling a key requires replacement at %v", disablePlan.RequiresReplace)
	}
	updated := protocolApply(t, server, refreshed.NewState, disableConfig, disablePlan)
	fields := protocolFields(t, typ, updated.NewState)
	if !fields["id"].Equal(original["id"]) || !fields["token"].Equal(original["token"]) ||
		!fields["enabled"].Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Fatal("disable failed to preserve the minted ID and credential or left the key enabled")
	}
	protocolDestroyKey(t, server, typ, updated.NewState, updated.Private)
	if posts.Load() != 1 || reads.Load() != 1 || patches.Load() != 1 || deletes.Load() != 1 {
		t.Fatalf("POSTs = %d, GETs = %d, PATCHes = %d, DELETEs = %d", posts.Load(), reads.Load(), patches.Load(), deletes.Load())
	}
}

func TestProtocolRecoveredKeyCanBeDestroyed(t *testing.T) {
	const pending = pendingMintPrefix + "protocol"
	var lookups, deletes atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + adminPrefix + "/operations/" + pending:
			lookups.Add(1)
			_, _ = fmt.Fprintf(w, `{"idempotency_key":%q,"state":"applied","status":201,"response":{"id":"vk_recovered"}}`, pending)
		case "GET " + adminPrefix + "/keys/vk_recovered":
			w.Header().Set("ETag", `"key.1"`)
			_, _ = io.WriteString(w, `{"id":"vk_recovered","name":"key","enabled":true,"state":"active","created_at":10,"allowed_pools":null,"group":null,"labels":{},"expires_at":null}`)
		case "DELETE " + adminPrefix + "/keys/vk_recovered":
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, protocolKeyType)
	prior := protocolObject(t, typ, map[string]any{"id": pending, "name": "key"}, nil)
	read := protocolReadKey(t, server, prior, nil)
	if len(read.Diagnostics) != 1 || read.Diagnostics[0].Severity != tfprotov6.DiagnosticSeverityWarning ||
		read.Diagnostics[0].Summary != "Recovered virtual key credential unavailable" {
		t.Fatalf("expected credential recovery warning, got %+v", read.Diagnostics)
	}
	fields := protocolFields(t, typ, read.NewState)
	if !fields["id"].Equal(tftypes.NewValue(tftypes.String, "vk_recovered")) || !fields["token"].IsNull() ||
		!fields["state"].Equal(tftypes.NewValue(tftypes.String, "active")) || len(read.Private) == 0 {
		t.Fatal("refresh did not persist the real key ID, metadata, and private ETag")
	}
	protocolDestroyKey(t, server, typ, read.NewState, read.Private)
	if lookups.Load() != 1 || deletes.Load() != 1 {
		t.Fatalf("receipt lookups = %d, DELETEs = %d", lookups.Load(), deletes.Load())
	}
}

func TestProtocolHookKindRequiresReplacement(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("hook planning made an unexpected request: %s %s", req.Method, req.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer gateway.Close()

	const typeName = "busbar_hook"
	server, typ := protocolResource(t, gateway.URL, typeName)
	prior := protocolObject(t, typ, map[string]any{"name": "observer", "module": "observer", "kind": "gate"}, nil)
	config := protocolObject(t, typ, map[string]any{"name": "observer", "module": "observer", "kind": "tap"}, nil)
	plan := protocolPlan(t, server, typeName, prior, config, config, nil)
	if len(plan.RequiresReplace) != 1 ||
		!plan.RequiresReplace[0].Equal(tftypes.NewAttributePath().WithAttributeName("kind")) {
		t.Fatalf("changing hook kind must require replacement, got %v", plan.RequiresReplace)
	}
}
