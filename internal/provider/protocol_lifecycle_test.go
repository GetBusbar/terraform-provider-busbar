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
	"regexp"
	"strings"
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

func protocolApply(t *testing.T, server tfprotov6.ProviderServer, typeName string, prior, config *tfprotov6.DynamicValue, plan *tfprotov6.PlanResourceChangeResponse) *tfprotov6.ApplyResourceChangeResponse {
	t.Helper()
	applied, err := server.ApplyResourceChange(context.Background(), &tfprotov6.ApplyResourceChangeRequest{
		TypeName: typeName, PriorState: prior, Config: config, PlannedState: plan.PlannedState,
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
	applied := protocolApply(t, server, protocolKeyType, prior, null, plan)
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
	created := protocolApply(t, server, protocolKeyType, null, createConfig, protocolPlan(t, server, protocolKeyType, null, createConfig, createConfig, nil))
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
	updated := protocolApply(t, server, protocolKeyType, refreshed.NewState, disableConfig, disablePlan)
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

func TestProtocolImportedHookGrantReplacement(t *testing.T) {
	const typeName = "busbar_hook"
	for _, tc := range []struct {
		name, groups, signals, keys string
		settings                    any
		wantError                   string
	}{
		{"restricted callers", `["staff"]`, `[]`, `["threshold"]`, nil, "Hook caller groups cannot be preserved"},
		{"restricted callers with explicit settings", `["staff"]`, `[]`, `["threshold"]`, `{"threshold":1}`, "Hook caller groups cannot be preserved"},
		{"signals only", `[]`, `["candidate_route_cost"]`, `[]`, nil, "Hook signals cannot be preserved"},
		{"signals with explicit settings", `[]`, `["candidate_latency_p95_ms"]`, `["threshold"]`, `{"threshold":1}`, "Hook signals cannot be preserved"},
		{"redacted settings", `[]`, `[]`, `["threshold"]`, nil, "Hook settings cannot be recovered"},
		{"unknown settings", `[]`, `[]`, `["threshold"]`, tftypes.UnknownValue, "Hook settings cannot be recovered"},
		{"explicit settings", `[]`, `[]`, `["threshold"]`, `{"threshold":1}`, ""},
		{"empty hook", `[]`, `[]`, `[]`, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("ETag", hookGeneration7)
				_, _ = io.WriteString(w, strings.NewReplacer(
					`"groups":[]`, `"groups":`+tc.groups,
					`"signals":[]`, `"signals":`+tc.signals,
					`"settings_keys":["threshold"]`, `"settings_keys":`+tc.keys,
				).Replace(observerView))
			}))
			defer gateway.Close()

			server, typ := protocolResource(t, gateway.URL, typeName)
			// ImportState passes only the hook name through to Read.
			read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
				TypeName: typeName, CurrentState: protocolObject(t, typ, map[string]any{"name": "observer"}, nil),
			})
			if err != nil {
				t.Fatal(err)
			}
			requireProtocolSuccess(t, read.Diagnostics)
			fields := map[string]any{"name": "observer", "module": "observer", "kind": "gate", "prompt": "no", "settings": tc.settings}
			plan, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName: typeName, PriorState: read.NewState, PriorPrivate: read.Private,
				Config: protocolObject(t, typ, fields, nil), ProposedNewState: protocolObject(t, typ, fields, read.NewState),
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantError != "" {
				for _, diagnostic := range plan.Diagnostics {
					if diagnostic.Severity == tfprotov6.DiagnosticSeverityError && diagnostic.Summary == tc.wantError {
						return
					}
				}
				t.Fatalf("expected replacement to fail with %q, got %v", tc.wantError, plan.Diagnostics)
			}
			requireProtocolSuccess(t, plan.Diagnostics)
			if len(plan.RequiresReplace) != 1 || !plan.RequiresReplace[0].Equal(tftypes.NewAttributePath().WithAttributeName("prompt")) {
				t.Fatalf("expected prompt replacement, got %v", plan.RequiresReplace)
			}
		})
	}
}

func TestProtocolHookReplacementRequiresExplicitGrants(t *testing.T) {
	const typeName = "busbar_hook"
	defaults := strings.NewReplacer(
		`"prompt":"ro"`, `"prompt":"no"`,
		`"settings_keys":["threshold"]`, `"settings_keys":[]`,
	).Replace(observerView)
	for _, attribute := range []struct {
		name, defaultJSON, liveJSON string
		defaultValue, liveValue     any
	}{
		{"global", `"global":false`, `"global":true`, false, true},
		{"prompt", `"prompt":"no"`, `"prompt":"ro"`, "no", "ro"},
		{"user", `"user":"no"`, `"user":"ro"`, "no", "ro"},
	} {
		elevated := strings.Replace(defaults, attribute.defaultJSON, attribute.liveJSON, 1)
		for _, tc := range []struct {
			name, view string
			configured any // nil omits the attribute
			wantError  bool
		}{
			{"omitted", elevated, nil, true},
			{"unknown", elevated, tftypes.UnknownValue, true},
			{"explicitly preserved", elevated, attribute.liveValue, false},
			{"explicit default", elevated, attribute.defaultValue, false},
			{"omitted at default", defaults, nil, false},
		} {
			t.Run(attribute.name+"/"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks/observer" {
						t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.Header().Set("ETag", hookGeneration7)
					_, _ = io.WriteString(w, tc.view)
				}))
				defer gateway.Close()

				server, typ := protocolResource(t, gateway.URL, typeName)
				read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
					TypeName: typeName, CurrentState: protocolObject(t, typ, map[string]any{"name": "observer"}, nil),
				})
				if err != nil {
					t.Fatal(err)
				}
				requireProtocolSuccess(t, read.Diagnostics)
				fields := map[string]any{"name": "renamed", "module": "observer", "kind": "gate"}
				if tc.configured != nil {
					fields[attribute.name] = tc.configured
				}
				plan, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
					TypeName: typeName, PriorState: read.NewState, PriorPrivate: read.Private,
					Config: protocolObject(t, typ, fields, nil), ProposedNewState: protocolObject(t, typ, fields, read.NewState),
				})
				if err != nil {
					t.Fatal(err)
				}
				if tc.wantError {
					want := tftypes.NewAttributePath().WithAttributeName(attribute.name)
					for _, diagnostic := range plan.Diagnostics {
						if diagnostic.Severity == tfprotov6.DiagnosticSeverityError && want.Equal(diagnostic.Attribute) {
							return
						}
					}
					t.Fatalf("expected replacement to fail with an error on %s, got %v", attribute.name, plan.Diagnostics)
				}
				requireProtocolSuccess(t, plan.Diagnostics)
				renamed := tftypes.NewAttributePath().WithAttributeName("name")
				for _, replaced := range plan.RequiresReplace {
					if replaced.Equal(renamed) {
						return
					}
				}
				t.Fatalf("expected name replacement, got %v", plan.RequiresReplace)
			})
		}
	}
}

func TestProtocolHookPriorityUpdatesInPlace(t *testing.T) {
	const typeName = "busbar_hook"
	const viewFmt = `{"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"prompt":"rw","user":"ro","priority":%d,"on_error":%q,"on_empty":null,"timeout_ms":%d,"default":%t,"global":false,"phase":[],"fires_at":[],"attachments":[],"groups":[],"signals":[],"settings_keys":[]}`

	var puts atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost || req.Method == http.MethodDelete {
			t.Errorf("priority update attempted replacement with %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch req.Method + " " + req.URL.Path {
		case "GET " + adminPrefix + "/hooks/observer":
			w.Header().Set("ETag", hookGeneration7)
			_, _ = fmt.Fprintf(w, viewFmt, 3, "reject", 250, true)
		case "PUT " + adminPrefix + "/hooks/observer":
			puts.Add(1)
			if got := req.Header.Get("If-Match"); got != hookGeneration7 {
				t.Errorf("PUT If-Match = %q, want %q", got, hookGeneration7)
			}
			var payload struct {
				Config struct {
					Priority  int64  `json:"priority"`
					Prompt    string `json:"prompt"`
					User      string `json:"user"`
					TimeoutMS uint64 `json:"timeout_ms"`
					OnError   string `json:"on_error"`
					Default   bool   `json:"default"`
				} `json:"config"`
			}
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Errorf("decode PUT request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if cfg := payload.Config; cfg.Priority != 9 || cfg.Prompt != "rw" || cfg.User != "ro" ||
				cfg.TimeoutMS != 1 || cfg.OnError != "nothing" || cfg.Default {
				t.Errorf("PUT sent unexpected config: %+v", cfg)
			}
			w.Header().Set("ETag", hookGeneration8)
			_, _ = fmt.Fprintf(w, viewFmt, payload.Config.Priority, payload.Config.OnError, payload.Config.TimeoutMS, payload.Config.Default)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, typeName)
	prior := protocolObject(t, typ, map[string]any{"name": "observer", "settings": "{}"}, nil)
	refreshed, err := server.ReadResource(context.Background(), &tfprotov6.ReadResourceRequest{
		TypeName: typeName, CurrentState: prior,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, refreshed.Diagnostics)
	before := protocolFields(t, typ, refreshed.NewState)

	edit := map[string]any{"name": "observer", "module": "observer", "kind": "gate", "priority": 9}
	config := protocolObject(t, typ, edit, nil)
	proposed := protocolObject(t, typ, edit, refreshed.NewState)
	plan := protocolPlan(t, server, typeName, refreshed.NewState, proposed, config, refreshed.Private)
	if len(plan.RequiresReplace) != 0 {
		t.Fatalf("changing hook priority requires replacement at %v", plan.RequiresReplace)
	}
	planVal, err := plan.PlannedState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	var planned map[string]tftypes.Value
	if err := planVal.As(&planned); err != nil {
		t.Fatal(err)
	}
	if !planned["on_error"].Equal(tftypes.NewValue(tftypes.String, "nothing")) ||
		!planned["default"].Equal(tftypes.NewValue(tftypes.Bool, false)) ||
		planned["timeout_ms"].IsNull() || !planned["timeout_ms"].IsKnown() {
		t.Fatalf("omitting on_error/default/timeout_ms did not plan static defaults: on_error=%s default=%s timeout_ms=%s", planned["on_error"], planned["default"], planned["timeout_ms"])
	}

	applied := protocolApply(t, server, typeName, refreshed.NewState, config, plan)
	after := protocolFields(t, typ, applied.NewState)
	if !after["name"].Equal(before["name"]) ||
		!after["prompt"].Equal(before["prompt"]) || !after["user"].Equal(before["user"]) ||
		!after["priority"].Equal(tftypes.NewValue(tftypes.Number, 9)) ||
		!after["on_error"].Equal(planned["on_error"]) ||
		!after["timeout_ms"].Equal(planned["timeout_ms"]) ||
		!after["default"].Equal(planned["default"]) {
		t.Fatal("update did not set priority to 9, apply omitted defaults, and preserve the hook identity and grants")
	}
	if got := puts.Load(); got != 1 {
		t.Fatalf("PUT requests = %d, want 1", got)
	}
}

func TestProtocolVirtualKeyImportExampleHasNoReplacementPlan(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "resources", "busbar_virtual_key", "resource.tf"))
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	inResource := false
	stringAssign := regexp.MustCompile(`^\s*([a-z_]+)\s*=\s*"([^"]*)"\s*$`)
	listAssign := regexp.MustCompile(`^\s*([a-z_]+)\s*=\s*\[(.*)\]\s*$`)
	quotedItem := regexp.MustCompile(`"([^"]*)"`)
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, `resource "busbar_virtual_key"`) {
			inResource = true
			continue
		}
		if !inResource {
			continue
		}
		if trimmed == "}" {
			break
		}
		if m := stringAssign.FindStringSubmatch(line); m != nil {
			fields[m[1]] = m[2]
		} else if m := listAssign.FindStringSubmatch(line); m != nil {
			var elems []tftypes.Value
			for _, item := range quotedItem.FindAllStringSubmatch(m[2], -1) {
				elems = append(elems, tftypes.NewValue(tftypes.String, item[1]))
			}
			fields[m[1]] = elems
		}
	}
	if fields["name"] != "checkout-service" || fields["group"] != "engineering" {
		t.Fatalf("failed to parse virtual key example attributes: %#v", fields)
	}

	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/keys/vk_0123456789abcdef" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("ETag", `"key.1"`)
		_, _ = io.WriteString(w, `{"id":"vk_0123456789abcdef","name":"checkout-service","group":"engineering","allowed_pools":["smart"],"labels":{},"enabled":true,"state":"active","created_at":1700000000,"expires_at":1707776000}`)
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, protocolKeyType)
	imported, err := server.ImportResourceState(context.Background(), &tfprotov6.ImportResourceStateRequest{
		TypeName: protocolKeyType, ID: "vk_0123456789abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, imported.Diagnostics)
	if len(imported.ImportedResources) != 1 {
		t.Fatalf("expected 1 imported resource, got %d", len(imported.ImportedResources))
	}
	refreshed := protocolReadKey(t, server, imported.ImportedResources[0].State, imported.ImportedResources[0].Private)
	config := protocolObject(t, typ, fields, nil)
	proposed := protocolObject(t, typ, fields, refreshed.NewState)
	plan := protocolPlan(t, server, protocolKeyType, refreshed.NewState, proposed, config, refreshed.Private)
	if len(plan.RequiresReplace) != 0 {
		t.Fatalf("importing a key matching the documented example planned replacement at %v", plan.RequiresReplace)
	}
}

func TestProtocolImportedHookWithoutSettingsUpdatesWithoutPlanInconsistency(t *testing.T) {
	var puts atomic.Int32
	onEmptyJSON := `"weighted"`
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodGet && req.URL.Path == adminPrefix+"/hooks/gate-empty":
			w.Header().Set("ETag", `"cfg.1"`)
			_, _ = fmt.Fprintf(w, `{"prompt":"no","user":"no","priority":0,"on_error":"nothing","timeout_ms":50,"global":false,"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[],"name":"gate-empty","kind":"gate","transport":{"kind":"plugin","target":"tfacc-gate"},"phase":[],"on_empty":%s,"default":false}`, onEmptyJSON)
		case req.Method == http.MethodPut && req.URL.Path == adminPrefix+"/hooks/gate-empty":
			puts.Add(1)
			// Settings ride inside config, so assert at that nesting level.
			var body struct {
				Config map[string]json.RawMessage `json:"config"`
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Errorf("decode hook PUT body: %v", err)
			}
			if body.Config == nil {
				t.Error("hook PUT body has no config object")
			}
			if settings, hasSettings := body.Config["settings"]; hasSettings {
				t.Errorf("expected omitted config.settings on PUT, got %s", settings)
			}
			onEmptyJSON = `null`
			w.Header().Set("ETag", `"cfg.2"`)
			_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"nothing","timeout_ms":50,"global":false,"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[],"name":"gate-empty","kind":"gate","transport":{"kind":"plugin","target":"tfacc-gate"},"phase":[],"on_empty":null,"default":false}`)
		default:
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, "busbar_hook")
	imported, err := server.ImportResourceState(context.Background(), &tfprotov6.ImportResourceStateRequest{
		TypeName: "busbar_hook", ID: "gate-empty",
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, imported.Diagnostics)
	readResp, err := server.ReadResource(context.Background(), &tfprotov6.ReadResourceRequest{
		TypeName:     "busbar_hook",
		CurrentState: imported.ImportedResources[0].State,
		Private:      imported.ImportedResources[0].Private,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, readResp.Diagnostics)

	// Config omits on_empty and settings; every other field matches live state.
	// ProposedNewState carries prior values for omitted Optional+Computed fields,
	// so the diff is introduced solely by nullWhenOmittedStringModifier on on_empty,
	// leaving planned settings as a known null rather than unknown.
	fields := map[string]any{
		"name":       "gate-empty",
		"kind":       "gate",
		"module":     "tfacc-gate",
		"timeout_ms": int64(50),
		"on_error":   "nothing",
		"priority":   int64(0),
		"prompt":     "no",
		"user":       "no",
	}
	config := protocolObject(t, typ, fields, nil)
	proposed := protocolObject(t, typ, fields, readResp.NewState)
	plan := protocolPlan(t, server, "busbar_hook", readResp.NewState, proposed, config, readResp.Private)
	plannedFields := protocolFields(t, typ, plan.PlannedState)
	if !plannedFields["settings"].IsNull() {
		t.Fatalf("expected planned settings to stay null when on_empty modifier creates the only diff, got %s", plannedFields["settings"])
	}
	if !plannedFields["on_empty"].IsNull() {
		t.Fatalf("expected planned on_empty to be null, got %s", plannedFields["on_empty"])
	}

	applied := protocolApply(t, server, "busbar_hook", readResp.NewState, config, plan)
	if puts.Load() != 1 {
		t.Fatalf("expected 1 PUT, got %d", puts.Load())
	}
	stateFields := protocolFields(t, typ, applied.NewState)
	if !stateFields["settings"].IsNull() {
		t.Fatalf("expected settings to remain null after update, got %s", stateFields["settings"])
	}
	if !stateFields["on_empty"].IsNull() {
		t.Fatalf("expected on_empty to be null after update, got %s", stateFields["on_empty"])
	}
}

func TestProtocolConfigDestroyIsNoOpWithoutHTTP(t *testing.T) {
	var calls atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		t.Errorf("unexpected HTTP request during busbar_config destroy: %s %s", req.Method, req.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer gateway.Close()

	server, typ := protocolResource(t, gateway.URL, "busbar_config")
	prior := protocolObject(t, typ, map[string]any{
		"id":             "config",
		"document":       `{"config":{"config_version":1}}`,
		"config_version": int64(7),
	}, nil)
	nullVal := protocolValue(t, typ, nil)
	applied, err := server.ApplyResourceChange(context.Background(), &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "busbar_config",
		PriorState:   prior,
		PlannedState: nullVal,
		Config:       nullVal,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireProtocolSuccess(t, applied.Diagnostics)
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on destroy, got %d", calls.Load())
	}
	newVal, err := applied.NewState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	if !newVal.IsNull() {
		t.Fatalf("expected null state after destroy, got %s", newVal)
	}
}
