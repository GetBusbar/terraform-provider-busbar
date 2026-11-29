package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// openAPIPath is the busbar admin contract the provider is written against: a
// verbatim copy of the engine's published 1.6.0 openapi.json.
const openAPIPath = "../../api/openapi.json"

type openAPIDocument struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

type openAPISchema struct {
	Properties        map[string]json.RawMessage `json:"properties"`
	PatternProperties map[string]json.RawMessage `json:"patternProperties"`
}

type openAPIOperation struct {
	RequestBody struct {
		Content map[string]struct {
			Schema json.RawMessage `json:"schema"`
		} `json:"content"`
	} `json:"requestBody"`
}

func loadOpenAPI(t *testing.T) openAPIDocument {
	t.Helper()
	raw, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc openAPIDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != "1.6.0" {
		t.Fatalf("vendored admin contract is %q, want 1.6.0", doc.Info.Version)
	}
	return doc
}

// componentProperties returns the property names of a named component schema.
func (d openAPIDocument) componentProperties(t *testing.T, name string) map[string]bool {
	t.Helper()
	raw, ok := d.Components.Schemas[name]
	if !ok {
		t.Fatalf("schema %s is not in the admin contract", name)
	}
	return schemaProperties(t, raw)
}

// requestProperties returns the property names of an operation's inline JSON body.
func (d openAPIDocument) requestProperties(t *testing.T, path, method string) map[string]bool {
	t.Helper()
	raw, ok := d.Paths[path][method]
	if !ok {
		t.Fatalf("%s %s is not in the admin contract", method, path)
	}
	var op openAPIOperation
	if err := json.Unmarshal(raw, &op); err != nil {
		t.Fatal(err)
	}
	body, ok := op.RequestBody.Content["application/json"]
	if !ok {
		t.Fatalf("%s %s has no JSON request body", method, path)
	}
	return schemaProperties(t, body.Schema)
}

func schemaProperties(t *testing.T, raw json.RawMessage) map[string]bool {
	t.Helper()
	var schema openAPISchema
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties) == 0 {
		t.Fatal("schema declares no properties")
	}
	names := make(map[string]bool, len(schema.Properties))
	for name := range schema.Properties {
		names[name] = true
	}
	// A member a pattern admits (the plane grants, allowed_<root term>) is kept as "~<pattern>".
	for pattern := range schema.PatternProperties {
		names["~"+pattern] = true
	}
	return names
}

// issuedProperties returns the member names of one CreatedKeyView.issued entry.
func issuedProperties(t *testing.T, doc openAPIDocument) map[string]bool {
	t.Helper()
	var created struct {
		Properties struct {
			Issued struct {
				Items json.RawMessage `json:"items"`
			} `json:"issued"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(doc.Components.Schemas["CreatedKeyView"], &created); err != nil {
		t.Fatal(err)
	}
	return schemaProperties(t, created.Properties.Issued.Items)
}

// jsonNames lists the JSON member names a wire struct reads or writes.
func jsonNames(v any) []string {
	typ := reflect.TypeOf(v)
	var names []string
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func assertNamesInContract(t *testing.T, what string, names []string, contract map[string]bool) {
	t.Helper()
	for _, name := range names {
		if !contract[name] && !admittedByPattern(name, contract) {
			t.Errorf("%s member %q is not in the 1.6.0 admin contract", what, name)
		}
	}
}

// Every request member the provider writes must exist in the 1.6.0 contract: the
// admin bodies are deny_unknown_fields, so a stale member is a refused request.
func TestRequestBodiesMatchAdminContract(t *testing.T) {
	doc := loadOpenAPI(t)
	assertNamesInContract(t, "POST /keys", jsonNames(createKeyReq{}), doc.componentProperties(t, "CreateKeyReq"))
	assertNamesInContract(t, "PATCH /keys/{id}", jsonNames(updateKeyReq{}), doc.componentProperties(t, "UpdateKeyReq"))
	assertNamesInContract(t, "issued credential", jsonNames(issuedCredential{}), issuedProperties(t, doc))
	assertNamesInContract(t, "hook config", jsonNames(hookCfg{}), doc.componentProperties(t, "ConfigInputHook"))
	assertNamesInContract(t, "POST /hooks", jsonNames(registerHookReq{}), doc.requestProperties(t, "/api/v1/admin/hooks", "post"))
	assertNamesInContract(t, "PUT /hooks/{name}", jsonNames(putHookReq{}), doc.requestProperties(t, "/api/v1/admin/hooks/{name}", "put"))
}

// Every response member the provider reads must exist in the 1.6.0 contract, or
// the provider silently records a zero value for a field the gateway never sends.
func TestResponseViewsMatchAdminContract(t *testing.T) {
	doc := loadOpenAPI(t)
	assertNamesInContract(t, "key view", jsonNames(keyView{}), doc.componentProperties(t, "CreatedKeyView"))
	assertNamesInContract(t, "hook view", jsonNames(hookView{}), doc.componentProperties(t, "HookView"))
	assertNamesInContract(t, "hook transport", jsonNames(hookTransport{}), doc.componentProperties(t, "HookTransportView"))
	assertNamesInContract(t, "info view", jsonNames(infoResponse{}), doc.componentProperties(t, "InfoView"))
	assertNamesInContract(t, "config apply view", jsonNames(applyConfigView{}), doc.componentProperties(t, "ConfigApplyView"))
	assertNamesInContract(t, "effective config view", jsonNames(effectiveConfigView{}), doc.componentProperties(t, "EffectiveConfigView"))
}

// 1.6.0 accepts the admin credential only as Authorization: Bearer and refuses
// x-admin-token with a 401.
func TestAdminRequestsUseBearerCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer credential" || r.Header.Get("x-admin-token") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	resp, err := newAdminClient(server.URL, "credential", server.Client()).do(context.Background(), http.MethodGet, "/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("admin credential not sent as a bearer token (HTTP %d)", resp.StatusCode)
	}
}

// admittedByPattern reports whether a patternProperties entry of the contract admits name.
func admittedByPattern(name string, contract map[string]bool) bool {
	for key := range contract {
		if pattern, ok := strings.CutPrefix(key, "~"); ok && regexp.MustCompile(pattern).MatchString(name) {
			return true
		}
	}
	return false
}
