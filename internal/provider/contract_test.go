package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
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
		Reasons map[string]json.RawMessage `json:"x-busbar-reasons"`
	} `json:"components"`
}

type openAPISchema struct {
	Properties        map[string]json.RawMessage `json:"properties"`
	PatternProperties map[string]json.RawMessage `json:"patternProperties"`
}

type schemaMembers struct {
	names    map[string]bool
	patterns []*regexp.Regexp
}

func (m schemaMembers) contains(name string) bool {
	if m.names[name] {
		return true
	}
	for _, re := range m.patterns {
		if re.MatchString(name) {
			return true
		}
	}
	return false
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
func (d openAPIDocument) componentProperties(t *testing.T, name string) schemaMembers {
	t.Helper()
	raw, ok := d.Components.Schemas[name]
	if !ok {
		t.Fatalf("schema %s is not in the admin contract", name)
	}
	return schemaProperties(t, raw)
}

// requestProperties returns the property names of an operation's inline JSON body.
func (d openAPIDocument) requestProperties(t *testing.T, path, method string) schemaMembers {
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

func schemaProperties(t *testing.T, raw json.RawMessage) schemaMembers {
	t.Helper()
	var schema openAPISchema
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties) == 0 && len(schema.PatternProperties) == 0 {
		t.Fatal("schema declares no properties")
	}
	names := make(map[string]bool, len(schema.Properties))
	for name := range schema.Properties {
		names[name] = true
	}
	patterns := make([]*regexp.Regexp, 0, len(schema.PatternProperties))
	for pat := range schema.PatternProperties {
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatalf("invalid patternProperties regex %q: %v", pat, err)
		}
		patterns = append(patterns, re)
	}
	return schemaMembers{names: names, patterns: patterns}
}

// issuedProperties returns the member names of one CreatedKeyView.issued entry.
func issuedProperties(t *testing.T, doc openAPIDocument) schemaMembers {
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

func assertNamesInContract(t *testing.T, what string, names []string, contract schemaMembers) {
	t.Helper()
	for _, name := range names {
		if !contract.contains(name) {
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
func TestOpenAPIContract(t *testing.T) {
	doc := loadOpenAPI(t)
	keyNames := jsonNames(keyView{})
	assertNamesInContract(t, "created key view", append(slices.Clone(keyNames), "credentials"), doc.componentProperties(t, "CreatedKeyView"))
	refreshNames := slices.DeleteFunc(keyNames, func(name string) bool {
		return name == "token" || name == "issued"
	})
	assertNamesInContract(t, "key view", append(refreshNames, "credentials"), doc.componentProperties(t, "KeyView"))
	assertNamesInContract(t, "key rotation", jsonNames(keyRotationView{}), doc.componentProperties(t, "KeyRotationView"))
	assertNamesInContract(t, "hook view", jsonNames(hookView{}), doc.componentProperties(t, "HookView"))
	assertNamesInContract(t, "hook transport", jsonNames(hookTransport{}), doc.componentProperties(t, "HookTransportView"))
	assertNamesInContract(t, "info view", jsonNames(infoResponse{}), doc.componentProperties(t, "InfoView"))
	var infoSchema struct {
		Properties map[string]struct {
			Ref   string `json:"$ref"`
			Items struct {
				Ref string `json:"$ref"`
			} `json:"items"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(doc.Components.Schemas["InfoView"], &infoSchema); err != nil {
		t.Fatal(err)
	}
	buildSchema, ok := strings.CutPrefix(infoSchema.Properties["build"].Ref, "#/components/schemas/")
	if !ok {
		t.Fatal("InfoView.build does not reference a component schema")
	}
	assertNamesInContract(t, "info build", jsonNames(infoResponse{}.Build), doc.componentProperties(t, buildSchema))
	cryptoSchema, ok := strings.CutPrefix(infoSchema.Properties["crypto"].Ref, "#/components/schemas/")
	if !ok {
		t.Fatal("InfoView.crypto does not reference a component schema")
	}
	assertNamesInContract(t, "info crypto", jsonNames(infoResponse{}.Crypto), doc.componentProperties(t, cryptoSchema))
	warningSchema, ok := strings.CutPrefix(infoSchema.Properties["warnings"].Items.Ref, "#/components/schemas/")
	if !ok {
		t.Fatal("InfoView.warnings.items does not reference a component schema")
	}
	assertNamesInContract(t, "info warning", jsonNames(reflect.Zero(reflect.TypeOf(infoResponse{}.Warnings).Elem()).Interface()), doc.componentProperties(t, warningSchema))
	assertNamesInContract(t, "config apply view", jsonNames(applyConfigView{}), doc.componentProperties(t, "ConfigApplyView"))
	assertNamesInContract(t, "effective config view", jsonNames(effectiveConfigView{}), doc.componentProperties(t, "EffectiveConfigView"))
	assertNamesInContract(t, "operation receipt view", jsonNames(operationReceiptView{}), doc.componentProperties(t, "OperationView"))
	assertNamesInContract(t, "hook registry page", jsonNames(hookRegistryPageView{}), doc.componentProperties(t, "Page_HookView"))
	assertNamesInContract(t, "hook registry item", jsonNames(hookRegistryItemView{}), doc.componentProperties(t, "HookView"))
}

// The provider branches on the admin error envelope's code and reason, so their
// member names, the codes it matches and the reasons it compares against must
// all exist in the 1.6.0 contract; a rename would otherwise read back as "".
func TestAdminErrorEnvelopeMatchesContract(t *testing.T) {
	doc := loadOpenAPI(t)
	assertNamesInContract(t, "admin error", jsonNames(adminError{}), doc.componentProperties(t, "Error"))
	var envelope struct {
		Properties struct {
			Error json.RawMessage `json:"error"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(doc.Components.Schemas["Error"], &envelope); err != nil {
		t.Fatal(err)
	}
	assertNamesInContract(t, "admin error body", jsonNames(adminError{}.Error), schemaProperties(t, envelope.Properties.Error))
	var body struct {
		Properties struct {
			Code struct {
				Enum        []string `json:"enum"`
				KnownValues []string `json:"x-busbar-known-values"`
			} `json:"code"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(envelope.Properties.Error, &body); err != nil {
		t.Fatal(err)
	}
	codes := body.Properties.Code.KnownValues
	if len(codes) == 0 {
		codes = body.Properties.Code.Enum
	}
	if len(codes) == 0 {
		t.Fatal("Error.error.code declares no known values or enum")
	}
	for _, code := range []string{"version_conflict", "mutation_applied"} {
		if !slices.Contains(codes, code) {
			t.Errorf("error code %q the provider matches is not in the 1.6.0 admin contract", code)
		}
	}
	// Every contract code is surfaced by name; anything else is withheld.
	for _, code := range codes {
		raw, err := json.Marshal(map[string]map[string]string{"error": {"code": code}})
		if err != nil {
			t.Fatal(err)
		}
		if got := (&adminResponse{Body: raw}).errorMessage(); got != code {
			t.Errorf("errorMessage() for contract code %q = %q", code, got)
		}
	}
	for _, reason := range []string{"unknown_resource", "governance_off", "mutation_applied", "idempotency_in_flight"} {
		if _, ok := doc.Components.Reasons[reason]; !ok {
			t.Errorf("error reason %q the provider matches is not in components.x-busbar-reasons", reason)
		}
	}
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
