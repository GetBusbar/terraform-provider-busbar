package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConfigRejectsNullDocumentWithGenerationETag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.42"`)
		_, _ = io.WriteString(w, "null")
	}))
	defer server.Close()
	var r configResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	if _, _, err := r.readConfig(context.Background()); err == nil {
		t.Fatal("null config was interpreted as a document with an omitted generation")
	}
}

func TestWireStringCollectionsRejectNullElements(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		dst        any
	}{
		{"auth modules", `{"build":{"auth_modules":[null]}}`, &infoResponse{}},
		{"hook plugins", `{"build":{"hook_plugins":["a",null]}}`, &infoResponse{}},
		{"hook phase", `{"phase":[null]}`, &hookView{}},
		{"hook groups", `{"groups":[null]}`, &hookView{}},
		{"hook signals", `{"signals":[null]}`, &hookView{}},
		{"hook settings keys", `{"settings_keys":[null]}`, &hookView{}},
		{"hook fires at", `{"fires_at":[null]}`, &hookView{}},
		{"pools", `{"allowed_pools":[null]}`, &keyView{}},
		{"labels", `{"labels":{"team":null}}`, &keyView{}},
		{"reload planes", `{"reload_to_apply":[null]}`, &applyConfigView{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(tc.body), tc.dst); err == nil {
				t.Fatal("decoded a null element as an empty string")
			}
		})
	}
}

func TestKeyCollectionDecodePreservesPartialMint(t *testing.T) {
	var view keyView
	err := json.Unmarshal([]byte(`{"labels":{"team":null},"id":"vk_partial","token":"once","rotation":{"generation":"7"}}`), &view)
	if err == nil || view.ID != "vk_partial" || view.Token == nil || *view.Token != "once" || view.generation() != "7" {
		t.Fatal("expected a malformed label diagnostic with the partial mint retained")
	}
}
