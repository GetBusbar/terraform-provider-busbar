package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// Reuse the exact disposable gateway config so applying the singleton preserves
// the signed hook, identity provider, and authentication signing key.
func testAccConfigDocuments(t *testing.T) (string, string) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC must be enabled for config acceptance")
	}
	data, err := os.ReadFile(os.Getenv("BUSBAR_TEST_CONFIG_FILE"))
	if err != nil {
		t.Fatalf("read BUSBAR_TEST_CONFIG_FILE: %v", err)
	}
	var config map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&config); err != nil {
		t.Fatalf("decode acceptance boot config: %v", err)
	}
	providersPath, ok := config["providers_file"].(string)
	if !ok || providersPath == "" {
		t.Fatal("acceptance config is missing providers_file")
	}
	providers, err := os.ReadFile(providersPath)
	if err != nil || !json.Valid(providers) {
		t.Fatalf("read JSON acceptance provider catalog: %v", err)
	}
	document := func() string {
		// Apply validates the proposed catalog independently; omission means empty.
		// Carry the exact boot catalog, keeping number tokens intact in both documents.
		payload, err := json.Marshal(map[string]interface{}{"config": config, "providers": json.RawMessage(providers)})
		if err != nil {
			t.Fatalf("encode acceptance config: %v", err)
		}
		return fmt.Sprintf("provider \"busbar\" {}\nresource \"busbar_config\" \"test\" {\n document = %s\n}\n", quoteConfigDocument(string(payload)))
	}
	initial := document()
	pools, ok := config["pools"].(map[string]interface{})
	if !ok {
		t.Fatal("acceptance config is missing pools")
	}
	models, ok := pools["models"].(map[string]interface{})
	if !ok {
		t.Fatal("acceptance config is missing pools.models")
	}
	model, ok := models["test-model"].(map[string]interface{})
	if !ok {
		t.Fatal("acceptance config is missing test-model")
	}
	next := int64(2)
	switch v := model["max_concurrent"].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil && n == 2 {
			next = 1
		}
	case float64:
		if v == 2 {
			next = 1
		}
	case int:
		if v == 2 {
			next = 1
		}
	case int64:
		if v == 2 {
			next = 1
		}
	}
	model["max_concurrent"] = next
	updated := document()
	if updated == initial {
		t.Fatal("updated acceptance config document did not differ from initial")
	}
	return initial, updated
}

func TestConfigDocumentsMatchGatewayScriptFixture(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "acceptance", "gateway.sh"))
	if err != nil {
		t.Fatalf("read gateway.sh: %v", err)
	}
	gatewayModelPattern := regexp.MustCompile(`pools:\s*\{\s*models:\s*\{\s*"test-model":\s*\{[^}]*max_concurrent:\s*1`)
	if !gatewayModelPattern.Match(script) {
		t.Fatal("scripts/acceptance/gateway.sh no longer matches pools.models[\"test-model\"].max_concurrent")
	}

	dir := t.TempDir()
	providersPath := filepath.Join(dir, "providers.json")
	if err := os.WriteFile(providersPath, []byte(`{"anthropic":{"protocol":"anthropic","base_url":"https://api.anthropic.com"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	bootConfig := map[string]interface{}{
		"config_version":     1,
		"providers_file":     providersPath,
		"listen":             "127.0.0.1:8080",
		"admin_listen":       "127.0.0.1:8081",
		"admin_require_mtls": false,
		"store":              map[string]interface{}{"module": "memory"},
		"plugins":            map[string]interface{}{"enabled": true, "dir": filepath.Join(dir, "plugins")},
		"providers":          map[string]interface{}{"anthropic": map[string]interface{}{"api_key": map[string]interface{}{"env": "ANTHROPIC_API_KEY"}}},
		"pools":              map[string]interface{}{"models": map[string]interface{}{"test-model": map[string]interface{}{"provider": "anthropic", "max_concurrent": 1}}},
		"hooks":              map[string]interface{}{"tfacc-fixture-proof": map[string]interface{}{"kind": "gate", "module": "tfacc-gate", "settings": map[string]interface{}{"threshold": 0.5}}},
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

	initialHCL, updatedHCL := testAccConfigDocuments(t)
	extractMaxConcurrent := func(hclText string) float64 {
		t.Helper()
		file, diags := hclsyntax.ParseConfig([]byte(hclText), "test.tf", hcl.InitialPos)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		body, ok := file.Body.(*hclsyntax.Body)
		if !ok || len(body.Blocks) != 2 {
			t.Fatalf("unexpected HCL structure in %s", hclText)
		}
		attr := body.Blocks[1].Body.Attributes["document"]
		if attr == nil {
			t.Fatal("missing document attribute")
		}
		val, diags := attr.Expr.Value(nil)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		var doc struct {
			Config struct {
				Pools struct {
					Models map[string]struct {
						MaxConcurrent float64 `json:"max_concurrent"`
					} `json:"models"`
				} `json:"pools"`
			} `json:"config"`
			Providers map[string]interface{} `json:"providers"`
		}
		if err := json.Unmarshal([]byte(val.AsString()), &doc); err != nil {
			t.Fatal(err)
		}
		if _, hasAnthropic := doc.Providers["anthropic"]; !hasAnthropic {
			t.Fatal("providers.anthropic missing from config document")
		}
		model, ok := doc.Config.Pools.Models["test-model"]
		if !ok {
			t.Fatal("config.pools.models.test-model missing from config document")
		}
		return model.MaxConcurrent
	}

	if got := extractMaxConcurrent(initialHCL); got != 1 {
		t.Fatalf("initial max_concurrent = %v, want 1", got)
	}
	if got := extractMaxConcurrent(updatedHCL); got != 2 {
		t.Fatalf("updated max_concurrent = %v, want 2", got)
	}
}

func quoteConfigDocument(document string) string {
	escaped := strings.NewReplacer("${", "$${", "%{", "%%{").Replace(document)
	return strconv.Quote(escaped)
}

func TestQuoteConfigDocumentPreservesHCLTemplateMarkers(t *testing.T) {
	const document = `{"config":{"literal":"${name} %{if}"}}`
	expr, diags := hclsyntax.ParseExpression([]byte(quoteConfigDocument(document)), "test.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	value, diags := expr.Value(nil)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	if got := value.AsString(); got != document {
		t.Fatalf("document = %q, want %q", got, document)
	}
}

// TestAccConfigResource exercises the GitOps singleton against a live gateway:
// apply (Create), read-back (config_version surfaced), re-apply (Update bumps the
// version), import, and destroy (a no-op that only drops tracking). Gated on
// TF_ACC + a reachable gateway. NOTE: this bumps config_version, so run it
// against a disposable gateway (the acceptance recipe container).
func TestAccConfigResource(t *testing.T) {
	initial, updated := testAccConfigDocuments(t)
	var appliedVersion int64
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Create == apply. An apply bumps the monotonic config_version to a
			// positive integer (exact value depends on prior applies on the gateway).
			{
				Config: initial,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("busbar_config.test", "id", "config"),
					resource.TestCheckResourceAttrWith("busbar_config.test", "config_version", func(value string) error {
						var err error
						appliedVersion, err = strconv.ParseInt(value, 10, 64)
						return err
					}),
					resource.TestMatchResourceAttr("busbar_config.test", "config_version",
						regexp.MustCompile(`^[1-9][0-9]*$`)),
				),
			},
			{
				Config: updated,
				Check: resource.TestCheckResourceAttrWith("busbar_config.test", "config_version", func(value string) error {
					version, err := strconv.ParseInt(value, 10, 64)
					if err != nil {
						return err
					}
					if version <= appliedVersion {
						return fmt.Errorf("config version did not increase after update")
					}
					return nil
				}),
			},
			// Import the singleton (document is not round-trippable, so ignore it).
			{
				ResourceName:            "busbar_config.test",
				ImportState:             true,
				ImportStateId:           "config",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"document"},
			},
		},
	})
}
