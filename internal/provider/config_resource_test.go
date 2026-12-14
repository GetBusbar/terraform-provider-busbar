package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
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
	models, ok := config["models"].(map[string]interface{})
	if !ok {
		t.Fatal("acceptance config is missing models")
	}
	model, ok := models["test-model"].(map[string]interface{})
	if !ok {
		t.Fatal("acceptance config is missing test-model")
	}
	model["max_concurrent"] = 2
	return initial, document()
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
