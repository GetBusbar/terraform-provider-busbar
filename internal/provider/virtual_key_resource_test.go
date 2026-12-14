package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// TestAccVirtualKeyResource exercises the full lifecycle of a virtual key against
// a live gateway: create (mints a once-shown token), read-back, import, then
// destroy (delete). Gated on TF_ACC and a reachable gateway with governance
// enabled (BUSBAR_ENDPOINT + BUSBAR_ADMIN_TOKEN).
func TestAccVirtualKeyResource(t *testing.T) {
	const address = "busbar_virtual_key.test"
	var id, token string
	resource.Test(t, resource.TestCase{
		CheckDestroy:             testAccCheckDestroyed("busbar_virtual_key", "keys", "id", true),
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Create + Read.
			{
				Config: `
provider "busbar" {}

resource "busbar_virtual_key" "test" {
  name          = "tfacc-key"
  allowed_pools = ["*"]
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr("busbar_virtual_key.test", "id",
						regexp.MustCompile(`^vk_[0-9a-f]+$`)),
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "name", "tfacc-key"),
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "enabled", "true"),
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "state", "active"),
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "allowed_pools.#", "1"),
					resource.TestCheckResourceAttrSet("busbar_virtual_key.test", "expires_at"),
					// The signed token is captured once at create.
					resource.TestCheckResourceAttrSet("busbar_virtual_key.test", "token"),
					func(state *terraform.State) error {
						rs, ok := state.RootModule().Resources[address]
						if !ok || rs == nil || rs.Primary == nil {
							return fmt.Errorf("missing primary state for %s", address)
						}
						id, token = rs.Primary.Attributes["id"], rs.Primary.Attributes["token"]
						return nil
					},
				),
			},
			// Disable in place (PATCH), keeping the key and its token.
			{
				Config: `
provider "busbar" {}

resource "busbar_virtual_key" "test" {
  name          = "tfacc-key"
  allowed_pools = ["*"]
  enabled       = false
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "enabled", "false"),
					resource.TestCheckResourceAttr("busbar_virtual_key.test", "state", "disabled"),
					func(state *terraform.State) error {
						rs, ok := state.RootModule().Resources[address]
						if !ok || rs == nil || rs.Primary == nil {
							return fmt.Errorf("missing primary state for %s", address)
						}
						if rs.Primary.Attributes["id"] != id || rs.Primary.Attributes["token"] != token {
							return fmt.Errorf("disabling the virtual key changed its identity or token")
						}
						return nil
					},
				),
			},
			// Import (the token is create-only, so it is not recovered).
			{
				ResourceName:            "busbar_virtual_key.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"token", "issued_public_id", "issued_secret"},
			},
		},
	})
}
