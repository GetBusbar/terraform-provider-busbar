package provider

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestAccVirtualKeyResource exercises the full lifecycle of a virtual key against
// a live gateway: create (mints a once-shown token), read-back, import, then
// destroy (delete). Gated on TF_ACC and a reachable gateway with governance
// enabled (BUSBAR_ENDPOINT + BUSBAR_ADMIN_TOKEN).
func TestAccVirtualKeyResource(t *testing.T) {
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
					testAccCheckGateway("busbar_virtual_key.test", "keys", "id", map[string]string{"name": "tfacc-key", "enabled": "true", "state": "active"}),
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
					testAccCheckGateway("busbar_virtual_key.test", "keys", "id", map[string]string{"enabled": "false", "state": "disabled"}),
					resource.TestCheckResourceAttrSet("busbar_virtual_key.test", "token"),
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
