package provider

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// testAccCheckGateway reads the resource back from the gateway's admin API, by the identity
// Terraform recorded, and asserts the gateway itself holds the wanted members.
func testAccCheckGateway(resourceName, collection, identity string, want map[string]string) resource.TestCheckFunc {
	return func(state *terraform.State) error {
		item, ok := state.RootModule().Resources[resourceName]
		if !ok || item.Primary == nil {
			return fmt.Errorf("%s is not in state", resourceName)
		}
		id := item.Primary.Attributes[identity]
		if id == "" {
			return fmt.Errorf("%s has no %s in state", resourceName, identity)
		}
		var view map[string]any
		status, err := adminGet("/"+collection+"/"+url.PathEscape(id), &view)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("gateway GET /%s/%s answered HTTP %d", collection, id, status)
		}
		for member, value := range want {
			got, present := view[member]
			if !present {
				return fmt.Errorf("gateway %s %s has no member %q", collection, id, member)
			}
			if fmt.Sprint(got) != value {
				return fmt.Errorf("gateway %s %s: %s = %v, want %s", collection, id, member, got, value)
			}
		}
		return nil
	}
}
