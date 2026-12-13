package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Failed creates can return partial state, but Terraform cannot persist unknowns.
func finalizePartialState(state *tfsdk.State, diagnostics *diag.Diagnostics) {
	raw, err := tftypes.Transform(state.Raw, func(_ *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if !value.IsKnown() {
			return tftypes.NewValue(value.Type(), nil), nil
		}
		return value, nil
	})
	if err != nil {
		diagnostics.AddError("Could not preserve partial state", "Resolve the reported operation before retrying creation.")
		return
	}
	state.Raw = raw
}
