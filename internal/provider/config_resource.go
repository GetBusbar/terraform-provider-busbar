package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure the resource satisfies the framework interfaces.
var (
	_ resource.Resource                = (*configResource)(nil)
	_ resource.ResourceWithConfigure   = (*configResource)(nil)
	_ resource.ResourceWithImportState = (*configResource)(nil)
)

// configSingletonID is the fixed import id for the one-of-a-kind config resource.
const (
	configSingletonID = "config"
	configETagState   = "config_etag"
)

// configResource is a GitOps singleton: it owns the running config document and
// applies it wholesale. POST /api/v1/admin/config/apply installs the document and
// bumps the config generation; GET /config surfaces that generation. The apply body
// is the full config document ({config, providers}) that busbar boots from — too
// broad to model as typed attributes, so the operator supplies it as a JSON
// string and this resource tracks the resulting config_version.
//
// Apply semantics: Create == apply, Update == re-apply. Because busbar has no
// "unapply", Delete is a documented no-op: it drops the resource from Terraform
// state without mutating the gateway (the running config stays live until the
// next apply/reload/restart).
type configResource struct {
	managedResource
}

// NewConfigResource is the resource factory registered on the provider.
func NewConfigResource() resource.Resource {
	return &configResource{}
}

// configModel maps busbar_config state.
type configModel struct {
	ID            types.String `tfsdk:"id"`
	Document      types.String `tfsdk:"document"`
	ConfigVersion types.Int64  `tfsdk:"config_version"`
}

// applyConfigView is the POST /config/apply response (busbar ConfigApplyView).
type applyConfigView struct {
	Applied       *bool    `json:"applied"`
	Note          string   `json:"note"`
	ReloadToApply []string `json:"reload_to_apply"`
}

// GET /config reports the durable generation alongside the schema version.
// Older gateways that omit config_generation use version for refresh.
type effectiveConfigView struct {
	ConfigGeneration *uint64 `json:"config_generation"`
	Version          *uint64 `json:"version"`
}

func (r *configResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_config"
}

func (r *configResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A GitOps singleton that owns the running busbar config and applies it wholesale " +
			"(POST /api/v1/admin/config/apply). Manage at most ONE of these per gateway. The document " +
			"is the full JSON config payload busbar boots from ({\"config\": {...}, \"providers\": {...}}); " +
			"applying it bumps config_version. Full documents are live-only and revert to disk plus overlay on reload or restart; persist changes in config.yaml. The gateway must allow mutations with a writable overlay. Destroying this " +
			"resource is a no-op on the gateway (there is no unapply); it only drops Terraform's tracking.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Fixed singleton id (always \"config\").",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"document": schema.StringAttribute{
				Required:  true,
				Sensitive: true,
				Description: "The full config apply document as a JSON string: {\"config\": {DeployCfg}, " +
					"\"providers\": {name: ProviderDef}}. The `config` key is required; `providers` is optional. " +
					"This is the write model (the boot-file shape), NOT the redacted read projection returned by GET /config.",
			},
			"config_version": schema.Int64Attribute{
				Computed:    true,
				Description: "Records the gateway's durable config_generation on both apply and refresh. Apply reads it from the response ETag or GET /config, and uses the readback version on older gateways that omit config_generation.",
			},
		},
	}
}

// apply returns whether to save state. An acknowledged apply can have an unknown generation.
func (r *configResource) apply(ctx context.Context, document, etag string, diags *diag.Diagnostics) (types.Int64, string, bool) {
	payload, err := json.Marshal(json.RawMessage(document))
	if err != nil {
		diags.AddError("Invalid config document", "document must be valid JSON")
		return types.Int64Null(), "", false
	}

	if err := r.client.lockConfigMutation(ctx); err != nil {
		diags.AddError("Config mutation interrupted", err.Error())
		return types.Int64Null(), "", false
	}
	defer r.client.unlockConfigMutation()

	r.client.invalidateHookNames()
	etag = r.client.resolveConfigETag(etag)
	if etag == "" {
		if current, err := r.client.do(ctx, http.MethodGet, "/config", nil); err == nil && current.StatusCode == http.StatusOK {
			etag = validETag(current.ETag)
		}
		if etag == "" {
			diags.AddError("Cannot establish config ETag before apply", "GET /api/v1/admin/config must succeed and return a strong ETag before the configuration can be applied.")
			return types.Int64Null(), "", false
		}
	}
	httpResp, err := r.client.doJSONIfMatch(ctx, http.MethodPost, "/config/apply", bytes.NewReader(payload), etag)
	if httpResp.versionConflict() {
		diags.AddError("Config changed since planning", "Refresh and create a new plan before applying the configuration.")
		return types.Int64Null(), "", false
	}
	if httpResp != nil && httpResp.StatusCode == http.StatusConflict && httpResp.errorMessage() == "conflict" {
		diags.AddError("Config apply refused by gateway policy", "Operator credentials are controlled by gateway file policy. Change them in config.yaml and reload the gateway configuration.")
		return types.Int64Null(), "", false
	}
	if httpResp == nil {
		diags.AddError("Failed to apply config", err.Error())
		return types.Int64Null(), "", false
	}
	if httpResp.StatusCode != http.StatusOK {
		diags.AddError("busbar rejected the config apply",
			fmt.Sprintf("POST /api/v1/admin/config/apply returned %d: %s", httpResp.StatusCode, httpResp.errorMessage()))
		return types.Int64Null(), "", false
	}

	acknowledged := validETag(httpResp.ETag)

	var view applyConfigView
	if err == nil {
		err = httpResp.decode(&view)
	}
	if err == nil && view.Applied != nil && !*view.Applied {
		diags.AddError("Config was not applied", "The gateway did not acknowledge applying the configuration.")
		return types.Int64Null(), "", false
	}
	r.client.recordConfigTransition(etag, acknowledged)
	if err != nil || view.Applied == nil {
		if nextConfigGeneration(etag, acknowledged) {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			version, observed, readErr := r.readConfig(recovery)
			if readErr == nil && observed == acknowledged {
				diags.AddWarning("Recovered config apply", "Gateway readback confirmed the applied configuration after an incomplete response. Check the affected gateway planes for any pending restart.")
				return types.Int64Value(version), acknowledged, true
			}
		}
		diags.AddError("Config apply acknowledged but readback could not confirm it", "The gateway returned HTTP 200 and may already have applied the configuration. Inspect GET /api/v1/admin/config and run terraform refresh before creating a new plan.")
		return types.Int64Null(), "", false
	}
	if len(view.ReloadToApply) > 0 {
		diags.AddWarning("Gateway restart required", "The configuration was applied, but affected plane sections require a gateway restart before they can serve traffic. Persist the configuration in config.yaml before restarting, because full config applies are live-only.")
	}
	if !nextConfigGeneration(etag, acknowledged) {
		acknowledged = ""
	}
	generation, hasGeneration := configETagGeneration(acknowledged)
	if !hasGeneration {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		live, observed, readErr := r.fetchConfig(recovery)
		cancel()
		if readErr == nil {
			observed = validETag(observed)
			if observed != "" {
				observedGeneration, _ := configETagGeneration(observed)
				if nextConfigGeneration(etag, observed) && (live.ConfigGeneration == nil || *live.ConfigGeneration == observedGeneration) {
					generation, hasGeneration = observedGeneration, true
					acknowledged = observed
					r.client.recordConfigTransition(etag, observed)
				}
			} else if prior, ok := configETagGeneration(etag); ok && live.ConfigGeneration != nil &&
				*live.ConfigGeneration > prior && *live.ConfigGeneration-prior == 1 {
				generation, hasGeneration = *live.ConfigGeneration, true
			}
		}
		if !hasGeneration {
			diags.AddError("Config applied, but durable config_generation could not be confirmed", "The gateway acknowledged the apply. Inspect GET /api/v1/admin/config and refresh Terraform state to confirm the generation before applying again.")
			return types.Int64Null(), "", true
		}
	}

	version, ok := signedInt64(generation)
	if !ok {
		diags.AddError("Invalid config apply generation", "The generation returned by the gateway exceeds the Terraform integer range.")
		return types.Int64Null(), "", false
	}
	return types.Int64Value(version), acknowledged, true
}

func configETagGeneration(etag string) (uint64, bool) {
	if !strongETag(etag) {
		return 0, false
	}
	deployment, value, found := strings.Cut(etag[1:len(etag)-1], ".")
	generation, err := strconv.ParseUint(value, 10, 64)
	return generation, found && strings.HasPrefix(deployment, "dep_") && err == nil
}

func (r *configResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var etag string
	if resp.Private != nil {
		raw, diags := resp.Private.GetKey(ctx, configETagState)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if len(raw) != 0 && (json.Unmarshal(raw, &etag) != nil || !strongETag(etag)) {
			resp.Diagnostics.AddError("Invalid stored config ETag", "Refresh and create a new plan before applying the configuration.")
			return
		}
	}
	next, saved := r.applyPlan(ctx, req.Plan, &resp.State, etag, &resp.Diagnostics)
	if saved && resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(context.WithoutCancel(ctx), configETagState, encodeETag(next))...)
	}
}

func (r *configResource) applyPlan(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, etag string, diags *diag.Diagnostics) (string, bool) {
	var model configModel
	diags.Append(plan.Get(ctx, &model)...)
	if diags.HasError() {
		return "", false
	}

	version, next, ok := r.apply(ctx, model.Document.ValueString(), etag, diags)
	if !ok {
		return "", false
	}
	model.ID = types.StringValue(configSingletonID)
	model.ConfigVersion = version
	stateDiags := state.Set(context.WithoutCancel(ctx), &model)
	diags.Append(stateDiags...)
	if version.IsNull() {
		finalizePartialState(state, diags)
	}
	return next, !stateDiags.HasError()
}

func (r *configResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state configModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The apply document is the operator's desired input, which the gateway does
	// not round-trip (GET /config is a redacted projection), so keep `document`
	// as-is and refresh only config_version — the observable effect of an apply.
	version, etag, err := r.readConfig(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read config", err.Error())
		return
	}
	if state.ID.IsNull() {
		state.ID = types.StringValue(configSingletonID)
	}
	state.ConfigVersion = types.Int64Value(version)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, configETagState, encodeETag(etag))...)
	}
}

func (r *configResource) readConfig(ctx context.Context) (int64, string, error) {
	view, etag, err := r.fetchConfig(ctx)
	if err != nil {
		return 0, "", err
	}
	etagGen, hasETagGen := configETagGeneration(etag)
	var raw uint64
	switch {
	case view.ConfigGeneration != nil:
		raw = *view.ConfigGeneration
		if hasETagGen && raw != etagGen {
			return 0, "", fmt.Errorf("gateway config_generation disagrees with config ETag")
		}
	case hasETagGen:
		raw = etagGen
	case view.Version != nil && etag == "":
		raw = *view.Version
	default:
		return 0, "", fmt.Errorf("the gateway omitted config_generation")
	}
	version, ok := signedInt64(raw)
	if !ok {
		return 0, "", fmt.Errorf("config_generation exceeds the Terraform integer range")
	}
	return version, validETag(etag), nil
}

func (r *configResource) fetchConfig(ctx context.Context) (effectiveConfigView, string, error) {
	var view effectiveConfigView
	response, err := r.client.do(ctx, http.MethodGet, "/config", nil)
	if err != nil {
		return view, "", err
	}
	if response.StatusCode != http.StatusOK {
		return view, "", fmt.Errorf("GET /api/v1/admin/config returned %d: %s", response.StatusCode, response.errorMessage())
	}
	err = response.decode(&view)
	return view, response.ETag, err
}

func (r *configResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	raw, diags := req.Private.GetKey(ctx, configETagState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	var etag string
	if json.Unmarshal(raw, &etag) != nil || !strongETag(etag) {
		resp.Diagnostics.AddError("Missing or invalid stored config ETag", "Refresh and create a new plan before applying the configuration.")
		return
	}
	next, saved := r.applyPlan(ctx, req.Plan, &resp.State, etag, &resp.Diagnostics)
	if saved && resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(context.WithoutCancel(ctx), configETagState, encodeETag(next))...)
	}
}

// Delete is a documented no-op: busbar has no "unapply". The running config stays
// live; only Terraform's tracking is dropped.
func (r *configResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

// ImportState adopts the singleton. The document cannot be recovered (GET /config
// is a redacted, non-round-trippable projection), so the operator must supply the
// matching `document` in config after import; only config_version is read live.
func (r *configResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != configSingletonID {
		resp.Diagnostics.AddError("Invalid config import ID", "The config singleton must be imported as config.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
