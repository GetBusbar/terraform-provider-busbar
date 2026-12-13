package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const virtualKeysPath = "/keys"

func virtualKeyPath(id string) string {
	return virtualKeysPath + "/" + url.PathEscape(id)
}

// Ensure the resource satisfies the framework interfaces.
var (
	_ resource.Resource                   = (*virtualKeyResource)(nil)
	_ resource.ResourceWithConfigure      = (*virtualKeyResource)(nil)
	_ resource.ResourceWithImportState    = (*virtualKeyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*virtualKeyResource)(nil)
	_ resource.ResourceWithUpgradeState   = (*virtualKeyResource)(nil)
)

// virtualKeyResource manages a busbar virtual key: POST /api/v1/admin/keys mints
// one (returning the signed token, and any issued credential, exactly once),
// GET /keys/{id} refreshes its metadata, PATCH /keys/{id} changes its group
// binding and enabled flag in place, and DELETE /keys/{id} deletes it.
type virtualKeyResource struct {
	managedResource
}

// NewVirtualKeyResource is the resource factory registered on the provider.
func NewVirtualKeyResource() resource.Resource {
	return &virtualKeyResource{}
}

// virtualKeyModel maps busbar_virtual_key state (schema version 1). The token
// and the issued secret are Sensitive and only ever populated at create: no
// read returns them, so they are preserved across refreshes.
type virtualKeyModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	AllowedPools   types.List   `tfsdk:"allowed_pools"`
	Group          types.String `tfsdk:"group"`
	Labels         types.Map    `tfsdk:"labels"`
	ExpiresIn      types.String `tfsdk:"expires_in"`
	ExpiresAt      types.Int64  `tfsdk:"expires_at"`
	Issue          types.String `tfsdk:"issue"`
	Enabled        types.Bool   `tfsdk:"enabled"`
	State          types.String `tfsdk:"state"`
	CreatedAt      types.Int64  `tfsdk:"created_at"`
	Token          types.String `tfsdk:"token"`
	IssuedPublicID types.String `tfsdk:"issued_public_id"`
	IssuedSecret   types.String `tfsdk:"issued_secret"`
}

// createKeyReq is the POST /keys body (busbar CreateKeyReq).
type createKeyReq struct {
	Name         string            `json:"name"`
	AllowedPools *[]string         `json:"allowed_pools,omitempty"`
	Group        *string           `json:"group,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	ExpiresIn    *string           `json:"expires_in,omitempty"`
	ExpiresAt    *int64            `json:"expires_at,omitempty"`
	Issue        []string          `json:"issue,omitempty"`
}

// updateKeyReq is the PATCH /keys/{id} body (busbar UpdateKeyReq). Absent
// members are left unchanged.
type updateKeyReq struct {
	Enabled *bool `json:"enabled,omitempty"`
	// A nil outer pointer omits group. A nil inner pointer explicitly unbinds it.
	Group **string `json:"group,omitempty"`
}

// keyView is the GET/PATCH metadata response (busbar KeyView) plus the
// create-only members of the POST response (busbar CreatedKeyView).
type keyView struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	State        string             `json:"state"`
	AllowedPools []string           `json:"allowed_pools"`
	Group        *string            `json:"group"`
	Labels       map[string]string  `json:"labels"`
	Enabled      bool               `json:"enabled"`
	CreatedAt    uint64             `json:"created_at"`
	ExpiresAt    *uint64            `json:"expires_at"`
	Token        *string            `json:"token"`  // create only
	Issued       []issuedCredential `json:"issued"` // create only, when issue was named
}

// issuedCredential is one CreatedKeyView.issued entry.
type issuedCredential struct {
	Kind     string `json:"kind"`
	PublicID string `json:"public_id"`
	Secret   string `json:"secret"`
}

func (r *virtualKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_virtual_key"
}

func (r *virtualKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Version: 1,
		Description: "A busbar virtual key: a signed, expiring bearer token. A key is pure identity: budgets and rate " +
			"limits live on the gateway group it binds to. Access is deny by default: a key reaches only the pools " +
			"in allowed_pools. The token is returned once at creation and stored as a sensitive value.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Server-assigned key id (e.g. vk_0123456789abcdef).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Human-readable label (<= 256 chars). Immutable; changing it replaces the key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"allowed_pools": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Pools this key may target: a list names those pools, [\"*\"] is every pool, and an omitted " +
					"or empty list reaches none (deny by default). Immutable; changing it replaces the key.",
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
			},
			"group": schema.StringAttribute{
				Optional: true,
				Description: "The existing gateway group this key binds to; its budgets and rate limits apply to the key. " +
					"Unset means no group (authenticated, unlimited). Changed in place.",
			},
			"labels": schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Mint-time labels echoed onto the key's metric series. Immutable; changing them replaces the key.",
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
			},
			"expires_in": schema.StringAttribute{
				Optional: true,
				Description: "Token lifetime as a duration (7d, 24h, 30m, 3600s). Conflicts with expires_at. Unset with " +
					"expires_at unset uses the gateway's default lifetime. Immutable; changing it replaces the key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"expires_at": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Description: "Token expiry in Unix seconds. Set it for an absolute expiry, or read the expiry the gateway chose. Immutable; changing it replaces the key.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
			},
			"issue": schema.StringAttribute{
				Optional: true,
				Description: "Also mint an issued credential of this kind beside the token: the kind an admitted auth plugin " +
					"declares (sigv4 for AWS-style SigV4 credentials). Returned once at creation. Immutable; changing it replaces the key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Whether the key resolves. Defaults to true; false disables it reversibly. Changed in place.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"state": schema.StringAttribute{
				Computed:    true,
				Description: "The key's disposition: active, disabled, revoked or expired.",
			},
			"created_at": schema.Int64Attribute{
				Computed:    true,
				Description: "Unix seconds the key was minted.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
			},
			"token": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "The signed bearer token. Returned only at creation; stored in state and never re-read.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"issued_public_id": schema.StringAttribute{
				Computed:    true,
				Description: "Public id of the issued credential (for sigv4, the AWS access key id), when issue is set. Returned only at creation.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"issued_secret": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Secret of the issued credential (for sigv4, the AWS secret access key), when issue is set. Returned only at creation; stored in state and never re-read.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

// ValidateConfig refuses an expiry stated both ways before any remote mutation.
func (r *virtualKeyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg virtualKeyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.ExpiresIn.IsNull() && !cfg.ExpiresAt.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("expires_in"), "Conflicting key expiry", "Set expires_in or expires_at, not both.")
	}
}

func (r *virtualKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan virtualKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := createKeyReq{Name: plan.Name.ValueString()}
	if !plan.AllowedPools.IsNull() && !plan.AllowedPools.IsUnknown() {
		pools, err := knownStrings(plan.AllowedPools, "allowed_pools")
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("allowed_pools"), "Invalid allowed_pools", err.Error())
			return
		}
		body.AllowedPools = &pools
	}
	if !plan.Group.IsNull() && !plan.Group.IsUnknown() {
		body.Group = plan.Group.ValueStringPointer()
	}
	if !plan.Labels.IsNull() && !plan.Labels.IsUnknown() {
		resp.Diagnostics.Append(plan.Labels.ElementsAs(ctx, &body.Labels, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if !plan.ExpiresIn.IsNull() && !plan.ExpiresIn.IsUnknown() {
		body.ExpiresIn = plan.ExpiresIn.ValueStringPointer()
	}
	if !plan.ExpiresAt.IsNull() && !plan.ExpiresAt.IsUnknown() {
		if plan.ExpiresAt.ValueInt64() < 0 {
			resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Invalid expires_at", "expires_at is Unix seconds and cannot be negative.")
			return
		}
		body.ExpiresAt = plan.ExpiresAt.ValueInt64Pointer()
	}
	issue := ""
	if !plan.Issue.IsNull() && !plan.Issue.IsUnknown() {
		issue = plan.Issue.ValueString()
		body.Issue = []string{issue}
	}

	httpResp, err := r.client.do(ctx, http.MethodPost, virtualKeysPath, body)
	if err != nil {
		resp.Diagnostics.AddError("Failed to create virtual key", err.Error())
		return
	}
	if httpResp.StatusCode != http.StatusCreated {
		resp.Diagnostics.AddError(
			"busbar rejected the virtual key create",
			fmt.Sprintf("POST /api/v1/admin/keys returned %d: %s", httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	var view keyView
	if err := httpResp.decode(&view); err != nil {
		resp.Diagnostics.AddError("Failed to decode virtual key create response", err.Error())
		return
	}
	if view.ID == "" {
		resp.Diagnostics.AddError("Invalid virtual key create response", "The gateway omitted the key ID.")
		return
	}

	// A key is minted enabled; a configured enabled = false is applied after the mint.
	disable := !plan.Enabled.IsNull() && !plan.Enabled.IsUnknown() && !plan.Enabled.ValueBool()

	// Fold the metadata into state, then stamp the once-shown credentials.
	applyKeyView(&plan, &view, resp.Diagnostics.AddError)
	plan.Token = optString(view.Token)
	plan.IssuedPublicID = types.StringNull()
	plan.IssuedSecret = types.StringNull()
	credential, err := view.mintedCredential(issue)
	if credential != nil {
		plan.IssuedPublicID = types.StringValue(credential.PublicID)
		plan.IssuedSecret = types.StringValue(credential.Secret)
	}
	if err != nil {
		resp.Diagnostics.AddError("Incomplete virtual key create response", err.Error())
	}
	// Keep the returned ID even on an incomplete response so Terraform can clean up the minted key.
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	if disable && view.Enabled {
		if resp.Diagnostics.HasError() {
			if r.revokeMintedKey(ctx, plan.ID.ValueString(), resp.Diagnostics.AddError) {
				resp.State.RemoveResource(ctx)
			}
			return
		}
		disabled := false
		updated, ok := r.patch(ctx, plan.ID.ValueString(), updateKeyReq{Enabled: &disabled}, resp.Diagnostics.AddError)
		if ok && updated.Enabled {
			resp.Diagnostics.AddError(
				"busbar left the virtual key enabled",
				fmt.Sprintf("PATCH /api/v1/admin/keys/%s returned enabled=true after requesting enabled=false.", plan.ID.ValueString()),
			)
			ok = false
		}
		if !ok {
			if r.revokeMintedKey(ctx, plan.ID.ValueString(), resp.Diagnostics.AddError) {
				resp.State.RemoveResource(ctx)
			}
			return
		}
		applyKeyView(&plan, updated, resp.Diagnostics.AddError)
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}
}

func (r *virtualKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state virtualKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	httpResp, err := r.client.do(ctx, http.MethodGet, virtualKeyPath(state.ID.ValueString()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read virtual key", err.Error())
		return
	}
	// Key deleted out-of-band: drop it from state so Terraform plans a recreate.
	if httpResp.StatusCode == http.StatusNotFound {
		resp.State.RemoveResource(ctx)
		return
	}
	if httpResp.StatusCode != http.StatusOK {
		resp.Diagnostics.AddError(
			"busbar returned an error reading the virtual key",
			fmt.Sprintf("GET /api/v1/admin/keys/%s returned %d: %s", state.ID.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	var view keyView
	if err := httpResp.decode(&view); err != nil {
		resp.Diagnostics.AddError("Failed to decode virtual key read response", err.Error())
		return
	}
	if view.State == "tombstoned" {
		resp.State.RemoveResource(ctx)
		return
	}

	// Refresh metadata only; the once-shown credentials are preserved as-is.
	applyKeyView(&state, &view, resp.Diagnostics.AddError)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *virtualKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state virtualKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Only group and enabled change in place; everything else replaces the key.
	var body updateKeyReq
	if !plan.Group.IsUnknown() && !plan.Group.Equal(state.Group) {
		group := plan.Group.ValueStringPointer()
		body.Group = &group
	}
	if !plan.Enabled.IsNull() && !plan.Enabled.IsUnknown() && !plan.Enabled.Equal(state.Enabled) {
		body.Enabled = plan.Enabled.ValueBoolPointer()
	}

	var view *keyView
	if body.Group != nil || body.Enabled != nil {
		updated, ok := r.patch(ctx, state.ID.ValueString(), body, resp.Diagnostics.AddError)
		if !ok {
			return
		}
		view = updated
	} else {
		httpResp, err := r.client.do(ctx, http.MethodGet, virtualKeyPath(state.ID.ValueString()), nil)
		if err != nil {
			resp.Diagnostics.AddError("Failed to re-read virtual key after update", err.Error())
			return
		}
		if httpResp.StatusCode != http.StatusOK {
			resp.Diagnostics.AddError(
				"busbar returned an error re-reading the virtual key after update",
				fmt.Sprintf("GET /api/v1/admin/keys/%s returned %d: %s", state.ID.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
			)
			return
		}
		view = &keyView{}
		if err := httpResp.decode(view); err != nil {
			resp.Diagnostics.AddError("Failed to decode virtual key re-read response", err.Error())
			return
		}
	}

	// Carry the create-only credentials forward from prior state.
	plan.Token = state.Token
	plan.IssuedPublicID = state.IssuedPublicID
	plan.IssuedSecret = state.IssuedSecret
	applyKeyView(&plan, view, resp.Diagnostics.AddError)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// patch sends PATCH /keys/{id} and returns the updated key metadata.
func (r *virtualKeyResource) patch(ctx context.Context, id string, body updateKeyReq, addError func(string, string)) (*keyView, bool) {
	httpResp, err := r.client.do(ctx, http.MethodPatch, virtualKeyPath(id), body)
	if err != nil {
		addError("Failed to update virtual key", err.Error())
		return nil, false
	}
	if httpResp.StatusCode != http.StatusOK {
		addError(
			"busbar rejected the virtual key update",
			fmt.Sprintf("PATCH /api/v1/admin/keys/%s returned %d: %s", id, httpResp.StatusCode, httpResp.errorMessage()),
		)
		return nil, false
	}
	var view keyView
	if err := httpResp.decode(&view); err != nil {
		addError("Failed to decode virtual key update response", err.Error())
		return nil, false
	}
	return &view, true
}

// revokeMintedKey deletes a freshly minted key whose post-mint disable failed
// so a key configured with enabled = false is not left live on the gateway.
// It returns true when the key is confirmed absent (204 or 404).
func (r *virtualKeyResource) revokeMintedKey(ctx context.Context, id string, addError func(string, string)) bool {
	httpResp, err := r.client.do(ctx, http.MethodDelete, virtualKeyPath(id), nil)
	if err != nil {
		addError("Failed to revoke virtual key after disable failure", err.Error())
		return false
	}
	if httpResp.StatusCode != http.StatusNoContent && httpResp.StatusCode != http.StatusNotFound {
		addError(
			"busbar rejected virtual key revocation after disable failure",
			fmt.Sprintf("DELETE /api/v1/admin/keys/%s returned %d: %s", id, httpResp.StatusCode, httpResp.errorMessage()),
		)
		return false
	}
	return true
}

func (r *virtualKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state virtualKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	httpResp, err := r.client.do(ctx, http.MethodDelete, virtualKeyPath(state.ID.ValueString()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Failed to delete virtual key", err.Error())
		return
	}
	// 204 = deleted; 404 = already gone (treat as success, converge to absent).
	if httpResp.StatusCode != http.StatusNoContent && httpResp.StatusCode != http.StatusNotFound {
		resp.Diagnostics.AddError(
			"busbar rejected the virtual key delete",
			fmt.Sprintf("DELETE /api/v1/admin/keys/%s returned %d: %s", state.ID.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
	}
}

// ImportState brings an existing key under management by id. The token and any
// issued secret cannot be recovered (they are create-only), so they stay null.
func (r *virtualKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// applyKeyView folds a keyView's metadata into the model (leaving the
// once-shown credentials alone).
func applyKeyView(m *virtualKeyModel, v *keyView, addError func(string, string)) {
	m.ID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	// Deny by default: an omitted list is stored as an empty one. Both reach no
	// pool, so an empty server list keeps an omitted configuration null.
	if v.AllowedPools == nil || (len(v.AllowedPools) == 0 && (m.AllowedPools.IsNull() || m.AllowedPools.IsUnknown())) {
		m.AllowedPools = types.ListNull(types.StringType)
	} else {
		m.AllowedPools = stringList(v.AllowedPools)
	}
	m.Group = optString(v.Group)
	if v.Labels == nil || (len(v.Labels) == 0 && (m.Labels.IsNull() || m.Labels.IsUnknown())) {
		m.Labels = types.MapNull(types.StringType)
	} else {
		labels := make(map[string]attr.Value, len(v.Labels))
		for name, value := range v.Labels {
			labels[name] = types.StringValue(value)
		}
		m.Labels = types.MapValueMust(types.StringType, labels)
	}
	m.Enabled = types.BoolValue(v.Enabled)
	m.State = types.StringValue(v.State)
	createdAt, ok := signedInt64(v.CreatedAt)
	if !ok {
		addError("Invalid virtual key response", "created_at exceeds the Terraform integer range.")
		return
	}
	m.CreatedAt = types.Int64Value(createdAt)
	m.ExpiresAt = types.Int64Null()
	if v.ExpiresAt != nil {
		expiresAt, ok := signedInt64(*v.ExpiresAt)
		if !ok {
			addError("Invalid virtual key response", "expires_at exceeds the Terraform integer range.")
			return
		}
		m.ExpiresAt = types.Int64Value(expiresAt)
	}
}

func optString(v *string) types.String {
	if v == nil {
		return types.StringNull()
	}
	return types.StringValue(*v)
}

// issuedOfKind returns the issued credential of the requested kind, if any.
func issuedOfKind(issued []issuedCredential, kind string) *issuedCredential {
	if kind == "" {
		return nil
	}
	for i := range issued {
		if issued[i].Kind == kind {
			return &issued[i]
		}
	}
	return nil
}

// mintedCredential returns the requested credential, including partial values
// that Terraform must retain when the gateway returns an incomplete response.
func (v *keyView) mintedCredential(issue string) (*issuedCredential, error) {
	credential := issuedOfKind(v.Issued, issue)
	if v.Token == nil || *v.Token == "" {
		return credential, fmt.Errorf("the gateway omitted the once-only signed token; the key cannot be used")
	}
	if issue != "" && (credential == nil || credential.PublicID == "" || credential.Secret == "") {
		return credential, fmt.Errorf("the gateway omitted the requested once-only %s credential", issue)
	}
	return credential, nil
}

// virtualKeyModelV0 is busbar_virtual_key state written by the 1.5 provider
// (schema version 0).
type virtualKeyModelV0 struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	AllowedPools       types.List   `tfsdk:"allowed_pools"`
	MaxBudgetCents     types.Int64  `tfsdk:"max_budget_cents"`
	BudgetPeriod       types.String `tfsdk:"budget_period"`
	RPMLimit           types.Int64  `tfsdk:"rpm_limit"`
	TPMLimit           types.Int64  `tfsdk:"tpm_limit"`
	IssueAWSCredential types.Bool   `tfsdk:"issue_aws_credential"`
	Enabled            types.Bool   `tfsdk:"enabled"`
	CreatedAt          types.Int64  `tfsdk:"created_at"`
	Secret             types.String `tfsdk:"secret"`
	AWSAccessKeyID     types.String `tfsdk:"aws_access_key_id"`
	AWSSecretAccessKey types.String `tfsdk:"aws_secret_access_key"`
}

// sigv4IssuedKind is the issued credential kind the busbar SigV4 auth plugin
// declares; 1.6.0 mints the 1.5 AWS credential pair under it.
const sigv4IssuedKind = "sigv4"

// UpgradeState carries 1.5 provider state to schema version 1 without touching
// the key: the signed token moves to token, an AWS credential pair becomes the
// sigv4 issued credential, and the removed key limits (rejected since 1.5) are
// dropped. Expiry, group, labels and state are filled by the next refresh.
func (r *virtualKeyResource) UpgradeState(_ context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {
			PriorSchema: &schema.Schema{
				Attributes: map[string]schema.Attribute{
					"id":                    schema.StringAttribute{Computed: true},
					"name":                  schema.StringAttribute{Required: true},
					"allowed_pools":         schema.ListAttribute{Optional: true, ElementType: types.StringType},
					"max_budget_cents":      schema.Int64Attribute{Optional: true},
					"budget_period":         schema.StringAttribute{Optional: true, Computed: true},
					"rpm_limit":             schema.Int64Attribute{Optional: true},
					"tpm_limit":             schema.Int64Attribute{Optional: true},
					"issue_aws_credential":  schema.BoolAttribute{Optional: true},
					"enabled":               schema.BoolAttribute{Computed: true},
					"created_at":            schema.Int64Attribute{Computed: true},
					"secret":                schema.StringAttribute{Computed: true, Sensitive: true},
					"aws_access_key_id":     schema.StringAttribute{Computed: true},
					"aws_secret_access_key": schema.StringAttribute{Computed: true, Sensitive: true},
				},
			},
			StateUpgrader: func(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
				var prior virtualKeyModelV0
				resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
				if resp.Diagnostics.HasError() {
					return
				}
				resp.Diagnostics.Append(resp.State.Set(ctx, upgradeVirtualKeyV0(prior))...)
			},
		},
	}
}

func upgradeVirtualKeyV0(prior virtualKeyModelV0) virtualKeyModel {
	upgraded := virtualKeyModel{
		ID:             prior.ID,
		Name:           prior.Name,
		AllowedPools:   prior.AllowedPools,
		Group:          types.StringNull(),
		Labels:         types.MapNull(types.StringType),
		ExpiresIn:      types.StringNull(),
		ExpiresAt:      types.Int64Null(),
		Issue:          types.StringNull(),
		Enabled:        prior.Enabled,
		State:          types.StringNull(),
		CreatedAt:      prior.CreatedAt,
		Token:          prior.Secret,
		IssuedPublicID: types.StringNull(),
		IssuedSecret:   types.StringNull(),
	}
	if prior.IssueAWSCredential.ValueBool() {
		upgraded.Issue = types.StringValue(sigv4IssuedKind)
		upgraded.IssuedPublicID = prior.AWSAccessKeyID
		upgraded.IssuedSecret = prior.AWSSecretAccessKey
	}
	return upgraded
}
