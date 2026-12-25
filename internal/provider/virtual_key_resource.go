package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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

const (
	virtualKeysPath       = "/keys"
	keyETagState          = "key_etag"
	keyPendingMintState   = "key_pending_mint"
	keyTokenGenState      = "key_token_generation"
	pendingMintPrefix     = "terraform-mint-"
	explicitPendingPrefix = "pending:"
)

var errMintReceiptNotFound = errors.New("mint receipt not found")
var errMintReceiptForbidden = errors.New("virtual key mint receipt forbidden")
var errKeyDeleteVersionConflict = errors.New("virtual key changed since planning")

type pendingKeyMint struct {
	ActionID          string `json:"action_id,omitempty"`
	KeyID             string `json:"key_id,omitempty"`
	ETag              string `json:"etag,omitempty"`
	DisableOnRecovery bool   `json:"disable_on_recovery"`
	// These credentials are withheld until a live read verifies KeyID.
	Token           *string            `json:"token,omitempty"`
	TokenGeneration string             `json:"token_generation,omitempty"`
	InvalidRotation bool               `json:"invalid_rotation,omitempty"`
	Issued          []issuedCredential `json:"issued,omitempty"`
}

func (p *pendingKeyMint) UnmarshalJSON(raw []byte) error {
	type wirePending pendingKeyMint
	wire := struct {
		*wirePending
		TokenGeneration json.RawMessage `json:"token_generation"`
	}{wirePending: (*wirePending)(p)}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	if wire.TokenGeneration != nil {
		var gen string
		if err := json.Unmarshal(wire.TokenGeneration, &gen); err != nil || bytes.Equal(bytes.TrimSpace(wire.TokenGeneration), []byte("null")) || !validTokenGeneration(gen) {
			return errors.New("the saved mint token generation must be a decimal string")
		}
		p.TokenGeneration = gen
	}
	return nil
}

// gatewayKeyID reports whether a key ID the gateway minted is a well-formed
// identifier. Gateway IDs reach state and diagnostics, so anything outside a
// strict printable charset (control or escape bytes, an overlong value, or a
// pending-mint placeholder) is treated as a malformed response.
func gatewayKeyID(id string) bool {
	_, placeholder := pendingMintAction(id)
	if id == "" || len(id) > 128 || placeholder {
		return false
	}
	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// pendingMintAction parses a pending-mint placeholder ID (terraform-mint-* or an
// explicit pending:<action>) into its operation action.
func pendingMintAction(id string) (string, bool) {
	if action, explicit := strings.CutPrefix(id, explicitPendingPrefix); explicit {
		return action, true
	}
	return id, strings.HasPrefix(id, pendingMintPrefix)
}

func virtualKeyPath(id string) string {
	return virtualKeysPath + "/" + url.PathEscape(id)
}

// Ensure the resource satisfies the framework interfaces.
var (
	_ resource.Resource                   = (*virtualKeyResource)(nil)
	_ resource.ResourceWithConfigure      = (*virtualKeyResource)(nil)
	_ resource.ResourceWithImportState    = (*virtualKeyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*virtualKeyResource)(nil)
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
	ID               string             `json:"id"`
	ETag             string             `json:"etag"`
	Name             string             `json:"name"`
	State            string             `json:"state"`
	AllowedPools     []string           `json:"allowed_pools"`
	Group            *string            `json:"group"`
	Labels           map[string]string  `json:"labels"`
	Enabled          *bool              `json:"enabled"`
	CreatedAt        uint64             `json:"created_at"`
	ExpiresAt        *uint64            `json:"expires_at"`
	Token            *string            `json:"token"`  // create only
	Issued           []issuedCredential `json:"issued"` // create only, when issue was named
	Rotation         *keyRotationView   `json:"rotation"`
	groupPresent     bool
	expiryPresent    bool
	createdAtPresent bool
	tokenRotated     bool
	invalidRotation  bool
}

func (v *keyView) UnmarshalJSON(raw []byte) error {
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawFields); err != nil {
		return err
	}
	if rawRot, hasRot := rawFields["rotation"]; hasRot {
		var rot keyRotationView
		if bytes.Equal(bytes.TrimSpace(rawRot), []byte("null")) || json.Unmarshal(rawRot, &rot) != nil || !validTokenGeneration(rot.Generation) {
			v.invalidRotation = true
		} else {
			v.Rotation = &rot
		}
	}
	type metadata keyView
	wire := struct {
		*metadata
		Group        json.RawMessage `json:"group"`
		AllowedPools json.RawMessage `json:"allowed_pools"`
		Labels       json.RawMessage `json:"labels"`
		ExpiresAt    json.RawMessage `json:"expires_at"`
		CreatedAt    *uint64         `json:"created_at"`
		Rotation     json.RawMessage `json:"rotation"`
	}{metadata: (*metadata)(v)}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	// A partial mint response can still supply the ID and once-only token.
	// Expose rotation metadata only after its generation has been validated.
	if v.invalidRotation {
		return errors.New("the gateway token generation must be a decimal string")
	}
	v.groupPresent = wire.Group != nil
	v.expiryPresent = wire.ExpiresAt != nil
	v.createdAtPresent = wire.CreatedAt != nil
	if v.createdAtPresent {
		v.CreatedAt = *wire.CreatedAt
	}
	if v.groupPresent {
		if err := json.Unmarshal(wire.Group, &v.Group); err != nil {
			return err
		}
	}
	// Decode collections after the ID and once-only mint fields, regardless of JSON member order.
	if wire.Labels != nil {
		v.Labels = nil
		var labels map[string]*string
		if err := json.Unmarshal(wire.Labels, &labels); err != nil {
			return err
		}
		if labels != nil {
			result := make(map[string]string, len(labels))
			for name, value := range labels {
				if value == nil {
					return errors.New("virtual key label values must be strings")
				}
				result[name] = *value
			}
			v.Labels = result
		}
	}
	if wire.AllowedPools != nil {
		if err := json.Unmarshal(wire.AllowedPools, (*wireStrings)(&v.AllowedPools)); err != nil {
			return err
		}
	}
	if v.expiryPresent {
		return json.Unmarshal(wire.ExpiresAt, &v.ExpiresAt)
	}
	return nil
}

// keyRotationView is KeyView.rotation; a rotation moves generation and rejects
// every token minted at an earlier generation.
type keyRotationView struct {
	Generation string `json:"generation"`
	Count      string `json:"count"`
}

func (v *keyView) generation() string {
	if v == nil || v.Rotation == nil {
		return ""
	}
	return v.Rotation.Generation
}

func validTokenGeneration(generation string) bool {
	return generation != "" && strings.Trim(generation, "0123456789") == ""
}

func parseSavedTokenGeneration(prior []byte) (string, error) {
	// Older states have no saved generation and adopt the live one.
	if prior == nil {
		return "", nil
	}
	var saved string
	if json.Unmarshal(prior, &saved) != nil || !validTokenGeneration(saved) {
		return "", errors.New("The saved virtual key token generation must be a decimal string.")
	}
	return saved, nil
}

func (m *virtualKeyModel) clearRotatedToken(generation string, prior []byte) (bool, error) {
	saved, err := parseSavedTokenGeneration(prior)
	if err != nil {
		return false, err
	}
	if saved == "" || generation == "" || m.Token.ValueString() == "" || saved == generation {
		return false, nil
	}
	m.Token = types.StringNull()
	return true, nil
}

func (v *keyView) hasKeyMetadata() bool {
	return v.Name != "" && v.State != "" && v.Enabled != nil && v.createdAtPresent &&
		v.groupPresent && v.Labels != nil && v.expiryPresent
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
			"in allowed_pools. The token is returned once at creation and stored as a sensitive value. " +
			"Managing this resource requires get_keys_id, post_keys, patch_keys_id, delete_keys_id, and " +
			"get_operations_key. Terraform uses get_operations_key to recover ambiguous mints via operation receipts. " +
			"Refresh removes a missing key from state when the gateway returns HTTP 404 with reason unknown_resource.",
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
					listplanmodifier.RequiresReplaceIf(
						func(_ context.Context, req planmodifier.ListRequest, resp *listplanmodifier.RequiresReplaceIfFuncResponse) {
							resp.RequiresReplace = req.PlanValue.IsUnknown() || req.StateValue.IsUnknown() ||
								len(req.PlanValue.Elements()) != 0 || len(req.StateValue.Elements()) != 0
						},
						"Changing the collection requires replacement. Null and empty are equivalent.",
						"Changing the collection requires replacement. Null and empty are equivalent.",
					),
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
					mapplanmodifier.RequiresReplaceIf(
						func(_ context.Context, req planmodifier.MapRequest, resp *mapplanmodifier.RequiresReplaceIfFuncResponse) {
							resp.RequiresReplace = req.PlanValue.IsUnknown() || req.StateValue.IsUnknown() ||
								len(req.PlanValue.Elements()) != 0 || len(req.StateValue.Elements()) != 0
						},
						"Changing the collection requires replacement. Null and empty are equivalent.",
						"Changing the collection requires replacement. Null and empty are equivalent.",
					),
				},
			},
			"expires_in": schema.StringAttribute{
				Optional: true,
				Description: "Token lifetime as a duration (7d, 24h, 30m, 3600s). Conflicts with expires_at. Unset with " +
					"expires_at unset uses the gateway's default lifetime. Mint-only and omitted by GET /api/v1/admin/keys/{id}. " +
					"Omit after terraform import to adopt the key in place, or set it to replace and mint a new key.",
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
					"declares (sigv4 for AWS-style SigV4 credentials). Mint-only and omitted by GET /api/v1/admin/keys/{id}. " +
					"Omit after terraform import to adopt the key in place, or set it to replace and mint a new key.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"enabled": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Whether the key resolves. New keys default to true. Omitting enabled on an existing key preserves its current value. Set enabled = true to re-enable a disabled key. Changed in place.",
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

var keyDurationSeconds = map[byte]uint64{'d': 86400, 'h': 3600, 'm': 60, 's': 1}

const maxKeyDurationSeconds = 3650 * 86400

func validKeyDuration(duration string) bool {
	if len(duration) < 2 {
		return false
	}
	unit := keyDurationSeconds[duration[len(duration)-1]]
	amount, err := strconv.ParseUint(duration[:len(duration)-1], 10, 64)
	// The gateway rejects zero lifetimes and lifetimes longer than 3650 days, and adds the
	// lifetime to Unix time. Divide both limits first so neither scaling nor addition can overflow.
	return err == nil && unit != 0 && amount > 0 &&
		amount <= maxKeyDurationSeconds/unit &&
		amount <= uint64(math.MaxInt64-time.Now().Unix())/unit
}

func validateKeyMintInputs(name, expiresIn types.String, diags *diag.Diagnostics) {
	if !name.IsNull() && !name.IsUnknown() {
		if name.ValueString() == "" || len(name.ValueString()) > 256 {
			diags.AddAttributeError(path.Root("name"), "Invalid name", "Virtual key names must be between 1 and 256 UTF-8 bytes.")
		}
	}
	if !expiresIn.IsNull() && !expiresIn.IsUnknown() && !validKeyDuration(expiresIn.ValueString()) {
		diags.AddAttributeError(path.Root("expires_in"), "Invalid expires_in", "Use a positive whole number followed by d, h, m, or s up to 3650d (for example, 7d or 30m).")
	}
}

// ValidateConfig rejects known invalid mint inputs before replacement can destroy a working key.
func (r *virtualKeyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg virtualKeyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateKeyMintInputs(cfg.Name, cfg.ExpiresIn, &resp.Diagnostics)
	if !cfg.ExpiresIn.IsUnknown() && !cfg.ExpiresAt.IsUnknown() && !cfg.ExpiresIn.IsNull() && !cfg.ExpiresAt.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("expires_in"), "Conflicting key expiry", "Set expires_in or expires_at, not both.")
	}
	// Reject at plan time so a replacement never destroys the working key first.
	if !cfg.ExpiresAt.IsNull() && !cfg.ExpiresAt.IsUnknown() && cfg.ExpiresAt.ValueInt64() < 0 {
		resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Invalid expires_at", "expires_at is Unix seconds and cannot be negative.")
	}
	if !cfg.AllowedPools.IsNull() && !cfg.AllowedPools.IsUnknown() {
		for _, element := range cfg.AllowedPools.Elements() {
			value, ok := element.(types.String)
			if !ok || value.IsUnknown() {
				continue
			}
			if value.IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root("allowed_pools"), "Invalid allowed_pools", "allowed_pools must contain known, non-null strings")
				break
			}
		}
	}
	if !cfg.Labels.IsNull() && !cfg.Labels.IsUnknown() {
		for key, element := range cfg.Labels.Elements() {
			value, ok := element.(types.String)
			if !ok || value.IsUnknown() {
				continue
			}
			if value.IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root("labels"), "Invalid labels", fmt.Sprintf("label %q must be a known, non-null string", key))
				break
			}
		}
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
		labels, err := knownLabels(plan.Labels)
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("labels"), "Invalid labels", err.Error())
			return
		}
		body.Labels = labels
	}
	expiry := plan
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("expires_in"), &expiry.ExpiresIn)...)
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("expires_at"), &expiry.ExpiresAt)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if expiry.ExpiresIn.IsUnknown() {
			expiry.ExpiresIn = plan.ExpiresIn
		}
		if expiry.ExpiresAt.IsUnknown() {
			expiry.ExpiresAt = plan.ExpiresAt
			if expiry.ExpiresAt.IsUnknown() {
				resp.Diagnostics.AddError("Unknown key expiry", "A configured expires_at must be known before minting.")
				return
			}
		}
	}
	if expiry.ExpiresIn.IsUnknown() {
		resp.Diagnostics.AddError("Unknown key expiry", "A configured expires_in must be known before minting.")
		return
	}
	validateKeyMintInputs(plan.Name, expiry.ExpiresIn, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !expiry.ExpiresIn.IsNull() && !expiry.ExpiresAt.IsNull() && !expiry.ExpiresAt.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("expires_in"), "Conflicting key expiry", "Set expires_in or expires_at, not both.")
		return
	}
	if !expiry.ExpiresIn.IsNull() {
		body.ExpiresIn = expiry.ExpiresIn.ValueStringPointer()
	}
	if !expiry.ExpiresAt.IsNull() && !expiry.ExpiresAt.IsUnknown() {
		if expiry.ExpiresAt.ValueInt64() < 0 {
			resp.Diagnostics.AddAttributeError(path.Root("expires_at"), "Invalid expires_at", "expires_at is Unix seconds and cannot be negative.")
			return
		}
		body.ExpiresAt = expiry.ExpiresAt.ValueInt64Pointer()
	}
	issue := ""
	if !plan.Issue.IsNull() && !plan.Issue.IsUnknown() {
		issue = plan.Issue.ValueString()
		body.Issue = []string{issue}
	}

	// A key is minted enabled; preserve an explicit disable across recovery.
	disable := !plan.Enabled.IsNull() && !plan.Enabled.IsUnknown() && !plan.Enabled.ValueBool()
	stateCtx := context.WithoutCancel(ctx)
	view, pending, mintErr := r.mint(ctx, body)
	pending.DisableOnRecovery = disable
	savePending := func() {
		if resp.Private != nil {
			saved, _ := json.Marshal(pending)
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyPendingMintState, saved)...)
		}
	}
	if view == nil {
		if pending.ActionID != "" {
			// A non-null state survives a failed create. The pending ID is
			// recognizable even when the next apply skips refresh.
			plan.ID = types.StringValue(pending.ActionID)
			savePending()
			resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
			finalizePartialState(&resp.State, &resp.Diagnostics)
		}
		resp.Diagnostics.AddError("Failed to create virtual key", mintErr.Error())
		return
	}

	if view.State == "revoked" {
		if view.hasKeyMetadata() {
			applyKeyView(&plan, view, resp.Diagnostics.AddError)
		}
		plan.ID = types.StringValue(view.ID)
		plan.State = types.StringValue(view.State)
		plan.Enabled = types.BoolValue(false)
		plan.Token = types.StringNull()
		plan.IssuedPublicID = types.StringNull()
		plan.IssuedSecret = types.StringNull()
		resp.Diagnostics.AddError("Recovered virtual key is soft-revoked", fmt.Sprintf(
			"Key %s was already soft-revoked. Terraform is retaining ownership so it can destroy (tombstone) or replace the key.", view.ID))
		resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
		finalizePartialState(&resp.State, &resp.Diagnostics)
		if resp.Private != nil && strongETag(view.ETag) {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyETagState, encodeETag(view.ETag))...)
		}
		return
	}

	// Fold the metadata into state, then stamp the once-shown credentials.
	receiptForbidden := errors.Is(mintErr, errMintReceiptForbidden)
	if mintErr == nil || (receiptForbidden && view.hasKeyMetadata()) {
		applyKeyView(&plan, view, resp.Diagnostics.AddError)
	} else {
		plan.ID = types.StringValue(view.ID)
		plan.Enabled = types.BoolPointerValue(view.Enabled)
		resp.Diagnostics.AddError("Incomplete virtual key create response", mintErr.Error())
	}
	canDisable := !resp.Diagnostics.HasError() && view.Enabled != nil
	if receiptForbidden {
		resp.Diagnostics.AddError("Virtual key receipt permission required", mintErr.Error())
	}
	plan.Token = optString(view.Token)
	plan.IssuedPublicID = types.StringNull()
	plan.IssuedSecret = types.StringNull()
	if view.tokenRotated {
		resp.Diagnostics.AddWarning("Virtual key rotated outside Terraform",
			fmt.Sprintf("Key %s was rotated to generation %s before create recovery completed, so the gateway rejects its minted token, which was cleared from state. Run terraform apply -replace=<resource address> to mint a token Terraform manages.", view.ID, view.generation()))
	}
	credential, err := view.mintedCredential(issue)
	if credential != nil {
		plan.IssuedPublicID = types.StringValue(credential.PublicID)
		plan.IssuedSecret = types.StringValue(credential.Secret)
	}
	if err != nil && !(view.tokenRotated && (view.Token == nil || *view.Token == "") && (issue == "" || (credential != nil && credential.PublicID != "" && credential.Secret != ""))) {
		resp.Diagnostics.AddError("Incomplete virtual key create response", err.Error())
	}
	if mintErr == nil && view.Enabled == nil {
		resp.Diagnostics.AddError("Incomplete virtual key create response", "The gateway omitted the key enabled flag.")
	}
	// Keep the returned ID even on an incomplete response so Terraform can clean up the minted key.
	resp.Diagnostics.Append(resp.State.Set(context.WithoutCancel(ctx), &plan)...)
	if resp.Diagnostics.HasError() {
		finalizePartialState(&resp.State, &resp.Diagnostics)
	}
	if resp.Private != nil && strongETag(view.ETag) {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, keyETagState, encodeETag(view.ETag))...)
	}
	if resp.Private != nil && view.generation() != "" && (plan.Token.ValueString() != "" || view.tokenRotated) {
		// The token is valid only at the generation it was minted at.
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyTokenGenState, encodeETag(view.generation()))...)
	}
	if disable && (pending.ActionID != "" || view.Enabled == nil || *view.Enabled) {
		var updated *keyView
		var revoked bool
		if !canDisable {
			revoked = r.revokeMintedKey(ctx, plan.ID.ValueString(), view.ETag, resp.Diagnostics.AddError)
		} else {
			updated, revoked = r.disableMintedKey(ctx, plan, view.ETag, resp.Diagnostics.AddError)
		}
		switch {
		case revoked:
			if !canDisable {
				resp.Diagnostics.AddError("Virtual key revoked after disable failure", fmt.Sprintf("Key %s was revoked because the requested disable could not be confirmed.", plan.ID.ValueString()))
			}
			resp.State.RemoveResource(stateCtx)
		case updated == nil:
			savePending()
			finalizePartialState(&resp.State, &resp.Diagnostics)
		default:
			if pending.ActionID != "" {
				pending.DisableOnRecovery = false
				savePending()
			}
			applyKeyView(&plan, updated, resp.Diagnostics.AddError)
			resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
			if resp.Diagnostics.HasError() {
				finalizePartialState(&resp.State, &resp.Diagnostics)
			}
			if resp.Private != nil {
				resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyETagState, encodeETag(updated.ETag))...)
			}
		}
	} else if pending.ActionID != "" {
		savePending()
	}
}

func (r *virtualKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state virtualKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	stateCtx := context.WithoutCancel(ctx)
	raw, diags := req.Private.GetKey(ctx, keyPendingMintState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	var pending pendingKeyMint
	if len(raw) != 0 && json.Unmarshal(raw, &pending) != nil {
		resp.Diagnostics.AddError("Invalid pending virtual key mint", "The saved mint recovery metadata could not be decoded.")
		return
	}
	if pending.TokenGeneration != "" && !validTokenGeneration(pending.TokenGeneration) {
		resp.Diagnostics.AddError("Invalid pending virtual key mint", "The saved mint token generation must be a decimal string.")
		return
	}
	id := state.ID.ValueString()
	action, placeholder := pendingMintAction(id)
	if placeholder {
		id = action
	}
	resolve := placeholder && pending.KeyID == ""
	if pending.KeyID != "" {
		if pending.KeyID != id && (!placeholder || pending.ActionID != id) {
			resp.Diagnostics.AddError("Invalid pending virtual key mint", "The saved key ID does not match the resource state.")
			return
		}
		id = pending.KeyID
	}
	if len(raw) == 0 && placeholder &&
		state.Enabled.Equal(types.BoolValue(false)) {
		// Older pending states kept the configured value only in the resource state.
		pending = pendingKeyMint{ActionID: id, DisableOnRecovery: true}
		if resp.Private != nil {
			raw, _ = json.Marshal(pending)
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyPendingMintState, raw)...)
		}
	}
	clearPending := func() {
		if len(raw) != 0 && resp.Private != nil {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyPendingMintState, nil)...)
		}
	}

	var minted *keyView
	if resolve {
		if pending.ActionID != "" && pending.ActionID != id {
			resp.Diagnostics.AddError("Invalid pending virtual key mint", "The saved action does not match the pending key ID.")
			return
		}
		var err error
		minted, _, err = r.resolveMint(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Pending virtual key mint", err.Error())
			return
		}
		if minted == nil {
			clearPending()
			resp.State.RemoveResource(stateCtx)
			return
		}
		id = minted.ID
	}
	issue := state.Issue.ValueString()
	missingCredential := func() bool {
		return state.Token.ValueString() == "" ||
			(issue != "" && (state.IssuedPublicID.ValueString() == "" || state.IssuedSecret.ValueString() == ""))
	}
	view, err := r.readKey(ctx, id)
	recovering := minted != nil || len(raw) != 0
	if err == nil && keyDeleted(view) {
		clearPending()
		resp.State.RemoveResource(stateCtx)
		return
	}
	if err != nil {
		pendingIssuedReady := issue == ""
		if !pendingIssuedReady {
			if cred := issuedOfKind(pending.Issued, issue); cred != nil && cred.PublicID != "" && cred.Secret != "" {
				pendingIssuedReady = true
			}
		}
		saveRecoveredPending := func(receipt *keyView) bool {
			if resp.Private == nil || receipt == nil || (receipt.ID != "" && receipt.ID != id) {
				return false
			}
			changed := false
			if pending.KeyID != id {
				pending.KeyID = id
				changed = true
			}
			if pending.ETag == "" && strongETag(receipt.ETag) {
				pending.ETag = receipt.ETag
				changed = true
			}
			if (pending.Token == nil || *pending.Token == "") && receipt.Token != nil && *receipt.Token != "" {
				pending.Token = receipt.Token
				pending.TokenGeneration = receipt.generation()
				pending.InvalidRotation = pending.InvalidRotation || receipt.invalidRotation
				changed = true
			} else if pending.TokenGeneration == "" && receipt.generation() != "" {
				pending.TokenGeneration = receipt.generation()
				changed = true
			} else if receipt.invalidRotation && !pending.InvalidRotation {
				pending.InvalidRotation = true
				changed = true
			}
			if !pendingIssuedReady && len(receipt.Issued) > 0 && !slices.Equal(pending.Issued, receipt.Issued) {
				pending.Issued = receipt.Issued
				changed = true
			}
			if !changed {
				return false
			}
			if pending.ActionID == "" && placeholder {
				pending.ActionID = action
			}
			saved, marshalErr := json.Marshal(pending)
			if marshalErr != nil {
				return false
			}
			diags := resp.Private.SetKey(stateCtx, keyPendingMintState, saved)
			resp.Diagnostics.Append(diags...)
			return !diags.HasError()
		}
		warnSaved := func() {
			// Return without an error diagnostic so Terraform Core commits the
			// updated private state holding the once-only receipt credentials.
			resp.Diagnostics.AddWarning("Virtual key receipt saved; live refresh pending",
				fmt.Sprintf("Saved recovered mint credentials for key %s in private state, but live verification failed (%s). Run terraform refresh again once the gateway is reachable to finalize state.", id, err.Error()))
		}
		if minted != nil {
			if saveRecoveredPending(minted) {
				warnSaved()
				return
			}
			resp.Diagnostics.AddError("Failed to read virtual key", err.Error())
			return
		}
		pendingHasCredential := pending.KeyID == id && pending.Token != nil && *pending.Token != "" && pendingIssuedReady
		if recovering && pending.ActionID != "" && missingCredential() && !pendingHasCredential {
			receipt, _, receiptErr := r.resolveMint(ctx, pending.ActionID)
			if receiptErr == nil && receipt != nil && saveRecoveredPending(receipt) {
				warnSaved()
				return
			}
			resp.Diagnostics.AddError("Failed to read virtual key", err.Error())
			if errors.Is(receiptErr, errMintReceiptForbidden) {
				resp.Diagnostics.AddError("Virtual key receipt permission required", receiptErr.Error())
			}
			return
		}
		resp.Diagnostics.AddError("Failed to read virtual key", err.Error())
		return
	}
	liveGen := view.generation()
	refreshGeneration := func(tokenRotated bool) bool {
		var storedTokenRotated bool
		if liveGen != "" && resp.Private != nil {
			prior, diags := req.Private.GetKey(ctx, keyTokenGenState)
			resp.Diagnostics.Append(diags...)
			if diags.HasError() {
				return false
			}
			var err error
			storedTokenRotated, err = state.clearRotatedToken(liveGen, prior)
			if err != nil {
				resp.Diagnostics.AddError("Invalid stored token generation", err.Error())
				return false
			}
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyTokenGenState, encodeETag(liveGen))...)
		}
		if tokenRotated || storedTokenRotated {
			resp.Diagnostics.AddWarning("Virtual key rotated outside Terraform",
				fmt.Sprintf("Key %s was rotated to generation %s, so the gateway rejects its stored token, which was cleared from state. Run terraform apply -replace=<resource address> to mint a token Terraform manages.", view.ID, liveGen))
		}
		return true
	}
	if view.State == "revoked" {
		// A revoked projection can omit metadata. Keep the prior values
		// in that case, but always retain the ID and version for deletion.
		if view.hasKeyMetadata() {
			applyKeyView(&state, view, resp.Diagnostics.AddError)
		}
		state.ID = types.StringValue(view.ID)
		state.State = types.StringValue(view.State)
		state.Enabled = types.BoolValue(false)
		if resp.Diagnostics.HasError() || !refreshGeneration(false) {
			return
		}
		// A minimal revocation can omit rotation. No prior credential is usable.
		state.Token = types.StringNull()
		state.IssuedPublicID = types.StringNull()
		state.IssuedSecret = types.StringNull()
		if liveGen == "" && resp.Private != nil {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyTokenGenState, nil)...)
		}
		resp.Diagnostics.Append(resp.State.Set(stateCtx, &state)...)
		if recovering {
			finalizePartialState(&resp.State, &resp.Diagnostics)
		}
		if resp.Private != nil {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyETagState, encodeETag(view.ETag))...)
		}
		if !resp.Diagnostics.HasError() {
			clearPending()
		}
		return
	}
	tokenRotated := false
	restoreCredentials := func(token *string, tokenGen string, invalidRot bool, issued []issuedCredential) {
		if token != nil && *token != "" {
			if invalidRot || (tokenGen != "" && liveGen != "" && tokenGen != liveGen) {
				tokenRotated = true
				state.Token = types.StringNull()
			} else if state.Token.ValueString() == "" && !tokenRotated {
				state.Token = optString(token)
			}
		}
		if credential := issuedOfKind(issued, issue); credential != nil {
			if state.IssuedPublicID.ValueString() == "" && credential.PublicID != "" {
				state.IssuedPublicID = types.StringValue(credential.PublicID)
			}
			if state.IssuedSecret.ValueString() == "" && credential.Secret != "" {
				state.IssuedSecret = types.StringValue(credential.Secret)
			}
		}
	}
	if minted != nil {
		restoreCredentials(minted.Token, minted.generation(), minted.invalidRotation, minted.Issued)
	}
	if pending.KeyID == view.ID {
		if pending.InvalidRotation && state.Token.ValueString() != "" {
			tokenRotated = true
			state.Token = types.StringNull()
		}
		restoreCredentials(pending.Token, pending.TokenGeneration, pending.InvalidRotation, pending.Issued)
	}
	retryReceipt := false
	var receiptErr error
	missingRecoverableCredential := func() bool {
		return (!tokenRotated && state.Token.ValueString() == "") ||
			(issue != "" && (state.IssuedPublicID.ValueString() == "" || state.IssuedSecret.ValueString() == ""))
	}
	if recovering && minted == nil && pending.ActionID != "" && missingRecoverableCredential() {
		receipt, terminal, err := r.resolveMint(ctx, pending.ActionID)
		receiptErr = err
		if err == nil && receipt != nil && receipt.ID == id {
			restoreCredentials(receipt.Token, receipt.generation(), receipt.invalidRotation, receipt.Issued)
		}
		retryReceipt = !terminal && missingRecoverableCredential()
	}
	applyKeyView(&state, view, resp.Diagnostics.AddError)
	if resp.Diagnostics.HasError() && len(raw) == 0 && !pending.DisableOnRecovery {
		return
	}
	if !refreshGeneration(tokenRotated) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(stateCtx, &state)...)
	if resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyETagState, encodeETag(view.ETag))...)
	}
	if !resp.Diagnostics.HasError() && pending.DisableOnRecovery && state.Enabled.Equal(types.BoolValue(true)) {
		pending.DisableOnRecovery = false
		resp.Diagnostics.AddWarning("Recovered virtual key is still enabled",
			fmt.Sprintf("Key %s is still enabled on the gateway. Because creation returned an error, Terraform marked this resource tainted, so the next terraform apply will replace the key unless you first run terraform untaint <resource address> to allow an in-place disable (or run terraform destroy to revoke it).", id))
	}
	if recovering && missingRecoverableCredential() {
		finalizePartialState(&resp.State, &resp.Diagnostics)
	}
	if retryReceipt {
		pending.KeyID = id
		if resp.Private != nil {
			saved, _ := json.Marshal(pending)
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, keyPendingMintState, saved)...)
		}
		if errors.Is(receiptErr, errMintReceiptForbidden) {
			resp.Diagnostics.AddWarning("Virtual key receipt permission required", receiptErr.Error())
		} else {
			resp.Diagnostics.AddWarning("Virtual key receipt temporarily unavailable", "The next refresh will retry credential recovery from the gateway receipt.")
		}
		return
	}
	if !resp.Diagnostics.HasError() {
		if recovering && missingRecoverableCredential() {
			resp.Diagnostics.AddWarning("Recovered virtual key credential unavailable",
				fmt.Sprintf("The gateway created the virtual key (id=%s), but its once-only credential is no longer available from the durable receipt. State has been updated with the key ID so you can revoke or replace it using terraform destroy or terraform apply -replace=<resource address>.", id))
		}
		if view.State == "expired" {
			resp.Diagnostics.AddWarning("Virtual key has expired",
				fmt.Sprintf("Key %s has expired on the gateway. Run terraform apply -replace=<resource address> to mint a replacement key, or terraform destroy to remove it.", view.ID))
		}
		clearPending()
	}
}

func virtualKeyReplacementPlanned(plan, state virtualKeyModel) bool {
	if state.State.ValueString() == "revoked" {
		return true
	}
	if !plan.Name.Equal(state.Name) ||
		!plan.ExpiresIn.Equal(state.ExpiresIn) ||
		!plan.ExpiresAt.Equal(state.ExpiresAt) ||
		!plan.Issue.Equal(state.Issue) {
		return true
	}
	if !plan.AllowedPools.Equal(state.AllowedPools) {
		if plan.AllowedPools.IsUnknown() || state.AllowedPools.IsUnknown() ||
			len(plan.AllowedPools.Elements()) != 0 || len(state.AllowedPools.Elements()) != 0 {
			return true
		}
	}
	if !plan.Labels.Equal(state.Labels) {
		if plan.Labels.IsUnknown() || state.Labels.IsUnknown() ||
			len(plan.Labels.Elements()) != 0 || len(state.Labels.Elements()) != 0 {
			return true
		}
	}
	return false
}

func (r *virtualKeyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	// Values unknown at config validation may now be known for a create or replacement.
	var plan virtualKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateKeyMintInputs(plan.Name, plan.ExpiresIn, &resp.Diagnostics)

	minting := req.State.Raw.IsNull()
	if !req.State.Raw.IsNull() {
		var state virtualKeyModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		minting = virtualKeyReplacementPlanned(plan, state)
		if state.State.ValueString() == "revoked" {
			// Even when configuration is unchanged, the replacement's
			// disposition differs from the refreshed revoked state.
			statePath := path.Root("state")
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, statePath, types.StringUnknown())...)
			resp.RequiresReplace.Append(statePath)
		}
	}
	if minting && !plan.ExpiresAt.IsNull() && !plan.ExpiresAt.IsUnknown() && plan.ExpiresAt.ValueInt64() <= time.Now().Unix() {
		resp.Diagnostics.AddAttributeError(
			path.Root("expires_at"),
			"Invalid expires_at",
			"expires_at must be in the future when creating or replacing a virtual key.",
		)
	}
}

func (r *virtualKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state virtualKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if state.State.ValueString() == "revoked" {
		resp.Diagnostics.AddError("Revoked virtual key requires replacement", "Refresh and create a replacement plan before applying.")
		return
	}
	if !plan.ExpiresIn.Equal(state.ExpiresIn) || !plan.Issue.Equal(state.Issue) {
		resp.Diagnostics.AddError("Mint-only virtual key settings require replacement", "Create a replacement plan to change expires_in or issue.")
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
	id := state.ID.ValueString()
	if _, placeholder := pendingMintAction(id); placeholder {
		resp.Diagnostics.AddError("Pending virtual key mint", "Refresh and create a new plan to reconcile the pending mint.")
		return
	}
	if body.Group != nil || body.Enabled != nil {
		storedETag, diags := req.Private.GetKey(ctx, keyETagState)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		var version string
		if len(storedETag) != 0 && json.Unmarshal(storedETag, &version) != nil {
			resp.Diagnostics.AddError("Invalid stored key version", "Refresh and create a new plan before updating this key.")
			return
		}
		etag := r.keyUpdateVersion(ctx, state, version, resp.Diagnostics.AddError)
		if etag == "" {
			return
		}
		var ok bool
		view, ok = r.patch(ctx, id, etag, body, resp.Diagnostics.AddError)
		if !ok {
			return
		}
	} else {
		var err error
		view, err = r.readKey(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Failed to re-read virtual key after update", err.Error())
			return
		}
		if keyAbsent(view) {
			resp.Diagnostics.AddError("Virtual key no longer exists", "Refresh and create a new plan before applying.")
			return
		}
	}

	// Carry the create-only credentials forward from prior state.
	plan.Token = state.Token
	plan.IssuedPublicID = state.IssuedPublicID
	plan.IssuedSecret = state.IssuedSecret
	applyKeyView(&plan, view, resp.Diagnostics.AddError)
	if resp.Diagnostics.HasError() {
		return
	}
	if generation := view.generation(); generation != "" {
		prior, diags := req.Private.GetKey(ctx, keyTokenGenState)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		rotated, err := plan.clearRotatedToken(generation, prior)
		if err != nil {
			resp.Diagnostics.AddError("Invalid stored token generation", err.Error())
			return
		}
		if rotated {
			// UseStateForUnknown pinned the old token in the plan.
			resp.Diagnostics.AddError("Virtual key rotated outside Terraform",
				fmt.Sprintf("Key %s was rotated to generation %s. Its stored token was cleared. Refresh and create a new plan before applying.", view.ID, generation))
		}
		if resp.Private != nil {
			resp.Diagnostics.Append(resp.Private.SetKey(ctx, keyTokenGenState, encodeETag(generation))...)
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	if resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, keyETagState, encodeETag(view.ETag))...)
	}
}

func (r *virtualKeyResource) postMint(ctx context.Context, action string, payload []byte, initial bool) (*keyView, bool, error) {
	response, err := r.client.doJSONWithHeaders(ctx, http.MethodPost, virtualKeysPath, bytes.NewReader(payload), "", action)
	if err != nil {
		if response == nil && isPreSendRequestError(err) {
			return nil, false, err
		}
		// A truncated body still carries its status: only a success, a server
		// error or an unreadable conflict leaves the mint outcome uncertain.
		if response == nil || response.StatusCode == http.StatusCreated || response.StatusCode >= 500 || response.StatusCode == http.StatusConflict {
			return nil, true, err
		}
		return nil, false, fmt.Errorf("POST /api/v1/admin/keys returned %d: %w", response.StatusCode, err)
	}
	if response.StatusCode == http.StatusCreated {
		var view keyView
		decodeErr := response.decode(&view)
		if gatewayKeyID(view.ID) {
			if decodeErr != nil {
				// The ID can still identify the key, but its metadata
				// must come from a successful readback.
				view.createdAtPresent = false
			}
			view.ETag = keyETag(response, &view)
			return &view, false, nil
		}
		return nil, true, fmt.Errorf("the gateway omitted the key identity or returned a malformed one")
	}
	uncertain := response.StatusCode >= 500 ||
		(response.StatusCode == http.StatusConflict && (!initial || response.ambiguousConflict() || response.errorReason() == "idempotency_in_flight"))
	return nil, uncertain,
		fmt.Errorf("POST /api/v1/admin/keys returned %d: %s", response.StatusCode, response.errorMessage())
}

// mint retries only with the same action and exact bytes, then reads its receipt.
func (r *virtualKeyResource) mint(ctx context.Context, body createKeyReq) (*keyView, pendingKeyMint, error) {
	if err := ctx.Err(); err != nil {
		return nil, pendingKeyMint{}, adminRequestError(err)
	}
	action := pendingMintPrefix + rand.Text()
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, pendingKeyMint{}, fmt.Errorf("could not encode the mint request")
	}
	pending := pendingKeyMint{ActionID: action}
	post := func(ctx context.Context, initial bool) (*keyView, bool, error) {
		return r.postMint(ctx, action, payload, initial)
	}
	issue := ""
	if len(body.Issue) != 0 {
		issue = body.Issue[0]
	}
	hasCredential := func(view *keyView) bool {
		if view == nil {
			return false
		}
		_, err := view.mintedCredential(issue)
		return err == nil
	}
	preserveCredential := func(next, prior *keyView) {
		if prior == nil {
			return
		}
		if next.Token == nil || *next.Token == "" {
			next.Token = prior.Token
			// A preserved token stays paired with the generation it was minted at,
			// so the live readback can detect a later rotation.
			preserved := prior.Token != nil && *prior.Token != ""
			if prior.Rotation != nil && (preserved || next.Rotation == nil) {
				next.Rotation = prior.Rotation
			}
			next.invalidRotation = next.invalidRotation || prior.invalidRotation
		} else if next.Rotation == nil && !next.invalidRotation {
			if prior.Rotation != nil {
				next.Rotation = prior.Rotation
			}
			next.invalidRotation = prior.invalidRotation
		}
		if issued := issuedOfKind(next.Issued, issue); issued == nil || issued.PublicID == "" || issued.Secret == "" {
			if previous := issuedOfKind(prior.Issued, issue); previous != nil &&
				(issued == nil || (previous.PublicID != "" && previous.Secret != "")) {
				next.Issued = prior.Issued
			}
		}
	}

	view, uncertain, postErr := post(ctx, true)
	if !uncertain && view == nil {
		return nil, pendingKeyMint{}, postErr
	}
	if hasCredential(view) && view.hasKeyMetadata() {
		return view, pendingKeyMint{}, nil
	}

	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	finish := func(view *keyView, verifyLive bool) (*keyView, pendingKeyMint, error) {
		if !verifyLive && view.hasKeyMetadata() {
			return view, pendingKeyMint{}, nil
		}
		attempts := 1
		if verifyLive {
			attempts = 2
		}
		readback, err := r.readKeyWithRetry(recovery, view.ID, attempts)
		if err == nil {
			if keyDeleted(readback) {
				return nil, pendingKeyMint{}, fmt.Errorf("key %s was minted but is already tombstoned or missing on the gateway", view.ID)
			}
			if readback.State == "revoked" {
				return readback, pendingKeyMint{}, nil
			}
			mintGen := view.generation()
			liveGen := readback.generation()
			if view.invalidRotation {
				// The mint response carried a malformed rotation generation, so we cannot
				// prove the minted token still matches the live key on readback.
				readback.Token = nil
				readback.tokenRotated = true
			} else if mintGen != "" && liveGen != "" && mintGen != liveGen {
				readback.Token = nil
				readback.tokenRotated = true
			} else {
				readback.Token = view.Token
			}
			readback.Issued = view.Issued
			return readback, pendingKeyMint{}, nil
		}
		readbackErr := fmt.Errorf("key %s was minted, but metadata readback failed: %w", view.ID, err)
		if verifyLive {
			pending.KeyID = view.ID
			pending.Token, pending.Issued = view.Token, view.Issued
			pending.TokenGeneration = view.generation()
			pending.InvalidRotation = view.invalidRotation
			view.Token, view.Issued = nil, nil
			return view, pending, readbackErr
		}
		if view.invalidRotation {
			pending.KeyID = view.ID
			pending.InvalidRotation = true
			return view, pending, readbackErr
		}
		return view, pendingKeyMint{}, readbackErr
	}
	if hasCredential(view) {
		return finish(view, false)
	}

	// If a success already identified the key, retain it even if recovery fails.
	replayed := false
	var replayErr error
	if ctx.Err() == nil {
		var replay *keyView
		replay, _, replayErr = post(recovery, false)
		if replay != nil && (view == nil || replay.ID == view.ID) {
			replayed = true
			preserveCredential(replay, view)
			if hasCredential(replay) {
				return finish(replay, true)
			}
			if view != nil && view.hasKeyMetadata() && !replay.hasKeyMetadata() {
				view.Token, view.Issued = replay.Token, replay.Issued
				if replay.Rotation != nil {
					view.Rotation = replay.Rotation
				}
				view.invalidRotation = view.invalidRotation || replay.invalidRotation
			} else {
				view = replay
			}
		}
	}
	minted, terminal, lookupErr := r.resolveMint(recovery, action)
	if lookupErr == nil {
		if minted == nil && view == nil {
			return nil, pendingKeyMint{}, fmt.Errorf("the gateway rejected mint operation %s", action)
		}
		if minted != nil && (view == nil || view.ID == minted.ID) {
			preserveCredential(minted, view)
			if view != nil && view.hasKeyMetadata() && !minted.hasKeyMetadata() {
				view.Token, view.Issued = minted.Token, minted.Issued
				if minted.Rotation != nil {
					view.Rotation = minted.Rotation
				}
				view.invalidRotation = view.invalidRotation || minted.invalidRotation
				return finish(view, true)
			}
			return finish(minted, true)
		}
	}
	if view != nil {
		finished, saved, err := finish(view, replayed)
		if finished != nil && finished.State != "revoked" && !terminal && !hasCredential(finished) && saved.ActionID == "" {
			pending.KeyID = finished.ID
			saved = pending
		}
		if errors.Is(lookupErr, errMintReceiptForbidden) && !hasCredential(finished) {
			if err != nil {
				return finished, saved, errors.Join(err, lookupErr)
			}
			return finished, saved, lookupErr
		}
		return finished, saved, err
	}
	return nil, pending, errors.Join(postErr, replayErr, lookupErr)
}

type operationReceiptView struct {
	Action   string          `json:"idempotency_key"`
	State    string          `json:"state"`
	Status   int             `json:"status"`
	Response json.RawMessage `json:"response"`
}

// resolveMint reports whether receipt lookup has reached a terminal outcome.
// A missing receipt is reported separately from other terminal lookup failures.
func (r *virtualKeyResource) resolveMint(ctx context.Context, action string) (*keyView, bool, error) {
	response, err := r.client.do(ctx, http.MethodGet, "/operations/"+url.PathEscape(action), nil)
	if err == nil && response.StatusCode == http.StatusOK {
		var receipt operationReceiptView
		if response.decode(&receipt) == nil && receipt.Action == action {
			if receipt.State == "rejected" {
				return nil, true, nil
			}
			var minted keyView
			if receipt.State == "applied" && receipt.Status == http.StatusCreated {
				decodeErr := json.Unmarshal(receipt.Response, &minted)
				if gatewayKeyID(minted.ID) {
					if decodeErr != nil {
						minted.createdAtPresent = false
					}
					return &minted, true, nil
				}
			}
		}
	}
	if response != nil && (response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone) {
		return nil, true, fmt.Errorf("%w for operation %s; verify the mint outcome on the gateway", errMintReceiptNotFound, action)
	}
	if response != nil && response.StatusCode == http.StatusForbidden {
		return nil, false, fmt.Errorf("%w: GET /api/v1/admin/operations/%s returned 403 forbidden: grant the admin credential the get_operations_key permission so Terraform can recover ambiguous virtual key mints", errMintReceiptForbidden, action)
	}
	if err != nil {
		return nil, false, fmt.Errorf("mint outcome could not be confirmed for operation %s (%w); check /operations/%s and reconcile the pending mint before removing it from Terraform state", action, err, action)
	}
	if response != nil {
		return nil, false, fmt.Errorf("mint outcome could not be confirmed for operation %s (HTTP %d: %s); check /operations/%s and reconcile the pending mint before removing it from Terraform state", action, response.StatusCode, response.errorMessage(), action)
	}
	return nil, false, fmt.Errorf("mint outcome could not be confirmed for operation %s; check /operations/%s and reconcile the pending mint before removing it from Terraform state", action, action)
}

func keyETag(response *adminResponse, view *keyView) string {
	etag := response.ETag
	if etag == "" {
		etag = view.ETag
	}
	if !strongETag(etag) {
		return ""
	}
	return etag
}

// readKey returns nil for an absent key and validates the identity before use.
func (r *virtualKeyResource) readKey(ctx context.Context, id string) (*keyView, error) {
	return r.readKeyWithRetry(ctx, id, 1)
}

func (r *virtualKeyResource) readKeyWithRetry(ctx context.Context, id string, attempts int) (*keyView, error) {
	response, err := r.client.do(ctx, http.MethodGet, virtualKeyPath(id), nil)
	for remaining := attempts - 1; remaining > 0; remaining-- {
		transient := response == nil || response.StatusCode >= 500 && response.StatusCode < 600
		if !transient {
			break
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, adminRequestError(ctx.Err())
		case <-timer.C:
		}
		response, err = r.client.do(ctx, http.MethodGet, virtualKeyPath(id), nil)
	}
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotFound {
		reason := response.errorReason()
		switch reason {
		case "unknown_resource":
			return nil, nil
		case "governance_off":
			return nil, fmt.Errorf("GET /api/v1/admin/keys/%s returned 404 (governance_off: governance is not enabled on this gateway); preserving virtual key state", id)
		default:
			return nil, fmt.Errorf("GET /api/v1/admin/keys/%s returned 404 without reason unknown_resource: %s; preserving virtual key state", id, response.errorMessage())
		}
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/v1/admin/keys/%s returned %d: %s", id, response.StatusCode, response.errorMessage())
	}
	var view keyView
	if err := response.decode(&view); err != nil {
		return nil, err
	}
	if view.ID == "" || view.ID != id {
		return nil, fmt.Errorf("the gateway omitted or returned a different key ID")
	}
	if !keyAbsent(&view) && !view.hasKeyMetadata() {
		return &view, fmt.Errorf("the gateway returned incomplete key metadata: name, state, enabled, created_at, group, labels, and expires_at are required")
	}
	view.ETag = keyETag(response, &view)
	return &view, nil
}

func (r *virtualKeyResource) keyUpdateVersion(ctx context.Context, baseline virtualKeyModel, etag string, addError func(string, string)) string {
	if strongETag(etag) {
		return etag
	}
	view, err := r.readKey(ctx, baseline.ID.ValueString())
	if err != nil {
		addError("Failed to read key version before update", err.Error())
		return ""
	}
	if keyAbsent(view) || !strongETag(view.ETag) {
		addError("No usable key version before update", "Refresh and create a new plan before updating this key.")
		return ""
	}
	if !keyMatchesBaseline(baseline, view, "updating", addError) {
		return ""
	}
	return view.ETag
}

// keyMatchesBaseline reports whether a live view still matches the planned state,
// adding a diagnostic when it does not.
func keyMatchesBaseline(baseline virtualKeyModel, view *keyView, action string, addError func(string, string)) bool {
	live := baseline
	valid := true
	applyKeyView(&live, view, func(summary, detail string) {
		valid = false
		addError(summary, detail)
	})
	if !valid {
		return false
	}
	if !live.Name.Equal(baseline.Name) || !live.Group.Equal(baseline.Group) ||
		!live.Enabled.Equal(baseline.Enabled) || !live.State.Equal(baseline.State) ||
		!live.AllowedPools.Equal(baseline.AllowedPools) || !live.Labels.Equal(baseline.Labels) ||
		!live.CreatedAt.Equal(baseline.CreatedAt) || !live.ExpiresAt.Equal(baseline.ExpiresAt) {
		addError("Virtual key changed since planning", fmt.Sprintf("Refresh and create a new plan before %s this key.", action))
		return false
	}
	return true
}

// keyDeleteVersion derives a conditional-delete version for state without a
// usable saved ETag. gone reports a key that is already deleted.
func (r *virtualKeyResource) keyDeleteVersion(ctx context.Context, baseline virtualKeyModel, addError func(string, string)) (etag string, gone bool) {
	view, err := r.readKey(ctx, baseline.ID.ValueString())
	if err != nil {
		addError("Failed to read key version before delete", err.Error())
		return "", false
	}
	if keyDeleted(view) {
		return "", true
	}
	if !strongETag(view.ETag) {
		addError("No usable key version before delete", "Refresh and create a new plan before deleting this key.")
		return "", false
	}
	if view.State == "revoked" {
		// A revoked projection may omit metadata; only its disposition is comparable.
		if baseline.State.ValueString() != "revoked" {
			addError("Virtual key changed since planning", "Refresh and create a new plan before deleting this key.")
			return "", false
		}
		return view.ETag, false
	}
	if !keyMatchesBaseline(baseline, view, "deleting", addError) {
		return "", false
	}
	return view.ETag, false
}

func knownLabels(labels types.Map) (map[string]string, error) {
	elements := labels.Elements()
	values := make(map[string]string, len(elements))
	for k, element := range elements {
		value, ok := element.(types.String)
		if !ok || value.IsNull() || value.IsUnknown() {
			return nil, fmt.Errorf("label %q must be a known, non-null string", k)
		}
		values[k] = value.ValueString()
	}
	return values, nil
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func equalUint64Ptr(a, b *uint64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func pendingKeyMatchesLive(baseline virtualKeyModel, pending pendingKeyMint, minted, live *keyView) bool {
	if !baseline.Name.IsNull() && !baseline.Name.IsUnknown() && live.Name != baseline.Name.ValueString() {
		return false
	}
	if !baseline.Group.IsUnknown() && !optString(live.Group).Equal(baseline.Group) {
		return false
	}
	if !baseline.AllowedPools.IsNull() && !baseline.AllowedPools.IsUnknown() {
		pools, err := knownStrings(baseline.AllowedPools, "allowed_pools")
		if err != nil || !slices.Equal(pools, live.AllowedPools) {
			return false
		}
	} else if len(live.AllowedPools) != 0 {
		return false
	}
	if !baseline.Labels.IsNull() && !baseline.Labels.IsUnknown() {
		labels, err := knownLabels(baseline.Labels)
		if err != nil || !equalStringMaps(labels, live.Labels) {
			return false
		}
	} else if len(live.Labels) != 0 {
		return false
	}
	if !baseline.ExpiresAt.IsNull() && !baseline.ExpiresAt.IsUnknown() {
		if live.ExpiresAt == nil {
			return false
		}
		exp, ok := signedInt64(*live.ExpiresAt)
		if !ok || exp != baseline.ExpiresAt.ValueInt64() {
			return false
		}
	}
	if live.Enabled == nil {
		return false
	}
	if !pending.DisableOnRecovery && !baseline.Enabled.Equal(types.BoolValue(false)) {
		if !*live.Enabled || live.State != "active" {
			return false
		}
	} else if live.State == "revoked" && (minted == nil || minted.State != "revoked") && baseline.State.ValueString() != "revoked" {
		return false
	}
	if minted != nil && minted.hasKeyMetadata() {
		if live.Name != minted.Name || live.State != minted.State ||
			!optString(live.Group).Equal(optString(minted.Group)) ||
			!slices.Equal(live.AllowedPools, minted.AllowedPools) ||
			!equalStringMaps(live.Labels, minted.Labels) ||
			live.CreatedAt != minted.CreatedAt ||
			!equalUint64Ptr(live.ExpiresAt, minted.ExpiresAt) ||
			minted.Enabled == nil || *live.Enabled != *minted.Enabled {
			return false
		}
	}
	return true
}

func (r *virtualKeyResource) pendingKeyDeleteVersion(ctx context.Context, id string, baseline virtualKeyModel, pending pendingKeyMint, minted *keyView, addError func(string, string)) (etag string, gone bool) {
	view, err := r.readKey(ctx, id)
	if err != nil {
		addError("Failed to read key version before delete", err.Error())
		return "", false
	}
	if keyDeleted(view) {
		return "", true
	}
	if !strongETag(view.ETag) {
		addError("No usable key version before delete", "Refresh and create a new plan before deleting this key.")
		return "", false
	}
	if !pendingKeyMatchesLive(baseline, pending, minted, view) {
		addError("Virtual key changed since planning", "Refresh and create a new plan before deleting this key.")
		return "", false
	}
	return view.ETag, false
}

func (r *virtualKeyResource) patch(ctx context.Context, id, etag string, body updateKeyReq, addError func(string, string)) (*keyView, bool) {
	response, err := r.client.doIfMatch(ctx, http.MethodPatch, virtualKeyPath(id), body, etag)
	reconcile := func() (*keyView, bool) {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		view, err := r.readKey(recovery, id)
		if err != nil || !keyPatchMatches(view, body) {
			if response == nil {
				addError("Virtual key update outcome could not be confirmed", "Refresh the key before applying another update.")
			} else {
				addError("Virtual key update applied but could not be confirmed", "Refresh the key before applying another update.")
			}
			return nil, false
		}
		return view, true
	}
	if response.versionConflict() {
		addError("Virtual key changed since planning", "Refresh and create a new plan before updating this key.")
		return nil, false
	}
	if err != nil {
		if response == nil || response.StatusCode == http.StatusOK || response.StatusCode == http.StatusConflict {
			return reconcile()
		}
		addError("Failed to update virtual key", err.Error())
		return nil, false
	}
	if response.ambiguousConflict() {
		return reconcile()
	}
	if response.StatusCode != http.StatusOK {
		addError("busbar rejected the virtual key update", fmt.Sprintf("PATCH /api/v1/admin/keys/%s returned %d: %s", id, response.StatusCode, response.errorMessage()))
		return nil, false
	}
	view := &keyView{}
	if err := response.decode(view); err != nil {
		return reconcile()
	}
	if view.ID == "" || view.ID != id {
		addError("Mismatched virtual key update response", "The gateway must return the requested key ID.")
		return nil, false
	}
	if !keyAbsent(view) && !view.hasKeyMetadata() {
		return reconcile()
	}
	if !keyPatchMatches(view, body) {
		addError("Virtual key update did not match the request", "Refresh the key before applying another update.")
		return nil, false
	}
	view.ETag = keyETag(response, view)
	return view, true
}

func keyAbsent(view *keyView) bool {
	return view == nil || view.State == "tombstoned" || view.State == "revoked"
}

func keyDeleted(view *keyView) bool {
	return view == nil || view.State == "tombstoned"
}

func keyPatchMatches(view *keyView, body updateKeyReq) bool {
	return !keyAbsent(view) && view.Enabled != nil &&
		(body.Enabled == nil || *view.Enabled == *body.Enabled) &&
		(body.Group == nil || (view.groupPresent && optString(view.Group).Equal(optString(*body.Group))))
}

func (r *virtualKeyResource) disableMintedKey(ctx context.Context, state virtualKeyModel, version string, addError func(string, string)) (*keyView, bool) {
	id := state.ID.ValueString()
	etag := r.keyUpdateVersion(ctx, state, version, addError)
	if etag != "" {
		disabled := false
		if updated, ok := r.patch(ctx, id, etag, updateKeyReq{Enabled: &disabled}, addError); ok {
			return updated, false
		}
	}
	if r.revokeMintedKey(ctx, id, etag, addError) {
		addError("Virtual key revoked after disable failure", fmt.Sprintf("Key %s was revoked because the requested disable could not be confirmed.", id))
		return nil, true
	}
	return nil, false
}

func (r *virtualKeyResource) revokeMintedKey(ctx context.Context, id, etag string, addError func(string, string)) bool {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	err := r.deleteKey(cleanup, id, etag)
	if errors.Is(err, errKeyDeleteVersionConflict) {
		view, readErr := r.readKey(cleanup, id)
		if readErr == nil && keyDeleted(view) {
			return true
		}
		if readErr == nil && !keyDeleted(view) && strongETag(view.ETag) {
			err = r.deleteKey(cleanup, id, view.ETag)
		}
	}
	if err != nil {
		addError("Failed to revoke virtual key after disable failure", fmt.Sprintf("Key %s: %s", id, err))
		return false
	}
	return true
}

func (r *virtualKeyResource) deleteKey(ctx context.Context, id, etag string) error {
	if !strongETag(etag) {
		return errors.New("no verified strong ETag for deletion. The key may still be enabled. Refresh and review it before retrying cleanup")
	}
	response, err := r.client.doIfMatch(ctx, http.MethodDelete, virtualKeyPath(id), nil, etag)
	if response.versionConflict() {
		return errKeyDeleteVersionConflict
	}
	reconcile := func() error {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		view, err := r.readKey(recovery, id)
		if err == nil && keyDeleted(view) {
			return nil
		}
		return fmt.Errorf("virtual key delete outcome could not be confirmed")
	}
	if err != nil {
		if response == nil {
			return reconcile()
		}
		switch response.StatusCode {
		case http.StatusOK, http.StatusNoContent, http.StatusNotFound, http.StatusConflict:
			return reconcile()
		}
		return err
	}
	if response.StatusCode == http.StatusNotFound {
		if response.errorReason() == "unknown_resource" {
			return nil
		}
		return fmt.Errorf("DELETE /api/v1/admin/keys/%s returned 404 without reason unknown_resource: %s; preserving virtual key state", id, response.errorMessage())
	}
	if response.ambiguousConflict() {
		return reconcile()
	}
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("DELETE /api/v1/admin/keys/%s returned %d: %s", id, response.StatusCode, response.errorMessage())
	}
	return nil
}

func (r *virtualKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state virtualKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	var etag string
	var pending pendingKeyMint
	var minted *keyView
	action, placeholder := pendingMintAction(id)
	if placeholder {
		var resolvedID, resolvedETag string
		if req.Private != nil {
			if raw, diags := req.Private.GetKey(ctx, keyPendingMintState); !diags.HasError() && len(raw) != 0 {
				if json.Unmarshal(raw, &pending) == nil && pending.KeyID != "" && pending.ActionID == action {
					resolvedID, resolvedETag = pending.KeyID, pending.ETag
				}
			}
		}
		if resolvedID != "" {
			id, etag = resolvedID, resolvedETag
		} else {
			var err error
			minted, _, err = r.resolveMint(ctx, action)
			if errors.Is(err, errMintReceiptNotFound) {
				resp.Diagnostics.AddError("Pending virtual key mint receipt not found",
					fmt.Sprintf("The gateway has no receipt for operation %s, so the mint outcome is unknown. Inspect live keys on the Busbar gateway (GET /api/v1/admin/keys) to determine whether the mint committed. Revoke the minted key or adopt it with terraform import if found. Once you confirm the key is absent, run terraform state rm <resource address> to remove the pending placeholder.", action))
				return
			}
			if err != nil {
				resp.Diagnostics.AddError("Pending virtual key mint", err.Error())
				return
			}
			if minted == nil {
				return
			}
			id, etag = minted.ID, minted.ETag
		}
	} else if req.Private != nil {
		storedETag, diags := req.Private.GetKey(ctx, keyETagState)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if len(storedETag) != 0 && json.Unmarshal(storedETag, &etag) != nil {
			resp.Diagnostics.AddError("Invalid stored key version", "Refresh and create a new plan before deleting this key.")
			return
		}
		if etag == "" {
			if raw, diags := req.Private.GetKey(ctx, keyPendingMintState); !diags.HasError() && len(raw) != 0 {
				if json.Unmarshal(raw, &pending) == nil && pending.KeyID == id && strongETag(pending.ETag) {
					etag = pending.ETag
				}
			}
		}
	}
	if !strongETag(etag) {
		if placeholder {
			var gone bool
			if etag, gone = r.pendingKeyDeleteVersion(ctx, id, state, pending, minted, resp.Diagnostics.AddError); gone || !strongETag(etag) {
				return
			}
		} else {
			// Never delete unconditionally: derive the version from a live read
			// that still matches the planned state.
			var gone bool
			if etag, gone = r.keyDeleteVersion(ctx, state, resp.Diagnostics.AddError); gone || !strongETag(etag) {
				return
			}
		}
	}
	if err := r.deleteKey(ctx, id, etag); errors.Is(err, errKeyDeleteVersionConflict) {
		resp.Diagnostics.AddError("Virtual key changed since planning", "Refresh and create a new plan before deleting this key.")
	} else if err != nil {
		resp.Diagnostics.AddError("Failed to delete virtual key", err.Error())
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
	if len(v.AllowedPools) == 0 && (m.AllowedPools.IsNull() || m.AllowedPools.IsUnknown()) {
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
	m.Enabled = types.BoolPointerValue(v.Enabled)
	m.State = types.StringValue(v.State)
	createdAt, ok := signedInt64(v.CreatedAt)
	if !ok {
		addError("Invalid virtual key response", "created_at exceeds the Terraform integer range.")
	} else {
		m.CreatedAt = types.Int64Value(createdAt)
	}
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
