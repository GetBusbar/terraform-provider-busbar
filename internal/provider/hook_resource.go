package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/numberdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type nullWhenOmittedStringModifier struct{}

func (nullWhenOmittedStringModifier) Description(context.Context) string {
	return "Plans null when omitted from configuration so removing on_empty clears the gateway value."
}

func (m nullWhenOmittedStringModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (nullWhenOmittedStringModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.ConfigValue.IsNull() {
		resp.PlanValue = types.StringNull()
	}
}

type emptyWhenOmittedListModifier struct{}

func (emptyWhenOmittedListModifier) Description(context.Context) string {
	return "Plans an empty list when omitted from configuration so removing phase resets to all four core stages."
}

func (m emptyWhenOmittedListModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (emptyWhenOmittedListModifier) PlanModifyList(_ context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if req.ConfigValue.IsNull() {
		resp.PlanValue = types.ListValueMust(types.StringType, []attr.Value{})
	}
}

const (
	maxHookSettingsBytes    = 64 << 10
	maxHookSettingsKeys     = 256
	maxHookRegistryPages    = 1000
	maxHookRegistryNames    = 100000
	hookRegistryScanTimeout = 30 * time.Second
	hooksPath               = "/hooks"
	hookETagState           = "hook_etag"
	hookSettingsETagState   = "hook_settings_etag"
	hookReplacementState    = "hook_replacement"
)

func hookPath(name string) string {
	return hooksPath + "/" + url.PathEscape(name)
}

// Ensure the resource satisfies the framework interfaces.
var (
	_ resource.Resource                   = (*hookResource)(nil)
	_ resource.ResourceWithConfigure      = (*hookResource)(nil)
	_ resource.ResourceWithImportState    = (*hookResource)(nil)
	_ resource.ResourceWithValidateConfig = (*hookResource)(nil)
)

// hookResource manages an installed signed hook plugin. Reads expose the module
// through transport{kind,target} and redact settings values, which stay in state.
type hookResource struct {
	managedResource
}

// NewHookResource is the resource factory registered on the provider.
func NewHookResource() resource.Resource {
	return &hookResource{}
}

// hookModel maps busbar_hook state.
type hookModel struct {
	Name      types.String `tfsdk:"name"`
	Module    types.String `tfsdk:"module"`
	Kind      types.String `tfsdk:"kind"`
	Socket    types.String `tfsdk:"socket"`
	Webhook   types.String `tfsdk:"webhook"`
	TimeoutMS types.Number `tfsdk:"timeout_ms"`
	OnError   types.String `tfsdk:"on_error"`
	Prompt    types.String `tfsdk:"prompt"`
	User      types.String `tfsdk:"user"`
	Priority  types.Int64  `tfsdk:"priority"`
	Phase     types.List   `tfsdk:"phase"`
	OnEmpty   types.String `tfsdk:"on_empty"`
	Settings  types.String `tfsdk:"settings"`
	Global    types.Bool   `tfsdk:"global"`
	Default   types.Bool   `tfsdk:"default"`
}

// hookCfg is the write-side config object (busbar HookCfg). deny_unknown_fields
// on the server means only these keys may be sent; omitempty keeps optional keys
// off the wire so the server defaults apply.
type hookCfg struct {
	Kind      string          `json:"kind"`
	Module    string          `json:"module"`
	TimeoutMS *uint64         `json:"timeout_ms,omitempty"`
	OnError   *string         `json:"on_error,omitempty"`
	Prompt    *string         `json:"prompt,omitempty"`
	User      *string         `json:"user,omitempty"`
	Priority  *int64          `json:"priority,omitempty"`
	Phase     *[]string       `json:"phase,omitempty"`
	Groups    *[]string       `json:"groups,omitempty"`
	Signals   *[]string       `json:"signals,omitempty"`
	OnEmpty   *string         `json:"on_empty,omitempty"`
	Settings  json.RawMessage `json:"settings,omitempty"`
	Global    *bool           `json:"global,omitempty"`
	Default   *bool           `json:"default,omitempty"`
}

// registerHookReq is the POST /hooks body.
type registerHookReq struct {
	Name   string  `json:"name"`
	Config hookCfg `json:"config"`
}

// putHookReq is the PUT /hooks/{name} body (name rides the path).
type putHookReq struct {
	Config hookCfg `json:"config"`
}

// hookView is the read/mutation response projection (busbar HookView). The
// settings bag is projected as key names only (settings_keys), so settings
// values are never read back.
type hookView struct {
	Name         string            `json:"name"`
	Kind         *string           `json:"kind"`
	Transport    *hookTransport    `json:"transport"`
	Prompt       *string           `json:"prompt"`
	User         *string           `json:"user"`
	Priority     *int64            `json:"priority"`
	Phase        wireStrings       `json:"phase"`
	OnError      *string           `json:"on_error"`
	OnEmpty      json.RawMessage   `json:"on_empty"`
	Default      *bool             `json:"default"`
	TimeoutMS    *uint64           `json:"timeout_ms"`
	Global       *bool             `json:"global"`
	Groups       wireStrings       `json:"groups"`
	Signals      wireStrings       `json:"signals"`
	SettingsKeys wireStrings       `json:"settings_keys"`
	FiresAt      wireStrings       `json:"fires_at"`
	Attachments  []json.RawMessage `json:"attachments"`
}

func (v *hookView) validate() error {
	if v.Name == "" || v.Kind == nil || v.Transport == nil || v.Transport.Kind == "" || v.Transport.Target == nil ||
		v.Prompt == nil || v.User == nil || v.Priority == nil || v.Phase == nil || v.OnError == nil ||
		v.OnEmpty == nil || v.Default == nil || v.TimeoutMS == nil || v.Global == nil || v.Groups == nil ||
		v.Signals == nil || v.SettingsKeys == nil || v.FiresAt == nil || v.Attachments == nil {
		return fmt.Errorf("the gateway omitted a required hook field or returned null for a required non-null field")
	}
	var onEmpty *string
	var target *string
	if json.Unmarshal(v.OnEmpty, &onEmpty) != nil || json.Unmarshal(v.Transport.Target, &target) != nil {
		return fmt.Errorf("hook on_empty and transport.target must be strings or null")
	}
	switch v.Transport.Kind {
	case "plugin":
		if target == nil || *target == "" {
			return fmt.Errorf("hook plugin transport must specify a non-empty target")
		}
	case "none":
		if target != nil {
			return fmt.Errorf("hook transport target must be null when kind is none")
		}
	default:
		return fmt.Errorf("hook transport kind must be plugin or none")
	}
	return nil
}

type hookTransport struct {
	Kind   string          `json:"kind"`   // plugin | none
	Target json.RawMessage `json:"target"` // installed module name; null when no transport
}

func (r *hookResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_hook"
}

// Replacement Create has no prior state. Keep only the facts needed to
// reject a lossy replacement before Terraform destroys the existing hook.
type hookReplacementInfo struct {
	HasGroups   bool  `json:"has_groups"`
	HasSignals  *bool `json:"has_signals"` // nil for older state that never checked signals
	HasSettings bool  `json:"has_settings"`
}

func (v *hookView) replacementInfo() []byte {
	raw, _ := json.Marshal(hookReplacementInfo{
		HasGroups:   len(v.Groups) != 0,
		HasSignals:  new(len(v.Signals) != 0),
		HasSettings: len(v.SettingsKeys) != 0,
	})
	return raw
}

func requireHookReplacement(ctx context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
	resp.RequiresReplace = true
	raw, diags := req.Private.GetKey(ctx, hookReplacementState)
	resp.Diagnostics.Append(diags...)
	if len(raw) == 0 {
		// State without an ETag cannot authorize a DELETE. Older state with
		// an ETag must be refreshed to establish the replacement constraints.
		etag, diags := req.Private.GetKey(ctx, hookETagState)
		resp.Diagnostics.Append(diags...)
		if len(etag) == 0 {
			return
		}
	}
	var info hookReplacementInfo
	if json.Unmarshal(raw, &info) != nil || info.HasSignals == nil {
		resp.Diagnostics.AddError("Missing hook replacement information", "Refresh and create a new plan before replacing this hook.")
		return
	}
	if info.HasGroups {
		resp.Diagnostics.AddError("Hook caller groups cannot be preserved", "Replacing this hook would remove its caller group restrictions and allow all callers. Keep the current name and grants or manage the replacement on the gateway.")
	}
	if *info.HasSignals {
		resp.Diagnostics.AddError("Hook signals cannot be preserved", "Replacing this hook would discard its configured signals. Keep the current name and grants or manage the replacement on the gateway.")
	}
	if info.HasSettings {
		var settings types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("settings"), &settings)...)
		if settings.IsNull() || settings.IsUnknown() {
			resp.Diagnostics.AddError("Hook settings cannot be recovered", "The gateway redacts settings values. Configure the complete settings object explicitly before replacing this hook.")
		}
	}
	var priorGlobal, global types.Bool
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("global"), &priorGlobal)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("global"), &global)...)
	if priorGlobal.ValueBool() && (global.IsNull() || global.IsUnknown()) {
		resp.Diagnostics.AddAttributeError(path.Root("global"), "Hook global attachment must be explicit", "Replacing this hook without a known global value would remove its global attachment. Set global = true to keep it or global = false to remove it.")
	}
	for _, name := range []string{"prompt", "user"} {
		var prior, configured types.String
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(name), &prior)...)
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &configured)...)
		if grant := prior.ValueString(); grant != "" && grant != "no" && (configured.IsNull() || configured.IsUnknown()) {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Hook access grant must be explicit", fmt.Sprintf("Replacing this hook without a known %[1]s value would reset its %[1]s grant from %[2]q to \"no\". Set %[1]s = %[2]q to keep it or %[1]s = \"no\" to revoke it.", name, grant))
		}
	}
}

func (r *hookResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const description = "Changing this attribute requires replacing the hook."
	replace := stringplanmodifier.RequiresReplaceIf(requireHookReplacement, description, description)
	resp.Schema = schema.Schema{
		Description: "A routing hook backed by an installed signed plugin (POST/GET/PUT/DELETE /api/v1/admin/hooks). Creating a hook requires the get_hooks and post_hooks admin verbs. The grant fields kind, prompt, and user are immutable; changing them replaces the hook. Settings are sensitive and write-only on current gateways; import cannot recover them.",
		Attributes: map[string]schema.Attribute{
			"module": schema.StringAttribute{Required: true, Description: "Canonical installed signed hook plugin name on the gateway (not an alias; the gateway reports the canonical plugin name in transport.target)."},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Unique hook name (<= 256 chars; not a reserved terminal name). Immutable; changing it replaces the hook.",
				PlanModifiers: []planmodifier.String{
					replace,
				},
			},
			"kind": schema.StringAttribute{
				Required: true,
				Description: "Transport contract: tap (fire-and-forget, non-blocking) or gate " +
					"(blocking, may rewrite/reject). Immutable grant; changing it replaces the hook.",
				PlanModifiers: []planmodifier.String{
					replace,
				},
			},
			"socket": schema.StringAttribute{
				DeprecationMessage: "Removed in busbar 1.5; use module and plugin settings.",
				Optional:           true,
				Description:        "Unsupported since busbar 1.5; use module and plugin settings.",
			},
			"webhook": schema.StringAttribute{
				DeprecationMessage: "Removed in busbar 1.5; use module and plugin settings.",
				Optional:           true,
				Description:        "Unsupported since busbar 1.5; use module and plugin settings.",
			},
			"timeout_ms": schema.NumberAttribute{
				Optional:    true,
				Computed:    true,
				Default:     numberdefault.StaticBigFloat(big.NewFloat(1)),
				Description: "Per-call timeout in milliseconds. Defaults to 1.",
			},
			"on_error": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("nothing"),
				Description: "Behavior when the hook errors/times out: a terminal (weighted, reject, first, nothing) or another hook name. Defaults to nothing.",
			},
			"prompt": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Prompt-content access grant: no, ro, or rw. Defaults to no on creation. Omitting it on an existing hook preserves its current grant. Changing the grant replaces the hook. Explicitly setting no on a hook with access revokes access by replacing the hook. (rw is invalid on a tap.)",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					replace,
				},
			},
			"user": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Caller-identity access grant: no or ro. Defaults to no on creation. Omitting it on an existing hook preserves its current grant. Changing the grant replaces the hook. Explicitly setting no on a hook with access revokes access by replacing the hook.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					replace,
				},
			},
			"priority": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(0),
				Description: "Ordering priority within a stage. Defaults to 0.",
			},
			"phase": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Description: "Configured pipeline stages: request, candidate, routing, or response. Omitted or empty selects all four core stages. Reads preserve the configured list.",
				PlanModifiers: []planmodifier.List{
					emptyWhenOmittedListModifier{},
				},
			},
			"on_empty": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Fallback policy when the hook yields an empty ranking: weighted, reject, or first. Unset reads back null.",
				PlanModifiers: []planmodifier.String{
					nullWhenOmittedStringModifier{},
				},
			},
			"settings": schema.StringAttribute{
				Sensitive:   true,
				Optional:    true,
				Computed:    true,
				Description: "Opaque per-hook settings as a JSON object string (<= 64KiB, <= 256 keys). Defaults to {}.",
			},
			"global": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Whether the hook fires globally across all pools (attached at pools.hooks). Defaults to false on creation. Omitting it on an existing hook preserves its current global attachment.",
			},
			"default": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Whether this hook replaces the default ordering hook for pools with no named base. Defaults to false.",
			},
		},
	}
}

// ValidateConfig rejects known-invalid values at plan time, so a replacement
// cannot destroy the working hook before Create reports them.
func (r *hookResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg hookModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := validateHookCfg(&cfg, true); err != nil {
		resp.Diagnostics.AddError("Invalid hook configuration", err.Error())
		return
	}
	// buildCfg skips unknown values; stand in for values resolved later.
	if cfg.Module.IsNull() || cfg.Module.IsUnknown() {
		cfg.Module = types.StringValue("unknown")
	}
	if cfg.Kind.IsNull() || cfg.Kind.IsUnknown() {
		cfg.Kind = types.StringValue("gate")
	}
	cfg.Phase = types.ListNull(types.StringType)
	if _, err := r.buildCfg(&cfg); err != nil {
		resp.Diagnostics.AddError("Invalid hook configuration", err.Error())
	}
}

func validateHookName(name string) error {
	if name == "" || len(name) > maxHookRegistryNameBytes {
		return fmt.Errorf("name must be between 1 and %d bytes", maxHookRegistryNameBytes)
	}
	switch name {
	case "weighted", "reject", "first", "nothing":
		return fmt.Errorf("name %q is a reserved terminal name", name)
	}
	return nil
}

func validateHookPhaseElements(list types.List, allowUnknown bool) error {
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	for _, element := range list.Elements() {
		stage, ok := element.(types.String)
		if !ok || stage.IsNull() || (!allowUnknown && stage.IsUnknown()) {
			return fmt.Errorf("phase must contain known, non-null stage names")
		}
		if stage.IsUnknown() {
			continue
		}
		switch stage.ValueString() {
		case "request", "candidate", "routing", "response":
		default:
			return fmt.Errorf("phase stages must be request, candidate, routing, or response")
		}
	}
	return nil
}

func validateHookCfg(m *hookModel, allowUnknown bool) error {
	if allowUnknown && !m.Name.IsNull() && !m.Name.IsUnknown() {
		if err := validateHookName(m.Name.ValueString()); err != nil {
			return err
		}
	}
	if !m.Kind.IsNull() && !m.Kind.IsUnknown() {
		switch m.Kind.ValueString() {
		case "tap", "gate":
		default:
			return fmt.Errorf("kind must be tap or gate")
		}
	} else if !allowUnknown {
		return fmt.Errorf("kind must be tap or gate")
	}
	if !m.Prompt.IsNull() && !m.Prompt.IsUnknown() {
		switch m.Prompt.ValueString() {
		case "no", "ro", "rw":
		default:
			return fmt.Errorf("prompt must be no, ro, or rw")
		}
		if !m.Kind.IsNull() && !m.Kind.IsUnknown() && m.Kind.ValueString() == "tap" && m.Prompt.ValueString() == "rw" {
			return fmt.Errorf("tap hooks cannot use prompt = \"rw\"")
		}
	}
	if !m.User.IsNull() && !m.User.IsUnknown() {
		switch m.User.ValueString() {
		case "no", "ro":
		default:
			return fmt.Errorf("user must be no or ro")
		}
	}
	if !m.OnEmpty.IsNull() && !m.OnEmpty.IsUnknown() {
		switch m.OnEmpty.ValueString() {
		case "reject", "weighted", "first":
		default:
			return fmt.Errorf("on_empty must be reject, weighted, or first")
		}
	}
	if !m.Priority.IsNull() && !m.Priority.IsUnknown() {
		p := m.Priority.ValueInt64()
		if p < 0 || p > 65535 {
			return fmt.Errorf("priority must be between 0 and 65535")
		}
	}
	return validateHookPhaseElements(m.Phase, allowUnknown)
}

// buildCfg projects the model onto the write-side HookCfg.
func (r *hookResource) buildCfg(m *hookModel) (hookCfg, error) {
	cfg := hookCfg{Kind: m.Kind.ValueString(), Module: m.Module.ValueString()}
	if err := validateHookCfg(m, false); err != nil {
		return cfg, err
	}
	if cfg.Module == "" {
		return cfg, fmt.Errorf("module must name an installed hook plugin")
	}
	if !m.Socket.IsNull() && !m.Socket.IsUnknown() || !m.Webhook.IsNull() && !m.Webhook.IsUnknown() {
		return cfg, fmt.Errorf("socket and webhook were removed in busbar 1.5; use module and plugin settings")
	}
	if !m.TimeoutMS.IsNull() && !m.TimeoutMS.IsUnknown() {
		timeout, accuracy := m.TimeoutMS.ValueBigFloat().Uint64()
		if accuracy != big.Exact {
			return cfg, fmt.Errorf("timeout_ms must be an unsigned 64-bit integer")
		}
		cfg.TimeoutMS = &timeout
	}
	if !m.OnError.IsNull() && !m.OnError.IsUnknown() {
		cfg.OnError = m.OnError.ValueStringPointer()
	}
	if !m.Prompt.IsNull() && !m.Prompt.IsUnknown() {
		cfg.Prompt = m.Prompt.ValueStringPointer()
	}
	if !m.User.IsNull() && !m.User.IsUnknown() {
		cfg.User = m.User.ValueStringPointer()
	}
	if !m.Priority.IsNull() && !m.Priority.IsUnknown() {
		cfg.Priority = m.Priority.ValueInt64Pointer()
	}
	if !m.Phase.IsNull() && !m.Phase.IsUnknown() {
		elements := m.Phase.Elements()
		phase := make([]string, 0, len(elements))
		for _, element := range elements {
			stage, ok := element.(types.String)
			if !ok || stage.IsNull() || stage.IsUnknown() {
				return cfg, fmt.Errorf("phase must contain known, non-null stage names")
			}
			switch stage.ValueString() {
			case "request", "candidate", "routing", "response":
				phase = append(phase, stage.ValueString())
			default:
				return cfg, fmt.Errorf("phase stages must be request, candidate, routing, or response")
			}
		}
		cfg.Phase = &phase
	}
	if !m.OnEmpty.IsNull() && !m.OnEmpty.IsUnknown() {
		cfg.OnEmpty = m.OnEmpty.ValueStringPointer()
	}
	if !m.Global.IsNull() && !m.Global.IsUnknown() {
		cfg.Global = m.Global.ValueBoolPointer()
	}
	if !m.Default.IsNull() && !m.Default.IsUnknown() {
		cfg.Default = m.Default.ValueBoolPointer()
	}
	if !m.Settings.IsNull() && !m.Settings.IsUnknown() {
		if err := cfg.setSettings(m.Settings.ValueString()); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func (cfg *hookCfg) setSettings(document string) error {
	if len(document) > maxHookSettingsBytes {
		return fmt.Errorf("settings must not exceed 64 KiB")
	}
	raw := json.RawMessage(document)
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil || settings == nil {
		return fmt.Errorf("settings must be a valid JSON object")
	}
	if len(settings) > maxHookSettingsKeys {
		return fmt.Errorf("settings must contain at most %d keys", maxHookSettingsKeys)
	}
	cfg.Settings = raw
	return nil
}

func (r *hookResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan hookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cfg, err := r.buildCfg(&plan)
	if err != nil {
		resp.Diagnostics.AddError("Invalid hook configuration", err.Error())
		return
	}
	body := registerHookReq{Name: plan.Name.ValueString(), Config: cfg}

	if err := r.client.lockConfigMutation(ctx); err != nil {
		resp.Diagnostics.AddError("Config mutation interrupted", err.Error())
		return
	}
	defer r.client.unlockConfigMutation()

	etag, fromCache, err := r.hookCreateVersion(ctx, body.Name)
	if err != nil {
		resp.Diagnostics.AddError("Cannot create hook", err.Error())
		return
	}
	httpResp, postErr := r.client.doIfMatch(ctx, http.MethodPost, hooksPath, body, etag)
	if fromCache && httpResp.versionConflict() {
		r.client.invalidateHookNames()
		etag, _, err = r.hookCreateVersion(ctx, body.Name)
		if err != nil {
			resp.Diagnostics.AddError("Cannot create hook", err.Error())
			return
		}
		httpResp, postErr = r.client.doIfMatch(ctx, http.MethodPost, hooksPath, body, etag)
	}
	if httpResp == nil {
		r.client.invalidateHookNames()
		resp.Diagnostics.AddError("Hook registration could not be confirmed", "The POST response was lost, so ownership cannot be verified without an HTTP 201 acknowledgement. Inspect the gateway and import the hook if this apply created it.")
		return
	}
	if httpResp.versionConflict() {
		r.client.invalidateHookNames()
		resp.Diagnostics.AddError("Hook changed since planning", "Refresh and create a new plan before registering this hook.")
		return
	}
	var view hookView
	var version string
	if httpResp.StatusCode != http.StatusCreated {
		if httpResp.StatusCode >= 400 && httpResp.StatusCode < 500 {
			r.client.invalidateHookNames()
			resp.Diagnostics.AddError(
				"busbar rejected the hook registration",
				fmt.Sprintf("POST /api/v1/admin/hooks returned %d: %s", httpResp.StatusCode, httpResp.errorMessage()),
			)
			return
		}
		// Only 201 proves this request registered the name; a readback cannot
		// tell this apply's hook from a matching one another writer registered.
		r.client.invalidateHookNames()
		resp.Diagnostics.AddError(
			"Hook registration could not be confirmed",
			fmt.Sprintf("POST /api/v1/admin/hooks returned %d (%s), so ownership cannot be verified without an HTTP 201 acknowledgement. Inspect the gateway and import the hook if this apply created it.", httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	} else {
		if strongETag(httpResp.ETag) {
			version = httpResp.ETag
		}
		if version == "" || postErr != nil || httpResp.decode(&view) != nil || view.validate() != nil || view.Name != body.Name {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if recovered, recoveredVersion := r.recoverHookCreate(recovery, body, etag, version); recovered != nil {
				view, version = *recovered, recoveredVersion
				resp.Diagnostics.AddWarning("Recovered hook registration", "The gateway readback confirmed the hook after an incomplete registration response.")
			} else {
				resp.Diagnostics.AddError("Hook registered but readback failed", "The gateway acknowledged registration with HTTP 201, but a complete hook response could not be confirmed. Refresh and create a new plan before making further changes.")
			}
		} else if !hookIdentityMatches(view, body.Name, cfg.Module, cfg.Kind, hookGrant(cfg.Prompt), hookGrant(cfg.User)) {
			resp.Diagnostics.AddError("Hook registration mismatch", "The gateway registered the hook but returned a different module, kind, or access grant. Inspect the hook before retrying.")
		}
		if resp.Diagnostics.HasError() {
			r.client.recordHookTransition(etag, version, body.Name)
			r.client.invalidateHookNames()
			// The 201 confirms ownership of the name even when the view cannot be trusted.
			stateCtx := context.WithoutCancel(ctx)
			resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
			finalizePartialState(&resp.State, &resp.Diagnostics)
			if resp.Private != nil && version != "" {
				resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookETagState, encodeETag(version))...)
			}
			return
		}
	}
	r.client.recordHookMutation(etag, version, body.Name, true)
	applyHookView(&plan, &view)
	settingsConfirmed := settingsConfirmedBy(&plan, &view)
	stateCtx := context.WithoutCancel(ctx)
	resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
	if resp.Private != nil && version != "" {
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookETagState, encodeETag(version))...)
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookReplacementState, view.replacementInfo())...)
		if settingsConfirmed && !plan.Settings.IsNull() {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookSettingsETagState, encodeETag(version))...)
		}
	}
	if !settingsConfirmed {
		resp.Diagnostics.AddError("Hook settings not confirmed", hookSettingsMismatchDetail)
	}
}

const hookSettingsMismatchDetail = "The gateway accepted the hook but reported different settings keys than requested. Settings were cleared from state; configure the complete settings object and apply again."

// settingsConfirmedBy clears planned settings the response contradicts; a null
// plan claims nothing and is always confirmed.
func settingsConfirmedBy(plan *hookModel, view *hookView) bool {
	if plan.Settings.IsNull() || (view.SettingsKeys != nil && hookSettingsKeysMatch(plan.Settings.ValueString(), view.SettingsKeys)) {
		return true
	}
	plan.Settings = types.StringNull()
	return false
}

func (r *hookResource) recoverHookCreate(ctx context.Context, request registerHookReq, before, acknowledged string) (*hookView, string) {
	response, err := r.client.do(ctx, http.MethodGet, hookPath(request.Name), nil)
	if err != nil || response.StatusCode != http.StatusOK {
		return nil, ""
	}
	if acknowledged != "" {
		if response.ETag != acknowledged {
			return nil, ""
		}
	} else if !nextConfigGeneration(before, response.ETag) {
		return nil, ""
	}
	var view hookView
	if response.decode(&view) != nil || view.validate() != nil || !hookIdentityMatches(view, request.Name, request.Config.Module, request.Config.Kind,
		hookGrant(request.Config.Prompt), hookGrant(request.Config.User)) {
		return nil, ""
	}
	settings := string(request.Config.Settings)
	if settings == "" {
		settings = "{}"
	}
	if !hookSettingsKeysMatch(settings, view.SettingsKeys) {
		return nil, ""
	}
	return &view, response.ETag
}

func hookGrant(value *string) string {
	if value == nil {
		return "no"
	}
	return *value
}

func hookIdentityMatches(view hookView, name, module, kind, prompt, user string) bool {
	var target *string
	_ = json.Unmarshal(view.Transport.Target, &target)
	return name != "" && module != "" && kind != "" && prompt != "" && user != "" &&
		view.Name == name && *view.Kind == kind && view.Transport.Kind == "plugin" &&
		target != nil && *target == module && *view.Prompt == prompt && *view.User == user
}

const (
	maxHookRegistryNameBytes   = 256
	maxHookRegistryCursorBytes = 4096
	maxHookRegistryScanBytes   = 8 << 20
)

type hookRegistryItemView struct {
	Name string `json:"name"`
}

type hookRegistryPageView struct {
	Items []hookRegistryItemView `json:"items"`
	Next  json.RawMessage        `json:"next_cursor"`
}

// hookCreateVersion uses a generation-bound snapshot or reads every registry page.
func (r *hookResource) hookCreateVersion(ctx context.Context, name string) (string, bool, error) {
	if version := r.client.hookNamesETag; version != "" {
		// A stale negative still requires If-Match on POST. Recheck a positive
		// so an external deletion cannot cause a false duplicate rejection.
		if _, exists := r.client.hookNames[name]; !exists {
			return version, true, nil
		}
		r.client.invalidateHookNames()
	}
	scanCtx, cancel := context.WithTimeout(ctx, hookRegistryScanTimeout)
	defer cancel()
	var version, cursor string
	var count, scanBytes int
	names := make(map[string]struct{})
	seen := make(map[string]bool)
	for pageNumber := 1; ; pageNumber++ {
		if pageNumber > maxHookRegistryPages {
			return "", false, fmt.Errorf("hook registry scan exceeded %d pages; check the gateway pagination before retrying", maxHookRegistryPages)
		}
		if err := scanCtx.Err(); err != nil {
			return "", false, fmt.Errorf("hook registry scan interrupted: %w", err)
		}
		endpoint := hooksPath
		if cursor != "" {
			endpoint += "?cursor=" + url.QueryEscape(cursor)
		}
		response, err := r.client.do(scanCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", false, fmt.Errorf("could not read the hook registry: %w", err)
		}
		if response.StatusCode == http.StatusForbidden {
			return "", false, fmt.Errorf("GET /api/v1/admin/hooks was forbidden; hook creation requires the get_hooks admin verb for the registry preflight")
		}
		if response.StatusCode != http.StatusOK || !strongETag(response.ETag) || (version != "" && version != response.ETag) {
			return "", false, fmt.Errorf("could not read the hook registry at a single configuration generation")
		}
		version = response.ETag
		var page hookRegistryPageView
		if err := response.decode(&page); err != nil {
			return "", false, err
		}
		if page.Items == nil || page.Next == nil {
			return "", false, fmt.Errorf("the gateway returned an incomplete hook registry page")
		}
		count += len(page.Items)
		if count > maxHookRegistryNames {
			return "", false, fmt.Errorf("hook registry scan exceeded %d hooks; check the gateway pagination before retrying", maxHookRegistryNames)
		}
		for _, hook := range page.Items {
			if hook.Name == "" {
				return "", false, fmt.Errorf("the gateway omitted a hook name")
			}
			if len(hook.Name) > maxHookRegistryNameBytes {
				return "", false, fmt.Errorf("the gateway returned an oversized hook name")
			}
			if _, ok := names[hook.Name]; !ok {
				scanBytes += len(hook.Name)
				if scanBytes > maxHookRegistryScanBytes {
					return "", false, fmt.Errorf("hook registry scan exceeded %d bytes; check the gateway pagination before retrying", maxHookRegistryScanBytes)
				}
				names[hook.Name] = struct{}{}
			}
		}
		var next *string
		if err := json.Unmarshal(page.Next, &next); err != nil {
			return "", false, fmt.Errorf("the gateway returned an invalid hook registry cursor")
		}
		_, duplicate := names[name]
		if next == nil {
			r.client.hookNamesETag, r.client.hookNames = version, names
		}
		// Stop at the duplicate's page; an incomplete snapshot is never cached.
		if duplicate {
			return "", false, fmt.Errorf("hook %q already exists; import it before managing it with Terraform", name)
		}
		if next == nil {
			return version, false, nil
		}
		cursor = *next
		if cursor == "" || len(cursor) > maxHookRegistryCursorBytes || seen[cursor] {
			return "", false, fmt.Errorf("the gateway returned an invalid hook registry cursor")
		}
		scanBytes += len(cursor)
		if scanBytes > maxHookRegistryScanBytes {
			return "", false, fmt.Errorf("hook registry scan exceeded %d bytes; check the gateway pagination before retrying", maxHookRegistryScanBytes)
		}
		seen[cursor] = true
	}
}

func (r *hookResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state hookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	httpResp, err := r.client.do(ctx, http.MethodGet, hookPath(state.Name.ValueString()), nil)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read hook", err.Error())
		return
	}
	if httpResp.StatusCode == http.StatusNotFound {
		if httpResp.errorReason() == "unknown_resource" {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError(
			"busbar returned an error reading the hook",
			fmt.Sprintf("GET /api/v1/admin/hooks/%s returned 404 without reason unknown_resource: %s; preserving hook state", state.Name.ValueString(), httpResp.errorMessage()),
		)
		return
	}
	if httpResp.StatusCode != http.StatusOK {
		resp.Diagnostics.AddError(
			"busbar returned an error reading the hook",
			fmt.Sprintf("GET /api/v1/admin/hooks/%s returned %d: %s", state.Name.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	var view hookView
	if err := httpResp.decode(&view); err != nil {
		resp.Diagnostics.AddError("Failed to decode hook read response", err.Error())
		return
	}
	if err := view.validate(); err != nil {
		resp.Diagnostics.AddError("Incomplete hook response", err.Error())
		return
	}
	if view.Name != state.Name.ValueString() {
		resp.Diagnostics.AddError("Mismatched hook response", "The gateway must return the requested hook name.")
		return
	}
	if !state.Settings.IsNull() && !state.Settings.IsUnknown() && view.SettingsKeys != nil && !hookSettingsKeysMatch(state.Settings.ValueString(), view.SettingsKeys) {
		state.Settings = types.StringNull()
	}
	applyHookView(&state, &view)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, hookETagState, encodeETag(validETag(httpResp.ETag)))...)
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, hookReplacementState, view.replacementInfo())...)
	}
}

func (r *hookResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan hookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Configuration distinguishes an omitted computed value from an expression
	// that is still unknown. Never replace a definition using the latter.
	omittedSettings := plan.Settings.IsNull() || plan.Settings.IsUnknown()
	omittedGlobal := plan.Global.IsNull() || plan.Global.IsUnknown()
	if !req.Config.Raw.IsNull() {
		var configured types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("settings"), &configured)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if configured.IsUnknown() {
			resp.Diagnostics.AddError("Unknown hook settings", "Hook settings must be known before replacing the definition.")
			return
		}
		omittedSettings = configured.IsNull()
		var configuredGlobal types.Bool
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("global"), &configuredGlobal)...)
		if resp.Diagnostics.HasError() {
			return
		}
		omittedGlobal = configuredGlobal.IsNull()
	}

	cfg, err := r.buildCfg(&plan)
	if err != nil {
		resp.Diagnostics.AddError("Invalid hook configuration", err.Error())
		return
	}
	// PUT replaces the whole definition. Read the version and values needed
	// to carry forward fields omitted from the replacement plan.
	if err := r.client.lockConfigMutation(ctx); err != nil {
		resp.Diagnostics.AddError("Config mutation interrupted", err.Error())
		return
	}
	defer r.client.unlockConfigMutation()

	current, err := r.client.do(ctx, http.MethodGet, hookPath(plan.Name.ValueString()), nil)
	if current != nil && current.ETag != r.client.hookNamesETag {
		r.client.invalidateHookNames()
	}
	if err != nil {
		resp.Diagnostics.AddError("Failed to read hook before update", err.Error())
		return
	}
	if current.StatusCode != http.StatusOK {
		resp.Diagnostics.AddError("Failed to read hook before update", fmt.Sprintf("GET /api/v1/admin/hooks returned %d: %s", current.StatusCode, current.errorMessage()))
		return
	}
	var existing hookView
	if err := current.decode(&existing); err != nil {
		resp.Diagnostics.AddError("Failed to decode hook before update", err.Error())
		return
	}
	if existing.Name != plan.Name.ValueString() || existing.validate() != nil {
		resp.Diagnostics.AddError("Incomplete hook read before update", "The gateway must return a complete response for the requested hook before its definition can be safely replaced.")
		return
	}
	if !strongETag(current.ETag) {
		resp.Diagnostics.AddError("Invalid hook ETag", "The gateway must return a strong configuration ETag before the hook can be updated.")
		return
	}
	raw, diags := req.Private.GetKey(ctx, hookETagState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	var version string
	if json.Unmarshal(raw, &version) != nil || !strongETag(version) {
		resp.Diagnostics.AddError("Missing or invalid stored hook ETag", "Refresh and create a new plan before updating this hook.")
		return
	}
	if current.ETag != r.client.resolveConfigETag(version) {
		resp.Diagnostics.AddError("Hook changed since planning", "Refresh and create a new plan before updating this hook.")
		return
	}
	for _, grant := range []struct {
		name    string
		planned types.String
		live    string
		body    **string
	}{
		{"prompt", plan.Prompt, *existing.Prompt, &cfg.Prompt},
		{"user", plan.User, *existing.User, &cfg.User},
	} {
		configured := grant.planned
		if !req.Config.Raw.IsNull() {
			resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(grant.name), &configured)...)
		}
		if resp.Diagnostics.HasError() {
			return
		}
		if configured.IsNull() || (req.Config.Raw.IsNull() && configured.IsUnknown()) {
			if !grant.planned.IsNull() && !grant.planned.IsUnknown() && grant.planned.ValueString() != grant.live {
				resp.Diagnostics.AddError("Hook grant changed since planning", "Refresh and create a new plan before updating this hook.")
				return
			}
			*grant.body = &grant.live
		} else if configured.IsUnknown() {
			resp.Diagnostics.AddError("Unknown hook grant", "Hook grants must be known before updating the definition.")
			return
		}
	}
	if omittedSettings {
		var prior types.String
		if !req.State.Raw.IsNull() {
			resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("settings"), &prior)...)
			if resp.Diagnostics.HasError() {
				return
			}
		}
		if !prior.IsNull() && !prior.IsUnknown() {
			if err := cfg.setSettings(prior.ValueString()); err != nil {
				resp.Diagnostics.AddError("Hook settings cannot be preserved", err.Error())
				return
			}
			if !hookSettingsKeysMatch(prior.ValueString(), existing.SettingsKeys) {
				resp.Diagnostics.AddError("Hook settings cannot be preserved", "The stored settings do not match the gateway's current settings keys. Configure the complete settings object explicitly before updating this hook.")
				return
			}
			if len(existing.SettingsKeys) != 0 {
				raw, diags := req.Private.GetKey(ctx, hookSettingsETagState)
				resp.Diagnostics.Append(diags...)
				if resp.Diagnostics.HasError() {
					return
				}
				var version string
				if json.Unmarshal(raw, &version) != nil || r.client.resolveHookSettingsETag(version, plan.Name.ValueString()) != current.ETag {
					resp.Diagnostics.AddError("Hook settings generation changed", "The gateway redacts settings values. Configure the complete settings object explicitly before updating this hook.")
					return
				}
			}
			plan.Settings = prior
		} else if len(existing.SettingsKeys) != 0 {
			resp.Diagnostics.AddError("Hook settings cannot be recovered", "The gateway redacts settings values. Configure the complete settings object explicitly before updating this hook.")
			return
		} else {
			cfg.Settings = nil
			if plan.Settings.IsUnknown() {
				plan.Settings = types.StringValue("{}")
			}
		}
	} else if plan.Settings.IsNull() || plan.Settings.IsUnknown() {
		resp.Diagnostics.AddError("Unknown hook settings", "Hook settings must be known before replacing the definition.")
		return
	}
	if cfg.TimeoutMS == nil {
		if plan.TimeoutMS.IsUnknown() {
			cfg.TimeoutMS = existing.TimeoutMS
		} else {
			one := uint64(1)
			cfg.TimeoutMS = &one
		}
	}
	if cfg.OnError == nil {
		if plan.OnError.IsUnknown() {
			cfg.OnError = existing.OnError
		} else {
			nothing := "nothing"
			cfg.OnError = &nothing
		}
	}
	if cfg.Priority == nil {
		if plan.Priority.IsUnknown() {
			cfg.Priority = existing.Priority
		} else {
			zero := int64(0)
			cfg.Priority = &zero
		}
	}
	if cfg.Phase == nil {
		if plan.Phase.IsUnknown() {
			cfg.Phase = (*[]string)(&existing.Phase)
		} else {
			empty := []string{}
			cfg.Phase = &empty
		}
	}
	if cfg.OnEmpty == nil && plan.OnEmpty.IsUnknown() {
		// validate already checked that the live value is a string or null.
		_ = json.Unmarshal(existing.OnEmpty, &cfg.OnEmpty)
	}
	if omittedGlobal || cfg.Global == nil {
		cfg.Global = existing.Global
	}
	if cfg.Default == nil {
		if plan.Default.IsUnknown() {
			cfg.Default = existing.Default
		} else {
			dflt := false
			cfg.Default = &dflt
		}
	}
	cfg.Groups = (*[]string)(&existing.Groups)
	cfg.Signals = (*[]string)(&existing.Signals)
	body := putHookReq{Config: cfg}

	httpResp, err := r.client.doIfMatch(ctx, http.MethodPut, hookPath(plan.Name.ValueString()), body, current.ETag)
	if httpResp.versionConflict() {
		r.client.invalidateHookNames()
		resp.Diagnostics.AddError("Hook changed since planning", "Refresh and create a new plan before updating this hook.")
		return
	}
	if httpResp != nil && httpResp.StatusCode >= 400 && httpResp.StatusCode < 500 {
		r.client.invalidateHookNames()
		resp.Diagnostics.AddError(
			"busbar rejected the hook update",
			fmt.Sprintf("PUT /api/v1/admin/hooks/%s returned %d: %s", plan.Name.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	clearStoredSettings := func() {
		stateCtx := context.WithoutCancel(ctx)
		if !req.State.Raw.IsNull() {
			var priorState hookModel
			diags := req.State.Get(stateCtx, &priorState)
			resp.Diagnostics.Append(diags...)
			if !diags.HasError() {
				priorState.Settings = types.StringNull()
				resp.Diagnostics.Append(resp.State.Set(stateCtx, &priorState)...)
			}
		}
		if resp.Private != nil {
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookSettingsETagState, nil)...)
		}
	}

	if httpResp == nil {
		r.client.invalidateHookNames()
		clearStoredSettings()
		resp.Diagnostics.AddError(
			"Failed to update hook",
			fmt.Sprintf("%s. The gateway may already have applied the hook update before the connection closed; refresh and re-apply to confirm.", err.Error()),
		)
		return
	}
	if httpResp.StatusCode != http.StatusOK {
		r.client.invalidateHookNames()
		clearStoredSettings()
		resp.Diagnostics.AddError(
			"Failed to update hook",
			fmt.Sprintf("PUT /api/v1/admin/hooks/%s returned %d (%s). The gateway may already have applied the hook update; refresh and re-apply to confirm.", plan.Name.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	var view hookView
	errorSummary := "Failed to update hook"
	if err == nil {
		if err = httpResp.decode(&view); err != nil {
			errorSummary = "Failed to decode hook update response"
		} else if err = view.validate(); err != nil {
			errorSummary = "Incomplete hook response"
		} else if view.Name != plan.Name.ValueString() {
			r.client.invalidateHookNames()
			clearStoredSettings()
			resp.Diagnostics.AddError(
				"Mismatched hook response",
				"The gateway must return the requested hook name. The gateway may already have applied the hook update; refresh and re-apply to confirm.",
			)
			return
		} else if (cfg.Groups != nil && !slices.Equal(view.Groups, *cfg.Groups)) ||
			(cfg.Signals != nil && !slices.Equal(view.Signals, *cfg.Signals)) {
			r.client.invalidateHookNames()
			clearStoredSettings()
			resp.Diagnostics.AddError(
				"Mismatched hook response",
				"The gateway response did not confirm the requested hook groups or signals. Refresh and re-apply to reconcile state.",
			)
			return
		}
	}

	stateCtx := ctx
	if err != nil {
		var recovered bool
		acknowledged := validETag(httpResp.ETag)
		if nextConfigGeneration(current.ETag, acknowledged) {
			stateCtx = context.WithoutCancel(ctx)
			recovery, cancel := context.WithTimeout(stateCtx, 15*time.Second)
			view, recovered = r.recoverHookUpdate(recovery, plan.Name.ValueString(), acknowledged, cfg)
			cancel()
		}
		if !recovered {
			r.client.invalidateHookNames()
			clearStoredSettings()
			resp.Diagnostics.AddError(errorSummary, fmt.Sprintf("%s. The gateway may already have applied the hook update; refresh and re-apply to confirm.", err.Error()))
			return
		}
	}

	r.client.advanceHookNames(current.ETag, httpResp.ETag, plan.Name.ValueString())
	applyHookView(&plan, &view)
	settingsConfirmed := settingsConfirmedBy(&plan, &view)
	resp.Diagnostics.Append(resp.State.Set(stateCtx, &plan)...)
	if resp.Private != nil {
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookReplacementState, view.replacementInfo())...)
		version := ""
		if strongETag(httpResp.ETag) {
			version = httpResp.ETag
			resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookETagState, encodeETag(version))...)
		}
		if !settingsConfirmed || plan.Settings.IsNull() {
			version = ""
		}
		resp.Diagnostics.Append(resp.Private.SetKey(stateCtx, hookSettingsETagState, encodeETag(version))...)
	}
	if !settingsConfirmed {
		resp.Diagnostics.AddError("Hook settings not confirmed", hookSettingsMismatchDetail)
	}
}

func (r *hookResource) recoverHookUpdate(ctx context.Context, name, acknowledged string, cfg hookCfg) (hookView, bool) {
	var view hookView
	response, err := r.client.do(ctx, http.MethodGet, hookPath(name), nil)
	if err != nil || response.StatusCode != http.StatusOK || response.ETag != acknowledged ||
		response.decode(&view) != nil || view.validate() != nil ||
		!hookIdentityMatches(view, name, cfg.Module, cfg.Kind, hookGrant(cfg.Prompt), hookGrant(cfg.User)) {
		return view, false
	}
	var onEmpty *string
	_ = json.Unmarshal(view.OnEmpty, &onEmpty) // Already validated.
	settings := string(cfg.Settings)
	if settings == "" {
		settings = "{}"
	}
	// Compare the complete write config, including values carried forward
	// from the preflight read rather than present in the Terraform plan.
	return view, *view.Priority == *cfg.Priority && *view.TimeoutMS == *cfg.TimeoutMS &&
		*view.Global == *cfg.Global && *view.Default == *cfg.Default && *view.OnError == *cfg.OnError &&
		optString(onEmpty).Equal(optString(cfg.OnEmpty)) && slices.Equal(view.Phase, *cfg.Phase) &&
		slices.Equal(view.Groups, *cfg.Groups) && slices.Equal(view.Signals, *cfg.Signals) &&
		hookSettingsKeysMatch(settings, view.SettingsKeys)
}

// The read projection exposes names only. Exact key agreement is required before
// reusing stored values; it cannot establish whether remote values also changed.
func hookSettingsKeysMatch(document string, keys []string) bool {
	var settings map[string]json.RawMessage
	if json.Unmarshal([]byte(document), &settings) != nil || settings == nil || len(settings) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, exists := settings[key]; !exists {
			return false
		}
		delete(settings, key)
	}
	return true
}

func hookMatchesBaseline(baseline hookModel, view *hookView) bool {
	live := baseline
	applyHookView(&live, view)
	if !live.Name.Equal(baseline.Name) ||
		!live.Kind.Equal(baseline.Kind) ||
		!live.Module.Equal(baseline.Module) ||
		!live.TimeoutMS.Equal(baseline.TimeoutMS) ||
		!live.OnError.Equal(baseline.OnError) ||
		!live.OnEmpty.Equal(baseline.OnEmpty) ||
		!live.Default.Equal(baseline.Default) ||
		!live.Prompt.Equal(baseline.Prompt) ||
		!live.User.Equal(baseline.User) ||
		!live.Priority.Equal(baseline.Priority) ||
		!live.Global.Equal(baseline.Global) {
		return false
	}
	if !live.Phase.Equal(baseline.Phase) {
		if !(baseline.Phase.IsNull() && len(view.Phase) == 0) {
			return false
		}
	}
	if !baseline.Settings.IsNull() && !baseline.Settings.IsUnknown() {
		if view.SettingsKeys == nil || !hookSettingsKeysMatch(baseline.Settings.ValueString(), view.SettingsKeys) {
			return false
		}
	}
	return true
}

// hookDeleteVersion derives a conditional-delete ETag from a live read when
// private state does not carry one (for example, legacy state or bridges that
// do not forward private state on delete). gone reports a hook already deleted.
func (r *hookResource) hookDeleteVersion(ctx context.Context, baseline hookModel, addError func(string, string)) (etag string, gone bool) {
	httpResp, err := r.client.do(ctx, http.MethodGet, hookPath(baseline.Name.ValueString()), nil)
	if err != nil {
		addError("Failed to read hook version before delete", err.Error())
		return "", false
	}
	if httpResp.StatusCode == http.StatusNotFound {
		if httpResp.errorReason() == "unknown_resource" {
			return "", true
		}
		addError(
			"busbar rejected the hook delete",
			fmt.Sprintf("GET /api/v1/admin/hooks/%s returned 404 without reason unknown_resource: %s; preserving hook state", baseline.Name.ValueString(), httpResp.errorMessage()),
		)
		return "", false
	}
	if httpResp.StatusCode != http.StatusOK {
		addError(
			"Failed to read hook version before delete",
			fmt.Sprintf("GET /api/v1/admin/hooks/%s returned %d: %s", baseline.Name.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
		return "", false
	}
	var view hookView
	if err := httpResp.decode(&view); err != nil {
		addError("Failed to read hook version before delete", err.Error())
		return "", false
	}
	if err := view.validate(); err != nil {
		addError("Failed to read hook version before delete", err.Error())
		return "", false
	}
	if !strongETag(httpResp.ETag) {
		addError("No usable hook version before delete", "Refresh and create a new plan before deleting this hook.")
		return "", false
	}
	if !hookMatchesBaseline(baseline, &view) {
		addError("Hook changed since planning", "Refresh and create a new plan before deleting this hook.")
		return "", false
	}
	return httpResp.ETag, false
}

func (r *hookResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state hookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.lockConfigMutation(ctx); err != nil {
		resp.Diagnostics.AddError("Config mutation interrupted", err.Error())
		return
	}
	defer r.client.unlockConfigMutation()

	var raw []byte
	if req.Private != nil {
		stored, diags := req.Private.GetKey(ctx, hookETagState)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		raw = stored
	}
	var version string
	if len(raw) != 0 {
		if json.Unmarshal(raw, &version) != nil || !strongETag(version) {
			resp.Diagnostics.AddError("Missing or invalid stored hook ETag", "Refresh and create a new plan before deleting this hook.")
			return
		}
		version = r.client.resolveConfigETag(version)
	} else {
		var gone bool
		version, gone = r.hookDeleteVersion(ctx, state, resp.Diagnostics.AddError)
		if gone || !strongETag(version) {
			return
		}
	}
	httpResp, err := r.client.doIfMatch(ctx, http.MethodDelete, hookPath(state.Name.ValueString()), nil, version)
	if httpResp == nil || httpResp.StatusCode != http.StatusNoContent {
		r.client.invalidateHookNames()
	}
	if httpResp.versionConflict() {
		resp.Diagnostics.AddError("Hook changed since planning", "Refresh and create a new plan before deleting this hook.")
		return
	}
	if httpResp != nil && httpResp.StatusCode == http.StatusConflict && httpResp.errorMessage() == "conflict" {
		resp.Diagnostics.AddError("Hook deletion refused by gateway policy", "The hook is defined in the gateway base configuration. Remove its definition in config.yaml.")
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Failed to delete hook", err.Error())
		return
	}
	if httpResp.StatusCode == http.StatusNoContent {
		next := httpResp.ETag
		if next == "" {
			current, err := r.client.do(ctx, http.MethodGet, "/config", nil)
			if err == nil && current.StatusCode == http.StatusOK {
				next = current.ETag
			}
		}
		r.client.recordHookMutation(version, next, state.Name.ValueString(), false)
	} else if httpResp.StatusCode == http.StatusNotFound {
		if httpResp.errorReason() != "unknown_resource" {
			resp.Diagnostics.AddError(
				"busbar rejected the hook delete",
				fmt.Sprintf("DELETE /api/v1/admin/hooks/%s returned 404 without reason unknown_resource: %s; preserving hook state", state.Name.ValueString(), httpResp.errorMessage()),
			)
		}
	} else {
		resp.Diagnostics.AddError(
			"busbar rejected the hook delete",
			fmt.Sprintf("DELETE /api/v1/admin/hooks/%s returned %d: %s", state.Name.ValueString(), httpResp.StatusCode, httpResp.errorMessage()),
		)
	}
}

// ImportState brings an existing hook under management by name. Settings remain
// write-only; the other attributes are recovered from the read projection.
func (r *hookResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("name"), req, resp)
}

// applyHookView folds a validated HookView projection back onto the model.
func applyHookView(m *hookModel, v *hookView) {
	var target, onEmpty *string
	_ = json.Unmarshal(v.Transport.Target, &target)
	_ = json.Unmarshal(v.OnEmpty, &onEmpty)
	m.Name = types.StringValue(v.Name)
	m.Kind = types.StringValue(*v.Kind)
	// Validation guarantees a plugin name for plugin and null for none.
	m.Module = optString(target)
	m.Socket = types.StringNull()
	m.Webhook = types.StringNull()
	m.TimeoutMS = types.NumberValue(new(big.Float).SetUint64(*v.TimeoutMS))
	m.OnError = types.StringValue(*v.OnError)
	m.OnEmpty = optString(onEmpty)
	m.Default = types.BoolValue(*v.Default)
	m.Prompt = types.StringValue(*v.Prompt)
	m.User = types.StringValue(*v.User)
	m.Priority = types.Int64Value(*v.Priority)
	// Phase is the canonical configured list; only fires_at expands defaults or
	// normalizes the effective stage set. Refresh it to expose remote drift.
	m.Phase = stringList(v.Phase)
	m.Global = types.BoolValue(*v.Global)
	// The gateway projects settings as key names only: keep the configured
	// write-only bag, and record the server default {} when none was configured.
	if m.Settings.IsUnknown() {
		m.Settings = types.StringValue("{}")
	}
}

// stringList builds a known list value from wire strings (nil reads as empty).
func stringList(values []string) types.List {
	elements := make([]attr.Value, 0, len(values))
	for _, value := range values {
		elements = append(elements, types.StringValue(value))
	}
	return types.ListValueMust(types.StringType, elements)
}

// knownStrings extracts a list attribute whose elements must all be known strings.
func knownStrings(list types.List, name string) ([]string, error) {
	elements := list.Elements()
	values := make([]string, 0, len(elements))
	for _, element := range elements {
		value, ok := element.(types.String)
		if !ok || value.IsNull() || value.IsUnknown() {
			return nil, fmt.Errorf("%s must contain known, non-null strings", name)
		}
		values = append(values, value.ValueString())
	}
	return values, nil
}
