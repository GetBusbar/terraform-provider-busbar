package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure the data source satisfies the framework interfaces.
var (
	_ datasource.DataSource              = (*infoDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*infoDataSource)(nil)
)

// infoDataSource reads GET /api/v1/admin/info (busbar InfoView): the version,
// admin API revision, node identity, config generation and compiled-in plugins.
type infoDataSource struct {
	client *adminClient
}

// NewInfoDataSource is the data-source factory registered on the provider.
func NewInfoDataSource() datasource.DataSource {
	return &infoDataSource{}
}

// infoModel maps the InfoView response into Terraform state. Unsigned wire
// integers are projected explicitly so a value outside Terraform's signed Int64
// range is refused rather than truncated.
type infoModel struct {
	Version          types.String `tfsdk:"version"`
	APIRevision      types.Int64  `tfsdk:"api_revision"`
	ConfigGeneration types.Int64  `tfsdk:"config_generation"`
	StartedAtMS      types.Int64  `tfsdk:"started_at_ms"`
	NodeID           types.String `tfsdk:"node_id"`
	DeploymentID     types.String `tfsdk:"deployment_id"`
	Incarnation      types.String `tfsdk:"incarnation"`
	AuthModules      types.List   `tfsdk:"auth_modules"`
	HookPlugins      types.List   `tfsdk:"hook_plugins"`
	WeightedFloor    types.Bool   `tfsdk:"weighted_floor"`
	ValidatedCrypto  types.Bool   `tfsdk:"crypto_validated_mode"`
	CryptoValidation types.String `tfsdk:"crypto_validation"`
	WarningCodes     types.List   `tfsdk:"warning_codes"`
}

// infoResponse is the wire shape decoded from /info (busbar InfoView).
type infoResponse struct {
	Version          *string         `json:"version"`
	APIRevision      *uint32         `json:"api_revision"`
	ConfigGeneration *uint64         `json:"config_generation"`
	StartedAtMS      json.RawMessage `json:"started_at_ms"`
	NodeID           *string         `json:"node_id"`
	DeploymentID     *string         `json:"deployment_id"`
	Incarnation      json.RawMessage `json:"incarnation"`
	Build            struct {
		AuthModules   wireStrings `json:"auth_modules"`
		HookPlugins   wireStrings `json:"hook_plugins"`
		WeightedFloor *bool       `json:"weighted_floor"`
	} `json:"build"`
	Crypto struct {
		ValidatedMode *bool           `json:"validated_mode"`
		Validation    json.RawMessage `json:"validation"`
	} `json:"crypto"`
	Warnings []struct {
		Code *string `json:"code"`
	} `json:"warnings"`
}

func (d *infoDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_info"
}

func (d *infoDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Read-only view of the target busbar node: version, admin API revision, node identity, " +
			"config generation and the compiled-in plugin proof (GET /api/v1/admin/info).",
		Attributes: map[string]schema.Attribute{
			"version": schema.StringAttribute{
				Computed:    true,
				Description: "busbar semantic version reported by the node.",
			},
			"api_revision": schema.Int64Attribute{
				Computed:    true,
				Description: "Admin API revision the node serves.",
			},
			"config_generation": schema.Int64Attribute{
				Computed:    true,
				Description: "Generation of the installed configuration.",
			},
			"started_at_ms": schema.Int64Attribute{
				Computed:    true,
				Description: "Epoch milliseconds of process start; null when not stamped. A changed value means a restart.",
			},
			"node_id": schema.StringAttribute{
				Computed:    true,
				Description: "This node's id (node_ followed by 16 hex digits); null when not assigned.",
			},
			"deployment_id": schema.StringAttribute{
				Computed:    true,
				Description: "The deployment this node belongs to (dep_ followed by 32 hex digits); null when not assigned.",
			},
			"incarnation": schema.StringAttribute{
				Computed:    true,
				Description: "Random 128-bit process incarnation (32 hex digits); null when not available.",
			},
			"auth_modules": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Auth modules compiled into this binary.",
			},
			"hook_plugins": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Hook plugins compiled into this binary.",
			},
			"weighted_floor": schema.BoolAttribute{
				Computed:    true,
				Description: "The inline weighted routing floor; always true.",
			},
			"crypto_validated_mode": schema.BoolAttribute{
				Computed:    true,
				Description: "Whether the node runs its cryptography in a validated mode.",
			},
			"crypto_validation": schema.StringAttribute{
				Computed:    true,
				Description: "The cryptographic validation the node reports; null when none.",
			},
			"warning_codes": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Codes of the node's current operator warnings (for example overlay_ignored).",
			},
		},
	}
}

func (d *infoDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured; framework calls again later
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected data source configure type",
			fmt.Sprintf("Expected *providerData, got %T. This is a provider bug.", req.ProviderData),
		)
		return
	}
	d.client = data.Admin
}

func (d *infoDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	httpResp, err := d.client.do(ctx, http.MethodGet, "/info", nil)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read busbar info", err.Error())
		return
	}
	if httpResp.StatusCode != http.StatusOK {
		resp.Diagnostics.AddError(
			"busbar admin API returned an error",
			fmt.Sprintf("GET /api/v1/admin/info returned %d: %s", httpResp.StatusCode, httpResp.errorMessage()),
		)
		return
	}

	var info infoResponse
	if err := json.Unmarshal(httpResp.Body, &info); err != nil {
		resp.Diagnostics.AddError("Failed to decode busbar info response", "The gateway returned an info response that cannot be represented by the Terraform data source.")
		return
	}
	if info.Version == nil || info.APIRevision == nil || info.ConfigGeneration == nil ||
		info.StartedAtMS == nil || info.Incarnation == nil || info.Warnings == nil ||
		info.Build.AuthModules == nil || info.Build.HookPlugins == nil || info.Build.WeightedFloor == nil ||
		info.Crypto.ValidatedMode == nil || info.Crypto.Validation == nil {
		resp.Diagnostics.AddError("Incomplete busbar info response", "The gateway omitted a required info, build, or crypto field.")
		return
	}
	if *info.APIRevision < 1 {
		resp.Diagnostics.AddError("Invalid busbar info response", "api_revision must be at least 1.")
		return
	}
	var started *uint64
	var incarnation, validation *string
	if json.Unmarshal(info.StartedAtMS, &started) != nil ||
		json.Unmarshal(info.Incarnation, &incarnation) != nil ||
		json.Unmarshal(info.Crypto.Validation, &validation) != nil {
		resp.Diagnostics.AddError("Invalid busbar info response", "A nullable info field has an invalid type.")
		return
	}
	generation, ok := signedInt64(*info.ConfigGeneration)
	if !ok {
		resp.Diagnostics.AddError("Failed to decode busbar info response", "config_generation exceeds the Terraform integer range.")
		return
	}
	startedAt := types.Int64Null()
	if started != nil {
		value, ok := signedInt64(*started)
		if !ok {
			resp.Diagnostics.AddError("Failed to decode busbar info response", "started_at_ms exceeds the Terraform integer range.")
			return
		}
		startedAt = types.Int64Value(value)
	}

	codes := make([]attr.Value, len(info.Warnings))
	for i, warning := range info.Warnings {
		if warning.Code == nil {
			resp.Diagnostics.AddError("Incomplete busbar info warning", "The gateway omitted a warning code.")
			return
		}
		codes[i] = types.StringValue(*warning.Code)
	}

	state := infoModel{
		Version:          types.StringValue(*info.Version),
		APIRevision:      types.Int64Value(int64(*info.APIRevision)),
		ConfigGeneration: types.Int64Value(generation),
		StartedAtMS:      startedAt,
		NodeID:           optString(info.NodeID),
		DeploymentID:     optString(info.DeploymentID),
		Incarnation:      optString(incarnation),
		AuthModules:      stringList(info.Build.AuthModules),
		HookPlugins:      stringList(info.Build.HookPlugins),
		WeightedFloor:    types.BoolValue(*info.Build.WeightedFloor),
		ValidatedCrypto:  types.BoolValue(*info.Crypto.ValidatedMode),
		CryptoValidation: optString(validation),
		WarningCodes:     types.ListValueMust(types.StringType, codes),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// signedInt64 projects an unsigned wire integer into Terraform's Int64 range.
func signedInt64(v uint64) (int64, bool) {
	if v > math.MaxInt64 {
		return 0, false
	}
	return int64(v), true
}
