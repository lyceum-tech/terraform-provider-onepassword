package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/1Password/terraform-provider-onepassword/v3/internal/onepassword"
	"github.com/1Password/terraform-provider-onepassword/v3/internal/onepassword/model"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &OnePasswordVaultResource{}
var _ resource.ResourceWithImportState = &OnePasswordVaultResource{}

func NewOnePasswordVaultResource() resource.Resource {
	return &OnePasswordVaultResource{}
}

// OnePasswordVaultResource defines the resource implementation.
type OnePasswordVaultResource struct {
	client onepassword.Client
}

// OnePasswordVaultResourceModel describes the resource data model.
type OnePasswordVaultResourceModel struct {
	ID                types.String `tfsdk:"id"`
	UUID              types.String `tfsdk:"uuid"`
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	AllowAdminsAccess types.Bool   `tfsdk:"allow_admins_access"`
}

func (r *OnePasswordVaultResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault"
}

func (r *OnePasswordVaultResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A 1Password vault. Only supported with service account or desktop app authentication. A service account can only manage the vaults it created itself.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The Terraform resource identifier for this vault in the format `vaults/<vault_id>`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"uuid": schema.StringAttribute{
				MarkdownDescription: "The UUID of the vault.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the vault.",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "The description of the vault.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"allow_admins_access": schema.BoolAttribute{
				MarkdownDescription: "Whether the Administrators group can manage the vault. Can only be set when the vault is created, so changing it replaces the vault.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplaceIf(
						func(ctx context.Context, req planmodifier.BoolRequest, resp *boolplanmodifier.RequiresReplaceIfFuncResponse) {
							// An imported vault has no recorded value, and 1Password doesn't report it.
							resp.RequiresReplace = !req.StateValue.IsNull()
						},
						"Changing this replaces the vault.",
						"Changing this replaces the vault.",
					),
				},
			},
		},
	}
}

func (r *OnePasswordVaultResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(onepassword.Client)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected onepassword.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

func (r *OnePasswordVaultResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan OnePasswordVaultResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vault, err := r.client.CreateVault(ctx, &model.Vault{
		Name:        plan.Name.ValueString(),
		Description: plan.Description.ValueString(),
	}, plan.AllowAdminsAccess.ValueBool())
	if err != nil {
		resp.Diagnostics.AddError("1Password Vault create error", fmt.Sprintf("Could not create vault '%s', got error: %s", plan.Name.ValueString(), err))
		return
	}

	vaultToState(vault, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OnePasswordVaultResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state OnePasswordVaultResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vault, err := r.client.GetVault(ctx, state.UUID.ValueString())
	if err != nil {
		if isNotFoundError(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("1Password Vault read error", fmt.Sprintf("Could not get vault '%s', got error: %s", state.UUID.ValueString(), err))
		return
	}

	vaultToState(vault, &state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *OnePasswordVaultResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state OnePasswordVaultResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vault, err := r.client.UpdateVault(ctx, &model.Vault{
		ID:          state.UUID.ValueString(),
		Name:        plan.Name.ValueString(),
		Description: plan.Description.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("1Password Vault update error", fmt.Sprintf("Could not update vault '%s', got error: %s", state.UUID.ValueString(), err))
		return
	}

	vaultToState(vault, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OnePasswordVaultResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state OnePasswordVaultResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteVault(ctx, state.UUID.ValueString()); err != nil {
		resp.Diagnostics.AddError("1Password Vault delete error", fmt.Sprintf("Could not delete vault '%s', got error: %s", state.UUID.ValueString(), err))
	}
}

// ImportState takes the vault UUID, or the resource ID in the format `vaults/<vault_id>`.
func (r *OnePasswordVaultResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	uuid := strings.TrimPrefix(req.ID, "vaults/")
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("uuid"), uuid)...)
}

func vaultToState(vault *model.Vault, state *OnePasswordVaultResourceModel) {
	state.ID = types.StringValue(vaultTerraformID(vault))
	state.UUID = types.StringValue(vault.ID)
	state.Name = types.StringValue(vault.Name)
	state.Description = types.StringValue(vault.Description)
}
