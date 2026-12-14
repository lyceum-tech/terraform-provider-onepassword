package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	sdk "github.com/1password/onepassword-sdk-go"

	"github.com/1Password/terraform-provider-onepassword/v3/internal/onepassword"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &OnePasswordVaultGroupAccessResource{}
var _ resource.ResourceWithImportState = &OnePasswordVaultGroupAccessResource{}

// vaultPermissions maps the permission names used in Terraform to 1Password's permission bits.
var vaultPermissions = map[string]uint32{
	"recover_vault":        sdk.RecoverVault,
	"manage_vault":         sdk.ManageVault,
	"reveal_item_password": sdk.RevealItemPassword,
	"read_items":           sdk.ReadItems,
	"update_items":         sdk.UpdateItems,
	"create_items":         sdk.CreateItems,
	"archive_items":        sdk.ArchiveItems,
	"delete_items":         sdk.DeleteItems,
	"update_item_history":  sdk.UpdateItemHistory,
	"send_items":           sdk.SendItems,
	"import_items":         sdk.ImportItems,
	"export_items":         sdk.ExportItems,
	"print_items":          sdk.PrintItems,
}

func NewOnePasswordVaultGroupAccessResource() resource.Resource {
	return &OnePasswordVaultGroupAccessResource{}
}

// OnePasswordVaultGroupAccessResource defines the resource implementation.
type OnePasswordVaultGroupAccessResource struct {
	client onepassword.Client
}

// OnePasswordVaultGroupAccessResourceModel describes the resource data model.
type OnePasswordVaultGroupAccessResourceModel struct {
	ID          types.String `tfsdk:"id"`
	VaultUUID   types.String `tfsdk:"vault_uuid"`
	GroupUUID   types.String `tfsdk:"group_uuid"`
	Permissions types.Set    `tfsdk:"permissions"`
}

func (r *OnePasswordVaultGroupAccessResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault_group_access"
}

func (r *OnePasswordVaultGroupAccessResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	names := make([]string, 0, len(vaultPermissions))
	for name := range vaultPermissions {
		names = append(names, name)
	}
	sort.Strings(names)

	resp.Schema = schema.Schema{
		MarkdownDescription: "A group's access to a 1Password vault. Only supported with service account or desktop app authentication. A service account can only manage access to the vaults it created itself.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The Terraform resource identifier in the format `vaults/<vault_id>/groups/<group_id>`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"vault_uuid": schema.StringAttribute{
				MarkdownDescription: "The UUID of the vault.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"group_uuid": schema.StringAttribute{
				MarkdownDescription: "The UUID of the group.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"permissions": schema.SetAttribute{
				MarkdownDescription: fmt.Sprintf("The group's permissions in the vault. Some permissions need others, and 1Password rejects a set that misses one. One or more of: `%s`.", strings.Join(names, "`, `")),
				ElementType:         types.StringType,
				Required:            true,
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.OneOf(names...)),
				},
			},
		},
	}
}

func (r *OnePasswordVaultGroupAccessResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *OnePasswordVaultGroupAccessResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan OnePasswordVaultGroupAccessResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	permissions, diags := permissionsToBits(ctx, plan.Permissions)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultUUID, groupUUID := plan.VaultUUID.ValueString(), plan.GroupUUID.ValueString()
	if err := r.client.GrantVaultGroupPermissions(ctx, vaultUUID, groupUUID, permissions); err != nil {
		resp.Diagnostics.AddError("1Password Vault access create error", fmt.Sprintf("Could not give group '%s' access to vault '%s', got error: %s", groupUUID, vaultUUID, err))
		return
	}

	plan.ID = types.StringValue(vaultGroupAccessTerraformID(vaultUUID, groupUUID))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OnePasswordVaultGroupAccessResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state OnePasswordVaultGroupAccessResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultUUID, groupUUID := state.VaultUUID.ValueString(), state.GroupUUID.ValueString()
	permissions, found, err := r.client.GetVaultGroupPermissions(ctx, vaultUUID, groupUUID)
	if err != nil {
		if isNotFoundError(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("1Password Vault access read error", fmt.Sprintf("Could not get group '%s' access to vault '%s', got error: %s", groupUUID, vaultUUID, err))
		return
	}
	if !found {
		resp.State.RemoveResource(ctx)
		return
	}

	set, diags := bitsToPermissions(ctx, permissions)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	state.ID = types.StringValue(vaultGroupAccessTerraformID(vaultUUID, groupUUID))
	state.Permissions = set
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *OnePasswordVaultGroupAccessResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan OnePasswordVaultGroupAccessResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	permissions, diags := permissionsToBits(ctx, plan.Permissions)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultUUID, groupUUID := plan.VaultUUID.ValueString(), plan.GroupUUID.ValueString()
	if err := r.client.UpdateVaultGroupPermissions(ctx, vaultUUID, groupUUID, permissions); err != nil {
		resp.Diagnostics.AddError("1Password Vault access update error", fmt.Sprintf("Could not update group '%s' access to vault '%s', got error: %s", groupUUID, vaultUUID, err))
		return
	}

	plan.ID = types.StringValue(vaultGroupAccessTerraformID(vaultUUID, groupUUID))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OnePasswordVaultGroupAccessResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state OnePasswordVaultGroupAccessResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultUUID, groupUUID := state.VaultUUID.ValueString(), state.GroupUUID.ValueString()
	if err := r.client.RevokeVaultGroupPermissions(ctx, vaultUUID, groupUUID); err != nil {
		resp.Diagnostics.AddError("1Password Vault access delete error", fmt.Sprintf("Could not revoke group '%s' access to vault '%s', got error: %s", groupUUID, vaultUUID, err))
	}
}

// ImportState takes the resource ID in the format `vaults/<vault_id>/groups/<group_id>`.
func (r *OnePasswordVaultGroupAccessResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	elements := strings.Split(req.ID, "/")
	if len(elements) != 4 || elements[0] != "vaults" || elements[2] != "groups" {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("Expected `vaults/<vault_id>/groups/<group_id>`, got %q", req.ID))
		return
	}

	state := OnePasswordVaultGroupAccessResourceModel{
		ID:          types.StringValue(req.ID),
		VaultUUID:   types.StringValue(elements[1]),
		GroupUUID:   types.StringValue(elements[3]),
		Permissions: types.SetNull(types.StringType),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func vaultGroupAccessTerraformID(vaultUUID, groupUUID string) string {
	return fmt.Sprintf("vaults/%s/groups/%s", vaultUUID, groupUUID)
}

func permissionsToBits(ctx context.Context, set types.Set) (uint32, diag.Diagnostics) {
	var names []string
	diags := set.ElementsAs(ctx, &names, false)

	var bits uint32
	for _, name := range names {
		bits |= vaultPermissions[name]
	}

	return bits, diags
}

func bitsToPermissions(ctx context.Context, bits uint32) (types.Set, diag.Diagnostics) {
	var names []string
	var known uint32
	for name, bit := range vaultPermissions {
		known |= bit
		if bits&bit != 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var diags diag.Diagnostics
	if unknown := bits &^ known; unknown != 0 {
		diags.AddError("Unknown vault permission", fmt.Sprintf("1Password reported permission bits this provider doesn't know: %d", unknown))
	}

	set, setDiags := types.SetValueFrom(ctx, types.StringType, names)
	diags.Append(setDiags...)

	return set, diags
}
