resource "onepassword_vault" "example" {
  name = "Example vault"
}

resource "onepassword_vault_group_access" "example" {
  vault_uuid  = onepassword_vault.example.uuid
  group_uuid  = "<group uuid>"
  permissions = ["read_items", "reveal_item_password"]
}
