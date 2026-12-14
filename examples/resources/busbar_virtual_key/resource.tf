# Mint a signed key for the smart pool, bound to the engineering group. A key is
# pure identity: budgets and rate limits live on the group it binds to. Access is
# deny by default: the key reaches only the pools in allowed_pools.
resource "busbar_virtual_key" "app" {
  name          = "checkout-service"
  group         = "engineering"
  allowed_pools = ["smart"]
  # Optional mint-only lifetime (e.g. expires_in = "90d"). Omit when adopting
  # an existing key with terraform import so the first plan stays in place.
}

output "app_key_token" {
  value     = busbar_virtual_key.app.token
  sensitive = true
}
