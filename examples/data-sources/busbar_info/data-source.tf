# Read the target node's version, admin API revision, and compiled-in plugin proof.
data "busbar_info" "current" {}

output "busbar_version" {
  value = data.busbar_info.current.version
}

output "compiled_auth_modules" {
  value = data.busbar_info.current.auth_modules
}
