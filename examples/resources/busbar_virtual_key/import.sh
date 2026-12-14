# Virtual keys are imported by their server-assigned id (the signed token and any
# issued secret cannot be recovered; they are create-only and stay null after import).
# Keep mint-only attributes (expires_in, issue) omitted in your resource block when
# adopting an existing key so the first plan does not revoke and replace it.
terraform import busbar_virtual_key.app vk_0123456789abcdef
