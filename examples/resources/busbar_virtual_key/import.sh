# Virtual keys are imported by their server-assigned id (the signed token and any
# issued secret cannot be recovered; they are create-only and stay null after import).
terraform import busbar_virtual_key.app vk_0123456789abcdef
