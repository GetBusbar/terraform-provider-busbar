package main

// The admin contract the provider is written against is api/openapi.json, a
// verbatim copy of busbar's published openapi.json for the targeted release.
// internal/provider/contract_test.go checks every request and response member
// the provider writes or reads against it; refresh it from a new release and
// fix what the test reports.
//
// Regenerate the Terraform Registry documentation under docs/ from the provider
// schema + examples/. Run after changing any resource/data-source schema.
//
//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name busbar
