//go:build tools

// Package tools pins the documentation toolchain (tfplugindocs for the registry
// docs) as an explicit module dependency so `go generate` uses a reproducible
// version. It is never compiled into the provider binary; the `tools` build tag
// excludes it.
package tools

import (
	_ "github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs"
)
