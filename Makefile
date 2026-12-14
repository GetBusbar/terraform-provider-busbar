BINARY  := terraform-provider-busbar
VERSION ?= dev

.PHONY: generate docs build fmt vet test testacc

# Regenerate the registry docs (go:generate in generate.go).
generate:
	go generate ./...

# Regenerate only the Terraform Registry documentation under docs/.
docs:
	go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name busbar

# Build the provider binary.
build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BINARY) .

fmt:
	gofmt -s -w .

vet:
	go vet ./...

# Unit tests (no live gateway required).
test:
	go test ./...

# Acceptance tests require a reachable gateway. See README.md, Acceptance tests.
#   BUSBAR_ENDPOINT=... BUSBAR_ADMIN_TOKEN=... BUSBAR_TEST_CONFIG_FILE=... \
#     BUSBAR_TEST_HOOK_MODULE=... make testacc
testacc:
	TF_ACC=1 go test ./internal/provider/... -count=1 -v -timeout 120m
