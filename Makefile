# The license key package's commands. `make help` lists them.
#
# Each step runs natively when Go is installed, and in Go's image through
# docker/bin/golang otherwise, so Docker is all a machine needs. make never
# runs docker itself.

GOLANGCI_LINT_VERSION := v2.15.0

# Nothing in front of a command when Go is installed; docker/bin/golang when
# it isn't.
RUN := $(if $(shell command -v go 2>/dev/null),,docker/bin/golang)

.DEFAULT_GOAL := help
.PHONY: help check fmt fmt-check tidy-check vet lint test coverage vectors

help: ## List the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

check: fmt-check tidy-check vet lint test ## Formatting, go.mod, vet, lint and the tests, vectors included

fmt: ## Format the code
	$(RUN) gofmt -w .

fmt-check:
	@unformatted="$$($(RUN) gofmt -l .)"; \
		if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi

# go.mod lists nothing: the package uses the standard library alone.
tidy-check:
	$(RUN) go mod tidy -diff

vet:
	$(RUN) go vet ./...

lint:
	$(RUN) go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

test:
	$(RUN) go test ./...

# coverage/go.out, which SonarQube reads (.github/workflows/sonarqube.yml).
# Every package's code counts whichever package's tests run it: testkeys has
# no tests of its own, and the root package's run all of it.
coverage: ## Write the tests' coverage, for SonarQube
	mkdir -p coverage
	$(RUN) go test -coverpkg=./... -coverprofile=coverage/go.out ./...

# testdata/vectors.json, written again from the package. Only for a change
# to the format, which keys already sold must survive (ADR 0031).
vectors: ## Write the test vectors again, after a change to the format
	$(RUN) go test -run TestVectors -update .
