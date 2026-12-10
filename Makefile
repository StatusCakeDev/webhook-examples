SHELL := bash
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
MAKEFLAGS += --warn-undefined-variables --no-builtin-rules
GO ?= go
TESTARGS ?=

ifeq ($(origin .RECIPEPREFIX), undefined)
  $(error This Make does not support .RECIPEPREFIX. Please use GNU Make 4.0 or later)
endif
.RECIPEPREFIX =

.PHONY: all
all: test test-examples check-vectors

.PHONY: help
help:
	@echo "Usage: make <target>"
	@echo
	@echo "Targets:"
	@echo "  all             Run every check (default)"
	@echo "  test            Run the Go tests for the generator and reference verifier"
	@echo "  vectors         Regenerate vectors/vectors.json"
	@echo "  check-vectors   Fail if vectors/vectors.json is out of date"
	@echo "  test-examples   Run the Go, Python and PHP examples against the vectors"

.PHONY: test
test:
	$(GO) vet ./...
	$(GO) test ./... $(TESTARGS)

.PHONY: vectors
vectors:
	$(GO) run ./cmd/vectors -output vectors/vectors.json

.PHONY: check-vectors
check-vectors:
	$(GO) run ./cmd/vectors -check vectors/vectors.json

.PHONY: test-examples
test-examples:
	(cd examples/go && $(GO) vet ./... && $(GO) test ./...)
	(cd examples/python && python3 -m unittest)
	(cd examples/php && php test.php)
