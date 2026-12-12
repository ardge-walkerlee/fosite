export PATH 					:= .bin:${PATH}

format: .bin/goimports  # formats the Go source code
	.bin/goimports -w .

help:
	@awk -F':.*# *' 'BEGIN { n = 0 } /^[a-z][a-z-]*:.*#/ { t[n] = $$1; d[n++] = $$2; if (length($$1) > w) w = length($$1) } END { f = sprintf("%%-%ds  %%s\n", w); for (i = 0; i < n; i++) printf f, t[i], d[i] }' $(MAKEFILE_LIST)

test:  # runs all tests, like CI
	go test -race ./...

# goimports is installed at the golang.org/x/tools version that go.mod requires.
.bin/goimports: Makefile go.mod
	GOBIN=$(shell pwd)/.bin go install golang.org/x/tools/cmd/goimports@$(shell go list -m -f '{{.Version}}' golang.org/x/tools)

.bin/mockgen: go.mod
	go build -o .bin/mockgen go.uber.org/mock/mockgen

gen: .bin/goimports .bin/mockgen  # generates mocks
	./generate-mocks.sh

.DEFAULT_GOAL := help
