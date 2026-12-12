export PATH 					:= .bin:${PATH}

format: .bin/goimports  # formats the Go source code
	.bin/goimports -w .

help:
	@cat Makefile | grep '^[^ ]*:' | grep -v '^\.bin/' | grep -v '.SILENT:' | grep -v help | sed 's/:.*#/#/' | column -s "#" -t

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
