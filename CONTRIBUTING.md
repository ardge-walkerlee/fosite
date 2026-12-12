# Contributing to fosite

Thank you for your interest in this fork of
[ory/fosite](https://github.com/ory/fosite). This guide explains how to build
and test the code, how we use git, and what a pull request needs. By taking part
you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

**Table of Contents**

- [Prerequisites](#prerequisites)
- [Build and test](#build-and-test)
- [Branching](#branching)
- [Pull requests](#pull-requests)
- [Reporting security vulnerabilities](#reporting-security-vulnerabilities)
- [Issues](#issues)
- [License](#license)

## Prerequisites

- [Go](https://go.dev/dl/) 1.26 or newer (the minimum version declared in
  [go.mod](go.mod)).
- [git](https://git-scm.com/).

```sh
git clone https://github.com/ardge-walkerlee/fosite.git
cd fosite
```

To contribute, fork the repository on GitHub, add your fork as a remote and push
your branch there.

## Build and test

Run these from the repository root before you open a pull request:

```sh
gofmt -l .            # must print nothing
go build ./...
go vet ./...
go test -race ./...
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the same checks on
the current and the previous Go release, so a pull request has to pass on both.

### Mocks

The mocks in `internal/` are generated with
[mockgen](https://pkg.go.dev/go.uber.org/mock/mockgen) from `go.uber.org/mock`.
Run this from the repository root:

```sh
make gen
```

The `gen` target of the [Makefile](Makefile) first builds the tools it needs into
`.bin/`: `goimports` (installed with `go install ...@latest`, so it needs network
access) and `mockgen` (built from the version pinned in `go.mod`). It then runs
[generate-mocks.sh](generate-mocks.sh), which calls `mockgen` for every mock and
ends with `goimports -w internal/`. The Makefile has `export PATH := .bin:${PATH}`,
so `make` finds both tools in the relative `.bin/` directory; this works because
`make` runs from the repository root. Do not run `generate-mocks.sh` on its own
unless both tools are on your `PATH`: the script has no `set -e`, so when
`goimports` is missing it still exits with status 0 after a partial run.

The `//go:generate` lines in [generate.go](generate.go) are an alternative:
`go generate .` runs `go run go.uber.org/mock/mockgen` for each mock, so it needs
no separate install, but it does not run `goimports`.

Regenerating rewrites the files in `internal/` without the license header
(`Copyright` and `SPDX-License-Identifier` lines) that the committed mocks start
with, because `mockgen` does not write it and the `gen` target does not add it.
Commit only the mocks of the interfaces you changed, and keep the existing header
in those files. Commit them together with the interface change that required
them.

## Branching

We use a simplified git-flow:

- `main` is the only long-lived branch.
- Work happens on `feature/*` branches, for example `feature/jwks-cache-ttl`.
- A feature branch is merged into `main` by pull request, using squash merge.
- Releases are tagged on `main`.

## Pull requests

- **Title.** The pull request title becomes the squash-merge commit message, so
  it must follow [Conventional Commits](https://www.conventionalcommits.org). The
  check in
  [.github/workflows/conventional_commits.yml](.github/workflows/conventional_commits.yml)
  accepts these types: `feat`, `fix`, `revert`, `docs`, `style`, `refactor`,
  `perf`, `test`, `build`, `security`, `ci` and `chore`. A scope is optional, for
  example `fix(jwt): reject unsigned tokens`. The subject must not start with an
  uppercase letter.
- **Breaking changes.** Mark them with `!` after the type (or scope), for example
  `feat(compose)!: require a storage that supports device codes`, and add a
  `BREAKING CHANGE:` footer that explains what breaks and how to migrate. Update
  [MIGRATION_GUIDE.md](MIGRATION_GUIDE.md) when users have to change their code.
- **Description.** Follow
  [.github/pull_request_template.md](.github/pull_request_template.md). Check
  every item of its checklist. Mark an item that does not apply as N/A and give
  the reason, for example "N/A: documentation-only change".
- **Tests.** Fixes and features need tests: a fix needs a test that fails without
  it, and a feature needs tests that show it works.
- **Scope.** Keep a pull request focused on one change, and update the
  documentation that the change affects.

## Reporting security vulnerabilities

Never report a vulnerability in a public issue or pull request. Use GitHub's
[private vulnerability reporting](https://github.com/ardge-walkerlee/fosite/security/advisories/new)
and read [SECURITY.md](SECURITY.md) first.

## Issues

Use the [issue templates](https://github.com/ardge-walkerlee/fosite/issues/new/choose)
for a bug report, a feature request or a design document. Search the existing
issues first. For a bug, include the fosite version, your Go version and a way to
reproduce it.

## License

fosite is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). By
contributing, you agree that your contribution is licensed under the same terms.
