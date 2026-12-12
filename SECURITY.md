# Security Policy

## Supported Versions

Only the latest v0.x release of this fork
([github.com/ardge-walkerlee/fosite](https://github.com/ardge-walkerlee/fosite))
receives security fixes. Older versions are not patched; please upgrade to the
latest release.

## Reporting a Vulnerability

Please report vulnerabilities privately with GitHub's
[private vulnerability reporting](https://github.com/ardge-walkerlee/fosite/security/advisories/new).
**Do not open a public issue for a vulnerability.** Use the
[issue tracker](https://github.com/ardge-walkerlee/fosite/issues) for bugs that
are not security related.

A useful report includes:

- the affected version or commit, and your Go version;
- a description of the vulnerability and its impact;
- steps to reproduce it, ideally a minimal program or a failing test;
- a suggested fix, if you have one.

Reports are acknowledged and handled privately until a fix is released. This
project makes no service level commitments for response or fix times.

## Deployment Notes

Deployments that need signed request objects must register
`request_object_signing_alg` for each client: when it is omitted, the client may
send unsigned (`alg` `none`) request objects, as OpenID Connect allows.

## Upstream Projects

This fork is based on [ory/fosite](https://github.com/ory/fosite), whose
development continues inside [ory/hydra](https://github.com/ory/hydra). If a
vulnerability also affects upstream ory/fosite or ory/hydra, please report it to
Ory as well, following the security policy of that project.
