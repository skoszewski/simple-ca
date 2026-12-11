# Simple CA

[![build](https://github.com/skoszewski/simple-ca/actions/workflows/build.yml/badge.svg)](https://github.com/skoszewski/simple-ca/actions/workflows/build.yml)

`simple-ca` creates and manages a simple Certificate Authority for testing and development: a
root CA, issuing CAs, server and user certificates, PKCS#12 bundles, revocation and CRLs. It is a
single executable using Go's native cryptography, and runs no other program. `simple-ca serve`
publishes the CA certificates and CRLs over HTTP, and is an ACME server and a certificate signing
API for the CAs.

![The index page of simple-ca serve, listing a root CA and its servers subordinate CA](demo_ca.png)

The index page of `simple-ca serve` for a root CA and one subordinate CA, `servers`, with the link
of the sign form of each.

## Installation

Download the archive for your platform from the
[releases](https://github.com/skoszewski/simple-ca/releases) and put `simple-ca` on your `PATH`;
the archive also holds `request-cert`, the Go client of the signing API, `token-setup`, which
exchanges a setup code for its token, `request-token`, which gets the JWTs of workload identity
federation and the access tokens of Google Cloud and Microsoft Entra ID, `simple-ca-wif`, which
sets up Google workload identity federation from the CA host, `simple-ca-trust`, which adds
the CAs to the trust store, and `simple-ca-convert`, which converts a CA directory of
`openssl ca`. `simple-ca-lite`, with the certificate commands alone, has an
archive of its own, `simple-ca-lite-X.Y.Z-<goos>-<goarch>.tar.gz`.
With Go installed:

```sh
go install github.com/skoszewski/simple-ca/src@latest
```

An executable installed with `go install` has no `/help/` page of `serve`; the releases have it.

`./build.py deb` builds a Debian package with the programs and the systemd units, installed with
`dpkg -i`, and the releases hold it for amd64 and arm64;
[systemd](src/docs/systemd.md#debian-package) describes it.
It also builds `simple-ca-lite`, the package of `simple-ca-lite` alone.

### Claude Code plugin

The `claude/` directory holds a Claude Code plugin with the `simple-ca` skill, which gets, issues,
inspects, renews and revokes certificates and tokens. This repository is its marketplace; install
it in Claude Code with:

```text
/plugin install simple-ca --marketplace skoszewski/simple-ca
```

## Quick start

```sh
mkdir -p /tmp/ca
simple-ca ca create --ca-dir /tmp/ca "My Root CA"
simple-ca cert create --ca-dir /tmp/ca web.example.com
openssl verify -CAfile /tmp/ca/ca_bundle.pem /tmp/ca/web_cert.pem
simple-ca serve --ca-dir /tmp/ca
```

The commands are in groups, `ca`, `cert`, `crl`, `token`, `key` and `audit`, and `serve` is a
command of its own;
`simple-ca -h` lists them.

## Documentation

- [Usage](src/docs/usage.md) - the commands: CAs, certificates, signing requests, PFX bundles,
  revocation, CRLs and encrypted private keys.
- [Directory layout](src/docs/directory-layout.md) - the files of a CA, their names, and the
  certificate and CRL databases.
- [Converting an openssl ca directory](src/docs/convert.md) - `simple-ca-convert`, which converts
  the `index.txt` and `crlnumber` of a CA of an earlier version to the JSON databases.
- [Configuration](src/docs/configuration.md) - `simple-ca.json`: publish URL, default validity
  periods, certificate types and ACME.
- [serve](src/docs/serve.md) - the HTTP server of the CA certificates, CRLs and the index page.
- [ACME](src/docs/acme.md) - the ACME server of `serve`.
- [Signing API](src/docs/signing-api.md) - tokens, the `/api/sign` API and the signing form.
- [OIDC sign-in](src/docs/oidc.md) - tokens and user certificates for the users of a generic OIDC
  provider, Keycloak or Entra ID, given by `oidc-users.json`; `request-cert --oidc` and
  `--oidc-device` get the certificate from the command line.
- [Workload identity federation](src/docs/workload-identity.md) - JWTs of token types that Google
  and Microsoft Entra exchange for their own credentials, issued to tokens with the scope
  `federate`.
- [One-time secrets](src/docs/secrets.md) - values a token with the scope `secrets` creates, shown
  once to the holder of their one-time code on the page "Get a secret".
- [Audit log](src/docs/audit.md) - what changed a CA and who changed it, in `audit.log`, the
  systemd journal and container logs.
- [Signing API clients](src/docs/examples.md) - the clients in `examples/`,
  `src/cmd/request-cert/`, `src/cmd/token-setup/` and `src/cmd/request-token/`, in Python,
  Node.js, Go and the shell.
- [Trust stores](src/docs/trust.md) - `simple-ca-trust`, which adds the CAs to the trust store of
  Windows, macOS or Linux.
- [systemd](src/docs/systemd.md) - units for `serve` and the daily CRLs.
- [Docker](src/docs/docker.md) - the container image.
- [Simple CA Lite](src/docs/simple-ca-lite.md) - `simple-ca-lite`, the `ca`, `cert`, `crl` and
  `key` commands of `simple-ca` alone, in a program and a Debian package of their own.
- [Development](src/docs/development.md) - building, testing and releasing.

The documentation reads in a browser with
[serve-markdown](https://github.com/skoszewski/serve-markdown), also by the author of
`simple-ca`.

## Licence

MIT, see [LICENSE](LICENSE).

`src/assets/tailwindcss-browser-4.3.3.js` is `dist/index.global.js` of the npm package
`@tailwindcss/browser` 4.3.3, copyright Tailwind Labs, Inc., under the MIT licence of
[src/assets/tailwindcss-browser-LICENSE](src/assets/tailwindcss-browser-LICENSE).

The browser files of the `/help/` page, downloaded into `src/assets/markdown/`, are those of
serve-markdown, bundled with the libraries its `LICENSES.md` names, each under its own licence.
