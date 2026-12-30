---
name: simple-ca
description: How to get, issue, inspect, renew and revoke certificates and api tokens of a simple-ca CA, on the CA host with simple-ca and a CA directory, or from another machine through simple-ca serve with request-cert, token-setup, request-token, the signing API, ACME and token describe --ca-url; how to set up a machine that renews its certificate by itself with a token; also trusting the CA with simple-ca-trust and workload identity federation (federate tokens, request-token, simple-ca-wif), and creating CAs, encrypting CA keys, one-time secrets, the audit log and OIDC sign-in. Use this skill whenever a task needs a TLS or user certificate, automatic certificate renewal, a CA bundle, a CRL, a simple-ca token, a one-time setup code, a JWT for Google Cloud or Entra ID federation, or mentions simple-ca, simple-ca-lite, SIMPLE_CA_DIR, SIMPLE_CA_TOKEN, ca_bundle.pem, tokens-db.json, certificates-db.json, simple-ca-migration or a pki/CA URL of serve, even when the user only says "get a cert for this host" or "set up a token for the build machine".
---

# simple-ca certificates and tokens

simple-ca is a small X.509 CA with its own api tokens. The same tasks are done in two places:

- **Locally**, on the CA host: the `simple-ca` command works on a CA directory and writes the
  files there.
- **Remotely**, from any other machine: `simple-ca serve` on the CA host answers HTTP, and the
  client programs (`request-cert`, `token-setup`, `request-token`) or `curl` talk to it with a
  token.

## The version this skill describes

This skill and its references were written from the documentation of **simple-ca 1.35**, and
they are current for every 1.35.x release: a patch release fixes behaviour to match the docs and
does not change what the references describe. Their commands, options, paths and API fields are
not remembered knowledge that may have aged: they are that version's documentation, condensed.
Treat them as you would the docs themselves, and do not look up the online docs to check them.

The one reason to look further is a newer minor or major version, 1.36.0 or later. Find the
version only when it matters for the task, from what is at hand:

- `--version` of the program on the machine: `simple-ca`, `simple-ca-lite`, `request-cert`,
  `token-setup`, `request-token` or `simple-ca-trust`;
- the version shown below the pages of a `serve` instance, beside the theme button;
- the `event=serve.start` record of the log of `serve` (the systemd journal, else its standard
  error), as `version=vX.Y.Z`.

At any 1.35.x or older, the references are the documentation; work from them. From 1.36.0 on,
read the entries of 1.36.0 and later in `CHANGELOG.md` on GitHub
(https://github.com/skoszewski/simple-ca/blob/main/CHANGELOG.md), and consult the docs only for
what those entries change in the task at hand.

## Work from the references

Read the reference the task needs before doing anything, and work from it:

| Task | Reference |
|---|---|
| Commands on the CA host: creating CAs, certificates, CRLs, tokens, setup codes, one-time secrets, the audit log, key encryption, migrating an old CA tree | [references/local.md](references/local.md) |
| A certificate from another machine: request-cert, the signing API, ACME, OIDC sign-in, the page APIs, one-time secrets, the options of serve | [references/remote.md](references/remote.md) |
| A machine that renews its certificate (or its federation JWT) by itself | [references/renewal.md](references/renewal.md) |
| Checking certificates and tokens, trusting the CA on a machine | [references/inspect.md](references/inspect.md) |
| JWTs for Google Cloud and Entra ID federation, simple-ca-wif | [references/workload-identity.md](references/workload-identity.md) |

Most tasks need the token part of local.md as well, because the token is what lets a remote
machine ask for certificates (see below).

The references are written to be enough for the usual tasks: getting, renewing, checking and
revoking certificates, and making, handing over and renewing tokens. Work from them alone. Do not
open the online docs to confirm what a reference already states, or as a first step "to be
sure"; that costs time and gains nothing.

## When the references leave a gap

Look further only for a specific gap: an option, a setting or a behaviour the task needs that the
references do not cover, a command that fails or answers differently from what a reference says,
or a change of a minor or major version newer than 1.35 that touches the task. Look up that gap
alone, in this order, and stop as soon as it is closed:

1. **The help of a simple-ca instance.** `serve` publishes the help of the signing API at
   `/help/`, with the URLs of that server, and with `--site` the guides at `/docs/`, or a link to
   them, for the version it runs. Use the instance the machine will talk to.

2. **The documentation on GitHub:** https://github.com/skoszewski/simple-ca, the `README.md` and
   the guides in `docs/`. It describes the newest release, which may be ahead of an instance.

3. **Last resort, the CLI help** of the installed program: `simple-ca --help`,
   `simple-ca GROUP --help`, `simple-ca GROUP COMMAND --help`, and `--help` (or `-h`) of
   `request-cert`, `token-setup`, `request-token SUBCOMMAND`, `simple-ca-trust`, `simple-ca-wif`.
   This tells what the installed version accepts when it differs from the docs.

Do not read the simple-ca source code, neither on GitHub nor in a local checkout: no `.go`,
`.swift`, `.cs`, `.py` or `.mjs` files of the project, and nothing under `src/`. The documented
behaviour is the contract; the code may do things the docs do not promise, and answers built on
it break with the next release. If the docs and the help do not answer a question, say so and
ask the user rather than reading the code or guessing.

## Tokens are the key to remote use

Every remote action needs an api token made on the CA host: requesting a certificate, renewing it
unattended, getting a federation JWT, using the token and certificate pages. Plan the token
first, then the certificate:

- **Which CA:** a token is signed by one CA and works only there; a leaf certificate usually
  comes from an issuing CA, so make the token on that issuing CA (`--ca-dir ROOT/NAME`).
- **Scope:** `sign` for certificates, `federate` for federation JWTs, `tokens`/`certs` for the
  pages. Give only what the machine needs.
- **Limits:** a `sign` token names the domains (`--domain`), addresses (`--ip`) or `--localhost`
  it may sign, and should name the clients it is accepted from (`--host`, `--network`).
- **Lifetime:** `--valid` defaults to one hour, enough for one request. A machine that renews by
  itself needs a token that outlives its renewals (for example `2160h`), and someone must renew
  the token before it expires; see [references/renewal.md](references/renewal.md).
- **Hand-over:** make it with `--otc` and give the machine the one-time setup code, not the JWT.
  The machine exchanges the code once (default within 15 minutes). Given `--token-file` or
  `SIMPLE_CA_TOKEN_FILE`, it stores the token in a 0600 file itself, so the token never passes
  through chat, tickets or your reply; without either, `token-setup` prints the token.

## First, find out where you are

A directory is a CA directory when it holds `ca_cert.pem`; a CA that simple-ca issues from also
holds `ca_key.pem` and `certificates-db.json`.
The CA directory of a command is `--ca-dir`, else `SIMPLE_CA_DIR`, else the working directory. A
tree of an earlier version whose files the programs refuse is migrated with the program of
`migrations/` (see [references/local.md](references/local.md)).

- A **root CA** has a self-signed `ca_cert.pem` and `ca_bundle.pem`; each **issuing CA** is a
  subdirectory `NAME/` of the root CA directory, `NAME` in kebab-case (`servers`, `lab-servers`).
- A subdirectory with only `ca_cert.pem` and `ca_cert.crt` is an **external CA**: simple-ca only
  shows and publishes it, and every other command on it fails.
- Without access to a CA directory you are remote. You need the URL of `serve` and a token or a
  setup code from whoever runs the CA.

The URL of a CA is the URL of `serve` for the root CA, and that URL plus `/NAME` for the issuing
CA `NAME`, such as `https://pki.example.com:8443/servers`. Ask the user for the URL and the
issuing CA when they are not in the task; do not invent host names.

`simple-ca-lite` has the `ca`, `cert`, `crl` and `key` groups only (no `serve`, no `token` group,
no `audit` group, no session), so a host with `simple-ca-lite` alone cannot make tokens.

## Choosing the path

| Need | Locally (CA host) | Remotely (other machine) |
|---|---|---|
| A new root or issuing CA | `simple-ca ca create` | - |
| TLS certificate with a new key | `simple-ca cert create` | `request-cert CA_URL CN [DNS_NAME ...]` with a `sign` token |
| Certificate for an existing CSR | `simple-ca cert sign` | `POST CA_URL/api/sign` with a `sign` token |
| Renewal without a person | - | `request-cert --if-needed` on a timer, or an ACME client |
| PKCS#12 bundle | `simple-ca cert pfx` | - |
| Revoke, publish the CRL | `cert revoke`, `crl create` | `crl create --ca-url` (`crl` token); the certificate page API (`certs` token) |
| A token | `simple-ca token create` | the token page API (`tokens` token) |
| Exchange a setup code | - | `token-setup CODE`, or `request-cert --setup-code CODE ...` |
| Describe a token | `token describe NAME` or `token describe FILE` | `token describe --ca-url URL [--local] FILE` |
| Federation JWT | `simple-ca token issue` | `request-token jwt`, `POST CA_URL/api/federation-token` |
| Hand over a secret once | `simple-ca secret create` | the secret page, `POST /api/get-secret` with the code |
| User certificate after an SSO sign-in | - | `request-cert --oidc`, the `/self-cert` page |
| Who did what | `simple-ca audit list` | the audit page (`audit` token) |
| Check a CA tree (serve stopped) | `simple-ca verify` | - |

## Working rules

These exist because the material is secret and some actions cannot be undone.

- **A token is a bearer secret and is printed once.** Write it straight to a file created with
  mode 0600 (`(umask 077; simple-ca token create ... NAME > NAME.token)`), and hand it to the
  programs through `SIMPLE_CA_TOKEN_FILE` or a file option. Never put a token on a command line,
  in a URL, in a commit or in your reply; the client programs read it only from the environment
  or a file so it does not show in the process list.
- **Do not loop on refused credentials.** `serve` counts 401 answers per client; the first 5 are
  free, and from the 6th the client is held back for 1 second, doubling up to 15 minutes, while
  every request gets `429 Too Many Requests` with `Retry-After`, even with a valid token. Stop
  after a 401, describe the token (`token describe`), and fix the cause. An unattended renewal
  job must not retry in a tight loop for the same reason.
- **Ask before anything irreversible or wide:** `ca create --force` (a new CA key; every issued
  certificate stops verifying), `ca create --recreate`, `cert revoke`, `token revoke`,
  `token purge`, `token create --scope '*'`, a program of `migrations/` (it rewrites files of the
  CA tree), `key decrypt`, and changes to trust stores or cloud projects.
  Revocation reaches relying parties only after `crl create`.
- **Private keys stay where they are made.** `cert create` and `request-cert` write the key next
  to the certificate with mode 0600; the signing API and ACME never see the key. The CA key
  password comes from `SIMPLE_CA_KEY_PASSWORD` or `SIMPLE_CA_KEY_PASSWORD_FILE`; in scripts
  without a terminal it must be set, or the command fails with `no password for private keys`.
- **Produce with simple-ca, check with openssl.** Issue, sign, revoke and make tokens with the
  simple-ca programs; use `openssl` to verify results (`openssl verify -CAfile ca_bundle.pem`),
  not to replace a simple-ca step. `openssl req` belongs only where a key and CSR are needed for
  `cert sign` or the signing API and `request-cert` does not fit.
- **Names and times:** token and issuing CA names are kebab-case. Durations (`--valid`) are
  minutes, or a number with `h`, `d`, `m` (30 days) or `y` (365 days): `30`, `8h`, `180d`, `1y`.
  Certificate validity (`--days`) is days, and never extends past the CA certificate.
- Options come before the arguments, with one dash or two (`-days 30` = `--days 30`).

## Reporting back

Tell the user which CA issued what (the CA directory or CA URL), the files written and their
paths, the certificate's subject, names and expiry (from `simple-ca cert show`), and for a token
its name, scopes, limits and expiry (from `token describe`), never its value. For a renewal
setup, say what runs when, where the token file is, when the token itself expires and who renews
it. Say what was not done (for example, the CRL not yet published).
