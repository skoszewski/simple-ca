# On the CA host: simple-ca with a CA directory

Every command takes `--ca-dir DIR`, else `SIMPLE_CA_DIR`, else the working directory. What is
not here is looked up in the order SKILL.md gives: the docs of an instance, then GitHub, then
`simple-ca GROUP COMMAND --help`.

## Contents

- Creating a CA: ca create
- Certificates: create, sign, pfx, show, list
- Revocation and CRLs
- Tokens: create, setup codes, list, describe, renew, revoke, purge
- Federation JWTs on the host: token issue, token jwks
- One-time secrets
- The audit log
- The password of the private keys
- Sessions and scripts
- Where the files are
- Migrating an old CA tree

## Creating a CA

```sh
simple-ca ca create [--ca-dir DIR] [--days N] [--ca-url URL] [--key-type rsa|ec|mldsa65]
                    [--issuing-ca NAME] [--path-length N] [--force] CA_NAME
simple-ca ca create --recreate [--ca-dir DIR] [--path-length N] [--ca-url URL] [--yes] [CA_NAME]
simple-ca ca create --csr FILE --issuing-ca NAME [--ca-dir DIR] [--force] [--yes] [CA_NAME]
```

- Without `--issuing-ca`, the command makes a root CA; with it, an issuing CA signed by that CA,
  in a subdirectory `CA_NAME` of the root CA directory.
- `--days` defaults to `days.ca` of `simple-ca.json`, else 3650; an issuing CA without either is
  valid as long as its root CA. `--ca-url` sets the publish URL of the CA.
- `--key-type` is `rsa` (RSA 4096), `ec` (P-256) or `mldsa65` (ML-DSA-65). A root CA is RSA unless
  told; an issuing CA takes the key type of its root CA. ML-DSA certificates are not verified by
  web browsers, macOS cannot build their chain, and Apple devices may not accept them.
- `--path-length` is 1 by default for a root CA, or 2; 0 by default for an issuing CA, or 1 under
  a root CA of path length 2. Only a path length 1 CA can sign CA certificates (the `sign-ca`
  scope).
- `--recreate` makes a new certificate for the same key and subject with a new serial.
  `--csr FILE` signs the CA certificate of another authority, which then is an external CA with
  only `ca_cert.pem` and `ca_cert.crt`. `--yes` skips the question of these two.
- `--force` replaces an existing CA with one of a new key: every certificate it issued stops
  verifying. The replaced files stay as `SERIAL-ca_key.pem`, `SERIAL-certificates-db.json`,
  `SERIAL-crl-db.json` and `SERIAL-crl.pem`, and the old certificate as `SERIAL-ca_cert.pem`;
  `SERIAL` is the serial of the replaced CA certificate, or the date and time without one. Ask
  the user first, as for `--recreate`.

## Certificates

```sh
simple-ca cert create  [--ca-dir DIR] [--cert-dir DIR] [--days N] [--type server|user|none]
                       [--key-type rsa|ec|mldsa65] [--ku USAGES] [--eku USAGE ...]
                       CN|EMAIL [EMAIL|CN] [SAN ...]
simple-ca cert sign    [--ca-dir DIR] [--cert-dir DIR] [--days N] [--type server|user|none]
                       [--ku USAGES] [--eku USAGE ...] [--force] CSR_FILE
simple-ca cert pfx     [--ca-dir DIR] [--password PASS] [--force] CERT
simple-ca cert show    [--ca-dir DIR] CERT
simple-ca cert list    [--ca-dir DIR] [--valid] [--revoked] [--expired]
simple-ca ca show      [--ca-dir DIR]
```

`CERT` of `cert show`, `cert pfx` and `cert revoke` is tried in this order: a certificate file (a
path, or a file name in the working directory), a file name in the CA directory, the `{name}` of a
`{name}_cert.pem` in the CA directory, or a serial number in hex of any letter case, as `cert list`
shows it, which selects the `{name}_cert.pem` holding that certificate, else its copy in
`newcerts`. The last three need the CA directory; in a session, `cert show` uses the CA directory
of the active context. `cert pfx` of a certificate without its `{name}_key.pem` fails and
names the file.

Types, and the usages they give:

| `--type` | Key usage | Extended key usage |
|---|---|---|
| `server` (default) | digitalSignature, keyEncipherment | serverAuth, clientAuth |
| `user` | digitalSignature, contentCommitment | clientAuth, emailProtection, codeSigning |
| `none` | none | none |

`types` of `simple-ca.json` can change these or add others; `--ku` (comma-separated) and `--eku`
(repeatable) add usages.

- **server / none:** `CN` is a hostname or FQDN and also the first DNS SAN; each `SAN` is a
  hostname, FQDN, IPv4/IPv6 address or numeric OID.
- **user:** the first argument is the CN or an email address (anything with `@` and a dot after
  it is an email), the second the other one; the email is also the first email SAN.
- `--days` defaults to `days.cert` of `simple-ca.json`, else 365. `--key-type` defaults to the
  type of the CA key (`rsa` is RSA 4096, `ec` is P-256, `mldsa65` is ML-DSA-65). Ed25519 and
  ML-DSA certificates get only the usages digitalSignature, contentCommitment, keyCertSign and
  cRLSign.
- The files go to the CA directory, or `--cert-dir`: `{name}_cert.pem` and `{name}_key.pem`,
  where `{name}` is the CN up to its first dot for server rules (`web.example.com` gives
  `web_cert.pem`), and for user rules the CN, or the part of the email before `@`. Characters
  other than letters, digits, `-` and `_` become `_`.
- If both the certificate and key file of that name exist, `cert create` refuses and leaves them.
- `cert sign` copies only the subject and SANs of the request, names the file after the request
  file (`web.csr` gives `web_cert.pem`), shows the certificate and asks
  `Sign this certificate? [y/N]`; without a terminal, or in a script, pass `--force`.
- `cert pfx` writes `{name}.pfx` next to the certificate, with its key and the CA chain; the
  password defaults to `changeit`, so give `--password`.

```sh
simple-ca cert create --ca-dir /etc/simple-ca/servers web.example.com www.example.com 192.0.2.1
simple-ca cert create --ca-dir /etc/simple-ca/servers --type user alice@example.com "Alice Example"
simple-ca cert sign --ca-dir /etc/simple-ca/servers --force web.csr
simple-ca cert pfx --ca-dir /etc/simple-ca/servers --password "$PFX_PASSWORD" /etc/simple-ca/servers/web_cert.pem
```

## Revocation and CRLs

```sh
simple-ca cert revoke  [--ca-dir DIR] [--reason REASON] CERT
simple-ca crl create   [--ca-dir DIR] [--days N] [--all]
simple-ca crl create   --ca-url URL [--token-file FILE] [--days N] [--all]
```

- Revoke from the directory of the CA that signed the certificate; `CERT` is selected as for
  `cert show` above. An issuing CA is revoked from the root CA directory with its `ca_cert.pem`
  as `CERT`.
- Reasons: `unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`, `superseded`,
  `cessationOfOperation`. Revoking twice is an error.
- `crl create` writes `crl.pem`, `crl.crl` and `ca_cert.crt` of the CA; `--all` does the root CA
  and every issuing CA whose key is there. `--days` defaults to `days.crl` of `simple-ca.json`,
  else 30. Relying parties see a revocation only after this.
- `crl create` works while `serve` runs on the same directory (per-file locks);
  `simple-ca-crl.service` runs `crl create --all` daily. Without the CA directory, use `--ca-url`
  (the CA URL of `serve`, `/NAME` for an issuing CA, `--all` only at the root CA URL), which asks
  `serve` to make the CRLs at `/api/crl`, with a token of that CA with the scope `crl` in
  `SIMPLE_CA_TOKEN` or `--token-file` (`SIMPLE_CA_TOKEN_FILE`).

## Tokens

```sh
simple-ca token create [--ca-dir DIR] [--valid DURATION] [--scope SCOPE ...]
                       [--cert-type TYPE ...] [--domain DOMAIN ...] [--ip ADDRESS ...] [--localhost]
                       [--federate-type TYPE [--audience AUDIENCE] [--claim NAME=VALUE ...]]
                       [--host ADDRESS ...] [--network PREFIXES ...]
                       [--otc [--otc-valid DURATION] [--otc-network PREFIXES ...]] NAME
simple-ca token list   [--ca-dir DIR]
simple-ca token describe [--ca-dir DIR] [--json] NAME|FILE
simple-ca token renew  [--ca-dir DIR] [--valid DURATION]
                       [--otc [--otc-valid DURATION] [--otc-network PREFIXES ...]] NAME
simple-ca token revoke [--ca-dir DIR] NAME
simple-ca token purge  [--ca-dir DIR] [NAME]
```

A token is a JWT signed by the CA key and valid for that CA only; a root CA token opens the pages
of every CA, an issuing CA token only its own. It is printed once.

Scopes (`--scope`, repeatable, default `sign`):

| Scope | Opens |
|---|---|
| `sign` | the signing API `/api/sign` and the signing form |
| `sign-ca` | `/NAME/api/sign-ca`, CA certificates of path length 0 for another PKI; only an issuing CA of path length 1 |
| `tokens` | the token page of `serve --webui` and its API |
| `certs` | the certificate page of `serve --webui` and its API |
| `crl` | `/api/crl`, the CRLs made by `serve` (`crl create --ca-url`) |
| `audit` | the audit page |
| `secrets` | the secret page (one-time secrets) |
| `federate` | `/api/federation-token`, JWTs of a token type |
| `self-cert` | `/api/self-cert`; given only by the OIDC sign-in |
| `*` | all but `sign-ca` and `self-cert`, given alone |

Limits:

- With `sign`: `--cert-type` (default `server`, `*` for every type), `--domain` (with
  subdomains; `'*'` for any name), `--ip` (address, prefix or `*`), `--localhost`. A `sign` token
  needs at least one of `--domain`, `--ip`, `--localhost`.
- `--host ADDRESS` and `--network PREFIXES` (comma-separated) limit the clients; others get
  `403 Forbidden`.
- `--valid` defaults to one hour. Unset options take the `tokens` section of `simple-ca.json`.
- `NAME` is kebab-case and unique among the CA's tokens.

Setup codes: `--otc` prints a code instead of the token; the token stays pending until the code is
exchanged (`/api/token-setup`, `token-setup`, `request-cert --setup-code`), and is valid for
`--valid` from the exchange. `--otc-valid` (default 15 minutes) and `--otc-network` limit the
exchange.

```sh
(umask 077; simple-ca token create --ca-dir /etc/simple-ca/servers --valid 8h \
  --domain example.com deploy > deploy.token)
simple-ca token create --ca-dir /etc/simple-ca/servers --otc --otc-network 192.168.1.0/24 \
  --valid 720h --domain example.com builder
simple-ca token create --ca-dir /etc/simple-ca --valid 720h --scope tokens --scope certs admin
```

- `token renew` gives a new JWT with the same scopes and limits; the old JWT stops working. A
  pending token whose code has not expired must be revoked first.
- `token revoke` stops the JWT or the setup code at once; the entry stays and can be renewed.
- `token purge [NAME]` removes revoked and expired tokens; they cannot be renewed afterwards.
- `token list` and `token describe NAME` show status, scopes, limits and clients; they never
  print the JWT. The record of a certificate in `certificates-db.json` names the JWT ID of the
  token it was issued with.
- A token named `TYPE:ID`, such as `acme:ID` for an ACME account, is internal: the token
  commands and pages do not show or change it.

## Federation JWTs on the host

```sh
simple-ca token issue  [--ca-dir DIR] --token-type TYPE [--audience AUDIENCE]
                       [--claim NAME=VALUE ...] [--valid DURATION] NAME
simple-ca token jwks   [--ca-dir DIR]
```

`token issue` prints one JWT for a cloud verifier, not a simple-ca token, and it cannot be
revoked, so keep `--valid` short. `token jwks` prints the key set of the CA. A CA with an ML-DSA
key refuses `token create --federate-type`, `token issue` and `token jwks`. See
[workload-identity.md](workload-identity.md).

## One-time secrets

```sh
simple-ca secret create [--ca-dir DIR] [--valid PERIOD] [--network PREFIXES]... [--file FILE] NAME
simple-ca secret list   ...
simple-ca secret revoke ...
```

A secret is a value handed over once: `secret create` reads it from `--file`, else from standard
input, stores it in `secrets-db.json` of the CA, and prints a code. The recipient enters the code
on the page "Get a secret" (`/get-secret` of `serve`) or sends it to `POST /api/get-secret` (see
[remote.md](remote.md#one-time-secrets-and-the-secret-page)) and sees the value once.

- `--valid` is minutes, or a number with `h` or `d` (`30`, `8h`, `7d`); the code is valid from one
  second to 30 days, one day by default. `--network` (repeatable) limits the clients that may
  get it.
- Pipe the value in rather than putting it on the command line. `secret list` and `secret revoke`
  take the options of the other groups; see `simple-ca secret --help` for their arguments.
- The secret page of `serve --webui` needs a token with the scope `secrets`.

## The audit log

```sh
simple-ca audit list [--ca-dir DIR] [--event EVENT] [--ca NAME] [--actor ACTOR]
                     [--since TIME] [--until TIME]
```

Lists the records of the audit log of the root CA and its issuing CAs. `--event` is an event name
or a prefix ending in a dot (`cert.`), `--ca` an issuing CA name (`/` or empty for the root CA),
`--since` and `--until` RFC 3339 times or dates. The page `/audit/` of `serve --webui` shows the
newest 1000 records to a token with the scope `audit`. The log is the file `audit.log` of the
root CA directory (the `audit.file` setting of `simple-ca.json`).

## The password of the private keys

One password serves every CA: `SIMPLE_CA_KEY_PASSWORD`, else the file named by
`SIMPLE_CA_KEY_PASSWORD_FILE` (not both). With neither and a terminal, the command asks;
without a terminal it fails with `no password for private keys`. A command that knows the
password writes the keys it makes encrypted; without it, unencrypted. `simple-ca key encrypt`
encrypts `ca_key.pem` and the `*_key.pem` files of a CA directory, and `simple-ca key decrypt`
writes them unencrypted; both take `--ca-dir DIR` and `--all` (the root CA and every issuing CA),
and are in `simple-ca-lite` too. `simple-ca ca create --encrypt-key` of a root CA makes the
password when neither variable gives one, writes it to the missing file of
`SIMPLE_CA_KEY_PASSWORD_FILE` (mode 0600) or prints it on stderr, and encrypts the root CA key with
it; `simple-ca password [--length N] [--output FILE]` makes one on its own. To hand a server an
unencrypted key, decrypt with openssl into the server's location:

```sh
openssl pkey -in web_key.pem -passin env:SIMPLE_CA_KEY_PASSWORD -out /etc/ssl/private/web_key.pem
```

Accounts sharing a CA directory (such as `serve` and an administrator) each need
`SIMPLE_CA_PRIVATE_GROUP_WRITE` set, so private files get mode 0660 instead of 0600. Commands
may run on the directory while `serve` runs; the per-file locks keep the writes apart.

## Sessions and scripts

`simple-ca console` reads commands from standard input, on the CA of `--ca-dir`, else of
`SIMPLE_CA_DIR` or the working directory: a line is `GROUP COMMAND` with
options as `NAME=VALUE` (no dashes, no spaces around `=`), and `context use NAME` (short: `use
NAME`) switches to the issuing CA `NAME`. The `context` group also has `set`, `add`, `delete`,
`list` and `show`. `help` and `help GROUP` list the commands; at a prompt, Tab completes groups,
commands, option names and issuing CA names, and the history is kept in `$HOME/.simple-ca_history`,
or the file of `SIMPLE_CA_HISTORY` (mode 0600, the last 500 lines). A script stops at the first
failing line, with the exit status 2 for a wrong command line, else 1. Its commands read no
input, so use `force=true` for `cert sign` and set the password variables.

```sh
simple-ca console --ca-dir /etc/simple-ca <<'EOF'
context use servers
cert create web.example.com days=30
cert create mail.example.com days=30
EOF
```

## Where the files are

In each CA directory: `ca_cert.pem`, `ca_key.pem`, `certificates-db.json` (the certificates the
CA issued), `newcerts/{serial}.pem`, `crl-db.json`, `crl.pem` (and `crl.crl`, `ca_cert.crt` in
DER), `acme.json` (ACME orders), `tokens-db.json` (tokens and ACME accounts), `secrets-db.json`,
and the issued `{name}_cert.pem` /
`{name}_key.pem` / `{name}.pfx`. A `.lock` or `.tmp` file beside a file is normal while it is
written, and one left behind by a process that ended is taken over by the next write. The root CA
directory also holds `ca_bundle.pem` (root and every issuing CA), `audit.log`, and the optional
`simple-ca.json`, `theme.json` and `oidc-users.json`. Every issuing CA is a subdirectory of the
root CA directory, also one signed by another issuing CA. `tokens-db.json`, `secrets-db.json` and
the keys are private; do not copy them off the host.

## Migrating an old CA tree

A release that changes the files of a CA tree has a program,
`migrations/VERSION/main.go`, in the repository and the source of the release;
MIGRATIONS.md has the steps. A CA tree made before 1.42.0 has a `tokens-db.json` without
`version`, or an `acme.json` with `accounts` or `certs`, which 1.42.0 and later refuse; `serve` and
`console` of 1.42.1 and later do not start on it. Build the program, which needs Python 3 and Go
(`GOOS` and `GOARCH` name a CA host of another platform), and migrate the tree with the root CA
directory:

```sh
./build.py migrations 1.42.0
migrations/bin/simple-ca-migration-1.42.0 --ca-dir DIR
```

The ACME accounts become internal tokens, each certificate record gets the JWT ID of its token,
and the tokens lose their lists of serials. A migration is offline: stop `serve` and the timer of
`crl create` first, back up the tree, and ask the user before running it.

`simple-ca verify --ca-dir DIR`, also with `serve` and the timer stopped, then checks every store
of the tree: whether this version reads it, and whether its data agrees with the other stores. It
prints `OK       CA / STORE`, or one `WARNING  CA / STORE: PROBLEM` or `ERROR    CA / STORE: PROBLEM`
line per problem, and exits 1 when there is an error; a warning, such as a certificate without
its copy in `newcerts`, leaves the CA working and the exit status 0. `--no-color` (or
`NO_COLOR=1`) keeps the escape codes out of a captured output.
