---
title: Signing API
---

`serve` signs certificate signing requests sent by programs to `/api/sign`, and pasted by people
on the `/sign` page, for the tokens that `token create` makes. `serve` shows the clients how to
request a certificate at `/help/`.

## token create, list, renew, revoke and purge

`token create` creates the token `NAME` for the CA in the CA directory (root or issuing CA),
records it in that directory's `tokens-db.json` and prints it. The token is a JWT signed with the
CA key, RS256 for an RSA key, ES256 for an EC key and ML-DSA-65 (RFC 9964) for an ML-DSA key
(`ca create --key-type`), its header naming
the key by its `kid`, and is valid only for that CA. It is shown
only once, so copy it then.

`--scope` sets what the token opens; it may be specified multiple times, and defaults to `sign`:

| Scope | Opens |
|---|---|
| `sign` | the [signing API](#requests-and-responses) and the [signing form](#signing-form) |
| `sign-ca` | [`/NAME/api/sign-ca`](#ca-certificates), the CA certificates of path length 0 for another PKI; only for an issuing CA of path length 1 |
| `tokens` | the [token page](#token-page) of `serve --webui` |
| `certs` | the [certificate page](usage.md#certificate-page) of `serve --webui` |
| `crl` | [`/api/crl`](#crls), the CRLs made by `serve` |
| `audit` | the [audit page](audit.md#the-audit-page) of `serve --webui` |
| `secrets` | the [secret page](secrets.md#secret-page) of `serve --webui`, which creates [one-time secrets](secrets.md) |
| `federate` | [`/api/federation-token`](#federation-tokens), the JWTs of a token type for workload identity federation |
| `self-cert` | [`/api/self-cert`](oidc.md#user-certificates), the user certificate of the OIDC user the token was made for; given by the OIDC sign-in alone |
| `*` | all of them but `sign-ca` and `self-cert`, given alone |

A root CA token opens the pages for every CA; an issuing CA token opens only its own CA.

With the scope `sign`, these options set what the token may sign; each may be specified multiple
times:

- `--cert-type` - the certificate types, or `*`, given alone, for every type of
  `simple-ca.json`, also one added later; `server` by default;
- `--domain` - the domains, with their subdomains; `--domain '*'` allows any name, for a lab;
- `--ip` - the IP addresses: an address such as `192.0.2.10`, a prefix such as `10.0.0.0/8` or
  `2001:db8::/32`, or `*` for any address;
- `--localhost` - allows the name `localhost` and the IP address `127.0.0.1`, the same as
  `--domain localhost --ip 127.0.0.1`.

A `sign` token needs at least one `--domain`, `--ip` or `--localhost`. Without `sign`, these
options are refused.

`--host ADDRESS` and `--network PREFIXES` (a comma-separated list such as
`192.168.1.0/24,10.0.0.0/8`) limit the clients the token is accepted from; both may be specified
multiple times. A request from any other address gets `403 Forbidden`. Without them, any client
may use the token. Behind a trusted proxy, the client is the address in the `X-Forwarded-For`
header; see [serve](serve.md).

`--valid` is how long the token is valid: one hour by default, and not zero. A
duration, here and in every validity of simple-ca, is a whole number of minutes, or a whole number
followed by one unit, `h` for hours, `d` for days, `m` for months of 30 days or `y` for years of
365 days, with optional spaces between: `30`, `8h`, `180d`, `6m` or `1y`. `NAME` is **kebab-case**: lower-case letters and digits joined by hyphens,
such as `web-deploy`. A name is used by one token of a CA at a time.

Options not given default to the `tokens` section of [simple-ca.json](configuration.md). For
example, with `"tokens": {"domains": ["*"], "networks": ["192.168.1.0/24"]}`, `token create NAME`
makes a lab token for any name, used from 192.168.1.0/24, and `--domain example.com` limits one
token to `example.com`. `--host` and `--network` together replace both `hosts` and `networks`.
The defaults of `--cert-type`, `--domain` and `--ip` apply only to tokens with the scope `sign`.
`--localhost` has no default: it is given for each token that allows it.

With the scope `federate`, these options set the JWTs the token gets at
[`/api/federation-token`](#federation-tokens), for workload identity federation:

- `--federate-type` - the token type of the JWTs, `google`, `azure` or a type of
  `federation-config.json` of the CA;
- `--audience` - their audience, in place of that of the type;
- `--claim NAME=VALUE` - a claim they carry, over those of the type; may be specified multiple
  times.

Without `federate`, these options are refused. A token with `federate`, or `*`, and no token type
gets no JWTs, and grants the scope `federate` on the [token page](#token-page). See
[Workload identity federation](workload-identity.md). `token issue` prints one such JWT on the CA
host, without a token.

### One-time setup codes

With `--otc`, `token create` prints a one-time setup code, such as `K7QF-M2XA-JP4D-W5ZR`, instead
of the token, so the token itself is not handed over. The token waits for the code, pending: it
has its JWT ID, but no JWT yet. The holder of the code exchanges it once for the token, with
[`/api/token-setup`](#setup-code-exchange) or the page `/token-setup`, or signs in with it on the
[token page](#token-page), the certificate page or the audit page, which show the token once. The
token is valid
for `--valid` from the exchange on. On the [signing form](#signing-form), the code signs one
certificate instead, and its token is revoked once it is issued, without ever leaving `serve`.

- `--otc-valid` is how long the code can be exchanged, 15 minutes by default;
- `--otc-network PREFIXES`, a comma-separated list that may be specified multiple times, limits
  the clients the code is exchanged from; without it, any client may exchange it.

Only the SHA-256 of the code is kept in `tokens-db.json`. The code is read in any letter case,
with or without its dashes. A code that has expired is not exchanged; its token stays, expired,
until it is purged.

```sh
simple-ca token create --ca-dir /tmp/ca/servers --otc --otc-network 192.168.1.0/24 \
  --valid 720h --domain example.com builder
```

`token list` lists the tokens of the CA: name, expiry (marked `(expired)`, `revoked`,
`setup until TIME` or `setup expired`), scopes, cert types, domains, IP prefixes, clients, the
token type of its JWTs with the scope `federate`, and the OIDC user it was made for. `-` marks
what a token without `sign` or `federate` does not have, a token without scopes, and a token not
made by the [OIDC sign-in](oidc.md).

`token describe NAME` prints the attributes of the token `NAME` of the CA, one per line: its
status (valid until, expired, revoked, or waiting for its setup code), when it was issued, its
scopes, for a token of the OIDC sign-in its OIDC user and issuer, with `sign` its cert types,
domains and IP addresses, with `federate` the token type, audience and claims of its JWTs, the
clients it is used from, for a setup
code the clients the code is usable from and the validity of the token after the exchange.

`token describe FILE`, or `--stdin` for a token on the standard input, describes a token itself,
as its holder has it. An argument with a `.` or a `/` is a `FILE`, any other the `NAME` of a
token, so `./deploy` names a file `deploy` of the current directory, and no CA is needed. Its JWT
holds only its name, its scopes and its times, which are shown, with a note that the signature is
not checked. With `--ca-dir` as well, the signature
is checked against that CA, and the rest is read from its `tokens-db.json`; a token renewed,
revoked or removed there is shown as refused. With `--ca-bundle FILE` instead, such as the
`ca_bundle.pem` of `serve`, the signature is checked against each CA of the file, and the CA that
signed it is named; the rest needs `--ca-dir` of that CA. With `--ca-url URL` instead, `serve`
at `URL` describes the token at [`/api/token-describe`](#describe-a-token), with its entry, and
names the CA of the server that signed it. With `--local` as well, the token is not sent: the
signature is checked against the keys of `URL/jwks.json`, or `URL/NAME/jwks.json` for the issuing
CA `NAME`, which `serve` publishes for a CA with an `https` issuer, of its
`federation-config.json` or `ca_publish_base_url`, and an RSA or EC key, and the token is
described from its JWT alone, as with `--ca-bundle`. `--ca-bundle` and `--ca-url` go with `FILE`
and `--stdin` alone.

`--json` prints the description as JSON instead: for a token, the description of
[`/api/token-describe`](#describe-a-token), with `ca` and `subject` null when the signature is not
checked, `ca` null with `--ca-bundle`, and `subject` null with `--local`; for any other JWT,
`subject`, the subject of the CA that signed it or null, and its `header` and `claims` as they are.

A JWT that is not a token of `token create`, such as a JWT of `token issue` or an ID token of
another issuer, is described by its claims and its header: the issuer, subject, audience and ID,
its status from `exp`, its issue and not-before times, every other claim as `Claim NAME`, the
algorithm and the key ID. Its signature is checked the same way: not without `--ca-dir` or
`--ca-bundle`, and with them, a JWT not signed by that CA, or by a CA of the file, is refused;
`serve` of `--ca-url` describes only the tokens of its CAs.

```sh
simple-ca token describe --ca-dir /etc/simple-ca/servers deploy
simple-ca token describe deploy.token
simple-ca token describe --stdin < deploy.token
simple-ca token describe --ca-dir /etc/simple-ca/servers deploy.token
simple-ca token describe --ca-bundle ca_bundle.pem deploy.token
simple-ca token describe --ca-url https://pki.example.com deploy.token
simple-ca token describe --ca-url https://pki.example.com/servers --local deploy.token
```

```text
Name:          deploy
Status:        valid until 2026-11-03 09:07:28 UTC
Issued:        2026-11-03 08:07:28 UTC
Scopes:        sign
Cert types:    server
Domains:       example.com
IP addresses:  -
Used from:     192.168.1.0/24
```

`token revoke` revokes the token `NAME`: its JWT, or its setup code, stops working at once, for
the API and the web UIs. The token stays in `tokens-db.json`, without a JWT ID, so it can be
renewed.

`token renew` renews the token `NAME`, whether revoked, expired or still valid, and prints it; a
token waiting for a setup code that has not expired is refused, and is revoked first to be
renewed. It gets a new JWT, of a new JWT ID, valid from now, with the
same scopes and limits; the old JWT stops working, and the records of the certificates issued
with it keep naming its old JWT ID. It is valid for `--valid`, or else for as long
as before; a revoked token gets the default validity of `token create`, and a token whose setup
code has expired the validity it was to have from that code. With `--otc`, `--otc-valid` and `--otc-network`, as for `token create`,
it prints a setup code instead: the old JWT stops working at once, and the new one is made, valid
from then on, when the code is exchanged.

Revoked and expired tokens stay in `tokens-db.json`, and keep their names, until `token purge`
removes them. `token purge` removes all of them and prints how many; `token purge NAME` removes
only `NAME`, which must be revoked or expired. Removed tokens cannot be renewed. With
`tokens.keep_expired` in [simple-ca.json](configuration.md), a duration such as `720h`, `serve`
also removes tokens that have been expired or revoked for longer than that, for all its CAs, at
start and every 5 minutes. An entry of `tokens-db.json` without `expires` has expired; a token
lives at most as long as `--valid` gives it, such as `--valid 200y`.

A token named `TYPE:ID`, such as `acme:ID`, the token of the [ACME](acme.md) account `ID`, is
internal: `token list`, `token describe`, `token renew`, `token revoke`, `token purge` and the
token page neither show nor change it, a name of a command is never one, and it has no JWT.

```sh
simple-ca token create --ca-dir /tmp/ca/servers --valid 8h --cert-type server --domain example.com deploy
simple-ca token create --ca-dir /tmp/ca/servers --valid 720h --domain '*' --ip 10.0.0.0/8 lab
simple-ca token create --ca-dir /tmp/ca/servers --valid 720h --host 192.168.1.4 --domain '*' builder
simple-ca token create --ca-dir /tmp/ca/servers --localhost --network 192.168.1.0/24 dev
simple-ca token create --ca-dir /tmp/ca --valid 720h --scope tokens --scope certs admin
simple-ca token list --ca-dir /tmp/ca/servers
simple-ca token renew --ca-dir /tmp/ca/servers --valid 8h deploy
simple-ca token revoke --ca-dir /tmp/ca/servers deploy
simple-ca token purge --ca-dir /tmp/ca/servers deploy
simple-ca token purge --ca-dir /tmp/ca/servers
```

`builder` signs any name, but only for requests from 192.168.1.4. `dev` signs `localhost`
certificates for clients in 192.168.1.0/24. `admin` is a root CA token that opens the token and
certificate pages for every CA.

```text
NAME     EXPIRES                  SCOPES  CERT TYPES  DOMAINS      IPS         CLIENTS         FEDERATES  OIDC USER
builder  2026-12-01 13:43:41 UTC  sign    server      *            -           192.168.1.4     -          -
deploy   2026-11-01 21:43:41 UTC  sign    server      example.com  -           any             -          -
dev      2026-11-01 14:43:41 UTC  sign    server      localhost    127.0.0.1   192.168.1.0/24  -          -
lab      2026-12-01 13:43:41 UTC  sign    server      *            10.0.0.0/8  any             -          -
```

The commands and `serve` change `tokens-db.json` under a lock on `tokens-db.json.lock` next to
it, which names the process that has the lock and its host. A token is checked and changed under
one lock, so a setup code sent in several requests at once is exchanged once, also while a
command changes the tokens. A command or `serve` waits up to 10 seconds for the lock, then fails
and names the process that holds it. The lock of a process that ended is taken over at once,
as described under [Locks and CRL files](directory-layout.md#locks-and-crl-files).

## Token page

With `--webui`, `serve` serves a web page at `/tokens/` for managing the tokens of the root CA
and all its issuing CAs; the index page links to it once a valid token is signed in. Refresh
loads its list again, and its settings refresh it automatically, see [serve](serve.md).

The page needs a token with the scope `tokens`; without a token, the browser goes to the index
page, which signs in with a token, a [setup code](#one-time-setup-codes) of one, or the
[OIDC sign-in](oidc.md), and keeps the token for the browser tab. A setup
code is exchanged for its token, which the page shows once and signs in with once that dialog is
closed; a token without the scope of the page is shown once too, and the page then asks for
another, in a dialog with the buttons "Login with token" and Cancel, which returns to the index
page. A token without the
scope of the page, or not allowed from the client, stays kept for the other pages of the tab, and
another token given replaces it; an invalid token is forgotten, with its error in the same
dialog. The page shows who is signed
in, with a Sign out button; the name opens a dialog of the attributes of the token, as
`token describe` prints them. The index page shows the name too, opening the same dialog, with
Sign out, for a valid token, and otherwise a Login button opening the login dialog; it links to
the token, certificate, audit and secret pages only for a valid token, as `/api/links` answers
(see [serve](serve.md)). A root CA token sees every CA; an issuing CA token sees only its
own CA. The page shows one CA at a time, chosen in the CA selector, starting with the
root CA. On it you can:

- list the tokens, as `token list` does, each name opening a dialog of the token as JSON, as
  `GET /tokens/api/tokens` answers with it, and find them with the search and the filters. The search
  shows the tokens holding every word of it, in any letter case, in their name, OIDC user,
  status, scopes, cert types, domains, IP addresses, clients, certificate serials, or the token
  type and audience of their JWTs with `federate`. The Federates column shows that token type,
  followed by the built-in type it is based on, such as `gcp-wif (google)`, as the choosers of the
  page show it; it opens a dialog of the token type, the audience and the claims. The filters are:
  - **Status**: active, waiting for a setup code, expired or revoked, one or more, showing the
    tokens of any status chosen;
  - **Scope**: sign, sign-ca, tokens, certs, crl, audit, secrets or federate, one or more, showing the
    tokens
    having every scope chosen, by name or by `*`, `sign-ca` by name alone;
  - **Federates**: one or more token types, or none, the tokens without the scope `federate`;
  - **Made by**: the OIDC sign-in or another way.

  A count tells how many are shown. The search and the filters are kept in the address, as `?q=`,
  `?status=`, `?scope=`, `?federates=` and `?kind=`, several values separated by commas, so a
  reload or a link keeps them;
- renew a token, as `token renew` does, confirming first, for the validity of "Valid for", the
  one it had by default, with a setup code in place of its JWT when "One-time setup code" is
  checked in the question;
- revoke a token, or remove a revoked or expired one, or all of them, as `token purge` does,
  confirming first;
- create a token with the options of `token create`, in a dialog filled with the `tokens`
  defaults of [simple-ca.json](configuration.md), or a setup code of it with "One-time setup
  code", its validity, 15 minutes by default, and the networks it is exchanged from. The name,
  the validity, the scopes and the clients come first; the scope `sign-ca` is offered only for an
  issuing CA of path length 1. The Signing group shows with the scope
  `sign`, and the Federation group with the scope `federate`, both with `*`. In the Federation
  group, Token type picks the token type of its JWTs, or `none`, for a token that only grants the
  scope `federate`; once a type is chosen, Audience shows the audience of the type, which a value typed
  replaces, or that the type needs one, and Claims takes one `name=value` a line. The page never
  shows a JWT of a token type.

A new or renewed token, or the setup code of a new one, is shown once, in a dialog with a Copy
button, and is gone from the page when the dialog closes. A token waiting for its setup code is
marked `setup code`; it is revoked, which cancels the code, but not renewed until the code has
expired. A CA whose key is
not in its directory has no create form, because its
tokens cannot be signed there.

A signed-in token can give new tokens the scope `sign` and its own scopes, but no others: a token
with only `tokens` can create `sign` and `tokens` tokens, but not `certs` tokens. A token with the
scope `*` can give every scope, `*` and `sign-ca` included. It can renew, revoke and remove only tokens whose
scopes it has, apart from `sign`; removing all expired and revoked tokens skips the others. A token
of the scope `self-cert` is renewed only by a token of the same OIDC user, whatever the scopes of
the signed-in token, since the new JWT gets the certificates of that user. Make the first token
with `token create` on the CA host:

```sh
simple-ca token create --ca-dir /etc/simple-ca --valid 720h --scope tokens admin
simple-ca serve --ca-dir /etc/simple-ca --webui
```

Tokens are accepted only from the clients they allow (`--host` and `--network` of
`token create`); behind a trusted proxy of `serve`, the client is the address in the
`X-Forwarded-For` header. Over plain HTTP, the tokens cross the network in clear, which is usually
acceptable on a lab network; `serve` mentions it at start for an address other than a loopback
one. With `--tls-cert` and `--tls-key`, the page is served over HTTPS. Every change is logged
with the name of the token that made it.

The API of the page, below `/tokens/api/`, answers with JSON and takes the token as the bearer
token of every request: `Authorization: Bearer TOKEN`.

- `400 Bad Request` - a body that is not a JSON object of the request, a field the request does
  not use, a field it needs left out, a `valid` or `otc_valid` that is not a duration, or a token
  that cannot be created, renewed, revoked or removed as asked, such as an invalid name;
- `401 Unauthorized` - no token, or an invalid, revoked, expired or unknown one; a request without
  a token is recorded as `auth.refused` in the [audit log](audit.md), as a refused token is;
- `403 Forbidden` - a token without the scope `tokens`, a client the token does not allow, or
  creating, renewing, revoking or removing a token with a scope the signed-in token does not have;
- `404 Not Found` - a CA the token does not open;
- `413 Request Entity Too Large` - a body larger than 64 KiB;
- `429 Too Many Requests` - a client held back after refused tokens, see
  [Refused credentials](#refused-credentials).

`CA` is the name of an issuing CA, or empty for the root CA. An error is `{"error": "..."}`. The
API takes no defaults, unlike `token create` and `token renew`: a create gives `valid` and
`scopes`, and `types` for the scope `sign`, a renew gives `valid`, and a setup code gives
`otc_valid`. The token page fills in the defaults of the commands, from `tokens` of
`simple-ca.json`; `localhost` is never a default.

| Request | Body | Answer |
|---|---|---|
| `GET /tokens/api/cas` | | `title`, the root CA's CN; `user`, the name of the token, `user_ca`, its CA, and `user_token`, the token, with the fields of a token of `GET /tokens/api/tokens`; `cas`, the CAs the token opens, each with `id`, empty for the root CA, `subject`, the attributes of its subject as type and value pairs, `has_key`, `sign_ca`, true for an issuing CA of path length 1, whose tokens may have the scope `sign-ca`, and `theme`, the `light` and `dark` colours of its `theme.json` by role; `types`; `token_types`, the token types of the scope `federate`, each with `name`, `base`, the built-in type it is or is based on, empty for none, `audience`, `needs_audience`, true when a token of the type needs an audience given, `valid`, the validity of its JWTs, and `max_valid`, empty without a limit; `scopes`, the scopes the token can give; `defaults`, from `tokens` of `simple-ca.json`, with only the scopes of them the token can give, or `sign` without any, and `otc_valid`, always 15 minutes |
| `GET /tokens/api/tokens?ca=CA` | | `tokens`, each with `name`, `issued`, `expires`, the expiry of its setup code when it is `pending`, `valid`, the validity `token renew` keeps, empty for a revoked token, `revoked`, `expired`, `pending`, `scopes`, `types`, `domains`, `ips` and `clients`, as prefixes, `oidc`, the `issuer`, `subject` and `user` of the OIDC user it was made for, or null, and `federate`, the `type`, `audience`, empty for that of the type, and `claims` of its JWTs, or null |
| `POST /tokens/api/tokens` | `ca`, `name`, `valid`, `scopes`, `types`, `domains`, `ips`, `clients`, `localhost`; for the scope `federate`, `federate`, an object of `type`, `audience` and `claims`, an object of strings; for a setup code, `otc`, `otc_valid` and `otc_networks` | `201 Created`, `name` and `token`, the JWT, or `code`, the setup code |
| `POST /tokens/api/tokens/renew` | `ca`, `name`, `valid`; for a setup code, `otc`, `otc_valid` and `otc_networks` | `name` and `token`, the new JWT, or `code`, the setup code |
| `POST /tokens/api/tokens/revoke` | `ca`, `name` | `name` |
| `POST /tokens/api/tokens/purge` | `ca`, and `name` for one token | `removed`, the count |

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  'https://pki.example.com:8443/tokens/api/tokens?ca=servers'
```

## Setup code exchange

`serve` exchanges the [setup code](#one-time-setup-codes) of a token of the root CA or of any of
its issuing CAs for the token at `/api/token-setup`, with `--webui` or without it. A request is a
`POST` with a JSON body of at most 1 KiB, and needs no token:

```json
{
  "code": "K7QF-M2XA-JP4D-W5ZR"
}
```

The answer is `{"ca": "servers", "name": "builder", "token": "eyJ...", "scopes": ["sign"]}`: the
issuing CA of the token, empty for the root CA, its name, its JWT, valid for the `--valid` of
`token create` from now, and its scopes. The code of a token of the scope `sign-ca` is exchanged
in the same way, and `ca` names its issuing CA, the CA of `/NAME/api/sign-ca`. The code works once. An error is `{"error": "..."}` with
the status `400 Bad Request` for a body that is not a JSON object with the code,
`401 Unauthorized` for an unknown, used or expired code, `403 Forbidden` for a client
outside `--otc-network`, `413 Request Entity Too Large` for a body larger than 1 KiB,
`415 Unsupported Media Type` for a body that is not `application/json`, and
`429 Too Many Requests` for a client held back after refused codes.

```sh
SERVER=http://pki.example.com:8080
CODE=K7QF-M2XA-JP4D-W5ZR
answer=$(jq -n --arg code "$CODE" '{code: $code}' | curl -sS \
  -H 'Content-Type: application/json' --data @- "$SERVER/api/token-setup")
TOKEN=$(printf '%s' "$answer" | jq -er '.token // empty' 2>/dev/null) || printf '%s\n' "$answer" >&2
```

An answer without a token is printed, and leaves `TOKEN` empty.

The page `/token-setup`, "Set up a token" on the index page and the token, certificate, audit and
secret pages, does the same in a browser: it asks
for the code and shows the token once, with a Copy button and its attributes, as
`token describe` prints them, or the error. With the [OIDC sign-in](oidc.md), it also has a
"Sign in with LABEL" button, and shows the token of the sign-in once in the same way. Cancel, and
Close once the token is shown, return to the page of `serve` it was opened from, or to the index
page, as on the [signing form](#signing-form); so does Escape.

## Describe a token

`POST /api/token-describe` with a JSON body `{"token": "..."}` checks the token against the root
CA and each issuing CA of the server, and answers with the description of the token:

- `ca`: the ID of the CA that signed it, `""` for the root CA;
- `subject`: the subject of the certificate of that CA;
- `status`: `valid`, `expired`, `revoked`, `pending`, or `refused` for a token renewed, revoked or
  removed since its JWT was made;
- `token`: the token, as the token pages and `/api/links` answer with it, from the tokens of the
  CA, or, refused, from its JWT alone: its name, times, validity, flags, scopes, cert types,
  domains, IP prefixes, clients, OIDC user, federation, and the clients the setup
  code of a pending token is usable from.

A value that is no token of a CA of the server is refused with `401 Unauthorized`, and counted as
a refused token is.

```json
{"ca": "servers", "subject": "CN=Servers CA", "status": "valid",
 "token": {"name": "deploy", "issued": "2026-11-03T08:07:28Z", "expires": "2026-11-03T09:07:28Z",
  "valid": "1h", "revoked": false, "expired": false, "pending": false, "scopes": ["sign"],
  "types": ["server"], "domains": ["example.com"], "ips": null, "clients": null,
  "oidc": null, "federate": null, "setup_clients": null}}
```

The page `/token-describe`, "Describe a token" beside "Set up a token", shows the description of a
token pasted into it, as `token describe` lays it out. Cancel, or Escape, returns to the page of
`serve` it was opened from, or to the index page.

## Requests and responses

`serve` signs certificate signing requests sent to `/api/sign` for the root CA, and to
`/NAME/api/sign` for the issuing CA `NAME`. The CA's key and `tokens-db.json` must be in its
directory; otherwise the answer is `404 Not Found`. The index page shows the URL for each CA that
signs. A request is a `POST` with a `sign` token of that CA as the bearer token, and a JSON body
of at most 64 KiB:

```json
{
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...",
  "type": "server",
  "name": "web",
  "days": 90,
  "ku": [
    "digitalSignature"
  ],
  "eku": [
    "serverAuth"
  ]
}
```

The API takes no defaults, as `cert sign` takes them from its options:

- `csr` - the request in PEM;
- `type` - the certificate type, one of the types the token allows;
- `name` - the name of the certificate file, as `cert sign` takes the name of the request file:
  each run of characters other than letters, digits, hyphens and underscores becomes one `_`, so
  `web` is stored as `web_cert.pem`; the name `ca`, in any letter case, whose file is the CA
  certificate, is refused;
- `days` - the validity in days, which must not end after the CA certificate;
- `ku` and `eku` - key usages and extended key usages, each one of those of the type: a token
  adds no usages to its types; either may be left out.

The names in the request are checked by the name rules of the type, `names` in
[simple-ca.json](configuration.md):

- the subject may hold only one CN and `emailAddress`, without control characters, and the SANs
  only DNS names, email addresses and IP addresses;
- `server` rules: the CN, if any, is a hostname, a wildcard or an IP address; the token must allow
  the CN and every DNS name and IP address; at least one name or address is required, and no
  email address is allowed;
- `user` rules: the token must allow the domain of every email address; at least one email
  address is required, and no DNS name or IP address is allowed; the CN is free text.

The certificate gets the subject and the SANs of the request, and the key usages, extended key
usages, AIA and CRL Distribution Point URLs that `cert create` gives the type. It is stored in the CA directory as `NAME_cert.pem`, replacing the file of an earlier
certificate of the name, as the [directory layout](directory-layout.md) describes, recorded in
`certificates-db.json` with the JWT ID of the token. The response is JSON:

```json
{
  "serial": "542458ED...",
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "chain": "..."
}
```

`chain` holds the certificate and, for an issuing CA, the issuing CA certificate. An error is
`{"error": "..."}` with one of these statuses:

- `400 Bad Request` - a malformed body or request, a field missing, a name that gives no file
  name or is `ca` in any letter case, a key usage or extended key usage that is not one, a
  subject with a control character, or a validity that ends after the CA certificate;
- `401 Unauthorized` - the token is missing, belongs to another CA, which the error names, or is
  revoked, expired or unknown (as the old JWT of a renewed token is); a request without a token is
  recorded as `auth.refused` in the [audit log](audit.md) and counted, as a refused token is;
- `403 Forbidden` - the token has no scope `sign`, does not allow the type or a name, or is not
  accepted from the client, the request names a key usage or extended key usage the type does
  not have, or it breaks the name rules above, such as a subject attribute other than CN and
  `emailAddress`, a second CN, or a SAN other than a DNS name, an email address or an IP address;
- `413 Request Entity Too Large` - a body larger than 64 KiB;
- `415 Unsupported Media Type` - the body is not `application/json`;
- `429 Too Many Requests` - the client is held back after refused tokens, see
  [Refused credentials](#refused-credentials).

`tokens-db.json` is read on every request, so a revoked token is refused at once. Like
[ACME](acme.md), the API needs `serve` to be able to write to the CA directories and read the CA
keys. Without `--tls-cert`, tokens are sent in clear.

```sh
TOKEN=$(simple-ca token create --ca-dir /tmp/ca/servers --domain example.com deploy)
openssl req -new -newkey rsa:2048 -nodes -keyout web_key.pem -subj /CN=web.example.com \
  -addext subjectAltName=DNS:web.example.com -out web.csr
CA_URL=http://pki.example.com:8080/servers
jq -n --rawfile csr web.csr '{csr: $csr, type: "server", name: "web", days: 90}' |
  curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data @- \
  "$CA_URL/api/sign" | jq -r .certificate > web_cert.pem
```

[examples.md](examples.md) describes the API clients in `examples/` and `src/cmd/request-cert/`, in
Python, Node.js, Go and the shell. They make a key and a request, and write the key, the
certificate and its chain.

### CA certificates

An issuing CA of path length 1 signs the issuing CAs of another PKI, such as those of a VPN or an
appliance, which then sign its leaves:

```text
root CA, path length 2           ca create --path-length 2
  issuing CA NAME, path length 1 ca create --issuing-ca NAME --path-length 1
    CA of the other PKI, path length 0, signed at /NAME/api/sign-ca
      leaves of the other PKI
```

A root CA of path length 1 is
[re-created](usage.md#re-creating-a-ca-certificate) with path length 2, and
[`ca create --csr`](usage.md#signing-the-ca-of-another-authority) signs such a CA on the command
line and publishes its certificate.

`serve` signs them at `/NAME/api/sign-ca`, a `POST` with a `sign-ca` token of the issuing CA
`NAME` as the bearer token; a root CA has no such route. The token is made with
`token create --scope sign-ca`, also with `--otc`, or on the [token page](#token-page), and only
for an issuing CA of path length 1. The JSON body, of at most 64 KiB, takes `csr`, `name` and
`days`, as `/NAME/api/sign` takes them, and nothing else:

```json
{
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n...",
  "name": "vpn-ca",
  "days": 1825
}
```

The certificate is a CA certificate for the key of the request:

- the subject is the CN of the request alone, which it must have; its other attributes and its
  extensions are left out;
- basic constraints `CA:TRUE, pathlen:0` and key usage `keyCertSign, cRLSign`, both critical, and
  no extended key usage;
- the subject key identifier, the authority key identifier of the issuing CA, and the AIA and CRL
  Distribution Point URLs of the issuing CA, `URL/NAME/ca_cert.crt` and `URL/NAME/crl.crl`, with
  `ca_publish_base_url` set;
- `days` must not end after the issuing CA certificate.

It is stored and recorded as a certificate of `/NAME/api/sign` is, and the answer has the same
fields, `serial`, `certificate` and `chain`, but `chain` holds the certificate, the issuing CA
certificate and the root CA certificate, so the other PKI can check the whole path. The errors
and the counting of refused tokens are those of `/NAME/api/sign`; a token without the scope
`sign-ca` is refused with `403 Forbidden`, and so is a `sign-ca` token at `/NAME/api/sign`.

```sh
CODE=$(simple-ca token create --ca-dir /tmp/ca/partners --scope sign-ca --otc --valid 720h vpn)
TOKEN=$(jq -n --arg code "$CODE" '{code: $code}' |
  curl -s -H 'Content-Type: application/json' --data @- \
  http://pki.example.com:8080/api/token-setup | jq -r .token)
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout vpn-ca_key.pem \
  -subj "/CN=VPN CA" -out vpn-ca.csr
jq -n --rawfile csr vpn-ca.csr '{csr: $csr, name: "vpn-ca", days: 1825}' |
  curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data @- \
  http://pki.example.com:8080/partners/api/sign-ca | jq -r .chain > vpn-ca_chain.pem
```

## CRLs

`serve` makes the CRL of the root CA at `/api/crl`, and of the issuing CA `NAME` at
`/NAME/api/crl`, for a token of that CA with the scope `crl`, so that the CRLs are renewed from a
machine without access to the CA directory. A request is a `POST` of a JSON object with the token
as its bearer token:

- `days`, optional, the validity of the CRL in days; `days.crl` of `simple-ca.json` without it,
  else 30;
- `all`, optional, at `/api/crl` alone: `true` also makes the CRLs of all the issuing CAs, as
  `crl create --all` does, going on past a CA that fails.

The answer is `{"crls": [{"ca": "", "number": "12", "next_update": "2027-01-11T08:00:00Z"}]}`,
one entry for each CRL made, `ca` the name of the issuing CA, empty for the root CA. Each CRL
made is recorded as `crl.write` in the [audit log](audit.md), with the token as its actor.
An error is `{"error": "..."}` with the status:

- `400 Bad Request` - a body that is not a JSON object of `days` and `all`, negative `days`, or
  `all` at `/NAME/api/crl`;
- `401 Unauthorized` - no token, or an invalid, revoked, expired or unknown one, or one of another
  CA;
- `403 Forbidden` - a token without the scope `crl`, or a client the token does not allow;
- `404 Not Found` - an unknown issuing CA, or a CA without its key or `tokens-db.json`;
- `413 Request Entity Too Large` - a body larger than 64 KiB;
- `415 Unsupported Media Type` - a content type other than `application/json`;
- `429 Too Many Requests` - the client is held back after refused tokens;
- `500 Internal Server Error` - a CRL that could not be made, the CAs named.

[crl create](usage.md#cert-revoke-and-crl-create) with `--ca-url` makes the request:

```sh
simple-ca token create --ca-dir /tmp/ca --scope crl --valid 8760h crl-job > crl-job.token
SIMPLE_CA_TOKEN_FILE=crl-job.token simple-ca crl create --ca-url http://pki.example.com:8080 --all
```

## Federation tokens

`serve` hands a token with the scope `federate` a new JWT of its token type at
`/api/federation-token` for the root CA, and `/NAME/api/federation-token` for the issuing CA
`NAME`, for [workload identity federation](workload-identity.md). A request is a `POST` with the
token as its bearer token and an empty body, or `{}`: the token alone decides what the JWT holds,
its token type, audience and claims, fixed by `token create --federate-type`, `--audience` and
`--claim`.

The answer is `{"token": "eyJ...", "token_type": "google", "audience": "...", "subject":
"deploy", "expires": "2026-11-08T21:53:50Z"}`. The JWT is valid for the `valid` of its type, one
hour by default, and never after the token expires. It is not stored: revoking the token stops
new JWTs, and those issued stay valid until they expire. simple-ca refuses such a JWT as a token.
Each JWT issued is recorded as `token.issue` in the [audit log](audit.md).

An error is `{"error": "..."}` with the status:

- `400 Bad Request` - a body other than empty or `{}`, a token type no longer in
  `simple-ca.json`, or a CA without an issuer;
- `401 Unauthorized` - no token, or an invalid, revoked, expired or unknown one, or one of another
  CA;
- `403 Forbidden` - a token without the scope `federate`, a token without a token type, or a
  client the token does not allow;
- `404 Not Found` - a CA without its key or `tokens-db.json`;
- `413 Request Entity Too Large` - a body larger than 1 KiB;
- `429 Too Many Requests` - the client is held back after refused tokens.

```sh
CA_URL=https://pki.example.com:8443/servers
TOKEN=$(cat deploy.token)
curl -sS -X POST -H "Authorization: Bearer $TOKEN" "$CA_URL/api/federation-token" | jq -r .token
```

## Refused credentials

`serve` counts the tokens, setup codes and OIDC ID tokens it refuses with
`401 Unauthorized` for each client, an IPv6 client by its /64 prefix, and the requests that
should carry one and carry none. This applies to the signing API, the signing forms,
`/api/token-setup`, `/token-setup`, `/api/get-secret`, `/get-secret`, `/api/token-describe`,
`/api/oidc-token`, `/api/self-cert`, `/api/crl`, `/api/federation-token` and the API of the
token, certificate, audit and secret pages.
The first 5 refusals in a row are free; from the 6th:

- the client is held back for 1 second, a time that doubles with each further refusal, up to
  15 minutes;
- while held back, every such request of the client is answered with `429 Too Many Requests` and
  a `Retry-After` header, the seconds left, without checking the credential, even a valid one;
- once the free refusals are used, the client has one request checked at a time: a request sent
  while another is being checked is answered with `429 Too Many Requests`.

The routes that take a JSON body check the content type, then the token, and read the body for an
accepted token alone: a request with a refused token is answered with `401 Unauthorized` and
counted whatever its body is, a client held back with `429 Too Many Requests`, and a malformed or
oversized body with `400 Bad Request` or `413 Request Entity Too Large` only for a token that is
accepted; such a request is not counted.

A request that succeeds forgets the refusals of its client, and so do 60 minutes without a
refusal. A request whose credential is valid but refused with another status, such as
`403 Forbidden` for a scope, a client or a name the token does not allow, neither counts nor
forgets; neither does a token that `/api/token-describe` describes as expired, revoked, renewed or
removed. The count is kept in memory and starts again with `serve`. Behind a reverse proxy, name
it with `--trusted-proxy`, or every client counts as the proxy. A browser request from another
origin is [refused](serve.md) before its credential is looked at, so no other website can make
refusals count for its visitors.

## Signing form

`/sign` for the root CA, and `/NAME/sign` for the issuing CA `NAME`, are pages with a form for the
[signing API](#requests-and-responses); the index page links to them for each CA with tokens and
its key. For
a CA without its key or without `tokens-db.json`, the page says so instead of showing the form,
and a form sent to it gets `403 Forbidden`. A `NAME` that is not an issuing CA gets
`404 Not Found`.

Paste the CSR in PEM, choose the certificate type (by default the token's first type, or `server`
for the type `*`), and enter the token, or a [setup code](#one-time-setup-codes), in the password
field. The checks are the same as the API's. A setup code signs this one certificate, with the
limits of its token, from a client of its `--otc-network`; the token is revoked once the
certificate is issued, so the code works no more, while a refused request leaves the code as it
was. The signed certificate downloads as a PEM file named by the
[file name rules](directory-layout.md): `web_cert.pem` for the CN `web.example.com`, or the serial
number for a request without a name. If the request is
refused, the form shows the error again, keeping the CSR and the type and clearing the token.
Cancel returns to the page of `serve` the form was opened from, also after a refused request or
an OIDC sign-in, or to the index page when it was opened otherwise.

With the [OIDC sign-in](oidc.md), the form has a "Sign in with LABEL" button. The CSR and the
type are kept while the browser is at the provider, and the token of the sign-in fills the token
field once it is back; it signs at the CA of its profile alone.
