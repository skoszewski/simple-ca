# From another machine: simple-ca serve

`serve` runs on the CA host and answers for the root CA at its URL and for the issuing CA `NAME`
at `URL/NAME`. The client needs that URL and a credential made on the CA host (see
[local.md](local.md#tokens)): a token with the right scope, or a one-time setup code of one.

## Contents

- Trusting the server's TLS
- Public files of a CA
- Exchanging a setup code
- A certificate with request-cert
- A certificate for your own CSR: the signing API
- CRLs made by serve
- A certificate by ACME
- Describing a token remotely
- The token and certificate pages' APIs
- One-time secrets and the secret page
- The audit page API
- OIDC sign-in
- The options of serve
- Errors and refused credentials

## Trusting the server's TLS

When `serve` uses a certificate of its own CA, the client must trust the root CA. Fetch
`URL/ca_bundle.pem` (or `/ca_cert.pem`), compare the root fingerprint with the one the operator
reads from `simple-ca ca show` on the CA host, then either install it with `simple-ca-trust`
(see [inspect.md](inspect.md#trusting-the-ca-on-a-machine)) or point the one client at it:

| Client | Variable |
|---|---|
| Python (OpenSSL) | `SSL_CERT_FILE=ca_bundle.pem` |
| Node.js | `NODE_EXTRA_CA_CERTS=ca_bundle.pem` |
| Go on Linux and other Unix | `SSL_CERT_FILE=ca_bundle.pem` |
| curl | `CURL_CA_BUNDLE=ca_bundle.pem` |

`SSL_CERT_FILE` replaces the system store for that run. Do not disable certificate checking
(`curl -k`) to get past this: the token would go to whoever answers. Over plain HTTP the token
crosses the network in clear; accept that only on a lab network the user named.

## Public files of a CA

No token is needed for these. Root CA at `/`, issuing CA at `/NAME/`:

| Path | Content |
|---|---|
| `/ca_cert.pem`, `/ca_cert.crt` | the CA certificate, PEM and DER |
| `/crl.pem`, `/crl.crl` | the CRL, PEM and DER |
| `/ca_bundle.pem`, `/ca_bundle.p7b` | the root and every issuing CA |
| `/trust.mobileconfig` | the certificates of `ca_bundle.pem` as an Apple configuration profile, for iPhones, iPads and Macs |
| `/acme/directory`, `/NAME/acme/directory` | the ACME directory, when ACME is on |
| `/help/` | the help of the signing API |
| `/token-setup`, `/token-describe`, `/get-secret`, `/self-cert` | pages: exchange a setup code, describe a pasted token, get a one-time secret, get my certificate |
| `/api/links` | the links of the index page, JSON |

## Exchanging a setup code

```sh
export SIMPLE_CA_URL=https://pki.example.com:8443
TOKEN_FILE=deploy.token
SIMPLE_CA_TOKEN_FILE="$TOKEN_FILE" token-setup "$CODE"
```

`token-setup CODE` takes `--url` or `SIMPLE_CA_URL`, scheme and host with an optional port only,
the same for a code of an issuing CA; a URL with a path, such as a CA URL, is an error. With
`--token-file FILE` or `SIMPLE_CA_TOKEN_FILE` it writes the token to the file, mode 0600, instead
of printing it; an existing file only with `--force`, checked before the code is used. A code
works once. The raw API is `POST /api/token-setup` with `{"code": "..."}`, answering `{"ca", "name", "token", "scopes"}`.

## A certificate with request-cert

```text
SIMPLE_CA_TOKEN_FILE=FILE request-cert [--if-needed] [--force] CA_URL CN [DNS_NAME ...]
[SIMPLE_CA_TOKEN_FILE=FILE] request-cert [--if-needed] [--force] --setup-code CODE CA_URL CN [DNS_NAME ...]
request-cert --token-file FILE [--type TYPE] [--days DAYS] [--key-type TYPE] [--name NAME] [--out-dir DIR] CA_URL CN [DNS_NAME ...]
```

- `CA_URL` is the CA URL; the program adds `/api/sign`. Any other path is an error.
- The token comes from `SIMPLE_CA_TOKEN`, `SIMPLE_CA_TOKEN_FILE` or `--token-file`, never the
  command line. With `--setup-code`, it exchanges the code first and, with a token file named,
  saves the token there (mode 0600) for later requests; an existing token file only with
  `--force`.
- `--type` / `SIMPLE_CA_TYPE` default `server`; `--days` / `SIMPLE_CA_DAYS` default 365.
- `CN` and every `DNS_NAME` must be within the token's domains.
- It makes a CSR locally and writes `CN_cert.pem` and `CN_chain.pem` (certificate plus issuing CA)
  in the working directory or `--out-dir`. `*.example.com` gives `wildcard.example.com_...`.
- An existing `CN_key.pem` is used for the request and left as it is. When there is none, or with
  `--force`, it makes a new key and writes it (mode 0600, only after the certificate is signed).
- Every run requests a certificate; with `--if-needed`, only one that is needed, as
  [renewal.md](renewal.md#with-request-cert-and-a-sign-token) describes.
- A new key is of the type of the key of the CA that signs the certificate, or of `--key-type
  rsa|ec|mldsa65`; an existing key of another type than `--key-type` is an error without `--force`.
- `request-cert` also has `--version` and `--oidc`, `--oidc-device`, `--oidc-provider ID`,
  `--no-browser` (a user
  certificate after an OIDC sign-in, see below). The Python, Node.js and shell scripts in
  `examples/` only show one request to the signing API, for code of your own, with
  `--ca-url` or `SIMPLE_CA_URL` and `--token` or `SIMPLE_CA_TOKEN`; they do not renew.

```sh
export SIMPLE_CA_TOKEN_FILE=web.token
CA_URL=https://pki.example.com:8443/servers
request-cert --setup-code "$CODE" "$CA_URL" web.example.com
request-cert "$CA_URL" www.example.com
```

## A certificate for your own CSR: the signing API

`POST CA_URL/api/sign` with `Authorization: Bearer TOKEN`, `Content-Type: application/json` and a
body of at most 64 KiB. The API takes no defaults: give `csr` (PEM), `type`, `name` and `days`;
`ku` and `eku` are optional and must be usages the type has.

```sh
CA_URL=https://pki.example.com:8443/servers
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout web_key.pem \
  -subj /CN=web.example.com -addext subjectAltName=DNS:web.example.com -out web.csr
jq -n --rawfile csr web.csr '{csr: $csr, type: "server", name: "web", days: 90}' |
  curl -sS -H "Authorization: Bearer $(cat web.token)" -H 'Content-Type: application/json' \
  --data @- "$CA_URL/api/sign" > answer.json
jq -r .certificate answer.json > web_cert.pem
jq -r .chain answer.json > web_chain.pem
```

The answer is `{"serial", "certificate", "chain"}`; `chain` is the certificate and, from an issuing
CA, the issuing CA certificate. Server rules: the token must allow the CN and every DNS name and IP;
no email. User rules: at least one email, each within the token's domains; no DNS name or IP. The
CA keeps a copy as `name_cert.pem`.

`POST CA_URL/api/sign-ca` with a `sign-ca` token signs a CA certificate (path length 0) for
another PKI; the body is `csr`, `name`, `days` only, and the request needs a CN.

## CRLs made by serve

`POST CA_URL/api/crl` with a `crl` token of that CA makes its CRL; the body is `{}`, `days`
(default `days.crl` of `simple-ca.json`, else 30) and, at the root CA URL alone, `"all": true` for
every CA. The answer is `{"crls": [{"ca", "number", "next_update"}]}`, `ca` empty for the root
CA. `simple-ca crl create --ca-url CA_URL [--all]` makes the call with the token of
`SIMPLE_CA_TOKEN` or `--token-file`.

## A certificate by ACME

When the operator set `acme.domains`, any ACME client gets server certificates for names in those
domains at `CA_URL/acme/directory`, with the `http-01` or `dns-01` challenge (wildcards: `dns-01`
only). The server must be HTTPS with a certificate the client trusts. With lego:

```sh
export LEGO_CA_CERTIFICATES=/etc/ssl/simple-ca-root.pem
lego run --accept-tos --email admin@example.com \
  --server https://pki.example.com:8443/servers/acme/directory \
  --domains web.example.com --http
```

A request signed with an algorithm other than RS256, ES256, ES384, ES512 or EdDSA gets
`badSignatureAlgorithm`.

## Describing a token remotely

```sh
simple-ca token describe --ca-url https://pki.example.com deploy.token
simple-ca token describe --ca-url https://pki.example.com/servers --local deploy.token
simple-ca token describe --ca-url https://pki.example.com --json --stdin < deploy.token
```

An argument with a `.` or `/` is a file. `--ca-url` sends the token to `POST /api/token-describe`,
which answers the CA, its subject, the `status` (`valid`, `expired`, `revoked`, `pending`,
`refused`) and the token's entry. `--local` sends nothing: it checks the signature against
`URL/jwks.json` (published only when the CA has an `https` issuer, of its
`federation-config.json` or `ca_publish_base_url`, and never for a CA with an ML-DSA key, whose
tokens `--local` cannot check) and describes the JWT alone.
Without any CA option, the JWT is described with a note that the signature is not checked.

## The token and certificate pages' APIs

With `serve --webui`, two JSON APIs take the token as `Authorization: Bearer TOKEN`; `CA` is an
issuing CA name, empty for the root CA, and the APIs take no defaults.

- Token page, scope `tokens`, below `/tokens/api/`: `GET cas`, `GET tokens?ca=CA`,
  `POST tokens` (`ca`, `name`, `valid`, `scopes`, `types`, `domains`, `ips`, `clients`,
  `localhost`, `federate` (an object of `type`, `audience`, `claims`), and `otc`, `otc_valid`,
  `otc_networks` for a setup code), `POST tokens/renew` (which takes `otc`, `otc_valid` and
  `otc_networks` too), `POST tokens/revoke`, `POST tokens/purge`. A token can give only `sign`
  and its own scopes.
- Certificate page, scope `certs`, below `/certificates/api/`: `GET cas`, `GET certs?ca=CA`,
  `GET certs/show?ca=CA&serial=SERIAL`, `POST certs` (`ca`, `type`, `subject`, `sans`, `days`,
  `ku`, `eku`, `key_type` as `rsa`, `ec` or `mldsa65`), `POST certs/sign` (`ca`, `type`, `name`,
  `csr`, `days`, `ku`, `eku`), `POST certs/pfx` (`ca`, `serial`; answers `file`, a new random
  `password` and the `pfx` in base64), `POST certs/revoke` (`ca`, `serial`, `reason`), `POST crl`
  (`ca`, `days`).

## One-time secrets and the secret page

A secret made with `simple-ca secret create` (see [local.md](local.md#one-time-secrets)) is
fetched once with its code:

```sh
curl -sS -H 'Content-Type: application/json' --data '{"code": "CODE"}' "$URL/api/get-secret"
```

The page `/get-secret` does the same in a browser. With `serve --webui`, a token with the scope
`secrets` manages secrets through the JSON API below `/secrets/api/`: `GET cas`,
`GET secrets?ca=CA`, `POST secrets`, `POST secrets/revoke`.

## The audit page API

With `serve --webui`, a token with the scope `audit` opens the page `/audit/`, and
`GET /audit/api/entries?limit=N` answers `{"entries": [...], "total": N}`, the newest records, 1000
without `limit`.

## OIDC sign-in

When the operator configured OIDC sign-in, a person signs in with a provider (Keycloak, Entra ID
or another) and gets a token of the profile that `oidc-users.json` of the CA gives them, with
a user certificate when the profile allows it:

- `GET /api/sso` answers the list of the SSO providers the pages sign in with, `GET /api/oidc` the
  default one; `404` when the sign-in is off.
- `POST /api/oidc-token` with `{"id_token": "...", "provider": "ID"}` (the provider is optional and
  is the default one without it) answers the token; for a profile that gives a
  certificate it also names `certificate_ca`, the CA that signs it (empty for the root CA).
- `POST /api/self-cert`, with a token of the scope `self-cert` as bearer and a body of `csr`, or
  `generate` with an optional `key_type` (`rsa`, `ec` or `mldsa65`; else the type of the signing
  CA's key), makes the user's certificate; `type` chooses a type of the profile, and without it a
  profile of several types answers `409` with the `types`. Only the OIDC sign-in grants `self-cert`; `token
  create` and the token page refuse it. The page `/self-cert` ("Get my certificate") does it in a
  browser.
- `request-cert --oidc` (or `--oidc-device`) signs in and writes the user certificate;
  `--no-browser` prints the sign-in URL without opening a browser.

## The options of serve

`simple-ca serve` options besides `--webui` (the token, certificate, audit and secret pages):

| Option | Meaning |
|---|---|
| `--address` | the address to listen on, `127.0.0.1` by default; `0.0.0.0` for all interfaces, so remote clients need that or a proxy |
| `--port` | the port, 8080 by default |
| `--tls-cert`, `--tls-key` | the certificate and key of HTTPS, else `SIMPLE_CA_TLS_CERT` and `SIMPLE_CA_TLS_KEY`; given together; an encrypted key has its own password, `--tls-key-password-file`, else `SIMPLE_CA_TLS_KEY_PASSWORD_FILE` or `SIMPLE_CA_TLS_KEY_PASSWORD`, never that of the CA keys |
| `--site DIR\|URL` | the guides, and the release archives and the apt and dnf repositories when the site has them: a directory of `tools/site --serve` served at `/docs/`, `/downloads/`, `/apt/` and `/dnf/`, or the address of the site on another web server, linked below the pages (also `serve.site` of `simple-ca.json`) |
| `--request-log` | logs every request (also `serve.request_log` of `simple-ca.json`) |
| `--trusted-proxy ADDRESS` | a reverse proxy whose forwarding headers are believed; repeatable |

## Errors and refused credentials

Errors are `{"error": "..."}`:

- `400` malformed body or missing field;
- `401` no token, or an invalid, revoked, expired, unknown or other-CA token;
- `403` missing scope, a name or type the token does not allow, or a client outside `--host`/`--network`;
- `404` the CA has no key or tokens there;
- `413` body too large; `415` not `application/json`;
- `429` held back.

Refusals with 401 are counted per client: the first 5 are free, then the client is held back for
1 second, doubling to 15 minutes, and every request gets `429` with `Retry-After`, even with a
valid token. A success or an hour without refusals resets it. So on a 401: stop, run
`token describe` on the token, and fix the token, the CA URL or the scope before retrying.
