# Workload identity federation

simple-ca issues JWTs that Google Cloud Workload Identity Federation or Microsoft Entra workload
identity federation exchange for their own access tokens, so a workload reaches the cloud
without a stored cloud secret. Such a JWT is not a simple-ca token: it is not stored, and
simple-ca refuses it as a credential.

## Contents

- How the parts fit
- On the CA host: the federate token, token issue, token jwks
- Google setup with simple-ca-wif
- On the machine: request-token
- Revocation

## How the parts fit

- The CA needs an issuer: `federation.issuer` of `simple-ca.json` of the root CA (an `https`
  URL of scheme and host only), else `ca_publish_base_url`. The issuer of the issuing CA `NAME`
  is that URL plus `/NAME`. Without one, no JWT is issued.
- Token types: `google` (audience given with `--audience`, 1h, at most 24h) and `azure`
  (audience `api://AzureADTokenExchange`, 1h), or types of `federation.types` in
  `simple-ca.json` built on them, such as `gcp-wif`.
- The JWT claims are `jti`, `iss`, `sub` (from the type's subject template and the token name),
  `aud`, `iat`, `exp` and the claims of the type and of `--claim`. It is signed RS256 or ES256 by
  the CA key, with `kid` the RFC 7638 thumbprint.
- `serve` publishes `/.well-known/openid-configuration` and `/jwks.json` (and the same under
  `/NAME/`) for a CA with an issuer; a verifier that fetches keys needs them over public HTTPS.
- A CA with an ML-DSA key cannot federate: `token create --federate-type`, `token issue`,
  `/api/federation-token`, `token jwks` and `simple-ca-wif google setup` refuse it, and `serve`
  answers its discovery document and JWKS with `404`. Use a CA with an RSA or EC key.

## On the CA host

```sh
CA_DIR=/etc/simple-ca/servers
(umask 077; simple-ca token create --ca-dir "$CA_DIR" --scope federate --federate-type gcp-wif \
  --valid 2160h --network 10.20.0.0/16 build-01 > build-01.token)
```

- `--federate-type` picks the type; `--audience` and `--claim NAME=VALUE` override the type's.
  These options need the scope `federate`. A `federate` token without a type gets no JWTs.
- `--otc` gives a setup code instead, for the machine to exchange with `request-token api CODE`.
- `simple-ca token issue --ca-dir DIR --token-type TYPE [--audience A] [--claim N=V ...]
  [--valid D] NAME` prints one JWT by hand; it cannot be revoked, so keep `--valid` short.
- `simple-ca token jwks --ca-dir DIR` prints the key set, to give a verifier the keys directly or
  to publish as a static file.

## Google setup with simple-ca-wif

`simple-ca-wif` runs on the CA host and does the Google side through the Google REST APIs. It
needs an access token: `--access-token` or `GOOGLE_OAUTH_ACCESS_TOKEN`, else Application Default
Credentials (`gcloud auth application-default login`). In the project, the account needs
`roles/iam.workloadIdentityPoolAdmin` for `google setup`, and for `google machine`
`roles/iam.serviceAccountAdmin` with `--service-account` and
`roles/resourcemanager.projectIamAdmin` with `--role`.

```sh
simple-ca-wif google setup --ca-dir "$CA_DIR" --project "$PROJECT_ID" --pool "$POOL_ID" \
  --issuer "$ISSUER"
simple-ca-wif google machine --ca-dir "$CA_DIR" --project "$PROJECT_ID" \
  --service-account "$NAME" --role "$ROLE" --network "$NETWORK" "$NAME"
```

- `google setup` uses the issuer `federation.issuer` of `simple-ca.json`, else the publish URL;
  `--issuer` writes `federation.issuer` first, and without it the file is not changed. It creates
  or updates the pool and the provider (`--provider`, default `simple-ca`) with the CA keys, and
  adds the token type (`--type`, default `gcp-wif`; `--attribute-mapping`, default
  `google.subject=assertion.sub`). Each step prints created, updated or unchanged, so it can be
  run again; run it again after the CA key changes.
- `google machine` makes the `federate` token `NAME.token` (mode 0600; `--otc`, `--otc-valid` and
  `--otc-network` for a setup code instead), creates the service account with `--service-account`
  and grants each `--role` (repeatable), and writes `federation.json` for the machine (`--ca-url`
  for the URL the machine reaches, `--output-dir` for where, the working directory by default).
  `--valid` defaults to 2160h, `--display-name` names the account, and `--host` and `--network`
  limit the clients as for `token create`. It refuses existing files without `--force` and an
  existing token name.
- Microsoft Entra ID has no `simple-ca-wif` command: its federated credential is set up by hand
  with the `az` CLI, from an issuing CA with an RSA key (the docs name it `entra-wif`); see
  `src/docs/workload-identity/entra.md` of the simple-ca docs.
- These change a cloud project: confirm the project, pool, service account and roles with the
  user before running them.

## On the machine: request-token

`request-token SUBCOMMAND [options]` prints only the token on standard output.

| Subcommand | Prints |
|---|---|
| `api CODE` | the api token of a setup code (written to `token_file`, mode 0600, when set; an existing file only with `--force`) |
| `jwt` | the JWT of the `federate` token (`--output FILE`, `--google-executable`) |
| `google-wif` | Google's federated access token |
| `google-access-token` | the access token of a Google service account |
| `entra-id` | the access token of an Entra ID application |
| `google-cred-config` | writes `cred.json` (`--output-file`) for Google's client libraries and gcloud; `--credential-source executable` (default) or `file` with `--jwt-file`; an existing file only with `--force` |

Settings come from `--config FILE` or `federation.json` in the working directory, overridden by
environment variables, overridden by options: `ca_url` / `SIMPLE_CA_URL` / `--ca-url` (server URL,
plus `/NAME` for an issuing CA), `token_file` / `SIMPLE_CA_TOKEN_FILE` / `--token-file` (or
`token` / `SIMPLE_CA_TOKEN`, never an option), and for Google `provider` /
`SIMPLE_CA_PROVIDER`, `service_account` / `SIMPLE_CA_SERVICE_ACCOUNT`, `google_scope` /
`SIMPLE_CA_GOOGLE_SCOPE`, and for Entra ID `tenant_id` / `SIMPLE_CA_TENANT_ID`, `client_id` /
`SIMPLE_CA_CLIENT_ID`, `scope` / `SIMPLE_CA_SCOPE`.

```sh
CONFIG=/etc/request-token/federation.json
request-token jwt --config "$CONFIG" > deploy.jwt
ACCESS_TOKEN=$(request-token google-access-token --config "$CONFIG")
ACCESS_TOKEN=$(request-token entra-id --config "$CONFIG" --tenant-id "$TENANT_ID" --client-id "$CLIENT_ID")
request-token google-cred-config --config "$CONFIG"
```

The raw request is `POST CA_URL/api/federation-token` with the token as bearer and an empty body;
the answer is `{"token", "token_type", "audience", "subject", "expires"}`.

## Revocation

Revoking the `federate` token stops new JWTs at once. JWTs already issued stay valid until they
expire, because the cloud checks them with the key alone. Keep the type's validity short.
