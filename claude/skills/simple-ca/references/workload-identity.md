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

- Federation settings are per CA, in `federation-config.json` of the CA directory (root or
  issuing CA), never in `simple-ca.json`; MIGRATIONS.md of the repository moves those of a version
  before 1.36.
- The CA needs an issuer: `issuer` of its `federation-config.json`, an `https` URL (no query or
  fragment; it may be made up) used as it is, else an `https` `ca_publish_base_url` of
  `simple-ca.json`, plus `/NAME` for the issuing CA `NAME`. Without one, no JWT is issued.
- Token types: `google` (audience given with `--audience`, 1h, at most 24h) and `azure`
  (audience `api://AzureADTokenExchange`, 1h), or `types` of `federation-config.json` of the CA
  built on them, such as `gcp-wif`.
- The JWT claims are `jti`, `iss`, `sub` (from the type's subject template and the token name),
  `aud`, `iat`, `exp` and the claims of the type and of `--claim`. It is signed RS256 or ES256 by
  the CA key, with `kid` the RFC 7638 thumbprint.
- `serve` publishes `/.well-known/openid-configuration` and `/jwks.json` (and the same under
  `/NAME/`) for a CA with an `https` issuer; a verifier that fetches keys needs them over public
  HTTPS.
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

`simple-ca-wif` does the Google side through the Google REST APIs. It needs an access token:
`--access-token` or `GOOGLE_OAUTH_ACCESS_TOKEN`, else Application Default Credentials
(`gcloud auth application-default login`). In the project, the account needs
`roles/iam.workloadIdentityPoolAdmin` for `google setup`, and for `google machine`
`roles/iam.serviceAccountAdmin` with `--service-account` and
`roles/resourcemanager.projectIamAdmin` with `--role`. It makes no token, writes no audit record
and needs no CA key.

```sh
simple-ca-wif google setup --ca-dir "$CA_DIR" --project "$PROJECT_ID" --pool "$POOL_ID"
simple-ca-wif google machine --project "$PROJECT_ID" --pool "$POOL_ID" --ca-url "$CA_URL" \
  --service-account "$NAME" --role "$ROLE" "$NAME"
(umask 077; simple-ca token create --ca-dir "$CA_DIR" --scope federate --federate-type gcp-wif \
  --valid 2160h --network "$NETWORK" "$NAME" > "$NAME.token")
```

- `google setup` runs on the CA host. It reads the issuer (`federation-config.json`, else the
  publish URL; it never sets it) and the CA keys,
  creates or updates the pool and the provider (`--provider`, default `simple-ca`;
  `--attribute-mapping`, default `google.subject=assertion.sub`), and writes the token type
  (`--type`, default `gcp-wif`) into `federation-config.json` of the CA, its one write in the CA
  directory. Each step prints created, updated or unchanged, so it can be run again; run it again
  after the CA key or the issuer changes.
- `google machine` runs anywhere and reads no CA directory: `--project`, `--pool` and `--ca-url`
  (the URL the machine reaches) are required. It creates the service account with
  `--service-account` (`--display-name` names it) and grants each `--role` (repeatable) to the
  principal of the subject `NAME`, writes `request-token.env` (`--output-dir`, the working
  directory by default; an existing file only with `--force`), and prints the `token create`
  line to run on the CA host. The token (or a setup code with `--otc`) is made there.
- Microsoft Entra ID has no `simple-ca-wif` command: its federated credential is set up by hand
  with the `az` CLI, from an issuing CA with an RSA key (the docs name it `entra-wif`); see
  `docs/workload-identity/entra.md` of the simple-ca docs.
- These change a cloud project: confirm the project, pool, service account and roles with the
  user before running them.

## On the machine: request-token

`request-token SUBCOMMAND [options]` prints only the token on standard output.

| Subcommand | Prints |
|---|---|
| `api CODE` | the api token of a setup code (written to `SIMPLE_CA_TOKEN_FILE`, mode 0600, when set; an existing file only with `--force`) |
| `jwt` | the JWT of the `federate` token (`--output FILE`, `--google-executable`) |
| `google-wif` | Google's federated access token |
| `google-access-token` | the access token of a Google service account |
| `entra-id` | the access token of an Entra ID application |
| `google-cred-config` | writes `cred.json` (`--output-file`) for Google's client libraries and gcloud; `--credential-source executable` (default) or `file` with `--jwt-file`; an existing file only with `--force` |

Settings come from `--config FILE` or `request-token.env` in the working directory, lines
`NAME=VALUE` without quotes (`#` comments; systemd `EnvironmentFile=` reads the same file),
overridden by environment variables of the same names, overridden by options: `SIMPLE_CA_URL` /
`--ca-url` (server URL, plus `/NAME` for an issuing CA), `SIMPLE_CA_TOKEN_FILE` / `--token-file`
(or `SIMPLE_CA_TOKEN`, never an option), and for Google `SIMPLE_CA_PROVIDER`,
`SIMPLE_CA_SERVICE_ACCOUNT`, `SIMPLE_CA_GOOGLE_SCOPE`, and for Entra ID `SIMPLE_CA_TENANT_ID`,
`SIMPLE_CA_CLIENT_ID`, `SIMPLE_CA_SCOPE`, each with the option of the same name. An unknown name
is refused.

```sh
CONFIG=/etc/request-token/request-token.env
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
