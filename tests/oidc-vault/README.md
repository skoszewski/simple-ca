# OIDC sign-in against HashiCorp Vault

This suite tests the OIDC sign-in of `simple-ca serve` end to end, with the identity OIDC provider
of HashiCorp Vault Community Edition as the OpenID provider. It covers the `oidc` section and
`sso_providers` of `simple-ca.json`, `oidc-users.json`, `POST /api/oidc-token`,
`POST /api/self-cert` and `request-cert --oidc`.

No browser is used. The suite signs a Vault userpass user in as the Vault UI and `oidc.js` would:

1. it logs the user in with `POST /v1/auth/userpass/login/USER` and takes the Vault token;
2. it calls the authorize API of the provider, the `/v1/` path of the `authorization_endpoint`
   that serve gives (`/ui/vault/identity/oidc/provider/NAME/authorize`), with that token in
   `X-Vault-Token`, PKCE S256, a state and a nonce; Vault answers with the code and the state;
3. it redeems the code at the token endpoint as a public client, without a secret, checks the
   nonce of the ID token, and posts the ID token to `/api/oidc-token` of serve.

For `request-cert --oidc --no-browser`, the suite reads the sign-in URL that request-cert prints,
calls the authorize API with it, and sends the code and the state to the loopback port of
request-cert.

## Requirements

- Python 3.11 or later; the suite uses the standard library alone.
- `openssl`, which checks the certificates simple-ca issues.
- For `local`: `vault` on the PATH, or given with `--vault`, and the programs of
  `./build.py build` in `bin/`.
- For `lxd`: `lxc` with a container that has the user `tester`, Python 3, `cpio`, and access to
  releases.hashicorp.com; the programs of `./build.py build linux/ARCH` in `bin/`, ARCH the
  architecture of the container.
- For `docker`: `docker compose` and an engine, local or remote, that can pull
  `hashicorp/vault:2.2.2` and `python:3-slim`; the programs of `./build.py quick` in `.build/`.

## Running

From the root of the repository:

```sh
./build.py build
python3 -B tests/oidc-vault/run.py local
```

```sh
./build.py build linux/amd64
python3 -B tests/oidc-vault/run.py lxd --container simple-ca-test
```

```sh
./build.py quick
python3 -B tests/oidc-vault/run.py docker
```

The modes:

- `local` starts `vault server -dev` and two `simple-ca serve` on 127.0.0.1, on free ports, in a
  temporary work directory, and removes it at the end; `--keep` keeps it, with the logs of Vault
  and serve. `--bin DIR` names the directory of `simple-ca` and `request-cert`.
- `lxd` installs Vault 2.2.2 as `/usr/local/bin/vault` in the container, as root, when that file
  is missing or of another version, from releases.hashicorp.com, the zip checked against the
  `SHA256SUMS` of the release; it then copies the suite and the two programs to
  `/home/tester/oidc-vault` as a cpio archive, runs the `local` mode there as `tester`, and
  removes the directory. `--container` takes `NAME` or `REMOTE:NAME`, `simple-ca-test` by
  default. Vault stays installed for the next run.
- `docker` runs `compose.yaml` under a project name of its own: `vault` (the
  `hashicorp/vault:2.2.2` image in dev mode), `simple-ca` (serve of the two CA trees) and `tests`
  (the checks), the last two of an image that `Dockerfile` packs with the programs of
  `.build/linux-ARCH/`, ARCH the architecture of the engine. The CA trees are on a volume the two share. Afterwards `docker compose down --volumes --rmi all`
  removes the containers, the volume, the network and both images; the build cache of the
  engine is left as it is.

Vault runs in memory with a random root token, so every run starts from nothing.

## What the suite sets up

In Vault, through its API with the root token:

- the userpass auth method and the users `alice`, `bob`, `carol`, `dave`, `erin`, `frank` and
  `mallory`, each with an entity of the metadata `email`, `name` and, for carol, `role`, and an
  entity alias of userpass;
- the groups `web-team` (bob) and `staff` (erin), and the assignment `simple-ca-users` of every
  user but mallory;
- the scopes `user` (`username`, the userpass name, `email`, `name`) and `groups` (`groups`, the
  group names, `roles`, the metadata `role`);
- the key `simple-ca` (RS256) and a key `alg-ALG` for each algorithm RS256, RS384, RS512, ES256,
  ES384, ES512 and EdDSA;
- the public clients `web`, `cli` (`request-cert`, the redirect `http://127.0.0.1` of any port),
  `other`, `alt-web` and `alg-ALG`, and the providers `simple-ca` (web, cli and other), `alt` and
  `alg-ALG`, each with the issuer of the Vault address;
- CORS for the origins of the two serve, which the token exchange of `oidc.js` in a browser
  needs.

In simple-ca, with `simple-ca ca create`:

- `single`: a root CA with the issuing CAs `servers` and `people`, and the `oidc` section for the
  provider `simple-ca`. Its `oidc-users.json` gives alice (by user) and carol (by role) the
  profile `ca-admin`, bob (by the group `web-team`) `web-signer` of `servers`, and erin (by the
  group `staff`) the user certificate profile `staff` of `people`; dave has no profile.
- `sso`: a root CA with `sso_providers` of `alt` and the seven `alg-ALG` providers, and one
  profile for every assigned user.

## Checks

| Area | Checks |
|---|---|
| discovery | `/api/oidc` names the Vault endpoints and both clients, and no device endpoint; `/api/sso` lists every provider |
| sign-in and token use | alice gets the token of `ca-admin`; it opens `/api/links` and gets a server certificate with `request-cert --token-file`; `audit.log` has `token.oidc` with `action=made` |
| user mapping | bob by group, carol by role; dave is refused with 403; a second sign-in of alice gets 409, then `replace` and `reuse` |
| refusals | 401 for a replayed ID token, one of a client simple-ca does not know, one of another Vault provider, one with a changed signature, and one of the pages without a nonce; Vault refuses mallory; `auth.refused` records |
| user certificates | `/api/self-cert` with `generate` for erin; `request-cert --oidc` with the loopback redirect; `request-cert --oidc-device` refused, as Vault has no device authorization endpoint |
| `sso_providers` | sign-in with `alt`; an ID token of `alt` sent as another provider is refused; the token of alice of `alt` is not given to alice of another provider |
| algorithms | RS256, ES256, ES384, ES512 and EdDSA accepted; RS384 and RS512 refused with 401 |
| CORS | Vault allows the preflight of its token endpoint to the origin of serve, not to another |

The checks run in this order, so that never more than four refused ID tokens come in a row and
serve does not hold the client back.

## Report

Each check prints `PASS NAME` or `FAIL NAME: REASON` as it runs, and the suite ends with the list
of all checks, the versions of Vault and simple-ca, and the counts. A failed check does not stop
the others. The exit status is 0 when every check passed, 1 otherwise.
