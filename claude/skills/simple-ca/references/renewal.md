# Machines that renew by themselves

Unattended renewal rests on a credential the machine keeps: an api token of simple-ca for
`request-cert` and for federation JWTs, or an ACME account for an ACME client. The commands are
in [local.md](local.md) and [remote.md](remote.md); this page is about putting them together.

## Contents

- Choosing the way
- With request-cert and a sign token
- Keeping the token alive
- With ACME and lego
- Federation JWTs that stay fresh

## Choosing the way

| Way | Credential | Needs | Fits |
|---|---|---|---|
| `request-cert` on a timer | a `sign` token in a 0600 file | HTTPS to `serve`; the token's domains | any server certificate, also behind NAT, also for names the CA host cannot reach |
| ACME client (lego) | an ACME account, no simple-ca token | `acme.domains` on the CA; `serve` reaching the machine on port 80 (`http-01`) or a DNS provider (`dns-01`) | web servers already managed by an ACME client |
| `request-token` | a `federate` token | an issuer on the CA | cloud access, not certificates |

Ask the user which way fits when the task does not say; each changes the machine differently.

## With request-cert and a sign token

On the CA host (the operator, or you with access to the CA directory), make a token for this
machine only, as a setup code:

```sh
simple-ca token create --ca-dir /etc/simple-ca/servers --otc --otc-network 192.0.2.0/24 \
  --valid 2160h --domain example.com --host 192.0.2.10 web-01
```

- `--domain` covers every name the certificate will carry; `--host`/`--network` pin the
  machine; `--valid` is long enough for many renewals (here 90 days), see the next section.
- The command prints the setup code; it is the only thing that goes to the machine.

On the machine, trust the CA first ([inspect.md](inspect.md#trusting-the-ca-on-a-machine)), then
exchange the code and get the first certificate in one step:

```sh
CA_URL=https://pki.example.com:8443/servers
export SIMPLE_CA_TOKEN_FILE=/etc/simple-ca-client/web-01.token
request-cert --setup-code "$CODE" --out-dir /etc/ssl/web "$CA_URL" web.example.com www.example.com
```

The token is written to `SIMPLE_CA_TOKEN_FILE` with mode 0600; an existing file is replaced only
with `--force`. Later runs read it:

```sh
SIMPLE_CA_TOKEN_FILE=/etc/simple-ca-client/web-01.token \
  request-cert --if-needed --out-dir /etc/ssl/web "$CA_URL" web.example.com www.example.com
```

What to know before scheduling it:

- `--if-needed` requests a certificate only when a third of the validity of the current one or less
  is left, or when it is missing, revoked, of another CA or not for this key, these names or these
  `--days`. Otherwise the run exits with 0 and writes nothing, so schedule it daily.
- Without `--if-needed`, every run issues a certificate, recorded in the CA's
  `certificates-db.json`; never put that on a timer.
- The renewed certificate is for the existing key. Add `--force` to make a new key with each renewal,
  of the type of the signing CA's key or of `--key-type`; it does not make a renewal happen earlier.
- A key is written only after the certificate is signed, so a refused request leaves the current
  files in place.
- With `--if-needed` and without `--force`, a certificate revoked for key compromise is an error: the
  key has to be replaced, with `--force`.
- The service that uses the certificate has to load a renewed one (a reload of the web server, for
  example). The exit status is 0 also when nothing was renewed, so compare the certificate file before
  and after the run, and reload only when it changed.
- Schedule it with the machine's scheduler, a systemd timer or cron.
- A run that fails with 401 must not be retried in a loop (see the refused-credentials rules in
  [remote.md](remote.md#errors-and-refused-credentials)); let it fail and be noticed.

## Keeping the token alive

The token, not the certificate, is what usually stops a renewal: once it expires, `request-cert`
gets 401. Plan its renewal when you make it:

- On the CA host, `simple-ca token list` shows its expiry; on a machine with `simple-ca`
  installed, `simple-ca token describe --ca-url "$CA_URL" "$SIMPLE_CA_TOKEN_FILE"` shows its status
  and expiry without the CA directory.
- `simple-ca token renew --ca-dir DIR --otc --valid 2160h web-01` prints a new setup code. The old
  JWT stops working at once, and the new token exists only after the code is exchanged, so do the
  exchange right away on the machine:

  ```sh
  token-setup --url https://pki.example.com:8443 --token-file /etc/simple-ca-client/web-01.token \
    --force "$CODE"
  ```

- Without `--otc`, `token renew` prints the new JWT, which then has to reach the machine as a
  secret; prefer the code.
- A token with the scope `tokens` can renew it through the token page API
  (`POST /tokens/api/tokens/renew`), for an operator who does not log in to the CA host.
- Revoking the token (`token revoke web-01`) stops the machine's renewals at once; its
  certificates stay valid until revoked themselves.

## With ACME and lego

When the CA has `acme.domains`, an ACME client renews by itself and needs no simple-ca token.
The ACME guide of simple-ca describes `lego run` against `CA_URL/acme/directory` and a systemd
service and timer for it (`simple-ca-lego.service`, `simple-ca-lego.timer`, settings in
`/etc/simple-ca-lego.env`: `LEGO_SERVER`, `LEGO_EMAIL`, `LEGO_DOMAINS`, `LEGO_CA_CERTIFICATES`,
`LEGO_DEPLOY_HOOK` and others). lego renews once a third of the validity is left, so the timer
runs daily. Read that guide (`docs/acme.md` on GitHub) before setting it up; `serve` must be
HTTPS with a certificate lego trusts.

## Federation JWTs that stay fresh

A federation JWT lives an hour by default, so it is fetched again, not renewed:

- `request-token jwt --output FILE` writes the JWT alone to a 0600 file, for a systemd timer or
  cron to keep fresh, for clients that read the JWT from a file.
- `request-token google-cred-config` writes a Google credential file whose executable source
  runs `request-token jwt --google-executable` for each JWT, so no timer is needed.
- The `federate` token itself expires like any token; keep it alive as above.

See [workload-identity.md](workload-identity.md).
