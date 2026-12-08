---
title: Directory layout
---

```text
CA_DIR/
  simple-ca.json           settings (optional)
  theme.json               colours of the pages of the root CA (optional)
  oidc-users.json          token profiles of the OIDC sign-in and their rules (optional)
  oidc-users.json.migrated oidc-users.json after database migrate oidc_users
  audit.log                audit log of the root CA and its issuing CAs (audit.file)
  ca_cert.pem              root CA certificate
  ca_key.pem               root CA private key
  ca_bundle.pem            root and all issuing CA certificates concatenated
  certificates-db.json     certificates issued by the root CA
  certificates-db.json.lock lock of certificates-db.json while it is changed
  newcerts/                every certificate issued by the root CA, as {serial}.pem
  crl-db.json              CRLs made by the root CA
  crl-db.json.lock         lock of the CRL of the root CA while it is made
  crl.pem                  root CA CRL (ca create, crl create)
  crl.crl                  crl.pem in DER, to publish (ca create, crl create)
  ca_cert.crt              ca_cert.pem in DER, to publish (ca create, crl create)
  acme.json                ACME accounts and orders of the root CA (serve)
  tokens-db.json           tokens of the root CA (token create)
  tokens-db.json.lock      lock of tokens-db.json while it is changed
  tokens-db.json.migrated  tokens-db.json after database migrate tokens_db
  secrets-db.json          one-time secrets of the root CA (secret create)
  secrets-db.json.lock     lock of secrets-db.json while it is changed
  secrets-db.json.migrated secrets-db.json after database migrate secrets_db
  {name}_cert.pem          certificate issued by the root CA
  {name}_key.pem           key of a certificate issued by the root CA
  {name}.pfx               PKCS#12 bundle (cert pfx)
  {issuing-ca}/
    theme.json             colours of the pages of the issuing CA (optional)
    ca_cert.pem            issuing CA certificate
    ca_key.pem             issuing CA private key
    certificates-db.json   certificates issued by the issuing CA
    certificates-db.json.lock lock of certificates-db.json while it is changed
    newcerts/              every certificate issued by the issuing CA, as {serial}.pem
    crl-db.json            CRLs made by the issuing CA
    crl-db.json.lock       lock of the CRL of the issuing CA while it is made
    crl.pem                issuing CA CRL (ca create, crl create)
    crl.crl                crl.pem in DER, to publish (ca create, crl create)
    ca_cert.crt            ca_cert.pem in DER, to publish (ca create, crl create)
    acme.json              ACME accounts and orders of the issuing CA (serve)
    tokens-db.json         tokens of the issuing CA (token create)
    tokens-db.json.lock    lock of tokens-db.json while it is changed
    tokens-db.json.migrated tokens-db.json after database migrate tokens_db
    secrets-db.json        one-time secrets of the issuing CA (secret create)
    secrets-db.json.lock   lock of secrets-db.json while it is changed
    secrets-db.json.migrated secrets-db.json after database migrate secrets_db
    {name}_cert.pem        certificate issued by the issuing CA
    {name}_key.pem         key of a certificate issued by the issuing CA
    {name}.pfx             PKCS#12 bundle (cert pfx)
  {external-ca}/
    ca_cert.pem            certificate of an external CA (ca create --csr)
    ca_cert.crt            ca_cert.pem in DER, to publish
  SERIAL-ca_cert.pem       copy of a replaced CA certificate, in its CA directory
```

A CA that `ca create --force` replaces also has [copies](usage.md#copies-of-replaced-files) of its
key, database and CRL. Every CA directory is directly under the root CA, also that of a CA signed
by an issuing CA, whose certificate names its signer. A
[external CA](usage.md#signing-the-ca-of-another-authority) has the two files shown.

`{name}` follows the name rules of the certificate type: with the server rules, of the types
`server` and `none` and of a type of `simple-ca.json` without other rules, it is the CN up to its
first dot; with the user rules, it is the CN, or the part of the emailAddress before the `@` when
there is no CN. Each run of characters other than letters, digits, hyphens and underscores
becomes one `_`, without a leading or trailing `_`: `web.example.com` is written as
`web_cert.pem`, `Alice Example` as `Alice_Example_cert.pem` and `a.example@example.org` as
`a_example_cert.pem`.

`cert sign` names the certificate after the request file, as described under
[cert sign](usage.md#cert-sign), and the [signing API](signing-api.md) after the `name` of the
request, cleaned the same way. The signing form names it by the rules of its type after the CN of
the request, without a leading `*.`, else its first DNS name, and its emailAddress or first email
address; a request that gives no name is named after the serial. The [ACME](acme.md) server names
it after the first name of the order, by the server rules.

The signing API, the signing form and the ACME server store the certificate as `{name}_cert.pem`
too, without a key, which stays with the client, so the
[certificate page](usage.md#certificate-page) can show it. For them and for `cert sign`, the
newest certificate of a name replaces the file of the one before it, which
`certificates-db.json` still lists and `newcerts` still holds, and the name `ca`, whose file is the CA certificate, is refused.

The keys, `ca_key.pem` and `{name}_key.pem`, are PKCS#8 PEM files with the private mode of
[File modes and a shared CA](usage.md#file-modes-and-a-shared-ca), by default 0600, encrypted with
the passphrase of the private keys when it is set, as described under
[Encrypted private keys](usage.md#encrypted-private-keys).

Use `ca_bundle.pem` with `openssl verify -CAfile CA_DIR/ca_bundle.pem`; this works the same on
Linux, macOS and Windows without hash symlinks.

## Certificate database

Every directory of a CA with its key holds its database in two JSON files and a directory:

- `certificates-db.json` - one record per certificate the CA issued, the issuing CAs included in
  that of the root CA, in the order of issue.
- `crl-db.json` - one record per CRL the CA made, in the order they were made.
- `newcerts` - a copy of every certificate `certificates-db.json` records, as `{serial}.pem`,
  without a key. The copies of the issuing CA certificates are in that of the root CA. A copy
  serves `cert show` and `cert revoke` as any certificate file does. The name `newcerts` is refused
  for an issuing CA.

```json
{
  "certificates": [
    {
      "serial": "57926D0E17563988B2B8B0CCD8301FD9C2895CF8",
      "status": "valid",
      "expires": "2027-10-30T21:35:02Z",
      "subject": "/CN=web.example.com",
      "key_sha256": "3f6c0d5e9b8a7f21c4e0d9a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5"
    },
    {
      "serial": "1A4793AE63C220A5B05D59EBCB19B0B0C2AA8E65",
      "status": "revoked",
      "expires": "2027-10-30T21:35:02Z",
      "revoked": "2026-10-30T21:35:02Z",
      "reason": "keyCompromise",
      "subject": "/CN=alice.example.com",
      "key_sha256": "9b1c47e2a0d35f68c1e4b7a29d0f3c856e7a1b4d2c9f08e3a5b6c7d8e9f0a1b2"
    }
  ]
}
```

A certificate record holds:

| Field | Value |
|---|---|
| `serial` | the serial in upper-case hex of even length, as in the name of its `newcerts` copy |
| `status` | `valid` or `revoked`; a valid certificate past `expires` is shown as expired |
| `expires` | the end of its validity |
| `revoked` | the time of the revocation, only in a revoked record |
| `reason` | the reason of the revocation, only when one was given |
| `subject` | the subject, as `/CN=web.example.com` |
| `keyid` | the subject key identifier in upper-case hex, only for a certificate that has one, as a CA certificate |
| `key_sha256` | the SHA-256 of the DER public key (SubjectPublicKeyInfo) in lower-case hex |

The reasons are `unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`,
`superseded`, `cessationOfOperation`, `certificateHold` and `removeFromCRL`. The times are in UTC,
in RFC 3339 with whole seconds.

```json
{
  "crls": [
    {
      "number": 1,
      "issued": "2026-10-30T21:35:02Z",
      "next_update": "2026-11-29T21:35:02Z",
      "revoked": 0
    },
    {
      "number": 2,
      "issued": "2026-11-02T09:00:00Z",
      "next_update": "2026-12-02T09:00:00Z",
      "revoked": 1
    }
  ]
}
```

A CRL record holds its CRL number, the times of its `thisUpdate` and `nextUpdate`, and the number
of certificates it lists. The next CRL gets the highest number plus one, 1 for the first.

A CA directory of an earlier version, which holds the `index.txt` and `crlnumber` of `openssl ca`,
is converted with [simple-ca-convert](convert.md); simple-ca and simple-ca-lite refuse a CA tree
until it is.

## Locks and CRL files

While simple-ca changes a file, it holds a lock of the operating system, `flock(2)`, on Windows
`LockFileEx`, on a file beside it, which holds the PID of the process:

| Lock file | Held while |
|---|---|
| `certificates-db.json.lock` | `certificates-db.json` is changed, and read for a CRL |
| `crl-db.json.lock` | a CRL is made |
| `ca_cert.pem.lock` | a CA certificate is re-created |
| `tokens-db.json.lock` | the tokens are changed |
| `secrets-db.json.lock` | the secrets are changed |
| `acme.json.lock` | `serve` answers an ACME request |
| `simple-ca.json.lock` | `simple-ca.json` is written |

The operating system releases the lock when the process ends, so a lock file a process left behind
blocks nothing. A command or `serve` waits 10 seconds for a lock another one holds. The programs
that work on one CA directory at the same time need to be of versions that lock this way, and the
file system needs to support these locks.

`certificates-db.json`, `crl-db.json`, `crl.pem`, `crl.crl`, `ca_cert.crt`, `tokens-db.json`,
`secrets-db.json`, `acme.json` and `simple-ca.json` are each written to a file of the same name
with `.tmp`, which then replaces it, so `serve` and every other reader get a whole file. The new
content is synced to the disk, and so is the directory except on Windows. The files keep their
mode, owner and group; a symbolic link stays, and its target is replaced, but a `crl.crl` or
`ca_cert.crt` that is a link to a PEM file takes the place of the link, so the PEM file stays as it
is. When the account cannot give the new file that owner and group, as when it is not the owner and
not root, the file is written in place. A `crl.crl` or `ca_cert.crt` that does not exist yet gets
the mode of its PEM file and, when the account may give them, its owner and group. On Windows, a
new file gets the owner and access list of the account that writes it.

The record of a CRL is added to `crl-db.json` before the CRL is written, so a run that stops in
between leaves its number unused.

## Publishing without serve

The certificates of a CA with a [publish URL](configuration.md) name `URL/ca_cert.crt` and
`URL/crl.crl` for the root CA, and the same below `URL/NAME/` for the issuing CA `NAME`. A web
server that publishes them in place of [serve](serve.md) offers `ca_cert.crt` and `crl.crl` of
each CA directory under those names, and no other file of the directory, which holds the private
keys. [crl create](usage.md#cert-revoke-and-crl-create) renews both files.
