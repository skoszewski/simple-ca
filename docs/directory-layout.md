---
title: Directory layout
---

```text
CA_DIR/
  simple-ca.json           settings (optional)
  theme.json               colours of the pages of the root CA (optional)
  oidc-users.json          token profiles of the OIDC sign-in and their rules (optional)
  federation-config.json   issuer and token types of the JWTs of the root CA (optional)
  audit.log                audit log of the root CA and its issuing CAs (audit.file)
  ca_cert.pem              root CA certificate
  ca_key.pem               root CA private key
  ca_bundle.pem            root and all issuing CA certificates concatenated
  certificates-db.json     certificates issued by the root CA
  newcerts/                every certificate issued by the root CA, as {serial}.pem
  crl-db.json              CRLs made by the root CA
  crl.pem                  root CA CRL (ca create, crl create)
  crl.crl                  crl.pem in DER, to publish (ca create, crl create)
  ca_cert.crt              ca_cert.pem in DER, to publish (ca create, crl create)
  acme.json                ACME orders and authorizations of the root CA (serve)
  tokens-db.json           tokens and ACME accounts of the root CA (token create, serve)
  secrets-db.json          one-time secrets of the root CA (secret create)
  {name}_cert.pem          certificate issued by the root CA
  {name}_key.pem           key of a certificate issued by the root CA
  {name}.pfx               PKCS#12 bundle (cert pfx)
  {file}.lock              lock of {file} while it is written
  {file}.tmp               new content of {file} while it is written
  {issuing-ca}/
    theme.json             colours of the pages of the issuing CA (optional)
    federation-config.json issuer and token types of the JWTs of the issuing CA (optional)
    ca_cert.pem            issuing CA certificate
    ca_key.pem             issuing CA private key
    certificates-db.json   certificates issued by the issuing CA
    newcerts/              every certificate issued by the issuing CA, as {serial}.pem
    crl-db.json            CRLs made by the issuing CA
    crl.pem                issuing CA CRL (ca create, crl create)
    crl.crl                crl.pem in DER, to publish (ca create, crl create)
    ca_cert.crt            ca_cert.pem in DER, to publish (ca create, crl create)
    acme.json              ACME orders and authorizations of the issuing CA (serve)
    tokens-db.json         tokens and ACME accounts of the issuing CA (token create, serve)
    secrets-db.json        one-time secrets of the issuing CA (secret create)
    {name}_cert.pem        certificate issued by the issuing CA
    {name}_key.pem         key of a certificate issued by the issuing CA
    {name}.pfx             PKCS#12 bundle (cert pfx)
    {file}.lock            lock of {file} while it is written
    {file}.tmp             new content of {file} while it is written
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
the password of the private keys when it is set, as described under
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
  serves `cert show` and `cert revoke` as any certificate file does, and is the certificate a
  serial number selects when no `{name}_cert.pem` holds it. The name `newcerts` is refused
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
| `token` | the JWT ID of the token the certificate was issued with, only for a certificate of the signing API, the signing form, the certificate page, the OIDC sign-in or an [ACME](acme.md) account |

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

## Tokens

`tokens-db.json` holds `version`, 1, the version of its format, and `tokens`, the tokens of the
CA by name, as [token create](signing-api.md#token-create-list-renew-revoke-and-purge) and the
[ACME](acme.md) server make them. A token without `expires` has expired. A `tokens-db.json`
without `version`, and an `acme.json` that holds `accounts` or `certs`, are of a version before
1.42.0 and are refused; `migrations/1.42.0/apply_migration.py` migrates them, as
[MIGRATIONS.md](../MIGRATIONS.md#upgrade-to-142) describes.

## Locks and CRL files

Every file simple-ca writes in a CA directory is written under a lock: the file of the same name
with `.lock`, made only when no other exists, which names the process, its host and the kind of
write, and on which the process holds a lock of the operating system, `flock(2)`, on Windows
`LockFileEx`. Readers take no lock. Some operations hold the locks of several files:

| Lock files | Held while |
|---|---|
| `crl.pem.lock`, then `crl-db.json.lock` | a CRL is made; `certificates-db.json` is read as last written |
| `ca_cert.pem.lock`, then `certificates-db.json.lock` | a CA certificate is re-created |
| `{name}_key.pem.lock`, then `{name}_cert.pem.lock` and `certificates-db.json.lock` | a certificate is issued |
| `acme.json.lock`, then `certificates-db.json.lock` | `serve` answers an ACME request |
| `tokens-db.json.lock` | the tokens are changed, an ACME account among them; it is released before the certificate signed is stored, and never held with `acme.json.lock` |

The locks keep apart the writes of the requests `serve` answers at once and of the commands run on
the same CA directory while `serve` runs, such as `token create`, `cert revoke` or `crl create`:
a write waits 10 seconds for a lock that is held, and the error names the process and host that
hold it. The directory is for the processes of one host, not for a file share.
A lock file whose process is gone, as one that was killed, is taken over at once: its operating
system lock was released when the process ended. A lock file that holds the PID alone, left by an
earlier version, is taken over once it is older than 10 seconds. The file system needs to support these locks; where it refuses them, a lock
file counts as held while its process runs on the same host.

The CA directory may be a symbolic link: `--ca-dir`, `SIMPLE_CA_DIR` or the working directory is
resolved first, as are the directories of `--cert-dir` and of a certificate given to `cert pfx`.
Beneath it, a symbolic link is not followed: a file or directory that is a link, such as a
`crl.crl` linked to a published copy or an issuing CA linked from elsewhere, stops the command,
and the error names it. The link and its target are left as they are; replace the link with the
file or directory to go on.

A file is written to the file of the same name with `.tmp`, which then replaces it, so `serve` and
every other reader get a whole file; a write that fails or stops leaves the old file, and the next
write replaces a `.tmp` left behind. The new content is synced to the disk, and so is the directory
except on Windows. A replaced file keeps its mode, owner and group; a key written again gets the
private mode. When the account cannot give the new file the owner and group of the file it
replaces, as when it is not the owner and not root, the write is refused with a permission error
and the file is left as it is.
A new file or directory gets exactly the mode simple-ca gives it, whatever the umask, and the owner
and group of its directory when the account may give them. A `crl.crl` or `ca_cert.crt` that does
not exist yet gets the mode of its PEM file. On Windows, a new file gets the owner and access list
of the account that writes it.

The record of a CRL is added to `crl-db.json` before `crl.pem` is written, so a run that stops in
between leaves its number unused.

## Publishing without serve

The certificates of a CA with a [publish URL](configuration.md) name `URL/ca_cert.crt` and
`URL/crl.crl` for the root CA, and the same below `URL/NAME/` for the issuing CA `NAME`. A web
server that publishes them in place of [serve](serve.md) offers `ca_cert.crt` and `crl.crl` of
each CA directory under those names, and no other file of the directory, which holds the private
keys. [crl create](usage.md#cert-revoke-and-crl-create) renews both files.
