---
title: Usage
---

The commands of `simple-ca` for CAs, certificates and CRLs. The token commands are described in
[signing-api.md](signing-api.md), `serve` in [serve.md](serve.md), and the files the commands
write in [directory-layout.md](directory-layout.md).

```sh
simple-ca ca create    [--ca-dir DIR] [--days N] [--ca-url URL] [--key-type rsa|ec|mldsa65]
                       [--issuing-ca NAME] [--path-length N] [--force] [--encrypt-key] CA_NAME
simple-ca ca create    --recreate [--ca-dir DIR] [--issuing-ca NAME] [--days N]
                       [--path-length N] [--ca-url URL] [--yes] [CA_NAME]
simple-ca ca create    --csr FILE --issuing-ca NAME [--ca-dir DIR] [--days N]
                       [--path-length N] [--force] [--yes] [CA_NAME]
simple-ca ca show      [--ca-dir DIR]

simple-ca cert create  [--ca-dir DIR] [--cert-dir DIR] [--days N] [--type server|user|none]
                       [--key-type rsa|ec|mldsa65] [--ku USAGES] [--eku USAGE ...]
                       CN|EMAIL [EMAIL|CN] [SAN ...]
simple-ca cert sign    [--ca-dir DIR] [--cert-dir DIR] [--days N] [--type server|user|none]
                       [--ku USAGES] [--eku USAGE ...] [--force] CSR_FILE
simple-ca cert pfx     [--ca-dir DIR] [--password PASS] [--force] CERT
simple-ca cert revoke  [--ca-dir DIR] [--reason REASON] CERT
simple-ca cert list    [--ca-dir DIR] [--valid] [--revoked] [--expired]
simple-ca cert show    [--ca-dir DIR] CERT

simple-ca crl create   [--ca-dir DIR] [--days N] [--all]
simple-ca crl create   --ca-url URL [--token-file FILE] [--days N] [--all]

simple-ca token create [--ca-dir DIR] [--valid DURATION] [--scope SCOPE ...]
                       [--cert-type TYPE ...] [--domain DOMAIN ...] [--ip ADDRESS ...] [--localhost]
                       [--federate-type TYPE [--audience AUDIENCE] [--claim NAME=VALUE ...]]
                       [--host ADDRESS ...] [--network PREFIXES ...]
                       [--otc [--otc-valid DURATION] [--otc-network PREFIXES ...]] NAME
simple-ca token list   [--ca-dir DIR]
simple-ca token describe [--ca-dir DIR] [--json] NAME
simple-ca token describe [--ca-dir DIR | --ca-bundle FILE | --ca-url URL [--local]] [--json] FILE | --stdin
simple-ca token renew  [--ca-dir DIR] [--valid DURATION]
                       [--otc [--otc-valid DURATION] [--otc-network PREFIXES ...]] NAME
simple-ca token revoke [--ca-dir DIR] NAME
simple-ca token purge  [--ca-dir DIR] [NAME]
simple-ca token issue  [--ca-dir DIR] --token-type TYPE [--audience AUDIENCE]
                       [--claim NAME=VALUE ...] [--valid DURATION] NAME
simple-ca token jwks   [--ca-dir DIR]

simple-ca secret create [--ca-dir DIR] [--valid PERIOD] [--network PREFIXES]... [--file FILE] NAME
simple-ca secret list   [--ca-dir DIR]
simple-ca secret revoke [--ca-dir DIR] NAME

simple-ca key encrypt  [--ca-dir DIR] [--all]
simple-ca key decrypt  [--ca-dir DIR] [--all]
simple-ca password     [--length N] [--output FILE]

simple-ca audit list   [--ca-dir DIR] [--event EVENT] [--ca NAME] [--actor ACTOR]
                       [--since TIME] [--until TIME]

simple-ca verify       [--ca-dir DIR] [--no-color]

simple-ca serve        [--ca-dir DIR] [--address ADDRESS] [--port PORT]
                       [--tls-cert FILE --tls-key FILE [--tls-key-password-file FILE]]
                       [--site DIR|URL] [--webui]
                       [--trusted-proxy ADDRESS ...] [--request-log]
simple-ca --version
simple-ca
```

The commands are in groups, `ca`, `cert`, `crl`, `token`, `secret`, `key` and `audit`; `verify`
and `serve` are commands of their own. The commands that change a CA write its [audit log](audit.md), which
`audit list` reads. `simple-ca -h` lists the groups, `simple-ca GROUP -h` the commands of a
group, and `simple-ca GROUP COMMAND -h` the options of a command. Options come before the
arguments, and take one dash or two: `-days 30` and `--days 30` are the same.

The CA directory is `--ca-dir`, else `SIMPLE_CA_DIR`, else the working directory; in a
[session](#sessions-and-scripts), it is the CA of the active context. It must exist,
and it holds the CA a command works with. A CA whose certificate is self-signed is a root CA;
any other is an issuing CA, and its root CA is in the directory above it. An option a command is
not given takes the values its CA's [context](#contexts) holds, if any.

The certificate and the key of HTTPS of `serve` are `--tls-cert` and `--tls-key`, else
`SIMPLE_CA_TLS_CERT` and `SIMPLE_CA_TLS_KEY`, given together. The key may be encrypted, as
described under [Encrypted private keys](#encrypted-private-keys), with a password of its own,
from `SIMPLE_CA_TLS_KEY_PASSWORD`, else the file of `--tls-key-password-file` or
`SIMPLE_CA_TLS_KEY_PASSWORD_FILE`, else the prompt, never the one of the CA keys. The variable and
a file are not given together.

## ca create

Without `--issuing-ca`, creates the root CA in the CA directory. With `--issuing-ca NAME`,
creates an issuing CA in `CA_DIR/NAME/`, signed by the root CA in the CA directory, and adds it
to `ca_bundle.pem` and to `certificates-db.json` of the root CA. `NAME` is a **kebab-case** name: words of
lower-case letters and digits joined by hyphens, such as `servers` or `lab-servers`, but not
`help`, `docs`, `tokens`, `certificates`, `audit`, `secrets`, `downloads`, `apt` or `dnf`, the routes of the pages of
[serve](serve.md). The CA directory must not hold an issuing CA. `ca create` stops, writing
nothing, when a file it would create exists; [`--force`](#replacing-a-ca-with-one-of-a-new-key)
replaces the CA. `--days` defaults to `days.ca` of `simple-ca.json`, 3650 without it; an issuing CA without
either is valid as long as its root CA.

No certificate is issued for longer than its CA: `ca create --issuing-ca`, `cert create`,
`cert sign`, the signing API, the certificate page and ACME refuse a validity that ends after the
certificate of the CA that signs, naming the most days it allows.

`--key-type` is the type of the CA key: `rsa`, RSA 4096, `ec`, ECDSA P-256, or `mldsa65`, the
post-quantum ML-DSA-65 (FIPS 204, RFC 9881). Without it, a root CA has an RSA key and an issuing CA
a key of the type of the key of its root CA. The CA key signs the certificates, the
CRLs and the tokens of the CA, with `sha256WithRSAEncryption` and RS256 for an RSA key,
`ecdsa-with-SHA256` and ES256 for an EC key, and ML-DSA-65 for an ML-DSA key. Each CA has its own:
an issuing CA with an EC key under a root CA with an RSA key is signed with the RSA key of the
root, and the reverse, and the same holds for ML-DSA. The certificates of an ML-DSA CA are
verified by OpenSSL 3.5 or later and Go 1.27 or later, but not by web browsers, and not by macOS,
which does not build a chain of ML-DSA certificates.

`--path-length` is the path length of the CA certificate, the number of CAs that may stand
below it: `1` by default for the root CA, or `2`, and `0` by default for an issuing CA, or `1`
under a root CA of path length 2. An issuing CA of path length 0 signs leaves; one of path
length 1 also signs the issuing CAs of another PKI, with a token of the scope `sign-ca` at
[`/NAME/api/sign-ca`](signing-api.md#ca-certificates), and one whose
[certificate signing request](#signing-the-ca-of-another-authority) you hold. A hierarchy of
three levels needs a root CA of path length 2, made with `--path-length 2` or
[re-created](#re-creating-a-ca-certificate) with it.

```sh
simple-ca ca create --ca-dir /tmp/ca --path-length 2 "My Root CA"
simple-ca ca create --ca-dir /tmp/ca --issuing-ca partners --path-length 1 "My Partners CA"
```

A new CA starts with an empty CRL, number 1, valid for `days.crl` of `simple-ca.json`, 30 days
without it, so the CRL Distribution Point URL of its certificates has a CRL to serve from the
start. `crl create` renews it before its next update.

`--ca-url URL` is stored in `simple-ca.json` and embeds AIA (Authority Information
Access) and CRL Distribution Point extensions in the issuing CAs and certificates issued from
then on: `URL/ca_cert.crt` and `URL/crl.crl` for the root CA, `URL/NAME/ca_cert.crt` and
`URL/NAME/crl.crl` for the issuing CA `NAME`, which [serve](serve.md) answers in DER, and which
another web server can publish as
[Publishing without serve](directory-layout.md#publishing-without-serve) describes.

### Re-creating a CA certificate

`--recreate` signs a new certificate for the CA of `--ca-dir`, or of `--issuing-ca` under the root
CA of `--ca-dir`, with the key the CA has, which is not written. The certificates and CRLs the CA
signed stay valid, as the key and the subject are the same.

- The subject, the subject key identifier, the key usages and the other extensions are kept; the
  serial number is new, and the validity starts now. `CA_NAME`, if given, is the CN of the CA.
- `--path-length` is kept unless given: `1` or `2` for the root CA, `0` or `1` for an issuing CA,
  below that of the root CA. A length that a CA certificate it signed no longer fits is refused.
- `--days` defaults to `days.ca`, without it 3650 for the root CA, and as long as the root CA for
  an issuing CA. A validity ending before a valid certificate the CA signed is refused.
- `--ca-url` replaces the AIA and CRL Distribution Point URLs of an issuing CA; without it they
  are kept.
- The certificate is shown, and signed when the answer is `y` or `yes`; `--yes` does not ask.
- The new certificate of an issuing CA is recorded in `certificates-db.json` of the root CA. The former
  certificate is not revoked.
- `crl.pem`, `crl.crl`, `ca_cert.crt` and `ca_bundle.pem` are written again, and the former
  certificate is kept as [a copy](#copies-of-replaced-files).

A new root CA certificate has to reach the machines that trust the root CA, see
[Trust stores](trust.md#a-re-created-root-ca).

```sh
simple-ca ca create --recreate --ca-dir /tmp/ca --path-length 2
```

### Signing the CA of another authority

`--csr FILE` signs a CA certificate for the key of a certificate signing request, for an
authority that keeps its key, such as the one of a Kubernetes cluster. The signer is the CA of
`--ca-dir`, the root CA or an issuing CA, and `--issuing-ca NAME` names the directory of the new
CA, `NAME/` of the root CA.

- The subject is the CN alone, `CA_NAME`, else the CN of the request. The extensions of the
  request are left out.
- `--path-length` is `0` by default, and below that of the signer. Signing under an issuing CA
  needs that CA to be of path length 1.
- `--days` defaults to `days.ca`, else as long as the signer.
- The certificate is shown, and signed when the answer is `y` or `yes`; `--yes` does not ask.
- It is recorded in `certificates-db.json` of the signer and added to `ca_bundle.pem`.
  `cert revoke` of the signer revokes it, and `crl create` publishes that.
- `--force` replaces the certificate of such a CA, keeping a copy; without it, an existing
  certificate stops the command. A CA with a key or a `certificates-db.json` is never written
  over.

The directory of such a CA holds `ca_cert.pem` and `ca_cert.crt` alone. A directory under the
root CA with neither `ca_key.pem` nor `certificates-db.json` is an **external CA**, and simple-ca only shows
and publishes its certificate:

- `ca show` and `cert show` show it;
- [serve](serve.md) lists it and answers `ca_cert.pem` and `ca_cert.crt`, and `ca_bundle.pem`
  includes it;
- `ca create --csr --force` of its signer replaces the certificate, and `cert revoke` of the
  signer revokes it.

Every other command with it as `--ca-dir` is an error, `cert list` among them, and so is
`ca create` without `--csr` of its directory, also with `--force`. It has no CRL, tokens, secrets,
pages or APIs.

```sh
simple-ca ca create --ca-dir /tmp/ca/partners --issuing-ca k8s --csr k8s.csr
```

The authority sends its certificates with `ca_cert.pem` of the new CA and of every issuing CA
above it, so that machines trusting the root CA accept them. A machine that trusts the root CA
accepts the certificates of every CA below it.

### Replacing a CA with one of a new key

`--force` creates the CA also when its files exist: with a new key, a new certificate, an empty
database and CRL number 1. The certificates of the former CA do not verify against the new one.
The former files are kept as copies. An [external CA](#signing-the-ca-of-another-authority) is
not replaced.

### Copies of replaced files

`--force` and `--recreate` keep a copy of each file they replace, named `SERIAL-` and the name of
the file, `SERIAL` being the serial number of the replaced CA certificate, or the date and time
when there is none.

| Copy | Kept by |
|---|---|
| `SERIAL-ca_cert.pem` | `--force`, `--recreate` |
| `SERIAL-ca_key.pem`, `SERIAL-certificates-db.json`, `SERIAL-crl-db.json`, `SERIAL-crl.pem` | `--force` |

A copy of a key is as private as the key, encrypted as it was, and `key encrypt` and
`key decrypt` convert it with the other keys.

## cert create

The type sets the key usages and extended key usages of the certificate:

| `--type` | Key usage | Extended key usage |
|---|---|---|
| `server` (default) | digitalSignature, keyEncipherment | serverAuth, clientAuth |
| `user` | digitalSignature, contentCommitment | clientAuth, emailProtection, codeSigning |
| `none` | none | none |

`types` of `simple-ca.json` changes these types and defines others; see
[simple-ca.json](configuration.md).

`--type server` creates a TLS certificate, and `--type none` a certificate with no key usages of
its own, both named the same way:

```sh
simple-ca cert create [--type none] CN [SAN ...]
```

- `CN` is a hostname or an FQDN, and is also the first DNS name SAN.
- A `SAN` is a hostname, an FQDN, an IPv4 or IPv6 address, or a numeric OID.

`--type user` creates a certificate for a person:

```sh
simple-ca cert create --type user CN|EMAIL [EMAIL|CN] [SAN ...]
```

- The first argument is the CN or the emailAddress of the subject; an argument with an `@` and a
  dot after it is an email address, anything else a CN.
- The second argument, when given, is the other of the two: the emailAddress after a CN, the CN
  after an emailAddress.
- The emailAddress is also the first email address SAN.
- A `SAN`, allowed once both the CN and the emailAddress are given, is an email address or a
  numeric OID.

A numeric OID, such as `1.3.6.1.4.1.99999.1`, is a registeredID SAN. An argument that is an IPv4
address, such as `1.2.3.4`, is an IP address SAN of a server or none certificate, not an OID. A
hostname or FQDN is made of labels of letters, digits and hyphens, and its last label is not all
digits; the addresses of email address SANs are ASCII.

The certificate is signed by the CA in the CA directory (root or issuing CA) and written to
that directory, or to `--cert-dir`, named as described under
[Directory layout](directory-layout.md); a CN that gives no file name, such as `...`, is refused.
A certificate whose certificate and key files both exist is an error, and they are left as they
are; a certificate file without its key is written again. `--days` defaults to `days.cert` of
`simple-ca.json`, 365 without it.

`--key-type` is the type of the key of the certificate, `rsa`, RSA 4096, `ec`, ECDSA P-256, or
`mldsa65`, ML-DSA-65; it defaults to the type of the key of the CA. An EC key cannot encipher keys, so its certificate
leaves `keyEncipherment` out of its key usages, also when the type or `--ku` names it. An Ed25519
or ML-DSA key only signs, so its certificate keeps only `digitalSignature`, `contentCommitment`,
`keyCertSign` and `cRLSign` of them (RFC 8410, RFC 9881). A type and `--ku` whose key usages leave
none for the key are refused. The same holds for the key of a request signed by `cert sign`, the signing API,
the signing form, the certificate of a signed-in user or ACME.

`--ku USAGES` adds key usages to those of the type, as a comma-separated list, and `--eku USAGE`
adds an extended key usage; both may be specified multiple times, and a usage the type already
has is not added again. The names are in any letter case:

- key usages: `digitalSignature`, `contentCommitment`, `keyEncipherment`, `dataEncipherment`,
  `keyAgreement`, `cRLSign`, `encipherOnly` and `decipherOnly`; `keyCertSign` belongs to CA
  certificates and is refused;
- extended key usages: a numeric OID, or `serverAuth`, `clientAuth`, `codeSigning`,
  `emailProtection`, `timeStamping`, `OCSPSigning`, `ipsecEndSystem`, `ipsecTunnel`,
  `ipsecUser`, `msSGC`, `nsSGC`, `msCodeCom`, `msKernelCodeSigning` and `any`.

A `none` certificate without `--ku` and `--eku` has neither a key usage nor an extended key usage
extension.

```sh
simple-ca cert create web.example.com web 192.0.2.1 2001:db8::1 1.3.6.1.4.1.99999.1
simple-ca cert create --type user alice@example.com "Alice Example" a.example@example.org
simple-ca cert create --type user --ku keyEncipherment "Alice Example" alice@example.com
simple-ca cert create --eku 1.3.6.1.4.1.99999.10 device01.example.com
simple-ca cert create --type none --ku digitalSignature,keyAgreement --eku clientAuth \
  device02.example.com
```

## cert sign

Signs the certificate signing request in `CSR_FILE`, a PEM or DER file whose signature must be
valid, with the CA in the CA directory, and records the certificate in `certificates-db.json` of
that CA.
Only the subject and the subject alternative names of the request are copied, as they are; the
name rules of the type are not checked. The key usages and extended key usages are those of the
type, with `--ku` and `--eku` added as for [cert create](#cert-create), and the other extensions of
the request are left out. The AIA and CRL Distribution Point URLs are those of the CA. A request
with neither a subject nor subject alternative names is refused; with an empty subject, the
subject alternative name extension is critical.

The certificate is written to the CA directory, or to `--cert-dir`, named after the request file
without its extension, with each run of characters other than letters, digits, hyphens and
underscores replaced by one `_`, without a leading or trailing `_`: `web.csr` is written as
`web_cert.pem` and `my web.v2.csr` as `my_web_v2_cert.pem`. The newest certificate of a name
replaces the file of the one before it, which `certificates-db.json` still lists and
[`newcerts`](directory-layout.md#certificate-database) still holds. A request file that gives
no name, such as `+.csr`, is an error, and so is one named `ca`, in any letter case, whose file
would be the CA certificate. `--type` defaults to `server`, and `--days` to `days.cert` of `simple-ca.json`, 365
without it.

The certificate is shown, with the fields of [cert show](#ca-show-and-cert-show), and
`cert sign` asks `Sign this certificate? [y/N]`. It is written and recorded after `y` or `yes`;
any other answer, or no input, leaves it unsigned and exits with status 1. `--force` signs without
asking.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout web_key.pem -out web.csr -subj "/O=Example/CN=web.example.com" \
  -addext "subjectAltName=DNS:web.example.com,IP:192.0.2.1"
simple-ca cert sign --ca-dir /tmp/ca/servers web.csr
simple-ca cert sign --ca-dir /tmp/ca/servers --type user --cert-dir . --force alice.csr
```

## Selecting a certificate

`cert pfx`, `cert revoke` and `cert show` select the certificate `CERT`, the first of these that
names a file:

1. a path of a certificate file, or a file name in the working directory;
2. a file name in the CA directory, such as `web_cert.pem`;
3. `{name}`, for `{name}_cert.pem` in the CA directory, such as `web`, each run of characters
   besides letters, digits, `-` and `_` taken as one `_`, as `cert create` names the file;
4. a serial number in hex, in any letter case, as `cert list` shows it: the `{name}_cert.pem` of
   the CA directory holding that certificate, else its copy in `newcerts`.

## cert pfx

Creates `{name}.pfx` next to `{name}_cert.pem`, the leaf certificate `CERT`, from the certificate,
its key `{name}_key.pem` beside it, and
the chain of the CA in the CA directory, which signed it: the root CA, and the issuing CA when
the CA directory holds one. The password defaults to `changeit`. The bundle is encrypted with
PBES2 (AES-256-CBC) and written with the [private mode](#file-modes-and-a-shared-ca). An existing
`.pfx` is overwritten only with `--force`.

## cert revoke and crl create

`cert revoke` marks the certificate `CERT` as revoked in `certificates-db.json` of the CA in the
CA directory, which signed it. An issuing CA is revoked from the root CA directory, with its
`ca_cert.pem` or its serial number as `CERT`.

`--reason` records why, in any letter case: `unspecified`, `keyCompromise`, `CACompromise`,
`affiliationChanged`, `superseded` or `cessationOfOperation`. Without it, no reason is recorded.
A certificate revoked already is an error.
The reason is stored in the record of the certificate with the letter case shown, and the CRL
gives it as the reason code of the entry; for `unspecified` and for no reason, the entry has no
reason code. The reasons `certificateHold` and `removeFromCRL`, which a
database converted from `openssl ca` may hold, are listed in the CRL as well.

`crl create` writes `crl.pem` of the CA in the CA directory, listing every revoked certificate,
with the next CRL number, and adds the CRL to `crl-db.json`. It also writes the CRL and the CA
certificate in DER, `crl.crl` and `ca_cert.crt`. `--days` defaults to `days.crl` of
`simple-ca.json`, 30 without it; the value `days` of a [context](#contexts), that of
certificates, does not apply to it. With `--all`, it
writes the CRLs of the root CA of the CA directory and of each of its issuing CAs whose key is
there; a CA that fails does not stop the others, and the command then fails.

`crl create` also runs while `serve` runs on the CA directory, under the same locks. From a
machine without the CA directory, `--ca-url` asks the `serve` of the CA URL, at
[/api/crl](signing-api.md#crls),
for the CRL of its CA, `https://pki.example.com` for the root CA and
`https://pki.example.com/servers` for the issuing CA `servers`, and with `--all`, at the root CA
URL alone, for all of them. It sends the token of `SIMPLE_CA_TOKEN`, or of the file of
`--token-file`, `SIMPLE_CA_TOKEN_FILE` by default, a token of that CA with the scope `crl`, and
prints the number and the next update of each CRL made. `--ca-url` and `--ca-dir` are not given
together. `simple-ca-lite`, which has no `serve`, has no `--ca-url`.

```sh
SIMPLE_CA_TOKEN_FILE=crl-job.token simple-ca crl create --ca-url https://pki.example.com --all
```

## ca show and cert show

`ca show` shows the CA in the CA directory: whether it is the root CA or an issuing CA, the
fields of its certificate, how many of the certificates it issued are valid, revoked and expired,
its current CRL and the number of the next one. For a root CA it also names the issuing CAs.

`cert show CERT` shows the fields of any X.509 certificate in the file `CERT` selects, which is
PEM or DER. Every certificate of a PEM file is shown, so `cert show ca_bundle.pem` shows the whole
chain.

The fields of a certificate: subject and issuer in the one-line form of OpenSSL
(`/CN=.../emailAddress=...`), serial, validity period and whether it is valid, expired or not yet
valid, signature algorithm, key, whether it is a CA and its path length, key usage, extended key
usage, DNS, IP, email, URI and registered ID subject alternative names, subject and authority key
IDs, AIA and CRL Distribution Point URLs, and the SHA-256 fingerprint. A field the certificate
does not have is left out.

`Private key` follows the fields: `ENC` for a key file encrypted with the password of the
[private keys](#encrypted-private-keys), `PLAIN` for an unencrypted one, and `-` for none. `ca
show` gives it for `ca_key.pem`. `cert show` gives it for a file of one certificate named
`NAME_cert.pem`, for `NAME_key.pem` beside it.

```text
Subject:                 /CN=web.example.com
Issuer:                  /CN=Servers CA
Serial:                  22AECF2AC0EE6D9185176A6CCEE9FC743F12EB9A
Valid from:              2026-10-30 21:51:52 UTC
Valid until:             2027-10-30 21:51:52 UTC
Validity:                valid
Signature algorithm:     SHA256-RSA
Key:                     RSA 4096 bits
CA:                      no
Key usage:               digitalSignature, keyEncipherment
Extended key usage:      serverAuth, clientAuth
DNS name:                web.example.com
Authority key ID:        D5:22:EF:64:C5:3E:9D:79:27:C0:0D:14:A8:BB:1E:0A:FB:46:BD:2B
AIA CA issuers:          http://pki.example.com/servers/ca_cert.crt
CRL distribution point:  http://pki.example.com/servers/crl.crl
SHA-256 fingerprint:     81:02:F1:BB:D7:4D:5E:94:25:D9:A6:61:8C:F4:93:41:80:74:B9:9E:F9:EC:75:E8:03:31:6C:22:85:26:18:27
Private key:             ENC
```

## cert list

Lists the certificates the CA in the CA directory issued, with their status, expiry, revocation
date and reason, key, serial and subject; those of a root CA include its issuing CAs. `KEY` is
`ENC` for a key in the CA directory that is encrypted, `PLAIN` for an unencrypted one, and `-`
for none, as for a certificate of `cert sign`. The key of a certificate is `NAME_key.pem` beside
its `NAME_cert.pem`, and that of an issuing CA its `ca_key.pem`. `--valid`,
`--revoked` and `--expired` choose the certificates listed, and can be combined; without any of
them every certificate is listed. A certificate is expired from its expiry on. The times are in
the local time zone, that of `TZ` or of the system, as in all the output of the commands; the files
of the CA keep them in UTC.

```text
STATUS   EXPIRES                  REVOKED                  REASON         KEY    SERIAL                                    SUBJECT
valid    2027-10-30 21:51:52 UTC  -                        -              ENC    22AECF2AC0EE6D9185176A6CCEE9FC743F12EB9A  /CN=web.example.com
revoked  2027-10-30 21:51:52 UTC  2026-10-30 21:51:52 UTC  keyCompromise  PLAIN  12193ECDF2A38AF35B12C657CD52BC5C4CC7626D  /CN=alice.example.com
```

## Encrypted private keys

The private keys, the `ca_key.pem` of the CAs and the `{name}_key.pem` of the certificates, are
PKCS#8 PEM files, encrypted with a password or not. One password serves every CA. It is
`SIMPLE_CA_KEY_PASSWORD`, else the content of the file named by `SIMPLE_CA_KEY_PASSWORD_FILE`,
without its line end; setting both is an error, and so is an empty password.

A command that reads an encrypted key gets the password at its start. When neither variable is
set and the standard input is a terminal, it asks for it, without echo:
`Password for private keys:`. Without a terminal it fails with `no password for private keys`.
`serve` gets it before it listens, when a CA key is encrypted, and the password of an encrypted
`--tls-key` apart, as above, so it never asks while serving.

A command that knows the password writes the keys it makes encrypted. These are the keys of
`ca create`, `cert create` and the certificate page. It knows the password from the variables,
or from the prompt when it read an encrypted key. Without the password it writes them
unencrypted. Unencrypted keys are read as before.

`ca create --encrypt-key` of a root CA makes the password when neither variable gives one: 24
random bytes in base64, 32 characters. It writes it to the file of `SIMPLE_CA_KEY_PASSWORD_FILE`
when that variable names a missing file, as a new file of mode 0600, else prints it on the
standard error, and encrypts the root CA key with it. With a password given, it encrypts the
key with that one.

```sh
export SIMPLE_CA_KEY_PASSWORD_FILE=/etc/simple-ca/key-password
simple-ca ca create --ca-dir /tmp/ca --encrypt-key "My Root CA"
```

`password` prints such a password, `--length` random bytes in base64, 24 by default and a
multiple of 3, or writes it to `--output`, a new file of mode 0600:

```sh
simple-ca password --output /etc/simple-ca/key-password
```

An encrypted key is an `ENCRYPTED PRIVATE KEY` block with these parameters:

- PBES2, with PBKDF2-HMAC-SHA256, 600000 iterations and a 16-byte salt, and AES-256-CBC;
- the form `openssl pkcs8 -topk8 -v2 aes-256-cbc` writes.

Keys encrypted by OpenSSL with PBES2, PBKDF2 with HMAC-SHA1 or HMAC-SHA256, and AES-128, AES-192
or AES-256 in CBC mode are read too. `openssl` reads the keys with `-passin`, for a server that
needs its key unencrypted:

```sh
openssl pkey -in web_key.pem -passin env:SIMPLE_CA_KEY_PASSWORD -out /etc/ssl/private/web_key.pem
```

`key encrypt` encrypts `ca_key.pem` and the `*_key.pem` files of the CA in the CA directory, and
`key decrypt` writes them unencrypted. With `--all`, each command converts the keys of the root
CA of the CA directory and of all its issuing CAs. The behaviour of both commands:

- a key already in the form asked for is left as it is;
- each key converted is printed, and replaced by a new file of the
  [private mode](#file-modes-and-a-shared-ca);
- keys written to a `--cert-dir` outside the CA directories are not converted.

A password is changed with `key decrypt` under the old one, then `key encrypt` under the new
one.

```sh
export SIMPLE_CA_KEY_PASSWORD_FILE=/etc/simple-ca/key-password
simple-ca key encrypt --ca-dir /tmp/ca --all
```

## File modes and a shared CA

The programs create the private files of a CA, the keys, `tokens-db.json`, `acme.json`, the
audit log and the PFX files, with the private mode, and the issuing CA directories and the
`newcerts` directories with the directory mode; a lock file gets the mode of the file it locks:

- by default, the private mode is `0600` and the directory mode `0750`;
- when `SIMPLE_CA_PRIVATE_GROUP_WRITE` is set to any value, they are `0660` and `0770`.

The mode is set when a file or a directory is created, whatever the umask, and the new file or
directory gets the owner and group of its directory when the account may give them. A key that is
converted is replaced by a new file of the private mode. `tokens-db.json`, `acme.json` and the
other files that are replaced when they change keep their mode, owner and group, as
[Locks and CRL files](directory-layout.md#locks-and-crl-files) describes. An account that cannot
give a file its owner, one that is neither its owner nor root, cannot replace it: the write fails
with a permission error and the file is left as it is.

The variable lets accounts of one group work on the same CA directory, such as `serve` running as
`simple-ca` and an administrator running `simple-ca` or `simple-ca-wif` on `SIMPLE_CA_DIR` while
`serve` runs; the locks of [Locks and CRL files](directory-layout.md#locks-and-crl-files) keep
their writes apart. Each of the accounts needs the variable. A file one of them made is replaced
by its owner or by root alone,
so the administrator runs the commands that change the files `serve` keeps, such as
`token create`, as the account of `serve` (`sudo -u simple-ca`) or as root. The directory gets
the group and the setgid bit, so the files created in it get that group, and the files that exist
get the group and its access once:

```sh
CA_DIR=/etc/simple-ca
CA_GROUP=simple-ca

chgrp -R "$CA_GROUP" "$CA_DIR"
find "$CA_DIR" -type d -exec chmod 2770 {} +
find "$CA_DIR" -type f -perm -u=w -exec chmod g+rw {} +
```

A systemd unit gets the variable from a drop-in, made with `systemctl edit simple-ca`:

```ini
[Service]
Environment=SIMPLE_CA_PRIVATE_GROUP_WRITE=1
```

## Verifying a CA tree

A CA keeps its data in stores: its settings, the colours of its pages, the profiles of the OIDC
users, the federation settings, the certificates it issued, its CRLs, its tokens, its one-time
secrets and its ACME orders. Each store has two checks:

- **compatibility**: this version reads the store, of its current format, without members it
  does not know, and with the values its loader accepts;
- **consistency**: the data of the store agrees with itself and with the other stores. The copy
  of a certificate in `newcerts` has the serial, subject and expiry of its record, the
  CRL numbers ascend and the newest is that of `crl.pem`, the JWT IDs of the tokens are unique,
  an internal token is an ACME account, the scopes, token types and SSO providers of the tokens
  are known, a secret shares its code with no other secret and no pending token of the tree, and
  every ACME order and authorization names an account of the tokens of its CA.

`serve` and a [session](#sessions-and-scripts) started on a CA tree run the compatibility checks
of every store of the root CA and its issuing CAs at start, and do not start when one fails, such
as on a tree of an earlier version that [MIGRATIONS.md](../MIGRATIONS.md) migrates. An
`oidc-users.json` that fails its check does not stop them: `serve` reports it in its log and reads
it as missing, as [OIDC sign-in](oidc.md#oidc-usersjson) describes.

`simple-ca verify` runs both checks on every store of the root CA of `--ca-dir` and of its
issuing CAs, with `serve` and the `crl create` timer stopped, since it reads the stores without
their locks. It prints a line for each CA and store, the root CA as `root CA` and an issuing CA by
its name, of the category `OK`, or a line for each problem, of the category `WARNING` for a
problem that leaves the CA working and `ERROR` for any other:

```text
OK       root CA / tokens
WARNING  servers / certificates: certificate 5E2B...: ... .../newcerts/5E2B....pem: no such file or directory
ERROR    servers / crls: ...
```

A certificate whose copy in `newcerts` is missing is a warning: the CA goes on without the copy.
A copy that does not read, or that holds another serial, subject or expiry, is an error. The
consistency of a store is checked only when the store is compatible. `verify` exits with status 1
when there is an error, and with 0 when there are only warnings.

On a terminal, `OK` is green, `WARNING` yellow, `ERROR` bold red and the CA and store bold. As Python does, the
colour is decided in this order: `SIMPLE_CA_COLORS=0` turns it off and `SIMPLE_CA_COLORS=1` on,
a non-empty `NO_COLOR` off, a non-empty `FORCE_COLOR` on, and `TERM=dumb` off; otherwise the
output gets colour when it is a terminal, on Windows a console that takes the escape codes.
`--no-color` turns it off whatever the variables say.

## Certificate page

With `--webui`, `serve` serves a web page at `/certificates/` for managing the certificates of the
root CA and all its issuing CAs; the index page links to it. It runs the commands above on a
page, and offers no file to download. Refresh loads its list again, and its settings refresh it
automatically, see [serve](serve.md). The page shows one CA at a time, chosen in the CA selector,
starting with the root CA:

- its certificates, with their status, subject, expiry and revocation, and its current CRL, with
  its number and next update, marked when overdue. The **Key** column shows a closed padlock for
  a private key in the CA directory that is encrypted, an open one for an unencrypted key, and `-`
  for none; for the root CA, the keys of its issuing CAs are shown too;
- **Search** and **Status**: the list shows the certificates holding every word of the search,
  in any letter case, in their subject, serial number, status or revocation reason, and of any of
  the statuses ticked: valid, expired or revoked. A count tells how many are shown. The search and
  the statuses are kept in the address, as `?q=` and `?status=`, the statuses separated by
  commas, so a reload or a link keeps them;
- **Show**: the fields of a certificate, as `cert show` writes them, in a dialog naming the file
  they are read from: a certificate file of the CA directory, `NAME_cert.pem`, or for the root CA
  the `ca_cert.pem` of an issuing CA, and the padlock of its private key with `encrypted` or
  `unencrypted`. A certificate that no such file holds, as one whose file a later certificate of
  the same name replaced, is read from `newcerts/{serial}.pem`; one the CA directory holds no
  file of cannot be shown;
- **Create a certificate**: a dialog of `cert create`, with the type, the subject and the other
  names, the key type, that of the CA key unless EC P-256, RSA 4096 or ML-DSA-65 is chosen, the days, and the key usages and extended key usages added to those of the type; the
  certificate and its key are written to the CA directory, and the dialog of **Download** follows;
- **Download**: for a certificate whose key is in the CA directory, left of Revoke. It makes the
  PKCS#12 file of the certificate, as `cert pfx` does, protected with a new random password. A
  dialog shows the password once and offers the file; the file is not kept on the server, and each
  Download makes a new password;
- **Sign a request**: a dialog of `cert sign`, with the type, the name of the certificate file,
  the request in PEM, the days and the usages; the certificate is written to the CA directory as
  `NAME_cert.pem`, `NAME` cleaned as `cert sign` cleans the name of the request file;
- **Revoke**: revokes a certificate, as `cert revoke` does, for the reason chosen in the dialog
  asking first;
- **Write the CRL**: writes a new CRL, as `crl create` does, valid for the days given in the dialog
  asking first.

For a CA whose key is not in its directory, the page offers no create, sign or CRL; its
certificates can still be revoked. The days start from `days.cert` and `days.crl` of
[simple-ca.json](configuration.md).

The page asks for a token made by
[token create](signing-api.md#token-create-list-renew-revoke-and-purge) with the scope `certs`, or
a [setup code](signing-api.md#one-time-setup-codes) of one, which it exchanges for the token and
shows once, and sends the token in the `Authorization` header to its API, below
`/certificates/api/`. A root CA token opens every CA; an issuing CA token opens only its own CA.
The API refuses tokens as the [token page](signing-api.md#token-page) does, with
`403 Forbidden` for a token without `certs`.
Every change is logged with the name of the token that made it.

```sh
simple-ca token create --ca-dir /etc/simple-ca --valid 720h --scope certs operator
simple-ca serve --ca-dir /etc/simple-ca --webui
```

| Request | Body | Answer |
|---|---|---|
| `GET /certificates/api/cas` | | `title`, `user`, `user_ca`, `user_token`, the token signed in with, `cas`, the CAs the token opens, `types`, `names`, the name rules of each type, `reasons` and `defaults`, `days` and `crl_days` |
| `GET /certificates/api/certs?ca=CA` | | `certs`, each with `serial`, `subject`, the attributes of its subject as type and value pairs, `status`, `expires`, `revoked`, `reason` and `has_key`, true when the CA directory holds the key of the certificate; `crl`, with `number`, `next_update` and `overdue`, or null |
| `GET /certificates/api/certs/show?ca=CA&serial=SERIAL` | | `file`, the file holding the certificate, relative to the CA directory; `certificate`, its content, as `cert show` shows it: `subject` and `issuer`, as type and value pairs, `serial`, `not_before`, `not_after`, `validity` (`valid`, `not yet valid` or `expired`), `signature_algorithm`, `key` (`algorithm`, with `bits` or `curve`), `ca`, `path_length`, absent when unlimited, `key_usage`, `ext_key_usage`, `dns_names`, `ip_addresses`, `email_addresses`, `uris`, `registered_ids`, `subject_key_id`, `authority_key_id`, `ca_issuers`, `ocsp`, `crl_distribution_points` and `sha256_fingerprint`, the serial, the key IDs and the fingerprint in hex, a field the certificate does not have left out; `404 Not Found` when no file holds it |
| `POST /certificates/api/certs` | `ca`, `type`, `key_type`, optional, `rsa`, `ec` or `mldsa65`, the type of the CA key without it, `subject`, `sans`, `days`, `ku`, `eku` | `201 Created`, `subject`, `serial` |
| `POST /certificates/api/certs/sign` | `ca`, `type`, `name`, `csr`, `days`, `ku`, `eku` | `201 Created`, `file`, the name of the certificate file |
| `POST /certificates/api/certs/pfx` | `ca`, `serial` | `file`, the name of the PKCS#12 file; `password`, a new random password; `pfx`, the file, base64 encoded; `404 Not Found` when no certificate file with a key holds the certificate |
| `POST /certificates/api/certs/revoke` | `ca`, `serial`, `reason` | `serial` |
| `POST /certificates/api/crl` | `ca`, `days` | `ca` |

`CA` is the name of an issuing CA, or empty for the root CA. The API takes no defaults: `type`,
`subject` and `days` of a create, `type`, `name`, `csr` and `days` of a sign, `serial` of a revoke
and `days` of a CRL are given, and a field a request does not use is `400 Bad Request`; the page
fills in the defaults of the commands. A create whose certificate and key files exist already is
`409 Conflict`, as `cert create` refuses it; a sign replaces the `NAME_cert.pem` of an earlier
certificate, as `cert sign` does, and refuses the name `ca`. A revoke of a certificate revoked
already is `400 Bad Request`.

## Sessions and scripts

`simple-ca console` runs a session of commands in one process. On a terminal, it reads them at a
prompt, with line editing, history and Tab completion. Otherwise, it runs the lines of its standard
input as a script, `simple-ca console < commands.txt`. `simple-ca` without arguments prints its
usage.

A line is a group and its command, as on the command line, without `simple-ca`, which may also be
left in front, then the options and the arguments of the command. Every command of the command line
is accepted but `serve`, which runs on its own, and `console`, and the session adds the group `context`, with
`use` as the short form of `context use`. `help` lists the commands, `help GROUP` or `GROUP help`
the commands of a group, `help GROUP COMMAND` or `GROUP COMMAND help` the options of a command as
`NAME=VALUE`, and `exit` or `quit` ends the session. Blank lines and lines starting with `#` are
skipped.

```text
simple-ca:root> context use servers
simple-ca:servers> cert create web.example.com www.example.com days=30
simple-ca:servers> cert pfx web password=secret
simple-ca:servers> exit
```

### The syntax of a line

- **Options** are `NAME=VALUE`, the name of the option without dashes, with no white space around
  `=`: `days=30`, not `days = 30`. A repeated option is given once for each value, a boolean one as
  `NAME=true`. Options and arguments may come in any order; a word starting with `-` is an error.
- **Words** are separated by white space.
- **Quotes:** `"..."` holds any character but `"`, so `'` too, and `'...'` any character but `'`,
  so `"` too: `subject="CN=My Host, O=Example"`, `note='say "hi"'`. An empty value is `""`. Nothing
  is escaped, so a backslash is a backslash, `out="C:\certs\web.pfx"`, and quoted and unquoted
  parts next to each other join into one word: `"it's"' "quoted"'` is `it's "quoted"`.
- **`ca-dir`** is not an option of a line; the [context](#contexts) is the CA of the commands, and
  `console --ca-dir DIR` starts the session on the CA in `DIR`.

### At the prompt

- **Editing:** the arrow keys, Home and End move in the line, and up and down recall earlier
  lines.
- **History:** the lines are kept in `$HOME/.simple-ca_history`, or the file of
  `SIMPLE_CA_HISTORY`, mode 0600, the last 500 of them.
- **Tab** completes the groups and their commands, also after `help`, and the option names of a
  command as `NAME=`; after `context use` and `use` the issuing CAs, after `context set` and
  `context add` the option names of every command, and after `context delete` the options of the
  context. Values are not completed; with several matches, it lists them.
- **Ending:** Ctrl-D, Ctrl-C, `exit` and `quit` end the session. Ctrl-C while a command runs
  ends simple-ca too.
- **Errors:** a failing command prints its error, and the session goes on.
- **Password:** with [encrypted private keys](#encrypted-private-keys), the password is asked
  once, for the whole session.

### Contexts

Each CA of the hierarchy, the root CA and its issuing CAs, is a context, and the commands of a
session work on the CA of the active one. The prompt names it, `simple-ca:root>` or
`simple-ca:NAME>`. The directory of the active CA is the working directory of the session, so a
relative path given to a command is a path in that directory, and `cert pfx`, `cert revoke` and
`cert show` select a certificate of that CA by its `{name}`, file name or serial number, as in
[Selecting a certificate](#selecting-a-certificate).

- **Start:** a session started in a root CA directory works on the root CA, and one started in an
  issuing CA directory on that issuing CA; the directory is `--ca-dir` of `console`, else
  `SIMPLE_CA_DIR`, else the working directory.
- **Outside a CA:** the session has no hierarchy, with the prompt `simple-ca>`, until `ca create`
  makes the root CA in that directory. A CA directory holds `ca_cert.pem`, `ca_key.pem` and
  `certificates-db.json`; a directory with a copy of `ca_cert.pem` alone is not one.
- **Another hierarchy:** `context use DIR` works on the CA in the directory `DIR`, in the hierarchy
  of its root CA.

A context also holds values of options, which a command on its CA takes for the options it is not
given. They are kept in `simple-ca.json` of the root CA, as described in
[configuration](configuration.md), and apply on the command line too.

```text
context list                             # the CAs of the hierarchy, root first, the active one marked *
context use servers                      # work on the issuing CA servers
use servers                              # the same, the short form of context use
context use                              # work on the root CA
context use DIR                          # work on the CA in DIR, in the hierarchy of its root CA
context set valid=45d                    # valid=45d for this CA, replacing the values held
context set domain=a.example domain=b.example  # both values of a repeated option
context add domain=example.org           # one more value of a repeated option
context delete domain=example.org        # one value of an option
context delete domain valid              # the options, with all their values
context show                             # the values, as NAME=VALUE
```

The `context` group is known in a session alone, not on the command line. An option name is the
kebab-case name without the dashes, such as `valid` or `otc-valid`. A value is checked by the
command that takes it, so `context set days=abc` fails the next command with `days`. `ca-dir` is
not a value: `context use` switches the CA. An option on the line wins over the context, and the
context over the option's default and its environment variable. A command without the option
ignores the value.

### Scripts

A script runs its lines in order and stops at the first failing one, naming its line, with the
exit status of that command: 2 for a wrong command line, else 1. Its commands read no standard
input, which holds the script, so `cert sign` needs `force=true`, and the password comes from
`SIMPLE_CA_KEY_PASSWORD` or `SIMPLE_CA_KEY_PASSWORD_FILE`.

```sh
CA_DIR=/tmp/ca

simple-ca console --ca-dir "$CA_DIR" <<'EOF'
# Two server certificates of the issuing CA servers.
context use servers
context set days=30
cert create web.example.com
cert create mail.example.com
EOF
```

## Example

```sh
mkdir -p /tmp/ca
simple-ca ca create --ca-dir /tmp/ca "My Root CA"
simple-ca ca create --ca-dir /tmp/ca --issuing-ca servers "My Servers CA"

export SIMPLE_CA_DIR=/tmp/ca/servers

simple-ca cert create web.example.com www.example.com 192.168.1.1
simple-ca cert create alice.example.com
simple-ca cert pfx --password s3cr3t web

simple-ca cert revoke alice
simple-ca crl create

simple-ca ca show
simple-ca cert show web
simple-ca cert show /tmp/ca/servers/web_cert.pem
simple-ca cert list --revoked
simple-ca cert list --ca-dir /tmp/ca
```
