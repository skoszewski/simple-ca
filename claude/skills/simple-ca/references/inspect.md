# Inspecting, verifying and trusting

## Contents

- Certificates and CAs
- Verifying with openssl
- Tokens and other JWTs
- Trusting the CA on a machine

## Certificates and CAs

```sh
simple-ca cert show [--ca-dir DIR] CERT       # a PEM or DER file; every certificate of a PEM file
simple-ca ca show [--ca-dir DIR]              # the CA: fields, counts, current CRL, issuing CAs
simple-ca cert list [--ca-dir DIR] [--valid] [--revoked] [--expired]
```

`cert show` of a file needs no CA directory, so it works on a client too; `cert show ca_bundle.pem`
shows the whole chain. `CERT` may also be a file name in the CA directory, the `{name}` of a
`{name}_cert.pem` there, or a serial number in hex, which need the CA directory. It prints subject,
issuer, serial, validity and status, key (ML-DSA-65 is named), CA and path length, key
usages, SANs, key IDs, AIA and CRL URLs and the SHA-256 fingerprint, and `Private key: ENC`,
`PLAIN` or `-` for `NAME_key.pem` beside a `NAME_cert.pem`. `ca show` prints the root CA
fingerprint that clients compare before trusting a downloaded bundle. `cert list` lists status,
expiry, revocation and reason, key, serial and subject (times in the local time zone, `TZ`).

## Verifying with openssl

openssl checks what simple-ca produced; it does not replace a simple-ca step.

```sh
openssl verify -CAfile ca_bundle.pem web_cert.pem
openssl verify -crl_check -CRLfile crl.pem -CAfile ca_bundle.pem web_cert.pem
openssl x509 -in web_cert.pem -noout -ext subjectAltName
openssl crl -in crl.pem -noout -text
```

`ca_bundle.pem` works with `-CAfile` on Linux, macOS and Windows without hash links. For a
certificate of an issuing CA, the CRL to check is that issuing CA's, `URL/NAME/crl.pem`. A
revocation shows in the CRL only after `crl create`.

## Tokens and other JWTs

```sh
simple-ca token describe [--ca-dir DIR] [--json] NAME
simple-ca token describe [--ca-dir DIR | --ca-bundle FILE | --ca-url URL [--local]] [--json] FILE | --stdin
```

- An argument with a `.` or `/` is a `FILE` (`./deploy` is a file); any other is a token `NAME`
  of the CA of `--ca-dir`.
- `FILE` or `--stdin` alone: decodes the JWT, shows name, scopes and times, and notes that the
  signature is not checked.
- `--ca-dir`: checks the signature against that CA and reads the entry from its `tokens-db.json`;
  a token renewed, revoked or removed there is shown as refused.
- `--ca-bundle FILE`: checks against each CA of the file and names the signer.
- `--ca-url URL`: asks `serve`; `--local` checks against `URL/jwks.json` without sending the token.
- Other JWTs (from `token issue`, or an ID token of another issuer) are described by issuer,
  subject, audience, ID, status from `exp`, times, other claims, algorithm and key ID.
- `--json` prints the same description as JSON.

Use the description, never the token value, when reporting a token to the user.

## Trusting the CA on a machine

```sh
simple-ca-trust add    [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure]]
                       [--fingerprint SHA256]
simple-ca-trust remove [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure]
                       | --fingerprint SHA256]
simple-ca-trust list   [--user | --machine]
```

- On a machine without the CA, give `--ca-url URL` (the program downloads `ca_bundle.pem` from
  `serve`; `--insecure` downloads without verifying the server's certificate, so compare the
  fingerprint), or download `URL/ca_bundle.pem` (or `/ca_cert.pem`) and pass
  it with `--file`. `add` prints the fingerprint of the root CA and asks `Add this root CA? [y/N]`.
  With `--fingerprint`, given the root fingerprint from `simple-ca ca show` or the Info dialog of
  the index page of `serve`, it adds nothing unless the root CA matches; use it for a downloaded
  bundle and in scripts.
- The file must hold one root CA, which may be alone, and only CA certificates that root signed;
  the issuing CAs are verified against the root by key identifiers.
- `simple-ca-trust` of this form runs on Linux. Windows (`trust/windows`) and macOS 15 or later
  (`trust/macos`) have programs of their own in the simple-ca release; on an iPhone, iPad or Mac
  `URL/trust.mobileconfig` is the trust profile to install.
- `--user` is the default on Windows and macOS; `--machine` changes the store of all users and
  needs Administrator or root (`sudo` on macOS). Linux has only the machine store.
- Linux writes `simple-ca-<16 hex digits>.crt` into `/usr/local/share/ca-certificates/` and runs
  `update-ca-certificates` (Debian, Ubuntu), or `/etc/pki/ca-trust/source/anchors/` with
  `update-ca-trust extract` (Fedora, RHEL). Firefox and other NSS stores are not changed.
- macOS: trusting in the user's settings asks for the password in a dialog, so it does not work
  over SSH; use `--machine` with `sudo` there.
- Changing a trust store is a system change: confirm with the user which store first.

```sh
curl -fsSO https://pki.example.com:8443/ca_bundle.pem
simple-ca-trust add --machine --file ca_bundle.pem --fingerprint "$FINGERPRINT"
```

When `serve` runs on a certificate of this same CA, the download cannot be verified by TLS yet.
Then the fingerprint from the CA host is what makes the bundle trustworthy: get it from the
operator, not from the same server, and pass it with `--fingerprint`.
