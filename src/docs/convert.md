---
title: Converting an openssl ca directory
---

A CA directory of an earlier version of simple-ca holds the database of `openssl ca`:
`index.txt`, `index.txt.attr`, `crlnumber` and, made with `ca create --write-conf`, `openssl.cnf`.
simple-ca and simple-ca-lite keep their database in `certificates-db.json` and `crl-db.json`, as
[Directory layout](directory-layout.md#certificate-database) describes, and refuse a CA tree in
which a CA directory holds `index.txt` and no `certificates-db.json`:

```text
"/srv/ca/servers" holds index.txt of openssl ca and no certificates-db.json: the CA directory is
not converted; convert it with go run simple-ca-convert.go --ca-dir "/srv/ca" in
src/cmd/simple-ca-convert
```

`simple-ca-convert` converts such a tree. It is a Go program in `src/cmd/simple-ca-convert` of the
source of simple-ca, run from its source with a Go toolchain; no package or archive holds it. It
does not need OpenSSL.

## Running it

Stop `serve` and the timer of `crl create`, if any, so that nothing writes the CA tree while it is
converted. Then, in the source of the version of simple-ca that is installed:

```sh
cd src/cmd/simple-ca-convert
go run simple-ca-convert.go --ca-dir /srv/ca
```

```text
go run simple-ca-convert.go [--ca-dir DIR]
```

`--ca-dir` is a CA directory of the tree, the root CA or an issuing CA, else `SIMPLE_CA_DIR`, else
the working directory. The program converts the root CA and each CA directory under it that holds
one of the files of `openssl ca`, and prints a line for each:

```text
/srv/ca: 12 certificates, 0 without key data, next CRL number 8; index.txt renamed to index.txt.converted, index.txt.attr renamed to index.txt.attr.converted, crlnumber renamed to crlnumber.converted
/srv/ca/servers: 40 certificates, 1 without key data, next CRL number 31; index.txt renamed to index.txt.converted, index.txt.attr renamed to index.txt.attr.converted, crlnumber renamed to crlnumber.converted, openssl.cnf removed
```

A tree without such files prints `nothing to convert in "DIR"`. The exit status is 0 when the tree
is converted or has nothing to convert, 1 on an error and 2 on wrong arguments. The files the
program writes are owned and readable as `index.txt` was; it is run by the account that owns the
CA directories, or by root.

## What it writes

For each CA directory, `certificates-db.json` holds a record of each line of `index.txt`, in the
same order:

- the status `V` and `E` become `valid`, and `R` `revoked`; an expired certificate is shown as
  expired by its `expires`, as before;
- the dates, UTCTime or GeneralizedTime, become RFC 3339 times in UTC;
- the serial is written in upper-case hex of even length, `abc` as `0ABC`;
- the file name field of `index.txt` is left out;
- `keyid` and `key_sha256` are taken from the certificate with that serial: its copy in
  `newcerts`, else the `ca_cert.pem` of a CA directory below, else a `*_cert.pem` of the CA
  directory. A certificate found in none of them is counted as without key data, and its record
  has neither.

The reasons of the revocations are kept, in the letter case of
[cert revoke](usage.md#cert-revoke-and-crl-create). The reasons `openssl ca` writes for
`-crl_hold`, `-crl_compromise` and `-crl_CA_compromise` become reasons of their own, and the field
that follows them is left out:

| `index.txt` | `certificates-db.json` |
|---|---|
| `holdInstruction` | `certificateHold` |
| `keyTime` | `keyCompromise` |
| `CAkeyTime` | `CACompromise` |

`crl-db.json` holds a record of `crl.pem`, its number, `thisUpdate`, `nextUpdate` and the number of
its entries, so the next CRL gets the number `crlnumber` held. A CA directory without `crl.pem` gets
an empty list, and its next CRL the number 1.

`index.txt`, `index.txt.attr` and `crlnumber` are then renamed to `NAME.converted`, and
`openssl.cnf` is removed. The `newcerts` directory and every PEM file stay as they are.

## Errors

The program reads and checks every CA directory of the tree before it writes anything, so an
error leaves the whole tree as it was. It refuses:

- a line of `index.txt` without six fields, with a status other than `V`, `R` and `E`, with a date
  or serial it cannot read, with an unknown reason, or with a serial of an earlier line;
- a `crlnumber` that is not the number of `crl.pem` plus one, or, without `crl.pem`, other than 1;
- a `NAME.converted` file beside the file `NAME` it would be renamed from;
- a `certificates-db.json` or `crl-db.json` that differs from the one the conversion makes.

It holds the locks of the files of the old and the new database of every CA it converts while it
runs. A run that stops after it wrote the JSON files is completed by the next run, which finds the
same files and renames the rest.
