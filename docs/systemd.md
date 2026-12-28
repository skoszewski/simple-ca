---
title: systemd
---

`src/systemd/` holds units for a CA in `/etc/simple-ca` and the executable in
`/usr/local/bin/simple-ca`, both run as the user `simple-ca`:

- `simple-ca.service` runs `serve` on `127.0.0.1`, port 8080, with write access to
  `/etc/simple-ca` for [ACME](acme.md), the [signing API](signing-api.md), the
  [pages](#token-certificate-and-audit-pages) and `audit.log`, and with access to the Unix socket
  of the journal; `SIMPLE_CA_TLS_CERT` and `SIMPLE_CA_TLS_KEY`, set with
  `systemctl edit simple-ca.service`, serve it over HTTPS;
- `simple-ca-crl.service` runs `crl create --all`, for the root CA in `/etc/simple-ca` and its
  issuing CAs;
- `simple-ca-crl.timer` starts `simple-ca-crl.service` daily, and on boot when a run was missed.

`src/systemd/simple-ca-lego.service` and `src/systemd/simple-ca-lego.timer` are for a client of
the ACME server instead: they get and renew the certificate of its host daily with lego and
`examples/simple-ca-lego.sh`; their installation is in [ACME](acme.md#renewing-with-systemd).

```sh
sudo install -m 755 simple-ca /usr/local/bin/simple-ca
sudo useradd --system --home-dir /etc/simple-ca --no-create-home \
  --shell /usr/sbin/nologin simple-ca
sudo install -d -o simple-ca -g simple-ca -m 750 /etc/simple-ca
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca \
  --ca-url http://ca.example.com:8080 "My Root CA"
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca --issuing-ca servers "My Servers CA"
sudo cp src/systemd/simple-ca.service src/systemd/simple-ca-crl.service src/systemd/simple-ca-crl.timer \
  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now simple-ca.service simple-ca-crl.timer
```

The CRL is renewed daily, well within `days.crl`, 30 days by default. Other settings, such as
the port, are changed with `systemctl edit simple-ca.service`.

## Debian package

The package that `make deb` writes to `dist/`, described in
[Development](development.md#debian-packages), installs as follows; the
[releases](https://github.com/skoszewski/simple-ca/releases) hold it for amd64 and arm64,
`simple-ca_X.Y.Z-1_<arch>.deb`:

- `simple-ca`, `request-cert`, `token-setup`, `request-token`, `simple-ca-wif` and
  `simple-ca-trust` in `/usr/bin`;
- `simple-ca.service`, `simple-ca-crl.service` and `simple-ca-crl.timer`, the units above, with
  `/usr/bin/simple-ca`; they are neither enabled nor started;
- the system user and group `simple-ca`;
- `/etc/simple-ca`, owned by `simple-ca` with mode 750, when it does not exist.

The CA is created as above, and then the units are enabled:

```sh
DEB=dist/simple-ca_X.Y.Z-1_amd64.deb
CA_URL=http://ca.example.com:8080
sudo dpkg -i "$DEB"
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca --ca-url "$CA_URL" "My Root CA"
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca --issuing-ca servers "My Servers CA"
sudo systemctl enable --now simple-ca.service simple-ca-crl.timer
```

`sudo dpkg -i NEW.deb` installs a newer package and restarts `simple-ca.service` and
`simple-ca-crl.timer` when they run. `sudo dpkg --remove simple-ca` stops them. `dpkg --purge simple-ca`
removes the user and group `simple-ca` but leaves `/etc/simple-ca`, with the keys and certificates of
the CA.

## RPM package

The package that `make rpm` writes to `dist/`, described in
[Development](development.md#rpm-packages), installs on Fedora as follows; the
[releases](https://github.com/skoszewski/simple-ca/releases) hold it for x86_64 and aarch64,
`simple-ca-X.Y.Z-1.<dist>.<arch>.rpm`:

- the programs and the units of the [Debian package](#debian-package), the units neither enabled
  nor started;
- the system user and group `simple-ca`, from `/usr/lib/sysusers.d/simple-ca.conf`;
- `/etc/simple-ca`, owned by `simple-ca` with mode 750, when it does not exist.

The packages are not signed. The CA is created as above, and then the units are enabled:

```sh
RPM=dist/simple-ca-X.Y.Z-1.fc45.x86_64.rpm
CA_URL=http://ca.example.com:8080
sudo dnf install "./$RPM"
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca --ca-url "$CA_URL" "My Root CA"
sudo -u simple-ca simple-ca ca create --ca-dir /etc/simple-ca --issuing-ca servers "My Servers CA"
sudo systemctl enable --now simple-ca.service simple-ca-crl.timer
```

`sudo dnf upgrade ./NEW.rpm` installs a newer package and restarts `simple-ca.service` when it
runs. `sudo dnf remove simple-ca` stops and disables the units, and leaves the user and group
`simple-ca` and `/etc/simple-ca`, with the keys and certificates of the CA.

## Encrypted keys

With [encrypted private keys](usage.md#encrypted-private-keys), both services need the
password, since neither has a terminal to ask at. `password` makes it in a file readable by
root alone, and `key encrypt` encrypts the keys with it:

```sh
sudo simple-ca password --output /etc/simple-ca-key-password
sudo -u simple-ca env SIMPLE_CA_KEY_PASSWORD="$(sudo cat /etc/simple-ca-key-password)" \
  simple-ca key encrypt --ca-dir /etc/simple-ca --all
```

A credential passes the file to each service, in a drop-in of each, made with
`sudo systemctl edit simple-ca.service` and `sudo systemctl edit simple-ca-crl.service`:

```ini
[Service]
LoadCredential=key-password:/etc/simple-ca-key-password
Environment=SIMPLE_CA_KEY_PASSWORD_FILE=%d/key-password
```

## Log and audit records

`serve` sends every record of its [log](serve.md), its start, pages, warnings, errors, requests
and [audit records](audit.md), to the systemd journal by its native protocol, besides writing
the audit records to `audit.log`. Each key is a journal field named `SIMPLE_CA_` and the key in
upper case, with `PRIORITY` `3` for an error, `4` for a warning or `6` otherwise and
`SYSLOG_IDENTIFIER=simple-ca`, as
described under [the journal and containers](audit.md#the-journal-and-containers):

```sh
journalctl -u simple-ca SIMPLE_CA_EVENT=cert.issue
```

## Token, certificate and audit pages

`simple-ca.service` runs `serve` on `127.0.0.1` and without `--webui`: the other hosts reach
neither the CA nor the pages until a drop-in, made with `sudo systemctl edit simple-ca.service`,
gives `serve` the address of the host and `--webui`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/simple-ca serve --ca-dir /etc/simple-ca --address 0.0.0.0 --port 8080 --webui
```

After `sudo systemctl restart simple-ca`, the [token page](signing-api.md#token-page), the
[certificate page](usage.md#certificate-page) and the [audit page](audit.md#the-audit-page) are at
`http://pki.example.com:8080/tokens/`, `http://pki.example.com:8080/certificates/` and
`http://pki.example.com:8080/audit/`. They ask for a token; this command makes the first one, with
the scopes of the three pages:

```sh
sudo -u simple-ca simple-ca token create --ca-dir /etc/simple-ca --valid 720h \
  --scope tokens --scope certs --scope audit admin
```

Over plain HTTP the tokens cross the network in clear. To serve the pages over HTTPS, make a
certificate of the host and name it and its key in a drop-in, made with
`sudo systemctl edit simple-ca.service`, then restart the service; the browsers that open the
pages then trust the root CA certificate, `/etc/simple-ca/ca_cert.pem`, for example with
[simple-ca-trust](trust.md):

```sh
sudo -u simple-ca simple-ca cert create --ca-dir /etc/simple-ca --cert-dir /etc/simple-ca \
  pki.example.com
```

```ini
[Service]
Environment=SIMPLE_CA_TLS_CERT=/etc/simple-ca/pki_cert.pem
Environment=SIMPLE_CA_TLS_KEY=/etc/simple-ca/pki_key.pem
```

An encrypted key needs its own password, which is not that of the CA keys:
`Environment=SIMPLE_CA_TLS_KEY_PASSWORD_FILE=` names its file.
