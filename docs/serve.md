---
title: serve
---

Serves the certificates and CRLs of the root CA of the CA directory, and of all its issuing CAs,
over HTTP, until it is stopped with Ctrl-C or `SIGTERM`, which `systemctl stop` sends; see
[Stopping serve](#stopping-serve). `--address` is the address of the interface it
listens on, `127.0.0.1` by default and `0.0.0.0` for all interfaces (`::` also works), and
`--port` the TCP port, 8080 by default. With `--tls-cert` and `--tls-key`, PEM files of a
certificate chain and its key, it serves HTTPS instead, as [ACME](acme.md) clients require; the
certificate can be one of the CA itself. Without them, `SIMPLE_CA_TLS_CERT` and
`SIMPLE_CA_TLS_KEY` name the two files; either way, the two are given together. When the key or
a CA key is [encrypted](usage.md#encrypted-private-keys), `serve` gets the password at start,
from `SIMPLE_CA_KEY_PASSWORD`, else the file of `--key-password-file` or
`SIMPLE_CA_KEY_PASSWORD_FILE`, else at the prompt of its terminal, and does not start without it
(`crl create` takes `--key-password-file` too). Before that, it runs the
[compatibility checks](usage.md#verifying-a-ca-tree) of every store of the CAs, and does not
start on a store this version does not read, except `oidc-users.json`, which it
reports in its log and [reads as missing](oidc.md#oidc-usersjson). The TLS key has a password of its own, since its
certificate may not be one of the CA: from `SIMPLE_CA_TLS_KEY_PASSWORD`, else the file of
`--tls-key-password-file` or `SIMPLE_CA_TLS_KEY_PASSWORD_FILE`, else the prompt, the variable and
a file never together; the password of the CA keys is never used for it. `serve` writes its records to the standard error, or
to the systemd journal it runs under, or as a [Windows service](windows-service.md) to the Windows
Event Log; with `--log-file FILE`, it appends them to the file instead. With `--site`, it serves the guides of `simple-ca`, the
release archives and the apt and dnf repositories of a [site](#site), or links to them on another web server.

Over HTTPS, the key exchange is the default of Go's `crypto/tls`, which includes the hybrid
post-quantum key exchanges X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, used with
every client that offers one of them. The Go client programs, such as `request-cert` and `request-token`, offer them too.
`GODEBUG=tlsmlkem=0` in the environment of `serve` turns all three off, and `GODEBUG=tlssecpmlkem=0`
the last two. A certificate with an ML-DSA-65 key serves TLS 1.3 to clients that verify ML-DSA,
such as those of Go 1.27 or later, but not to web browsers.

With `--webui`, it also serves the [token page](signing-api.md#token-page) at `/tokens/`, the
[certificate page](usage.md#certificate-page) at `/certificates/`, the
[audit page](audit.md#the-audit-page) at `/audit/` and the [secret page](secrets.md#secret-page)
at `/secrets/`. They need a token with the scope `tokens`, `certs`, `audit` or `secrets`, and
without a token send the browser to the index page, which signs in with a token or with the
[OIDC sign-in](oidc.md) when `simple-ca.json` sets it up. Over
plain HTTP, the tokens cross the network in clear, which `serve` mentions at start for an address
other than a loopback one; `--tls-cert` and `--tls-key` serve the pages over HTTPS where that
matters. The names `help`, `docs`, `tokens`, `certificates`, `audit`, `secrets`, `downloads`,
`apt` and `dnf` cannot be issuing CA names, because the pages use those paths.

The index page draws the links of its header from `/api/links`. A request without a token gets
those of the public pages: "Documentation" first when `--site` is a directory, then "Set up a
token", "Get a secret" and "Describe a token". A request with a valid token of the root CA or an issuing CA as
its bearer token, used from a client the token allows, also gets "Tokens", "Certificates",
"Secrets" and "Audit log", always the last link, with `--webui`, the name of the token, and its
attributes in `user_token`, as the token page lists a token, which the name on the index page
opens in a dialog; with the scope `self-cert` it also gets "Get my certificate", `/self-cert`, with
`self_cert: true`. A refused token is answered as the pages answer it, and
counts as a [refused credential](signing-api.md#refused-credentials). With `--webui`, the index
page has a Login button where it shows who is signed in. It opens the login dialog of the pages:

- **Login with token:** takes a token, or a setup code, which is exchanged and its token shown
  once.
- **Cancel:** closes the dialog.

When `simple-ca.json` sets up the [OIDC sign-in](oidc.md), the index page has a second button,
Login with SSO, which opens a dialog with a button for each SSO provider and a Cancel button.

The token is kept for the browser tab, which the pages share, and Sign out forgets it.

The token, certificate, audit and secret pages have a Refresh button and a Settings button after
the signed-in user and Sign out. Refresh loads the CAs and the list of the page again, keeping the CA, the
search, the filters and the columns chosen. Settings turns the automatic refresh on or off and
chooses its interval: 30 seconds, 1 minute, 2, 5 or 10 minutes. It is on, every minute, until
changed; the browser keeps the setting for all the pages, and the pages open in other tabs follow
it. The automatic refresh waits while a dialog or a chooser is open, while the login dialog asks
for a token, and while the tab is hidden; a tab shown again refreshes once the interval since the
last refresh is over. The index page is drawn by `serve`, and a reload of the page refreshes it.

`serve` logs in one format, the lines of key=value pairs of its [audit records](audit.md), each
starting with `time=` and `event=`: the failure that stops it or keeps it from starting, as
`serve.error`, the start, with the version, the root CA, the origin and
whether requests are logged, a `serve.page` record for each page with its URL, warnings, errors,
the audit records, the stop, `serve.stop` with the root CA and the signal as its `cause`, and, with `--request-log` or `serve.request_log` of
[simple-ca.json](configuration.md), an `http.request` record of each request with its method,
path, cut to 256 bytes followed by `...`, status and client. The log goes to the systemd journal
when `serve` runs under systemd, else to the standard error; the audit records also go to the audit
log.

`serve` answers a request of a browser from another origin that is not a `GET`, `HEAD` or `OPTIONS`
with `403 Forbidden`, before anything else: one with a `Sec-Fetch-Site` header other than
`same-origin` or `none`, or without it, one whose `Origin` header names another host. Clients that
are not browsers send neither header.

```text
time=2026-11-03T21:07:02.529Z event=serve.start version=v1.9.0 root=/etc/simple-ca origin=http://127.0.0.1:8080 request_log=true
time=2026-11-03T21:07:02.529Z event=serve.page page=index url=http://127.0.0.1:8080/
time=2026-11-03T21:07:03.565Z event=http.request method=GET path=/ca_cert.pem status=200 client=127.0.0.1
```

Behind a reverse proxy, `--trusted-proxy` (an address or a prefix; it may be specified multiple
times) names the proxies whose `X-Forwarded-For` header gives the client of a request: the client
that the tokens of the [signing API](signing-api.md) and of the pages and the setup codes are
limited to, that [ACME](acme.md) and the [OIDC sign-in](oidc.md) see, that refused credentials
are [counted for](signing-api.md#refused-credentials), and that the log and the audit records
name; without it, `serve.trusted_proxies` of [simple-ca.json](configuration.md) does.
For a request from a trusted proxy, the client is the last address of `X-Forwarded-For` that is
not a trusted proxy, so an address a client puts in the header itself is not taken. The header
of any other peer is not read, and without trusted proxies the client is always the address the
request comes from.

The `X-Forwarded-Proto` header of a trusted proxy gives the scheme the client used, so that a
proxy that terminates HTTPS and forwards plain HTTP to `serve` gets `https://` URLs on the index
page, in the [ACME](acme.md) directory and on the apt and dnf pages: its last value, `http` or `https`,
is taken. Without it, and for any other peer, the scheme is `https` when `serve` itself serves
HTTPS, and `http` otherwise. nginx sends the header with
`proxy_set_header X-Forwarded-Proto $scheme;`.

```sh
simple-ca serve --ca-dir /etc/simple-ca --trusted-proxy 127.0.0.1
```

| URL | File | Content type |
|---|---|---|
| `/` | an index page of the CAs, with links to their files | `text/html` |
| `/ca_cert.crt` | `ca_cert.pem` of the root CA, as DER | `application/pkix-cert` |
| `/ca_cert.pem` | `ca_cert.pem` of the root CA | `application/x-pem-file` |
| `/crl.crl` | `crl.pem` of the root CA, as DER | `application/pkix-crl` |
| `/crl.pem` | `crl.pem` of the root CA | `application/x-pem-file` |
| `/ca_bundle.pem` | `ca_bundle.pem` | `application/x-pem-file` |
| `/ca_bundle.p7b` | the certificates of `ca_bundle.pem`, as PKCS#7 | `application/x-pkcs7-certificates` |
| `/trust.mobileconfig` | the certificates of `ca_bundle.pem`, as an Apple configuration profile | `application/x-apple-aspen-config` |
| `/NAME/...` | the same four files of the issuing CA `NAME` | |
| `/NAME`, `/NAME/` | a redirect (`302 Found`) to `/#NAME`, the index page with the dialog of the issuing CA `NAME` | |
| `/acme/directory` | the ACME directory of the root CA, see [ACME](acme.md) | `application/json` |
| `/NAME/acme/directory` | the ACME directory of the issuing CA `NAME` | `application/json` |
| `/api/sign` | the [signing API](signing-api.md) of the root CA, `POST`; `GET` is `405 Method Not Allowed`, with `Allow: POST` | `application/json` |
| `/NAME/api/sign` | the signing API of the issuing CA `NAME`, `POST` | `application/json` |
| `/api/crl` | the CRL of the root CA, or all the CRLs, made for a token with the scope `crl`, `POST`, see [CRLs](signing-api.md#crls) | `application/json` |
| `/NAME/api/crl` | the CRL of the issuing CA `NAME`, `POST` | `application/json` |
| `/sign` | the [signing form](signing-api.md#signing-form) of the root CA | `text/html` |
| `/NAME/sign` | the signing form of the issuing CA `NAME` | `text/html` |
| `/token-setup` | the exchange of a [setup code](signing-api.md#setup-code-exchange) for its token | `text/html` |
| `/api/token-setup` | the exchange of a setup code, `POST` | `application/json` |
| `/get-secret` | "Get a secret", the value of a [one-time secret](secrets.md#get-a-secret) shown once to the holder of its code | `text/html` |
| `/api/get-secret` | the value of a one-time secret for its code, `POST` | `application/json` |
| `/api/links` | the links of the index page: the public pages, and with a valid bearer token also the pages of `--webui`, with the name and the attributes of the token | `application/json` |
| `/token-describe` | the attributes of a token pasted into it, see [Describe a token](signing-api.md#describe-a-token) | `text/html` |
| `/api/token-describe` | the attributes of a token and the CA that signed it, `POST` | `application/json` |
| `/api/federation-token` | a JWT of the token type of a token of the root CA with the scope `federate`, `POST`, see [Federation tokens](signing-api.md#federation-tokens) | `application/json` |
| `/NAME/api/federation-token` | the same for a token of the issuing CA `NAME` | `application/json` |
| `/.well-known/openid-configuration` | the OpenID Connect discovery document of the tokens of the root CA, `404 Not Found` without an issuer, see [Workload identity federation](workload-identity.md) | `application/json` |
| `/jwks.json` | the JSON Web Key Set verifying the tokens of the root CA, `404 Not Found` without an issuer | `application/json` |
| `/NAME/.well-known/openid-configuration`, `/NAME/jwks.json` | the same of the issuing CA `NAME` | `application/json` |
| `/api/oidc` | the settings of the default provider of the [OIDC sign-in](oidc.md), `404 Not Found` when it is off, `502 Bad Gateway` when the discovery document of the provider cannot be read | `application/json` |
| `/api/sso` | the settings of the SSO providers of the [OIDC sign-in](oidc.md#sso-providers), a list; `404 Not Found` when it is off, `502 Bad Gateway` when no discovery document can be read | `application/json` |
| `/api/oidc-token` | the exchange of an ID token for the token of its user, `POST`; the body names the provider | `application/json` |
| `/api/self-cert` | the user certificate of the OIDC user of a token of the scope `self-cert`, `POST` | `application/json` |
| `/oidc-callback` | the page the OIDC provider sends the browser back to, its redirect URI | `text/html` |
| `/self-cert` | "Get my certificate", the page of the user certificate of the OIDC user signed in | `text/html` |
| `/help/` | the help of the signing API for its clients | `text/html` |
| `/help` | a redirect (`307 Temporary Redirect`) to `/help/` | |
| `/docs/`, `/downloads/`, `/apt/`, `/dnf/` | with `--site DIR`, the files of `DIR/docs/`, `DIR/downloads/`, `DIR/apt/` and `DIR/dnf/`, each of the last three when the site has it, see [Site](#site) | |
| `/docs`, `/downloads`, `/apt`, `/dnf` | with `--site DIR`, a redirect (`307 Temporary Redirect`) to the path with a slash, `404 Not Found` for each that the site does not have | |

An [external CA](usage.md#signing-the-ca-of-another-authority) is listed on the index page with
the role External CA, and has its `/NAME` redirect, `ca_cert.pem` and `ca_cert.crt`; every other
route below `/NAME`, `crl.pem` and `crl.crl` among them, is `404 Not Found`.

The index page lists the root CA and all its issuing CAs, also when `--ca-dir` is an issuing CA,
each with its name, the CN of its subject, or the whole subject without one, whose popup lists
the attributes of the subject, its role, Root CA, Subordinate CA or External CA, and its expiry, with the days
left, marked when fewer than 30 are left, and in the Sign Form Link column the URL of its
[signing form](signing-api.md#signing-form) when its key is on the server, `-` without it; the
copy button after the URL copies it to the clipboard.
On screens narrower than 1024 pixels, such as phones and tablets in portrait, each CA is a stacked
row instead of a table row: its name, role and Info button, then its expiry, then its sign form
link, labelled "Valid until" and "Sign form".
The Info button of a CA opens a dialog of its subject, issuer, serial number, validity period, key
and SHA-256 fingerprint, its current CRL, with
its number, the count of revoked certificates and its next update, marked when overdue, the URLs
of its ACME directory and signing API, and links to its certificate and CRL, in DER and PEM;
`/#NAME` opens the dialog of the issuing CA `NAME`. The CA bundle is offered at the top of the
page, above the CAs, as P7B, which Windows opens and imports with all its certificates, as
PEM, and as the Apple trust profile.

The Apple trust profile, `/trust.mobileconfig`, installs the trust of the CAs on iPhones, iPads
and Macs. It holds the root CA as a root certificate and each other certificate of
`ca_bundle.pem` as an intermediate one. The profile is not signed, so the device shows it as
unverified before it is installed:

- On an iPhone or iPad, open the URL in Safari, install the downloaded profile in Settings >
  General > VPN & Device Management, then turn on the root CA in Settings > General > About >
  Certificate Trust Settings; until then it is not trusted for TLS.
- On a Mac, open the downloaded file, then install the profile from the Downloaded section of
  System Settings > General > Device Management.

The identifiers and UUIDs of the profile come from the keys of the CAs, so every download is the
same file, and a profile of a root CA reissued with the same key replaces the installed one; a new
root key makes a new profile. Apple devices may not accept the certificates of ML-DSA keys.

Every page of `serve` follows the light or dark theme of the browser, or the one chosen with the
theme button below the page. Its icon shows the choice, a screen for the theme of the system, a
sun for light and a moon for dark; a click goes to the next, and the browser keeps the choice for
all the pages. The
pages are styled with the browser build of Tailwind CSS 4.3.3, embedded in the executable and
served at `/assets/tailwindcss-browser-4.3.3.js`; `/assets/webui/theme.js` sets the theme,
`/assets/webui/time.js` shows the times in the time zone of the browser, as
`2026-12-13 14:05:00 CET` (in UTC without scripts),
`/assets/webui/picker.js` draws the dropdown choosers, the index page opens its dialogs with the
script `/assets/webui/index.js`, the copy buttons of the index page and of the pages of a site copy
with `/assets/webui/copy.js`, the outline of a guide marks the section in view with
`/assets/webui/outline.js`, the signing forms choose the certificate type with
`/assets/webui/sign.js`, `/token-setup` shows the token with `/assets/webui/setup.js`, and
`/get-secret` the secret with `/assets/webui/get-secret.js`, so the
pages load nothing from other sites. The scripts of the pages of `--webui`, `audit.js`, `certs.js`,
`login.js`, `secrets.js`, `tokens.js` and `webui.js`, and `outline.js` of the guides of
`--site DIR`, are `404 Not Found` while their pages are not served. The
[OIDC sign-in](oidc.md), `/assets/webui/oidc.js`, sends the browser to the provider, and the page
`/oidc-callback` redeems the code at the token endpoint of the provider. The page `/self-cert`
requests the certificate of the user signed in with `/assets/webui/self-cert.js`.

The files are read on each request, so a CRL written by `crl create` is served at once; a file that
does not exist is `404 Not Found`. No other file is served, but those of a site directory.

`/help/` shows the clients of the [signing API](signing-api.md) how to request a certificate with
`request-cert`, step by step with `openssl`, `curl` and `jq`, or with the signing form. Its
commands hold the URL of the server the page was requested from, as the apt and dnf pages of a
[site](#site) do, with a button copying each of them. The index page, the token, certificate, audit and
secret pages, the signing forms and `/token-setup` link to it as "Signing help" below the page,
beside the version and the theme button, and its "All CAs" link leads back to the index page.

The URLs are those `--ca-url` writes into the certificates, so with the base URL set
to the address of the server, the AIA and CRL Distribution Point URLs of the certificates are
served:

```sh
mkdir -p /tmp/ca
simple-ca ca create --ca-dir /tmp/ca --ca-url http://pki.example.com:8080 "My Root CA"
simple-ca serve --ca-dir /tmp/ca --address 0.0.0.0 --port 8080
```

## Stopping serve

Ctrl-C (`SIGINT`) and `SIGTERM`, which `systemctl stop` sends, stop `serve`; on Windows, Ctrl-C and
Ctrl-Break do, and so does the stop of its [service](windows-service.md). It closes its port at once and waits up to 60 seconds for
the requests in progress, then for the ACME challenge validations it started and for a removal of
expired tokens in progress, logs `serve.stop` and exits with status 0. Requests still running after
60 seconds are cut off, and `serve` exits with an error. A second Ctrl-C while it waits ends it at
once; a file it was writing then stays as it was, as
[Locks and CRL files](directory-layout.md#locks-and-crl-files) describes.

## Site

The site of simple-ca is a directory of finished web pages and files, which `tools/site` of a
checkout writes, see [Development](development.md#site): the guides always, and the downloads, the
apt repository and the dnf repository when they are copied to it:

- `docs/`, the guides as HTML pages: each has the menu of the guides on its left, in the order of
  the documentation list of the README with the guide shown marked, and the outline of its sections
  on its right, with the section in view marked; both stay in view while the guide scrolls. On a
  narrow screen both are lists above the guide, opened with "Guides" and "On this page".
  `docs/index.html` is the first guide, Usage, and each block of commands has a copy button.
- `downloads/`, the release archives of the version with their sum files, the line `sha256sum
  NAME` writes, and `downloads/index.html`, the page listing them with the size and the SHA-256 of
  each; the name links to the archive, the SHA-256 to its sum file, and the copy button after the
  SHA-256 copies it.
- `apt/`, the signed flat apt repository of the Debian packages, with its key `key.asc`, and
  `apt/index.html`, the page telling the admin of a Debian or Ubuntu machine how to set up the
  repository: the commands below with `BASE_URL` set to the address the page was opened at, a copy
  button for them, and the packages, the names of the `Package:` lines of `Packages`. It warns when
  the page is read over plain HTTP.
- `dnf/`, the signed dnf repository of the RPM packages, which are signed too, with its key `key.asc`, and
  `dnf/index.html`, the page like that of `apt/` for the admin of a Fedora machine: its commands write
  `/etc/yum.repos.d/simple-ca.repo`, with which dnf checks the signatures of the repository and of the
  packages, and install the packages. dnf shows the fingerprint of the key and asks before it trusts it.

`--site` takes the site, as a directory or as an address; without it, `site` of the `serve` section
of [simple-ca.json](configuration.md) does, where a relative directory is one of the CA directory.

- **A directory**, written by `tools/site --serve`, which `serve` refuses without
  `docs/index.html`: `serve` serves its `docs/`, `downloads/`, `apt/` and `dnf/` at `/docs/`,
  `/downloads/`, `/apt/` and `/dnf/`, as they are, with the scripts
  of its own pages; their pages take the colours of the `theme.json` of the root CA (see
  [Configuration](configuration.md#themejson)) from the stylesheet `/assets/theme.css`, which
  `serve` writes on each request. A symbolic link is followed only within the directory, and
  the files are read on each request, so a new site copied over the directory is served at once.
  The header of the index page starts with "Documentation", and the pages of the guides link
  back to the index page as "All CAs". When the site has `downloads/`, `apt/` or `dnf/`, the
  index page of the root CA also shows a short description of simple-ca above the CA bundle, with a
  button for each that is there, "Downloads", "Apt Repository" and "Dnf Repository"; `serve` looks for
  them on each request, so they show once a site with them is copied over the directory.

  ```sh
  rsync -a --delete site/ "pki.example.com:/srv/simple-ca/site/"
  simple-ca serve --ca-dir /etc/simple-ca --site /srv/simple-ca/site
  ```

- **An address**, `http://` or `https://`, of a site that `tools/site` wrote, without `--serve`, for a web
  server of its own: its `index.html` is the page of simple-ca with the description, and the
  buttons of the parts it has, and every link of its pages is relative, so it works at any path
  of the server. `serve` serves none of it, and every page of `serve` links to its guides below
  the page as "Documentation", to `URL/docs/`. At start `serve` requests `URL/downloads/`,
  `URL/apt/` and `URL/dnf/` once: the pages also link each that answers `200 OK`, as "Downloads",
  "Apt" and "Dnf"; an answer other than `200 OK` or `404 Not Found`, or no answer, is logged as a
  `serve.warning`.

  ```sh
  rsync -a --delete site/ "www.example.com:/var/www/simple-ca/"
  simple-ca serve --ca-dir /etc/simple-ca --site https://www.example.com/simple-ca/
  ```

The start log of `serve` names the pages of the site, `page=docs`, and `page=downloads`,
`page=apt` and `page=dnf` when the site has them, with their URLs.

A client checks an archive it downloaded with its sum file:

```sh
BASE_URL=https://pki.example.com:8443
NAME=simple-ca-lite-1.37.0-linux-amd64.tar.gz

curl -fsSLO "$BASE_URL/downloads/$NAME"
curl -fsSLO "$BASE_URL/downloads/$NAME.sha256"
sha256sum -c "$NAME.sha256"
```

A client trusts the key of the repository, `key.asc`, and adds the repository as a flat one,
whose suite is `./`:

```sh
BASE_URL=https://pki.example.com:8443

sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/simple-ca.asc "$BASE_URL/apt/key.asc"
echo "deb [signed-by=/etc/apt/keyrings/simple-ca.asc] $BASE_URL/apt ./" |
  sudo tee /etc/apt/sources.list.d/simple-ca.list
sudo apt-get update
sudo apt-get install simple-ca-lite
```

The key is fetched over HTTPS from a server the client trusts; a key fetched over plain HTTP
can be replaced on the way.
