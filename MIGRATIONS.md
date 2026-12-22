# Migrations

simple-ca 1.0 was a much simpler program with a different goal. The development that started
after 1.0 was actually a rewrite, and it continues as an iterative design-and-delivery loop.

Therefore, upgrade between 1.x versions with caution: some minor releases require an action, such
as running a program or a script, or editing configuration files.

This file lists the simple-ca releases that require such actions. A release that changes the
files of a CA tree has a migration program, `migrations/VERSION/main.go`, in the repository and
in the source of the release. A migration is offline: `serve` and the CRL timer are stopped while
it runs.

`./build.py migrations VERSION` of a checkout, or of the source of the release, builds it to
`migrations/bin/simple-ca-migration-VERSION`, and `./build.py migrations all` builds every one. It
needs Python 3 and Go, and builds for the host. For a CA host of another platform, name the platform
after the version, and copy the program there; this builds
`migrations/bin/simple-ca-migration-1.42.0-linux-amd64`:

```sh
./build.py migrations 1.42.0 linux/amd64
```

## Upgrade to 1.42

`tokens-db.json` has a `version` member, the ACME accounts are tokens of `tokens-db.json`, and a
certificate record names the JWT ID of the token it was issued with. The programs refuse a
`tokens-db.json` without `version` and an `acme.json` that holds `accounts` or `certs`, and
`serve` and `console` do not start on such a tree. Migrate the tree before running any 1.42 or
later command:

1. Stop `serve` and the `crl create` timer.
2. Back up the tree: `cp -a /srv/ca /srv/ca.backup`.
3. Build the program, and run it as the owner of the CA directories, with the root CA directory:

   ```sh
   ./build.py migrations 1.42.0
   migrations/bin/simple-ca-migration-1.42.0 --ca-dir /srv/ca
   ```

4. Check the tree with the programs of 1.42.1 or later, which print a line of `OK` for each CA
   and store:

   ```sh
   simple-ca verify --ca-dir /srv/ca
   ```

For each CA, the program makes each ACME account a token named `acme:` and the account ID, so the
clients keep their accounts, gives a JWT ID to each pending token, writes the JWT ID of the token
into the record of each certificate a token or an account issued, removes the lists of serials of
the tokens and the accounts and certificates of `acme.json`, and prints the counts. The serial of
a self-cert certificate, kept by a token of another CA, is looked up in the other CAs of the
tree. A serial of a token without a JWT ID, such as a revoked token, or one that no
`certificates-db.json` of the tree lists, is dropped and counted. It refuses a member that 1.41
does not write, an account key used by two accounts, a certificate of an account that does not
exist, of two owners or found in more than one other CA, and a token of the name of an account.
It checks every CA before writing anything, and a tree already migrated is left as it is; a run
that fails while writing leaves the tree partly migrated, so restore the backup and run it again.
A program of an earlier version drops the new members of the migrated files: restore the backup
to go back to it.

## Upgrade to 1.41.6

The unit `simple-ca.service` of the Debian package starts `serve` on `127.0.0.1` and without
`--webui`; the earlier units started it on `0.0.0.0` with `--webui`. A host that serves other hosts
or the pages through the unit of the package stops doing so when the package is upgraded, since the
package replaces the unit. Before the upgrade, or after it, make a drop-in that gives `serve` its
earlier arguments, and restart the service:

```sh
sudo systemctl edit simple-ca.service
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/simple-ca serve --ca-dir /etc/simple-ca --address 0.0.0.0 --port 8080 --webui
```

The service of the Windows
installer and the launch agents of the macOS package keep their arguments on an upgrade. The
containers keep listening on all interfaces; `--webui` has to be added to the compose file or the
manifest of a deployment that serves the pages.

An ACME account that makes many orders within 7 days is refused with `rateLimited` at
`acme.max_orders`, 50 by default, whatever the status of its orders; raise `acme.max_orders` of
`simple-ca.json` for a client that orders more often.

## Upgrade to 1.37

`serve --docs`, `--downloads` and `--packages` are refused, and the image `simple-ca-full` is no
longer built. The guides, the release archives and the apt repository are a site that
`./build.py site` of a checkout writes, see [serve](docs/serve.md#site). For `serve` to serve them,
write the site with `--serve`, copy it to the server, and start `serve` with `--site` on it, or set
`site` of the `serve` section of `simple-ca.json`:

```sh
./build.py site --serve --binaries
rsync -a --delete site/ "pki.example.com:/srv/simple-ca/site/"
simple-ca serve --ca-dir /etc/simple-ca --site /srv/simple-ca/site
```

The directories of `--downloads` and `--packages` are no longer read and can be removed.

## Upgrade to 1.36

Stop `serve`, the `crl create` timer and any other simple-ca program before the first 1.36
command. The lock files changed; a stale lock file of an earlier version is taken over after 10
seconds.

### Federation settings

`simple-ca.json` with a `federation` section is refused (`json: unknown field "federation"`). Move
it to `federation-config.json` in each CA directory that issues federation JWTs. In the root CA
directory, save the section as its `federation-config.json`, and write `simple-ca.json` without
it to `simple-ca.json.new`:

```sh
jq '.federation' simple-ca.json > federation-config.json
jq 'del(.federation)' simple-ca.json > simple-ca.json.new
cp -a simple-ca.json simple-ca.json.old
cp -a simple-ca.json.new simple-ca.json
```

Replace `simple-ca.json` with `simple-ca.json.new` after checking it. For each issuing CA that
issues federation JWTs, copy `federation-config.json` into its directory and edit it:

- `issuer` is an https URL that applies to that CA alone: write `ISSUER/NAME` for the issuing CA
  `NAME`. Omit it when the issuer is an https `ca_publish_base_url` (plus `/NAME`).
- `types` apply to that CA alone: keep the types that CA uses.

### request-token.env

`federation.json` is replaced by `request-token.env`, with `NAME=VALUE` lines and no quotes:

| `federation.json` | `request-token.env` |
|---|---|
| `ca_url` | `SIMPLE_CA_URL` |
| `token` | `SIMPLE_CA_TOKEN` |
| `token_file` | `SIMPLE_CA_TOKEN_FILE` |
| `provider` | `SIMPLE_CA_PROVIDER` |
| `service_account` | `SIMPLE_CA_SERVICE_ACCOUNT` |
| `google_scope` | `SIMPLE_CA_GOOGLE_SCOPE` |
| `tenant_id` | `SIMPLE_CA_TENANT_ID` |
| `client_id` | `SIMPLE_CA_CLIENT_ID` |
| `scope` | `SIMPLE_CA_SCOPE` |

Update `--config` in scripts and units, and rerun `request-token google-cred-config` where the
credential file names `federation.json`.

### simple-ca-wif

- `google setup` has no `--issuer`; set it in `federation-config.json`.
- `google machine` makes no token and needs `--project`, `--pool` and `--ca-url`. Run the
  `simple-ca token create` command it prints on the CA host.
