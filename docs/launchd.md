---
title: launchd
---

The macOS archive of the [releases](https://github.com/skoszewski/simple-ca/releases) holds,
beside `simple-ca`, two programs for macOS 27 or later: `simple-ca-macos-install`, which writes two
launch agents, and `simple-ca-macos-service`, which loads and unloads them. A launch agent runs as
the user who loads it, while that user is logged in, with the `simple-ca` found beside the
installer, else on the `PATH`:

- the CA in `$HOME/Library/Application Support/simple-ca`;
- the logs in `$HOME/Library/Logs/simple-ca`;
- the agents in `$HOME/Library/LaunchAgents`.

The agent `pl.waw.koszewscy.simple-ca` runs `serve`:

- `serve --webui` on all interfaces, port 8080, with the
  [token, certificate, audit and secret pages](serve.md);
- started when the agent is loaded and at every login, and started again 5 seconds after it exits
  with an error; an exit with status 0, as after `SIGTERM`, is not restarted;
- 70 seconds between `SIGTERM` and `SIGKILL` when it is stopped, more than the 60 seconds
  `serve` waits for its requests (see [Stopping serve](serve.md#stopping-serve));
- its log, the records of `serve` on the standard error, in `serve.log` of the log directory.

The agent `pl.waw.koszewscy.simple-ca-crl` runs `crl create --all`, for the root CA and its issuing
CAs:

- daily at 03:15, and on the next wake when the Mac sleeps then, several missed days making one run;
- at every login, for a user who was logged out at 03:15;
- its output in `crl.log` of the log directory.

The CRL is renewed daily, well within `days.crl`, 30 days by default.

## Installation

1. Unpack the macOS archive to a directory on the `PATH`; the agents run the `simple-ca` of that
   directory.
2. Create the CA directory and the CA in it with [`simple-ca ca create`](usage.md#ca-create):

   ```sh
   export SIMPLE_CA_DIR="$HOME/Library/Application Support/simple-ca"
   mkdir -p "$SIMPLE_CA_DIR"
   simple-ca ca create "My CA"
   ```

3. Install the agents:

   ```sh
   simple-ca-macos-install
   ```

   To serve HTTPS, with the certificate and the key of `serve`, and the file of the passphrase of
   an encrypted key:

   ```sh
   simple-ca-macos-install --tls-cert CERT_FILE --tls-key KEY_FILE \
     --tls-key-password-file PASSWORD_FILE
   ```

`simple-ca-macos-install`, for each agent:

- sets the executable to the full path of `simple-ca`, a link such as
  `/opt/homebrew/bin/simple-ca` kept as it is;
- sets `--ca-dir` and the log files to full paths, and `SIMPLE_CA_KEY_PASSWORD_FILE` with
  `--key-password-file`;
- sets `SIMPLE_CA_TLS_CERT`, `SIMPLE_CA_TLS_KEY` and `SIMPLE_CA_TLS_KEY_PASSWORD_FILE` of the
  `serve` agent alone with `--tls-cert`, `--tls-key` and `--tls-key-password-file`;
- writes the plist to `$HOME/Library/LaunchAgents`, creating it and the log directory when missing.

It stops before writing anything when `simple-ca` is not found, the CA directory has no CA, or
the passphrase file is missing.

| Option | Default | |
| --- | --- | --- |
| `--executable` | the one beside the installer, else on the `PATH` | the `simple-ca` executable the agents run |
| `--ca-dir` | `$HOME/Library/Application Support/simple-ca` | the CA directory, created with `simple-ca ca create` |
| `--log-dir` | `$HOME/Library/Logs/simple-ca` | the directory of `serve.log` and `crl.log`, created when missing |
| `--key-password-file` | | sets `SIMPLE_CA_KEY_PASSWORD_FILE`, see [Encrypted keys](#encrypted-keys) |
| `--tls-cert` | | the certificate chain `serve` serves HTTPS with, given with `--tls-key` |
| `--tls-key` | | the private key of `--tls-cert` |
| `--tls-key-password-file` | | the file of the passphrase of an encrypted `--tls-key`, which is not that of the CA keys |
| `--dest` | `$HOME/Library/LaunchAgents` | the directory the agents are written to |

Other settings, such as the port or the time of the CRLs, are changed in the plists written to
`$HOME/Library/LaunchAgents`, then the agents are loaded again; `simple-ca-macos-install` writes
them anew.

## Managing the agents

```sh
simple-ca-macos-service load
```

```text
simple-ca-macos-service load|unload [--dest DIR] [serve] [crl]
```

`load` loads the agents of `$HOME/Library/LaunchAgents` with `launchctl bootstrap gui/UID`, unloading
an agent loaded already first, and `unload` unloads them with `launchctl bootout`; without `serve`
or `crl`, both. `bootout` sends `SIGTERM`, so `serve` finishes its requests and logs `serve.stop`.
An agent stays unloaded until the next `load` or login.

```sh
LABEL=pl.waw.koszewscy.simple-ca

launchctl print "gui/$(id -u)/$LABEL"         # its state, PID and last exit status
launchctl kickstart -k "gui/$(id -u)/$LABEL"  # restart it
tail -f "$HOME/Library/Logs/simple-ca/serve.log"
```

The CRL agent has the label `pl.waw.koszewscy.simple-ca-crl`; `kickstart` without `-k` makes the
CRLs at once.

## Encrypted keys

With [encrypted private keys](usage.md#encrypted-private-keys), both agents need the passphrase,
kept in a file readable by the user alone, outside the CA directory:

```sh
export SIMPLE_CA_DIR="$HOME/Library/Application Support/simple-ca"
export SIMPLE_CA_KEY_PASSWORD_FILE="$HOME/Library/Application Support/simple-ca-key-password"

simple-ca password --output "$SIMPLE_CA_KEY_PASSWORD_FILE"
simple-ca key encrypt --all
simple-ca-macos-install --key-password-file "$SIMPLE_CA_KEY_PASSWORD_FILE"
simple-ca-macos-service load
```

A new CA is created encrypted with `simple-ca ca create --encrypt-key`, which writes the passphrase
file when it is missing.

`simple-ca-macos-install --tls-cert FILE --tls-key FILE`, with `--tls-key-password-file` for an encrypted key,
makes `serve` serve HTTPS. The passphrase of the TLS key is its own, not that of the CA keys.
