---
title: Windows service
---

`simple-ca service windows` registers `simple-ca serve` as the Windows service `simple-ca`, with the
scheduled task `simple-ca-crl` of the daily CRLs. It runs in an elevated prompt, as an
administrator, with the `simple-ca.exe` that ran it, or the one named by `--executable`:

- the service starts automatically after the other services, and the service control manager
  starts it again 5 seconds after it fails; the reset period of the failures is one day;
- the service runs as `NT AUTHORITY\LocalService`, or as the account of `--account`;
- `serve` stops when the service is stopped or the system shuts down, finishes its requests in up
  to 60 seconds and logs `serve.stop`; the service reports a wait of 70 seconds to the control
  manager;
- the task `simple-ca-crl` runs `crl create --all` for the root CA and its issuing CAs daily at
  03:15, as `SYSTEM`, on the next start of the computer when it is off then. The CRL is renewed
  daily, well within `days.crl`, 30 days by default. The output of the task is not kept; its last
  result is in the Task Scheduler and the CRLs are in the [audit log](audit.md).

The service is registered with the command line `simple-ca.exe serve --ca-dir DIR ARGS`, which is
also what a console runs; when the service control manager starts that program, `serve` runs as the
service.

## Installer

The Windows installer `simple-ca-X.Y.Z-windows-amd64.msi`, or `arm64`, of the releases shows the MIT
license, which has to be accepted, then asks for the folder of the programs, `C:\Program Files\simple-ca`
by default, and for the CA data folder, `C:\ProgramData\simple-ca` by default, each with a Change
button. It installs the programs, adds their folder to the system `PATH`, and registers the
service and the task as `simple-ca service windows install` does, with the CA data folder, which it
creates when it is missing, and the arguments `--address 127.0.0.1 --port 8080`, which serve only
this host and without the web UI pages; `SERVEARGS` sets others. A silent installation
(`/qn`) takes the folders from the properties `INSTALLFOLDER` and `CADIR`, which end with a
backslash. It does not start the service, since the CA does not
exist yet. In an elevated PowerShell opened after the installation, create the CA in the CA data
folder and start the service:

```powershell
$env:SIMPLE_CA_DIR = "$env:ProgramData\simple-ca"
simple-ca ca create "My CA"
Start-Service simple-ca
```

The installer turns off the inheritance of rights on the CA data folder and gives it to SYSTEM and
Administrators with full control, and to LocalService, the account of the service, with the right to
modify; nobody else has access, and what the folder holds inherits these rights. In a folder that
already holds files, also a CA left by an earlier installation, the rights set on those files and
folders are replaced by the inherited ones; what a link or a junction in the folder points to is
not changed. The installer warns before it does that, and a silent installation writes the warning
to its log.

The properties of the installer, given to `msiexec` as `NAME=value`:

| Property | Default | |
| --- | --- | --- |
| `INSTALLFOLDER` | `C:\Program Files\simple-ca\` | the folder of the programs, with a trailing backslash |
| `CADIR` | `C:\ProgramData\simple-ca\` | the CA directory of the service and the task, with a trailing backslash |
| `SERVEARGS` | `--address 127.0.0.1 --port 8080` | the arguments of `simple-ca serve` of the service |

```bat
msiexec /i simple-ca-X.Y.Z-windows-amd64.msi /qn /l*v install.log SERVEARGS="--address 0.0.0.0 --port 8443 --webui --tls-cert C:\path\to\cert.pem --tls-key C:\path\to\key.pem"
```

A later installer stops the service, replaces the programs in their folder and starts the service.
It changes nothing else: the service with its arguments, account, start type, recovery actions and
environment, the task `simple-ca-crl`, the event source and the `PATH` entry stay as they are, and
`CADIR` and `SERVEARGS` are not used.

A clean install is an upgrade that replaces the settings with the default ones: check Clean install
on the Upgrade page of the installer, or give `CLEANINSTALL=1` to a silent one. It registers the
service and the task anew, with `SERVEARGS` and `CADIR` as at a first installation, sets the rights
of the CA data folder and of its files as a first installation does, without the warning, and leaves
the service stopped. Any other upgrade leaves the rights as they are.

`msiexec /x` removes the programs, the `PATH` entry, the service, its event source and the task. No
installation, upgrade, clean install or uninstallation removes the CA directory or the files in it. The installer and `simple-ca service windows install` register an equivalent service and
task, the task of the installer without the run at the next start of a computer that was off at
03:15, so use one of them: `install` refuses when the service exists. The installer has no option
for the account, the log file or the password file of the keys; a service of those is registered
with `simple-ca service windows install` after `msiexec /x`.

## Installation

1. Unpack the Windows archive of the [releases](https://github.com/skoszewski/simple-ca/releases)
   to a directory, for example `C:\Program Files\simple-ca`. The service runs the `simple-ca.exe` of
   that directory, which must stay where it is.
2. Create the CA directory and the CA in it with [`simple-ca ca create`](usage.md#ca-create):

   ```powershell
   $env:SIMPLE_CA_DIR = "$env:ProgramData\simple-ca"
   New-Item -ItemType Directory $env:SIMPLE_CA_DIR
   simple-ca ca create "My CA"
   ```

3. Let the account of the service read and write the CA directory, and the task, which runs as
   `SYSTEM`, too. A new file takes the access rights of its directory:

   ```powershell
   icacls $env:SIMPLE_CA_DIR /grant "NT AUTHORITY\LocalService:(OI)(CI)M" "NT AUTHORITY\SYSTEM:(OI)(CI)F"
   ```

4. Register the service and the task, and start the service:

   ```powershell
   simple-ca service windows install
   Start-Service simple-ca
   ```

   The arguments after `--` are those of `simple-ca serve`, and replace its default ones, as in
   `simple-ca service windows install -- --address 0.0.0.0 --port 8443 --webui --tls-cert CERT_FILE
   --tls-key KEY_FILE --tls-key-password-file PASSWORD_FILE`. The files of the certificate and of
   the key must be readable by the account of the service. `--ca-dir` is not an argument after
   `--`: it is given before it, or as `CADIR` of the installer, so that the CRLs of the served CA
   are made daily.

`install` stops before registering anything when `simple-ca.exe` is not found, the CA directory has
no CA, a password file is missing, or the service exists; it removes what it registered when a step
fails.

| Option | Default | |
| --- | --- | --- |
| `--executable` | the running `simple-ca.exe` | the executable the service and the task run |
| `--ca-dir` | `SIMPLE_CA_DIR`, else `%ProgramData%\simple-ca` | the CA directory of the service and the task |
| `--account` | `NT AUTHORITY\LocalService` | the account the service runs as |
| `--account-password-file` | | the file of the password of a user account, which `--account` needs; an account of the system has none |
| `--log` | `eventlog` | where `serve` logs: the Windows Event Log, or with `file` the file `serve.log` |
| `--log-dir` | `%ProgramData%\simple-ca\logs` | the directory of `serve.log` with `--log file`, created when missing |
| `--key-password-file` | | the file of the password of encrypted keys, see [Encrypted keys](#encrypted-keys) |

## Managing the service

`install` registers the service; its starting and stopping are those of Windows:

```powershell
Start-Service simple-ca
Stop-Service simple-ca
Get-Service simple-ca
```

```bat
net start simple-ca
net stop simple-ca
sc query simple-ca
schtasks /run /tn simple-ca-crl
```

`simple-ca service windows uninstall` removes the service, its event source and the task. A service
that runs is stopped by Windows when it is removed; stop it first with `Stop-Service` to let `serve`
finish its requests. The CA, the logs and the program stay.

## Log

With `--log eventlog`, the records of `serve` are in the Application log of the Event Viewer, the
source `simple-ca`, event ID 1, as Information, Warning or Error by their level. A failure of
`serve` that stops the service, such as a missing CA, is an Error event too.

```powershell
Get-WinEvent -FilterHashtable @{LogName = "Application"; ProviderName = "simple-ca"} -MaxEvents 20
```

With `--log file`, they are appended to `serve.log` of `--log-dir`, which the account of the service
must be able to write; the file is not rotated. `serve --log-file FILE` does the same on any system.
The [audit log](audit.md) is `audit.log` in the CA directory in both cases.

## Encrypted keys

With [encrypted private keys](usage.md#encrypted-private-keys), the service and the task need the
password, kept in a file that only the administrators and the accounts of the service and of the
task can read, outside the CA directory:

```powershell
$env:SIMPLE_CA_DIR = "$env:ProgramData\simple-ca"
$env:SIMPLE_CA_KEY_PASSWORD_FILE = "$env:ProgramData\simple-ca-key-password"

simple-ca password --output $env:SIMPLE_CA_KEY_PASSWORD_FILE
simple-ca key encrypt --all
simple-ca service windows install --key-password-file $env:SIMPLE_CA_KEY_PASSWORD_FILE
```

`install` writes `--key-password-file` into the command lines of the service and the task. A new CA
is created encrypted with `simple-ca ca create --encrypt-key`, which writes the password file when
it is missing. The password of a TLS key is its own, given to `serve` with `--tls-key-password-file`.
