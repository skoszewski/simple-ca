#!/usr/bin/env python3
"""Install the launch agents of simple-ca serve and of the daily CRLs for the current user."""

import sys

sys.dont_write_bytecode = True

import argparse
import os
import pathlib
import plistlib
import shutil

HERE = pathlib.Path(__file__).resolve().parent
LABELS = ("pl.waw.koszewscy.simple-ca", "pl.waw.koszewscy.simple-ca-crl")

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--executable",
                    help="the simple-ca executable the agents run (default: the one found on the PATH)")
parser.add_argument("--ca-dir", default="$HOME/Library/Application Support/simple-ca",
                    help="the CA directory (default: %(default)s)")
parser.add_argument("--log-dir", default="$HOME/Library/Logs/simple-ca",
                    help="the directory of serve.log and crl.log (default: %(default)s)")
parser.add_argument("--key-password-file",
                    help="the file of the passphrase of encrypted keys, set as SIMPLE_CA_KEY_PASSWORD_FILE")
parser.add_argument("--tls-cert",
                    help="the certificate chain serve serves HTTPS with, set as SIMPLE_CA_TLS_CERT of serve")
parser.add_argument("--tls-key",
                    help="the private key of --tls-cert, set as SIMPLE_CA_TLS_KEY of serve")
parser.add_argument("--tls-key-password-file",
                    help="the file of the passphrase of an encrypted --tls-key, set as SIMPLE_CA_TLS_KEY_PASSWORD_FILE of serve")
parser.add_argument("--dest", default="$HOME/Library/LaunchAgents",
                    help="the directory the agents are written to (default: %(default)s)")
args = parser.parse_args()

found = shutil.which(os.path.expandvars(args.executable or "simple-ca"))
if not found:
    parser.error(f"{args.executable}: no such executable" if args.executable else "simple-ca: not found on the PATH")
simple_ca = os.path.abspath(found)
ca_dir = pathlib.Path(os.path.expandvars(args.ca_dir)).resolve()
if not (ca_dir / "ca_cert.pem").is_file():
    parser.error(f"{ca_dir}: no CA; create it with simple-ca ca create first")
log_dir = pathlib.Path(os.path.expandvars(args.log_dir)).resolve()
dest = pathlib.Path(os.path.expandvars(args.dest)).resolve()
password_file = None
if args.key_password_file:
    password_file = pathlib.Path(os.path.expandvars(args.key_password_file)).resolve()
    if not password_file.is_file():
        parser.error(f"{password_file}: no such file")

if bool(args.tls_cert) != bool(args.tls_key):
    parser.error("--tls-cert and --tls-key are given together")
if args.tls_key_password_file and not args.tls_key:
    parser.error("--tls-key-password-file needs --tls-key")
tls = {}
for value, variable in ((args.tls_cert, "SIMPLE_CA_TLS_CERT"), (args.tls_key, "SIMPLE_CA_TLS_KEY"),
                        (args.tls_key_password_file, "SIMPLE_CA_TLS_KEY_PASSWORD_FILE")):
    if value:
        tls_file = pathlib.Path(os.path.expandvars(value)).resolve()
        if not tls_file.is_file():
            parser.error(f"{tls_file}: no such file")
        tls[variable] = str(tls_file)

log_dir.mkdir(parents=True, exist_ok=True)
dest.mkdir(parents=True, exist_ok=True)
for label in LABELS:
    with open(HERE / f"{label}.plist", "rb") as f:
        job = plistlib.load(f)
    # The executable and the value after --ca-dir become full paths.
    arguments = job["ProgramArguments"]
    arguments[0] = simple_ca
    arguments[arguments.index("--ca-dir") + 1] = str(ca_dir)
    for key in ("StandardOutPath", "StandardErrorPath"):
        job[key] = str(log_dir / pathlib.PurePath(job[key]).name)
    if password_file:
        job.setdefault("EnvironmentVariables", {})["SIMPLE_CA_KEY_PASSWORD_FILE"] = str(password_file)
    if label == LABELS[0]:
        job.setdefault("EnvironmentVariables", {}).update(tls)
    path = dest / f"{label}.plist"
    with open(path, "wb") as f:
        plistlib.dump(job, f)
    path.chmod(0o644)
    print(f"wrote {path}")
