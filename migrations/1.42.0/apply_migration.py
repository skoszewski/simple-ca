#!/usr/bin/env python3
"""Migrate the CA tree of a root CA directory from simple-ca 1.41 to 1.42.0.

It reads and checks every CA of the tree, the root CA directory and its subdirectories with
ca_cert.pem, before it writes anything:

- tokens-db.json without a version gets the version 1, its tokens lose certs, the serials of
  their certificates, and a pending token without a JWT ID gets one;
- acme.json with accounts or certs loses them: each account becomes the internal token
  acme:ACCOUNT of tokens-db.json, with a new JWT ID, the time of the migration as its issue
  time and the account record as its member acme;
- the record of each certificate of certificates-db.json that a token or an account issued
  gets token, the JWT ID of that token: a serial is looked up in the CA of its token first,
  then in the other CAs of the tree.

It refuses a tokens-db.json of another version, a member it does not know, an account key of
two accounts, a token of the name of an account, a certificate of an account that acme.json
does not hold, a certificate of two tokens and a serial found in more than one other CA. The
serials of a token without a JWT ID, and those found in no CA, are dropped and counted. The
migration is offline: stop serve and the CRL timer and back up the tree first; a run that fails
while it writes leaves the tree partly migrated, and the backup is restored.
"""

import argparse
import base64
import datetime
import json
import os
import secrets
import sys

sys.dont_write_bytecode = True

TOKENS_FILE = "tokens-db.json"
ACME_FILE = "acme.json"
CERTS_FILE = "certificates-db.json"
TOKENS_VERSION = 1

#: The members of a token of tokens-db.json of 1.41.
TOKEN_MEMBERS = {"id", "scopes", "types", "domains", "ips", "clients", "issued", "expires", "certs", "setup",
                 "oidc", "federate"}
#: The members of acme.json of 1.41, and of an account of it.
ACME_MEMBERS = {"accounts", "orders", "authzs", "certs"}
ACCOUNT_MEMBERS = {"key", "thumbprint", "contact", "status"}


class Refused(Exception):
    """A state of the tree that the migration does not convert."""


class CA:
    """A CA directory of the tree, its files as read and changed, and the counts of its changes."""

    def __init__(self, path):
        self.path = path
        self.tokens = None
        self.acme = None
        self.certs = None
        self.records = None
        self.tokens_changed = self.acme_changed = self.certs_changed = False
        self.accounts = self.pending = self.named = self.dropped = 0

    def file(self, name):
        """Return the path of the file name of the CA directory."""
        return os.path.join(self.path, name)

    def record(self, serial):
        """Return the record of serial in certificates-db.json, or None."""
        if self.records is None:
            self.certs = read_json(self.file(CERTS_FILE)) or {"certificates": []}
            self.records = {r["serial"]: r for r in self.certs.get("certificates") or []}
        return self.records.get(serial)


def read_json(path):
    """Return the JSON content of path, None for a missing or empty file."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return None
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise Refused(f"could not read {path}: {e}") from e


def write_json(path, value, create_mode):
    """Write value to path in place, keeping its mode and owner; a new file gets create_mode."""
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if not os.path.exists(path):
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, create_mode))
        os.chmod(path, create_mode)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def random_id():
    """Return a JWT ID as simple-ca makes it: 16 random bytes in base64 URL without padding."""
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")


def private_mode():
    """Return the mode of a new private file, as simpleca.PrivateMode gives it."""
    return 0o660 if os.environ.get("SIMPLE_CA_PRIVATE_GROUP_WRITE") else 0o600


def unknown(what, members, known):
    """Refuse the members of what that are not in known."""
    extra = sorted(set(members) - known)
    if extra:
        raise Refused(f"{what} has the members {', '.join(extra)}, which 1.41 does not write")


def migrate_tokens(ca, claims):
    """Migrate tokens-db.json of ca, adding the owner claims of the serials of its tokens."""
    path = ca.file(TOKENS_FILE)
    db = read_json(path)
    if db is None:
        return
    if not isinstance(db, dict):
        raise Refused(f"{path} is not a JSON object")
    if "version" in db:
        if db["version"] != TOKENS_VERSION:
            raise Refused(f"{path} is of the version {db['version']}, which this migration does not convert")
        ca.tokens = db
        return
    unknown(path, db, {"tokens"})
    tokens = db.get("tokens") or {}
    for name in sorted(tokens):
        token = tokens[name]
        unknown(f"the token {name} of {path}", token, TOKEN_MEMBERS)
        serials = token.pop("certs", None) or []
        if token.get("setup") is not None and not token.get("id"):
            token["id"] = random_id()
            ca.pending += 1
        for serial in serials:
            if token.get("id"):
                claims.append((ca, serial, token["id"], f"the token {name} of {path}"))
            else:
                ca.dropped += 1
    ca.tokens = {"version": TOKENS_VERSION, "tokens": tokens}
    ca.tokens_changed = True


def migrate_acme(ca, claims, now):
    """Migrate acme.json of ca: its accounts become tokens, its certificates owner claims."""
    path = ca.file(ACME_FILE)
    state = read_json(path)
    if not isinstance(state, dict) or ("accounts" not in state and "certs" not in state):
        return
    unknown(path, state, ACME_MEMBERS)
    if ca.tokens is None:
        ca.tokens = {"version": TOKENS_VERSION, "tokens": {}}
    tokens = ca.tokens.setdefault("tokens", {})
    token_ids, thumbprints = {}, {}
    accounts = state.pop("accounts", None) or {}
    for account in sorted(accounts):
        record = accounts[account]
        unknown(f"the account {account} of {path}", record, ACCOUNT_MEMBERS)
        thumbprint = record.get("thumbprint")
        if thumbprint in thumbprints:
            raise Refused(f"{path}: the accounts {thumbprints[thumbprint]} and {account} have one key")
        name = "acme:" + account
        if name in tokens:
            raise Refused(f"{ca.file(TOKENS_FILE)} holds the token {name} of the account {account} of {path}")
        thumbprints[thumbprint] = account
        token_ids[account] = random_id()
        tokens[name] = {"id": token_ids[account], "issued": now, "acme": record}
        ca.accounts += 1
    issued = state.pop("certs", None) or {}
    for serial in sorted(issued):
        account = issued[serial]
        if account not in token_ids:
            raise Refused(f"{path}: the certificate {serial} is of the account {account}, which it does not hold")
        claims.append((ca, serial, token_ids[account], f"the account {account} of {path}"))
    ca.acme = state
    ca.tokens_changed = ca.acme_changed = True


def resolve(cas, claims):
    """Write the JWT ID of each owner claim into the record of its certificate."""
    owners = {}
    for ca, serial, token_id, owner in claims:
        target, record = ca, ca.record(serial)
        if record is None:
            found = [(other, other.record(serial)) for other in cas if other is not ca]
            found = [(other, r) for other, r in found if r is not None]
            if len(found) > 1:
                raise Refused(f"the certificate {serial} of {owner} is in {len(found)} CAs: "
                              + ", ".join(other.path for other, _ in found))
            if not found:
                ca.dropped += 1
                continue
            target, record = found[0]
        key = (target.path, serial)
        if key in owners and owners[key][0] != token_id:
            raise Refused(f"the certificate {serial} of {target.path} is of {owners[key][1]} and of {owner}")
        owners[key] = (token_id, owner)
        if record.get("token") != token_id:
            record["token"] = token_id
            target.certs_changed = True
            target.named += 1


def main():
    """Migrate the tree of --ca-dir; return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ca-dir", required=True, metavar="DIR", help="the root CA directory of the tree")
    root = os.path.abspath(parser.parse_args().ca_dir)
    try:
        if not os.path.isfile(os.path.join(root, "ca_cert.pem")):
            raise Refused(f"no CA certificate in {root}")
        cas = [CA(root)] + [CA(os.path.join(root, name)) for name in sorted(os.listdir(root))
                            if os.path.isfile(os.path.join(root, name, "ca_cert.pem"))]
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        claims = []
        for ca in cas:
            migrate_tokens(ca, claims)
            migrate_acme(ca, claims, now)
        resolve(cas, claims)
    except (Refused, OSError) as e:
        print(f"apply_migration: {e}; nothing is migrated", file=sys.stderr)
        return 1

    changed = [ca for ca in cas if ca.tokens_changed or ca.acme_changed or ca.certs_changed]
    if not changed:
        print(f"nothing to migrate in {root}")
        return 0
    try:
        for ca in changed:
            if ca.certs_changed:
                write_json(ca.file(CERTS_FILE), ca.certs, 0o644)
            if ca.tokens_changed:
                write_json(ca.file(TOKENS_FILE), ca.tokens, private_mode())
            if ca.acme_changed:
                write_json(ca.file(ACME_FILE), ca.acme, private_mode())
            print(f"{ca.path}: {ca.accounts} ACME accounts became tokens, {ca.pending} pending tokens got a "
                  f"JWT ID, {ca.named} certificates got the JWT ID of their token, {ca.dropped} serials were dropped")
    except OSError as e:
        print(f"apply_migration: {e}; the tree is partly migrated, restore the backup", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
