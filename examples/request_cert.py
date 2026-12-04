#!/usr/bin/env python3
"""Request a server certificate from the signing API of simple-ca serve.

Usage: SIMPLE_CA_TOKEN=TOKEN request_cert.py [--force] CA_URL CN [DNS_NAME ...]
       SIMPLE_CA_TOKEN_FILE=FILE request_cert.py [--force] CA_URL CN [DNS_NAME ...]
       [SIMPLE_CA_TOKEN_FILE=FILE] request_cert.py [--force] --setup-code CODE CA_URL CN [DNS_NAME ...]

A setup code is exchanged for the token at /api/token-setup of the server of CA_URL first; the
token is written to SIMPLE_CA_TOKEN_FILE when it is set. An existing key, or the token file of a
setup code, is overwritten only with --force. The openssl command makes an EC P-256 key and a certificate signing request for the CN, with the
CN and the DNS names as its DNS names. The request is sent to the signing API of the CA at
CA_URL, such as https://pki.example.com/servers, with a token made by simple-ca token create, in
SIMPLE_CA_TOKEN or in the file SIMPLE_CA_TOKEN_FILE names, the certificate type in
SIMPLE_CA_TYPE, server when it is unset, the validity in days in SIMPLE_CA_DAYS, 365 when it is
unset, and the name of the certificate file of the CA directory, the prefix of the files written
here. The key, the certificate and the chain are written to CN_key.pem, CN_cert.pem and
CN_chain.pem, a wildcard CN *.NAME as wildcard.NAME; the key only once the certificate is signed.
"""

import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request


def main():
    token, token_file = os.environ.get("SIMPLE_CA_TOKEN", ""), os.environ.get("SIMPLE_CA_TOKEN_FILE", "")
    args, code, force = sys.argv[1:], "", False
    while True:
        if args[:1] == ["--force"]:
            force, args = True, args[1:]
        elif args[:1] == ["--setup-code"] and len(args) >= 2:
            code, args = args[1], args[2:]
        else:
            break
    if len(args) < 2 or not (token or token_file or code):
        sys.exit(__doc__.split("\n\n")[1])
    if token and (token_file or code):
        sys.exit("set SIMPLE_CA_TOKEN or SIMPLE_CA_TOKEN_FILE, or give --setup-code, not two of them")
    url, cn, *names = args
    url = url.rstrip("/").removesuffix("/api/sign") + "/api/sign"
    prefix = "wildcard." + cn[2:] if cn.startswith("*.") else cn
    key_path, cert_path, chain_path = f"{prefix}_key.pem", f"{prefix}_cert.pem", f"{prefix}_chain.pem"
    # The files are checked before the setup code is used.
    for path in [key_path] + ([token_file] if code and token_file else []):
        if not force and os.path.exists(path):
            sys.exit(f"{path} already exists; use --force to overwrite it")
    if code:
        parts = urllib.parse.urlsplit(args[0])
        if not parts.scheme or not parts.netloc:
            sys.exit(f"{args[0]} is not a URL such as https://pki.example.com/servers")
        setup_url = f"{parts.scheme}://{parts.netloc}/api/token-setup"
        request = urllib.request.Request(setup_url, data=json.dumps({"code": code}).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as response:
                token = json.load(response)["token"]
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            try:
                text = json.loads(text)["error"]
            except (ValueError, KeyError, TypeError):
                pass
            sys.exit(f"{setup_url}: {e.code} {text.strip()}")
        except urllib.error.URLError as e:
            sys.exit(f"{setup_url}: {e.reason}")
        if token_file:
            if force and os.path.exists(token_file):
                os.remove(token_file)
            with open(os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(token + "\n")
            print(f"Token written to {token_file}")
    elif token_file:
        try:
            with open(token_file) as f:
                token = f.read().strip()
        except OSError as e:
            sys.exit(f"SIMPLE_CA_TOKEN_FILE: {e}")
        if not token:
            sys.exit(f"SIMPLE_CA_TOKEN_FILE: {token_file} is empty")

    with tempfile.TemporaryDirectory(dir=".") as tmp:
        new_key = os.path.join(tmp, "key.pem")
        sans = ",".join("DNS:" + n for n in dict.fromkeys([cn, *names]))
        made = subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                               "-nodes", "-keyout", new_key, "-subj", "/CN=" + cn,
                               "-addext", "subjectAltName=" + sans], capture_output=True, text=True)
        if made.returncode != 0:
            sys.exit(f"openssl req failed:\n{made.stderr}")

        try:
            days = int(os.environ.get("SIMPLE_CA_DAYS") or 365)
        except ValueError:
            sys.exit(f"SIMPLE_CA_DAYS: '{os.environ['SIMPLE_CA_DAYS']}' is not a number of days")
        body = {"csr": made.stdout, "type": os.environ.get("SIMPLE_CA_TYPE") or "server", "days": days, "name": prefix}
        request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(request) as response:
                result = json.load(response)
        except urllib.error.HTTPError as e:
            # The API answers with {"error": ...}; a URL that is not the API answers with text.
            text = e.read().decode(errors="replace")
            try:
                text = json.loads(text)["error"]
            except (ValueError, KeyError, TypeError):
                pass
            sys.exit(f"{url}: {e.code} {text.strip()}")
        except urllib.error.URLError as e:
            sys.exit(f"{url}: {e.reason}")

        with open(cert_path, "w") as f:
            f.write(result["certificate"])
        with open(chain_path, "w") as f:
            f.write(result["chain"])
        os.replace(new_key, key_path)
    print(f"Certificate {result['serial']} written to {cert_path}, its chain to {chain_path} and its key to {key_path}")


if __name__ == "__main__":
    main()
