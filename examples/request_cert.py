#!/usr/bin/env python3
"""Request a server certificate from the signing API of simple-ca serve.

Usage: SIMPLE_CA_TOKEN=TOKEN request_cert.py [--force] [--key-type TYPE] CA_URL CN [DNS_NAME ...]
       SIMPLE_CA_TOKEN_FILE=FILE request_cert.py [--force] [--key-type TYPE] CA_URL CN [DNS_NAME ...]
       [SIMPLE_CA_TOKEN_FILE=FILE] request_cert.py [--force] [--key-type TYPE] --setup-code CODE CA_URL CN [DNS_NAME ...]

A setup code is exchanged for the token at /api/token-setup of the server of CA_URL first; the
token is written to SIMPLE_CA_TOKEN_FILE when it is set. An existing key, or the token file of a
setup code, is overwritten only with --force. The openssl command makes a key of --key-type, rsa
(RSA 4096), ec (ECDSA P-256) or mldsa65 (ML-DSA-65), or without it of the type of the key of the CA
in CA_URL/ca_cert.pem, and a certificate signing request for the CN, with the CN and the DNS names
as its DNS names. The request is sent to the signing API of the CA at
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

# The openssl req -newkey arguments of each key type.
NEW_KEY = {
    "rsa": ["-newkey", "rsa:4096"],
    "ec": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "mldsa65": ["-newkey", "ML-DSA-65"],
}

# The key types of the public key algorithms openssl x509 -text names.
KEY_TYPES = {"rsaEncryption": "rsa", "id-ecPublicKey": "ec", "ML-DSA-65": "mldsa65"}


def check_issuing_ca(ca_url, status):
    """Exit with the error that the server has no issuing CA NAME for a 404 of CA_URL SERVER/NAME."""
    parts = urllib.parse.urlsplit(ca_url)
    name = parts.path.strip("/")
    if status == 404 and name:
        sys.exit(f"{parts.scheme}://{parts.netloc} has no issuing CA {name}")


def ca_key_type(ca_url):
    """Return the key type of the key of the CA certificate at CA_URL/ca_cert.pem."""
    target = ca_url + "/ca_cert.pem"
    try:
        with urllib.request.urlopen(target) as response:
            pem = response.read().decode()
    except urllib.error.HTTPError as e:
        check_issuing_ca(ca_url, e.code)
        sys.exit(f"{target}: {e.code} {e.read().decode(errors='replace').strip()}")
    except urllib.error.URLError as e:
        sys.exit(f"{target}: {e.reason}")
    shown = subprocess.run(["openssl", "x509", "-noout", "-text"], check=False, input=pem, capture_output=True,
                           text=True)
    if shown.returncode != 0:
        sys.exit(f"{target}: openssl x509 failed:\n{shown.stderr}")
    for line in shown.stdout.splitlines():
        algorithm = line.strip().removeprefix("Public Key Algorithm: ")
        if algorithm != line.strip():
            if algorithm not in KEY_TYPES:
                sys.exit(f"the key of the CA at {ca_url} is {algorithm}, of none of the types "
                         f"{', '.join(NEW_KEY)}; give --key-type")
            return KEY_TYPES[algorithm]
    sys.exit(f"{target}: openssl x509 names no public key algorithm")


def main():
    token, token_file = os.environ.get("SIMPLE_CA_TOKEN", ""), os.environ.get("SIMPLE_CA_TOKEN_FILE", "")
    args, code, force, key_type = sys.argv[1:], "", False, ""
    while True:
        if args[:1] == ["--force"]:
            force, args = True, args[1:]
        elif args[:1] == ["--setup-code"] and len(args) >= 2:
            code, args = args[1], args[2:]
        elif args[:1] == ["--key-type"] and len(args) >= 2:
            key_type, args = args[1], args[2:]
        else:
            break
    if len(args) < 2 or not (token or token_file or code):
        sys.exit(__doc__.split("\n\n")[1])
    if token and (token_file or code):
        sys.exit("set SIMPLE_CA_TOKEN or SIMPLE_CA_TOKEN_FILE, or give --setup-code, not two of them")
    if key_type and key_type not in NEW_KEY:
        sys.exit(f"--key-type '{key_type}' must be one of {', '.join(NEW_KEY)}")
    url, cn, *names = args
    ca_url = url.rstrip("/").removesuffix("/api/sign")
    url = ca_url + "/api/sign"
    prefix = "wildcard." + cn[2:] if cn.startswith("*.") else cn
    key_path, cert_path, chain_path = f"{prefix}_key.pem", f"{prefix}_cert.pem", f"{prefix}_chain.pem"
    # The files are checked before the setup code is used.
    for path in [key_path] + ([token_file] if code and token_file else []):
        if not force and os.path.exists(path):
            sys.exit(f"{path} already exists; use --force to overwrite it")
    # The key type of the CA is read before the setup code is used.
    key_type = key_type or ca_key_type(ca_url)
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
        made = subprocess.run(["openssl", "req", "-new", *NEW_KEY[key_type],
                               "-nodes", "-keyout", new_key, "-subj", "/CN=" + cn,
                               "-addext", "subjectAltName=" + sans], check=False, capture_output=True,
                              text=True)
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
            check_issuing_ca(ca_url, e.code)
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
