#!/usr/bin/env python3
"""Request a server certificate from the signing API of simple-ca serve.

Writes CN_key.pem, CN_cert.pem and CN_chain.pem to the working directory; the key must not exist.
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--ca-url", default=os.environ.get("SIMPLE_CA_URL"),
                    help="URL of the CA, such as https://pki.example.com/servers (default: $SIMPLE_CA_URL)")
parser.add_argument("--token", default=os.environ.get("SIMPLE_CA_TOKEN"),
                    help="API token of the CA (default: $SIMPLE_CA_TOKEN)")
parser.add_argument("cn", help="CN of the certificate and its first DNS name")
parser.add_argument("dns_names", nargs="*", help="other DNS names")
args = parser.parse_args()
if not args.ca_url:
    parser.error("give --ca-url or set SIMPLE_CA_URL")
if not args.token:
    parser.error("give --token or set SIMPLE_CA_TOKEN")

key_path = f"{args.cn}_key.pem"
if os.path.exists(key_path):
    sys.exit(f"{key_path} already exists")

sans = ",".join("DNS:" + name for name in [args.cn, *args.dns_names])
csr = subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                      "-keyout", key_path, "-subj", "/CN=" + args.cn, "-addext", "subjectAltName=" + sans],
                     check=True, stdout=subprocess.PIPE, text=True).stdout

request = urllib.request.Request(
    args.ca_url + "/api/sign",
    data=json.dumps({"csr": csr, "type": "server", "days": 365, "name": args.cn}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + args.token})
try:
    with urllib.request.urlopen(request) as response:
        answer = json.load(response)
except urllib.error.HTTPError as e:
    os.remove(key_path)
    sys.exit(f"{e.code} {e.read().decode()}")

with open(f"{args.cn}_cert.pem", "w") as f:
    f.write(answer["certificate"])
with open(f"{args.cn}_chain.pem", "w") as f:
    f.write(answer["chain"])
