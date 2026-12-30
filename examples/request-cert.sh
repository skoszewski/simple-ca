#!/bin/bash
# Request a server certificate from the signing API of simple-ca serve.
#
# Usage: request-cert.sh [--ca-url CA_URL] [--token TOKEN] CN [DNS_NAME ...]
#
# --ca-url  URL of the CA, such as https://pki.example.com/servers (default: $SIMPLE_CA_URL)
# --token   API token of the CA (default: $SIMPLE_CA_TOKEN)
#
# Writes CN_key.pem, CN_cert.pem and CN_chain.pem to the working directory; the key must not exist.

while [[ $1 == -* ]]; do
  case $1 in
    --ca-url) SIMPLE_CA_URL=$2; shift ;;
    --token) SIMPLE_CA_TOKEN=$2; shift ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
  shift
done

if [ -z "$SIMPLE_CA_URL" ]; then
  echo "give --ca-url or set SIMPLE_CA_URL" >&2
  exit 1
fi
if [ -z "$SIMPLE_CA_TOKEN" ]; then
  echo "give --token or set SIMPLE_CA_TOKEN" >&2
  exit 1
fi
if [ $# -eq 0 ]; then
  echo "Usage: request-cert.sh [--ca-url CA_URL] [--token TOKEN] CN [DNS_NAME ...]" >&2
  exit 1
fi

set -e
CN=$1
if [ -e "${CN}_key.pem" ]; then
  echo "${CN}_key.pem already exists" >&2
  exit 1
fi

# The CN is also the first DNS name.
SANS="DNS:$CN"
shift
for NAME in "$@"; do
  SANS="$SANS,DNS:$NAME"
done
CSR=$(openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "${CN}_key.pem" -subj "/CN=$CN" -addext "subjectAltName=$SANS")

BODY=$(jq -n --arg csr "$CSR" --arg name "$CN" '{csr: $csr, type: "server", days: 365, name: $name}')
if ! ANSWER=$(curl -sS --fail-with-body \
  -H "Authorization: Bearer $SIMPLE_CA_TOKEN" \
  -H "Content-Type: application/json" \
  --data "$BODY" "$SIMPLE_CA_URL/api/sign"); then
  echo "$ANSWER" >&2
  rm "${CN}_key.pem"
  exit 1
fi

echo "$ANSWER" | jq -r .certificate > "${CN}_cert.pem"
echo "$ANSWER" | jq -r .chain > "${CN}_chain.pem"
