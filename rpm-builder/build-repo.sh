#!/bin/sh
# Builds a signed dnf repository of the .rpm files in the working directory, and signs these files too, with
# the key in /run/secrets/gpg_key, unlocked with the passphrase in /run/secrets/gpg_passphrase when it is given.
set -eu

export GNUPGHOME=/tmp/gnupg
mkdir -m 700 "$GNUPGHOME"
set -- --batch --yes
if [ -f /run/secrets/gpg_passphrase ]; then
    set -- "$@" --pinentry-mode loopback --passphrase-file /run/secrets/gpg_passphrase
fi
gpg "$@" --import /run/secrets/gpg_key
KEY=$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')

rpmsign --define "_gpg_sign_cmd_extra_args $*" --key-id "$KEY" --addsign ./*.rpm
createrepo_c .
gpg "$@" --armor --detach-sign repodata/repomd.xml
gpg --armor --export > key.asc
