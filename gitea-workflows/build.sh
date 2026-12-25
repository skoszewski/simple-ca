#!/bin/sh
# Runs the workflow .gitea/workflows/build-local.yml on this Mac or Linux machine with the local Gitea runner,
# and writes the files it uploads to dist/. REGISTRY names the registry of the images simple-ca-deb-builder and
# simple-ca-rpm-builder.
set -eu

cd "$(dirname "$0")/.."

uploads="$(mktemp -d)"
trap 'rm -rf "$uploads"' EXIT

gitea-runner exec -W .gitea/workflows/build-local.yml -E workflow_dispatch --image=-self-hosted \
    --var REGISTRY="$REGISTRY" --artifact-server-addr 127.0.0.1 --artifact-server-path "$uploads"

# The runner stores the upload as a zip archive named blob.
unzip -o "$(find "$uploads" -type f -name blob)" -d dist
