#!/bin/sh
# Runs the workflow .gitea/workflows/linux.yml on this Linux machine with the local Gitea runner and Docker,
# and writes the files it uploads to dist/. REGISTRY names the registry of the image simple-ca-deb-builder.
set -eu

cd "$(dirname "$0")/.."

uploads="$(mktemp -d)"
trap 'rm -rf "$uploads"' EXIT

gitea-runner exec -W .gitea/workflows/linux.yml -E workflow_dispatch --var REGISTRY="$REGISTRY" \
    --artifact-server-path "$uploads"

# The runner stores the upload as a zip archive named blob.
unzip -o "$(find "$uploads" -type f -name blob)" -d dist
