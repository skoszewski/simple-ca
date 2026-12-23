#!/bin/sh
# Runs the workflow .gitea/workflows/macos.yml on this Mac with the local Gitea runner, and writes the
# files it uploads to dist/.
set -eu

cd "$(dirname "$0")/.."

uploads="$(mktemp -d)"
trap 'rm -rf "$uploads"' EXIT

gitea-runner exec -W .gitea/workflows/macos.yml -E workflow_dispatch --image=-self-hosted \
    --artifact-server-addr 127.0.0.1 --artifact-server-path "$uploads"

# The runner stores the upload as a zip archive named blob.
unzip -o "$(find "$uploads" -type f -name blob)" -d dist
