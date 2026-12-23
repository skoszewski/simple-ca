#!/bin/sh
# Runs the job archives of the workflow .gitea/workflows/windows.yml on this Linux machine with the local Gitea
# runner and Docker, and writes the archives it uploads to dist/. windows.ps1 builds their installers on Windows.
set -eu

cd "$(dirname "$0")/.."

uploads="$(mktemp -d)"
trap 'rm -rf "$uploads"' EXIT

gitea-runner exec -W .gitea/workflows/windows.yml -j archives -E workflow_dispatch \
    --artifact-server-path "$uploads"

# The runner stores the upload as a zip archive named blob.
unzip -o "$(find "$uploads" -type f -name blob)" -d dist
