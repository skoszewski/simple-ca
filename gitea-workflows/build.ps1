#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Runs the workflow .gitea/workflows/build-local.yml on this Windows computer with the local Gitea runner.

.DESCRIPTION
Builds the Windows archives and installers, for amd64 and arm64, and writes them to dist\. It needs the
runner C:\gitea-runner\gitea-runner.exe, Git, Go, the .NET SDK 10 or newer, and WiX 7.0.1 with its EULA
accepted for the current user, see docs/development.md.

.EXAMPLE
.\gitea-workflows\build.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$uploads = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
Push-Location (Split-Path $PSScriptRoot)
try {
    New-Item -ItemType Directory -Path $uploads | Out-Null

    # The job runs in Windows PowerShell, which cannot load the modules of PowerShell 7. Without PSModulePath
    # it uses its own.
    $modulePath = $env:PSModulePath
    $env:PSModulePath = $null
    try {
        & 'C:\gitea-runner\gitea-runner.exe' exec -W '.gitea/workflows/build-local.yml' -E workflow_dispatch `
            '--image=-self-hosted' --artifact-server-addr '127.0.0.1' --artifact-server-path $uploads
    } finally {
        $env:PSModulePath = $modulePath
    }
    if ($LASTEXITCODE -ne 0) {
        throw 'The workflow failed.'
    }

    # The runner stores the upload as a zip archive named blob, and Expand-Archive needs the name .zip.
    $blob = Get-ChildItem -LiteralPath $uploads -Recurse -File -Filter blob
    $archive = Join-Path $uploads 'files.zip'
    Move-Item -LiteralPath $blob.FullName -Destination $archive
    Expand-Archive -LiteralPath $archive -DestinationPath dist -Force
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $uploads) {
        Remove-Item -LiteralPath $uploads -Recurse -Force
    }
}
