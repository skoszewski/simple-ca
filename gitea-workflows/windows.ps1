#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Runs the job msi of the workflow .gitea/workflows/windows.yml on this Windows computer with the local
Gitea runner.

.DESCRIPTION
Builds the installers of the archives in dist\, which windows.sh builds on Linux, and writes them to
dist\. It needs the runner C:\gitea-runner\gitea-runner.exe, and WiX 7.0.1 with its EULA accepted for
the current user, see docs/development.md.

.EXAMPLE
.\gitea-workflows\windows.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$uploads = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
Push-Location (Split-Path $PSScriptRoot)
try {
    if (-not (Test-Path -Path 'dist\*.zip')) {
        throw 'dist has no archives; build them with gitea-workflows/windows.sh on Linux.'
    }
    New-Item -ItemType Directory -Path $uploads | Out-Null

    # The job runs in Windows PowerShell, which cannot load the modules of PowerShell 7. Without PSModulePath
    # it uses its own.
    $modulePath = $env:PSModulePath
    $env:PSModulePath = $null
    try {
        # Git ignores dist, and the job needs its archives.
        & 'C:\gitea-runner\gitea-runner.exe' exec -W '.gitea/workflows/windows.yml' -j msi -E workflow_dispatch `
            '--image=-self-hosted' '--use-gitignore=false' --var 'ARCHIVES_IN_DIST=true' `
            --artifact-server-addr '127.0.0.1' --artifact-server-path $uploads
    } finally {
        $env:PSModulePath = $modulePath
    }
    if ($LASTEXITCODE -ne 0) {
        throw 'The workflow failed.'
    }

    # The runner stores the upload as a zip archive named blob, and Expand-Archive needs the name .zip.
    $blob = Get-ChildItem -LiteralPath $uploads -Recurse -File -Filter blob
    $archive = Join-Path $uploads 'installers.zip'
    Move-Item -LiteralPath $blob.FullName -Destination $archive
    Expand-Archive -LiteralPath $archive -DestinationPath dist -Force
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $uploads) {
        Remove-Item -LiteralPath $uploads -Recurse -Force
    }
}
