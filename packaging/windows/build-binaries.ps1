#Requires -Version 5.1

<#
.SYNOPSIS
Builds the programs for Windows on Windows, to bin\.

.DESCRIPTION
Builds simple-ca, request-cert, token-setup, request-token, simple-ca-wif, simple-ca-lite and
simple-ca-trust as development builds, as make does on macOS and Linux.

It needs Go, the .NET SDK 10 or newer, and Git.

.PARAMETER Arch
The architecture, amd64 or arm64, which is then part of the file names, as in
simple-ca-windows-arm64.exe. Without it, the programs are for this computer: simple-ca.exe.

.EXAMPLE
.\packaging\windows\build-binaries.ps1

.EXAMPLE
.\packaging\windows\build-binaries.ps1 -Arch arm64
#>
[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string] $Arch
)

$ErrorActionPreference = 'Stop'

foreach ($command in 'go', 'dotnet', 'git') {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "$command is not installed, or not on the PATH."
    }
}

$root = Split-Path (Split-Path $PSScriptRoot)
$bin = Join-Path $root 'bin'
$suffix = if ($Arch) { "-windows-$Arch.exe" } else { '.exe' }
$goArch = if ($Arch) { $Arch } else { go env GOHOSTARCH }
$dotnetArch = @{ amd64 = 'x64'; arm64 = 'arm64' }[$goArch]
$trust = Join-Path $root '.build\trust-windows'
$variables = 'GOOS', 'GOARCH', 'CGO_ENABLED', 'Version', 'InformationalVersion'
$resources = @()
$saved = @{}
foreach ($name in $variables) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}

Push-Location (Join-Path $root 'src')
try {
    # The version of the newest entry of CHANGELOG.md, a release candidate while it has no tag.
    $entry = Select-String -LiteralPath (Join-Path $root 'CHANGELOG.md') -Pattern '^## (\d[0-9A-Za-z.-]*)' |
        Select-Object -First 1
    $version = "v$($entry.Matches[0].Groups[1].Value)"
    git rev-parse -q --verify "refs/tags/$version" | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $version = git describe --tags --match 'v[0-9]*' --dirty
        if ($LASTEXITCODE -ne 0) {
            throw 'git describe failed.'
        }
    } else {
        $version = "$version-rc"
    }

    # The file version of the programs, without the revision of a package.
    $fileVersion = $entry.Matches[0].Groups[1].Value -replace '-\d+$', ''
    $arm = if ($goArch -eq 'arm64') { 'true' } else { 'false' }

    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    $env:CGO_ENABLED = '0'
    foreach ($program in 'simple-ca', 'request-cert', 'token-setup', 'request-token', 'simple-ca-wif', 'simple-ca-lite') {
        $package = if ($program -eq 'simple-ca') { '.' } else { "./cmd/$program" }
        Write-Host "bin\$program$suffix"

        # go build links the resource file with the file version. goversioninfo runs on this computer, so it is
        # compiled without GOOS and GOARCH.
        $env:GOOS = $null
        $env:GOARCH = $null
        $resource = "$package/resource_windows_$goArch.syso"
        $resources += Join-Path (Get-Location) $resource
        go run 'github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0' '-64' "-arm=$arm" `
            '-propagate-ver-strings' '-file-version' $fileVersion '-product-version' $fileVersion `
            '-description' $program '-internal-name' $program '-original-name' "$program.exe" `
            '-o' $resource '../packaging/windows/versioninfo.json'
        if ($LASTEXITCODE -ne 0) {
            throw "The file version of $program could not be written."
        }

        $env:GOOS = 'windows'
        $env:GOARCH = $goArch
        go build -ldflags "-X main.buildVersion=$version" -o (Join-Path $bin "$program$suffix") $package
        if ($LASTEXITCODE -ne 0) {
            throw "$program could not be built."
        }
    }

    Write-Host "bin\simple-ca-trust$suffix"
    $project = Join-Path $root 'trust\windows\simple-ca-trust.csproj'
    Copy-Item -LiteralPath "$project.in" -Destination $project
    # Version sets the file version, InformationalVersion the version simple-ca-trust prints.
    $env:Version = $fileVersion
    $env:InformationalVersion = 'dev'
    dotnet publish $project -c Release -r "win-$dotnetArch" -o $trust
    if ($LASTEXITCODE -ne 0) {
        throw 'simple-ca-trust could not be built.'
    }
    Copy-Item -LiteralPath (Join-Path $trust 'simple-ca-trust.exe') -Destination (Join-Path $bin "simple-ca-trust$suffix")
} finally {
    Pop-Location
    foreach ($name in $variables) {
        [Environment]::SetEnvironmentVariable($name, $saved[$name])
    }
    foreach ($resource in $resources) {
        if (Test-Path -LiteralPath $resource) {
            Remove-Item -LiteralPath $resource -Force
        }
    }
    if (Test-Path -LiteralPath $trust) {
        Remove-Item -LiteralPath $trust -Recurse -Force
    }
}
