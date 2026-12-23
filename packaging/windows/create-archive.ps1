#Requires -Version 5.1

<#
.SYNOPSIS
Packs the programs of bin\ into the Windows archives of dist\.

.DESCRIPTION
Writes simple-ca-VERSION-windows-ARCH.zip, which build-msi.ps1 takes, and
simple-ca-lite-VERSION-windows-ARCH.zip, from the programs that build-binaries.ps1 built. The version
is that of the newest entry of CHANGELOG.md.

.PARAMETER Arch
The architecture, amd64 or arm64, given to build-binaries.ps1. Without it, the programs are those
built for this computer without -Arch.

.EXAMPLE
.\packaging\windows\create-archive.ps1

.EXAMPLE
.\packaging\windows\create-archive.ps1 -Arch arm64
#>
[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string] $Arch
)

$ErrorActionPreference = 'Stop'

$root = Split-Path (Split-Path $PSScriptRoot)
$bin = Join-Path $root 'bin'
$dist = Join-Path $root 'dist'
$pack = Join-Path $root '.build\pack'
$suffix = if ($Arch) { "-windows-$Arch.exe" } else { '.exe' }
$archiveArch = if ($Arch) { $Arch } else { go env GOHOSTARCH }

# The version of the newest entry of CHANGELOG.md, without the revision of a package.
$entry = Select-String -LiteralPath (Join-Path $root 'CHANGELOG.md') -Pattern '^## (\d[0-9A-Za-z.-]*)' |
    Select-Object -First 1
$version = $entry.Matches[0].Groups[1].Value -replace '-\d+$', ''

$archives = [ordered] @{
    'simple-ca'      = @('simple-ca', 'request-cert', 'token-setup', 'request-token', 'simple-ca-wif', 'simple-ca-trust')
    'simple-ca-lite' = @('simple-ca-lite')
}

foreach ($program in $archives.Values | ForEach-Object { $_ }) {
    if (-not (Test-Path -LiteralPath (Join-Path $bin "$program$suffix"))) {
        throw "bin\$program$suffix is missing; build it with build-binaries.ps1."
    }
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null
try {
    foreach ($name in $archives.Keys) {
        if (Test-Path -LiteralPath $pack) {
            Remove-Item -LiteralPath $pack -Recurse -Force
        }
        New-Item -ItemType Directory -Path $pack | Out-Null
        foreach ($program in $archives[$name]) {
            Copy-Item -LiteralPath (Join-Path $bin "$program$suffix") -Destination (Join-Path $pack "$program.exe")
        }
        $archive = Join-Path $dist "$name-$version-windows-$archiveArch.zip"
        Compress-Archive -Path (Join-Path $pack '*') -DestinationPath $archive -Force
        Write-Host $archive
    }
} finally {
    if (Test-Path -LiteralPath $pack) {
        Remove-Item -LiteralPath $pack -Recurse -Force
    }
}
