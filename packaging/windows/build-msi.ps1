#Requires -Version 5.1

<#
.SYNOPSIS
Builds the Windows installer of simple-ca or simple-ca-lite from its Windows archive.

.DESCRIPTION
Writes the installer next to the archive, with its name and .msi. The program, the version and the
architecture are those of the name of the archive. An older installer of the program and the
architecture in the directory is removed. WiX validates the installer, and the script fails when it
finds errors.

It needs the WiX tool 7.0.1 with its EULA accepted, see docs/development.md, and adds the extensions
of WiX itself. The validation needs a user who can run Windows Installer; a service that runs the
script needs the account of an administrator.

.PARAMETER Archive
The archive, simple-ca-VERSION-windows-ARCH.zip or simple-ca-lite-VERSION-windows-ARCH.zip.

.EXAMPLE
.\packaging\windows\build-msi.ps1 dist\simple-ca-1.43.1-windows-amd64.zip

.EXAMPLE
.\packaging\windows\build-msi.ps1 dist\simple-ca-lite-1.43.1-windows-amd64.zip
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [string] $Archive
)

$ErrorActionPreference = 'Stop'

$root = Split-Path (Split-Path $PSScriptRoot)
$zip = Get-Item -LiteralPath $Archive
if ($zip.Name -notmatch '^(simple-ca|simple-ca-lite)-(\d+\.\d+\.\d+)-windows-(amd64|arm64)\.zip$') {
    throw "$($zip.Name) is not named simple-ca-VERSION-windows-ARCH.zip or simple-ca-lite-VERSION-windows-ARCH.zip"
}
$product = $Matches[1]
$version = $Matches[2]
$arch = $Matches[3]
$wixArch = @{ amd64 = 'x64'; arm64 = 'arm64' }[$arch]
$extensions = 'WixToolset.Util.wixext', 'WixToolset.UI.wixext'

$work = Join-Path $root ".build\msi-$product-$arch"
if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force
}

try {
    $programs = Join-Path $work 'programs'
    Expand-Archive -LiteralPath $zip.FullName -DestinationPath $programs

    # The license page of the installer shows LICENSE as an RTF file.
    $license = Join-Path $work 'license.rtf'
    $text = [IO.File]::ReadAllText((Join-Path $root 'LICENSE')).Trim() -replace '([\\{}])', '\$1' -replace '\r?\n', "\par`n"
    [IO.File]::WriteAllText($license, "{\rtf1\ansi\deff0{\fonttbl{\f0 Tahoma;}}\fs18`n$text\par`n}", [Text.Encoding]::ASCII)

    foreach ($extension in $extensions) {
        wix extension add --global "$extension/7.0.1"
        if ($LASTEXITCODE -ne 0) {
            throw "The WiX extension $extension could not be added."
        }
    }

    Get-ChildItem -Path $zip.DirectoryName -File |
        Where-Object Name -Match "^$product-\d+\.\d+\.\d+-windows-$arch\.msi$" | Remove-Item
    $msi = Join-Path $zip.DirectoryName "$($zip.BaseName).msi"
    wix build (Join-Path $PSScriptRoot "$product.wxs") -arch $wixArch -ext $extensions[0] -ext $extensions[1] `
        -d "Version=$version" -d "Programs=$programs" -bindvariable "WixUILicenseRtf=$license" -o $msi
    if ($LASTEXITCODE -ne 0) {
        throw 'The installer could not be built.'
    }
    wix msi validate $msi
    if ($LASTEXITCODE -ne 0) {
        throw "The validation of $msi found errors."
    }
    Write-Host $msi
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
