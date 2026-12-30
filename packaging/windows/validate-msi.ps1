#Requires -Version 5.1

<#
.SYNOPSIS
Validates a Windows installer of simple-ca or simple-ca-lite.

.DESCRIPTION
WiX checks the installer with Windows Installer, and the script fails when it finds errors.

It needs the WiX tool 7.0.1 with its EULA accepted, see docs/development.md. A service account without the
rights of an administrator typically cannot run the validation.

.PARAMETER Installer
The installer, which build-msi.ps1 wrote.

.EXAMPLE
.\packaging\windows\validate-msi.ps1 dist\simple-ca-1.43.1-windows-amd64.msi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [string] $Installer
)

$ErrorActionPreference = 'Stop'

$msi = (Get-Item -LiteralPath $Installer).FullName
wix msi validate $msi
if ($LASTEXITCODE -ne 0) {
    throw "The validation of $msi found errors."
}
