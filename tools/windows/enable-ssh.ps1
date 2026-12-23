#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Configures Windows to accept SSH connections of administrators with a public key.

.DESCRIPTION
Installs the OpenSSH Server of Windows when it is missing, starts it now and with Windows, and opens
its port 22 in the firewall for the Domain, Private and Public profiles.

The keys are added to C:\ProgramData\ssh\administrators_authorized_keys, which OpenSSH Server reads
for every member of the Administrators group. Keys already in the file stay.

.PARAMETER PublicKey
One or more public keys, each as the line of a .pub file.

.PARAMETER GitHubUser
The GitHub user whose public keys are downloaded from https://github.com/USER.keys.

.EXAMPLE
.\enable-ssh.ps1 -PublicKey 'ssh-ed25519 AAAA... user@host'

.EXAMPLE
.\enable-ssh.ps1 -GitHubUser octocat
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'PublicKey')]
    [string[]] $PublicKey,

    [Parameter(Mandatory, ParameterSetName = 'GitHub')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]*$')]
    [string] $GitHubUser
)

$ErrorActionPreference = 'Stop'

# Collect and check the keys before anything is changed.
if ($GitHubUser) {
    $PublicKey = (Invoke-RestMethod -Uri "https://github.com/$GitHubUser.keys" -UseBasicParsing) -split '\r?\n'
}
$keys = @($PublicKey | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $keys) {
    throw 'There is no public key to set.'
}
foreach ($key in $keys) {
    if ($key -notmatch '^(ssh|ecdsa|sk)-[A-Za-z0-9@.-]+ [A-Za-z0-9+/]+=*( [^\r\n]*)?$') {
        throw "This is not an OpenSSH public key: $key"
    }
}

# Install OpenSSH Server.
if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
    Write-Host 'Installing OpenSSH Server...'
    $result = Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    if ($result.RestartNeeded) {
        Write-Warning 'Windows needs a restart to complete the installation.'
    }
}

# The first start creates C:\ProgramData\ssh with the configuration and the host keys.
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd

# Open the port in all three firewall profiles.
$rule = 'OpenSSH-Server-In-TCP'
if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule -Name $rule -Enabled True -Profile Any -Action Allow
} else {
    New-NetFirewallRule -Name $rule -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound `
        -Protocol TCP -LocalPort 22 -Profile Any -Action Allow | Out-Null
}

# Add the keys that the file does not have.
$file = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$lines = @()
if (Test-Path -LiteralPath $file) {
    $lines = @([IO.File]::ReadAllLines($file))
}
$added = 0
foreach ($key in $keys) {
    $data = ($key -split ' ')[1]
    if (-not ($lines | Where-Object { $_ -notmatch '^\s*#' -and ($_ -split '\s+') -ccontains $data })) {
        $lines += $key
        $added++
    }
}
[IO.File]::WriteAllLines($file, [string[]] $lines)

# OpenSSH Server ignores the file unless only Administrators and SYSTEM have access to it.
icacls.exe $file /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "The permissions of $file could not be set."
}

Write-Host "OpenSSH Server accepts connections on port 22; $added of $($keys.Count) keys added to $file."
