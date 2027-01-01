<#
.SYNOPSIS
Install or remove the Watchtower host agent. Run from an elevated PowerShell.
.DESCRIPTION
The enrollment token is prompted for, or read from stdin when input is redirected; it is never
taken from the command line. Running again keeps the config and credential unless options say
otherwise.
.EXAMPLE
.\install.ps1 -ServerUrl https://tower.example.com -AllowReboot
.EXAMPLE
.\install.ps1 -OperatorKey .\operator-key.json -GrantGroup desktops
.EXAMPLE
.\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$ServerUrl,

    # Let the tower reboot this machine. -AllowReboot:$false withdraws it.
    [switch]$AllowReboot,

    # Reboot even while someone is signed in (unsaved work is lost).
    [switch]$RebootWithActiveUser,

    # Only change anything when a grant signed by this key permits it for -GrantGroup.
    # To stop requiring grants, remove operator_keys and grant_group from config.json.
    [ValidateNotNullOrEmpty()]
    [string]$OperatorKey,

    [ValidateNotNullOrEmpty()]
    [string]$GrantGroup,

    [switch]$Reenroll,

    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    Import-Module (Join-Path $PSScriptRoot 'WatchtowerAgent.psm1') -DisableNameChecking
    $paths = Get-WtDefaultPathSet
    if ($Uninstall) {
        Uninstall-WtAgent -Paths $paths
        exit 0
    }
    $options = @{ Paths = $paths; SourceDir = $PSScriptRoot; ServerUrl = $ServerUrl; Reenroll = $Reenroll }
    if ($PSBoundParameters.ContainsKey('AllowReboot')) { $options['AllowReboot'] = [bool]$AllowReboot }
    if ($PSBoundParameters.ContainsKey('RebootWithActiveUser')) { $options['RebootWithActiveUser'] = [bool]$RebootWithActiveUser }
    if ($OperatorKey) { $options['OperatorKeyFile'] = $OperatorKey }
    if ($GrantGroup) { $options['GrantGroup'] = $GrantGroup }
    $options['ReadToken'] = {
        if ([Console]::IsInputRedirected) { return ([string][Console]::In.ReadLine()).Trim() }
        $secure = Read-Host -Prompt 'Enrollment token' -AsSecureString
        return (New-Object System.Net.NetworkCredential('', $secure)).Password.Trim()
    }
    Install-WtAgent @options
    exit 0
} catch {
    [Console]::Error.WriteLine('install failed: ' + $_.Exception.Message)
    exit 1
}
