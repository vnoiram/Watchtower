<#
.SYNOPSIS
Watchtower host agent for Windows.
.DESCRIPTION
enroll     register this host (the token is read from stdin or prompted for)
run        one checkin/task cycle (what the scheduled task does)
inventory  print facts and inventory as JSON without sending them
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('enroll', 'run', 'inventory')]
    [string]$Command,

    # enroll: replace an existing credential.
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$lock = $null
try {
    Import-Module (Join-Path $PSScriptRoot 'WatchtowerAgent.psm1') -DisableNameChecking
    $paths = Get-WtDefaultPathSet
    if ($Command -ceq 'inventory') {
        $inventory = Get-WtInventory
        $report = [ordered]@{ facts = (Get-WtFact)['Facts']; inventory = $inventory }
        Write-Output (ConvertTo-Json -InputObject (ConvertTo-WtPlain $report) -Depth 10)
        exit 0
    }
    # Refuse to read settings or secrets from a directory someone else could have prepared.
    Assert-WtPrivateDirectory -Path $paths['DataDir']
    Set-WtLogPath -Path $paths['Log']
    $agent = New-WtAgent -Paths $paths -Config (Read-WtConfig -Paths $paths)
    $lock = Enter-WtLock -Paths $paths
    if ($Command -ceq 'enroll') {
        if ((Test-Path -LiteralPath $paths['Credential']) -and -not $Force) {
            throw 'already enrolled (use -Force to replace the credential)'
        }
        if ([Console]::IsInputRedirected) {
            $token = [string][Console]::In.ReadLine()
        } else {
            $secure = Read-Host -Prompt 'Enrollment token' -AsSecureString
            $token = (New-Object System.Net.NetworkCredential('', $secure)).Password
        }
        Invoke-WtEnroll -Agent $agent -Token $token.Trim()
        Write-WtLog 'enrolled'
    } else {
        Invoke-WtRun -Agent $agent
    }
    exit 0
} catch {
    if (Get-Command Write-WtLog -ErrorAction SilentlyContinue) {
        Write-WtLog $_.Exception.Message
    } else {
        [Console]::Error.WriteLine('watchtower-agent: cannot load the agent module')
    }
    exit 1
} finally {
    if ($null -ne $lock) { $lock.Dispose() }
}
