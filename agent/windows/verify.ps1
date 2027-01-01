<#
.SYNOPSIS
Manual verification of the Windows agent. Use a disposable Windows VM with a snapshot.
.DESCRIPTION
Windows Sandbox is NOT suitable: it has no working update service and cannot test a reboot.

(default)        read-only checks; only writes its own record file for -Resume
-Apply           runs a real update cycle against a fake tower on loopback (installs updates)
-Apply -Reboot   additionally sends a reboot task; after the machine is back run -Resume
-Resume          checks the state after a reboot

Nothing is registered to start at logon or boot.
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Reboot,
    [switch]$Resume,
    # Skip the confirmation prompt of -Apply.
    [switch]$Force,
    [string]$WorkDir = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WatchtowerAgentVerify')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Module WatchtowerAgent)) {
    Import-Module (Join-Path $PSScriptRoot 'WatchtowerAgent.psm1') -DisableNameChecking
}

$script:failures = 0
$recordFile = Join-Path ([System.IO.Path]::GetTempPath()) 'watchtower-verify.json'

function Write-Check {
    [CmdletBinding()]
    param([string]$Status, [string]$Name, [string]$Detail = '')
    if ($Status -ceq 'FAIL') { $script:failures++ }
    Write-Output ('[{0}] {1} {2}' -f $Status, $Name, $Detail).TrimEnd()
}

function Invoke-Check {
    [CmdletBinding()]
    param([string]$Name, [scriptblock]$Script)
    try {
        $detail = & $Script
        Write-Check -Status 'PASS' -Name $Name -Detail ([string]($detail -join '; '))
    } catch {
        Write-Check -Status 'FAIL' -Name $Name -Detail (Get-WtErrorText $_)
    }
}

function Read-Record {
    if (Test-Path -LiteralPath $recordFile) {
        return (ConvertFrom-WtJson ([System.IO.File]::ReadAllText($recordFile)))
    }
    return $null
}

function Save-Record {
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Record)
    [System.IO.File]::WriteAllText($recordFile, (ConvertTo-WtJson $Record))
}

function Start-FakeTower {
    # Answers enroll, checkin and result on loopback from a second runspace.
    [CmdletBinding()]
    param([int]$Port, [string[]]$TaskTypes)
    $shared = [hashtable]::Synchronized(@{
            Tasks    = New-Object System.Collections.Queue
            Requests = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
        })
    foreach ($type in $TaskTypes) {
        $parameters = '{}'
        if ($type -ceq 'apply_patches') { $parameters = '{"scope":"security","restart_services":true,"reboot":"never"}' }
        $shared.Tasks.Enqueue('{"id":"verify-' + [Guid]::NewGuid().ToString('N') + '","task_type":"' + $type + '","parameters":' + $parameters + ',"reboot_within_seconds":3600}')
    }
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$Port/")
    $listener.Start()
    $server = [PowerShell]::Create()
    $null = $server.AddScript({
            param($listener, $shared)
            while ($listener.IsListening) {
                try { $context = $listener.GetContext() } catch { break }
                $reader = New-Object System.IO.StreamReader($context.Request.InputStream, [System.Text.Encoding]::UTF8)
                $body = $reader.ReadToEnd()
                $path = $context.Request.Url.AbsolutePath
                $null = $shared.Requests.Add(@{ Path = $path; Body = $body })
                $status = 200
                if ($path -ceq '/v1/agent/enroll') {
                    $status = 201
                    $answer = '{"host_id":"verify","credential":"wta_verify"}'
                } elseif ($path -ceq '/v1/agent/checkin') {
                    # Like the real tower, resend a task until its result has arrived.
                    $task = 'null'
                    if ($shared.Tasks.Count -gt 0) { $task = $shared.Tasks.Peek() }
                    $answer = '{"task":' + $task + ',"inventory_requested":false}'
                } else {
                    if ($shared.Tasks.Count -gt 0) { $null = $shared.Tasks.Dequeue() }
                    $answer = '{"status":"ok"}'
                }
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($answer)
                $context.Response.StatusCode = $status
                $context.Response.ContentType = 'application/json'
                $context.Response.ContentLength64 = $bytes.Length
                $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                $context.Response.Close()
            }
        }).AddArgument($listener).AddArgument($shared)
    $handle = $server.BeginInvoke()
    return @{ Listener = $listener; Server = $server; Handle = $handle; Shared = $shared }
}

function Stop-FakeTower {
    [CmdletBinding()]
    param([hashtable]$Tower)
    $Tower['Listener'].Stop()
    $Tower['Listener'].Close()
    $null = $Tower['Server'].EndInvoke($Tower['Handle'])
    $Tower['Server'].Dispose()
}

function Get-FreePort {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = $probe.LocalEndpoint.Port
    $probe.Stop()
    return $port
}

function Get-ResultRequest {
    [CmdletBinding()]
    param([hashtable]$Tower)
    foreach ($request in @($Tower['Shared'].Requests)) {
        if ($request['Path'] -clike '/v1/agent/tasks/*/result') { ConvertFrom-WtJson $request['Body'] }
    }
}

function Invoke-ResumeCheck {
    [CmdletBinding()]
    param([string]$WorkDir)
    $record = Read-Record
    if ($null -eq $record -or -not $record['boot_id']) {
        Write-Check -Status 'FAIL' -Name 'record from an earlier run' -Detail "not found: $recordFile"
        return
    }
    Invoke-Check 'boot id changes across a reboot' {
        $now = Get-WtBootId
        if ($now -ceq $record['boot_id']) { throw 'the boot id is unchanged (did the machine really restart?)' }
        "was $($record['boot_id']), now $now"
    }
    if (-not $record['port']) { return }
    if (-not (Test-WtElevated)) {
        Write-Check -Status 'FAIL' -Name 'resume of the reboot task' -Detail 'requires an elevated PowerShell'
        return
    }
    Write-Check -Status 'INFO' -Name 'post-reboot verification' -Detail 'waits for services to settle (up to 5 minutes)'
    $paths = New-WtPathSet -DataDir $WorkDir -ProgramDir $PSScriptRoot
    $tower = Start-FakeTower -Port $record['port'] -TaskTypes @()
    $before = $script:failures
    try {
        Invoke-Check 'agent resumes the reboot task and reports it' {
            $agent = New-WtAgent -Paths $paths -Config (Read-WtConfig -Paths $paths)
            Invoke-WtRun -Agent $agent
            $results = @(Get-ResultRequest $tower)
            if ($results.Count -lt 1) { throw 'no result was sent' }
            if ($results[0]['status'] -cne 'succeeded') { throw "status $($results[0]['status']): $($results[0]['error'])" }
            if (-not $results[0]['result']['rebooted']) { throw 'the result does not say it rebooted' }
            'succeeded'
        }
    } finally {
        Stop-FakeTower $tower
    }
    # Keep the state for another attempt when something failed.
    if ($script:failures -gt $before) { return }
    Remove-Item -LiteralPath $WorkDir -Recurse -Force
    $record['port'] = $null
    Save-Record $record
}

function Invoke-ApplyCheck {
    [CmdletBinding()]
    param([string]$WorkDir, [bool]$Reboot, [bool]$Force)
    if (-not (Test-WtElevated)) {
        Write-Check -Status 'FAIL' -Name '-Apply' -Detail 'requires an elevated PowerShell'
        return
    }
    if (-not $Force) {
        $answer = Read-Host 'This installs real updates on this machine. Type APPLY to continue'
        if ($answer -cne 'APPLY') {
            Write-Check -Status 'SKIP' -Name '-Apply' -Detail 'not confirmed'
            return
        }
    }
    foreach ($note in @(Initialize-WtDataDirectory -Path $WorkDir)) { Write-Check -Status 'INFO' -Name 'work directory' -Detail $note }
    $paths = New-WtPathSet -DataDir $WorkDir -ProgramDir $PSScriptRoot
    $port = Get-FreePort
    $config = [ordered]@{
        server_url              = "http://127.0.0.1:$port"
        allow_actions           = @('apply_patches', 'restart_services', 'reboot')
        reboot_with_active_user = $true
    }
    Write-WtFileAtomic -Path $paths['Config'] -Text (ConvertTo-WtJson $config)
    $types = @('apply_patches')
    if ($Reboot) { $types += 'reboot' }
    $tower = Start-FakeTower -Port $port -TaskTypes $types
    $rebooting = $false
    try {
        $agent = New-WtAgent -Paths $paths -Config (Read-WtConfig -Paths $paths)
        Invoke-Check 'enroll against the fake tower' {
            Invoke-WtEnroll -Agent $agent -Token 'verify-token'
            'credential stored'
        }
        Invoke-Check 'update cycle (checkin, inventory, install, result)' {
            Invoke-WtRun -Agent $agent
            $results = @(Get-ResultRequest $tower)
            if ($results.Count -lt 1) { throw 'no result was sent' }
            $first = $results[0]
            if ($first['status'] -cne 'succeeded') { throw "status $($first['status']): $($first['error'])" }
            $detail = $first['result']
            "packages=$($detail['packages']) reboot_required=$($detail['reboot_required'])"
            $detail['output']
        }
        if ($Reboot) {
            # Record before the countdown starts.
            Save-Record ([ordered]@{ boot_id = (Get-WtBootId); port = $port })
            Invoke-Check 'reboot task starts a restart' {
                Invoke-WtRun -Agent $agent
                $running = (Read-WtState -Paths $paths)['running']
                if ($null -eq $running -or $running['phase'] -cne 'rebooting') { throw 'the agent is not in the rebooting phase' }
                'restart in 60 seconds; afterwards run verify.ps1 -Resume'
            }
            $state = Read-WtState -Paths $paths
            $rebooting = $null -ne $state['running']
        }
    } finally {
        Stop-FakeTower $tower
        if (-not $rebooting) { Remove-Item -LiteralPath $WorkDir -Recurse -Force }
    }
}

Write-Output 'Watchtower agent verification. Use a disposable VM; Windows Sandbox is not suitable.'
if ($env:USERNAME -eq 'WDAGUtilityAccount') {
    Write-Check -Status 'FAIL' -Name 'environment' -Detail 'this is Windows Sandbox; use a virtual machine'
    exit 1
}

if ($Resume) {
    Invoke-ResumeCheck -WorkDir $WorkDir
} else {
    Invoke-Check 'PowerShell version' {
        if ($PSVersionTable.PSVersion -lt [Version]'5.1') { throw "too old: $($PSVersionTable.PSVersion)" }
        "$($PSVersionTable.PSVersion)"
    }
    Invoke-Check 'operating system facts' {
        $os = Get-WtOsInfo
        "$($os['Caption']) $($os['Kernel']) $($os['Arch'])"
    }
    Invoke-Check 'machine id' { if (-not (Get-WtMachineId)) { throw 'empty' } }
    Invoke-Check 'Windows Update search and classification' {
        $session = New-WtUpdateSession
        $search = Search-WtUpdate -Session $session
        if ($search['ResultCode'] -ne 2) { throw "result code $($search['ResultCode'])" }
        "$(@($search['Updates']).Count) found"
        foreach ($update in @($search['Updates'])) {
            $class = Get-WtUpdateClass $update
            '{0}{1} install={2} security={3} definition={4}' -f "`n    ", (Get-WtUpdateName $update), $class['Eligible'], $class['Security'], $class['Definition']
        }
    }
    Invoke-Check 'service list' {
        $failed = @(Get-WtFailedUnit)
        "failed automatic services: $($failed.Count) $($failed -join ', ')"
    }
    Invoke-Check 'reboot state' {
        $reasons = @(Get-WtRebootReason)
        "reasons: $($reasons.Count) $($reasons -join ', ')"
    }
    Invoke-Check 'user session detection' { "active=$(Test-WtUserSessionActive)" }

    $paths = Get-WtDefaultPathSet
    if ($null -eq (Get-WtPathInfo -Path $paths['ProgramDir'])) {
        Write-Check -Status 'SKIP' -Name 'installation' -Detail 'the agent is not installed; run install.ps1 to check ACLs and the task'
    } else {
        Invoke-Check 'program directory is not writable by users' { Assert-WtProgramDirectory -Path $paths['ProgramDir'] }
        if (Test-WtElevated) {
            Invoke-Check 'data directory is private' { Assert-WtPrivateDirectory -Path $paths['DataDir'] }
        } else {
            Write-Check -Status 'SKIP' -Name 'data directory ACL' -Detail 'requires an elevated PowerShell'
        }
        if (-not (Test-WtElevated)) {
            Write-Check -Status 'SKIP' -Name 'scheduled task' -Detail 'requires an elevated PowerShell'
        } else { Invoke-Check 'scheduled task' {
            $task = Get-WtTask
            if ($null -eq $task) { throw 'not registered' }
            $expected = Get-WtTaskCommand -Paths $paths
            $action = @($task.Actions)[0]
            if ($action.Execute -ne $expected['Execute'] -or $action.Arguments -ne $expected['Arguments']) { throw 'unexpected command' }
            if (@('SYSTEM', 'S-1-5-18') -notcontains $task.Principal.UserId) { throw "runs as $($task.Principal.UserId)" }
            if ([string]$task.Settings.MultipleInstances -ne 'IgnoreNew') { throw 'parallel runs are allowed' }
            "state=$($task.State)"
        } }
    }

    $existing = $null
    if (Test-WtElevated) { $existing = Get-WtRegistryValue -SubKey 'SOFTWARE\WatchtowerAgent\Boot' -Name 'Id' }
    if ($existing) {
        Invoke-Check 'boot id is stable' {
            if ((Get-WtBootId) -cne $existing) { throw 'two reads differ' }
            $existing
        }
        Save-Record ([ordered]@{ boot_id = [string]$existing; port = $null })
        Write-Check -Status 'INFO' -Name 'boot id recorded' -Detail 'reboot the machine, then run verify.ps1 -Resume'
    } else {
        Write-Check -Status 'SKIP' -Name 'boot id' -Detail 'needs elevation, and the agent installed (or -Apply) to have created it'
    }

    if ($Apply) { Invoke-ApplyCheck -WorkDir $WorkDir -Reboot $Reboot -Force $Force }
}

if ($script:failures -gt 0) {
    Write-Output "RESULT: FAIL ($($script:failures) failed checks)"
    exit 1
}
Write-Output 'RESULT: PASS'
exit 0
