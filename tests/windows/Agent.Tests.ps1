# State machine tests. Every OS access is mocked; the JSON and state code is real.
BeforeAll {
    $script:ModulePath = Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.psm1'
    Import-Module $script:ModulePath -Force -DisableNameChecking

    function New-FakeUpdate {
        param([string]$KB, [string]$Title = "Update $KB", [string[]]$Categories = @('0fa1201d-4330-4fa8-8ae9-b877473b6441'))
        $update = [pscustomobject]@{
            Title                = $Title
            KBArticleIDs         = @($KB)
            Categories           = @($Categories | ForEach-Object { [pscustomobject]@{ CategoryID = $_ } })
            MsrcSeverity         = ''
            BrowseOnly           = $false
            InstallationBehavior = [pscustomobject]@{ CanRequestUserInput = $false; Impact = 0 }
            EulaAccepted         = $true
            IsDownloaded         = $false
            Identity             = [pscustomobject]@{ UpdateID = "id-$KB"; RevisionNumber = 1 }
        }
        return $update
    }

    function Add-Task {
        param([string]$Id = 't-1', [string]$Type = 'apply_patches', $Parameters = @{ scope = 'security'; restart_services = $true; reboot = 'never' }, $Within = 3600)
        $global:Wt.Tasks.Enqueue(@{ id = $Id; task_type = $Type; parameters = $Parameters; reboot_within_seconds = $Within })
    }

    function New-TestAgent {
        $config = Read-WtConfig -Paths $global:Wt.Paths
        return (New-WtAgent -Paths $global:Wt.Paths -Config $config)
    }

    function Invoke-Tick {
        $global:Wt.Agent = New-TestAgent
        Invoke-WtRun -Agent $global:Wt.Agent
    }

    function Get-Disk { Read-WtState -Paths $global:Wt.Paths }

    function Get-Sent {
        param([string]$Like)
        @($global:Wt.Requests | Where-Object { $_.Path -like $Like } | ForEach-Object { $_.Body | ConvertFrom-Json })
    }

    function Set-Config {
        param([hashtable]$Values)
        $config = @{ server_url = 'https://tower.example.com'; allow_actions = @('apply_patches', 'restart_services', 'reboot') }
        foreach ($key in $Values.Keys) { $config[$key] = $Values[$key] }
        Set-Content -LiteralPath $global:Wt.Paths.Config -Value (ConvertTo-Json -InputObject $config)
    }
}

Describe 'agent' {
BeforeEach {
    $data = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $data
    $global:Wt = @{
        Paths       = New-WtPathSet -DataDir $data -ProgramDir (Join-Path $data 'program')
        Boot        = 'boot-1'
        Mono        = 500.0
        Now         = [long]1800000000
        Requests    = New-Object System.Collections.Generic.List[object]
        Tasks       = New-Object System.Collections.Queue
        Status      = @{}
        Data        = @{}
        Requested   = $false
        Services    = @()
        RebootFlag  = $false
        RegKeys     = @()
        Processes   = @()
        Updates     = @()
        SearchCode  = 2
        SearchThrows = $false
        Busy        = $false
        RebootFirst = $false
        InstallCode = 2
        # KB -> @{ Code; Reboot } for installations with mixed outcomes.
        Outcome     = @{}
        Shutdown    = 0
        Shutdowns   = 0
        Logs        = New-Object System.Collections.Generic.List[string]
        OnInstall   = $null
        OnSend      = $null
    }
    Set-Content -LiteralPath $global:Wt.Paths.Credential -Value 'wta_secret'
    Set-Config @{}

    Mock -ModuleName WatchtowerAgent Write-WtLog { $global:Wt.Logs.Add($Message) }
    Mock -ModuleName WatchtowerAgent Get-WtBootId { $global:Wt.Boot }
    Mock -ModuleName WatchtowerAgent Get-WtMonotonic { $global:Wt.Mono }
    Mock -ModuleName WatchtowerAgent Get-WtUnixTime { $global:Wt.Now }
    Mock -ModuleName WatchtowerAgent Start-WtSleep { $global:Wt.Mono += $Seconds }
    Mock -ModuleName WatchtowerAgent Get-WtOsInfo { @{ Caption = 'Microsoft Windows Test'; Version = '10.0.1'; Kernel = '10.0.1.2'; Arch = 'AMD64' } }
    Mock -ModuleName WatchtowerAgent Get-WtHostname { 'win-1' }
    Mock -ModuleName WatchtowerAgent Get-WtMachineId { 'machine-1' }
    Mock -ModuleName WatchtowerAgent Get-WtServiceList { $global:Wt.Services }
    Mock -ModuleName WatchtowerAgent Get-WtSystemInfoRebootRequired { $global:Wt.RebootFlag }
    Mock -ModuleName WatchtowerAgent Test-WtRegistryKey { @($global:Wt.RegKeys | Where-Object { $SubKey.EndsWith($_) }).Count -gt 0 }
    Mock -ModuleName WatchtowerAgent Get-WtUserProcessList { $global:Wt.Processes }
    Mock -ModuleName WatchtowerAgent New-WtUpdateSession { 'session' }
    Mock -ModuleName WatchtowerAgent Search-WtUpdate {
        if ($global:Wt.SearchThrows) { throw 'search exploded' }
        @{ ResultCode = $global:Wt.SearchCode; Updates = @($global:Wt.Updates) }
    }
    Mock -ModuleName WatchtowerAgent Get-WtInstallerState { @{ IsBusy = $global:Wt.Busy; RebootRequiredBeforeInstallation = $global:Wt.RebootFirst } }
    Mock -ModuleName WatchtowerAgent Save-WtUpdate {
        foreach ($update in $Updates) { $update.IsDownloaded = $true }
        @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) }
    }
    Mock -ModuleName WatchtowerAgent Install-WtUpdate {
        if ($global:Wt.OnInstall) { & $global:Wt.OnInstall }
        $code = $global:Wt.InstallCode
        $items = @($Updates | ForEach-Object {
                $kb = $_.KBArticleIDs[0]
                if ($global:Wt.Outcome.ContainsKey($kb)) {
                    @{ ResultCode = $global:Wt.Outcome[$kb].Code; HResult = 0; RebootRequired = $global:Wt.Outcome[$kb].Reboot }
                } else {
                    @{ ResultCode = $code; HResult = 0; RebootRequired = $false }
                }
            })
        if (@($items | Where-Object { $_.ResultCode -ne 2 }).Count -gt 0 -and $code -eq 2) { $code = 3 }
        @{ ResultCode = $code; Items = $items }
    }
    Mock -ModuleName WatchtowerAgent Invoke-WtShutdown { $global:Wt.Shutdowns++; $global:Wt.Shutdown }
    Mock -ModuleName WatchtowerAgent Send-WtHttpPost {
        $path = ([Uri]$Uri).AbsolutePath
        $text = [System.Text.Encoding]::UTF8.GetString($Body)
        $global:Wt.Requests.Add(@{ Path = $path; Body = $text; Headers = $Headers })
        if ($global:Wt.OnSend) { & $global:Wt.OnSend $path }
        $kind = if ($path -like '*/result') { 'result' } else { ($path -split '/')[-1] }
        $status = 200
        if ($global:Wt.Status.ContainsKey($kind) -and $global:Wt.Status[$kind].Count -gt 0) { $status = $global:Wt.Status[$kind].Dequeue() }
        if ($status -eq 0) { return @{ Status = 0; Text = ''; Error = 'request failed: Timeout' } }
        $reply = @{ }
        if ($global:Wt.Data.ContainsKey($kind)) {
            $reply = $global:Wt.Data[$kind]
        } elseif ($kind -eq 'checkin') {
            $task = $null
            if ($status -eq 200 -and $global:Wt.Tasks.Count -gt 0) { $task = $global:Wt.Tasks.Dequeue() }
            $reply = @{ task = $task; inventory_requested = $global:Wt.Requested }
        }
        @{ Status = $status; Text = (ConvertTo-Json -InputObject $reply -Depth 10); Error = $null }
    }

    function global:New-StatusQueue { param([int[]]$Values) $q = New-Object System.Collections.Queue; foreach ($v in $Values) { $q.Enqueue($v) }; return , $q }
}

AfterAll {
    Remove-Item function:New-StatusQueue -ErrorAction SilentlyContinue
    Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue
}

Describe 'enroll' {
    It 'stores the credential and a fresh state' {
        Remove-Item $global:Wt.Paths.Credential
        $global:Wt.Status['enroll'] = New-StatusQueue 201
        $global:Wt.Data['enroll'] = @{ host_id = 'h-1'; credential = 'wta_new' }
        Invoke-WtEnroll -Agent (New-TestAgent) -Token 'tok'
        (Get-Content $global:Wt.Paths.Credential) | Should -Be 'wta_new'
        (Get-Disk).host_id | Should -Be 'h-1'
        $sent = (Get-Sent '*/enroll')[0]
        $sent.token | Should -Be 'tok'
        $sent.machine_id | Should -Be 'machine-1'
        $sent.facts.os_id | Should -Be 'windows'
        $sent.facts.arch | Should -Be 'x86_64'
        $global:Wt.Requests[0].Headers.Count | Should -Be 0
    }
    It 'rejects <name>' -ForEach @(
        @{ name = 'no token'; token = ''; status = 201; data = @{}; message = '*no enrollment token*' }
        @{ name = 'a refusal'; token = 't'; status = 409; data = @{}; message = '*HTTP 409*' }
        @{ name = 'an unreachable tower'; token = 't'; status = 0; data = @{}; message = '*HTTP 0*' }
        @{ name = 'a missing credential'; token = 't'; status = 201; data = @{ host_id = 'h' }; message = '*no usable credential*' }
        @{ name = 'a bad credential'; token = 't'; status = 201; data = @{ credential = "a`r`nX: 1" }; message = '*no usable credential*' }
    ) {
        $global:Wt.Status['enroll'] = New-StatusQueue $status
        $global:Wt.Data['enroll'] = $data
        { Invoke-WtEnroll -Agent (New-TestAgent) -Token $token } | Should -Throw $message
        (Get-Content $global:Wt.Paths.Credential) | Should -Be 'wta_secret'
    }
    It 'refuses to run without a credential' {
        Remove-Item $global:Wt.Paths.Credential
        { Invoke-Tick } | Should -Throw '*not enrolled*'
    }
}

Describe 'checkin' {
    It 'sends inventory first, then only heartbeats until the interval passes' {
        Invoke-Tick
        Invoke-Tick
        $global:Wt.Now += 21600
        Invoke-Tick
        $sent = Get-Sent '*/checkin'
        @($sent | ForEach-Object { [bool]($_.PSObject.Properties.Name -contains 'inventory') }) | Should -Be @($true, $false, $true)
        $global:Wt.Requests[0].Headers['Authorization'] | Should -Be 'Bearer wta_secret'
    }
    It 'sends empty and single element inventory lists as arrays' {
        Invoke-Tick
        $global:Wt.Requests[0].Body | Should -Match '"updates":\[\],"stale_services":\[\],"failed_units":\[\],"reboot_reasons":\[\]'
        $global:Wt.Now += 30000
        $global:Wt.Updates = @(New-FakeUpdate '1')
        $global:Wt.RebootFlag = $true
        $global:Wt.Services = @([pscustomobject]@{ Name = 'svc'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 1 })
        Invoke-Tick
        $body = $global:Wt.Requests[1].Body
        $body | Should -Match '"updates":\[\{"name":"KB1","current":null'
        $body | Should -Match '"failed_units":\["svc"\]'
        $body | Should -Match '"reboot_reasons":\["Windows Update reports a reboot is required"\]'
        $body | Should -Match '"reboot_required":true'
    }
    It 'sends the heartbeat when the inventory fails, then backs off' {
        $global:Wt.SearchThrows = $true
        Invoke-Tick
        $global:Wt.Now += 300
        $global:Wt.Requested = $true
        Invoke-Tick
        @(Get-Sent '*/checkin').Count | Should -Be 2
        Should -Invoke -ModuleName WatchtowerAgent Search-WtUpdate -Times 1 -Exactly
        $global:Wt.Now += 1800
        $global:Wt.SearchThrows = $false
        Invoke-Tick
        (Get-Sent '*/checkin')[2].inventory | Should -Not -BeNullOrEmpty
        ($global:Wt.Logs -join ' ') | Should -Match 'inventory unavailable: search exploded'
    }
    It 'does not send an incomplete search as no updates' {
        $global:Wt.SearchCode = 3
        Invoke-Tick
        (Get-Sent '*/checkin')[0].PSObject.Properties.Name | Should -Not -Contain 'inventory'
    }
    It 'collects again when the tower asks' {
        Invoke-Tick
        $global:Wt.Requested = $true
        Invoke-Tick
        (Get-Disk).inventory_due | Should -BeTrue
    }
    It 'resends a heartbeat only after HTTP <code> for the inventory' -ForEach @(@{ code = 400 }, @{ code = 413 }, @{ code = 422 }) {
        $global:Wt.Status['checkin'] = New-StatusQueue $code
        Invoke-Tick
        $sent = Get-Sent '*/checkin'
        $sent.Count | Should -Be 2
        $sent[1].PSObject.Properties.Name | Should -Not -Contain 'inventory'
        (Get-Disk).inventory_at | Should -BeNullOrEmpty
    }
    It 'takes no task from HTTP <code>' -ForEach @(@{ code = 0 }, @{ code = 401 }, @{ code = 500 }) {
        Add-Task
        $global:Wt.Status['checkin'] = New-StatusQueue $code
        Invoke-Tick
        (Get-Disk).running | Should -BeNullOrEmpty
        @(Get-Sent '*/result').Count | Should -Be 0
    }
    It 'survives unknown reboot state' {
        Mock -ModuleName WatchtowerAgent Get-WtSystemInfoRebootRequired { throw 'no COM' }
        Invoke-Tick
        (Get-Sent '*/checkin')[0].facts.reboot_required | Should -BeFalse
    }
    It 'does not send a malformed stored credential' {
        Set-Content $global:Wt.Paths.Credential 'bad value'
        Invoke-Tick
        $global:Wt.Requests.Count | Should -Be 0
        ($global:Wt.Logs -join ' ') | Should -Not -Match 'bad value'
    }
}

Describe 'apply_patches' {
    BeforeEach { $global:Wt.Updates = @(New-FakeUpdate '100') }

    It 'persists before executing and before sending, reports and refreshes' {
        Add-Task
        $global:Wt.OnInstall = { $global:Wt.DuringInstall = Get-Disk }
        $global:Wt.OnSend = { param($path) if ($path -like '*/result') { $global:Wt.DuringSend = Get-Disk } }
        Invoke-Tick
        $global:Wt.DuringInstall.running.phase | Should -Be 'executing'
        $global:Wt.DuringInstall.running.id | Should -Be 't-1'
        $global:Wt.DuringSend.pending.status | Should -Be 'succeeded'
        $global:Wt.DuringSend.finished | Should -Be @('t-1')
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'succeeded'
        $result.result.packages | Should -Be 1
        $result.result.output | Should -Match 'KB100'
        $global:Wt.Requests[1].Path | Should -Be '/v1/agent/tasks/t-1/result'
        @(Get-Sent '*/checkin').Count | Should -Be 2
        (Get-Disk).pending | Should -BeNullOrEmpty
        (Get-Disk).finished.GetType().IsArray | Should -BeTrue
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'keeps an unsent result, takes no new task, and sends it first' {
        Add-Task
        Add-Task -Id 't-2'
        $global:Wt.Status['result'] = New-StatusQueue 0
        Invoke-Tick
        (Get-Disk).pending.id | Should -Be 't-1'
        @(Get-Sent '*/checkin').Count | Should -Be 1
        $global:Wt.Status['result'] = New-StatusQueue 503
        Invoke-Tick
        @(Get-Sent '*/checkin').Count | Should -Be 1
        $global:Wt.Requests.Clear()
        Invoke-Tick
        $global:Wt.Requests[0].Path | Should -Be '/v1/agent/tasks/t-1/result'
        $global:Wt.Requests[1].Path | Should -Be '/v1/agent/checkin'
    }
    It 'drops a result the tower answers with HTTP <code>' -ForEach @(@{ code = 404 }, @{ code = 409 }) {
        Add-Task
        $global:Wt.Status['result'] = New-StatusQueue $code
        Invoke-Tick
        (Get-Disk).pending | Should -BeNullOrEmpty
        @(Get-Sent '*/result').Count | Should -Be 1
    }
    It 'sends a minimal result after HTTP <code>' -ForEach @(@{ code = 400 }, @{ code = 413 }, @{ code = 422 }) {
        Add-Task
        $global:Wt.InstallCode = 4
        $global:Wt.Status['result'] = New-StatusQueue $code, $code
        Invoke-Tick
        $sent = Get-Sent '*/result'
        $sent.Count | Should -Be 2
        $sent[1].result.truncated | Should -BeTrue
        $sent[1].status | Should -Be 'failed'
        $sent[1].error | Should -Match 'installation failed'
        (Get-Disk).pending | Should -BeNullOrEmpty
    }
    It 'never runs a finished id twice' {
        Add-Task
        Invoke-Tick
        Add-Task
        Invoke-Tick
        (Get-Sent '*/result')[1].error | Should -Be 'task was already handled'
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 1 -Exactly
    }
    It 'compares ids case sensitively' {
        Add-Task -Id 'abc'
        Invoke-Tick
        Add-Task -Id 'ABC'
        Invoke-Tick
        @(Get-Sent '*/result')[1].status | Should -Be 'succeeded'
    }
    It 'ignores an invalid task id <id>' -ForEach @(@{ id = '../x' }, @{ id = '' }, @{ id = $true }, @{ id = -1 }) {
        Add-Task -Id 'x'
        $task = $global:Wt.Tasks.Peek(); $task.id = $id
        Invoke-Tick
        (Get-Disk).running | Should -BeNullOrEmpty
        @(Get-Sent '*/result').Count | Should -Be 0
    }
    It 'rejects <name>' -ForEach @(
        @{ name = 'an unknown type'; type = 'shell'; parameters = @{}; message = 'unknown task type' }
        @{ name = 'a type differing in case'; type = 'Reboot'; parameters = @{}; message = 'unknown task type' }
        @{ name = 'parameters on reboot'; type = 'reboot'; parameters = @{ force = $true }; message = 'this task type takes no parameters' }
        @{ name = 'a parameter list'; type = 'apply_patches'; parameters = @(); message = 'parameters must be an object' }
        @{ name = 'an unknown key'; type = 'apply_patches'; parameters = @{ command = 'x' }; message = 'unknown parameter or value' }
        @{ name = 'a key differing in case'; type = 'apply_patches'; parameters = @{ Scope = 'all' }; message = 'unknown parameter or value' }
        @{ name = 'a scope differing in case'; type = 'apply_patches'; parameters = @{ scope = 'ALL' }; message = 'unknown parameter or value' }
        @{ name = 'a string boolean'; type = 'apply_patches'; parameters = @{ restart_services = 'true' }; message = 'unknown parameter or value' }
        @{ name = 'a bad reboot mode'; type = 'apply_patches'; parameters = @{ reboot = 'always' }; message = 'unknown parameter or value' }
        @{ name = 'a scope list'; type = 'apply_patches'; parameters = @{ scope = @('all') }; message = 'unknown parameter or value' }
    ) {
        Add-Task -Type $type -Parameters $parameters
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'failed'
        $result.error | Should -Be $message
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'obeys the local veto for <type>' -ForEach @(@{ type = 'apply_patches' }, @{ type = 'restart_services' }) {
        Set-Config @{ allow_actions = @() }
        Add-Task -Type $type -Parameters @{}
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be "$type is not allowed by local config"
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
    }
    It 'notes a vetoed service restart and still succeeds' {
        Set-Config @{ allow_actions = @('apply_patches') }
        Add-Task
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'succeeded'
        $result.result.restart_skipped | Should -Match 'not allowed'
    }
    It 'treats restart_services as done with nothing to restart' {
        Add-Task -Type 'restart_services' -Parameters @{}
        Invoke-Tick
        (Get-Sent '*/result')[0].status | Should -Be 'succeeded'
        $global:Wt.Requests[1].Body | Should -Match '"restarted_units":\[\],"restart_failed_units":\[\]'
    }
    It 'reports the inventory for refresh_inventory and reuses it' {
        Add-Task -Type 'refresh_inventory' -Parameters @{}
        Invoke-Tick
        (Get-Sent '*/result')[0].result.pending_updates | Should -Be 1
        (Get-Sent '*/checkin')[1].inventory.updates[0].name | Should -Be 'KB100'
        Should -Invoke -ModuleName WatchtowerAgent Search-WtUpdate -Times 2 -Exactly
    }
    It 'fails when the installer is busy' {
        $global:Wt.Busy = $true
        Add-Task
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Match 'busy'
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
    }
    It 'reports a partial installation as failed and never reboots then' {
        $global:Wt.InstallCode = 3
        $global:Wt.RebootFlag = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'failed'
        $result.result.failed_updates | Should -Be @('KB100: install result 3 (0x00000000)')
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'reports a COM failure with its HRESULT' {
        $global:Wt.OnInstall = { throw (New-Object System.Runtime.InteropServices.COMException('bad', -2145124329)) }
        Add-Task
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Match 'COM error 0x80240017'
    }
    It 'turns any failure into a result and hides URL credentials' {
        $global:Wt.OnInstall = { throw 'proxy https://user:hunter2@example.com/ refused' }
        Add-Task
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'proxy https://***@example.com/ refused'
        Get-Content -Raw $global:Wt.Paths.State | Should -Not -Match 'hunter2'
    }
    It 'fails without rebooting when a service newly failed' {
        $global:Wt.RebootFlag = $true
        $global:Wt.Services = @([pscustomobject]@{ Name = 'old'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 5 })
        $global:Wt.OnInstall = { $global:Wt.Services += [pscustomobject]@{ Name = 'broke'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 5 } }
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.error | Should -Be 'units failed: broke'
        $result.result.new_failed_units | Should -Be @('broke')
        $global:Wt.Shutdowns | Should -Be 0
    }
}

Describe 'reboot decision' {
    BeforeEach {
        $global:Wt.Updates = @(New-FakeUpdate '100')
        $global:Wt.RebootFlag = $true
    }
    It 'skips the reboot: <name>' -ForEach @(
        @{ name = 'task does not permit'; mode = 'never'; config = @{}; within = 3600; processes = @(); expected = 'the task does not permit a reboot' }
        @{ name = 'local veto'; mode = 'if_required'; config = @{ allow_actions = @('apply_patches') }; within = 3600; processes = @(); expected = 'reboot is not allowed by local config' }
        @{ name = 'window closed'; mode = 'if_required'; config = @{}; within = 0; processes = @(); expected = 'the reboot window has closed' }
        @{ name = 'window not a number'; mode = 'if_required'; config = @{}; within = '3600'; processes = @(); expected = 'the reboot window has closed' }
        @{ name = 'desktop user'; mode = 'if_required'; config = @{}; within = 3600; processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 2 }); expected = 'a user session is active' }
        @{ name = 'Server Core shell'; mode = 'if_required'; config = @{}; within = 3600; processes = @([pscustomobject]@{ ProcessName = 'cmd'; SessionId = 1 }); expected = 'a user session is active' }
    ) {
        Set-Config $config
        $global:Wt.Processes = $processes
        Add-Task -Parameters @{ reboot = $mode } -Within $within
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'succeeded'
        $result.result.reboot_skipped | Should -Be $expected
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'treats an unreadable session list as active' {
        Mock -ModuleName WatchtowerAgent Get-WtUserProcessList { throw 'denied' }
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        (Get-Sent '*/result')[0].result.reboot_skipped | Should -Be 'a user session is active'
    }
    It 'reboots despite a user only when configured, ignoring session 0 shells' {
        Set-Config @{ reboot_with_active_user = $true }
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
    }
    It 'reboots with our own session 0 PowerShell running' {
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'powershell'; SessionId = 0 })
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
    }
    It 'counts the installer demand as a reason when nothing else reports one' {
        $global:Wt.RebootFlag = $false
        $global:Wt.RebootFirst = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        (Get-Disk).running.phase | Should -Be 'rebooting'
        (Get-Disk).running.result.reboot_reasons | Should -Be @('the update installer requires a reboot')
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
    }
    It 'does not reboot again for reasons a reboot did not clear' {
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('Windows Update reports a reboot is required')
        Save-WtState -Paths $global:Wt.Paths -State $state
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        (Get-Sent '*/result')[0].result.reboot_skipped | Should -Match 'a previous reboot did not clear'
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'reboots when there is a new reason as well' {
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('Windows Update reports a reboot is required')
        Save-WtState -Paths $global:Wt.Paths -State $state
        $global:Wt.RegKeys = @('RebootPending')
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
    }
    It 'forgets a reason once it is gone' {
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('Windows Update reports a reboot is required', 'gone')
        Save-WtState -Paths $global:Wt.Paths -State $state
        Invoke-Tick
        (Get-Disk).unresolved_reboot_reasons | Should -Be @('Windows Update reports a reboot is required')
        $global:Wt.RebootFlag = $false
        Invoke-Tick
        Get-Content -Raw $global:Wt.Paths.State | Should -Match '"unresolved_reboot_reasons":\[\]'
    }
    It 'fails an explicit reboot task that is not permitted' {
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
        Add-Task -Type 'reboot' -Parameters @{}
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'failed'
        $result.error | Should -Be 'a user session is active'
    }
    It 'ignores unresolved reasons for an explicit reboot task' {
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('requested by task')
        Save-WtState -Paths $global:Wt.Paths -State $state
        Add-Task -Type 'reboot' -Parameters @{}
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
    }
    It 'treats an already scheduled shutdown as started' {
        $global:Wt.Shutdown = 1190
        Add-Task -Type 'reboot' -Parameters @{}
        Invoke-Tick
        (Get-Disk).running.phase | Should -Be 'rebooting'
    }
    It 'reports a failed shutdown command' {
        $global:Wt.Shutdown = 5
        Add-Task -Type 'reboot' -Parameters @{}
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'reboot command failed (exit 5)'
        (Get-Disk).running | Should -BeNullOrEmpty
    }
    It 'reports a shutdown that cannot be started' {
        Mock -ModuleName WatchtowerAgent Invoke-WtShutdown { throw 'no shutdown.exe' }
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'reboot command failed: no shutdown.exe'
    }
}

Describe 'partly failed installation' {
    BeforeEach {
        $global:Wt.Updates = @((New-FakeUpdate '100'), (New-FakeUpdate '200'))
        $global:Wt.Outcome = @{ '100' = @{ Code = 2; Reboot = $true }; '200' = @{ Code = 4; Reboot = $false } }
        $script:Failure = 'update installation failed (result code 3)'
        function Add-BrokenService { $global:Wt.Services = @([pscustomobject]@{ Name = 'broke'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 5 }) }
    }

    It 'still reboots, and reports the failure after the reboot' {
        $global:Wt.RebootFlag = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
        (Get-Disk).running.patch_error | Should -Be $script:Failure
        @(Get-Sent '*/result').Count | Should -Be 0
        $global:Wt.Boot = 'boot-2'
        $global:Wt.RebootFlag = $false
        Invoke-Tick
        $sent = (Get-Sent '*/result')[0]
        $sent.status | Should -Be 'failed'
        $sent.error | Should -Be $script:Failure
        $sent.result.rebooted | Should -BeTrue
        $sent.result.failed_updates | Should -Be @('KB200: install result 4 (0x00000000)')
    }
    It 'checks services and stays failed when no reboot is needed' {
        Add-Task
        Invoke-Tick
        $sent = (Get-Sent '*/result')[0]
        $sent.status | Should -Be 'failed'
        $sent.error | Should -Be $script:Failure
        $sent.result.PSObject.Properties.Name | Should -Contain 'new_failed_units'
    }
    It 'stays failed when the reboot is skipped' {
        $global:Wt.RebootFlag = $true
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $sent = (Get-Sent '*/result')[0]
        $sent.error | Should -Be $script:Failure
        $sent.result.reboot_skipped | Should -Be 'a user session is active'
    }
    It 'reports broken services along with it' {
        $global:Wt.OnInstall = { $global:Wt.Services = @([pscustomobject]@{ Name = 'broke'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 5 }) }
        Add-Task
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be "$($script:Failure); units failed: broke"
    }
    It 'reports services broken by the reboot along with it' {
        $global:Wt.RebootFlag = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Boot = 'boot-2'
        Add-BrokenService
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be "$($script:Failure); units failed after reboot"
    }
    It 'keeps it when the reboot never happens' {
        $global:Wt.RebootFlag = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Mono += 3600
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be "$($script:Failure); reboot did not happen"
    }
    It 'fails at once when nothing was installed' {
        $global:Wt.Outcome = @{ '100' = @{ Code = 4; Reboot = $false }; '200' = @{ Code = 4; Reboot = $false } }
        $global:Wt.RebootFlag = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $sent = (Get-Sent '*/result')[0]
        $sent.status | Should -Be 'failed'
        $sent.result.PSObject.Properties.Name | Should -Not -Contain 'new_failed_units'
        $global:Wt.Shutdowns | Should -Be 0
    }
}

Describe 'updates waiting for a reboot' {
    BeforeEach {
        $global:Wt.RebootFlag = $true
        # An earlier reboot did not clear the (never changing) reason text.
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('Windows Update reports a reboot is required')
        Save-WtState -Paths $global:Wt.Paths -State $state

        function Invoke-Patch {
            param([string]$Id, [string]$KB)
            $global:Wt.Updates = @(if ($KB) { New-FakeUpdate $KB })
            if ($KB) { $global:Wt.Outcome = @{ $KB = @{ Code = 2; Reboot = $true } } }
            Add-Task -Id $Id -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
        }
        function Complete-Reboot {
            $global:Wt.Boot = [Guid]::NewGuid().ToString()
            Invoke-Tick
        }
    }

    It 'reboots once for each new update, not again for one that rolled back' {
        Invoke-Patch 't-1' '100'
        $global:Wt.Shutdowns | Should -Be 1
        (Get-Disk).pending_reboot_updates | Should -Be @('id-100/1')
        @((Get-Disk).rebooted_updates).Count | Should -Be 0
        Complete-Reboot
        (Get-Disk).rebooted_updates | Should -Be @('id-100/1')
        @((Get-Disk).pending_reboot_updates).Count | Should -Be 0

        # Offered again: the boot rolled it back.
        Invoke-Patch 't-2' '100'
        $global:Wt.Shutdowns | Should -Be 1
        @(Get-Sent '*/result')[-1].result.reboot_skipped | Should -Match 'a previous reboot did not clear'

        Invoke-Patch 't-3' '200'
        $global:Wt.Shutdowns | Should -Be 2
        Complete-Reboot
        (Get-Disk).rebooted_updates | Should -Be @('id-100/1', 'id-200/1')
    }
    It 'remembers updates whose reboot was skipped until it happens' {
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
        Invoke-Patch 't-1' '100'
        $global:Wt.Shutdowns | Should -Be 0
        $global:Wt.Processes = @()
        $global:Wt.RebootFirst = $true
        Invoke-Patch 't-2' ''
        $global:Wt.Shutdowns | Should -Be 1
    }
    Context 'a later run that installs nothing' {
        BeforeEach {
            # Run 1: one update installs, one fails, and the reboot is skipped for a signed in user.
            $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
            $global:Wt.Updates = @((New-FakeUpdate '100'), (New-FakeUpdate '200'))
            $global:Wt.Outcome = @{ '100' = @{ Code = 2; Reboot = $true }; '200' = @{ Code = 4; Reboot = $false } }
            Add-Task -Id 't-1' -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
            (Get-Disk).pending_reboot_updates | Should -Be @('id-100/1')
            $global:Wt.Shutdowns | Should -Be 0
            $global:Wt.Processes = @()
            $global:Wt.Updates = @(New-FakeUpdate '200')
            $global:Wt.InstallCode = 4
        }

        It 'reboots for the earlier updates and reports the failure after the boot' {
            Add-Task -Id 't-2' -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
            $global:Wt.Shutdowns | Should -Be 1
            (Get-Disk).running.patch_error | Should -Be 'update installation failed (result code 4)'
            Complete-Reboot
            $sent = @(Get-Sent '*/result')[-1]
            $sent.status | Should -Be 'failed'
            $sent.error | Should -Be 'update installation failed (result code 4)'
            $sent.result.rebooted | Should -BeTrue
            (Get-Disk).rebooted_updates | Should -Be @('id-100/1')
        }
        It 'does so when the <stage> throws' -ForEach @(@{ stage = 'search' }, @{ stage = 'download' }) {
            if ($stage -eq 'search') {
                $global:Wt.SearchThrows = $true
            } else {
                Mock -ModuleName WatchtowerAgent Save-WtUpdate { throw 'download exploded' }
            }
            Add-Task -Id 't-2' -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
            $global:Wt.Shutdowns | Should -Be 1
            Complete-Reboot
            $sent = @(Get-Sent '*/result')[-1]
            $sent.status | Should -Be 'failed'
            $sent.error | Should -Be "$stage exploded"
            $sent.result.rebooted | Should -BeTrue
        }
        It 'never reboots while the installer is busy' {
            $global:Wt.Busy = $true
            Add-Task -Id 't-2' -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
            $global:Wt.Shutdowns | Should -Be 0
            @(Get-Sent '*/result')[-1].error | Should -Be 'the Windows Update installer is busy'
            (Get-Disk).pending_reboot_updates | Should -Be @('id-100/1')
        }
        It 'never reboots when another installation started meanwhile, or that cannot be told' -ForEach @(@{ state = 'busy' }, @{ state = 'unknown' }) {
            $global:Wt.State = $state
            Mock -ModuleName WatchtowerAgent Save-WtUpdate {
                if ($global:Wt.State -eq 'busy') { $global:Wt.Busy = $true } else { $global:Wt.Unknown = $true }
                throw 'download exploded'
            }
            Mock -ModuleName WatchtowerAgent Get-WtInstallerState {
                if ($global:Wt.ContainsKey('Unknown')) { throw 'no installer' }
                @{ IsBusy = $global:Wt.Busy; RebootRequiredBeforeInstallation = $false }
            }
            Add-Task -Id 't-2' -Parameters @{ reboot = 'if_required' }
            Invoke-Tick
            $global:Wt.Shutdowns | Should -Be 0
            @(Get-Sent '*/result')[-1].error | Should -Be 'download exploded'
        }
    }
    It 'fails at once when the search throws and nothing is waiting' {
        $global:Wt.SearchThrows = $true
        Add-Task -Parameters @{ reboot = 'if_required' }
        Invoke-Tick
        $sent = (Get-Sent '*/result')[0]
        $sent.error | Should -Be 'search exploded'
        $sent.result.PSObject.Properties.Name | Should -Not -Contain 'new_failed_units'
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'forgets waiting updates once nothing asks for a reboot' {
        $global:Wt.Processes = @([pscustomobject]@{ ProcessName = 'explorer'; SessionId = 1 })
        Invoke-Patch 't-1' '100'
        (Get-Disk).pending_reboot_updates | Should -Be @('id-100/1')
        $global:Wt.RebootFlag = $false
        Invoke-Tick
        Get-Content -Raw $global:Wt.Paths.State | Should -Match '"pending_reboot_updates":\[\]'
    }
    It 'reads a state without the new entries and bounds them' {
        [System.IO.File]::WriteAllText($global:Wt.Paths.State, '{"finished":["a"]}')
        @((Get-Disk).rebooted_updates).Count | Should -Be 0
        (Get-Disk).lost | Should -BeFalse
        $state = Get-WtFreshState
        $state.rebooted_updates = @(1..500 | ForEach-Object { "old-$_/1" })
        Save-WtState -Paths $global:Wt.Paths -State $state
        Invoke-Patch 't-1' '100'
        Complete-Reboot
        $kept = (Get-Disk).rebooted_updates
        $kept.Count | Should -Be 500
        $kept[0] | Should -Be 'old-2/1'
        $kept[-1] | Should -Be 'id-100/1'
    }
    It 'treats a malformed <name> as a corrupt state' -ForEach @(
        @{ name = 'waiting list'; text = '{"pending_reboot_updates":"a"}' }
        @{ name = 'rebooted list'; text = '{"rebooted_updates":[1]}' }
        @{ name = 'patch error'; text = '{"running":{"id":"a","task_type":"reboot","phase":"executing","boot_id":"b","failed_before":[],"since":1,"result":{},"patch_error":1}}' }
    ) {
        [System.IO.File]::WriteAllText($global:Wt.Paths.State, $text)
        (Get-Disk).lost | Should -BeTrue
    }
}

Describe 'resume' {
    BeforeEach {
        Add-Task -Type 'reboot' -Parameters @{}
        Invoke-Tick
        $global:Wt.Requests.Clear()
    }
    It 'saved the rebooting phase and sent nothing' {
        $state = Get-Disk
        $state.running.phase | Should -Be 'rebooting'
        $state.running.boot_id | Should -Be 'boot-1'
        $state.pending | Should -BeNullOrEmpty
    }
    It 'does nothing in the same boot within an hour' {
        $global:Wt.Mono += 3599
        Invoke-Tick
        $global:Wt.Requests.Count | Should -Be 0
    }
    It 'fails after an hour in the same boot' {
        $global:Wt.Mono += 3600
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'reboot did not happen'
    }
    It 'waits while the boot id cannot be read' {
        $global:Wt.Boot = ''
        Invoke-Tick
        $global:Wt.Requests.Count | Should -Be 0
    }
    It 'verifies after the boot id changed and remembers remaining reasons' {
        $global:Wt.Boot = 'boot-2'
        $global:Wt.Mono = 60.0
        $global:Wt.RegKeys = @('RebootPending')
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.status | Should -Be 'succeeded'
        $result.result.rebooted | Should -BeTrue
        $result.result.reboot_required | Should -BeTrue
        (Get-Disk).unresolved_reboot_reasons | Should -Be @('component servicing has a pending reboot')
        # Not before delayed-start services had a chance to come up.
        $global:Wt.Mono | Should -BeGreaterOrEqual 180
    }
    It 'fails when a service is broken after the reboot' {
        $global:Wt.Boot = 'boot-2'
        $global:Wt.Services = @([pscustomobject]@{ Name = 'svc'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 1 })
        Invoke-Tick
        $result = (Get-Sent '*/result')[0]
        $result.error | Should -Be 'units failed after reboot'
        $result.result.new_failed_units | Should -Be @('svc')
    }
    It 'gives up on changing services after five minutes' {
        $global:Wt.Boot = 'boot-2'
        $global:Wt.Mono = 60.0
        $global:Wt.Count = 0
        Mock -ModuleName WatchtowerAgent Get-WtServiceList {
            $global:Wt.Count++
            [pscustomobject]@{ Name = "svc$($global:Wt.Count)"; StartMode = 'Auto'; State = 'Stopped'; ExitCode = 1 }
        }
        Invoke-Tick
        $global:Wt.Mono | Should -BeGreaterOrEqual 360
        (Get-Sent '*/result')[0].status | Should -Be 'failed'
    }
    It 'reports a verification that cannot run' {
        $global:Wt.Boot = 'boot-2'
        Mock -ModuleName WatchtowerAgent Get-WtServiceList { throw 'WMI down' }
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'post-reboot verification failed: WMI down'
    }
    It 'reports an interrupted execution' {
        $state = Get-Disk
        $state.running.phase = 'executing'
        Save-WtState -Paths $global:Wt.Paths -State $state
        Invoke-Tick
        (Get-Sent '*/result')[0].error | Should -Be 'interrupted'
        $global:Wt.Requests[0].Path | Should -BeLike '*/result'
    }
}

Describe 'state file' {
    It 'moves a corrupt <name> aside and refuses the first task' -ForEach @(
        @{ name = 'text'; text = 'not json' }
        @{ name = 'list'; text = '[]' }
        @{ name = 'empty file'; text = '' }
        @{ name = 'phase'; text = '{"running":{"id":"a","task_type":"reboot","phase":"Executing","boot_id":"b","failed_before":[],"since":1,"result":{}}}' }
        @{ name = 'failed_before'; text = '{"running":{"id":"a","task_type":"reboot","phase":"executing","boot_id":"b","failed_before":"x","since":1,"result":{}}}' }
        @{ name = 'pending'; text = '{"pending":{"id":"a","status":"done","result":{}}}' }
        @{ name = 'finished'; text = '{"finished":"a"}' }
        @{ name = 'reasons'; text = '{"unresolved_reboot_reasons":[1]}' }
        @{ name = 'timestamp'; text = '{"inventory_at":"yesterday"}' }
    ) {
        [System.IO.File]::WriteAllText($global:Wt.Paths.State, $text)
        Add-Task
        Invoke-Tick
        [System.IO.File]::ReadAllText($global:Wt.Paths.State + '.corrupt') | Should -Be $text
        (Get-Sent '*/result')[0].error | Should -Be 'agent state was lost; task not executed'
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
        (Get-Disk).lost | Should -BeFalse
    }
    It 'keeps the lost marker until a checkin succeeds and clears it without a task' {
        Set-Content $global:Wt.Paths.State 'garbage'
        $global:Wt.Status['checkin'] = New-StatusQueue 0
        Invoke-Tick
        (Get-Disk).lost | Should -BeTrue
        Invoke-Tick
        (Get-Disk).lost | Should -BeFalse
    }
    It 'keeps ISO dates as strings and arrays as arrays across a round trip' {
        $state = Get-WtFreshState
        $state.unresolved_reboot_reasons = @('2027-01-01T00:00:00Z')
        $state.finished = @(5)
        Save-WtState -Paths $global:Wt.Paths -State $state
        Save-WtState -Paths $global:Wt.Paths -State (Get-Disk)
        $text = Get-Content -Raw $global:Wt.Paths.State
        $text | Should -Match '"finished":\[5\]'
        (Get-Disk).unresolved_reboot_reasons[0] | Should -BeOfType [string]
    }
    It 'keeps only the last 100 finished ids' {
        $agent = New-TestAgent
        foreach ($i in 1..105) { Complete-WtTask -Agent $agent -Status 'succeeded' -ErrorText $null -Result @{} -TaskId "t$i" }
        (Get-Disk).finished.Count | Should -Be 100
        (Get-Disk).finished[0] | Should -Be 't6'
    }
    It 'replaces files atomically without leaving temporaries' {
        Write-WtFileAtomic -Path $global:Wt.Paths.State -Text 'one'
        Write-WtFileAtomic -Path $global:Wt.Paths.State -Text 'two'
        [System.IO.File]::ReadAllBytes($global:Wt.Paths.State) | Should -Be @(116, 119, 111)
        @(Get-ChildItem $global:Wt.Paths.DataDir -Force -Filter '.tmp-*').Count | Should -Be 0
    }
    It 'allows only one process' {
        $first = Enter-WtLock -Paths $global:Wt.Paths
        { Enter-WtLock -Paths $global:Wt.Paths } | Should -Throw 'another agent process is running'
        $first.Dispose()
        (Enter-WtLock -Paths $global:Wt.Paths).Dispose()
    }
}
}
