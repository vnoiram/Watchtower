# Classification, encoding, limits, configuration and the command line.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.psm1') -Force -DisableNameChecking
    $script:Security = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
    $script:Critical = 'e6cf1350-c01b-414d-a61f-263d14d133b4'
    $script:Definitions = 'e0789628-ce08-4437-be74-2495b842f43b'
    $script:Upgrades = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'
    $script:Drivers = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'
    $script:Rollup = '28bc880e-0592-4cbf-8f95-c79b17911d5f'
    # Japanese text, written as code points to keep this file ASCII.
    $script:Japanese = -join [char[]](0x30BB, 0x30AD, 0x30E5, 0x30EA, 0x30C6, 0x30A3)

    function New-FakeUpdate {
        param([string[]]$KB = @('1'), [string]$Title = 'title', [string[]]$Categories = @(), [string]$Severity = '', [switch]$Preview, [switch]$Interactive, [switch]$NoEula, [int]$Impact = 0)
        $update = [pscustomobject]@{
            Title                = $Title
            KBArticleIDs         = $KB
            Categories           = @($Categories | ForEach-Object { [pscustomobject]@{ CategoryID = $_; Name = $script:Japanese } })
            MsrcSeverity         = $Severity
            BrowseOnly           = [bool]$Preview
            InstallationBehavior = [pscustomobject]@{ CanRequestUserInput = [bool]$Interactive; Impact = $Impact }
            EulaAccepted         = -not $NoEula
            IsDownloaded         = $false
            Identity             = [pscustomobject]@{ UpdateID = "id-$($KB -join '-')"; RevisionNumber = 1 }
            Accepted             = 0
        }
        $update | Add-Member -MemberType ScriptMethod -Name AcceptEula -Value { $this.Accepted++; $this.EulaAccepted = $true }
        return $update
    }
}

Describe 'classification' {
    It '<name>' -ForEach @(
        @{ name = 'security category'; arguments = @{ Categories = @('0fa1201d-4330-4fa8-8ae9-b877473b6441') }; eligible = $true; security = $true }
        @{ name = 'upper case GUID'; arguments = @{ Categories = @('0FA1201D-4330-4FA8-8AE9-B877473B6441') }; eligible = $true; security = $true }
        @{ name = 'critical category'; arguments = @{ Categories = @('e6cf1350-c01b-414d-a61f-263d14d133b4') }; eligible = $true; security = $true }
        @{ name = 'MSRC severity'; arguments = @{ Severity = 'Important' }; eligible = $true; security = $true }
        @{ name = 'unspecified severity'; arguments = @{ Severity = 'Unspecified' }; eligible = $true; security = $false }
        @{ name = 'rollup with a localised security name'; arguments = @{ Categories = @('28bc880e-0592-4cbf-8f95-c79b17911d5f') }; eligible = $true; security = $false }
        @{ name = 'no categories'; arguments = @{}; eligible = $true; security = $false }
        @{ name = 'feature update'; arguments = @{ Categories = @('3689bdc8-b205-4af4-8d4a-a63924c5e9d5', '0fa1201d-4330-4fa8-8ae9-b877473b6441') }; eligible = $false; security = $true }
        @{ name = 'driver'; arguments = @{ Categories = @('ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0') }; eligible = $false; security = $false }
        @{ name = 'preview'; arguments = @{ Preview = $true }; eligible = $false; security = $false }
        @{ name = 'interactive'; arguments = @{ Interactive = $true }; eligible = $false; security = $false }
    ) {
        $class = Get-WtUpdateClass (New-FakeUpdate @arguments)
        $class.Eligible | Should -Be $eligible
        $class.Security | Should -Be $security
    }
    It 'names by the first KB, else by a clipped title' {
        Get-WtUpdateName (New-FakeUpdate -KB '500', '501') | Should -Be 'KB500'
        Get-WtUpdateName (New-FakeUpdate -KB @() -Title ('x' * 300)) | Should -Be ('x' * 255)
    }
}

Describe 'task parameters' {
    It 'is not fooled by entries named after dictionary members' {
        foreach ($json in '{"count":0}', '{"keys":[]}') {
            { ConvertTo-WtTaskParameter -TaskType 'reboot' -Parameters (ConvertFrom-WtJson $json) } | Should -Throw '*no parameters*'
            { ConvertTo-WtTaskParameter -TaskType 'apply_patches' -Parameters (ConvertFrom-WtJson $json) } | Should -Throw '*unknown parameter*'
        }
    }
}

Describe 'inventory and patching' {
    BeforeEach {
        $global:Wt = @{ Updates = @(); Code = 2; Installed = @(); Download = $null; Install = $null }
        Mock -ModuleName WatchtowerAgent New-WtUpdateSession { 'session' }
        Mock -ModuleName WatchtowerAgent Search-WtUpdate { @{ ResultCode = $global:Wt.Code; Updates = @($global:Wt.Updates) } }
        Mock -ModuleName WatchtowerAgent Get-WtInstallerState { @{ IsBusy = $false; RebootRequiredBeforeInstallation = $false } }
        Mock -ModuleName WatchtowerAgent Save-WtUpdate {
            if ($global:Wt.Download) { return (& $global:Wt.Download $Updates) }
            foreach ($update in $Updates) { $update.IsDownloaded = $true }
            @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) }
        }
        Mock -ModuleName WatchtowerAgent Install-WtUpdate {
            $global:Wt.Installed = @($Updates | ForEach-Object { $_.KBArticleIDs[0] })
            if ($global:Wt.Install) { return (& $global:Wt.Install $Updates) }
            @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) }
        }
    }
    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'leaves definitions and excluded updates out of the inventory' {
        $global:Wt.Updates = @(
            (New-FakeUpdate -KB '1' -Categories $script:Security -Title $script:Japanese)
            (New-FakeUpdate -KB '2' -Categories $script:Definitions)
            (New-FakeUpdate -KB '3' -Categories $script:Upgrades)
            (New-FakeUpdate -KB '4' -Preview)
            (New-FakeUpdate -KB '5')
        )
        $found = @(Get-WtPendingUpdate)
        $found.name | Should -Be @('KB1', 'KB5')
        $found.security | Should -Be @($true, $false)
        $found[0].candidate | Should -Be $script:Japanese
        $found[0].current | Should -BeNullOrEmpty
    }
    It 'installs security and definition updates for the security scope and accepts the EULA once' {
        $first = New-FakeUpdate -KB '1' -Categories $script:Security -NoEula
        $global:Wt.Updates = @($first, (New-FakeUpdate -KB '2' -Categories $script:Definitions), (New-FakeUpdate -KB '3'), (New-FakeUpdate -KB '4' -Preview -Severity 'Critical'))
        $patch = Invoke-WtPatch -Scope 'security'
        $patch.Error | Should -BeNullOrEmpty
        $patch.Count | Should -Be 2
        $global:Wt.Installed | Should -Be @('1', '2')
        $first.Accepted | Should -Be 1
    }
    It 'installs every eligible update for the scope all' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '1'), (New-FakeUpdate -KB '3' -Categories $script:Upgrades))
        (Invoke-WtPatch -Scope 'all').Count | Should -Be 1
        $global:Wt.Installed | Should -Be @('1')
    }
    It 'does nothing when nothing applies' {
        $patch = Invoke-WtPatch -Scope 'all'
        $patch.Count | Should -Be 0
        $patch.Error | Should -BeNullOrEmpty
        Should -Invoke -ModuleName WatchtowerAgent Save-WtUpdate -Times 0
    }
    It 'records the HRESULT of each failed update' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '1'), (New-FakeUpdate -KB '2'))
        $global:Wt.Install = { @{ ResultCode = 3; Items = @(@{ ResultCode = 2; HResult = 0 }, @{ ResultCode = 4; HResult = -2145124329 }) } }
        $patch = Invoke-WtPatch -Scope 'all'
        $patch.Error | Should -Be 'update installation failed (result code 3)'
        $patch.FailedUpdates | Should -Be @('KB2: install result 4 (0x80240017)')
    }
    It 'installs what was downloaded and still reports a failed download' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '1'), (New-FakeUpdate -KB '2'))
        $global:Wt.Download = { param($updates) $updates[0].IsDownloaded = $true; @{ ResultCode = 3; Items = @(@{ ResultCode = 2; HResult = 0 }, @{ ResultCode = 4; HResult = 5 }) } }
        $patch = Invoke-WtPatch -Scope 'all'
        $global:Wt.Installed | Should -Be @('1')
        $patch.Error | Should -Be 'update download failed (result code 3)'
        $patch.FailedUpdates | Should -Be @('KB2: download result 4 (0x00000005)')
    }
    It 'fails when nothing could be downloaded' {
        $global:Wt.Updates = @(New-FakeUpdate -KB '1')
        $global:Wt.Download = { @{ ResultCode = 4; Items = @(@{ ResultCode = 4; HResult = 1 }) } }
        (Invoke-WtPatch -Scope 'all').Error | Should -Match 'download failed'
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 0
    }
    It 'refuses a partial search' {
        $global:Wt.Code = 3
        { Invoke-WtPatch -Scope 'all' } | Should -Throw '*incomplete*'
        { Get-WtPendingUpdate } | Should -Throw '*incomplete*'
    }
    It 'counts only automatic services that stopped with an error' {
        Mock -ModuleName WatchtowerAgent Get-WtServiceList {
            @(
                [pscustomobject]@{ Name = 'b'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = [uint32]1 }
                [pscustomobject]@{ Name = 'a'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = [uint32]3221225786 }
                [pscustomobject]@{ Name = 'clean'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = [uint32]0 }
                [pscustomobject]@{ Name = 'never'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = [uint32]1077 }
                [pscustomobject]@{ Name = 'manual'; StartMode = 'Manual'; State = 'Stopped'; ExitCode = [uint32]1 }
                [pscustomobject]@{ Name = 'up'; StartMode = 'Auto'; State = 'Running'; ExitCode = [uint32]1 }
                [pscustomobject]@{ Name = 'CDPUserSvc_3f2a1'; StartMode = 'Auto'; State = 'Stopped'; ExitCode = [uint32]1 }
            )
        }
        Get-WtFailedUnit | Should -Be @('a', 'b')
    }
}

Describe 'installation order' {
    BeforeEach {
        $global:Wt = @{ Updates = @(); Calls = New-Object System.Collections.Generic.List[string]; RebootAfter = 99; Throw = '' }
        Mock -ModuleName WatchtowerAgent New-WtUpdateSession { 'session' }
        Mock -ModuleName WatchtowerAgent Search-WtUpdate { @{ ResultCode = 2; Updates = @($global:Wt.Updates) } }
        Mock -ModuleName WatchtowerAgent Get-WtInstallerState { @{ IsBusy = $false; RebootRequiredBeforeInstallation = ($global:Wt.Calls.Count -ge $global:Wt.RebootAfter) } }
        Mock -ModuleName WatchtowerAgent Save-WtUpdate {
            foreach ($update in $Updates) { $update.IsDownloaded = $true }
            @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) }
        }
        Mock -ModuleName WatchtowerAgent Install-WtUpdate {
            $names = @($Updates | ForEach-Object { $_.KBArticleIDs[0] }) -join '+'
            $global:Wt.Calls.Add($names)
            if ($names -eq $global:Wt.Throw) { throw 'exclusive install exploded' }
            @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0; RebootRequired = ($_.KBArticleIDs[0] -ne '1') } }) }
        }
    }
    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'installs exclusive updates one at a time before the rest' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '1'), (New-FakeUpdate -KB '2' -Impact 2), (New-FakeUpdate -KB '3' -Impact 1), (New-FakeUpdate -KB '4' -Impact 2))
        $patch = Invoke-WtPatch -Scope 'all'
        $global:Wt.Calls | Should -Be @('2', '4', '1+3')
        $patch.Installed | Should -Be 4
        $patch.RebootUpdates | Should -Be @('id-2/1', 'id-4/1', 'id-3/1')
        $patch.Error | Should -BeNullOrEmpty
    }
    It 'defers the rest once a reboot is required, without failing' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '1'), (New-FakeUpdate -KB '2' -Impact 2), (New-FakeUpdate -KB '4' -Impact 2))
        $global:Wt.RebootAfter = 1
        $patch = Invoke-WtPatch -Scope 'all'
        $global:Wt.Calls | Should -Be @('2')
        $patch.Error | Should -BeNullOrEmpty
        $patch.RebootFirst | Should -BeTrue
        $patch.Output | Should -Match 'KB4: to be installed after a reboot'
        $patch.Output | Should -Match 'KB1: to be installed after a reboot'
    }
    It 'continues after an installation call that throws' {
        $global:Wt.Updates = @((New-FakeUpdate -KB '2' -Impact 2), (New-FakeUpdate -KB '3'))
        $global:Wt.Throw = '2'
        $patch = Invoke-WtPatch -Scope 'all'
        $global:Wt.Calls | Should -Be @('2', '3')
        $patch.Installed | Should -Be 1
        $patch.Error | Should -Be 'exclusive install exploded'
        $patch.FailedUpdates | Should -Be @('KB2: install did not run')
    }
    It 'reads RebootRequired from installation results only' {
        $result = [pscustomobject]@{ ResultCode = 2 }
        $result | Add-Member ScriptMethod GetUpdateResult { param($i) [pscustomobject]@{ ResultCode = 2; HResult = 0 } }
        InModuleScope WatchtowerAgent -Parameters @{ result = $result } {
            (ConvertFrom-WtOperationResult -Result $result -Count 1).Items[0].RebootRequired | Should -BeFalse
        }
        $result | Add-Member -Force ScriptMethod GetUpdateResult { param($i) [pscustomobject]@{ ResultCode = 2; HResult = 0; RebootRequired = $true } }
        InModuleScope WatchtowerAgent -Parameters @{ result = $result } {
            (ConvertFrom-WtOperationResult -Result $result -Count 1 -Install).Items[0].RebootRequired | Should -BeTrue
        }
    }
}

Describe 'connection failures' {
    It 'describes a <status> failure without the message' -ForEach @(@{ status = 'TrustFailure' }, @{ status = 'NameResolutionFailure' }) {
        $cause = New-Object System.Security.Authentication.AuthenticationException('Bearer wta_secret')
        $web = New-Object System.Net.WebException('Bearer wta_secret', $cause, [System.Net.WebExceptionStatus]$status, $null)
        # PowerShell wraps what a .NET method throws.
        $wrapped = New-Object System.Management.Automation.MethodInvocationException('Bearer wta_secret', $web)
        Get-WtRequestError $wrapped | Should -Be "request failed: $status, AuthenticationException"
    }
    It 'reports the status of a refused connection' {
        $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
        $probe.Start()
        $port = $probe.LocalEndpoint.Port
        $probe.Stop()
        $reply = Send-WtHttpPost -Uri "http://127.0.0.1:$port/x" -Body ([byte[]](1)) -Headers @{ Authorization = 'Bearer wta_secret' }
        $reply.Status | Should -Be 0
        $reply.Error | Should -Match '^request failed: \w+, SocketException$'
    }
}

Describe 'encoding and limits' {
    It 'keeps single and empty arrays, and does not serialise PSObject wrappers' {
        $path = Join-Path $TestDrive 'line.txt'
        Set-Content $path 'text'
        $decorated = Get-Content $path
        ConvertTo-WtJson @{ a = @(); b = @('x'); c = $decorated } | Should -Match '"a":\[\]'
        ConvertTo-WtJson @{ b = @('x') } | Should -Be '{"b":["x"]}'
        ConvertTo-WtJson @{ c = $decorated } | Should -Be '{"c":"text"}'
        (ConvertFrom-WtJson '{"a":[{"b":[1]}],"e":[]}').a.Count | Should -Be 1
        (ConvertFrom-WtJson '{"e":[]}').e.GetType().IsArray | Should -BeTrue
    }
    It 'returns dates as strings and rejects invalid text' {
        (ConvertFrom-WtJson '{"a":"2027-01-01T10:00:00Z"}').a | Should -BeOfType [string]
        ConvertFrom-WtJson 'nope' | Should -BeNullOrEmpty
        ConvertFrom-WtJson '' | Should -BeNullOrEmpty
    }
    It 'accepts the number types of both editions and nothing else' {
        foreach ($value in 1, [long]1, [double]1, [decimal]1) { Test-WtNumber $value | Should -BeTrue }
        foreach ($value in '1', $true, $null) { Test-WtNumber $value | Should -BeFalse }
    }
    It 'sends UTF-8 without a BOM' {
        $bytes = Get-WtCheckinBody -Facts @{ os_name = $script:Japanese } -Inventory $null
        $bytes[0] | Should -Be ([byte][char]'{')
        [System.Text.Encoding]::UTF8.GetString($bytes) | Should -Match $script:Japanese
    }
    It 'trims a large inventory to the server limits, keeping security updates' {
        $updates = @(1..6000 | ForEach-Object { @{ name = "n$_"; current = $null; candidate = $script:Japanese * 60; security = ($_ % 2 -eq 0) } })
        $body = Get-WtCheckinBody -Facts @{} -Inventory @{ updates = $updates; stale_services = @(); failed_units = @(1..600 | ForEach-Object { 'u' * 400 }); reboot_reasons = @() }
        $body.Length | Should -BeLessOrEqual 1048576
        $sent = [System.Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
        $sent.inventory.updates.Count | Should -BeLessOrEqual 5000
        $sent.inventory.updates[0].security | Should -BeTrue
        $sent.inventory.failed_units.Count | Should -BeLessOrEqual 500
        $sent.inventory.failed_units[0].Length | Should -Be 255
    }
    It 'bounds results the way the server measures them' {
        $result = Get-WtLimitedResult @{ output = ('a' * 20000); list = @(1..600 | ForEach-Object { 'x' * 300 }); note = ('n' * 5000) }
        $result.output.Length | Should -Be 8192
        $result.list.Count | Should -Be 500
        $result.note.Length | Should -Be 2000
        $result = Get-WtLimitedResult ([ordered]@{ a = @(1..500 | ForEach-Object { $script:Japanese * 60 }); b = @(1..500 | ForEach-Object { $script:Japanese * 60 }); keep = 1 })
        $result.Contains('a') | Should -BeFalse
        $result.truncated | Should -BeTrue
        $result.keep | Should -Be 1
    }
    It 'redacts before cutting and does not split characters' {
        $text = 'https://user:secretpassword@example.com/' + ('b' * 100)
        Get-WtTail $text 110 | Should -Not -Match 'password'
        Get-WtTail ($script:Japanese * 10) 10 | Should -Be $script:Japanese.Substring(3)
        Get-WtRedactedText 'see https://a:b@example.com/x and http://token@example.com' | Should -Be 'see https://***@example.com/x and http://***@example.com'
    }
    It 'writes a redacted log and rotates it' {
        $log = Join-Path $TestDrive 'agent.log'
        Set-WtLogPath $log
        try {
            Write-WtLog 'at https://u:p@example.com'
            Get-Content -Raw $log | Should -Match '\*\*\*@example.com'
            Set-Content $log ('x' * 1100000)
            Write-WtLog 'next'
            Test-Path "$log.1" | Should -BeTrue
            (Get-Item $log).Length | Should -BeLessThan 1000
        } finally {
            Set-WtLogPath $null
        }
    }
}

Describe 'server URL and config' {
    It 'accepts <url>' -ForEach @(
        @{ url = 'https://tower.example.com' }, @{ url = 'https://tower.example.com:8443/base/' }, @{ url = 'HTTPS://tower.example.com' }
        @{ url = 'http://127.0.0.1:8000' }, @{ url = 'http://localhost:8000' }, @{ url = 'http://[::1]:8000' }
    ) {
        { Test-WtServerUrl $url } | Should -Not -Throw
    }
    It 'rejects <url>' -ForEach @(
        @{ url = 'http://tower.example.com' }, @{ url = 'ftp://tower.example.com' }, @{ url = 'file:///etc/passwd' }
        @{ url = 'https://u:p@tower.example.com' }, @{ url = 'https://tower.example.com/?a=1' }, @{ url = 'https://tower.example.com/#x' }
        @{ url = 'https://tower.example.com:99999' }, @{ url = 'https://tower .example.com' }, @{ url = "https://tower.example.com`n" }
        @{ url = 'tower.example.com' }, @{ url = '\\server\share' }, @{ url = $null }, @{ url = 5 }
    ) {
        { Test-WtServerUrl $url } | Should -Throw
    }
    It 'defaults to no reboot' {
        $paths = New-WtPathSet -DataDir $TestDrive -ProgramDir $TestDrive
        Set-Content $paths.Config '{"server_url":"https://tower.example.com"}'
        $config = Read-WtConfig -Paths $paths
        $config.allow_actions | Should -Be @('apply_patches', 'restart_services')
        $config.reboot_with_active_user | Should -BeFalse
        $config.inventory_interval_seconds | Should -Be 21600
    }
    It 'rejects <json>' -ForEach @(
        @{ json = '[]' }, @{ json = '{}' }, @{ json = 'x' }
        @{ json = '{"server_url":"https://t.example.com","allow_actions":"reboot"}' }
        @{ json = '{"server_url":"https://t.example.com","allow_actions":[1]}' }
        @{ json = '{"server_url":"https://t.example.com","reboot_with_active_user":"false"}' }
        @{ json = '{"server_url":"https://t.example.com","inventory_interval_seconds":10}' }
        @{ json = '{"server_url":"https://t.example.com","inventory_interval_seconds":true}' }
        @{ json = '{"server_url":"https://t.example.com","ca_file":"c.pem"}' }
    ) {
        $paths = New-WtPathSet -DataDir $TestDrive -ProgramDir $TestDrive
        Set-Content $paths.Config $json
        { Read-WtConfig -Paths $paths } | Should -Throw
    }
    It 'keeps existing settings and toggles reboot only on request' {
        $paths = New-WtPathSet -DataDir (Join-Path $TestDrive 'cfg') -ProgramDir $TestDrive
        $null = New-Item -ItemType Directory $paths.DataDir
        { Set-WtConfig -Paths $paths } | Should -Throw '*-ServerUrl is required*'
        Set-WtConfig -Paths $paths -ServerUrl 'https://one.example.com' -AllowReboot $true
        Set-WtConfig -Paths $paths
        (Read-WtConfig -Paths $paths).allow_actions | Should -Contain 'reboot'
        Set-WtConfig -Paths $paths -AllowReboot $true -RebootWithActiveUser $true
        @((Read-WtConfig -Paths $paths).allow_actions | Where-Object { $_ -eq 'reboot' }).Count | Should -Be 1
        Set-WtConfig -Paths $paths -ServerUrl 'https://two.example.com' -AllowReboot $false
        $config = Read-WtConfig -Paths $paths
        $config.server_url | Should -Be 'https://two.example.com'
        $config.allow_actions | Should -Not -Contain 'reboot'
        $config.reboot_with_active_user | Should -BeTrue
        Set-Content $paths.Config '{"server_url":"https://one.example.com","allow_actions":["reboot"]}'
        Set-WtConfig -Paths $paths -AllowReboot $false
        Get-Content -Raw $paths.Config | Should -Match '"allow_actions":\s*\[\s*\]'
    }
}

Describe 'command line' {
    BeforeAll { $script:Cli = Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.ps1' }
    BeforeEach {
        $global:WtDir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory $global:WtDir
        Mock Get-WtDefaultPathSet { New-WtPathSet -DataDir $global:WtDir -ProgramDir $global:WtDir }
        Mock Assert-WtPrivateDirectory {}
        Mock Write-WtLog { $global:WtMessage = $Message }
    }
    AfterAll { Remove-Variable WtDir, WtMessage -Scope Global -ErrorAction SilentlyContinue }

    It 'prints the inventory without a config' {
        Mock Get-WtInventory { [ordered]@{ updates = @(); stale_services = @(); failed_units = @('a'); reboot_reasons = @() } }
        Mock Get-WtFact { @{ Facts = @{ os_id = 'windows' }; Reasons = @() } }
        $report = (& $script:Cli inventory | Out-String) | ConvertFrom-Json
        $LASTEXITCODE | Should -Be 0
        $report.inventory.failed_units | Should -Be @('a')
        $report.facts.os_id | Should -Be 'windows'
    }
    It 'fails without reading anything when the data directory is not private' {
        Mock Assert-WtPrivateDirectory { throw 'not restricted' }
        Mock Read-WtConfig {}
        & $script:Cli run
        $LASTEXITCODE | Should -Be 1
        $global:WtMessage | Should -Be 'not restricted'
        Should -Invoke Read-WtConfig -Times 0
    }
    It 'runs one cycle' {
        Set-Content (Join-Path $global:WtDir 'config.json') '{"server_url":"https://tower.example.com"}'
        Mock Invoke-WtRun {}
        & $script:Cli run
        $LASTEXITCODE | Should -Be 0
        Should -Invoke Invoke-WtRun -Times 1
        Set-WtLogPath $null
    }
    It 'does not replace a credential without -Force' {
        Set-Content (Join-Path $global:WtDir 'config.json') '{"server_url":"https://tower.example.com"}'
        Set-Content (Join-Path $global:WtDir 'credential') 'wta_x'
        Mock Invoke-WtEnroll {}
        & $script:Cli enroll
        $LASTEXITCODE | Should -Be 1
        $global:WtMessage | Should -Match 'already enrolled'
        Set-WtLogPath $null
    }
}
