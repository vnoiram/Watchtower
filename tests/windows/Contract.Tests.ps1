# The module's real HTTP, JSON and state code against a real tower; only Windows itself is faked.
# tests/test_windows_agent.py starts the tower and sets the WT_CONTRACT_* variables.
BeforeDiscovery {
    $script:NoTower = -not $env:WT_CONTRACT_URL
}

Describe 'tower contract' -Skip:$script:NoTower {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.psm1') -Force -DisableNameChecking
        $script:Tower = $env:WT_CONTRACT_URL
        # A proxy in front of the tower that can lose responses, redirect and send huge bodies.
        $script:Proxy = $env:WT_CONTRACT_PROXY
        $script:Admin = @{ Authorization = "Bearer $($env:WT_CONTRACT_ADMIN)" }
        $global:Wt = @{ Boot = 'boot-1'; Reboot = $false; Updates = @(); Services = @(); Shutdowns = 0; Logs = New-Object System.Collections.Generic.List[string] }

        Mock -ModuleName WatchtowerAgent Write-WtLog { $global:Wt.Logs.Add($Message) }
        Mock -ModuleName WatchtowerAgent Get-WtBootId { $global:Wt.Boot }
        Mock -ModuleName WatchtowerAgent Start-WtSleep {}
        Mock -ModuleName WatchtowerAgent Get-WtMonotonic { 1000.0 }
        Mock -ModuleName WatchtowerAgent Get-WtOsInfo { @{ Caption = 'Microsoft Windows Server Test'; Version = '10.0.20348'; Kernel = '10.0.20348.1'; Arch = 'AMD64' } }
        Mock -ModuleName WatchtowerAgent Get-WtHostname { 'win-contract' }
        Mock -ModuleName WatchtowerAgent Get-WtMachineId { 'contract-machine' }
        Mock -ModuleName WatchtowerAgent Get-WtServiceList { $global:Wt.Services }
        Mock -ModuleName WatchtowerAgent Get-WtSystemInfoRebootRequired { $global:Wt.Reboot }
        Mock -ModuleName WatchtowerAgent Test-WtRegistryKey { $false }
        Mock -ModuleName WatchtowerAgent Get-WtUserProcessList {}
        Mock -ModuleName WatchtowerAgent New-WtUpdateSession { 'session' }
        Mock -ModuleName WatchtowerAgent Search-WtUpdate { @{ ResultCode = 2; Updates = @($global:Wt.Updates) } }
        Mock -ModuleName WatchtowerAgent Get-WtInstallerState { @{ IsBusy = $false; RebootRequiredBeforeInstallation = $false } }
        Mock -ModuleName WatchtowerAgent Save-WtUpdate {
            foreach ($update in $Updates) { $update.IsDownloaded = $true }
            @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) }
        }
        Mock -ModuleName WatchtowerAgent Install-WtUpdate { @{ ResultCode = 2; Items = @($Updates | ForEach-Object { @{ ResultCode = 2; HResult = 0 } }) } }
        Mock -ModuleName WatchtowerAgent Invoke-WtShutdown { $global:Wt.Shutdowns++; 0 }

        $script:Japanese = -join [char[]](0x30BB, 0x30AD, 0x30E5, 0x30EA, 0x30C6, 0x30A3)
        function New-FakeUpdate {
            param([string]$KB, [string]$Title)
            [pscustomobject]@{
                Title = $Title; KBArticleIDs = @($KB); MsrcSeverity = 'Critical'; BrowseOnly = $false; Categories = @()
                InstallationBehavior = [pscustomobject]@{ CanRequestUserInput = $false; Impact = 0 }; EulaAccepted = $true; IsDownloaded = $false
            }
        }
        function Invoke-Admin {
            param([string]$Method, [string]$Path, $Body)
            $options = @{ Method = $Method; Uri = "$($script:Tower)/v1$Path"; Headers = $script:Admin }
            if ($null -ne $Body) { $options['Body'] = ConvertTo-Json $Body -Depth 5; $options['ContentType'] = 'application/json' }
            # Not Invoke-RestMethod: 5.1 reads JSON without a charset as Latin-1.
            $response = Invoke-WebRequest @options -UseBasicParsing
            ConvertFrom-Json ([System.Text.Encoding]::UTF8.GetString($response.RawContentStream.ToArray()))
        }
        function New-Token {
            (Invoke-Admin Post '/hosts/enrollment-tokens' @{ label = 'contract'; host_group = 'win'; ring = 0 }).token
        }
        function New-HostTask {
            param([string]$Type, [hashtable]$Parameters = @{})
            (Invoke-Admin Post "/hosts/$($script:HostId)/tasks" @{ task_type = $Type; parameters = $Parameters }).id
        }
        function Get-HostTask {
            param([string]$Id)
            @((Invoke-Admin Get "/host-tasks?host_id=$($script:HostId)").items | Where-Object { $_.id -eq $Id })[0]
        }
        function Invoke-Tick {
            $agent = New-WtAgent -Paths $script:Paths -Config (Read-WtConfig -Paths $script:Paths)
            Invoke-WtRun -Agent $agent
        }
        function Set-Url {
            param([string]$Url)
            Set-WtConfig -Paths $script:Paths -ServerUrl $Url -AllowReboot $true
        }
        function Set-Fault {
            param([string]$Fault)
            $null = Invoke-RestMethod -Method Post -Uri "$($script:Proxy)/_fault/$Fault"
        }
        function Get-Disk { Read-WtState -Paths $script:Paths }

        $data = Join-Path $TestDrive 'data'
        $null = New-Item -ItemType Directory $data
        $script:Paths = New-WtPathSet -DataDir $data -ProgramDir $data
        Set-Url $script:Tower
    }
    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'enrolls, and a used token is refused' {
        $token = New-Token
        $agent = New-WtAgent -Paths $script:Paths -Config (Read-WtConfig -Paths $script:Paths)
        Invoke-WtEnroll -Agent $agent -Token $token
        $script:HostId = (Get-Disk).host_id
        $script:HostId | Should -Not -BeNullOrEmpty
        (Get-Content $script:Paths.Credential) | Should -BeLike 'wta_*'
        { Invoke-WtEnroll -Agent $agent -Token $token } | Should -Throw '*HTTP 401*'
    }
    It 'delivers an empty inventory' {
        Invoke-Tick
        $detail = Invoke-Admin Get "/hosts/$($script:HostId)"
        $detail.pending_updates | Should -Be 0
        $detail.inventory_at | Should -Not -BeNullOrEmpty
        $detail.os_id | Should -Be 'windows'
        @($detail.inventory.failed_units).Count | Should -Be 0
    }
    It 'runs refresh_inventory and delivers single element lists with non ASCII text' {
        $global:Wt.Updates = @(New-FakeUpdate '5000001' $script:Japanese)
        $id = New-HostTask 'refresh_inventory'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'succeeded'
        $detail = Invoke-Admin Get "/hosts/$($script:HostId)"
        $detail.security_updates | Should -Be 1
        $detail.inventory.updates[0].name | Should -Be 'KB5000001'
        $detail.inventory.updates[0].candidate | Should -Be $script:Japanese
    }
    It 'runs apply_patches and reports the result' {
        $id = New-HostTask 'apply_patches' @{ scope = 'security'; restart_services = $true; reboot = 'never' }
        Invoke-Tick
        $task = Get-HostTask $id
        $task.status | Should -Be 'succeeded'
        $task.result.packages | Should -Be 1
        (Get-Disk).pending | Should -BeNullOrEmpty
    }
    It 'runs restart_services' {
        $id = New-HostTask 'restart_services'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'succeeded'
    }
    It 'gets the same task again after the checkin response was lost, and runs it once' {
        Set-Url $script:Proxy
        $id = New-HostTask 'apply_patches'
        Set-Fault 'drop-checkin'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'dispatched'
        (Get-Disk).running | Should -BeNullOrEmpty
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'succeeded'
        Should -Invoke -ModuleName WatchtowerAgent Install-WtUpdate -Times 1 -Exactly
    }
    It 'resends a result whose response was lost and the tower accepts it again' {
        $id = New-HostTask 'restart_services'
        Set-Fault 'drop-result'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'succeeded'
        (Get-Disk).pending.id | Should -Be $id
        Invoke-Tick
        (Get-Disk).pending | Should -BeNullOrEmpty
    }
    It 'goes through the reboot phase' {
        Set-Url $script:Tower
        $global:Wt.Reboot = $true
        $id = New-HostTask 'apply_patches' @{ reboot = 'if_required' }
        Invoke-Tick
        $global:Wt.Shutdowns | Should -Be 1
        (Get-Disk).running.phase | Should -Be 'rebooting'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'dispatched'
        $global:Wt.Boot = 'boot-2'
        $global:Wt.Reboot = $false
        Invoke-Tick
        $task = Get-HostTask $id
        $task.status | Should -Be 'succeeded'
        $task.result.rebooted | Should -BeTrue
    }
    It 'gets an inventory beyond the limits accepted' {
        $global:Wt.Updates = @(1..6000 | ForEach-Object { New-FakeUpdate "$_" ($script:Japanese * 20) })
        $id = New-HostTask 'refresh_inventory'
        Invoke-Tick
        (Get-HostTask $id).status | Should -Be 'succeeded'
        $pending = (Invoke-Admin Get "/hosts/$($script:HostId)").pending_updates
        $pending | Should -BeGreaterThan 1000
        $pending | Should -BeLessOrEqual 5000
        $global:Wt.Logs -join ' ' | Should -Not -Match 'rejected'
        $global:Wt.Updates = @()
    }
    It 'refuses a redirect without following it' {
        Set-Url "$($script:Proxy)/redirect"
        $global:Wt.Logs.Clear()
        Invoke-Tick
        $global:Wt.Logs -join ' ' | Should -Match 'refusing redirect \(HTTP 307\)'
        (Invoke-RestMethod "$($script:Proxy)/_hits").followed | Should -Be 0
    }
    It 'refuses an oversize response' {
        Set-Url "$($script:Proxy)/huge"
        $global:Wt.Logs.Clear()
        Invoke-Tick
        $global:Wt.Logs -join ' ' | Should -Match 'response too large'
    }
    It 'is refused once revoked, without logging the credential' {
        Set-Url $script:Tower
        $null = Invoke-Admin Post "/hosts/$($script:HostId)/revoke"
        $global:Wt.Logs.Clear()
        Invoke-Tick
        $global:Wt.Logs -join ' ' | Should -Match 'HTTP 401'
        $global:Wt.Logs -join ' ' | Should -Not -Match 'wta_'
    }
}
