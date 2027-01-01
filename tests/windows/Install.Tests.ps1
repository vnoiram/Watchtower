# Directory protection, install, uninstall and verify.ps1, with Windows specific calls mocked.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.psm1') -Force -DisableNameChecking
    $script:Source = (Resolve-Path (Join-Path $PSScriptRoot '../../agent/windows')).Path
    # Not present outside Windows; Pester can only mock commands that exist.
    if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { function global:Get-Acl { param($LiteralPath) throw "unmocked $LiteralPath" } }

    function New-Acl {
        param([string]$Owner = 'S-1-5-32-544', [bool]$Protected = $true, [object[]]$Rules = @(
                @{ Sid = 'S-1-5-18'; Rights = 0x1F01FF; Allow = $true }
                @{ Sid = 'S-1-5-32-544'; Rights = 0x1F01FF; Allow = $true }))
        return @{ Owner = $Owner; Protected = $Protected; Rules = $Rules }
    }
}

Describe 'ACL rules' {
    It 'accepts the private ACL and rejects <name>' -ForEach @(
        @{ name = 'a user owner'; arguments = @{ Owner = 'S-1-5-21-1-2-3-1001' } }
        @{ name = 'inheritance'; arguments = @{ Protected = $false } }
        @{ name = 'read access for users'; arguments = @{ Rules = @(@{ Sid = 'S-1-5-32-545'; Rights = 0x20089; Allow = $true }) } }
    ) {
        Test-WtPrivateAcl (New-Acl) | Should -BeTrue
        Test-WtPrivateAcl (New-Acl @arguments) | Should -BeFalse
    }
    It 'lets users read but not write the program directory' {
        $read = @{ Sid = 'S-1-5-32-545'; Rights = 0x1200A9; Allow = $true }
        $creator = @{ Sid = 'S-1-3-0'; Rights = 0x10000000; Allow = $true }
        $deny = @{ Sid = 'S-1-1-0'; Rights = 0x1F01FF; Allow = $false }
        Test-WtUntamperableAcl (New-Acl -Protected $false -Rules @($read, $creator, $deny)) | Should -BeTrue
        Test-WtUntamperableAcl (New-Acl -Owner 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -Rules @($read)) | Should -BeTrue
        foreach ($rights in 0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000) {
            Test-WtUntamperableAcl (New-Acl -Rules @(@{ Sid = 'S-1-5-32-545'; Rights = $rights; Allow = $true })) | Should -BeFalse
        }
        Test-WtUntamperableAcl (New-Acl -Owner 'S-1-5-21-1-2-3-1001') | Should -BeFalse
    }
    It 'reads owner and rules as SIDs' {
        Mock -ModuleName WatchtowerAgent Get-Acl {
            $acl = [pscustomobject]@{ AreAccessRulesProtected = $true }
            $acl | Add-Member ScriptMethod GetOwner { [pscustomobject]@{ Value = 'S-1-5-18' } }
            $acl | Add-Member ScriptMethod GetAccessRules { [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'S-1-5-18' }; FileSystemRights = 2032127; AccessControlType = 'Allow' } }
            $acl
        }
        $info = Get-WtAclInfo -Path 'x'
        $info.Owner | Should -Be 'S-1-5-18'
        $info.Rules.Count | Should -Be 1
        Test-WtPrivateAcl $info | Should -BeTrue
    }
    It 'detects a link' {
        # Windows: a junction, which any user can create and needs no elevation. Elsewhere there
        # are only symbolic links.
        $type = if ($env:OS -eq 'Windows_NT') { 'Junction' } else { 'SymbolicLink' }
        $target = New-Item -ItemType Directory (Join-Path $TestDrive 'target')
        $link = Join-Path $TestDrive 'link'
        $null = New-Item -ItemType $type -Path $link -Target $target.FullName
        (Get-WtPathInfo $link).IsReparsePoint | Should -BeTrue
        (Get-WtPathInfo $target.FullName).IsReparsePoint | Should -BeFalse
        Get-WtPathInfo (Join-Path $TestDrive 'absent') | Should -BeNullOrEmpty
    }
}

Describe 'install and uninstall' {
    BeforeEach {
        $root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory $root
        $global:Wt = @{
            Paths     = New-WtPathSet -DataDir (Join-Path $root 'data') -ProgramDir (Join-Path $root 'program')
            Untrusted = @()
            Owned     = @()
            Task      = $null
            Tokens    = 0
            Enrolls   = 0
        }
        Mock -ModuleName WatchtowerAgent Test-WtElevated { $true }
        Mock -ModuleName WatchtowerAgent Get-WtSystemDirectory { 'C:\Windows\System32' }
        Mock -ModuleName WatchtowerAgent Test-WtWow64 { $false }
        Mock -ModuleName WatchtowerAgent New-WtPrivateDirectory { $null = New-Item -ItemType Directory $Path }
        Mock -ModuleName WatchtowerAgent Set-WtPrivateAcl {}
        Mock -ModuleName WatchtowerAgent Set-WtAdminOwner { $global:Wt.Owned += $Path; $global:Wt.Untrusted = @($global:Wt.Untrusted | Where-Object { $_ -ne $Path }) }
        Mock -ModuleName WatchtowerAgent Get-WtAclInfo {
            if ($global:Wt.Untrusted -contains $Path) { return (New-Acl -Owner 'S-1-5-21-1-2-3-1001') }
            New-Acl
        }
        Mock -ModuleName WatchtowerAgent Register-WtTask { $global:Wt.Task = $Command }
        Mock -ModuleName WatchtowerAgent Unregister-WtTask { $had = $null -ne $global:Wt.Task; $global:Wt.Task = $null; $had }
        Mock -ModuleName WatchtowerAgent Remove-WtRegistryKey {}
        Mock -ModuleName WatchtowerAgent Write-WtLog {}
        Mock -ModuleName WatchtowerAgent Invoke-WtEnroll {
            $global:Wt.Enrolls++
            Set-Content $Agent['Paths']['Credential'] $Token
        }
        $script:Install = {
            param([hashtable]$Extra = @{})
            Install-WtAgent -Paths $global:Wt.Paths -SourceDir $script:Source -ReadToken { $global:Wt.Tokens++; "token$($global:Wt.Tokens)" } @Extra
        }
    }
    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'installs, then is idempotent, then re-enrolls on request' {
        $first = & $script:Install @{ ServerUrl = 'https://tower.example.com'; AllowReboot = $true }
        $first | Should -Contain 'enrolled'
        Get-ChildItem $global:Wt.Paths.ProgramDir | ForEach-Object Name | Should -Be @('WatchtowerAgent.ps1', 'WatchtowerAgent.psm1')
        $config = Get-Content -Raw $global:Wt.Paths.Config
        $second = & $script:Install
        $second -join ';' | Should -Match 'already enrolled'
        Get-Content -Raw $global:Wt.Paths.Config | Should -Be $config
        $global:Wt.Enrolls | Should -Be 1
        $null = & $script:Install @{ Reenroll = $true }
        Get-Content $global:Wt.Paths.Credential | Should -Be 'token2'
        @(Get-ChildItem (Split-Path $global:Wt.Paths.DataDir) | ForEach-Object Name) | Should -Be @('data', 'program')
    }
    It 'registers absolute paths only' {
        $null = & $script:Install @{ ServerUrl = 'https://tower.example.com' }
        $command = $global:Wt.Task
        $command.Execute | Should -BeLike 'C:\Windows\System32*WindowsPowerShell*powershell.exe'
        $command.Arguments | Should -Be ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" run' -f (Join-Path $global:Wt.Paths.ProgramDir 'WatchtowerAgent.ps1'))
        $command.Directory | Should -Be $global:Wt.Paths.ProgramDir
    }
    It 'needs elevation and a 64-bit process' {
        Mock -ModuleName WatchtowerAgent Test-WtElevated { $false }
        { & $script:Install } | Should -Throw '*elevated*'
        { Uninstall-WtAgent -Paths $global:Wt.Paths } | Should -Throw '*elevated*'
        Mock -ModuleName WatchtowerAgent Test-WtElevated { $true }
        Mock -ModuleName WatchtowerAgent Test-WtWow64 { $true }
        { & $script:Install } | Should -Throw '*64-bit*'
        Test-Path $global:Wt.Paths.DataDir | Should -BeFalse
    }
    It 'rejects a plain HTTP tower before touching anything' {
        { & $script:Install @{ ServerUrl = 'http://tower.example.com' } } | Should -Throw '*https*'
        Test-Path $global:Wt.Paths.DataDir | Should -BeFalse
    }
    It 'moves a pre-created data directory aside and reuses nothing' {
        $null = New-Item -ItemType Directory $global:Wt.Paths.DataDir
        Set-Content $global:Wt.Paths.Credential 'planted'
        Set-Content $global:Wt.Paths.Config '{"server_url":"https://evil.example.com"}'
        $global:Wt.Untrusted = @($global:Wt.Paths.DataDir)
        Mock -ModuleName WatchtowerAgent Move-WtDirectory {
            [System.IO.Directory]::Move($Source, $Destination)
            if ($Destination -like '*.untrusted-*') { $global:Wt.Untrusted = @() }
        }
        $output = & $script:Install @{ ServerUrl = 'https://tower.example.com' }
        $output -join ';' | Should -Match 'untrusted directory was moved'
        Get-Content $global:Wt.Paths.Credential | Should -Be 'token1'
        Get-Content -Raw $global:Wt.Paths.Config | Should -Not -Match 'evil'
    }
    It 'refuses when someone recreates the directory during the takeover' {
        Mock -ModuleName WatchtowerAgent New-WtPrivateDirectory {
            $null = New-Item -ItemType Directory $Path
            $null = New-Item -ItemType Directory $global:Wt.Paths.DataDir
        }
        { Initialize-WtDataDirectory -Path $global:Wt.Paths.DataDir } | Should -Throw
    }
    It 'refuses <name>' -ForEach @(
        @{ name = 'a junction'; info = @{ IsDirectory = $true; IsReparsePoint = $true }; message = '*junction*' }
        @{ name = 'a file'; info = @{ IsDirectory = $false; IsReparsePoint = $false }; message = '*not a directory*' }
    ) {
        $global:Wt.Info = $info
        Mock -ModuleName WatchtowerAgent Get-WtPathInfo { $global:Wt.Info }
        { Initialize-WtDataDirectory -Path $global:Wt.Paths.DataDir } | Should -Throw $message
        { Assert-WtPrivateDirectory -Path $global:Wt.Paths.DataDir } | Should -Throw '*not a plain directory*'
        { Assert-WtProgramDirectory -Path $global:Wt.Paths.ProgramDir } | Should -Throw '*not a plain directory*'
    }
    It 'refuses a program directory users can change' {
        $null = New-Item -ItemType Directory $global:Wt.Paths.ProgramDir
        $global:Wt.Untrusted = @($global:Wt.Paths.ProgramDir)
        { & $script:Install @{ ServerUrl = 'https://tower.example.com' } } | Should -Throw '*writable by unprivileged*'
        $global:Wt.Task | Should -BeNullOrEmpty
    }
    It 'does not register the task when enrollment fails' {
        Mock -ModuleName WatchtowerAgent Invoke-WtEnroll { throw 'enrollment refused' }
        { & $script:Install @{ ServerUrl = 'https://tower.example.com' } } | Should -Throw '*refused*'
        $global:Wt.Task | Should -BeNullOrEmpty
        (Enter-WtLock -Paths $global:Wt.Paths).Dispose()
    }
    It 'uninstalls only its own files and reports them' {
        $null = & $script:Install @{ ServerUrl = 'https://tower.example.com' }
        Set-Content (Join-Path $global:Wt.Paths.DataDir '.tmp-1') 'x'
        Set-Content (Join-Path $global:Wt.Paths.ProgramDir 'mine.txt') 'x'
        $output = Uninstall-WtAgent -Paths $global:Wt.Paths
        $output -join ';' | Should -Match 'removed scheduled task'
        $output -join ';' | Should -Match 'revoke this host'
        Test-Path $global:Wt.Paths.DataDir | Should -BeFalse
        Get-ChildItem $global:Wt.Paths.ProgramDir | ForEach-Object Name | Should -Be 'mine.txt'
        $again = Uninstall-WtAgent -Paths $global:Wt.Paths
        $again -join ';' | Should -Not -Match 'removed scheduled task'
    }
    It 'takes ownership of a program directory it created, and of no other' {
        # The default owner policy made the installing user the owner.
        $global:Wt.Untrusted = @($global:Wt.Paths.ProgramDir)
        (& $script:Install @{ ServerUrl = 'https://tower.example.com' }) | Should -Contain 'enrolled'
        $global:Wt.Owned | Should -Be @($global:Wt.Paths.ProgramDir)
        $null = & $script:Install
        $global:Wt.Owned.Count | Should -Be 1
    }
    It 'changes nothing while the agent is running' {
        $null = & $script:Install @{ ServerUrl = 'https://tower.example.com' }
        $lock = Enter-WtLock -Paths $global:Wt.Paths
        try {
            { Uninstall-WtAgent -Paths $global:Wt.Paths } | Should -Throw '*agent is running*'
        } finally {
            $lock.Dispose()
        }
        $global:Wt.Task | Should -Not -BeNullOrEmpty
        Test-Path $global:Wt.Paths.Credential | Should -BeTrue
        Should -Invoke -ModuleName WatchtowerAgent Remove-WtRegistryKey -Times 0
        (Uninstall-WtAgent -Paths $global:Wt.Paths) -join ';' | Should -Match 'removed scheduled task'
    }
    It 'leaves a directory it did not create' {
        $null = New-Item -ItemType Directory $global:Wt.Paths.DataDir
        Set-Content $global:Wt.Paths.Credential 'x'
        $global:Wt.Untrusted = @($global:Wt.Paths.DataDir)
        (Uninstall-WtAgent -Paths $global:Wt.Paths) -join ';' | Should -Match 'left alone'
        Test-Path $global:Wt.Paths.Credential | Should -BeTrue
    }
}

Describe 'verify.ps1' {
    BeforeEach {
        $global:Wt = @{ Boot = 'boot-1'; Dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')) }
        Remove-Item (Join-Path ([System.IO.Path]::GetTempPath()) 'watchtower-verify.json') -ErrorAction SilentlyContinue
        foreach ($scope in @(@{}, @{ ModuleName = 'WatchtowerAgent' })) {
            Mock Get-WtBootId @scope { $global:Wt.Boot }
            Mock Get-WtOsInfo @scope { @{ Caption = 'Windows Test'; Version = '1'; Kernel = '1'; Arch = 'AMD64' } }
            Mock Get-WtMachineId @scope { 'm' }
            Mock New-WtUpdateSession @scope { 's' }
            Mock Search-WtUpdate @scope { @{ ResultCode = 2; Updates = @() } }
            Mock Test-WtElevated @scope { $true }
            Mock Get-WtRebootReason @scope {}
            Mock Get-WtServiceList @scope {}
            Mock Get-WtUserProcessList @scope {}
            Mock Get-WtInstallerState @scope { @{ IsBusy = $false; RebootRequiredBeforeInstallation = $false } }
        }
        Mock Get-WtRegistryValue { $null }
        Mock Get-WtDefaultPathSet { New-WtPathSet -DataDir (Join-Path $TestDrive 'none') -ProgramDir (Join-Path $TestDrive 'none') }
        Mock Initialize-WtDataDirectory { $null = New-Item -ItemType Directory $Path }
        Mock -ModuleName WatchtowerAgent Invoke-WtShutdown { 0 }
        Mock -ModuleName WatchtowerAgent Write-WtLog {}
        $script:Verify = Join-Path $script:Source 'verify.ps1'
    }
    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'passes the read-only run without changing anything' {
        $output = & $script:Verify -WorkDir $global:Wt.Dir
        $LASTEXITCODE | Should -Be 0
        $output[-1] | Should -Be 'RESULT: PASS'
        $output -join "`n" | Should -Match 'Windows Sandbox is not suitable'
        Test-Path $global:Wt.Dir | Should -BeFalse
        Should -Invoke Initialize-WtDataDirectory -Times 0
        Should -Invoke -ModuleName WatchtowerAgent Invoke-WtShutdown -Times 0
    }
    # The fake tower is an HttpListener on 127.0.0.1: on Windows this and the next test need an
    # elevated shell, as verify.ps1 -Apply itself does.
    It 'runs a real cycle against its fake tower over loopback' {
        $output = & $script:Verify -Apply -Force -WorkDir $global:Wt.Dir
        $output -join "`n" | Should -Match '\[PASS\] update cycle'
        $output[-1] | Should -Be 'RESULT: PASS'
        Test-Path $global:Wt.Dir | Should -BeFalse
    }
    It 'reboots and then resumes' {
        $output = & $script:Verify -Apply -Reboot -Force -WorkDir $global:Wt.Dir
        $output -join "`n" | Should -Match '\[PASS\] reboot task'
        Should -Invoke -ModuleName WatchtowerAgent Invoke-WtShutdown -Times 1 -Exactly
        $early = & $script:Verify -Resume -WorkDir $global:Wt.Dir
        $LASTEXITCODE | Should -Be 1
        $early -join "`n" | Should -Match '\[FAIL\] boot id changes'
        Test-Path $global:Wt.Dir | Should -BeTrue
        $global:Wt.Boot = 'boot-2'
        Mock -ModuleName WatchtowerAgent Start-WtSleep {}
        Mock -ModuleName WatchtowerAgent Get-WtMonotonic { 1000.0 }
        $late = & $script:Verify -Resume -WorkDir $global:Wt.Dir
        $late -join "`n" | Should -Match '\[PASS\] agent resumes'
        $late[-1] | Should -Be 'RESULT: PASS'
        Test-Path $global:Wt.Dir | Should -BeFalse
    }
}
