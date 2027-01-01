# Signed operator grants. grant-vectors.json holds a public key and documents signed by it; the
# private key was discarded. The clock is mocked, so the fixed validity period never runs out.
BeforeDiscovery {
    $vectors = Get-Content -Raw (Join-Path $PSScriptRoot 'grant-vectors.json') | ConvertFrom-Json
    $script:Rejected = @($vectors.rejected | ForEach-Object { @{ name = $_.name; reason = $_.reason; document = $_.document } })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../../agent/windows/WatchtowerAgent.psm1') -Force -DisableNameChecking
    $script:Source = (Resolve-Path (Join-Path $PSScriptRoot '../../agent/windows')).Path
    $script:Vectors = Get-Content -Raw (Join-Path $PSScriptRoot 'grant-vectors.json') | ConvertFrom-Json
    $script:Key = [string]$script:Vectors.modulus
    $script:Thursday = [long]1767229200  # 2026-01-01 01:00 UTC, no window is open
    $script:Saturday = [long]1767409200  # 2026-01-03 03:00 UTC, inside the Saturday window

    function Get-Document {
        param([string]$Name, [string]$Group = 'documents')
        $found = $script:Vectors.$Group.$Name
        return @{ payload = $found.payload; signature = $found.signature }
    }

    function Set-Config {
        param([hashtable]$Values = @{ operator_keys = @($script:Key); grant_group = 'web' })
        $config = @{ server_url = 'https://tower.example.com'; allow_actions = @('apply_patches', 'restart_services', 'reboot') }
        foreach ($key in $Values.Keys) { $config[$key] = $Values[$key] }
        Set-Content -LiteralPath $global:Wt.Paths.Config -Value (ConvertTo-Json -InputObject $config)
    }

    function Invoke-Task {
        param([string]$Type = 'apply_patches', $Document, [hashtable]$Parameters, [string]$Id = [Guid]::NewGuid().ToString())
        if ($null -eq $Parameters) {
            $Parameters = @{}
            if ($Type -eq 'apply_patches') { $Parameters = @{ scope = 'security'; restart_services = $true; reboot = 'if_required' } }
        }
        $global:Wt.Task = @{ id = $Id; task_type = $Type; parameters = $Parameters; reboot_within_seconds = 3600; grant = $Document }
        $global:Wt.Results.Clear()
        Invoke-WtRun -Agent (New-WtAgent -Paths $global:Wt.Paths -Config (Read-WtConfig -Paths $global:Wt.Paths))
        return $global:Wt.Results[0]
    }
}

Describe 'verification' {
    It 'accepts the signed documents' {
        foreach ($name in 'grant', 'empty_rules', 'apply_only') {
            (Open-WtGrant -Document (Get-Document $name) -Keys @($script:Key)).groups | Should -Be 'web'
        }
        (Open-WtGrant -Document (Get-Document 'empty_rules') -Keys @($script:Key)).rules.Count | Should -Be 0
    }
    It 'rejects <name>' -ForEach $script:Rejected {
        $candidate = @{}
        foreach ($property in $document.PSObject.Properties) { $candidate[$property.Name] = $property.Value }
        { Open-WtGrant -Document $candidate -Keys @($script:Key) } | Should -Throw "*$reason*"
    }
    It 'accepts any of the pinned keys, and no other' {
        $other = 'f' * 767 + 'f'
        $null = Open-WtGrant -Document (Get-Document 'grant') -Keys @($other, $script:Key)
        { Open-WtGrant -Document (Get-Document 'grant') -Keys @($other) } | Should -Throw '*signature*'
    }
}

Describe 'windows' {
    It 'is half open and may cross midnight' {
        # Saturday 23:00 for two hours.
        $window = @{ days = @(5); start_minute = 1380; duration_minutes = 120 }
        $start = [long]1767481200
        Test-WtGrantWindow -Window $window -Now ($start - 1) | Should -BeFalse
        Test-WtGrantWindow -Window $window -Now $start | Should -BeTrue
        Test-WtGrantWindow -Window $window -Now ($start + 7199) | Should -BeTrue
        Test-WtGrantWindow -Window $window -Now ($start + 7200) | Should -BeFalse
        Test-WtGrantWindow -Window $window -Now ($start - 86400) | Should -BeFalse
    }
}

Describe 'enforcement' {
    BeforeEach {
        $data = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $data
        $global:Wt = @{
            Paths     = New-WtPathSet -DataDir $data -ProgramDir (Join-Path $data 'program')
            Now       = $script:Thursday
            Task      = $null
            Results   = New-Object System.Collections.Generic.List[object]
            Checkins  = New-Object System.Collections.Generic.List[object]
            Patches   = New-Object System.Collections.Generic.List[object]
            Reboot    = $false
            Duration  = 0
            Shutdowns = 0
        }
        Set-Content -LiteralPath $global:Wt.Paths.Credential -Value 'wta_secret'
        Set-Config
        Mock -ModuleName WatchtowerAgent Write-WtLog {}
        Mock -ModuleName WatchtowerAgent Get-WtBootId { 'boot-1' }
        Mock -ModuleName WatchtowerAgent Get-WtMonotonic { 500.0 }
        Mock -ModuleName WatchtowerAgent Get-WtUnixTime { $global:Wt.Now }
        Mock -ModuleName WatchtowerAgent Get-WtOsInfo { @{ Caption = 'Windows Test'; Version = '1'; Kernel = '1'; Arch = 'AMD64' } }
        Mock -ModuleName WatchtowerAgent Get-WtHostname { 'win-1' }
        Mock -ModuleName WatchtowerAgent Get-WtMachineId { 'machine-1' }
        Mock -ModuleName WatchtowerAgent Get-WtServiceList {}
        Mock -ModuleName WatchtowerAgent Get-WtUserProcessList {}
        Mock -ModuleName WatchtowerAgent Get-WtRebootReason { if ($global:Wt.Reboot) { 'a reboot is pending' } }
        Mock -ModuleName WatchtowerAgent Get-WtPendingUpdate {}
        Mock -ModuleName WatchtowerAgent Invoke-WtPatch {
            $global:Wt.Patches.Add($Scope)
            # The installation takes a while and leaves a reboot pending.
            $global:Wt.Now += $global:Wt.Duration
            $global:Wt.Reboot = $true
            @{ Error = $null; Output = ''; Count = 1; Installed = 1; Busy = $false; FailedUpdates = @(); RebootFirst = $false; RebootUpdates = @('u/1') }
        }
        Mock -ModuleName WatchtowerAgent Invoke-WtShutdown { $global:Wt.Shutdowns++; 0 }
        Mock -ModuleName WatchtowerAgent Send-WtHttpPost {
            $path = ([Uri]$Uri).AbsolutePath
            $sent = [System.Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
            $reply = @{}
            $status = 200
            if ($path -like '*/result') {
                $global:Wt.Results.Add($sent)
            } elseif ($path -like '*/enroll') {
                $status = 201
                $reply = @{ host_id = 'h-1'; credential = 'wta_new' }
                $global:Wt.Checkins.Add($sent)
            } else {
                $global:Wt.Checkins.Add($sent)
                $reply = @{ task = $global:Wt.Task; inventory_requested = $false }
                $global:Wt.Task = $null
            }
            @{ Status = $status; Text = (ConvertTo-Json -InputObject $reply -Depth 10); Error = $null }
        }
    }

    AfterAll { Remove-Variable Wt -Scope Global -ErrorAction SilentlyContinue }

    It 'changes nothing without a pinned key' {
        Set-Config @{}
        # Patches, then restarts the machine without asking for any grant.
        Invoke-Task | Should -BeNullOrEmpty
        $global:Wt.Patches | Should -Be @('security')
        $global:Wt.Shutdowns | Should -Be 1
        $global:Wt.Checkins[0].facts.PSObject.Properties.Name | Should -Not -Contain 'grant_group'
    }
    It 'fails every changing task without a grant, and still refreshes the inventory' -ForEach @(
        @{ type = 'apply_patches' }, @{ type = 'restart_services' }, @{ type = 'reboot' }
    ) {
        $result = Invoke-Task -Type $type
        $result.status | Should -Be 'failed'
        $result.error | Should -Be 'no valid operator grant: the tower sent none'
        $global:Wt.Patches.Count | Should -Be 0
        $global:Wt.Shutdowns | Should -Be 0
        (Invoke-Task -Type 'refresh_inventory').status | Should -Be 'succeeded'
        $global:Wt.Checkins[0].facts.grant_group | Should -Be 'web'
    }
    It 'refuses <name>' -ForEach @(
        @{ name = 'another group'; reason = '*not for group web*' }
        @{ name = 'an expired grant'; reason = '*expired*' }
        @{ name = 'a grant from the future'; reason = '*future*' }
    ) {
        $result = Invoke-Task -Document (Get-Document $name 'refused')
        $result.status | Should -Be 'failed'
        $result.error | Should -BeLike $reason
        $global:Wt.Patches.Count | Should -Be 0
    }
    It 'patches outside the window without rebooting' {
        $result = Invoke-Task -Document (Get-Document 'grant')
        $result.status | Should -Be 'succeeded'
        $result.result.reboot_skipped | Should -Be 'no valid operator grant: no open rule permits reboot'
        $global:Wt.Patches | Should -Be @('security')
        $global:Wt.Shutdowns | Should -Be 0
        (Read-WtState -Paths $global:Wt.Paths).grant_issued_at | Should -Be 1767225600
    }
    It 'needs an open rule with scope all for a full upgrade' {
        $full = @{ scope = 'all'; restart_services = $true; reboot = 'never' }
        $result = Invoke-Task -Document (Get-Document 'grant') -Parameters $full
        $result.error | Should -Be 'no valid operator grant: no open rule permits apply_patches with scope all'
        $global:Wt.Patches.Count | Should -Be 0
        $global:Wt.Now = $script:Saturday
        (Invoke-Task -Document (Get-Document 'grant') -Parameters $full).status | Should -Be 'succeeded'
        $global:Wt.Patches | Should -Be @('all')
    }
    It 'reboots inside the window' {
        $global:Wt.Now = $script:Saturday
        (Invoke-Task -Type 'reboot' -Document (Get-Document 'grant')) | Should -BeNullOrEmpty
        $global:Wt.Shutdowns | Should -Be 1
    }
    It 'does not reboot once the window has closed during the installation' {
        $global:Wt.Now = $script:Saturday + 7140
        $global:Wt.Duration = 120
        $result = Invoke-Task -Document (Get-Document 'grant')
        $result.status | Should -Be 'succeeded'
        $result.result.reboot_skipped | Should -BeLike '*no open rule permits reboot'
        $global:Wt.Shutdowns | Should -Be 0
    }
    It 'skips a restart the grant does not permit, and fails a task that only restarts' {
        $result = Invoke-Task -Document (Get-Document 'apply_only')
        $result.status | Should -Be 'succeeded'
        $result.result.restart_skipped | Should -Be 'no valid operator grant: no open rule permits restart_services'
        $result = Invoke-Task -Type 'restart_services' -Document (Get-Document 'apply_only')
        $result.status | Should -Be 'failed'
        $result.error | Should -BeLike '*no open rule permits restart_services'
    }
    It 'treats empty rules as a revocation and refuses the older grant afterwards' {
        (Invoke-Task -Document (Get-Document 'empty_rules')).error | Should -BeLike '*no open rule permits apply_patches'
        (Invoke-Task -Document (Get-Document 'grant')).error | Should -BeLike '*newer grant has already been seen'
        $global:Wt.Patches.Count | Should -Be 0
    }
    It 'remembers the newest grant across a new enrollment' {
        $null = Invoke-Task -Document (Get-Document 'empty_rules')
        $agent = New-WtAgent -Paths $global:Wt.Paths -Config (Read-WtConfig -Paths $global:Wt.Paths)
        Invoke-WtEnroll -Agent $agent -Token 'tok'
        (Read-WtState -Paths $global:Wt.Paths).grant_issued_at | Should -Be 1767225601
        $global:Wt.Checkins[-1].facts.grant_group | Should -Be 'web'
    }

    It 'stops on <name>' -ForEach @(
        @{ name = 'keys that are not a list'; values = @{ operator_keys = 'abc'; grant_group = 'web' }; message = '*operator_keys must be*' }
        @{ name = 'null keys'; values = @{ operator_keys = $null }; message = '*operator_keys must be*' }
        @{ name = 'a short key'; values = @{ operator_keys = @('ff' * 255); grant_group = 'web' }; message = '*operator_keys must be*' }
        @{ name = 'an even modulus'; values = @{ operator_keys = @('f' * 767 + 'e'); grant_group = 'web' }; message = '*operator_keys must be*' }
        @{ name = 'too many keys'; values = @{ operator_keys = @(1..6 | ForEach-Object { 'f' * 768 }); grant_group = 'web' }; message = '*operator_keys must be*' }
        @{ name = 'a missing group'; values = @{ operator_keys = @('f' * 768) }; message = '*grant_group*required*' }
        @{ name = 'a group without keys'; values = @{ grant_group = 'web' }; message = '*needs operator_keys*' }
    ) {
        Set-Config $values
        { Read-WtConfig -Paths $global:Wt.Paths } | Should -Throw $message
    }
    It 'pins the key at installation and keeps it' {
        Remove-Item -LiteralPath $global:Wt.Paths.Config
        $file = Join-Path $TestDrive 'operator-key.json'
        Set-Content -LiteralPath $file -Value (ConvertTo-Json -InputObject @{ operator_keys = @($script:Key) })
        $server = 'https://tower.example.com'
        { Set-WtConfig -Paths $global:Wt.Paths -ServerUrl $server -OperatorKeyFile $file } | Should -Throw '*grant_group*'
        { Set-WtConfig -Paths $global:Wt.Paths -ServerUrl $server -GrantGroup 'web' } | Should -Throw '*needs operator_keys*'
        Test-Path -LiteralPath $global:Wt.Paths.Config | Should -BeFalse
        Set-WtConfig -Paths $global:Wt.Paths -ServerUrl $server -OperatorKeyFile $file -GrantGroup 'web'
        Set-WtConfig -Paths $global:Wt.Paths
        $config = Read-WtConfig -Paths $global:Wt.Paths
        $config.operator_keys | Should -Be @($script:Key)
        $config.grant_group | Should -Be 'web'
        Set-Content -LiteralPath $file -Value '{"operator_keys":[]}'
        { Set-WtConfig -Paths $global:Wt.Paths -OperatorKeyFile $file } | Should -Throw '*operator key file*'
    }
}
