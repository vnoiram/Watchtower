# Source checks: ASCII, parsing and PSScriptAnalyzer including Windows PowerShell 5.1 compatibility.
BeforeDiscovery {
    $root = Join-Path $PSScriptRoot '../..'
    $script:Files = @(Get-ChildItem (Join-Path $root 'agent/windows'), $PSScriptRoot -Include '*.ps1', '*.psm1' -Recurse |
            ForEach-Object { @{ name = $_.Name; path = $_.FullName } })
    $script:Sources = @($script:Files | Where-Object { $_.name -notlike '*.Tests.ps1' })
    $script:HasAnalyzer = [bool](Get-Module -ListAvailable PSScriptAnalyzer)
}

Describe 'source files' {
    It '<name> is ASCII and parses' -ForEach $script:Files {
        @([System.IO.File]::ReadAllBytes($path) | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
        @($errors).Count | Should -Be 0
    }
    It 'uses no Add-Type or external module' {
        foreach ($file in Get-ChildItem (Join-Path $PSScriptRoot '../../agent/windows')) {
            Get-Content -Raw $file.FullName | Should -Not -Match 'Add-Type|Install-Module|#Requires -Module'
        }
    }
}

Describe 'PSScriptAnalyzer' -Skip:(-not $script:HasAnalyzer) {
    BeforeAll {
        $profiles = @(
            'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework' # Windows 10
            'win-8_x64_10.0.14393.0_5.1.14393.2791_x64_4.0.30319.42000_framework' # Server 2016
            'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'  # Server 2019
        )
        $script:Settings = @{
            IncludeDefaultRules = $true
            ExcludeRules        = @(
                # Internal functions: confirmation prompts would block a scheduled task.
                'PSUseShouldProcessForStateChangingFunctions'
                # Informational only.
                'PSUseOutputTypeCorrectly'
            )
            Rules               = @{
                PSUseCompatibleSyntax   = @{ Enable = $true; TargetVersions = @('5.1', '7.0') }
                PSUseCompatibleCommands = @{ Enable = $true; TargetProfiles = $profiles }
                PSUseCompatibleTypes    = @{ Enable = $true; TargetProfiles = $profiles }
            }
        }
    }
    It '<name> has no findings' -ForEach $script:Sources {
        $found = @(Invoke-ScriptAnalyzer -Path $path -Settings $script:Settings)
        ($found | ForEach-Object { "$($_.Line) $($_.RuleName): $($_.Message)" }) -join "`n" | Should -BeNullOrEmpty
    }
}
