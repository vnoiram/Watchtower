# Watchtower host agent for Windows: pulls a closed set of patch tasks from the tower and runs them.
# Keep this file pure ASCII: Windows PowerShell 5.1 misreads UTF-8 without a BOM.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:AgentVersion = '0.2.0'
$script:TaskName = 'WatchtowerAgent'
$script:AgentFiles = @('WatchtowerAgent.ps1', 'WatchtowerAgent.psm1')
$script:RegistryPath = 'SOFTWARE\WatchtowerAgent'

$script:TaskTypes = @('refresh_inventory', 'apply_patches', 'restart_services', 'reboot')
$script:DefaultActions = @('apply_patches', 'restart_services')
$script:DefaultInventoryInterval = 21600
$script:InventoryRetrySeconds = 1800

$script:KnownActions = @('apply_patches', 'restart_services', 'reboot')
$script:GrantType = 'watchtower-grant'
$script:MaxGrantPayload = 16384
$script:MaxGrantSeconds = 400 * 86400
$script:GrantClockSkew = 86400
$script:MaxOperatorKeys = 5
# The modulus of a 3072 to 8192 bit RSA key (a whole number of bytes) as lowercase hex.
$script:OperatorKeyPattern = '^[89a-f][0-9a-f]{766,2046}[13579bdf]\z'

$script:MaxBody = 1048576
$script:MaxResponse = 1048576
$script:MaxUpdates = 5000
$script:MaxUnits = 500
$script:MaxResult = 262144
$script:MaxOutput = 8192
$script:MaxName = 255
$script:MaxFact = 100
$script:MaxError = 2000
$script:MaxFinished = 100
$script:HttpTimeoutSeconds = 30
# Cumulative updates can spend a long time configuring while the machine shuts down.
$script:RebootWait = 3600
$script:MaxRebootUpdates = 500
$script:BootSettle = 300
$script:BootSettleMinUptime = 180
$script:BootSettleInterval = 30

$script:CategorySecurity = @(
    '0fa1201d-4330-4fa8-8ae9-b877473b6441', # Security Updates
    'e6cf1350-c01b-414d-a61f-263d14d133b4'  # Critical Updates
)
$script:CategoryDefinitions = 'e0789628-ce08-4437-be74-2495b842f43b'
$script:CategoryExcluded = @(
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5', # Upgrades (feature updates)
    'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'  # Drivers
)
$script:SearchCriteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"

$script:SidSystem = 'S-1-5-18'
$script:SidAdmins = 'S-1-5-32-544'
$script:SidCreatorOwner = 'S-1-3-0'
$script:SidInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
# WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WriteDac, WriteOwner,
# GenericAll, GenericWrite.
$script:WriteMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

$script:LogPath = $null

# ---------------------------------------------------------------- text

function Get-WtRedactedText {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    return [regex]::Replace([string]$Text, '([A-Za-z][A-Za-z0-9+.-]*://)[^/\s''"]*@', '$1***@')
}

function Get-WtTail {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Limit = $script:MaxOutput)
    # Redact first: cutting could otherwise strip the scheme and leave a password behind.
    $bytes = [System.Text.Encoding]::UTF8.GetBytes((Get-WtRedactedText $Text))
    if ($bytes.Length -le $Limit) { return [System.Text.Encoding]::UTF8.GetString($bytes) }
    $start = $bytes.Length - $Limit
    while ($start -lt $bytes.Length -and ($bytes[$start] -band 0xC0) -eq 0x80) { $start++ }
    return [System.Text.Encoding]::UTF8.GetString($bytes, $start, $bytes.Length - $start)
}

function Get-WtClippedText {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Limit)
    $value = [string]$Text
    if ($value.Length -le $Limit) { return $value }
    return $value.Substring(0, $Limit)
}

function Write-WtLog {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Message)
    $line = 'watchtower-agent: ' + (Get-WtRedactedText $Message)
    [Console]::Error.WriteLine($line)
    if ($script:LogPath) {
        try {
            $info = New-Object System.IO.FileInfo($script:LogPath)
            if ($info.Exists -and $info.Length -gt 1048576) {
                Copy-Item -LiteralPath $script:LogPath -Destination ($script:LogPath + '.1') -Force
                Remove-Item -LiteralPath $script:LogPath -Force
            }
            $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            [System.IO.File]::AppendAllText($script:LogPath, "$stamp $line`r`n")
        } catch {
            [Console]::Error.WriteLine('watchtower-agent: cannot write the log file')
        }
    }
}

function Get-WtErrorText {
    # Innermost message, with the HRESULT for COM failures.
    [CmdletBinding()]
    param($ErrorRecord)
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception.InnerException) { $exception = $exception.InnerException }
    if ($exception -is [System.Runtime.InteropServices.COMException]) {
        return ('COM error 0x{0:X8}: {1}' -f $exception.HResult, $exception.Message)
    }
    return [string]$exception.Message
}

# ---------------------------------------------------------------- JSON

function ConvertTo-WtPlain {
    # Rebuild a value from plain dictionaries, object arrays and scalars. This removes PSObject
    # wrappers (5.1 serializes their note properties) and DateTime values (7 creates them).
    [CmdletBinding()]
    param([AllowNull()]$Value, [int]$Depth = 0)
    if ($null -eq $Value -or $Depth -gt 32) { return $null }
    if ($Value -is [string]) { return [string]$Value }
    if ($Value -is [char]) { return [string]$Value }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [System.Collections.IDictionary]) {
        $map = [ordered]@{}
        # get_Keys(), because an entry called "keys" would shadow the property.
        foreach ($key in @($Value.get_Keys())) {
            $map[[string]$key] = ConvertTo-WtPlain -Value $Value[$key] -Depth ($Depth + 1)
        }
        return $map
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $map = [ordered]@{}
        foreach ($property in $Value.PSObject.Properties) {
            $map[$property.Name] = ConvertTo-WtPlain -Value $property.Value -Depth ($Depth + 1)
        }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) { $list.Add((ConvertTo-WtPlain -Value $item -Depth ($Depth + 1))) }
        # The comma keeps empty and single element arrays from collapsing.
        return , $list.ToArray()
    }
    return $Value
}

function ConvertTo-WtJson {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    return (ConvertTo-Json -InputObject (ConvertTo-WtPlain -Value $Value) -Depth 10 -Compress)
}

function ConvertFrom-WtJson {
    # Returns $null for empty or invalid text.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    try {
        $parsed = ConvertFrom-Json -InputObject $Text
    } catch {
        return $null
    }
    return (ConvertTo-WtPlain -Value $parsed)
}

function ConvertTo-WtUtf8 {
    [CmdletBinding()]
    param([string]$Text)
    $encoding = New-Object System.Text.UTF8Encoding($false)
    return , $encoding.GetBytes($Text)
}

function Test-WtNumber {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    return ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or
        $Value -is [System.Numerics.BigInteger])
}

function Test-WtStringArray {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    if (-not ($Value -is [array])) { return $false }
    foreach ($item in $Value) { if (-not ($item -is [string])) { return $false } }
    return $true
}

# ---------------------------------------------------------------- files and state

function New-WtPathSet {
    [CmdletBinding()]
    param([string]$DataDir, [string]$ProgramDir)
    return @{
        DataDir    = $DataDir
        ProgramDir = $ProgramDir
        Config     = Join-Path $DataDir 'config.json'
        Credential = Join-Path $DataDir 'credential'
        State      = Join-Path $DataDir 'state.json'
        Lock       = Join-Path $DataDir 'lock'
        Log        = Join-Path $DataDir 'agent.log'
    }
}

function Get-WtDefaultPathSet {
    $data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WatchtowerAgent'
    $program = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WatchtowerAgent'
    return (New-WtPathSet -DataDir $data -ProgramDir $program)
}

function Read-WtText {
    [CmdletBinding()]
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return '' }
    return [System.IO.File]::ReadAllText($Path)
}

function Write-WtFileAtomic {
    [CmdletBinding()]
    param([string]$Path, [AllowEmptyString()][string]$Text)
    $directory = Split-Path -Parent $Path
    $temp = Join-Path $directory ('.tmp-' + [Guid]::NewGuid().ToString('N'))
    $bytes = ConvertTo-WtUtf8 $Text
    try {
        $stream = New-Object System.IO.FileStream($temp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally {
            $stream.Dispose()
        }
        for ($attempt = 1; ; $attempt++) {
            try {
                if ([System.IO.File]::Exists($Path)) {
                    # $null would be passed as an empty string and rejected.
                    [System.IO.File]::Replace($temp, $Path, [NullString]::Value)
                } else {
                    [System.IO.File]::Move($temp, $Path)
                }
                break
            } catch {
                # Virus scanners briefly hold new files open.
                if ($attempt -ge 5) { throw }
                Start-WtSleep -Seconds 1
            }
        }
    } finally {
        if ([System.IO.File]::Exists($temp)) { [System.IO.File]::Delete($temp) }
    }
}

function Get-WtFreshState {
    return [ordered]@{
        host_id                   = $null
        running                   = $null
        pending                   = $null
        finished                  = [object[]]@()
        unresolved_reboot_reasons = [object[]]@()
        # Installed updates still waiting for a restart, and those a restart was already spent on.
        pending_reboot_updates    = [object[]]@()
        rebooted_updates          = [object[]]@()
        lost                      = $false
        # The newest operator grant seen; older ones are refused from then on.
        grant_issued_at           = 0
        inventory_at              = $null
        inventory_tried_at        = $null
        inventory_due             = $false
    }
}

function Test-WtTaskId {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    if ($Value -is [string]) { return ($Value -cmatch '^[A-Za-z0-9-]{1,64}\z') }
    if ($Value -is [int] -or $Value -is [long]) { return ($Value -ge 0) }
    return $false
}

function ConvertFrom-WtStateText {
    # Returns a validated state, throwing for anything unexpected.
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Text)
    $data = ConvertFrom-WtJson $Text
    if (-not ($data -is [System.Collections.IDictionary])) { throw 'state is not an object' }
    $state = Get-WtFreshState
    foreach ($key in @($data.Keys)) { $state[$key] = $data[$key] }
    $running = $state['running']
    if ($null -ne $running) {
        if (-not ($running -is [System.Collections.IDictionary] -and
                (Test-WtTaskId $running['id']) -and
                $running['task_type'] -is [string] -and
                @('executing', 'rebooting') -ccontains $running['phase'] -and
                $running['boot_id'] -is [string] -and
                (Test-WtStringArray $running['failed_before']) -and
                (Test-WtNumber $running['since']) -and
                $running['result'] -is [System.Collections.IDictionary]) -or
            ($running.Contains('patch_error') -and -not ($running['patch_error'] -is [string]))) {
            throw 'invalid running task'
        }
    }
    $pending = $state['pending']
    if ($null -ne $pending) {
        if (-not ($pending -is [System.Collections.IDictionary] -and
                (Test-WtTaskId $pending['id']) -and
                @('succeeded', 'failed') -ccontains $pending['status'] -and
                $pending['result'] -is [System.Collections.IDictionary])) {
            throw 'invalid pending result'
        }
    }
    if (-not ($state['finished'] -is [array])) { throw 'invalid finished list' }
    if (-not (Test-WtStringArray $state['unresolved_reboot_reasons'])) { throw 'invalid unresolved reboot reasons' }
    foreach ($key in @('pending_reboot_updates', 'rebooted_updates')) {
        if (-not (Test-WtStringArray $state[$key])) { throw "invalid $key" }
    }
    foreach ($key in @('inventory_at', 'inventory_tried_at')) {
        if ($null -ne $state[$key] -and -not (Test-WtNumber $state[$key])) { throw "invalid $key" }
    }
    if (-not (Test-WtInteger $state['grant_issued_at'])) { throw 'invalid grant_issued_at' }
    return $state
}

function Save-WtState {
    [CmdletBinding()]
    param([hashtable]$Paths, [System.Collections.IDictionary]$State)
    Write-WtFileAtomic -Path $Paths['State'] -Text (ConvertTo-WtJson $State)
}

function Read-WtState {
    [CmdletBinding()]
    param([hashtable]$Paths)
    if (-not [System.IO.File]::Exists($Paths['State'])) { return (Get-WtFreshState) }
    # A read error is not corruption: let it end the run.
    $raw = [System.IO.File]::ReadAllText($Paths['State'])
    try {
        return (ConvertFrom-WtStateText $raw)
    } catch {
        Write-WtLog ('state file is corrupt, moving it aside: ' + $_.Exception.Message)
    }
    Write-WtFileAtomic -Path ($Paths['State'] + '.corrupt') -Text $raw
    # The replacement is written in one step so the "lost" marker cannot go missing.
    $state = Get-WtFreshState
    $state['lost'] = $true
    Save-WtState -Paths $Paths -State $state
    return $state
}

function Enter-WtLock {
    # A file in the protected directory; unlike a named mutex, ordinary users cannot squat it.
    [CmdletBinding()]
    param([hashtable]$Paths)
    try {
        return (New-Object System.IO.FileStream($Paths['Lock'], [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None))
    } catch {
        throw 'another agent process is running'
    }
}

# ---------------------------------------------------------------- operator grants

function Test-WtInteger {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    return (($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -lt 9007199254740992)
}

function Test-WtOperatorKeyList {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    if (-not ($Value -is [array]) -or $Value.Count -gt $script:MaxOperatorKeys) { return $false }
    foreach ($key in $Value) {
        if (-not ($key -is [string]) -or $key.Length % 2 -ne 0 -or $key -cnotmatch $script:OperatorKeyPattern) { return $false }
    }
    return $true
}

function Test-WtGroupName {
    [CmdletBinding()]
    param([AllowNull()]$Value)
    return ($Value -is [string] -and $Value.Length -gt 0 -and $Value.Length -le 100 -and
        $Value -ceq $Value.Trim() -and $Value -cnotmatch '[\x00-\x1f\x7f]')
}

function Test-WtSignature {
    # RSA PKCS#1 v1.5 with SHA-256, e = 65537.
    [CmdletBinding()]
    param([object[]]$Keys, [byte[]]$Payload, [byte[]]$Signature)
    foreach ($key in $Keys) {
        $modulus = New-Object byte[] ($key.Length / 2)
        for ($i = 0; $i -lt $modulus.Length; $i++) { $modulus[$i] = [Convert]::ToByte($key.Substring(2 * $i, 2), 16) }
        if ($Signature.Length -ne $modulus.Length) { continue }
        $public = New-Object System.Security.Cryptography.RSAParameters
        $public.Modulus = $modulus
        $public.Exponent = [byte[]](1, 0, 1)
        $rsa = [System.Security.Cryptography.RSA]::Create()
        try {
            $rsa.ImportParameters($public)
            if ($rsa.VerifyData($Payload, $Signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { return $true }
        } catch [System.Security.Cryptography.CryptographicException] {
            # Some implementations throw for a value that is not below the modulus.
            continue
        } finally {
            $rsa.Dispose()
        }
    }
    return $false
}

function ConvertFrom-WtGrantBase64 {
    [CmdletBinding()]
    param([AllowNull()]$Value, [int]$Limit)
    if (-not ($Value -is [string]) -or $Value.Length -gt [math]::Floor(($Limit + 2) / 3) * 4) { throw 'the grant is missing or too large' }
    # FromBase64String alone would accept white space.
    if ($Value -cnotmatch '^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\z') { throw 'the grant is not valid base64' }
    $bytes = [Convert]::FromBase64String($Value)
    if ($bytes.Length -gt $Limit) { throw 'the grant is too large' }
    return , $bytes
}

function Assert-WtGrantField {
    [CmdletBinding()]
    param([AllowNull()]$Value, [string[]]$Names)
    $keys = @()
    if ($Value -is [System.Collections.IDictionary]) { $keys = @($Value.get_Keys()) }
    # Case sensitive, although the dictionary is not.
    if ($keys.Count -ne $Names.Count -or @($Names | Where-Object { $keys -cnotcontains $_ }).Count -gt 0) {
        throw 'the grant has missing or unknown fields'
    }
}

function Assert-WtGrantList {
    [CmdletBinding()]
    param([AllowNull()]$Value, [int]$Minimum, [int]$Maximum, [scriptblock]$Test)
    if (-not ($Value -is [array]) -or $Value.Count -lt $Minimum -or $Value.Count -gt $Maximum) { throw 'the grant has an invalid list' }
    foreach ($item in $Value) { if (-not (& $Test $item)) { throw 'the grant has an invalid list' } }
}

function Open-WtGrant {
    # The payload of a signed grant, once its signature and structure have been checked.
    [CmdletBinding()]
    param([AllowNull()]$Document, [object[]]$Keys)
    if ($null -eq $Document) { throw 'the tower sent none' }
    Assert-WtGrantField -Value $Document -Names 'payload', 'signature'
    $payload = ConvertFrom-WtGrantBase64 -Value $Document['payload'] -Limit $script:MaxGrantPayload
    $signature = ConvertFrom-WtGrantBase64 -Value $Document['signature'] -Limit 1024
    if (-not (Test-WtSignature -Keys $Keys -Payload $payload -Signature $signature)) { throw 'the signature does not match any operator key' }
    $grant = $null
    try {
        $encoding = New-Object System.Text.UTF8Encoding($false, $true)
        $grant = ConvertFrom-WtJson $encoding.GetString($payload)
    } catch {
        throw 'the grant is not valid JSON'
    }
    if ($null -eq $grant) { throw 'the grant is not valid JSON' }
    if (-not ($grant -is [System.Collections.IDictionary]) -or -not ($grant['type'] -is [string]) -or $grant['type'] -cne $script:GrantType) {
        throw 'the signed document is not a grant'
    }
    Assert-WtGrantField -Value $grant -Names 'type', 'groups', 'issued_at', 'expires_at', 'rules'
    Assert-WtGrantList -Value $grant['groups'] -Minimum 1 -Maximum 50 -Test { param($item) Test-WtGroupName $item }
    $issued = $grant['issued_at']
    $expires = $grant['expires_at']
    if (-not ((Test-WtInteger $issued) -and (Test-WtInteger $expires)) -or $expires -le $issued -or $expires - $issued -gt $script:MaxGrantSeconds) {
        throw 'the grant has an invalid validity period'
    }
    $rules = $grant['rules']
    if (-not ($rules -is [array]) -or $rules.Count -gt 20) { throw 'the grant has an invalid list' }
    foreach ($rule in $rules) {
        Assert-WtGrantField -Value $rule -Names 'actions', 'scope', 'windows'
        Assert-WtGrantList -Value $rule['actions'] -Minimum 1 -Maximum 3 -Test { param($item) $item -is [string] -and $script:KnownActions -ccontains $item }
        if (-not ($rule['scope'] -is [string]) -or @('security', 'all') -cnotcontains $rule['scope']) { throw 'the grant has an invalid scope' }
        $windows = $rule['windows']
        if ($null -eq $windows) { continue }
        if (-not ($windows -is [array]) -or $windows.Count -lt 1 -or $windows.Count -gt 20) { throw 'the grant has an invalid list' }
        foreach ($window in $windows) {
            Assert-WtGrantField -Value $window -Names 'days', 'start_minute', 'duration_minutes'
            Assert-WtGrantList -Value $window['days'] -Minimum 1 -Maximum 7 -Test { param($item) (Test-WtInteger $item) -and $item -le 6 }
            $start = $window['start_minute']
            $duration = $window['duration_minutes']
            if (-not (Test-WtInteger $start) -or $start -gt 1439) { throw 'the grant has an invalid start_minute' }
            if (-not (Test-WtInteger $duration) -or $duration -lt 1 -or $duration -gt 1440) { throw 'the grant has an invalid duration_minutes' }
        }
    }
    return $grant
}

function Test-WtGrantWindow {
    # Half-open, UTC. The weekday (0 is Monday) is that of the day on which it starts.
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Window, [long]$Now)
    $today = [long][math]::Floor($Now / 86400)
    foreach ($day in @($today, ($today - 1))) {
        $start = $day * 86400 + [long]$Window['start_minute'] * 60
        $end = $start + [long]$Window['duration_minutes'] * 60
        # 1970-01-01 was a Thursday.
        $weekday = ($day + 3) % 7
        if (@($Window['days'] | Where-Object { $_ -eq $weekday }).Count -gt 0 -and $start -le $Now -and $Now -lt $end) { return $true }
    }
    return $false
}

function Get-WtGrantDenial {
    # Why the grant does not permit the action right now, or $null.
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Grant, [string]$Action, [long]$Now, [AllowNull()][string]$Scope)
    if ($Now -ge $Grant['expires_at']) { return 'the grant has expired' }
    $open = @($Grant['rules'] | Where-Object {
            $rule = $_
            $rule['actions'] -ccontains $Action -and ($null -eq $rule['windows'] -or
                @($rule['windows'] | Where-Object { Test-WtGrantWindow -Window $_ -Now $Now }).Count -gt 0)
        })
    if ($open.Count -eq 0) { return "no open rule permits $Action" }
    if ($Scope -ceq 'all' -and @($open | Where-Object { $_['scope'] -ceq 'all' }).Count -eq 0) {
        return "no open rule permits $Action with scope all"
    }
    return $null
}

function Read-WtOperatorKey {
    [CmdletBinding()]
    param([string]$Path)
    # Get-Content resolves a relative path against the PowerShell location.
    $data = ConvertFrom-WtJson ([string](Get-Content -LiteralPath $Path -Raw))
    if (-not ($data -is [System.Collections.IDictionary]) -or @($data.get_Keys()).Count -ne 1 -or
        -not (Test-WtOperatorKeyList $data['operator_keys']) -or $data['operator_keys'].Count -eq 0) {
        throw 'the operator key file must be {"operator_keys": ["..."]}'
    }
    return , $data['operator_keys']
}

# ---------------------------------------------------------------- configuration

function Test-WtServerUrl {
    # Returns nothing; throws when the URL is not acceptable.
    [CmdletBinding()]
    param([AllowNull()]$Url)
    if (-not ($Url -is [string]) -or $Url -cmatch '[\s\x00-\x20\x7f]') { throw 'server_url is invalid' }
    if ($Url -cmatch '[@?#\\]') { throw 'server_url must be a plain URL without credentials or query' }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) { throw 'server_url is invalid' }
    if (-not $uri.DnsSafeHost -or $Url -notmatch '^https?://') { throw 'server_url must use https (http is allowed for loopback only)' }
    if ($uri.Scheme -ceq 'https') { return }
    $name = $uri.DnsSafeHost
    if ($name -eq 'localhost') { return }
    $address = $null
    if ([System.Net.IPAddress]::TryParse($name, [ref]$address) -and [System.Net.IPAddress]::IsLoopback($address)) { return }
    throw 'server_url must use https (http is allowed for loopback only)'
}

function Read-WtConfig {
    [CmdletBinding()]
    param([hashtable]$Paths)
    if (-not [System.IO.File]::Exists($Paths['Config'])) { throw 'cannot read config: the file does not exist' }
    $data = ConvertFrom-WtJson (Read-WtText $Paths['Config'])
    if (-not ($data -is [System.Collections.IDictionary])) { throw 'config must be a JSON object' }
    return (ConvertTo-WtConfig -Data $data)
}

function ConvertTo-WtConfig {
    # Validate the contents of a config file; throws.
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Data)
    $config = @{
        server_url                 = $data['server_url']
        allow_actions              = [object[]]$script:DefaultActions
        reboot_with_active_user    = $false
        inventory_interval_seconds = $script:DefaultInventoryInterval
        operator_keys              = [object[]]@()
        grant_group                = $data['grant_group']
    }
    foreach ($key in @('allow_actions', 'reboot_with_active_user', 'inventory_interval_seconds', 'operator_keys')) {
        if ($data.Contains($key)) { $config[$key] = $data[$key] }
    }
    if ($data.Contains('ca_file') -and $null -ne $data['ca_file']) {
        throw 'ca_file is not supported; import the CA into LocalMachine\Root'
    }
    Test-WtServerUrl $config['server_url']
    if (-not (Test-WtStringArray $config['allow_actions'])) { throw 'allow_actions must be a list of strings' }
    if (-not ($config['reboot_with_active_user'] -is [bool])) { throw 'reboot_with_active_user must be true or false' }
    $interval = $config['inventory_interval_seconds']
    if (-not ($interval -is [int] -or $interval -is [long]) -or $interval -lt 300) {
        throw 'inventory_interval_seconds must be an integer >= 300'
    }
    if (-not (Test-WtOperatorKeyList $config['operator_keys'])) {
        throw "operator_keys must be a list of at most $($script:MaxOperatorKeys) RSA moduli (3072 to 8192 bits, lowercase hex)"
    }
    # Half of the pair is a mistake, and ignoring it could leave the host unprotected.
    if ($config['operator_keys'].Count -gt 0) {
        if (-not (Test-WtGroupName $config['grant_group'])) { throw 'grant_group (1 to 100 characters) is required with operator_keys' }
    } elseif ($null -ne $config['grant_group']) {
        throw 'grant_group needs operator_keys'
    }
    return $config
}

function Set-WtConfig {
    # Create or update the config file, keeping every setting that was not given.
    [CmdletBinding()]
    param(
        [hashtable]$Paths,
        [AllowNull()][string]$ServerUrl,
        [AllowNull()]$AllowReboot = $null,
        [AllowNull()]$RebootWithActiveUser = $null,
        [AllowNull()][string]$OperatorKeyFile,
        [AllowNull()][string]$GrantGroup
    )
    $data = [ordered]@{}
    if ([System.IO.File]::Exists($Paths['Config'])) {
        $data = ConvertFrom-WtJson (Read-WtText $Paths['Config'])
        if (-not ($data -is [System.Collections.IDictionary])) { throw 'existing config is not a JSON object; fix or remove it' }
    }
    if ($ServerUrl) { $data['server_url'] = $ServerUrl }
    if ($OperatorKeyFile) { $data['operator_keys'] = Read-WtOperatorKey -Path $OperatorKeyFile }
    if ($GrantGroup) { $data['grant_group'] = $GrantGroup }
    if (-not $data.Contains('allow_actions')) { $data['allow_actions'] = [object[]]$script:DefaultActions }
    if (-not $data.Contains('reboot_with_active_user')) { $data['reboot_with_active_user'] = $false }
    if (-not $data.Contains('inventory_interval_seconds')) { $data['inventory_interval_seconds'] = $script:DefaultInventoryInterval }
    if ($null -ne $AllowReboot) {
        $actions = @(@($data['allow_actions']) | Where-Object { $_ -cne 'reboot' })
        if ($AllowReboot) { $actions += 'reboot' }
        $data['allow_actions'] = [object[]]$actions
    }
    if ($null -ne $RebootWithActiveUser) { $data['reboot_with_active_user'] = [bool]$RebootWithActiveUser }
    if (-not $data.Contains('server_url')) { throw '-ServerUrl is required for the first installation' }
    $null = ConvertTo-WtConfig -Data $data
    $text = ConvertTo-Json -InputObject (ConvertTo-WtPlain $data) -Depth 10
    Write-WtFileAtomic -Path $Paths['Config'] -Text ($text + "`n")
}

# ---------------------------------------------------------------- HTTP

function Get-WtRequestError {
    # Status and type names only: exception messages can quote header values.
    [CmdletBinding()]
    param([System.Exception]$Exception)
    $inner = $Exception
    $status = ''
    while ($true) {
        # TrustFailure, NameResolutionFailure and the like tell setup problems apart.
        if ($inner -is [System.Net.WebException]) { $status = [string]$inner.Status + ', ' }
        if ($null -eq $inner.InnerException) { break }
        $inner = $inner.InnerException
    }
    return 'request failed: ' + $status + $inner.GetType().Name
}

function Send-WtHttpPost {
    # One POST. Never follows redirects or uses a proxy. Returns Status 0 with Error on failure.
    [CmdletBinding()]
    param([string]$Uri, [byte[]]$Body, [System.Collections.IDictionary]$Headers)
    $response = $null
    try {
        if ($Uri.StartsWith('https:', [StringComparison]::OrdinalIgnoreCase)) {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
        }
        $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Uri)
        $request.Method = 'POST'
        $request.AllowAutoRedirect = $false
        $request.Proxy = $null
        $request.KeepAlive = $false
        $request.ServicePoint.Expect100Continue = $false
        $request.Timeout = $script:HttpTimeoutSeconds * 1000
        $request.ReadWriteTimeout = $script:HttpTimeoutSeconds * 1000
        $request.ContentType = 'application/json'
        $request.UserAgent = 'watchtower-agent/' + $script:AgentVersion
        foreach ($name in @($Headers.Keys)) { $request.Headers.Add([string]$name, [string]$Headers[$name]) }
        $request.ContentLength = $Body.Length
        $stream = $request.GetRequestStream()
        try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Dispose() }
        try {
            $response = $request.GetResponse()
        } catch {
            # 4xx and 5xx (and on 7 also 3xx) arrive as a WebException carrying the response.
            $exception = $_.Exception
            while ($null -ne $exception -and -not ($exception -is [System.Net.WebException])) { $exception = $exception.InnerException }
            if ($null -eq $exception) { throw }
            $response = $exception.Response
            if ($null -eq $response) { return @{ Status = 0; Text = ''; Error = (Get-WtRequestError $exception) } }
        }
        $status = [int]$response.StatusCode
        if ($status -ge 300 -and $status -lt 400) {
            return @{ Status = 0; Text = ''; Error = "refusing redirect (HTTP $status)" }
        }
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $buffer = New-Object byte[] 65536
        $memory = New-Object System.IO.MemoryStream
        $reader = $response.GetResponseStream()
        try {
            while ($true) {
                $count = $reader.Read($buffer, 0, $buffer.Length)
                if ($count -le 0) { break }
                $memory.Write($buffer, 0, $count)
                if ($memory.Length -gt $script:MaxResponse) { return @{ Status = 0; Text = ''; Error = 'response too large' } }
                if ($clock.Elapsed.TotalSeconds -gt $script:HttpTimeoutSeconds) { return @{ Status = 0; Text = ''; Error = 'response timed out' } }
            }
        } finally {
            $reader.Dispose()
        }
        return @{ Status = $status; Text = [System.Text.Encoding]::UTF8.GetString($memory.ToArray()); Error = $null }
    } catch {
        return @{ Status = 0; Text = ''; Error = (Get-WtRequestError $_.Exception) }
    } finally {
        if ($null -ne $response) { $response.Close() }
    }
}

function Invoke-WtApi {
    # Returns @{ Status; Data }. Status 0 means nothing usable came back.
    [CmdletBinding()]
    param([hashtable]$Config, [string]$Path, [byte[]]$Body, [AllowNull()][string]$HostKey)
    Test-WtServerUrl $Config['server_url']
    $headers = @{}
    if ($HostKey) {
        if ($HostKey -cnotmatch '^[A-Za-z0-9._~+/=-]{1,256}\z') {
            Write-WtLog 'stored credential is malformed'
            return @{ Status = 0; Data = $null }
        }
        $headers['Authorization'] = 'Bearer ' + $HostKey
    }
    $reply = Send-WtHttpPost -Uri ($Config['server_url'].TrimEnd('/') + $Path) -Body $Body -Headers $headers
    if ($reply['Status'] -eq 0) {
        Write-WtLog ('cannot reach the tower: ' + $reply['Error'])
        return @{ Status = 0; Data = $null }
    }
    return @{ Status = $reply['Status']; Data = (ConvertFrom-WtJson $reply['Text']) }
}

# ---------------------------------------------------------------- OS access (thin wrappers)

function Get-WtMonotonic {
    # QueryPerformanceCounter: shared by all processes and counted from boot.
    return [double][System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency
}

function Get-WtUnixTime {
    return [long][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

function Start-WtSleep {
    [CmdletBinding()]
    param([int]$Seconds)
    Start-Sleep -Seconds $Seconds
}

function Open-WtRegistryBase {
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
}

function Get-WtRegistryValue {
    [CmdletBinding()]
    param([string]$SubKey, [string]$Name)
    $base = Open-WtRegistryBase
    try {
        $key = $base.OpenSubKey($SubKey)
        if ($null -eq $key) { return $null }
        try { return $key.GetValue($Name) } finally { $key.Dispose() }
    } finally {
        $base.Dispose()
    }
}

function Test-WtRegistryKey {
    [CmdletBinding()]
    param([string]$SubKey)
    $base = Open-WtRegistryBase
    try {
        $key = $base.OpenSubKey($SubKey)
        if ($null -eq $key) { return $false }
        $key.Dispose()
        return $true
    } finally {
        $base.Dispose()
    }
}

function Get-WtBootId {
    # A volatile key disappears at shutdown, so a new value means the machine rebooted.
    $sub = $script:RegistryPath + '\Boot'
    $value = Get-WtRegistryValue -SubKey $sub -Name 'Id'
    if ($value) { return [string]$value }
    $security = New-Object System.Security.AccessControl.RegistrySecurity
    $security.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)')
    $check = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
    $base = Open-WtRegistryBase
    try {
        $parent = $base.CreateSubKey($script:RegistryPath, $check, [Microsoft.Win32.RegistryOptions]::None, $security)
        try {
            $boot = $parent.CreateSubKey('Boot', $check, [Microsoft.Win32.RegistryOptions]::Volatile, $security)
            try {
                $id = [Guid]::NewGuid().ToString()
                $boot.SetValue('Id', $id)
                return $id
            } finally {
                $boot.Dispose()
            }
        } finally {
            $parent.Dispose()
        }
    } finally {
        $base.Dispose()
    }
}

function Remove-WtRegistryKey {
    $base = Open-WtRegistryBase
    try {
        $base.DeleteSubKeyTree($script:RegistryPath, $false)
    } finally {
        $base.Dispose()
    }
}

function Get-WtMachineId {
    $value = Get-WtRegistryValue -SubKey 'SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid'
    if (-not $value) { throw 'this host has no MachineGuid' }
    return (Get-WtClippedText ([string]$value) 64)
}

function Get-WtHostname {
    return (Get-WtClippedText ([Environment]::MachineName) $script:MaxName)
}

function Get-WtOsInfo {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $current = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = Get-WtRegistryValue -SubKey $current -Name 'UBR'
    $kernel = [string]$os.Version
    if ($null -ne $ubr) { $kernel = "$kernel.$ubr" }
    return @{
        Caption = [string]$os.Caption
        Version = [string]$os.Version
        Kernel  = $kernel
        Arch    = [string]$env:PROCESSOR_ARCHITECTURE
    }
}

function Get-WtServiceList {
    return (Get-CimInstance -ClassName Win32_Service -Property Name, StartMode, State, ExitCode)
}

function Get-WtUserProcessList {
    return (Get-Process -Name explorer, cmd, powershell, pwsh -ErrorAction SilentlyContinue |
            Select-Object -Property ProcessName, SessionId)
}

function Get-WtSystemInfoRebootRequired {
    return [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
}

function New-WtUpdateSession {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Watchtower Agent'
    return $session
}

function Search-WtUpdate {
    # Returns @{ ResultCode; Updates }. The default service selection honours WSUS and policy.
    [CmdletBinding()]
    param($Session)
    $found = $Session.CreateUpdateSearcher().Search($script:SearchCriteria)
    $updates = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $found.Updates.Count; $i++) { $updates.Add($found.Updates.Item($i)) }
    return @{ ResultCode = [int]$found.ResultCode; Updates = $updates.ToArray() }
}

function Get-WtInstallerState {
    [CmdletBinding()]
    param($Session)
    $installer = $Session.CreateUpdateInstaller()
    return @{
        IsBusy                          = [bool]$installer.IsBusy
        RebootRequiredBeforeInstallation = [bool]$installer.RebootRequiredBeforeInstallation
    }
}

function New-WtUpdateCollection {
    [CmdletBinding()]
    param([object[]]$Updates)
    $collection = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($update in $Updates) { $null = $collection.Add($update) }
    # Without the comma the COM collection would be enumerated into the pipeline.
    return , $collection
}

function ConvertFrom-WtOperationResult {
    [CmdletBinding()]
    param($Result, [int]$Count, [switch]$Install)
    $items = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $Count; $i++) {
        $one = $Result.GetUpdateResult($i)
        # Only installation results carry RebootRequired.
        $reboot = $Install -and [bool]$one.RebootRequired
        $items.Add(@{ ResultCode = [int]$one.ResultCode; HResult = [int]$one.HResult; RebootRequired = $reboot })
    }
    return @{ ResultCode = [int]$Result.ResultCode; Items = $items.ToArray() }
}

function Save-WtUpdate {
    # Download.
    [CmdletBinding()]
    param($Session, [object[]]$Updates)
    $downloader = $Session.CreateUpdateDownloader()
    $downloader.Updates = New-WtUpdateCollection -Updates $Updates
    return (ConvertFrom-WtOperationResult -Result $downloader.Download() -Count $Updates.Count)
}

function Install-WtUpdate {
    [CmdletBinding()]
    param($Session, [object[]]$Updates)
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = New-WtUpdateCollection -Updates $Updates
    return (ConvertFrom-WtOperationResult -Result $installer.Install() -Count $Updates.Count -Install)
}

function Get-WtSystemDirectory {
    return [Environment]::SystemDirectory
}

function Invoke-WtShutdown {
    # Returns the exit code of shutdown.exe.
    $exe = [System.IO.Path]::Combine((Get-WtSystemDirectory), 'shutdown.exe')
    $process = Start-Process -FilePath $exe -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
        '/r', '/t', '60', '/d', 'p:2:17', '/c', '"Watchtower is restarting this computer to finish installing updates."')
    return [int]$process.ExitCode
}

# ---------------------------------------------------------------- updates

function Get-WtUpdateCategoryId {
    [CmdletBinding()]
    param($Update)
    $ids = New-Object System.Collections.Generic.List[object]
    foreach ($category in $Update.Categories) { $ids.Add(([string]$category.CategoryID).ToLowerInvariant()) }
    return $ids.ToArray()
}

function Get-WtUpdateClass {
    # Language independent: GUIDs and flags only, never display names.
    [CmdletBinding()]
    param($Update)
    $categories = @(Get-WtUpdateCategoryId $Update)
    $excluded = [bool]$Update.BrowseOnly -or [bool]$Update.InstallationBehavior.CanRequestUserInput
    foreach ($id in $categories) { if ($script:CategoryExcluded -ccontains $id) { $excluded = $true } }
    $severity = [string]$Update.MsrcSeverity
    $security = ($severity -ne '' -and $severity -ne 'Unspecified')
    foreach ($id in $categories) { if ($script:CategorySecurity -ccontains $id) { $security = $true } }
    return @{
        Eligible   = -not $excluded
        Security   = $security
        Definition = ($categories -ccontains $script:CategoryDefinitions)
    }
}

function Get-WtUpdateName {
    [CmdletBinding()]
    param($Update)
    foreach ($kb in $Update.KBArticleIDs) { return ('KB' + [string]$kb) }
    return (Get-WtClippedText ([string]$Update.Title) $script:MaxName)
}

function Get-WtApplicableUpdate {
    # Returns @{ Update; Name; Security; Definition } for everything this agent may install.
    [CmdletBinding()]
    param($Session)
    $search = Search-WtUpdate -Session $Session
    if ($search['ResultCode'] -ne 2) {
        # A partial result must not be read as "no updates".
        throw "the update search was incomplete (result code $($search['ResultCode']))"
    }
    foreach ($update in @($search['Updates'])) {
        $class = Get-WtUpdateClass $update
        if ($class['Eligible']) {
            @{ Update = $update; Name = (Get-WtUpdateName $update); Security = $class['Security']; Definition = $class['Definition'] }
        }
    }
}

function Get-WtPendingUpdate {
    # Definition updates arrive several times a day and would keep every host "with work".
    $session = New-WtUpdateSession
    foreach ($item in @(Get-WtApplicableUpdate -Session $session)) {
        if (-not $item['Definition']) {
            @{
                name      = $item['Name']
                current   = $null
                candidate = (Get-WtClippedText ([string]$item['Update'].Title) $script:MaxName)
                security  = [bool]$item['Security']
            }
        }
    }
}

function Get-WtFailedResult {
    [CmdletBinding()]
    param([object[]]$Selected, [hashtable]$Outcome, [string]$Stage)
    $items = @($Outcome['Items'])
    for ($i = 0; $i -lt $Selected.Count; $i++) {
        if ($items[$i]['ResultCode'] -ne 2) {
            '{0}: {1} result {2} (0x{3:X8})' -f $Selected[$i]['Name'], $Stage, $items[$i]['ResultCode'], $items[$i]['HResult']
        }
    }
}

function Invoke-WtPatch {
    # Returns @{ Error; Output; Count; Installed; FailedUpdates; RebootFirst; RebootUpdates }.
    [CmdletBinding()]
    param([string]$Scope)
    $answer = @{
        Error         = $null
        Output        = ''
        Count         = 0
        Installed     = 0
        FailedUpdates = [object[]]@()
        RebootFirst   = $false
        RebootUpdates = [object[]]@()
        Busy          = $false
    }
    $session = New-WtUpdateSession
    $state = Get-WtInstallerState -Session $session
    if ($state['IsBusy']) {
        $answer['Error'] = 'the Windows Update installer is busy'
        $answer['Busy'] = $true
        return $answer
    }
    if ($state['RebootRequiredBeforeInstallation']) {
        # Installing now can only fail; let the reboot rules decide.
        $answer['RebootFirst'] = $true
        $answer['Output'] = 'a reboot is required before more updates can be installed'
        return $answer
    }
    $selected = @(Get-WtApplicableUpdate -Session $session | Where-Object {
            $Scope -ceq 'all' -or $_['Security'] -or $_['Definition']
        })
    $answer['Count'] = $selected.Count
    if ($selected.Count -eq 0) { return $answer }
    foreach ($item in $selected) {
        if (-not $item['Update'].EulaAccepted) { $item['Update'].AcceptEula() }
    }
    $failed = New-Object System.Collections.Generic.List[object]
    $lines = New-Object System.Collections.Generic.List[string]

    $download = Save-WtUpdate -Session $session -Updates @($selected | ForEach-Object { $_['Update'] })
    foreach ($line in @(Get-WtFailedResult -Selected $selected -Outcome $download -Stage 'download')) { $failed.Add($line) }
    $ready = @($selected | Where-Object { $_['Update'].IsDownloaded })
    $lines.Add("download result $($download['ResultCode']), $($ready.Count) of $($selected.Count) ready")
    # An update that requires exclusive handling (impact 2) cannot be installed with others.
    $batches = New-Object System.Collections.Generic.List[object]
    $together = New-Object System.Collections.Generic.List[object]
    foreach ($item in $ready) {
        if ([int]$item['Update'].InstallationBehavior.Impact -eq 2) { $batches.Add(@($item)) } else { $together.Add($item) }
    }
    if ($together.Count -gt 0) { $batches.Add($together.ToArray()) }
    $needReboot = New-Object System.Collections.Generic.List[object]
    for ($b = 0; $b -lt $batches.Count; $b++) {
        if ((Get-WtInstallerState -Session $session)['RebootRequiredBeforeInstallation']) {
            for (; $b -lt $batches.Count; $b++) {
                foreach ($item in $batches[$b]) { $lines.Add("$($item['Name']): to be installed after a reboot") }
            }
            $answer['RebootFirst'] = $true
            break
        }
        $batch = @($batches[$b])
        try {
            $install = Install-WtUpdate -Session $session -Updates @($batch | ForEach-Object { $_['Update'] })
        } catch {
            # Keep going: updates installed by earlier calls still need their follow-up.
            $text = Get-WtErrorText $_
            if ($null -eq $answer['Error']) { $answer['Error'] = $text }
            foreach ($item in $batch) { $failed.Add("$($item['Name']): install did not run") }
            $lines.Add("install failed: $text")
            continue
        }
        foreach ($line in @(Get-WtFailedResult -Selected $batch -Outcome $install -Stage 'install')) { $failed.Add($line) }
        $lines.Add("install result $($install['ResultCode'])")
        if ($install['ResultCode'] -ne 2 -and $null -eq $answer['Error']) {
            $answer['Error'] = "update installation failed (result code $($install['ResultCode']))"
        }
        $items = @($install['Items'])
        for ($i = 0; $i -lt $batch.Count; $i++) {
            if ($items[$i]['ResultCode'] -ne 2) { continue }
            $answer['Installed']++
            if ($items[$i]['RebootRequired']) {
                $identity = $batch[$i]['Update'].Identity
                $needReboot.Add(('{0}/{1}' -f $identity.UpdateID, $identity.RevisionNumber))
            }
        }
    }
    $answer['RebootUpdates'] = $needReboot.ToArray()
    if ($null -eq $answer['Error'] -and ($ready.Count -lt $selected.Count -or $download['ResultCode'] -ne 2)) {
        $answer['Error'] = "update download failed (result code $($download['ResultCode']))"
    }
    foreach ($item in $selected) { $lines.Add($item['Name']) }
    foreach ($line in $failed) { $lines.Add($line) }
    $answer['FailedUpdates'] = $failed.ToArray()
    $answer['Output'] = $lines -join "`n"
    return $answer
}

# ---------------------------------------------------------------- host inspection

function Get-WtFailedUnit {
    # Automatic services that stopped with an error. 1077 means "not started since boot".
    $names = foreach ($service in @(Get-WtServiceList)) {
        if ($service.StartMode -eq 'Auto' -and $service.State -eq 'Stopped' -and
            @(0, 1077) -notcontains [long]$service.ExitCode -and
            # Per-user service instances get a new random suffix at every logon.
            [string]$service.Name -notmatch '_[0-9a-f]{4,}$') {
            [string]$service.Name
        }
    }
    return (@($names) | Sort-Object)
}

function Get-WtRebootReason {
    # PendingFileRenameOperations is left out: ordinary applications use it all the time.
    if (Get-WtSystemInfoRebootRequired) { 'Windows Update reports a reboot is required' }
    if (Test-WtRegistryKey -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        'the Windows Update reboot flag is set'
    }
    if (Test-WtRegistryKey -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        'component servicing has a pending reboot'
    }
}

function Test-WtUserSessionActive {
    # explorer.exe covers desktops (also locked or disconnected); shells cover Server Core.
    try {
        foreach ($process in @(Get-WtUserProcessList)) {
            if ($null -ne $process -and ($process.ProcessName -eq 'explorer' -or $process.SessionId -ne 0)) { return $true }
        }
        return $false
    } catch {
        Write-WtLog ('cannot list sessions: ' + $_.Exception.Message)
        return $true
    }
}

function Get-WtArchName {
    [CmdletBinding()]
    param([string]$Value)
    switch ($Value) {
        'AMD64' { return 'x86_64' }
        'ARM64' { return 'aarch64' }
        default { return $Value }
    }
}

function Get-WtFact {
    # Returns @{ Facts; Reasons }. Reasons is $null when they could not be determined.
    $os = Get-WtOsInfo
    $reasons = $null
    try {
        $reasons = [object[]]@(Get-WtRebootReason)
    } catch {
        Write-WtLog ('cannot determine reboot state: ' + (Get-WtErrorText $_))
    }
    $facts = [ordered]@{
        os_id         = 'windows'
        os_name       = Get-WtClippedText $os['Caption'] $script:MaxFact
        os_version    = Get-WtClippedText $os['Version'] $script:MaxFact
        kernel        = Get-WtClippedText $os['Kernel'] $script:MaxFact
        arch          = Get-WtClippedText (Get-WtArchName $os['Arch']) $script:MaxFact
        agent_version = $script:AgentVersion
        boot_id       = ''
    }
    try {
        $facts['boot_id'] = Get-WtClippedText (Get-WtBootId) $script:MaxFact
    } catch {
        # Only reachable without elevation: the key is private to SYSTEM and Administrators.
        Write-WtLog ('cannot read the boot id: ' + (Get-WtErrorText $_))
    }
    $facts['reboot_required'] = ($null -ne $reasons -and $reasons.Count -gt 0)
    $facts['hostname'] = Get-WtHostname
    return @{ Facts = $facts; Reasons = $reasons }
}

function Get-WtInventory {
    $updates = [object[]]@(Get-WtPendingUpdate)
    return [ordered]@{
        updates        = $updates
        # Windows does not replace DLLs that are in use, so nothing runs deleted code.
        stale_services = [object[]]@()
        failed_units   = [object[]]@(Get-WtFailedUnit)
        reboot_reasons = [object[]]@(Get-WtRebootReason)
    }
}

# ---------------------------------------------------------------- payload limits

function Get-WtClippedList {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Items)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($item in $Items) {
        if ($list.Count -ge $script:MaxUnits) { break }
        $list.Add((Get-WtClippedText ([string]$item) $script:MaxName))
    }
    return , $list.ToArray()
}

function Get-WtCheckinBody {
    # UTF-8 bytes of a checkin, with the inventory trimmed until it fits the server limits.
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Facts, [AllowNull()]$Inventory)
    if ($null -eq $Inventory) { return , (ConvertTo-WtUtf8 (ConvertTo-WtJson @{ facts = $Facts })) }
    $sorted = @(@($Inventory['updates']) | Sort-Object -Property @{ Expression = { if ($_['security']) { 0 } else { 1 } } }, @{ Expression = { [string]$_['name'] } })
    $updates = New-Object System.Collections.Generic.List[object]
    foreach ($item in $sorted) {
        if ($updates.Count -ge $script:MaxUpdates) { break }
        $current = $null
        if ($null -ne $item['current']) { $current = Get-WtClippedText $item['current'] $script:MaxName }
        $updates.Add([ordered]@{
                name      = Get-WtClippedText $item['name'] $script:MaxName
                current   = $current
                candidate = Get-WtClippedText $item['candidate'] $script:MaxName
                security  = [bool]$item['security']
            })
    }
    $trimmed = [ordered]@{
        updates        = $updates.ToArray()
        stale_services = Get-WtClippedList @($Inventory['stale_services'])
        failed_units   = Get-WtClippedList @($Inventory['failed_units'])
        reboot_reasons = Get-WtClippedList @($Inventory['reboot_reasons'])
    }
    while ($true) {
        $body = ConvertTo-WtUtf8 (ConvertTo-WtJson ([ordered]@{ facts = $Facts; inventory = $trimmed }))
        if ($body.Length -le $script:MaxBody) { return , $body }
        # Security updates sort first, so the tail is the least important part.
        $largest = $null
        $size = -1
        foreach ($key in @($trimmed.Keys)) {
            $length = (ConvertTo-WtJson $trimmed[$key]).Length
            if ($trimmed[$key].Count -gt 0 -and $length -gt $size) { $largest = $key; $size = $length }
        }
        if ($null -eq $largest) { return , $body }
        $keep = [int][math]::Floor($trimmed[$largest].Count * 3 / 4)
        $trimmed[$largest] = [object[]]@($trimmed[$largest] | Select-Object -First $keep)
    }
}

function Get-WtServerJsonSize {
    # Upper bound of Python's json.dumps size, which escapes non-ASCII and adds spaces.
    [CmdletBinding()]
    param($Value)
    $json = ConvertTo-WtJson $Value
    $extra = 5 * [regex]::Matches($json, '[^\x00-\x7f]').Count + [regex]::Matches($json, '[,:]').Count
    return $json.Length + $extra
}

function Get-WtLimitedResult {
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Result)
    $limited = [ordered]@{}
    foreach ($key in @($Result.Keys)) {
        $value = $Result[$key]
        if ($key -ceq 'output') {
            $value = Get-WtTail $value
        } elseif ($value -is [array]) {
            $value = Get-WtClippedList $value
        } elseif ($value -is [string]) {
            $value = Get-WtClippedText $value $script:MaxError
        }
        $limited[$key] = $value
    }
    if ((Get-WtServerJsonSize $limited) -gt $script:MaxResult) {
        foreach ($key in @($limited.Keys)) { if ($limited[$key] -is [array]) { $limited.Remove($key) } }
        $limited['truncated'] = $true
    }
    return $limited
}

function ConvertTo-WtTaskParameter {
    # Validate server supplied parameters against the closed set; throws.
    [CmdletBinding()]
    param([AllowNull()]$TaskType, [AllowNull()]$Parameters)
    if (-not ($TaskType -is [string]) -or $script:TaskTypes -cnotcontains $TaskType) { throw 'unknown task type' }
    if ($null -eq $Parameters) { $Parameters = @{} }
    if (-not ($Parameters -is [System.Collections.IDictionary])) { throw 'parameters must be an object' }
    if ($TaskType -cne 'apply_patches') {
        if (@($Parameters.get_Keys()).Count -gt 0) { throw 'this task type takes no parameters' }
        return @{}
    }
    # Omitted values fall back to the least intrusive choice.
    $parsed = @{ scope = 'security'; restart_services = $false; reboot = 'never' }
    foreach ($key in @($Parameters.get_Keys())) {
        $value = $Parameters[$key]
        if ($key -ceq 'scope' -and $value -is [string] -and @('security', 'all') -ccontains $value) {
            $parsed['scope'] = $value
        } elseif ($key -ceq 'restart_services' -and $value -is [bool]) {
            $parsed['restart_services'] = $value
        } elseif ($key -ceq 'reboot' -and $value -is [string] -and @('never', 'if_required') -ccontains $value) {
            $parsed['reboot'] = $value
        } else {
            throw 'unknown parameter or value'
        }
    }
    return $parsed
}

# ---------------------------------------------------------------- agent

function New-WtAgent {
    [CmdletBinding()]
    param([hashtable]$Paths, [hashtable]$Config)
    return @{ Paths = $Paths; Config = $Config; State = (Get-WtFreshState); FreshInventory = $null; Grant = $null }
}

function Get-WtAgentFact {
    # Get-WtFact plus what comes from the config.
    [CmdletBinding()]
    param([hashtable]$Agent)
    $fact = Get-WtFact
    if (@($Agent['Config']['operator_keys']).Count -gt 0) { $fact['Facts']['grant_group'] = $Agent['Config']['grant_group'] }
    return $fact
}

function Approve-WtGrant {
    # Check everything about a grant but what it permits; throws.
    [CmdletBinding()]
    param([hashtable]$Agent, [AllowNull()]$Document)
    $state = $Agent['State']
    try {
        $grant = Open-WtGrant -Document $Document -Keys $Agent['Config']['operator_keys']
        $group = $Agent['Config']['grant_group']
        if ($grant['groups'] -cnotcontains $group) { throw "it is not for group $group" }
        if ($grant['issued_at'] -gt (Get-WtUnixTime) + $script:GrantClockSkew) { throw 'it is dated in the future' }
        if ($grant['issued_at'] -lt $state['grant_issued_at']) { throw 'a newer grant has already been seen' }
    } catch {
        throw "no valid operator grant: $(Get-WtErrorText $_)"
    }
    # Remembered even when expired: a newer revocation must still retire older grants.
    if ($grant['issued_at'] -gt $state['grant_issued_at']) {
        $state['grant_issued_at'] = $grant['issued_at']
        Save-WtAgentState $Agent
    }
    return $grant
}

function Get-WtDenial {
    # Why the operator does not permit the action now; $null also when no key is pinned.
    [CmdletBinding()]
    param([hashtable]$Agent, [string]$Action, [AllowNull()][string]$Scope)
    if (@($Agent['Config']['operator_keys']).Count -eq 0) { return $null }
    $reason = Get-WtGrantDenial -Grant $Agent['Grant'] -Action $Action -Now (Get-WtUnixTime) -Scope $Scope
    if ($reason) { return "no valid operator grant: $reason" }
    return $null
}

function Join-WtUpdateList {
    # Union of two identifier lists, keeping the newest entries.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Known, [AllowNull()][AllowEmptyCollection()][object[]]$Added)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($id in @($Known) + @($Added)) {
        if ($null -ne $id -and -not ($list -ccontains $id)) { $list.Add([string]$id) }
    }
    return @($list.ToArray() | Select-Object -Last $script:MaxRebootUpdates)
}

function Save-WtAgentState {
    [CmdletBinding()]
    param([hashtable]$Agent)
    Save-WtState -Paths $Agent['Paths'] -State $Agent['State']
}

function Get-WtCredential {
    [CmdletBinding()]
    param([hashtable]$Agent)
    $value = (Read-WtText $Agent['Paths']['Credential']).Trim()
    if (-not $value) { throw 'not enrolled' }
    return $value
}

function Invoke-WtEnroll {
    [CmdletBinding()]
    param([hashtable]$Agent, [AllowNull()][AllowEmptyString()][string]$Token)
    if (-not $Token) { throw 'no enrollment token given' }
    # Enrolling again must not make older grants acceptable. Read before the token is spent.
    $seen = (Read-WtState -Paths $Agent['Paths'])['grant_issued_at']
    $body = ConvertTo-WtUtf8 (ConvertTo-WtJson ([ordered]@{
                token      = $Token
                machine_id = Get-WtMachineId
                hostname   = Get-WtHostname
                facts      = (Get-WtAgentFact $Agent)['Facts']
            }))
    $reply = Invoke-WtApi -Config $Agent['Config'] -Path '/v1/agent/enroll' -Body $body
    if ($reply['Status'] -ne 201) { throw "enrollment refused (HTTP $($reply['Status']))" }
    $data = $reply['Data']
    $credential = $null
    if ($data -is [System.Collections.IDictionary]) { $credential = $data['credential'] }
    if (-not ($credential -is [string]) -or $credential -cnotmatch '^[A-Za-z0-9._~+/=-]{1,256}\z') {
        throw 'enrollment response has no usable credential'
    }
    Write-WtFileAtomic -Path $Agent['Paths']['Credential'] -Text ($credential + "`n")
    $Agent['State'] = Get-WtFreshState
    $Agent['State']['grant_issued_at'] = $seen
    $Agent['State']['host_id'] = $data['host_id']
    Save-WtAgentState $Agent
}

function Invoke-WtRun {
    # One tick of the scheduled task.
    [CmdletBinding()]
    param([hashtable]$Agent)
    $Agent['State'] = Read-WtState -Paths $Agent['Paths']
    $hostKey = Get-WtCredential $Agent
    if ($null -ne $Agent['State']['running'] -and -not (Resume-WtTask $Agent)) { return }
    if ($null -ne $Agent['State']['pending'] -and -not (Send-WtPendingResult -Agent $Agent -HostKey $hostKey)) { return }
    $task = Invoke-WtCheckin -Agent $Agent -HostKey $hostKey
    if ($null -ne $task) { Invoke-WtTask -Agent $Agent -Task $task -HostKey $hostKey }
}

function Resume-WtTask {
    # Settle a task left over from an earlier process. $false means: do nothing yet.
    [CmdletBinding()]
    param([hashtable]$Agent)
    $running = $Agent['State']['running']
    if ($running['phase'] -ceq 'executing') {
        Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText 'interrupted' -Result $running['result']
        return $true
    }
    $bootId = [string](Get-WtBootId)
    if ($bootId -and $bootId -cne $running['boot_id']) {
        Test-WtAfterBoot -Agent $Agent -Running $running
        return $true
    }
    if ((Get-WtMonotonic) - [double]$running['since'] -lt $script:RebootWait) { return $false }
    Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText 'reboot did not happen' -Result $running['result']
    return $true
}

function Wait-WtServiceSettle {
    # Delayed-start services come up late: wait until two samples agree.
    $deadline = (Get-WtMonotonic) + $script:BootSettle
    $previous = $null
    while ($true) {
        $current = [object[]]@(Get-WtFailedUnit)
        $text = $current -join "`n"
        if (($text -ceq $previous -and (Get-WtMonotonic) -ge $script:BootSettleMinUptime) -or (Get-WtMonotonic) -ge $deadline) {
            return $current
        }
        $previous = $text
        Start-WtSleep -Seconds $script:BootSettleInterval
    }
}

function Test-WtAfterBoot {
    [CmdletBinding()]
    param([hashtable]$Agent, [System.Collections.IDictionary]$Running)
    $result = $Running['result']
    $result['rebooted'] = $true
    $state = $Agent['State']
    $state['rebooted_updates'] = [object[]]@(Join-WtUpdateList -Known $state['rebooted_updates'] -Added $state['pending_reboot_updates'])
    $state['pending_reboot_updates'] = [object[]]@()
    Save-WtAgentState $Agent
    try {
        $failed = @(Wait-WtServiceSettle)
        $reasons = [object[]]@(Get-WtRebootReason)
        # Whatever is still there was not cured by rebooting; do not loop on it.
        $Agent['State']['unresolved_reboot_reasons'] = $reasons
        Save-WtAgentState $Agent
        $new = [object[]]@($failed | Where-Object { $Running['failed_before'] -cnotcontains $_ })
    } catch {
        Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText ('post-reboot verification failed: ' + (Get-WtErrorText $_)) -Result $result
        return
    }
    $result['new_failed_units'] = $new
    $result['reboot_required'] = ($reasons.Count -gt 0)
    $result['reboot_reasons'] = $reasons
    if ($new.Count -gt 0) {
        Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText 'units failed after reboot' -Result $result
    } else {
        Complete-WtTask -Agent $Agent -Status 'succeeded' -ErrorText $null -Result $result
    }
}

function Complete-WtTask {
    # Persist the outcome; it is sent afterwards, possibly by a later run.
    [CmdletBinding()]
    param([hashtable]$Agent, [string]$Status, [AllowNull()][AllowEmptyString()][string]$ErrorText, [System.Collections.IDictionary]$Result, [AllowNull()]$TaskId = $null)
    $state = $Agent['State']
    if ($null -eq $TaskId) { $TaskId = $state['running']['id'] }
    # A partly failed installation stays a failure, whatever happened afterwards.
    $running = $state['running']
    if ($null -ne $running -and $running.Contains('patch_error')) {
        $Status = 'failed'
        if ($ErrorText) { $ErrorText = $running['patch_error'] + '; ' + $ErrorText } else { $ErrorText = $running['patch_error'] }
    }
    $message = $null
    if ($ErrorText) { $message = Get-WtClippedText (Get-WtRedactedText $ErrorText) $script:MaxError }
    $state['running'] = $null
    $state['pending'] = [ordered]@{ id = $TaskId; status = $Status; error = $message; result = (Get-WtLimitedResult $Result) }
    $finished = @(@($state['finished']) + @($TaskId))
    $state['finished'] = [object[]]@($finished | Select-Object -Last $script:MaxFinished)
    $state['inventory_due'] = $true
    Save-WtAgentState $Agent
}

function Send-WtPendingResult {
    # Send the stored result. $false keeps it for the next run.
    [CmdletBinding()]
    param([hashtable]$Agent, [string]$HostKey)
    $pending = $Agent['State']['pending']
    $path = '/v1/agent/tasks/{0}/result' -f $pending['id']
    $payload = [ordered]@{ status = $pending['status']; result = $pending['result'] }
    if ($pending['error']) { $payload['error'] = $pending['error'] }
    $status = (Invoke-WtApi -Config $Agent['Config'] -Path $path -Body (ConvertTo-WtUtf8 (ConvertTo-WtJson $payload)) -HostKey $HostKey)['Status']
    if (@(400, 413, 422) -contains $status) {
        Write-WtLog "result rejected (HTTP $status), sending a minimal one"
        $minimal = [ordered]@{ status = $pending['status']; result = @{ truncated = $true } }
        if ($pending['error']) { $minimal['error'] = Get-WtClippedText $pending['error'] 200 }
        $status = (Invoke-WtApi -Config $Agent['Config'] -Path $path -Body (ConvertTo-WtUtf8 (ConvertTo-WtJson $minimal)) -HostKey $HostKey)['Status']
    }
    if (@(200, 400, 404, 409, 413, 422) -notcontains $status) {
        if ($status -ne 0) { Write-WtLog "cannot send result: HTTP $status" }
        return $false
    }
    if ($status -ne 200) { Write-WtLog "tower did not accept the result (HTTP $status), dropping it" }
    $Agent['State']['pending'] = $null
    Save-WtAgentState $Agent
    return $true
}

function Remove-WtClearedReason {
    [CmdletBinding()]
    param([hashtable]$Agent, [AllowNull()][AllowEmptyCollection()][object[]]$Current)
    $known = @($Agent['State']['unresolved_reboot_reasons'])
    $remaining = [object[]]@($known | Where-Object { $Current -ccontains $_ })
    # Nothing asks for a restart any more, so no update is waiting for one.
    $restarted = @($Current).Count -eq 0 -and @($Agent['State']['pending_reboot_updates']).Count -gt 0
    if ($restarted) { $Agent['State']['pending_reboot_updates'] = [object[]]@() }
    if ($restarted -or $remaining.Count -ne $known.Count) {
        $Agent['State']['unresolved_reboot_reasons'] = $remaining
        Save-WtAgentState $Agent
    }
}

function Test-WtInventoryWanted {
    [CmdletBinding()]
    param([hashtable]$Agent)
    $state = $Agent['State']
    $now = Get-WtUnixTime
    $tried = $state['inventory_tried_at']
    $done = $state['inventory_at']
    if ($state['inventory_due']) { return $true }
    if ($null -ne $done -and $now - $done -ge 0 -and $now - $done -lt $Agent['Config']['inventory_interval_seconds']) { return $false }
    # Back off after a failed collection instead of searching on every tick.
    if ($null -ne $tried -and ($null -eq $done -or $tried -ne $done) -and
        $now - $tried -ge 0 -and $now - $tried -lt $script:InventoryRetrySeconds) { return $false }
    return $true
}

function Get-WtCollectedInventory {
    [CmdletBinding()]
    param([hashtable]$Agent)
    $Agent['State']['inventory_tried_at'] = Get-WtUnixTime
    $Agent['State']['inventory_due'] = $false
    Save-WtAgentState $Agent
    $inventory = $Agent['FreshInventory']
    $Agent['FreshInventory'] = $null
    if ($null -ne $inventory) { return $inventory }
    try {
        return (Get-WtInventory)
    } catch {
        # The heartbeat must go out regardless.
        Write-WtLog ('inventory unavailable: ' + (Get-WtErrorText $_))
        return $null
    }
}

function Invoke-WtCheckin {
    # Heartbeat (with inventory when wanted). Returns the raw task, if any.
    [CmdletBinding()]
    param([hashtable]$Agent, [string]$HostKey)
    $inventory = $null
    if (Test-WtInventoryWanted $Agent) { $inventory = Get-WtCollectedInventory $Agent }
    $fact = Get-WtAgentFact $Agent
    if ($null -ne $fact['Reasons']) { Remove-WtClearedReason -Agent $Agent -Current $fact['Reasons'] }
    $config = $Agent['Config']
    $reply = Invoke-WtApi -Config $config -Path '/v1/agent/checkin' -Body (Get-WtCheckinBody -Facts $fact['Facts'] -Inventory $inventory) -HostKey $HostKey
    if ($null -ne $inventory -and @(400, 413, 422) -contains $reply['Status']) {
        Write-WtLog "inventory rejected (HTTP $($reply['Status'])), sending heartbeat only"
        $inventory = $null
        $reply = Invoke-WtApi -Config $config -Path '/v1/agent/checkin' -Body (Get-WtCheckinBody -Facts $fact['Facts'] -Inventory $null) -HostKey $HostKey
    }
    $data = $reply['Data']
    if ($reply['Status'] -ne 200 -or -not ($data -is [System.Collections.IDictionary])) {
        if ($reply['Status'] -ne 0) { Write-WtLog "checkin failed (HTTP $($reply['Status']))" }
        return $null
    }
    $state = $Agent['State']
    if ($null -ne $inventory) {
        $state['inventory_at'] = $state['inventory_tried_at']
    } elseif ($data['inventory_requested'] -is [bool] -and $data['inventory_requested'] -and
        # Unequal means the last attempt failed; leave that to the back-off.
        $state['inventory_tried_at'] -eq $state['inventory_at']) {
        $state['inventory_due'] = $true
    }
    $task = $data['task']
    if ($state['lost']) {
        # The tower may be resending a task that already ran before the state was lost.
        $state['lost'] = $false
        if ($task -is [System.Collections.IDictionary] -and (Test-WtTaskId $task['id'])) {
            Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText 'agent state was lost; task not executed' -Result @{} -TaskId $task['id']
            $null = Send-WtPendingResult -Agent $Agent -HostKey $HostKey
            return $null
        }
    }
    Save-WtAgentState $Agent
    if ($task -is [System.Collections.IDictionary]) { return $task }
    return $null
}

function Invoke-WtTask {
    [CmdletBinding()]
    param([hashtable]$Agent, [System.Collections.IDictionary]$Task, [string]$HostKey)
    $received = Get-WtMonotonic
    $taskId = $Task['id']
    if (-not (Test-WtTaskId $taskId)) {
        Write-WtLog 'ignoring a task with an invalid id'
        return
    }
    if (@($Agent['State']['finished']) -ccontains $taskId) {
        Complete-WtTask -Agent $Agent -Status 'failed' -ErrorText 'task was already handled' -Result @{} -TaskId $taskId
        $null = Send-WtPendingResult -Agent $Agent -HostKey $HostKey
        return
    }
    $within = $Task['reboot_within_seconds']
    if (-not (Test-WtNumber $within)) { $within = 0 }
    $taskType = $Task['task_type']
    $result = [ordered]@{}
    $Agent['State']['running'] = [ordered]@{
        id            = $taskId
        task_type     = Get-WtClippedText ([string]$taskType) 64
        phase         = 'executing'
        boot_id       = [string](Get-WtBootId)
        since         = $received
        failed_before = [object[]]@()
        result        = $result
    }
    Save-WtAgentState $Agent
    $problem = $null
    try {
        $parameters = ConvertTo-WtTaskParameter -TaskType $taskType -Parameters $Task['parameters']
        $problem = Invoke-WtExecute -Agent $Agent -TaskType $taskType -Parameters $parameters -Result $result -Deadline ($received + [double]$within) -Document $Task['grant']
    } catch {
        $problem = Get-WtErrorText $_
    }
    if ($Agent['State']['running']['phase'] -ceq 'rebooting' -and -not $problem) { return }
    $status = 'succeeded'
    if ($problem) { $status = 'failed' }
    Complete-WtTask -Agent $Agent -Status $status -ErrorText $problem -Result $result
    if (Send-WtPendingResult -Agent $Agent -HostKey $HostKey) {
        # Refresh the tower's view; a task in this response is resent on the next tick.
        $null = Invoke-WtCheckin -Agent $Agent -HostKey $HostKey
    }
}

function Test-WtInstallerIdle {
    # $false also when it cannot be told: a reboot must not interrupt someone else's installation.
    try {
        return -not (Get-WtInstallerState -Session (New-WtUpdateSession))['IsBusy']
    } catch {
        return $false
    }
}

function Invoke-WtExecute {
    # Run one task, filling in Result. Returns an error message or $null.
    [CmdletBinding()]
    param([hashtable]$Agent, [string]$TaskType, [hashtable]$Parameters, [System.Collections.IDictionary]$Result, [double]$Deadline, [AllowNull()]$Document = $null)
    $allowed = @($Agent['Config']['allow_actions'])
    if ($TaskType -ceq 'refresh_inventory') {
        $Agent['FreshInventory'] = Get-WtInventory
        $Result['pending_updates'] = @($Agent['FreshInventory']['updates']).Count
        return $null
    }
    if (@($Agent['Config']['operator_keys']).Count -gt 0) { $Agent['Grant'] = Approve-WtGrant -Agent $Agent -Document $Document }
    if ($TaskType -cne 'reboot' -and $allowed -cnotcontains $TaskType) { return "$TaskType is not allowed by local config" }
    $running = $Agent['State']['running']
    $running['failed_before'] = [object[]]@(Get-WtFailedUnit)
    Save-WtAgentState $Agent
    if ($TaskType -ceq 'reboot') {
        return (Restart-WtHost -Agent $Agent -Result $Result -Deadline $Deadline -Reasons @('requested by task'))
    }
    $rebootFirst = $false
    if ($TaskType -ceq 'apply_patches') {
        # Updates an earlier run installed but could not reboot for.
        $waiting = @($Agent['State']['pending_reboot_updates']).Count -gt 0
        $denied = Get-WtDenial -Agent $Agent -Action 'apply_patches' -Scope $Parameters['scope']
        if ($denied) { return $denied }
        try {
            $patch = Invoke-WtPatch -Scope $Parameters['scope']
        } catch {
            if (-not $waiting) { throw }
            $patch = @{
                Error = Get-WtErrorText $_; Output = ''; Count = 0; Installed = 0; Busy = $false
                FailedUpdates = [object[]]@(); RebootFirst = $false; RebootUpdates = [object[]]@()
            }
        }
        $Result['output'] = Get-WtTail $patch['Output']
        $Result['packages'] = $patch['Count']
        if (@($patch['FailedUpdates']).Count -gt 0) { $Result['failed_updates'] = [object[]]@($patch['FailedUpdates']) }
        if ($patch['Error']) {
            # An update that fails every time must not keep the others from taking effect.
            $followUp = $patch['Installed'] -gt 0 -or ($waiting -and -not $patch['Busy'] -and (Test-WtInstallerIdle))
            if (-not $followUp) { return $patch['Error'] }
            # Installed updates still need the service check and perhaps a reboot.
            $running['patch_error'] = Get-WtClippedText (Get-WtRedactedText $patch['Error']) 1000
        }
        $Agent['State']['pending_reboot_updates'] = [object[]]@(Join-WtUpdateList -Known $Agent['State']['pending_reboot_updates'] -Added $patch['RebootUpdates'])
        Save-WtAgentState $Agent
        $rebootFirst = $patch['RebootFirst']
    }
    $restart = $TaskType -ceq 'restart_services'
    if ($TaskType -ceq 'apply_patches' -and $Parameters['restart_services']) {
        if ($allowed -ccontains 'restart_services') {
            $restart = $true
        } else {
            $Result['restart_skipped'] = 'restart_services is not allowed by local config'
        }
    }
    if ($restart) {
        $denied = Get-WtDenial -Agent $Agent -Action 'restart_services'
        if ($denied -and $TaskType -ceq 'restart_services') { return $denied }
        if ($denied) {
            $Result['restart_skipped'] = $denied
            $restart = $false
        }
    }
    if ($restart) {
        # Nothing on Windows keeps running replaced code, so there is nothing to restart.
        $Result['restarted_units'] = [object[]]@()
        $Result['restart_failed_units'] = [object[]]@()
    }
    $new = [object[]]@(@(Get-WtFailedUnit) | Where-Object { $running['failed_before'] -cnotcontains $_ })
    $Result['new_failed_units'] = $new
    $reasons = [object[]]@(Get-WtRebootReason)
    if ($rebootFirst -and $reasons.Count -eq 0) { $reasons = [object[]]@('the update installer requires a reboot') }
    Remove-WtClearedReason -Agent $Agent -Current $reasons
    $Result['reboot_required'] = ($reasons.Count -gt 0)
    $Result['reboot_reasons'] = $reasons
    if ($new.Count -gt 0) { return ('units failed: ' + (@($new | Select-Object -First 20) -join ', ')) }
    if ($TaskType -cne 'apply_patches' -or $reasons.Count -eq 0) { return $null }
    if ($Parameters['reboot'] -cne 'if_required') {
        $Result['reboot_skipped'] = 'the task does not permit a reboot'
        return $null
    }
    # Which updates wait for the restart says more than the reason texts, which never change.
    $waiting = @($Agent['State']['pending_reboot_updates'])
    if ($waiting.Count -gt 0) {
        $known = @($Agent['State']['rebooted_updates'])
        $new = $waiting
    } else {
        $known = @($Agent['State']['unresolved_reboot_reasons'])
        $new = $reasons
    }
    if (@($new | Where-Object { $known -cnotcontains $_ }).Count -eq 0) {
        $Result['reboot_skipped'] = 'a previous reboot did not clear: ' + ($reasons -join '; ')
        return $null
    }
    $problem = Restart-WtHost -Agent $Agent -Result $Result -Deadline $Deadline -Reasons $reasons
    # Patching succeeded; a reboot we were not allowed to do is only reported.
    if ($Result.Contains('reboot_skipped')) { return $null }
    return $problem
}

function Restart-WtHost {
    # Returns an error or skip message, $null when the reboot was started.
    [CmdletBinding()]
    param([hashtable]$Agent, [System.Collections.IDictionary]$Result, [double]$Deadline, [object[]]$Reasons)
    $skipped = $null
    if (@($Agent['Config']['allow_actions']) -cnotcontains 'reboot') {
        $skipped = 'reboot is not allowed by local config'
    } elseif ((Get-WtMonotonic) -ge $Deadline) {
        $skipped = 'the reboot window has closed'
    } else {
        $skipped = Get-WtDenial -Agent $Agent -Action 'reboot'
        if (-not $skipped -and -not $Agent['Config']['reboot_with_active_user'] -and (Test-WtUserSessionActive)) {
            $skipped = 'a user session is active'
        }
    }
    if ($skipped) {
        $Result['reboot_skipped'] = $skipped
        return $skipped
    }
    $running = $Agent['State']['running']
    $Result['reboot_reasons'] = [object[]]@($Reasons)
    $running['phase'] = 'rebooting'
    $running['since'] = Get-WtMonotonic
    $running['result'] = Get-WtLimitedResult $Result
    Save-WtAgentState $Agent
    $failure = $null
    try {
        $code = Invoke-WtShutdown
        # 1190: a shutdown is already scheduled.
        if (@(0, 1190) -notcontains $code) { $failure = "reboot command failed (exit $code)" }
    } catch {
        $failure = 'reboot command failed: ' + (Get-WtErrorText $_)
    }
    if ($failure) {
        $running['phase'] = 'executing'
        $running['result'] = $Result
    }
    return $failure
}

# ---------------------------------------------------------------- protected directories

function Get-WtPathInfo {
    # $null when the path does not exist; a link is reported, not followed.
    [CmdletBinding()]
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return @{
        IsDirectory    = [bool]$item.PSIsContainer
        IsReparsePoint = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    }
}

function Get-WtAclInfo {
    [CmdletBinding()]
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $type = [System.Security.Principal.SecurityIdentifier]
    $rules = foreach ($rule in $acl.GetAccessRules($true, $true, $type)) {
        @{
            Sid    = [string]$rule.IdentityReference.Value
            Rights = [int]$rule.FileSystemRights
            Allow  = ([string]$rule.AccessControlType -eq 'Allow')
        }
    }
    return @{
        Owner     = [string]$acl.GetOwner($type).Value
        Protected = [bool]$acl.AreAccessRulesProtected
        Rules     = [object[]]@($rules)
    }
}

function Get-WtPrivateSecurity {
    # SYSTEM and Administrators only, inheritance cut, owned by Administrators.
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    return $security
}

function New-WtPrivateDirectory {
    # The ACL is applied by the call that creates the directory, leaving no open window.
    [CmdletBinding()]
    param([string]$Path)
    $security = Get-WtPrivateSecurity
    $extensions = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($PSVersionTable.PSEdition -eq 'Core' -and $null -ne $extensions) {
        $extensions::Create((New-Object System.IO.DirectoryInfo($Path)), $security)
    } else {
        $null = [System.IO.Directory]::CreateDirectory($Path, $security)
    }
}

function Set-WtPrivateAcl {
    [CmdletBinding()]
    param([string]$Path)
    Set-Acl -LiteralPath $Path -AclObject (Get-WtPrivateSecurity)
}

function Set-WtAdminOwner {
    # Changes the owner only; the inherited access rules stay as they are.
    [CmdletBinding()]
    param([string]$Path)
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:SidAdmins)))
    $extensions = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($PSVersionTable.PSEdition -eq 'Core' -and $null -ne $extensions) {
        $extensions::SetAccessControl((New-Object System.IO.DirectoryInfo($Path)), $security)
    } else {
        [System.IO.Directory]::SetAccessControl($Path, $security)
    }
}

function Move-WtDirectory {
    # Fails when the destination exists, which is what makes the takeover race free.
    [CmdletBinding()]
    param([string]$Source, [string]$Destination)
    [System.IO.Directory]::Move($Source, $Destination)
}

function Test-WtPrivateAcl {
    [CmdletBinding()]
    param([hashtable]$Acl)
    $trusted = @($script:SidSystem, $script:SidAdmins)
    if ($trusted -cnotcontains $Acl['Owner'] -or -not $Acl['Protected']) { return $false }
    foreach ($rule in @($Acl['Rules'])) {
        if ($rule['Allow'] -and $trusted -cnotcontains $rule['Sid']) { return $false }
    }
    return $true
}

function Test-WtUntamperableAcl {
    # Others may read, never write. Used for the program directory.
    [CmdletBinding()]
    param([hashtable]$Acl)
    $trusted = @($script:SidSystem, $script:SidAdmins, $script:SidInstaller)
    if ($trusted -cnotcontains $Acl['Owner']) { return $false }
    foreach ($rule in @($Acl['Rules'])) {
        if ($rule['Allow'] -and ($rule['Rights'] -band $script:WriteMask) -ne 0 -and
            $trusted -cnotcontains $rule['Sid'] -and $rule['Sid'] -cne $script:SidCreatorOwner) { return $false }
    }
    return $true
}

function Assert-WtPrivateDirectory {
    [CmdletBinding()]
    param([string]$Path)
    $info = Get-WtPathInfo -Path $Path
    if ($null -eq $info -or -not $info['IsDirectory'] -or $info['IsReparsePoint']) { throw "$Path is not a plain directory" }
    if (-not (Test-WtPrivateAcl (Get-WtAclInfo -Path $Path))) { throw "$Path is not restricted to SYSTEM and Administrators" }
}

function Initialize-WtDataDirectory {
    # Returns a note when something untrusted had to be moved aside.
    [CmdletBinding()]
    param([string]$Path)
    $info = Get-WtPathInfo -Path $Path
    if ($null -ne $info) {
        if ($info['IsReparsePoint']) { throw "$Path is a link or junction; remove it and try again" }
        if (-not $info['IsDirectory']) { throw "$Path exists and is not a directory" }
        if (Test-WtPrivateAcl (Get-WtAclInfo -Path $Path)) {
            Set-WtPrivateAcl -Path $Path
            return
        }
        # An ordinary user may have created it. Resetting the ACL would keep planted files and
        # open handles, so nothing in it is reused.
        $aside = $Path + '.untrusted-' + [Guid]::NewGuid().ToString('N')
        Move-WtDirectory -Source $Path -Destination $aside
        "an untrusted directory was moved to $aside; inspect and delete it"
    }
    $staging = $Path + '.new-' + [Guid]::NewGuid().ToString('N')
    New-WtPrivateDirectory -Path $staging
    Move-WtDirectory -Source $staging -Destination $Path
    Assert-WtPrivateDirectory -Path $Path
}

function Assert-WtProgramDirectory {
    [CmdletBinding()]
    param([string]$Path)
    $info = Get-WtPathInfo -Path $Path
    if ($null -eq $info -or -not $info['IsDirectory'] -or $info['IsReparsePoint']) { throw "$Path is not a plain directory" }
    if (-not (Test-WtUntamperableAcl (Get-WtAclInfo -Path $Path))) { throw "$Path is writable by unprivileged users" }
}

# ---------------------------------------------------------------- installation

function Test-WtElevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-WtWow64 {
    return ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
}

function Get-WtTaskCommand {
    # Absolute paths only: the task runs as SYSTEM.
    [CmdletBinding()]
    param([hashtable]$Paths)
    $exe = [System.IO.Path]::Combine((Get-WtSystemDirectory), 'WindowsPowerShell\v1.0\powershell.exe')
    $script = Join-Path $Paths['ProgramDir'] 'WatchtowerAgent.ps1'
    return @{
        Execute   = $exe
        Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" run' -f $script
        Directory = $Paths['ProgramDir']
    }
}

function Register-WtTask {
    [CmdletBinding()]
    param([hashtable]$Command)
    $action = New-ScheduledTaskAction -Execute $Command['Execute'] -Argument $Command['Arguments'] -WorkingDirectory $Command['Directory']
    $boot = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT1M'
    $every = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $null = Register-ScheduledTask -TaskName $script:TaskName -TaskPath '\' -Action $action -Trigger @($boot, $every) -Principal $principal -Settings $settings -Force
}

function Get-WtTask {
    return (Get-ScheduledTask -TaskName $script:TaskName -TaskPath '\' -ErrorAction SilentlyContinue)
}

function Unregister-WtTask {
    # Returns $true when a task was removed.
    if ($null -eq (Get-WtTask)) { return $false }
    Stop-ScheduledTask -TaskName $script:TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $script:TaskName -TaskPath '\' -Confirm:$false
    return $true
}

function Install-WtAgent {
    # Idempotent. Emits one line per action.
    [CmdletBinding()]
    param(
        [hashtable]$Paths,
        [string]$SourceDir,
        [AllowNull()][string]$ServerUrl,
        [AllowNull()]$AllowReboot = $null,
        [AllowNull()]$RebootWithActiveUser = $null,
        [AllowNull()][string]$OperatorKeyFile,
        [AllowNull()][string]$GrantGroup,
        [switch]$Reenroll,
        [scriptblock]$ReadToken
    )
    if (-not (Test-WtElevated)) { throw 'run this from an elevated PowerShell' }
    if (Test-WtWow64) { throw 'use the 64-bit PowerShell' }
    if ($ServerUrl) { Test-WtServerUrl $ServerUrl }

    Initialize-WtDataDirectory -Path $Paths['DataDir']
    "data directory ready: $($Paths['DataDir'])"

    # Only Administrators can create entries in Program Files.
    if ($null -eq (Get-WtPathInfo -Path $Paths['ProgramDir'])) {
        $null = New-Item -ItemType Directory -Path $Paths['ProgramDir']
        # Depending on policy the owner is the installing user, which the check below rejects.
        Set-WtAdminOwner -Path $Paths['ProgramDir']
    }
    Assert-WtProgramDirectory -Path $Paths['ProgramDir']

    Set-WtConfig -Paths $Paths -ServerUrl $ServerUrl -AllowReboot $AllowReboot -RebootWithActiveUser $RebootWithActiveUser `
        -OperatorKeyFile $OperatorKeyFile -GrantGroup $GrantGroup
    "config written: $($Paths['Config'])"

    foreach ($name in $script:AgentFiles) {
        $source = Join-Path $SourceDir $name
        $target = Join-Path $Paths['ProgramDir'] $name
        if ([System.IO.Path]::GetFullPath($source) -ne [System.IO.Path]::GetFullPath($target)) {
            Copy-Item -LiteralPath $source -Destination $target -Force
        }
        "installed: $target"
    }

    if ($Reenroll -or -not [System.IO.File]::Exists($Paths['Credential'])) {
        $lock = Enter-WtLock -Paths $Paths
        try {
            $agent = New-WtAgent -Paths $Paths -Config (Read-WtConfig -Paths $Paths)
            Invoke-WtEnroll -Agent $agent -Token (& $ReadToken)
        } finally {
            $lock.Dispose()
        }
        'enrolled'
    } else {
        'already enrolled (use -Reenroll to replace the credential)'
    }

    Register-WtTask -Command (Get-WtTaskCommand -Paths $Paths)
    "scheduled task registered: $($script:TaskName) (SYSTEM, at startup and every 5 minutes)"
}

function Uninstall-WtAgent {
    # Removes only what install.ps1 and the agent create. Emits one line per action.
    [CmdletBinding()]
    param([hashtable]$Paths)
    if (-not (Test-WtElevated)) { throw 'run this from an elevated PowerShell' }
    if (Test-WtWow64) { throw 'use the 64-bit PowerShell' }
    # Holding the lock keeps the task from being stopped in the middle of an installation.
    $lock = $null
    $data = Get-WtPathInfo -Path $Paths['DataDir']
    if ($null -ne $data -and $data['IsDirectory'] -and -not $data['IsReparsePoint'] -and
        (Test-WtPrivateAcl (Get-WtAclInfo -Path $Paths['DataDir']))) {
        try {
            $lock = Enter-WtLock -Paths $Paths
        } catch {
            throw 'the agent is running; nothing was changed, try again later'
        }
    }
    try {
        if (Unregister-WtTask) { "removed scheduled task: $($script:TaskName)" }
    } finally {
        if ($null -ne $lock) { $lock.Dispose() }
    }
    $owned = @{
        ProgramDir = $script:AgentFiles
        DataDir    = @('config.json', 'credential', 'state.json', 'state.json.corrupt', 'lock', 'agent.log', 'agent.log.1')
    }
    foreach ($key in @('ProgramDir', 'DataDir')) {
        $directory = $Paths[$key]
        $info = Get-WtPathInfo -Path $directory
        if ($null -eq $info) { continue }
        if ($info['IsReparsePoint'] -or -not $info['IsDirectory']) {
            "left alone (not a plain directory): $directory"
            continue
        }
        if ($key -ceq 'DataDir' -and -not (Test-WtPrivateAcl (Get-WtAclInfo -Path $directory))) {
            "left alone (not created by this installer): $directory"
            continue
        }
        $names = @($owned[$key])
        if ($key -ceq 'DataDir') {
            $names += @(Get-ChildItem -LiteralPath $directory -Filter '.tmp-*' -File -Force | ForEach-Object { $_.Name })
        }
        foreach ($name in $names) {
            $file = Join-Path $directory $name
            if ([System.IO.File]::Exists($file)) {
                Remove-Item -LiteralPath $file -Force
                "removed: $file"
            }
        }
        if (@(Get-ChildItem -LiteralPath $directory -Force).Count -eq 0) {
            [System.IO.Directory]::Delete($directory)
            "removed: $directory"
        } else {
            "left in place (contains other files): $directory"
        }
    }
    Remove-WtRegistryKey
    "removed registry key: HKLM\$($script:RegistryPath)"
    'revoke this host on the tower (POST /v1/hosts/{id}/revoke) if it is being retired'
}

function Set-WtLogPath {
    [CmdletBinding()]
    param([AllowNull()][string]$Path)
    $script:LogPath = $Path
}

Export-ModuleMember -Function *-Wt*
