# Windows guest bootstrap for local CAPE analysis.
# Reads the per-job C4SEED CD volume, configures the fixed control/web adapters,
# applies the public license configuration and starts the pinned CAPE agent.
# All external commands use fixed executables with argument arrays; never build
# shell strings and never log license keys or command arguments.
$ErrorActionPreference = 'Stop'

$script:C4ControlMac = '52:54:00:12:34:56'
$script:C4WebMac = '52:54:00:12:34:57'
$script:C4SeedRequired = @('controller', 'result_port', 'machine', 'address', 'prefix', 'web', 'license')

function ConvertTo-C4Value($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) {
            $result[$property.Name] = ConvertTo-C4Value $property.Value
        }
        return $result
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @()
        foreach ($item in $Value) { $items += ,(ConvertTo-C4Value $item) }
        return ,$items
    }
    return $Value
}

function Assert-C4IPv4($Value, [string]$Label) {
    if ($Value -isnot [string]) { throw "Invalid C4 $Label." }
    $address = $null
    if (-not [Net.IPAddress]::TryParse($Value, [ref]$address)) { throw "Invalid C4 $Label." }
    if ($address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw "Invalid C4 $Label." }
    return $Value
}

function Assert-C4Integer($Value, [string]$Label, [int]$Minimum, [int]$Maximum) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string]) { throw "Invalid C4 $Label." }
    try { $number = [int]$Value } catch { throw "Invalid C4 $Label." }
    if ([double]$Value -ne $number -or $number -lt $Minimum -or $number -gt $Maximum) {
        throw "Invalid C4 $Label."
    }
    return $number
}

function Get-C4LicenseCommands([hashtable]$Seed) {
    if (-not $Seed.ContainsKey('license') -or $null -eq $Seed['license']) {
        throw 'Missing C4 license configuration.'
    }
    $license = $Seed['license']
    if ($license -isnot [hashtable]) { throw 'Invalid C4 license configuration.' }
    foreach ($name in $license.Keys) {
        if (@('key', 'kms', 'activate') -notcontains $name) { throw 'Invalid C4 license configuration.' }
    }

    $commands = @()
    if ($license.ContainsKey('key')) {
        $key = $license['key']
        if ($key -isnot [string] -or -not [Text.RegularExpressions.Regex]::IsMatch(
                $key, '\A[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\z')) {
            throw 'Invalid C4 license key.'
        }
        $commands += [pscustomobject]@{
            Exe = 'slmgr.vbs'
            Args = [string[]]@('/ipk', $key)
        }
    }
    if ($license.ContainsKey('kms')) {
        $kms = $license['kms']
        if ($kms -isnot [string] -or -not [Text.RegularExpressions.Regex]::IsMatch(
                $kms, '\A[A-Za-z0-9.-]+(?::[0-9]{1,5})?\z')) {
            throw 'Invalid C4 KMS endpoint.'
        }
        if ($kms.Contains(':')) {
            $port = [int]$kms.Substring($kms.LastIndexOf(':') + 1)
            if ($port -lt 1 -or $port -gt 65535) { throw 'Invalid C4 KMS endpoint.' }
        }
        $commands += [pscustomobject]@{
            Exe = 'slmgr.vbs'
            Args = [string[]]@('/skms', $kms)
        }
    }
    $activate = $false
    if ($license.ContainsKey('activate')) {
        if ($license['activate'] -isnot [bool]) { throw 'Invalid C4 activation setting.' }
        $activate = [bool]$license['activate']
    }
    if ($activate) {
        $commands += [pscustomobject]@{
            Exe = 'slmgr.vbs'
            Args = [string[]]@('/ato')
        }
    }
    return $commands
}

function Read-C4Seed([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'C4 seed path is required.' }
    $raw = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($raw)) { throw 'C4 seed is empty.' }
    try {
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw 'C4 seed is not valid JSON.'
    }
    if ($null -eq $parsed -or $parsed -is [string] -or $parsed -is [array] -or $parsed -is [ValueType]) {
        throw 'C4 seed must be a JSON object.'
    }
    $seed = ConvertTo-C4Value $parsed
    if ($seed -isnot [hashtable]) { throw 'C4 seed must be a JSON object.' }
    foreach ($name in @($seed.Keys)) {
        if ($script:C4SeedRequired -notcontains $name) { throw "Unexpected C4 seed field: $name" }
    }
    foreach ($name in $script:C4SeedRequired) {
        if (-not $seed.ContainsKey($name)) { throw "Missing C4 seed field: $name" }
    }

    $null = Assert-C4IPv4 ($seed['controller']) 'controller'
    $null = Assert-C4Integer ($seed['result_port']) 'result_port' 1 65535
    if ($seed['machine'] -isnot [string] -or [string]::IsNullOrWhiteSpace($seed['machine']) -or
        $seed['machine'].Length -gt 64 -or $seed['machine'] -match '[\x00-\x1f\x7f]') {
        throw 'Invalid C4 machine.'
    }
    $null = Get-C4NetworkPlan $seed
    $null = Get-C4LicenseCommands $seed
    return $seed
}

function Get-C4NetworkPlan([hashtable]$Seed) {
    if (-not $Seed.ContainsKey('address') -or -not $Seed.ContainsKey('prefix') -or
        -not $Seed.ContainsKey('web')) {
        throw 'Missing C4 network configuration.'
    }
    $address = Assert-C4IPv4 ($Seed['address']) 'address'
    $prefix = Assert-C4Integer ($Seed['prefix']) 'prefix' 0 32
    $plan = @()
    $plan += [pscustomobject]@{
        Mac = $script:C4ControlMac
        Address = [string]$address
        Prefix = [int]$prefix
        Gateway = $null
        Dns = [string[]]@()
    }
    $web = $Seed['web']
    if ($null -ne $web) {
        if ($web -isnot [hashtable]) { throw 'Invalid C4 web network configuration.' }
        foreach ($name in @($web.Keys)) {
            if (@('address', 'prefix', 'gateway', 'dns') -notcontains $name) {
                throw 'Invalid C4 web network configuration.'
            }
        }
        foreach ($name in @('address', 'prefix', 'gateway', 'dns')) {
            if (-not $web.ContainsKey($name)) { throw 'Invalid C4 web network configuration.' }
        }
        $webAddress = Assert-C4IPv4 ($web['address']) 'web address'
        $webPrefix = Assert-C4Integer ($web['prefix']) 'web prefix' 0 32
        $gateway = Assert-C4IPv4 ($web['gateway']) 'web gateway'
        if ($web['dns'] -is [string] -or $web['dns'] -isnot [System.Collections.IEnumerable]) {
            throw 'Invalid C4 web DNS configuration.'
        }
        $dns = @()
        foreach ($server in $web['dns']) {
            $dns += [string](Assert-C4IPv4 $server 'web DNS server')
        }
        if ($dns.Count -lt 1 -or $dns.Count -gt 16) { throw 'Invalid C4 web DNS configuration.' }
        $plan += [pscustomobject]@{
            Mac = $script:C4WebMac
            Address = [string]$webAddress
            Prefix = [int]$webPrefix
            Gateway = [string]$gateway
            Dns = [string[]]$dns
        }
    }
    return $plan
}

function Set-C4Network([hashtable]$Seed) {
    foreach ($entry in @(Get-C4NetworkPlan $Seed)) {
        $mac = $entry.Mac.ToUpperInvariant()
        $adapter = Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction Stop |
            Where-Object { $_.MACAddress -and $_.MACAddress.ToUpperInvariant() -eq $mac } |
            Select-Object -First 1
        if ($null -eq $adapter -or $null -eq $adapter.InterfaceIndex) {
            throw 'C4 network adapter not found.'
        }
        $index = [int]$adapter.InterfaceIndex
        Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceIndex -eq $index } |
            Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop | Out-Null
        Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        $settings = @{
            InterfaceIndex = $index
            AddressFamily = 'IPv4'
            IPAddress = [string]$entry.Address
            PrefixLength = [int]$entry.Prefix
            ErrorAction = 'Stop'
        }
        if ($entry.Gateway) { $settings['DefaultGateway'] = [string]$entry.Gateway }
        New-NetIPAddress @settings | Out-Null
        $dns = @($entry.Dns)
        if ($dns.Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $dns -ErrorAction Stop | Out-Null
        }
    }
}

function Write-C4Log([string]$Message) {
    try {
        $directory = Join-Path $env:ProgramData 'C4'
        if (-not (Test-Path -LiteralPath $directory)) {
            New-Item -Path $directory -ItemType Directory -Force | Out-Null
        }
        $line = [DateTime]::UtcNow.ToString('o') + ' ' + $Message + [Environment]::NewLine
        [IO.File]::AppendAllText((Join-Path $directory 'c4-agent.log'), $line, [Text.Encoding]::UTF8)
    } catch { }
}

function Invoke-C4LicenseStep($Command, [int]$TimeoutSeconds = 30) {
    if ($null -eq $Command -or $Command.Exe -ne 'slmgr.vbs') {
        Write-C4Log 'C4 license step failed'
        return $false
    }
    $executable = Join-Path $env:SystemRoot 'System32\slmgr.vbs'
    try {
        $process = Start-Process -FilePath $executable -ArgumentList @($Command.Args) -PassThru -WindowStyle Hidden
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            Write-C4Log 'C4 license step failed'
            return $false
        }
        if ($process.ExitCode -ne 0) {
            Write-C4Log 'C4 license step failed'
            return $false
        }
        return $true
    } catch {
        Write-C4Log 'C4 license step failed'
        return $false
    }
}

function Invoke-C4License([hashtable]$Seed, [int]$TimeoutSeconds = 30) {
    foreach ($command in @(Get-C4LicenseCommands $Seed)) {
        $null = Invoke-C4LicenseStep $command $TimeoutSeconds
    }
}

function Start-C4Cape([string]$Root = 'C:\cape') {
    try {
        & netsh.exe advfirewall firewall delete rule name="C4 CAPE Agent" *> $null
        & netsh.exe advfirewall firewall add rule name="C4 CAPE Agent" dir=in action=allow protocol=TCP localport=8000 profile=any enable=yes | Out-Null
    } catch {
        Write-C4Log 'C4 firewall rule failed'
    }
    # The CAPE controller launches analyzer.py (monitor) per analysis through the
    # agent with a generated analysis.conf; verify the staged tree and start the
    # agent HTTP service on control port 8000.
    $python = Join-Path $env:SystemDrive 'Python311\pythonw.exe'
    $agent = Join-Path $Root 'agent\agent.py'
    $monitor = Join-Path $Root 'analyzer\windows\analyzer.py'
    if (-not (Test-Path -LiteralPath $python) -or
        -not (Test-Path -LiteralPath $agent) -or
        -not (Test-Path -LiteralPath $monitor)) {
        Write-C4Log 'C4 CAPE start failed'
        return
    }
    try {
        $existing = Get-CimInstance -ClassName Win32_Process -Filter "Name='pythonw.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine.ToLowerInvariant().Contains($agent.ToLowerInvariant()) }
        if ($null -eq $existing) {
            Start-Process -FilePath $python -ArgumentList @($agent) `
                -WorkingDirectory (Split-Path -Parent $agent) -WindowStyle Hidden | Out-Null
        }
    } catch {
        Write-C4Log 'C4 CAPE start failed'
    }
}

function Find-C4SeedPath {
    $volume = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=5' -ErrorAction Stop |
        Where-Object { $_.VolumeName -eq 'C4SEED' } | Select-Object -First 1
    if ($null -eq $volume -or [string]::IsNullOrWhiteSpace($volume.DeviceID)) {
        throw 'C4 seed volume not found.'
    }
    return (Join-Path ($volume.DeviceID + '\') 'c4.json')
}

function Wait-C4SeedPath([int]$Attempts = 10, [int]$DelayMilliseconds = 500) {
    $last = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            return (Find-C4SeedPath)
        } catch {
            $last = $_
            if ($attempt -lt $Attempts) { Start-Sleep -Milliseconds $DelayMilliseconds }
        }
    }
    throw $last
}

function Invoke-C4Agent {
    $seed = Read-C4Seed (Wait-C4SeedPath)
    Set-C4Network $seed
    Invoke-C4License $seed
    Start-C4Cape
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-C4Agent
    } catch {
        Write-C4Log 'C4 agent startup failed'
        exit 1
    }
}
