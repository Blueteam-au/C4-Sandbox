# Exercise the dot-sourceable Windows guest bootstrap without Windows services.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'guest/windows/c4-agent.ps1'
$source = Get-Content -Raw -LiteralPath $target

. $target

function Assert-Equal($actual, $expected, [string]$label) {
    if ($actual -ne $expected) {
        throw "$label expected [$expected] but was [$actual]"
    }
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('c4-agent-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $key = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE'
    $seedObject = [ordered]@{
        controller = '192.168.119.1'
        result_port = 2042
        machine = 'win11'
        address = '192.168.119.2'
        prefix = 30
        web = $null
        license = [ordered]@{ key = $key; kms = 'kms.example.test:1688'; activate = $false }
    }
    $path = Join-Path $temp 'c4.json'
    [IO.File]::WriteAllText($path, ($seedObject | ConvertTo-Json -Depth 5))
    $seed = Read-C4Seed $path
    if ($seed -isnot [hashtable]) { throw 'Read-C4Seed must return a hashtable' }
    Assert-Equal ($seed['controller']) '192.168.119.1' 'controller'
    Assert-Equal ($seed['result_port']) 2042 'result_port'
    Assert-Equal ($seed['machine']) 'win11' 'machine'
    Assert-Equal ($seed['address']) '192.168.119.2' 'address'
    Assert-Equal ($seed['prefix']) 30 'prefix'
    if ($null -ne $seed['web']) { throw 'web should be null' }
    Assert-Equal ($seed['license']['key']) $key 'license key'

    $commands = @(Get-C4LicenseCommands $seed)
    Assert-Equal ($commands.Count) 2 'inactive license command count'
    Assert-Equal ($commands[0].Exe) 'slmgr.vbs' 'ipk executable'
    Assert-Equal ($commands[0].Args -join '|') ('/ipk|' + $key) 'ipk arguments'
    Assert-Equal ($commands[1].Exe) 'slmgr.vbs' 'skms executable'
    Assert-Equal ($commands[1].Args -join '|') '/skms|kms.example.test:1688' 'skms arguments'
    if ($commands | Where-Object { $_.Args -contains '/ato' }) { throw 'inactive license must not run /ato' }
    if ($commands[0].Args[1] -cne $key) { throw 'product key must be a separate argument' }

    $seed['license']['activate'] = $true
    $active = @(Get-C4LicenseCommands $seed)
    Assert-Equal ($active.Count) 3 'active license command count'
    Assert-Equal ($active[2].Exe) 'slmgr.vbs' 'ato executable'
    Assert-Equal ($active[2].Args -join '|') '/ato' 'ato arguments'

    foreach ($badKey in @("AAAAA-BBBBB-CCCCC-DDDDD-EEEE`nE", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE`n", "AAAAA-BBBBB-CCCCC-DDDDD-EEEE'")) {
        $bad = @{
            controller = '192.168.119.1'; result_port = 2042; machine = 'win11'
            address = '192.168.119.2'; prefix = 30; web = $null
            license = @{ key = $badKey; kms = 'kms.example.test:1688'; activate = $false }
        }
        $rejected = $false
        try { Get-C4LicenseCommands $bad | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw "Get-C4LicenseCommands accepted unsafe key [$badKey]" }
    }

    $missing = [ordered]@{
        controller = '192.168.119.1'; result_port = 2042; machine = 'win11'
        address = '192.168.119.2'; prefix = 30; web = $null
    }
    $missingPath = Join-Path $temp 'missing.json'
    [IO.File]::WriteAllText($missingPath, ($missing | ConvertTo-Json -Depth 5))
    $missingRejected = $false
    try { Read-C4Seed $missingPath | Out-Null } catch { $missingRejected = $true }
    if (-not $missingRejected) { throw 'Read-C4Seed accepted a seed without license' }

    $malformedPath = Join-Path $temp 'malformed.json'
    [IO.File]::WriteAllText($malformedPath, '{"controller": ')
    $malformedRejected = $false
    try { Read-C4Seed $malformedPath | Out-Null } catch { $malformedRejected = $true }
    if (-not $malformedRejected) { throw 'Read-C4Seed accepted malformed JSON' }

    $offlinePlan = @(Get-C4NetworkPlan $seed)
    Assert-Equal ($offlinePlan.Count) 1 'offline network plan count'
    Assert-Equal ($offlinePlan[0].Mac) '52:54:00:12:34:56' 'control MAC'
    Assert-Equal ($offlinePlan[0].Address) '192.168.119.2' 'control address'
    Assert-Equal ($offlinePlan[0].Prefix) 30 'control prefix'
    if ($offlinePlan[0].Gateway) { throw 'control adapter must not have a gateway' }

    $webSeed = @{
        controller = '192.168.119.1'; result_port = 2042; machine = 'win11'
        address = '192.168.119.2'; prefix = 30
        web = @{ address = '10.0.2.15'; prefix = 24; gateway = '10.0.2.2'; dns = @('10.0.2.3', '10.0.2.4') }
        license = @{}
    }
    $webPlan = @(Get-C4NetworkPlan $webSeed)
    Assert-Equal ($webPlan.Count) 2 'web network plan count'
    Assert-Equal ($webPlan[0].Mac) '52:54:00:12:34:56' 'web plan control MAC'
    Assert-Equal ($webPlan[1].Mac) '52:54:00:12:34:57' 'web MAC'
    Assert-Equal ($webPlan[1].Address) '10.0.2.15' 'web address'
    Assert-Equal ($webPlan[1].Prefix) 24 'web prefix'
    Assert-Equal ($webPlan[1].Gateway) '10.0.2.2' 'web gateway'
    Assert-Equal (@($webPlan[1].Dns) -join ',') '10.0.2.3,10.0.2.4' 'web dns'

    $script:seedLookups = 0
    function Find-C4SeedPath {
        $script:seedLookups++
        if ($script:seedLookups -lt 3) { throw 'C4 seed volume not found.' }
        return $path
    }
    $resolved = Wait-C4SeedPath -Attempts 3 -DelayMilliseconds 0
    Assert-Equal $resolved $path 'seed path retry result'
    Assert-Equal $script:seedLookups 3 'seed path retry count'
    $script:seedLookups = 0
    function Find-C4SeedPath { $script:seedLookups++; throw 'C4 seed volume not found.' }
    $exhausted = $false
    try { Wait-C4SeedPath -Attempts 2 -DelayMilliseconds 0 | Out-Null } catch { $exhausted = $true }
    if (-not $exhausted) { throw 'Wait-C4SeedPath must fail after bounded attempts' }
    Assert-Equal $script:seedLookups 2 'seed path bounded attempts'

    if ($source -match 'Enable-NetAdapter\s+-InterfaceIndex') {
        throw 'c4-agent.ps1 must select the adapter by interface index without Enable-NetAdapter -InterfaceIndex'
    }
    if ($source -notmatch 'Get-NetAdapter -ErrorAction SilentlyContinue \| Where-Object \{ \$_\.InterfaceIndex -eq \$index \}') {
        throw 'c4-agent.ps1 must enable the adapter selected by interface index'
    }
    if ($source -notmatch 'advfirewall firewall add rule name="C4 CAPE Agent" dir=in action=allow protocol=TCP localport=8000 profile=any enable=yes') {
        throw 'c4-agent.ps1 must allow inbound TCP 8000 for the CAPE agent'
    }
    if ($source -match '(?i)\bInvoke-Expression\b|(?i)(?<![\w-])iex\b') {
        throw 'c4-agent.ps1 must not use Invoke-Expression'
    }
    $errors = $null
    [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$errors) | Out-Null
    if ($errors.Count) { throw $errors[0] }

    Write-Output 'c4-agent tests passed'
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
