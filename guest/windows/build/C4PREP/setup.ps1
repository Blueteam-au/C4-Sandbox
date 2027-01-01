$ErrorActionPreference = 'Stop'
$log = 'C:\c4prep.log'
$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
function Log([string]$m) { Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format o), $m) }
function Signal([string]$m) {
    try {
        $port = [System.IO.Ports.SerialPort]::new('COM1', 115200, [System.IO.Ports.Parity]::None, 8, [System.IO.Ports.StopBits]::One)
        $port.Open()
        $port.WriteLine($m)
        $port.Close()
    } catch {
        Log ("signal failed " + $_.Exception.Message)
    }
}
try {
    Log 'start'
    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 0 -Type DWord
    & sc.exe config wuauserv start= disabled *>> $log
    & sc.exe stop wuauserv *>> $log
    New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Force | Out-Null
    Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name NoAutoUpdate -Value 1 -Type DWord
    try {
        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
        Set-MpPreference -SubmitSamplesConsent 2 -ErrorAction SilentlyContinue
        Set-MpPreference -MAPSReporting 0 -ErrorAction SilentlyContinue
    } catch { Log 'defender preference failed' }
    try {
        Log 'clicker'
        $clickScript = @'
$ws = New-Object -ComObject WScript.Shell
$end = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $end) {
  if ($ws.AppActivate('Windows Security')) {
    Start-Sleep -Milliseconds 300
    $ws.SendKeys('{LEFT}')
    Start-Sleep -Milliseconds 100
    $ws.SendKeys('{ENTER}')
  }
  Start-Sleep -Milliseconds 300
}
'@
        Set-Content -Path "$env:TEMP\c4click.ps1" -Value $clickScript -Encoding ASCII
        Start-Process powershell.exe -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',"$env:TEMP\c4click.ps1") -WindowStyle Hidden
    } catch { Log ("clicker setup failed " + $_.Exception.Message) }
    Log 'python'
    $p = Start-Process -FilePath (Join-Path $Src 'python-installer.exe') -ArgumentList @('/quiet','InstallAllUsers=1','PrependPath=1','TargetDir=C:\Python311','Include_pip=1','Include_test=0') -Wait -PassThru
    Log ("python exit " + $p.ExitCode)
    if ($p.ExitCode -ne 0) { throw ("python installer failed with exit code " + $p.ExitCode) }
    if (-not (Test-Path 'C:\Python311\python.exe') -or -not (Test-Path 'C:\Python311\pythonw.exe')) { throw 'python missing' }
    Log 'wheels'
    & 'C:\Python311\python.exe' -m pip install --no-index --find-links (Join-Path $Src 'wheels') --no-warn-script-location -r (Join-Path $Src 'requirements.txt') *>> $log
    Log ("pip exit " + $LASTEXITCODE)
    if ($LASTEXITCODE -ne 0) { throw ("pip install failed with exit code " + $LASTEXITCODE) }
    & 'C:\Python311\python.exe' -c "import win32api, requests" *>> $log
    if ($LASTEXITCODE -ne 0) { throw ("python package verification failed with exit code " + $LASTEXITCODE) }
    $post = 'C:\Python311\Scripts\pywin32_postinstall.py'
    if (Test-Path $post) {
        & 'C:\Python311\python.exe' $post -install *>> $log
        if ($LASTEXITCODE -ne 0) { throw ("pywin32 postinstall failed with exit code " + $LASTEXITCODE) }
    }
    Log 'cape files'
    New-Item -Path 'C:\cape\agent' -ItemType Directory -Force | Out-Null
    New-Item -Path 'C:\cape\analyzer' -ItemType Directory -Force | Out-Null
    Copy-Item -Path (Join-Path $Src 'cape\agent\*') -Destination 'C:\cape\agent' -Recurse -Force
    Copy-Item -Path (Join-Path $Src 'cape\analyzer\windows') -Destination 'C:\cape\analyzer\windows' -Recurse -Force
    Copy-Item -Path (Join-Path $Src 'c4-agent.ps1') -Destination 'C:\cape\c4-agent.ps1' -Force
    foreach ($required in @('C:\cape\agent\agent.py','C:\cape\analyzer\windows\analyzer.py','C:\cape\c4-agent.ps1')) {
        if (-not (Test-Path $required)) { throw ("cape file missing: " + $required) }
    }
    Log 'virtio drivers'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $folder = if ($os.Caption -match 'Server') { '2k25' } else { 'w11' }
    Log ("driver folder " + $folder)
    $driverRoot = $null
    foreach ($disk in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' -ErrorAction SilentlyContinue)) {
        $candidate = Join-Path ($disk.DeviceID + '\') 'viostor'
        if (Test-Path $candidate) { $driverRoot = $disk.DeviceID + '\'; break }
    }
    if (-not $driverRoot) { throw 'no virtio media' }
    foreach ($name in @('viostor','vioscsi','NetKVM','vioserial','Balloon','viosock')) {
        $inf = Get-ChildItem -Path (Join-Path $driverRoot $name) -Recurse -Filter '*.inf' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -like "*\$folder\amd64\*" } | Select-Object -First 1
        if (-not $inf) { throw ("missing virtio driver " + $name) }
        Log ("install " + $name + " " + $inf.FullName)
        & pnputil.exe /add-driver $inf.FullName /install *>> $log
        if ($LASTEXITCODE -ne 0) { throw ("pnputil driver " + $name + " failed with exit code " + $LASTEXITCODE) }
    }
    $services = @{ viostor = 'boot'; vioscsi = 'boot'; netkvm = 'demand' }
    foreach ($name in $services.Keys) {
        & sc.exe query $name *> $null
        if ($LASTEXITCODE -ne 0) {
            if ($name -eq 'viostor') { throw ("viostor service missing with exit code " + $LASTEXITCODE) }
            Log ("service not present " + $name)
            continue
        }
        & sc.exe config $name start= $services[$name] *>> $log
        if ($LASTEXITCODE -ne 0) { throw ("sc config " + $name + " failed with exit code " + $LASTEXITCODE) }
    }
    & pnputil.exe /scan-devices *>> $log
    if ($LASTEXITCODE -ne 0) { throw ("pnputil scan-devices failed with exit code " + $LASTEXITCODE) }
    Start-Sleep -Seconds 20
    Log 'autologon'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $wl -Name AutoAdminLogon -Value '1' -Type String
    Set-ItemProperty $wl -Name DefaultUserName -Value 'C4Analyst' -Type String
    Set-ItemProperty $wl -Name DefaultPassword -Value 'C4Sandbox2026' -Type String
    Set-ItemProperty $wl -Name DefaultDomainName -Value $env:COMPUTERNAME -Type String
    Set-ItemProperty $wl -Name ForceAutoLogon -Value '1' -Type String
    $wlValues = Get-ItemProperty -Path $wl
    if ($wlValues.AutoAdminLogon -ne '1' -or $wlValues.DefaultUserName -ne 'C4Analyst' -or $wlValues.DefaultPassword -ne 'C4Sandbox2026' -or $wlValues.ForceAutoLogon -ne '1') {
        throw 'autologon verification failed'
    }
    Log 'task'
    try { & schtasks.exe /Delete /TN C4Agent /F *> $null } catch { }
    $cmd = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\cape\c4-agent.ps1'
    & schtasks.exe /Create /TN C4Agent /TR $cmd /SC ONSTART /RU "$env:COMPUTERNAME\C4Analyst" /RP 'C4Sandbox2026' /RL HIGHEST /F *>> $log
    Log ("task exit " + $LASTEXITCODE)
    if ($LASTEXITCODE -ne 0) { throw ("C4Agent task creation failed with exit code " + $LASTEXITCODE) }
    & schtasks.exe /Query /TN C4Agent *>> $log
    if ($LASTEXITCODE -ne 0) { throw ("C4Agent task verification failed with exit code " + $LASTEXITCODE) }
    Log 'done'
    Signal 'C4PREP_SUCCESS'
    Start-Sleep -Seconds 2
    shutdown.exe /s /t 5 /f
} catch {
    $line = $_.InvocationInfo.ScriptLineNumber
    Log ("FAILED line " + $line + " " + $_.Exception.Message)
    Signal ("C4PREP_FAILED line " + $line + " " + $_.Exception.Message)
    Start-Sleep -Seconds 2
    shutdown.exe /s /t 5 /f
}
