$ErrorActionPreference = 'Continue'
$log = 'C:\c4prep.log'
$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
function Log([string]$m) { Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format o), $m) }
$completed = $false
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
    Log 'python'
    $p = Start-Process -FilePath (Join-Path $Src 'python-installer.exe') -ArgumentList @('/quiet','InstallAllUsers=1','PrependPath=1','TargetDir=C:\Python311','Include_pip=1','Include_test=0') -Wait -PassThru
    Log ("python exit " + $p.ExitCode)
    if (-not (Test-Path 'C:\Python311\pythonw.exe')) { throw 'python missing' }
    Log 'wheels'
    & 'C:\Python311\python.exe' -m pip install --no-index --find-links (Join-Path $Src 'wheels') --no-warn-script-location -r (Join-Path $Src 'requirements.txt') *>> $log
    Log ("pip exit " + $LASTEXITCODE)
    $post = 'C:\Python311\Scripts\pywin32_postinstall.py'
    if (Test-Path $post) { & 'C:\Python311\python.exe' $post -install *>> $log }
    Log 'cape files'
    New-Item -Path 'C:\cape\agent' -ItemType Directory -Force | Out-Null
    New-Item -Path 'C:\cape\analyzer' -ItemType Directory -Force | Out-Null
    Copy-Item -Path (Join-Path $Src 'cape\agent\*') -Destination 'C:\cape\agent' -Recurse -Force
    Copy-Item -Path (Join-Path $Src 'cape\analyzer\windows') -Destination 'C:\cape\analyzer\windows' -Recurse -Force
    Copy-Item -Path (Join-Path $Src 'c4-agent.ps1') -Destination 'C:\cape\c4-agent.ps1' -Force
    Log 'virtio drivers'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $folder = if ($os.Caption -match 'Server') { '2k25' } else { 'w11' }
    Log ("driver folder " + $folder)
    $driverRoot = $null
    foreach ($disk in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' -ErrorAction SilentlyContinue)) {
        $candidate = Join-Path ($disk.DeviceID + '\') 'viostor'
        if (Test-Path $candidate) { $driverRoot = $disk.DeviceID + '\'; break }
    }
    if ($driverRoot) {
        foreach ($name in @('viostor','vioscsi','NetKVM','vioserial','Balloon','viosock')) {
            $inf = Get-ChildItem -Path (Join-Path $driverRoot $name) -Recurse -Filter '*.inf' -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$folder\amd64\*" } | Select-Object -First 1
            if ($inf) {
                Log ("install " + $name + " " + $inf.FullName)
                & dism.exe /online /add-driver /driver:$($inf.FullName) /install *>> $log
            } else { Log ("missing " + $name) }
        }
    } else { Log 'no virtio media' }
    & sc.exe config viostor start= boot *>> $log
    & sc.exe config vioscsi start= boot *>> $log
    & sc.exe config netkvm start= demand *>> $log
    & pnputil.exe /scan-devices *>> $log
    Start-Sleep -Seconds 20
    Log 'autologon'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $wl -Name AutoAdminLogon -Value '1' -Type String
    Set-ItemProperty $wl -Name DefaultUserName -Value 'C4Analyst' -Type String
    Set-ItemProperty $wl -Name DefaultPassword -Value 'C4Sandbox2026' -Type String
    Set-ItemProperty $wl -Name DefaultDomainName -Value $env:COMPUTERNAME -Type String
    Set-ItemProperty $wl -Name ForceAutoLogon -Value '1' -Type String
    Log 'task'
    & schtasks.exe /Delete /TN C4Agent /F 2>$null | Out-Null
    $cmd = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\cape\c4-agent.ps1'
    & schtasks.exe /Create /TN C4Agent /TR $cmd /SC ONSTART /RU "$env:COMPUTERNAME\C4Analyst" /RP 'C4Sandbox2026' /RL HIGHEST /F *>> $log
    Log ("task exit " + $LASTEXITCODE)
    Log 'done'
    $completed = $true
} catch {
    Log ("FAILED " + $_.Exception.Message)
}
if ($completed) {
    Start-Sleep -Seconds 2
    shutdown.exe /s /t 5 /f
}
