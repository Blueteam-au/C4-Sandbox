$ErrorActionPreference = 'Continue'
$log = 'C:\fixvirtio.log'
function Log([string]$m) { Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format o), $m) }
try {
    Log 'start'
    $clickScript = @'
$ws = New-Object -ComObject WScript.Shell
$end = (Get-Date).AddMinutes(8)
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
    Start-Sleep -Seconds 2
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $folder = if ($os.Caption -match 'Server') { '2k25' } else { 'w11' }
    Log ("folder " + $folder)
    $driverRoot = $null
    foreach ($disk in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' -ErrorAction SilentlyContinue)) {
        $candidate = Join-Path ($disk.DeviceID + '\') 'viostor'
        if (Test-Path $candidate) { $driverRoot = $disk.DeviceID + '\'; break }
    }
    Log ("driverRoot " + $driverRoot)
    if ($driverRoot) {
        foreach ($name in @('viostor','vioscsi','NetKVM','vioserial','Balloon','viosock')) {
            $inf = Get-ChildItem -Path (Join-Path $driverRoot $name) -Recurse -Filter '*.inf' -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$folder\amd64\*" } | Select-Object -First 1
            if ($inf) {
                Log ("add " + $inf.FullName)
                & pnputil.exe /add-driver $inf.FullName /install *>> $log
                Start-Sleep -Seconds 5
            } else { Log ("missing " + $name) }
        }
    }
    & sc.exe config viostor start= boot *>> $log
    & sc.exe config vioscsi start= boot *>> $log
    & sc.exe config netkvm start= demand *>> $log
    & pnputil.exe /scan-devices *>> $log
    Start-Sleep -Seconds 20
    Log 'done'
} catch {
    Log ("FAILED " + $_.Exception.Message)
}
Start-Sleep -Seconds 2
shutdown.exe /s /t 5 /f
