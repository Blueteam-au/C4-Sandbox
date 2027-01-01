$log = 'C:\fixdrivers.log'
function Log([string]$m) { Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format o), $m) }
Log 'pnpmode-start'
$clickScript = @'
$ws = New-Object -ComObject WScript.Shell
$end = (Get-Date).AddMinutes(5)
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
& pnputil.exe /scan-devices *>> $log
Start-Sleep -Seconds 30
& sc.exe config viostor start= boot *>> $log
& sc.exe config vioscsi start= boot *>> $log
& sc.exe query viostor *>> $log
& sc.exe query netkvm *>> $log
Log 'done'
Start-Sleep -Seconds 2
shutdown.exe /s /t 5 /f
