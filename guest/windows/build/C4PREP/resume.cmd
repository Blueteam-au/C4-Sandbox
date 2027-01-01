@echo off
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5')) { $s = Join-Path ($d.DeviceID + '\') 'C4PREP\setup2.ps1'; if (Test-Path $s) { & $s; break } }"
