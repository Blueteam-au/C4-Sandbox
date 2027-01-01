@echo off
for %%d in (D E F G H) do if exist %%d:\C4PREP\fixdrivers.ps1 powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File %%d:\C4PREP\fixdrivers.ps1
