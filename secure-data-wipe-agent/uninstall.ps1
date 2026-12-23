# Removes the Secure Data Wipe agent from this Windows computer. Run PowerShell as Administrator.
# Also revoke the computer on the website (Connected > Revoke) so its token stops working.
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run PowerShell as Administrator.' }
$dir = Join-Path $env:ProgramData 'SecureDataWipeAgent'
Stop-ScheduledTask -TaskName 'SecureDataWipeAgent' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'SecureDataWipeAgent' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*secure_data_wipe_headless.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
Write-Host 'Secure Data Wipe agent removed. Remember to Revoke it on the website.'
