# Removes the Secure Data Wipe agent from this Windows computer. Run PowerShell as Administrator.
# Also revoke the computer on the website (Connected > Revoke) so its token stops working.
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run PowerShell as Administrator.' }
$dir = Join-Path $env:ProgramData 'SecureDataWipeAgent'
$task = Get-ScheduledTask -TaskName 'SecureDataWipeAgent' -ErrorAction SilentlyContinue
$py = if ($task) { $task.Actions[0].Execute } else { (Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
Stop-ScheduledTask -TaskName 'SecureDataWipeAgent' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'SecureDataWipeAgent' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*secure_data_wipe_headless.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
# Certificates that the server does not have yet are the only proof of those wipes: send them now, and keep any that cannot be sent.
$script = Join-Path $dir 'secure_data_wipe_headless.py'
$certs = Join-Path $dir 'certificates'
if ($py -and (Test-Path $script) -and (Test-Path "$certs\*.json")) {
  try { & $py -I $script upload | Out-Host } catch { Write-Warning "Could not upload the waiting certificates: $_" }
  $global:LASTEXITCODE = 0                            # the check below decides, so a failed upload is not a failed uninstall
}
if (Test-Path "$certs\*.json") {
  Get-ChildItem -LiteralPath $dir -Force | Where-Object { $_.Name -ne 'certificates' } | Remove-Item -Recurse -Force
  Write-Warning "Some certificates could not be uploaded and stay in $certs. Install the agent again for the same device to upload them."
} elseif (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
Write-Host 'Secure Data Wipe agent removed. Remember to Revoke it on the website.'
