# Sprint Sync agent installer for Windows. Run in PowerShell AS ADMINISTRATOR:
#   $env:SS_SERVER='http://SERVER'; $env:SS_CODE='ABCD-EFGH'; iex (irm 'http://SERVER/agent/install.ps1')
# Optional: $env:SS_FORCE='1' to enroll again.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$server = $env:SS_SERVER; $code = $env:SS_CODE
if (-not $server -or -not $code) { throw 'Set $env:SS_SERVER (e.g. http://10.0.0.5) and $env:SS_CODE (from Connected > Add agent) first.' }
$server = $server.TrimEnd('/')

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run PowerShell as Administrator.' }

$dir = Join-Path $env:ProgramData 'SprintSyncAgent'
$script = Join-Path $dir 'sprint_sync_headless.py'
$taskName = 'SprintSyncAgent'

if ((Test-Path (Join-Path $dir 'agent_state.json')) -and $env:SS_FORCE -ne '1') {
  throw "This computer is already enrolled ($dir). Run uninstall.ps1 first (and revoke it on the website), or set `$env:SS_FORCE='1' to enroll again."
}

function Find-Python {
  foreach ($name in 'python', 'py') {
    $c = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c -and $c.Source -notmatch 'WindowsApps') {
      $pyArgs = if ($name -eq 'py') { @('-3', '-c', 'import sys;print(sys.executable)') } else { @('-c', 'import sys;print(sys.executable)') }
      try {
        $exe = (& $c.Source @pyArgs 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $exe -and (Test-Path $exe)) {
          & $exe -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>$null
          if ($LASTEXITCODE -eq 0) { return $exe.Trim() }
        }
      } catch { }
    }
  }
  foreach ($p in "$env:ProgramFiles\Python312\python.exe", "$env:ProgramFiles\Python311\python.exe", "$env:ProgramFiles\Python313\python.exe") {
    if (Test-Path $p) { return $p }
  }
  return $null
}

$py = Find-Python
if (-not $py -and (Get-Command winget -ErrorAction SilentlyContinue)) {
  Write-Host 'Python not found. Installing Python 3.12 for all users with winget...'
  winget install -e --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements | Out-Host
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
  $py = Find-Python
}
if (-not $py) { throw 'Python 3.8+ was not found. Install it for all users from python.org (tick "Add python.exe to PATH") and run this again.' }
if ($py -match '\\Users\\') { Write-Warning "Python is installed under a user profile ($py). The service runs as SYSTEM; an all-users install is more reliable." }
Write-Host "Using Python: $py"

Write-Host "==> Installing into $dir"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "$server/agent/sprint_sync_headless.py" -OutFile $script

Write-Host "==> Enrolling with $server"
& $py $script enroll --server $server --code $code
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed (wrong, used or expired code, or the server is not reachable from this computer).' }

# Only SYSTEM and Administrators may read the agent folder (it holds this computer's secret token).
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

Write-Host '==> Registering the background task (runs as SYSTEM at startup, restarts on failure)'
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$script`" run" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Sprint Sync agent (heartbeat + remote wipe)' | Out-Null
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 3

Write-Host ''
Write-Host 'Done. The computer should appear under Connected on the website within ~10 seconds.'
Write-Host "Log file: $dir\agent.log"
Write-Host "Unattended wipes: on the website set 'Code on computer' to Off for this computer."
