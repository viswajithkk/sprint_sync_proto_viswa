# Secure Data Wipe agent installer for Windows. Run in PowerShell AS ADMINISTRATOR:
#   $env:SDW_SERVER='https://SERVER'; $env:SDW_CODE='ABCD-EFGH'; iex (irm 'https://SERVER/agent/install.ps1')
# Optional: $env:SDW_FORCE='1' to enroll again; $env:SDW_ALLOW_HTTP='1' to permit an unencrypted http:// server (closed test networks only).
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$server = $env:SDW_SERVER; $code = $env:SDW_CODE
if (-not $server -or -not $code) { throw 'Set $env:SDW_SERVER (e.g. https://wipe.example.org) and $env:SDW_CODE (from Devices > Add device) first.' }
$server = $server.TrimEnd('/')
if ($server -notmatch '^https?://') { throw 'SDW_SERVER must start with https://' }
$allowHttp = $server -match '^http://'
if ($allowHttp -and $env:SDW_ALLOW_HTTP -ne '1') {
  throw "Refusing ${server}: over unencrypted HTTP, anyone on the network could replace the agent, which runs as SYSTEM. Use https://, or set `$env:SDW_ALLOW_HTTP='1' on a closed test network."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run PowerShell as Administrator.' }

$dir = Join-Path $env:ProgramData 'SecureDataWipeAgent'
$script = Join-Path $dir 'secure_data_wipe_headless.py'
$taskName = 'SecureDataWipeAgent'

if ((Test-Path (Join-Path $dir 'agent_state.json')) -and $env:SDW_FORCE -ne '1') {
  throw "This computer is already enrolled ($dir). Run uninstall.ps1 first (and revoke it on the website), or set `$env:SDW_FORCE='1' to enroll again."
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
# ProgramData lets ordinary users create folders. Lock ours BEFORE anything is written to it, and never trust one that
# somebody else created: its owner could change the script or read this computer's secret token.
function Invoke-Icacls { & icacls @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw "Could not secure $dir (icacls $args)" } }
$trusted = 'S-1-5-18', 'S-1-5-32-544'   # SYSTEM, Administrators
if (Test-Path -LiteralPath $dir) {
  $item = Get-Item -LiteralPath $dir -Force
  $owner = (Get-Acl -LiteralPath $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $owner -notin $trusted) {
    throw "$dir already exists and was not created by an administrator. Inspect it, delete it and run this again."
  }
} else {
  New-Item -ItemType Directory -Path $dir | Out-Null   # no -Force: fails if someone creates it at this moment
  Invoke-Icacls $dir /setowner '*S-1-5-32-544'
}
# Only SYSTEM and Administrators may read the agent folder (it holds this computer's secret token).
Invoke-Icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
$extra = (Get-Acl -LiteralPath $dir).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin $trusted }
if ($extra) { throw "$dir grants access to other accounts ($($extra.IdentityReference.Value -join ', ')). Delete it and run this again." }
if (Get-ChildItem -LiteralPath $dir -Force) { Invoke-Icacls "$dir\*" /reset /T /L }

# Enrolling again: an old process must not run while its enrollment is replaced
$old = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($old) {
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*secure_data_wipe_headless.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
try {
Invoke-WebRequest -UseBasicParsing -Uri "$server/agent/secure_data_wipe_headless.py" -OutFile $script

Write-Host "==> Enrolling with $server"
$enrollArgs = @('-I', $script, 'enroll', '--server', $server, '--code', $code)
if ($allowHttp) { $enrollArgs += '--allow-http' }
& $py @enrollArgs
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed (wrong, used or expired code, or the server is not reachable from this computer).' }
} catch {
  if ($old) { Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue }   # as it was
  throw
}

Write-Host '==> Registering the background task (runs as SYSTEM at startup, restarts on failure)'
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute $py -Argument "-I `"$script`" run" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Secure Data Wipe agent (heartbeat + remote wipe)' | Out-Null
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 3

Write-Host ''
Write-Host 'Done. The computer should appear under Connected on the website within ~10 seconds.'
Write-Host "Log file: $dir\agent.log"
Write-Host "Unattended wipes: on the website set 'Code on computer' to Off for this computer."
