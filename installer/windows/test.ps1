# Installs, opens and uninstalls dist\SecureDataWipe-Agent-Setup.exe. Meant for a throwaway CI machine.
$ErrorActionPreference = 'Stop'
$setup = (Resolve-Path (Join-Path $PSScriptRoot '..\..\dist\SecureDataWipe-Agent-Setup.exe')).Path
$app = "$env:LOCALAPPDATA\Programs\Secure Data Wipe"
$data = "$env:LOCALAPPDATA\SecureDataWipe"
$link = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Secure Data Wipe.lnk"
if ((Test-Path $app) -or (Test-Path $data)) { throw 'Secure Data Wipe is already used on this computer. Run this test on another one.' }
function Check($ok, $text) { if (-not $ok) { throw "FAIL: $text" }; "ok  $text" }
function Install { $p = Start-Process $setup '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru -Wait; Check ($p.ExitCode -eq 0) 'installer finished' }
function Entry { Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -eq 'Secure Data Wipe' } }

Install
Check (Test-Path $link) 'Start menu shortcut'
Check ((Test-Path "$app\LICENSE.txt") -and (Test-Path "$app\THIRD-PARTY-LICENSES.txt")) 'licenses are installed'
Check ([bool](Entry)) 'listed under installed apps'
$p = Start-Process "$app\Secure Data Wipe.exe" -PassThru
for ($i = 0; $i -lt 30 -and $p.MainWindowTitle -notlike 'Secure Data Wipe v*'; $i++) { Start-Sleep 1; $p.Refresh() }
$title = $p.MainWindowTitle
Stop-Process -Id $p.Id; $p.WaitForExit()
Check ($title -like 'Secure Data Wipe v*') "window opened: $title"

New-Item -ItemType Directory -Force "$data\certificates" | Out-Null
'{}' | Set-Content "$data\agent_state.json"; '{}' | Set-Content "$data\certificates\keep.json"; '{}' | Set-Content "$data\certificates\submissions.json"
Install
Check (Test-Path "$data\agent_state.json") 'an update keeps the enrollment'
Start-Process "$app\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait
for ($i = 0; $i -lt 20 -and (Test-Path "$app\Secure Data Wipe.exe"); $i++) { Start-Sleep 1 }
Check (-not (Test-Path "$app\Secure Data Wipe.exe")) 'program removed'
Check (-not (Test-Path $link)) 'Start menu shortcut removed'
Check (-not (Entry)) 'no longer listed under installed apps'
Check (-not (Test-Path "$data\agent_state.json")) 'secret token removed'
Check (Test-Path "$data\certificates\keep.json") 'certificates that are not uploaded are kept'
Check (-not (Test-Path "$data\certificates\submissions.json")) 'list of uploaded certificates removed'

# The background agent's uninstaller: only certificates that could not be uploaded stay
$agent = "$env:ProgramData\SecureDataWipeAgent"
foreach ($waiting in $true, $false) {
  if (Test-Path $agent) { Remove-Item -Recurse -Force $agent }
  New-Item -ItemType Directory "$agent\certificates" | Out-Null
  Copy-Item (Join-Path $PSScriptRoot '..\..\secure-data-wipe-agent\secure_data_wipe_headless.py') $agent
  '{"token":"x","server":"http://127.0.0.1:9","agentId":"x"}' | Set-Content "$agent\agent_state.json"
  if ($waiting) { '{"certificate_id":"x","certificate_hash":"x"}' | Set-Content "$agent\certificates\SecureDataWipe-x@CMD-1.json" }
  & (Join-Path $PSScriptRoot '..\..\secure-data-wipe-agent\uninstall.ps1')
  Check ((Test-Path "$agent\certificates\SecureDataWipe-x@CMD-1.json") -eq $waiting) "background agent removed, waiting certificate kept: $waiting"
  Check (-not (Test-Path "$agent\agent_state.json")) 'its secret token removed'
  Check ((Test-Path $agent) -eq $waiting) 'nothing else left'
}
Remove-Item -Recurse -Force "$env:ProgramData\SecureDataWipeAgent" -ErrorAction SilentlyContinue
'WINDOWS INSTALLER OK'
