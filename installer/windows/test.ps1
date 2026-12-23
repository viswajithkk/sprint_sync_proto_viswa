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
Check ([bool](Entry)) 'listed under installed apps'
$p = Start-Process "$app\Secure Data Wipe.exe" -PassThru
for ($i = 0; $i -lt 30 -and $p.MainWindowTitle -notlike 'Secure Data Wipe v*'; $i++) { Start-Sleep 1; $p.Refresh() }
$title = $p.MainWindowTitle
Stop-Process -Id $p.Id; $p.WaitForExit()
Check ($title -like 'Secure Data Wipe v*') "window opened: $title"

New-Item -ItemType Directory -Force "$data\certificates" | Out-Null
'{}' | Set-Content "$data\agent_state.json"; '{}' | Set-Content "$data\certificates\keep.json"
Install
Check (Test-Path "$data\agent_state.json") 'an update keeps the enrollment'
Start-Process "$app\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait
for ($i = 0; $i -lt 20 -and (Test-Path "$app\Secure Data Wipe.exe"); $i++) { Start-Sleep 1 }
Check (-not (Test-Path "$app\Secure Data Wipe.exe")) 'program removed'
Check (-not (Test-Path $link)) 'Start menu shortcut removed'
Check (-not (Entry)) 'no longer listed under installed apps'
Check (-not (Test-Path "$data\agent_state.json")) 'secret token removed'
Check (Test-Path "$data\certificates\keep.json") 'certificates kept'
'WINDOWS INSTALLER OK'
