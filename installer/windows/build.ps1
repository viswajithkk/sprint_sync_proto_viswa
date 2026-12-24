# Builds dist\SecureDataWipe-Agent-Setup.exe. Needs 64-bit Python 3.11+ (with tkinter) and Inno Setup 6.
#   powershell -ExecutionPolicy Bypass -File installer\windows\build.ps1
param([string]$Python = 'python', [string]$Iscc = '')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$agent = Join-Path $root 'secure-data-wipe-agent'
$out = Join-Path $root 'build\windows'

if (-not $Iscc) {
  $Iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $Iscc) { throw 'Inno Setup 6 was not found. Install it from https://jrsoftware.org/isdl.php' }
}
$source = Get-Content -Raw -Encoding UTF8 (Join-Path $agent 'secure_data_wipe_agent.py')
if ($source -notmatch 'APP_VERSION = "((\d+\.\d+\.\d+)(-[a-z0-9.]+)?)"') { throw 'APP_VERSION was not found in the agent' }
$version = $Matches[1]; $number = $Matches[2]   # 0.9.0-beta and 0.9.0: Windows file details allow only numbers

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
& $Python -m venv (Join-Path $out 'venv'); if ($LASTEXITCODE) { throw 'Could not create the Python environment' }
$py = Join-Path $out 'venv\Scripts\python.exe'
& $py -m pip install --quiet --disable-pip-version-check -r (Join-Path $PSScriptRoot 'requirements.txt'); if ($LASTEXITCODE) { throw 'pip failed' }

# Version details shown in the file's Properties window
$v = ($number -split '\.') -join ', '
@"
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($v, 0), prodvers=($v, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
    StringStruct('FileDescription', 'Secure Data Wipe'), StringStruct('ProductName', 'Secure Data Wipe'),
    StringStruct('FileVersion', '$version'), StringStruct('ProductVersion', '$version')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])])
"@ | Set-Content -Encoding UTF8 (Join-Path $out 'version.txt')

& $py -m PyInstaller --noconfirm --clean --log-level WARN --windowed --onedir --name 'Secure Data Wipe' `
  --icon (Join-Path $agent 'icon.ico') --add-data "$(Join-Path $agent 'icon.png');." --version-file (Join-Path $out 'version.txt') `
  --distpath (Join-Path $out 'app') --workpath (Join-Path $out 'work') --specpath $out (Join-Path $agent 'secure_data_wipe_agent.py')
if ($LASTEXITCODE) { throw 'PyInstaller failed' }

# The app contains Python, Tcl/Tk and PyInstaller's start program. Their licenses must come with it.
# Python's own LICENSE.txt on Windows also has those of Tcl/Tk, OpenSSL and the other libraries in it.
$pyLicense = Join-Path (& $py -c 'import sys; print(sys.base_prefix)') 'LICENSE.txt'
if (-not (Test-Path $pyLicense)) { throw "Python's license was not found: $pyLicense" }
$piLicense = Get-ChildItem (Join-Path $out 'venv\Lib\site-packages\pyinstaller-*.dist-info') -Recurse -Filter 'COPYING*' | Select-Object -First 1
if (-not $piLicense) { throw "PyInstaller's license was not found" }
$text = "This app contains the following software.`r`n`r`n===== Python, Tcl/Tk and the libraries that come with Python =====`r`n`r`n" + (Get-Content -Raw -Encoding UTF8 $pyLicense) +
  "`r`n`r`n===== PyInstaller (the start program) =====`r`n`r`n" + (Get-Content -Raw -Encoding UTF8 $piLicense.FullName)
if ($text -notmatch 'Tcl') { throw "Python's license file does not have the license of Tcl/Tk" }
$text | Set-Content -Encoding UTF8 (Join-Path $out 'THIRD-PARTY-LICENSES.txt')

& $Iscc /Qp "/DAppVersion=$version" "/DAppNumber=$number" (Join-Path $PSScriptRoot 'setup.iss'); if ($LASTEXITCODE) { throw 'Inno Setup failed' }
Get-Item (Join-Path $root 'dist\SecureDataWipe-Agent-Setup.exe') | ForEach-Object { "Built $($_.FullName) ($([math]::Round($_.Length / 1MB, 1)) MB), version $version" }
