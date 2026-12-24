@echo off
REM One-click upload of the website + server files to the Secure Data Wipe server.
REM Edit the KEY and HOST lines first. Changed packages or services need deploy/setup.sh on the server instead.
REM Run this from the UNZIPPED project folder on your PC (deploy\deploy-to-server.bat).
setlocal
set "KEY=%USERPROFILE%\Downloads\your-server-key.pem"
set "HOST=ubuntu@your-server.example.org"
set "SRC=%~dp0.."

if not exist "%KEY%" ( echo Key file not found: %KEY% & echo Edit the KEY line at the top of this file. & pause & exit /b 1 )
echo Uploading files to %HOST% ...
ssh -i "%KEY%" %HOST% "rm -rf ~/sdw-new && mkdir -p ~/sdw-new" || goto :fail
scp -i "%KEY%" -r "%SRC%\public" "%SRC%\server" "%SRC%\scripts" "%SRC%\deploy" "%SRC%\contract" "%SRC%\docs" "%SRC%\package.json" "%SRC%\README.md" %HOST%:~/sdw-new/ || goto :fail
ssh -i "%KEY%" %HOST% "mkdir -p ~/sdw-new/agent-dist" || goto :fail
for %%F in (secure_data_wipe_headless.py secure_data_wipe_agent.py install.sh install.ps1 uninstall.sh uninstall.ps1 run_agent.bat README.md) do (
  scp -i "%KEY%" "%SRC%\..\secure-data-wipe-agent\%%F" %HOST%:~/sdw-new/agent-dist/ || goto :fail
)
ssh -i "%KEY%" %HOST% "cp -r ~/sdw-new/public ~/sdw-new/server ~/sdw-new/scripts ~/sdw-new/deploy ~/sdw-new/contract ~/sdw-new/docs ~/sdw-new/package.json ~/sdw-new/agent-dist ~/sdw-new/README.md ~/secure-data-wipe/ && sudo systemctl restart secure-data-wipe-api && sleep 4 && curl -s http://127.0.0.1:3000/api/health" || goto :fail
echo.
echo.
echo Done. Open the website and press Ctrl+Shift+R.
pause
exit /b 0
:fail
echo.
echo Upload failed. Check: network allows SSH (try a phone hotspot), key path, and the server IP.
pause
exit /b 1
