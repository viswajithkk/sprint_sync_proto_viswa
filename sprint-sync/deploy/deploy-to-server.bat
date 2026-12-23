@echo off
REM One-click upload of the website + server files to the Sprint Sync server.
REM Edit the KEY and HOST lines first. Changed packages or services need deploy/setup.sh on the server instead.
REM Run this from the UNZIPPED project folder on your PC (deploy\deploy-to-server.bat).
setlocal
set "KEY=%USERPROFILE%\Downloads\your-server-key.pem"
set "HOST=ubuntu@your-server.example.org"
set "SRC=%~dp0.."

if not exist "%KEY%" ( echo Key file not found: %KEY% & echo Edit the KEY line at the top of this file. & pause & exit /b 1 )
echo Uploading files to %HOST% ...
ssh -i "%KEY%" %HOST% "rm -rf ~/ss-new && mkdir -p ~/ss-new" || goto :fail
scp -i "%KEY%" -r "%SRC%\public" "%SRC%\server" "%SRC%\scripts" "%SRC%\deploy" "%SRC%\README.md" %HOST%:~/ss-new/ || goto :fail
ssh -i "%KEY%" %HOST% "cp -r ~/ss-new/public ~/ss-new/server ~/ss-new/scripts ~/ss-new/deploy ~/ss-new/README.md ~/sprint-sync/ && sudo systemctl restart sprint-sync-api && sleep 4 && curl -s http://127.0.0.1:3000/api/health" || goto :fail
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
