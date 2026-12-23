@echo off
REM Runs the same Docker tests as GitHub, on this computer. Needs Docker Desktop to be running.
REM It uses a throwaway copy, so a Secure Data Wipe that is already running here is not touched.
setlocal
cd /d "%~dp0"
set "DC=docker compose -p sdw-test -f docker-compose.yml -f docker-compose.test.yml"
docker info >nul 2>nul || ( echo Docker is not running. Start Docker Desktop, wait until it is ready, and try again. & pause & exit /b 1 )
%DC% up --build --abort-on-container-exit --exit-code-from tests
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" %DC% logs --tail 40 hardhat api proxy
%DC% down -v >nul 2>nul
echo.
if "%RESULT%"=="0" ( echo ALL TESTS PASSED ) else ( echo TESTS FAILED. Scroll up to see which one. )
if /i not "%~1"=="nopause" pause
exit /b %RESULT%
