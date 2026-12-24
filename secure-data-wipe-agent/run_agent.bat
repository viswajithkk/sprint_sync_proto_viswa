@echo off
cd /d "%~dp0"
where py >nul 2>nul && (py -3 secure_data_wipe_agent.py) || (python secure_data_wipe_agent.py)
if errorlevel 1 (echo. & echo Could not start. Install Python 3.10+ from python.org ^(tick "Add python.exe to PATH"^). & pause)
