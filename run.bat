@echo off
cd /d "%~dp0"
python jambo.py %*
if errorlevel 1 pause
