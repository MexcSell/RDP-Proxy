@echo off
setlocal DisableDelayedExpansion
start "" "%~dp0runtime\pythonw.exe" -I "%~dp0runtime\app.py"
