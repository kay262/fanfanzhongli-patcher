@echo off
REM Double-click entry for agy_cli_patch.py (Antigravity CLI / agy.exe)
REM The path is resolved at runtime via %~dp0, so this file stays ASCII-only.
REM This wrapper also pauses at the end so the window does not flash away.
cd /d "%~dp0"
python agy_cli_patch.py %*
echo.
echo ----------------------------------------
echo exit code: %ERRORLEVEL%
echo ----------------------------------------
pause
