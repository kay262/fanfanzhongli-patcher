@echo off
REM Double-click entry for ag_patch.py
REM The path is resolved at runtime via %~dp0, so this file stays ASCII-only.
REM This wrapper also pauses at the end so the window does not flash away.
cd /d "%~dp0"
python ag_patch.py %*
echo.
echo ----------------------------------------
echo exit code: %ERRORLEVEL%
echo ----------------------------------------
pause
