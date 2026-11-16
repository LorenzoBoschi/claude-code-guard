@echo off
rem Claude Code Guard - installation by double click.
rem It does two things:
rem   1. checks that Claude Code Guard works on this PC
rem   2. copies the guard to its own folder and switches the hooks on in your
rem      Claude Code settings, after asking you. This folder is not needed afterwards.
rem A copy of the previous settings is kept next to the file.
rem To switch Claude Code Guard off again:  claude-code-guard install --remove
setlocal
cd /d "%~dp0"
title Claude Code Guard - installation
set "PYTHONPATH=%~dp0;%PYTHONPATH%"

echo.
echo   Claude Code Guard - installation
echo   --------------------------------
echo.

python -c "import sys; raise SystemExit(0 if sys.version_info[:2] >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 goto nopython

echo   [1 of 2] Checking that the guard works on this PC (a few seconds)
rem The checks stop a harmless test program on purpose. What they print is kept in a
rem file and shown only if something fails: on screen it looked like a real alarm.
python -m unittest discover -s tests > "%TEMP%\claude-code-guard-checks.log" 2>&1
if errorlevel 1 goto failed
echo   All checks passed.

echo.
echo   [2 of 2] Copying the guard and switching the hooks on
echo.
python -m claude_code_guard install
if errorlevel 1 goto end

echo.
echo   Installation finished. Start a new Claude Code session: Claude Code Guard is active in it.
echo   To use the "claude-code-guard" command from any folder, add this folder to your PATH:
echo     %USERPROFILE%\.claude-code-guard\app
echo   After changing this folder, run install.bat again to update the installed copy.
goto end

:nopython
echo   Python 3.10 or newer is needed and was not found.
echo   Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
goto end

:failed
echo.
echo   The checks did not pass, so nothing was installed. This is what failed:
echo.
type "%TEMP%\claude-code-guard-checks.log"

:end
echo.
pause
