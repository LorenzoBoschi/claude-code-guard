@echo off
rem Claude Code Guard - the command line. Works from any folder:
rem   claude-code-guard verify file.exe      claude-code-guard site https://example.org
rem   claude-code-guard approve CODE         claude-code-guard status
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m claude_code_guard %*
exit /b %errorlevel%
