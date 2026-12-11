@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0.."
python -B -X utf8 "%~dp0scripts\assistant.py" %*
set "comprehensiveAssistantExit=%ERRORLEVEL%"
popd
if "%comprehensiveAssistantExit%"=="10" exit /b 0
if "%~1"=="" pause
exit /b %comprehensiveAssistantExit%
