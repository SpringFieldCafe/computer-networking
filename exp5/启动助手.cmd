@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0.."
python -B -X utf8 "%~dp0scripts\assistant.py" --from-cmd %*
set "exp5AssistantExit=%ERRORLEVEL%"
popd
if "%exp5AssistantExit%"=="10" exit /b 0
if "%~1"=="" pause
exit /b %exp5AssistantExit%
