@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0.."
python -X utf8 -B "%~dp0scripts\assistant.py" --from-cmd %*
set "ripAssistantExit=%ERRORLEVEL%"
popd
if "%ripAssistantExit%"=="10" exit /b 0
if "%~1"=="" pause
exit /b %ripAssistantExit%
