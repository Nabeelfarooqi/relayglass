@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "GATEWAY_OPEN=--open"
if /i "%~1"=="--no-open" set "GATEWAY_OPEN="
pushd "%~dp0" || goto :missingFolder
if not exist "src\start.mjs" goto :missingFolder

rem Look for Node on PATH, never a node.exe bundled in the download.
for %%I in (node.exe) do set "GATEWAY_NODE=%%~$PATH:I"
if not defined GATEWAY_NODE goto :missingNode
"%GATEWAY_NODE%" -e "process.exit(Number(process.versions.node.split('.')[0]) >= 24 ? 0 : 1)"
if errorlevel 1 goto :missingNode

echo Relayglass Quarantine Console
echo Keep this window open. Press Ctrl+C here to stop the gateway.
"%GATEWAY_NODE%" src\start.mjs %GATEWAY_OPEN%
if errorlevel 1 goto :failed
popd
exit /b 0

:missingFolder
echo Extract the entire ZIP first, then open Start-Gateway.cmd in the extracted folder.
goto :failed

:missingNode
echo Node.js 24 or newer is required. Install the Windows LTS version from
echo https://nodejs.org/en/download then open Start-Gateway.cmd again.

:failed
if defined GATEWAY_OPEN pause
exit /b 1
