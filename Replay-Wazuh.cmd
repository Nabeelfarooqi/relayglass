@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
for %%I in (node.exe) do set "GATEWAY_NODE=%%~$PATH:I"
if not defined GATEWAY_NODE (
  echo Install Node.js 24 or newer and run Start-Gateway.cmd first.
) else (
  "%GATEWAY_NODE%" soc\replay.mjs
)
popd
pause
