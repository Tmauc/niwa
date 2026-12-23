@echo off
rem niwa launcher for cmd.exe (and anything that runs .cmd files), same contract as the ./niwa shell
rem script: Bun starts in niwa's folder with niwa's bunfig and no .env, the calling folder in NIWA_CWD.
setlocal
set "NIWA_CWD=%CD%"
pushd "%~dp0" || exit /b 2
bun "--config=%~dp0bunfig.toml" --no-env-file "%~dp0src\index.ts" %*
set "code=%ERRORLEVEL%"
popd
exit /b %code%
