@echo off
rem ido launcher for cmd.exe (and anything that runs .cmd files), same contract as the ./ido shell
rem script: Bun starts in ido's folder with ido's bunfig and no .env, the calling folder in IDO_CWD.
setlocal
set "IDO_CWD=%CD%"
pushd "%~dp0" || exit /b 2
bun "--config=%~dp0bunfig.toml" --no-env-file "%~dp0src\index.ts" %*
set "code=%ERRORLEVEL%"
popd
exit /b %code%
