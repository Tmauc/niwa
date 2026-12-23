@echo off
rem mon launcher for cmd.exe (and anything that runs .cmd files), same contract as the ./mon shell
rem script: Bun starts in mon's folder with mon's bunfig and no .env, the calling folder in MON_CWD.
setlocal
set "MON_CWD=%CD%"
pushd "%~dp0" || exit /b 2
bun "--config=%~dp0bunfig.toml" --no-env-file "%~dp0src\index.ts" %*
set "code=%ERRORLEVEL%"
popd
exit /b %code%
