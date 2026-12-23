@echo off
rem teire launcher for cmd.exe (and anything that runs .cmd files), same contract as the ./teire shell
rem script: Bun starts in teire's folder with teire's bunfig and no .env, the calling folder in TEIRE_CWD.
setlocal
set "TEIRE_CWD=%CD%"
pushd "%~dp0" || exit /b 2
bun "--config=%~dp0bunfig.toml" --no-env-file "%~dp0src\index.ts" %*
set "code=%ERRORLEVEL%"
popd
exit /b %code%
