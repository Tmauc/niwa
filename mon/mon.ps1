# mon launcher for Windows PowerShell and PowerShell 7, same contract as the ./mon shell script:
# Bun loads the bunfig.toml (preload scripts), tsconfig.json or jsconfig.json (module paths) and .env
# of the folder it starts in; mon runs from repositories it does not trust, so Bun starts in mon's
# own folder, with mon's bunfig and no .env. The calling folder goes in MON_CWD (restored after).
$dir = $PSScriptRoot
$previous = $env:MON_CWD
$env:MON_CWD = (Get-Location).ProviderPath
Push-Location -LiteralPath $dir
try {
  & bun "--config=$dir\bunfig.toml" --no-env-file "$dir\src\index.ts" @args
  $code = $LASTEXITCODE
} finally {
  Pop-Location
  $env:MON_CWD = $previous
}
exit $code
