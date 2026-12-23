# niwa launcher for Windows PowerShell and PowerShell 7, same contract as the ./niwa shell script:
# Bun loads the bunfig.toml (preload scripts), tsconfig.json or jsconfig.json (module paths) and .env
# of the folder it starts in; niwa runs from repositories it does not trust, so Bun starts in niwa's
# own folder, with niwa's bunfig and no .env. The calling folder goes in NIWA_CWD (restored after).
$dir = $PSScriptRoot
$previous = $env:NIWA_CWD
$env:NIWA_CWD = (Get-Location).ProviderPath
Push-Location -LiteralPath $dir
try {
  & bun "--config=$dir\bunfig.toml" --no-env-file "$dir\src\index.ts" @args
  $code = $LASTEXITCODE
} finally {
  Pop-Location
  $env:NIWA_CWD = $previous
}
exit $code
