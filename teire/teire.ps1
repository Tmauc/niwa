# teire launcher for Windows PowerShell and PowerShell 7, same contract as the ./teire shell script:
# Bun loads the bunfig.toml (preload scripts), tsconfig.json or jsconfig.json (module paths) and .env
# of the folder it starts in; teire runs from repositories it does not trust, so Bun starts in teire's
# own folder, with teire's bunfig and no .env. The calling folder goes in TEIRE_CWD (restored after).
$dir = $PSScriptRoot
$previous = $env:TEIRE_CWD
$env:TEIRE_CWD = (Get-Location).ProviderPath
Push-Location -LiteralPath $dir
try {
  & bun "--config=$dir\bunfig.toml" --no-env-file "$dir\src\index.ts" @args
  $code = $LASTEXITCODE
} finally {
  Pop-Location
  $env:TEIRE_CWD = $previous
}
exit $code
