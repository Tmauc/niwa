# ido launcher for Windows PowerShell and PowerShell 7, same contract as the ./ido shell script:
# Bun loads the bunfig.toml (preload scripts), tsconfig.json or jsconfig.json (module paths) and .env
# of the folder it starts in; ido runs from repositories it does not trust, so Bun starts in ido's
# own folder, with ido's bunfig and no .env. The calling folder goes in IDO_CWD (restored after).
$dir = $PSScriptRoot
$previous = $env:IDO_CWD
$env:IDO_CWD = (Get-Location).ProviderPath
Push-Location -LiteralPath $dir
try {
  & bun "--config=$dir\bunfig.toml" --no-env-file "$dir\src\index.ts" @args
  $code = $LASTEXITCODE
} finally {
  Pop-Location
  $env:IDO_CWD = $previous
}
exit $code
