param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$settingsFile = Join-Path $projectRoot 'local-settings.json'
if (Test-Path -LiteralPath $settingsFile) {
    $settings = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json
    & $settings.python (Join-Path $projectRoot 'launch.py') @Arguments
} else {
    python (Join-Path $projectRoot 'launch.py') @Arguments
}
exit $LASTEXITCODE
