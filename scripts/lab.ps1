param(
    [ValidateSet('doctor','up','test','report','down','reset')]
    [string]$Action = 'doctor',
    [string]$Suite = 'all',
    [int]$Seed = 42,
    [switch]$Build,
    [switch]$AllowModels
)
$ErrorActionPreference = 'Stop'
$labScript = Join-Path $PSScriptRoot 'lab.py'
$labArgs = @($labScript, $Action, $Suite, '--seed', "$Seed")
if ($Build) { $labArgs += '--build' }
if ($AllowModels) { $labArgs += '--allow-models' }
& python @labArgs
exit $LASTEXITCODE
