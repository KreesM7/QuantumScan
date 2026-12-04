[CmdletBinding()]
param([string]$QuantumScan = "quantumscan")

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$cli = (Get-Command $QuantumScan -CommandType Application -ErrorAction Stop).Source
$media = Join-Path $project "docs/media"
$transcripts = New-Item -ItemType Directory -Path (Join-Path $media "transcripts") -Force
$utf8 = [Text.UTF8Encoding]::new($false)

function Save-DemoScan([string]$Name, [string[]]$Arguments, [int]$Expected) {
    $lines = @(& $cli @Arguments)
    $status = $LASTEXITCODE
    if ($status -ne $Expected) { throw "Demo scan exited $status (expected $Expected)." }
    $body = @("quantumscan $($Arguments -join ' ')", "Version $version") + $lines + @("Exit code: $status")
    [IO.File]::WriteAllLines((Join-Path $transcripts.FullName "$Name.txt"), [string[]]$body, $utf8)
}

$oldEncoding = [Console]::OutputEncoding
$oldUtf8 = $env:PYTHONUTF8
Push-Location -LiteralPath $project
try {
    [Console]::OutputEncoding = $utf8
    $env:PYTHONUTF8 = "1"
    $version = & $cli version
    if ($LASTEXITCODE -ne 0) { throw "Could not read the installed QuantumScan version." }
    $demo = "examples/vulnerable_demo_app"
    Save-DemoScan "01-demo-findings" @("scan", $demo, "--no-color", "--fail-on", "high") 1
    & $cli scan $demo --no-color --format html -o (Join-Path $media "migration.html")
    if ($LASTEXITCODE -ne 0) { throw "Could not generate the migration report." }
    Save-DemoScan "03-migrated-clean" @("scan", "$demo/migrated", "--no-color", "--fail-on", "low") 0
} finally {
    Pop-Location
    [Console]::OutputEncoding = $oldEncoding
    $env:PYTHONUTF8 = $oldUtf8
}

Write-Output "docs/media/01-demo-findings.png - Capture the vulnerable summary and first migration actions."
Write-Output "docs/media/02-migration-report.png - Capture the HTML severity dashboard and checklist."
Write-Output "docs/media/03-migrated-clean.png - Capture the clean summary and displayed exit code 0."
Write-Output "docs/media/04-github-code-scanning.png - Capture the real demo alert with rule and highlighted source."
