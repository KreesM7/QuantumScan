[CmdletBinding()]
param([string]$Python = "python")

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments, [int]$Expected = 0)
    & $Program @Arguments
    if ($LASTEXITCODE -ne $Expected) {
        throw "$Program $($Arguments -join ' ') exited $LASTEXITCODE (expected $Expected)."
    }
}

$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$tempParent = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$sessionName = "quantumscan-" + [guid]::NewGuid().ToString("N")
$session = (New-Item -ItemType Directory -Path (Join-Path $tempParent $sessionName)).FullName
$windows = [IO.Path]::DirectorySeparatorChar -eq '\'
$bin = if ($windows) { "Scripts" } else { "bin" }
$pythonName = if ($windows) { "python.exe" } else { "python" }
$cliName = if ($windows) { "quantumscan.exe" } else { "quantumscan" }
$basePython = (Get-Command $Python -CommandType Application -ErrorAction Stop).Source

$checkData = @'
from importlib import metadata, resources
from pathlib import Path
import sys

import quantumscan

if not Path(quantumscan.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise SystemExit("QuantumScan was imported from outside the test environment")
if metadata.version("quantumscan") != sys.argv[1]:
    raise SystemExit("Installed package metadata has the wrong version")
package = resources.files("quantumscan")
for name in ("rules/crypto_rules.yaml", "report/templates/report.html.j2"):
    if not package.joinpath(name).is_file():
        raise SystemExit(f"Installed package is missing {name}")
'@

Push-Location -LiteralPath $session
$originalPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = $null
    $dataScript = Join-Path $session "check_resources.py"
    Set-Content -LiteralPath $dataScript -Value $checkData -Encoding UTF8
    $builder = Join-Path $session "builder"
    Invoke-Checked $basePython @("-I", "-m", "venv", $builder)
    $builderPython = Join-Path (Join-Path $builder $bin) $pythonName
    Invoke-Checked $builderPython @("-I", "-m", "pip", "install", "build>=1.2")
    $readVersion = "import sys,tomllib; print(tomllib.load(open(sys.argv[1],'rb'))['project']['version'])"
    $version = Invoke-Checked $builderPython @("-I", "-c", $readVersion, (Join-Path $project "pyproject.toml"))
    $staging = Join-Path $session "artifacts"
    Invoke-Checked $builderPython @("-I", "-m", "build", "--outdir", $staging, $project)
    $demo = Join-Path $project "examples/vulnerable_demo_app"
    $formats = [ordered]@{wheel = "quantumscan-$version-py3-none-any.whl"; sdist = "quantumscan-$version.tar.gz"}
    foreach ($kind in $formats.Keys) {
        $artifact = Get-Item -LiteralPath (Join-Path $staging $formats[$kind])
        $envDir = Join-Path $session $kind
        Invoke-Checked $basePython @("-I", "-m", "venv", $envDir)
        $envBin = Join-Path $envDir $bin
        $interpreter = Join-Path $envBin $pythonName
        $cli = Join-Path $envBin $cliName
        Invoke-Checked $interpreter @("-I", "-m", "pip", "install", "--no-cache-dir", $artifact.FullName)
        Invoke-Checked $interpreter @("-I", $dataScript, $version)
        $reported = Invoke-Checked $cli @("version")
        if ($reported -ne $version) { throw "$kind reported version '$reported', expected '$version'." }
        Invoke-Checked $cli @("scan", $demo, "--fail-on", "high") 1
        Invoke-Checked $cli @("scan", (Join-Path $demo "migrated"), "--fail-on", "low")
        Write-Host "Verified $kind $reported, packaged data, and demo exit codes 1 and 0."
    }
    $dist = New-Item -ItemType Directory -Path (Join-Path $project "dist") -Force
    foreach ($name in $formats.Values) {
        Copy-Item -LiteralPath (Join-Path $staging $name) -Destination $dist.FullName -Force
    }
} finally {
    $env:PYTHONPATH = $originalPythonPath
    Pop-Location
    $target = (Resolve-Path -LiteralPath $session).Path
    if ($target -ne [IO.Path]::GetFullPath((Join-Path $tempParent $sessionName))) {
        throw "Unexpected cleanup path '$target'."
    }
    Remove-Item -LiteralPath $target -Recurse -Force
}
