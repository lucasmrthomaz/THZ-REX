<#
.SYNOPSIS
    Portable installer for the THZ-REX Antigravity plugin.
.DESCRIPTION
    Installs the THZ-REX plugin bundle into $env:USERPROFILE\.gemini\config\plugins\thz-rex
    with an isolated .venv and zero hardcoded user-specific paths.
#>
[CmdletBinding()]
param(
    [switch]$InstallOptionalLayer0
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PluginSrc = Join-Path $RepoRoot "plugin"
$PluginDest = Join-Path $env:USERPROFILE ".gemini\config\plugins\thz-rex"

Write-Host "[THZ-REX] Installing plugin bundle to $PluginDest ..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $PluginDest | Out-Null

# Copy plugin bundle directories and manifests
$Items = @("plugin.json", "mcp_config.json", "hooks.json", "assets", "bin", "rules", "skills", "agents")
foreach ($Item in $Items) {
    $SrcPath = Join-Path $PluginSrc $Item
    $DstPath = Join-Path $PluginDest $Item
    if (Test-Path $DstPath) {
        Remove-Item -Recurse -Force $DstPath
    }
    Copy-Item -Recurse -Force $SrcPath $DstPath
}

# Create or reuse portable .venv inside the plugin directory
$VenvDir = Join-Path $PluginDest ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[THZ-REX] Creating portable virtual environment..." -ForegroundColor Cyan
    python -m venv $VenvDir
}

Write-Host "[THZ-REX] Installing thz-rex package into plugin .venv..." -ForegroundColor Cyan
& $VenvPython -m pip install --quiet --upgrade pip
& $VenvPython -m pip install --quiet $RepoRoot

if ($InstallOptionalLayer0) {
    Write-Host "[THZ-REX] Installing optional Layer 0 & emulation libraries..." -ForegroundColor Cyan
    foreach ($Pkg in @("pefile", "pyelftools", "capstone", "r2pipe", "lief", "unicorn")) {
        try {
            & $VenvPython -m pip install --quiet $Pkg
        } catch {
            Write-Warning "Optional package '$Pkg' could not be installed: $_"
        }
    }
}

Write-Host "[THZ-REX] Running doctor check..." -ForegroundColor Green
& (Join-Path $PluginDest "bin\thz-rex.cmd") doctor
Write-Host "[THZ-REX] Installation complete!" -ForegroundColor Green
