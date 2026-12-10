<#
.SYNOPSIS
    Portable All-in-One installer for the THZ-REX Antigravity plugin (Pure Rust single binary).
.DESCRIPTION
    Builds thz-rex.exe in release mode, installs the Antigravity plugin bundle into
    $env:USERPROFILE\.gemini\config\plugins\thz-rex (zero Python dependency), and optionally
    provisions external RE backends into $env:USERPROFILE\.thz-rex\tools\.
#>
[CmdletBinding()]
param(
    [switch]$SetupBackends,
    [ValidateSet("core", "full")]
    [string]$BackendProfile = "core",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PluginSrc = Join-Path $RepoRoot "plugin"
$PluginDest = Join-Path $env:USERPROFILE ".gemini\config\plugins\thz-rex"

if (-not $SkipBuild) {
    Write-Host "[THZ-REX] Building Pure Rust release binary..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed." }
    } finally {
        Pop-Location
    }
}

$ReleaseExe = Join-Path $RepoRoot "target\release\thz-rex.exe"
if (-not (Test-Path $ReleaseExe)) {
    throw "Release binary not found at $ReleaseExe"
}

Write-Host "[THZ-REX] Installing plugin bundle to $PluginDest ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $PluginDest | Out-Null

# Clean up legacy v0.1 Python .venv if present (may be locked if current session still runs v0.1 MCP)
$LegacyVenv = Join-Path $PluginDest ".venv"
if (Test-Path $LegacyVenv) {
    Write-Host "[THZ-REX] Removing legacy Python .venv..." -ForegroundColor DarkGray
    Remove-Item -Recurse -Force $LegacyVenv -ErrorAction SilentlyContinue
}

$Items = @("plugin.json", "mcp_config.json", "hooks.json", "assets", "rules", "skills", "agents")
foreach ($Item in $Items) {
    $SrcPath = Join-Path $PluginSrc $Item
    $DstPath = Join-Path $PluginDest $Item
    if (Test-Path $DstPath) {
        Remove-Item -Recurse -Force $DstPath
    }
    Copy-Item -Recurse -Force $SrcPath $DstPath
}

$BinDest = Join-Path $PluginDest "bin"
New-Item -ItemType Directory -Force -Path $BinDest | Out-Null
$DestExe = Join-Path $BinDest "thz-rex.exe"
Copy-Item -Force $ReleaseExe $DestExe

if ($SetupBackends) {
    & (Join-Path $PSScriptRoot "setup-backends.ps1") -Profile $BackendProfile
}

Write-Host "[THZ-REX] Running doctor check..." -ForegroundColor Green
& $DestExe doctor
Write-Host "[THZ-REX] Installation complete! Single binary: $DestExe" -ForegroundColor Green
