<#
.SYNOPSIS
    Portable All-in-One installer for the THZ-REX Antigravity plugin (Pure Rust single binary).
.DESCRIPTION
    Builds thz-rex.exe in release mode, runs `thz-rex.exe init` to install the embedded
    Antigravity plugin bundle into $env:USERPROFILE\.gemini\config\plugins\thz-rex
    (zero Python dependency), optionally provisions external RE backends into
    $env:USERPROFILE\.thz-rex\tools\, and validates health with `doctor --e2e`.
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

Write-Host "[THZ-REX] Installing embedded plugin bundle via `thz-rex.exe init`..." -ForegroundColor Cyan
& $ReleaseExe init
if ($LASTEXITCODE -ne 0) { throw "thz-rex init failed." }

if ($SetupBackends) {
    & (Join-Path $PSScriptRoot "setup-backends.ps1") -Profile $BackendProfile
}

$DestExe = Join-Path $env:USERPROFILE ".gemini\config\plugins\thz-rex\bin\thz-rex.exe"
$DoctorBin = if (Test-Path $DestExe) { $DestExe } else { $ReleaseExe }

Write-Host "[THZ-REX] Running doctor --e2e check..." -ForegroundColor Green
& $DoctorBin doctor --e2e
if ($LASTEXITCODE -ne 0) { throw "thz-rex doctor --e2e failed." }

Write-Host "[THZ-REX] Installation complete! Single binary: $DestExe" -ForegroundColor Green
