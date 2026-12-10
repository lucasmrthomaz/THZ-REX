<#
.SYNOPSIS
    Portable All-in-One installer for the THZ-REX Antigravity plugin (Pure Rust single binary).
.DESCRIPTION
    Builds thz-rex.exe in release mode, installs the Antigravity plugin bundle into
    $env:USERPROFILE\.gemini\config\plugins\thz-rex (zero Python dependency), and optionally
    provisions external RE backends into $env:USERPROFILE\.thz-rex\tools\.
    With -RegisterOpenCode, also registers thz-rex as an MCP server in
    $env:USERPROFILE\.config\opencode\opencode.jsonc (preserving existing mcp entries).
#>
[CmdletBinding()]
param(
    [switch]$SetupBackends,
    [ValidateSet("core", "full")]
    [string]$BackendProfile = "core",
    [switch]$SkipBuild,
    [switch]$RegisterOpenCode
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
$SameExe = (Test-Path $DestExe) -and ((Get-FileHash $ReleaseExe).Hash -eq (Get-FileHash $DestExe).Hash)
if (-not $SameExe) {
    try {
        Copy-Item -Force $ReleaseExe $DestExe
    } catch {
        Write-Warning "Could not overwrite running $DestExe (close active MCP server to update binary): $_"
    }
}

if ($SetupBackends) {
    & (Join-Path $PSScriptRoot "setup-backends.ps1") -Profile $BackendProfile
}

if ($RegisterOpenCode) {
    Write-Host "[THZ-REX] Registering thz-rex MCP in OpenCode config..." -ForegroundColor Cyan
    $OpenCodeDir = Join-Path $env:USERPROFILE ".config\opencode"
    $OpenCodeConfig = Join-Path $OpenCodeDir "opencode.jsonc"
    New-Item -ItemType Directory -Force -Path $OpenCodeDir | Out-Null

    $config = $null
    if (Test-Path $OpenCodeConfig) {
        try {
            $raw = Get-Content -Raw -Path $OpenCodeConfig
            # Strip // line comments and /* */ block comments for JSONC parsing (best-effort).
            $json = $raw -replace '(?m)^\s*//.*$', '' -replace '(?m)//[^"\r\n]*$', '' -replace '(?s)/\*.*?\*/', ''
            $config = $json | ConvertFrom-Json
        } catch {
            Write-Warning "[THZ-REX] Could not parse existing $OpenCodeConfig; backing up and reinitializing."
            Copy-Item -Force $OpenCodeConfig "$OpenCodeConfig.bak"
            $config = $null
        }
    }

    if ($null -eq $config) {
        $config = [pscustomobject]@{
            '$schema' = 'https://opencode.ai/config.json'
            'mcp'     = [pscustomobject]@{}
        }
    }

    # Ensure top-level "mcp" object exists, preserving existing entries.
    $mcpProp = $config.PSObject.Properties['mcp']
    if ($null -eq $mcpProp -or $null -eq $config.mcp) {
        $config | Add-Member -NotePropertyName 'mcp' -NotePropertyValue ([pscustomobject]@{}) -Force
    }

    $thzRex = [pscustomobject]@{
        type    = 'local'
        enabled = $true
        command = @('cmd', '/c', '%USERPROFILE%\.gemini\config\plugins\thz-rex\bin\thz-rex.exe', 'mcp')
    }
    $config.mcp | Add-Member -NotePropertyName 'thz-rex' -NotePropertyValue $thzRex -Force

    $config | ConvertTo-Json -Depth 20 | Set-Content -Path $OpenCodeConfig -Encoding UTF8
    Write-Host "[THZ-REX] OpenCode MCP registered at $OpenCodeConfig (mcp.thz-rex, existing mcp entries preserved)." -ForegroundColor Green
}

Write-Host "[THZ-REX] Running doctor check..." -ForegroundColor Green
& $DestExe doctor
Write-Host "[THZ-REX] Installation complete! Single binary: $DestExe" -ForegroundColor Green
