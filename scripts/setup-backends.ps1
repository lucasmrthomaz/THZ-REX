<#
.SYNOPSIS
    All-in-One (AIO) Backend Provisioner for THZ-REX.
.DESCRIPTION
    Downloads and extracts portable RE decompilers/tools into $env:THZ_REX_HOME\tools
    (or $env:USERPROFILE\.thz-rex\tools) so THZ-REX works out of the box without manual setup.
#>
[CmdletBinding()]
param(
    [ValidateSet("core", "full")]
    [string]$Profile = "core",
    [string[]]$Tools,
    [switch]$Force,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$RexHome = if ($env:THZ_REX_HOME) { $env:THZ_REX_HOME } else { Join-Path $env:USERPROFILE ".thz-rex" }
$ToolsDir = Join-Path $RexHome "tools"
New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null

$SelectedTools = if ($Tools -and $Tools.Count -gt 0) {
    $Tools | ForEach-Object { $_.ToLowerInvariant() }
} elseif ($Profile -eq "full") {
    @("rizin", "jadx", "wasm-tools", "ilspycmd", "ghidra", "jdk")
} else {
    @("rizin", "jadx", "wasm-tools", "ilspycmd")
}

function Get-GitHubReleaseAsset {
    param(
        [string]$Repo,
        [string]$Pattern
    )
    $Headers = @{ "User-Agent" = "THZ-REX-Installer" }
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
    $Asset = $Release.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
    if (-not $Asset) {
        throw "No release asset matching '$Pattern' found in $Repo."
    }
    return [PSCustomObject]@{
        Tag  = $Release.tag_name
        Name = $Asset.name
        Url  = $Asset.browser_download_url
        Size = [math]::Round($Asset.size / 1MB, 2)
    }
}

function Install-ZipTool {
    param(
        [string]$Name,
        [string]$Repo,
        [string]$Pattern
    )
    $Dest = Join-Path $ToolsDir $Name
    if ((Test-Path $Dest) -and -not $Force) {
        Write-Host "[THZ-REX AIO] '$Name' already provisioned at $Dest (use -Force to reinstall)." -ForegroundColor DarkGray
        return
    }
    $Asset = Get-GitHubReleaseAsset -Repo $Repo -Pattern $Pattern
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would download $Name ($($Asset.Tag)): $($Asset.Name) ($($Asset.Size) MB) -> $Dest" -ForegroundColor Yellow
        return
    }
    Write-Host "[THZ-REX AIO] Downloading $Name ($($Asset.Tag), $($Asset.Size) MB)..." -ForegroundColor Cyan
    $TmpZip = Join-Path ([System.IO.Path]::GetTempPath()) "thz_rex_$Name.zip"
    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "thz_rex_${Name}_extract"
    if (Test-Path $TmpDir) { Remove-Item -Recurse -Force $TmpDir }
    Invoke-WebRequest -Uri $Asset.Url -OutFile $TmpZip -UseBasicParsing
    Expand-Archive -Path $TmpZip -DestinationPath $TmpDir -Force
    if (Test-Path $Dest) { Remove-Item -Recurse -Force $Dest }
    Move-Item -Path $TmpDir -Destination $Dest
    Remove-Item -Force $TmpZip -ErrorAction SilentlyContinue
    Write-Host "[THZ-REX AIO] Installed '$Name' -> $Dest" -ForegroundColor Green
}

foreach ($Tool in $SelectedTools) {
    switch ($Tool) {
        "rizin" {
            Install-ZipTool -Name "rizin" -Repo "rizinorg/rizin" -Pattern "^rizin-windows-(static|shared64)-.*\.zip$"
        }
        "jadx" {
            Install-ZipTool -Name "jadx" -Repo "skylot/jadx" -Pattern "^jadx-[0-9.]+\.zip$"
        }
        "wasm-tools" {
            Install-ZipTool -Name "wasm-tools" -Repo "bytecodealliance/wasm-tools" -Pattern "x86_64-windows\.zip$"
        }
        "ghidra" {
            Install-ZipTool -Name "ghidra" -Repo "NationalSecurityAgency/ghidra" -Pattern "^ghidra_.*_PUBLIC_.*\.zip$"
        }
        "jdk" {
            if ((Get-Command java -ErrorAction SilentlyContinue) -and -not $Force) {
                Write-Host "[THZ-REX AIO] System Java already present; skipping portable JDK." -ForegroundColor DarkGray
            } else {
                Install-ZipTool -Name "jdk" -Repo "adoptium/temurin21-binaries" -Pattern "^OpenJDK21U-jdk_x64_windows_hotspot_.*\.zip$"
            }
        }
        "ilspycmd" {
            $Dest = Join-Path $ToolsDir "ilspycmd"
            if ((Test-Path (Join-Path $Dest "ilspycmd.exe")) -and -not $Force) {
                Write-Host "[THZ-REX AIO] 'ilspycmd' already provisioned at $Dest." -ForegroundColor DarkGray
            } elseif ($DryRun) {
                Write-Host "[DRY-RUN] Would install ilspycmd via 'dotnet tool install ilspycmd --tool-path $Dest'" -ForegroundColor Yellow
            } elseif (Get-Command dotnet -ErrorAction SilentlyContinue) {
                New-Item -ItemType Directory -Force -Path $Dest | Out-Null
                Write-Host "[THZ-REX AIO] Installing ilspycmd into $Dest..." -ForegroundColor Cyan
                & dotnet tool install ilspycmd --tool-path $Dest
            } else {
                Write-Warning "dotnet SDK not found; skipping ilspycmd."
            }
        }
        default {
            Write-Warning "Unknown AIO tool '$Tool'. Supported: rizin, jadx, wasm-tools, ilspycmd, ghidra, jdk."
        }
    }
}

$PluginExe = Join-Path $env:USERPROFILE ".gemini\config\plugins\thz-rex\bin\thz-rex.exe"
if ((Test-Path $PluginExe) -and -not $DryRun) {
    Write-Host "[THZ-REX AIO] Verifying backend detection via 'thz-rex.exe doctor'..." -ForegroundColor Cyan
    & $PluginExe doctor
}
