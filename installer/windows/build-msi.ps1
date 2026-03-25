# ===========================================================================
# QuantaVirt MSI Installer Build Script
# File: installer/windows/build-msi.ps1
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
# Builds the QuantaVirt MSI installer for Windows x64.
#
# Prerequisites:
#   - Rust toolchain (cargo)
#   - WiX Toolset v4+ (wix CLI) or v3 (candle.exe / light.exe)
#
# Usage:
#   .\build-msi.ps1                       # Build MSI
#   .\build-msi.ps1 -SkipBuild            # Skip Rust build, use existing binaries
#   .\build-msi.ps1 -SignCert "MyCert"    # Sign the MSI with a code signing cert
#

param(
    [switch]$SkipBuild,
    [string]$SignCert = "",
    [string]$Version = "1.2.0"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..\..") | Select-Object -ExpandProperty Path
$StagingDir = Join-Path $ScriptDir "dist"
$ConfigStagingDir = Join-Path $StagingDir "config"
$WxsFile = Join-Path $ScriptDir "quantavirt.wxs"
$OutputMsi = Join-Path $ScriptDir "quantavirt-$Version.msi"

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  QuantaVirt MSI Installer Build" -ForegroundColor Cyan
Write-Host "  Version: $Version" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

# -----------------------------------------------------------------------
# Step 1: Check for WiX Toolset
# -----------------------------------------------------------------------
Write-Host "[1/5] Checking for WiX Toolset..." -ForegroundColor Yellow

$WixFound = $false
$WixV4 = $false

# Try WiX v4+ CLI
try {
    $wixVersion = & wix --version 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  Found WiX CLI: $wixVersion" -ForegroundColor Green
        $WixFound = $true
        $WixV4 = $true
    }
} catch {
    # WiX v4 CLI not found
}

# Try WiX v3 (candle.exe)
if (-not $WixFound) {
    $candlePath = Get-Command "candle.exe" -ErrorAction SilentlyContinue
    if ($candlePath) {
        Write-Host "  Found WiX v3: $($candlePath.Source)" -ForegroundColor Green
        $WixFound = $true
    }
}

# Check common WiX v3 install locations
if (-not $WixFound) {
    $wixPaths = @(
        "${env:ProgramFiles(x86)}\WiX Toolset v3.14\bin\candle.exe",
        "${env:ProgramFiles(x86)}\WiX Toolset v3.11\bin\candle.exe",
        "${env:ProgramFiles}\WiX Toolset v3.14\bin\candle.exe"
    )
    foreach ($p in $wixPaths) {
        if (Test-Path $p) {
            Write-Host "  Found WiX v3 at: $p" -ForegroundColor Green
            $env:PATH = "$env:PATH;$(Split-Path $p)"
            $WixFound = $true
            break
        }
    }
}

if (-not $WixFound) {
    Write-Host "  ERROR: WiX Toolset not found." -ForegroundColor Red
    Write-Host "  Install WiX v4: dotnet tool install --global wix" -ForegroundColor Red
    Write-Host "  Or install WiX v3: https://wixtoolset.org/releases/" -ForegroundColor Red
    exit 1
}

# -----------------------------------------------------------------------
# Step 2: Build Rust components
# -----------------------------------------------------------------------
if (-not $SkipBuild) {
    Write-Host "[2/5] Building Rust components (release)..." -ForegroundColor Yellow
    Push-Location $RepoRoot

    try {
        & cargo build --workspace --release --exclude quantavirt-gui
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ERROR: Cargo build failed with exit code $LASTEXITCODE" -ForegroundColor Red
            exit 1
        }
        Write-Host "  Build complete." -ForegroundColor Green
    } finally {
        Pop-Location
    }
} else {
    Write-Host "[2/5] Skipping Rust build (--SkipBuild)" -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------
# Step 3: Stage binaries and config
# -----------------------------------------------------------------------
Write-Host "[3/5] Staging binaries to $StagingDir..." -ForegroundColor Yellow

# Create staging directories
New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
New-Item -ItemType Directory -Path $ConfigStagingDir -Force | Out-Null

$ReleaseDir = Join-Path $RepoRoot "target\release"

# Map of binary names to their expected source filenames
$Binaries = @{
    "quantavirt.exe"         = "quantavirt.exe"
    "quantacenterd.exe"      = "quantacenterd.exe"
    "quantavirt-agent.exe"   = "quantavirt-agent.exe"
    "quantavirt-gui.exe"     = "quantavirt-gui.exe"
    "quantavirt-keytool.exe" = "quantavirt-keytool.exe"
    "quantavirt-img.exe"     = "quantavirt-img.exe"
}

$MissingBinaries = @()
foreach ($bin in $Binaries.GetEnumerator()) {
    $src = Join-Path $ReleaseDir $bin.Value
    $dst = Join-Path $StagingDir $bin.Key
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination $dst -Force
        $size = [math]::Round((Get-Item $dst).Length / 1MB, 1)
        Write-Host "  Staged: $($bin.Key) (${size} MB)" -ForegroundColor Green
    } else {
        Write-Host "  WARNING: $($bin.Value) not found at $src" -ForegroundColor DarkYellow
        $MissingBinaries += $bin.Key
    }
}

# Stage config files
$ConfigFiles = @(
    @{ Src = "tools\quantacenter\config\quantacenter.toml"; Dst = "quantacenter.toml" },
    @{ Src = "tools\quantavirt-agent\config\agent.toml";    Dst = "agent.toml" }
)

foreach ($cfg in $ConfigFiles) {
    $src = Join-Path $RepoRoot $cfg.Src
    $dst = Join-Path $ConfigStagingDir $cfg.Dst
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination $dst -Force
        Write-Host "  Staged config: $($cfg.Dst)" -ForegroundColor Green
    } else {
        # Create a placeholder config if the source does not exist
        Write-Host "  WARNING: Config $($cfg.Src) not found, creating placeholder" -ForegroundColor DarkYellow
        "# QuantaVirt default configuration`n# Edit this file after installation." | Out-File -FilePath $dst -Encoding utf8
    }
}

if ($MissingBinaries.Count -gt 0) {
    Write-Host ""
    Write-Host "  Note: $($MissingBinaries.Count) binary(ies) missing. The MSI may fail to build." -ForegroundColor DarkYellow
    Write-Host "  Missing: $($MissingBinaries -join ', ')" -ForegroundColor DarkYellow
}

# -----------------------------------------------------------------------
# Step 4: Build MSI
# -----------------------------------------------------------------------
Write-Host "[4/5] Building MSI installer..." -ForegroundColor Yellow

Push-Location $ScriptDir
try {
    if ($WixV4) {
        # WiX v4+: single 'wix build' command
        & wix build $WxsFile -o $OutputMsi
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ERROR: WiX build failed with exit code $LASTEXITCODE" -ForegroundColor Red
            exit 1
        }
    } else {
        # WiX v3: candle (compile) then light (link)
        $WixObj = Join-Path $ScriptDir "quantavirt.wixobj"
        & candle.exe -nologo -arch x64 -o $WixObj $WxsFile
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ERROR: candle.exe failed with exit code $LASTEXITCODE" -ForegroundColor Red
            exit 1
        }
        & light.exe -nologo -ext WixUIExtension -o $OutputMsi $WixObj
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ERROR: light.exe failed with exit code $LASTEXITCODE" -ForegroundColor Red
            exit 1
        }
        # Clean up intermediate object
        Remove-Item -Path $WixObj -ErrorAction SilentlyContinue
    }
    Write-Host "  MSI built: $OutputMsi" -ForegroundColor Green
} finally {
    Pop-Location
}

# -----------------------------------------------------------------------
# Step 5: Code signing (optional)
# -----------------------------------------------------------------------
if ($SignCert -ne "") {
    Write-Host "[5/5] Signing MSI with certificate '$SignCert'..." -ForegroundColor Yellow

    $signtoolPath = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if (-not $signtoolPath) {
        # Try Windows SDK paths
        $sdkPaths = @(
            "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe",
            "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.0.19041.0\x64\signtool.exe"
        )
        foreach ($p in $sdkPaths) {
            if (Test-Path $p) {
                $signtoolPath = @{ Source = $p }
                break
            }
        }
    }

    if ($signtoolPath) {
        $tool = if ($signtoolPath -is [hashtable]) { $signtoolPath.Source } else { $signtoolPath.Source }
        & $tool sign /n $SignCert /t "http://timestamp.digicert.com" /fd sha256 $OutputMsi
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  MSI signed successfully." -ForegroundColor Green
        } else {
            Write-Host "  WARNING: Signing failed (exit code $LASTEXITCODE). MSI is unsigned." -ForegroundColor DarkYellow
        }
    } else {
        Write-Host "  WARNING: signtool.exe not found. Install Windows SDK to sign packages." -ForegroundColor DarkYellow
    }
} else {
    Write-Host "[5/5] Skipping code signing (no -SignCert provided)" -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------
# Done
# -----------------------------------------------------------------------
Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  Build complete!" -ForegroundColor Cyan
Write-Host "  MSI: $OutputMsi" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
