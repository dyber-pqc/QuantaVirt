# ===========================================================================
# QuantaVirt Guest Agent — Windows MSI Package Builder
# File: packaging/guest-agent/build-windows.ps1
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
# Builds the MSI installer for the QuantaVirt Guest Agent on Windows.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File packaging\guest-agent\build-windows.ps1
#
# Prerequisites:
#   - Rust toolchain (cargo, rustc)
#   - WiX Toolset v3.x (candle.exe, light.exe in PATH)
#     Or: dotnet tool install --global wix (WiX v4+)
#
# Output:
#   packaging\guest-agent\dist\quantavirt-guest-agent-1.0.0-x64.msi

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = (Resolve-Path "$ScriptDir\..\..").Path
$AgentSrc = "$ProjectRoot\tools\quantavirt-guest-agent"
$DistDir = "$ScriptDir\dist"
$Version = "1.0.0"

Write-Host "========================================"
Write-Host " QuantaVirt Guest Agent - MSI Builder"
Write-Host " Version: $Version"
Write-Host "========================================"
Write-Host ""

# Step 1: Build the Rust binary
Write-Host "[1/3] Building guest agent binary..."
Push-Location $AgentSrc
try {
    cargo build --release
} finally {
    Pop-Location
}

$Binary = "$AgentSrc\target\release\quantavirt-guest-agent.exe"
if (-not (Test-Path $Binary)) {
    Write-Error "Binary not found at $Binary"
    exit 1
}

$BinarySize = (Get-Item $Binary).Length / 1MB
Write-Host "  Binary size: $([math]::Round($BinarySize, 2)) MB"
Write-Host "  Binary path: $Binary"
Write-Host ""

# Create dist directory
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Step 2: Compile WiX source
Write-Host "[2/3] Compiling WiX installer..."

$WxsFile = "$ScriptDir\windows\quantavirt-guest-agent.wxs"
$WixobjFile = "$DistDir\quantavirt-guest-agent.wixobj"
$MsiFile = "$DistDir\quantavirt-guest-agent-$Version-x64.msi"
$BuildOutputDir = "$AgentSrc\target\release"

# Try WiX v3 (candle/light)
$Candle = Get-Command "candle.exe" -ErrorAction SilentlyContinue
$Light = Get-Command "light.exe" -ErrorAction SilentlyContinue

if ($Candle -and $Light) {
    Write-Host "  Using WiX Toolset v3"

    & candle.exe -nologo `
        -dBuildOutputDir="$BuildOutputDir" `
        -arch x64 `
        -out "$WixobjFile" `
        "$WxsFile"

    if ($LASTEXITCODE -ne 0) { Write-Error "candle.exe failed"; exit 1 }

    # Step 3: Link MSI
    Write-Host "[3/3] Linking MSI package..."

    & light.exe -nologo `
        -out "$MsiFile" `
        "$WixobjFile"

    if ($LASTEXITCODE -ne 0) { Write-Error "light.exe failed"; exit 1 }
} else {
    # Try WiX v4+ (dotnet tool)
    $WixDotnet = Get-Command "wix" -ErrorAction SilentlyContinue
    if ($WixDotnet) {
        Write-Host "  Using WiX v4+ (dotnet tool)"

        & wix build `
            -d BuildOutputDir="$BuildOutputDir" `
            -arch x64 `
            -o "$MsiFile" `
            "$WxsFile"

        if ($LASTEXITCODE -ne 0) { Write-Error "wix build failed"; exit 1 }
    } else {
        Write-Host ""
        Write-Host "  WARNING: WiX Toolset not found."
        Write-Host "  Install WiX v3: https://wixtoolset.org/releases/"
        Write-Host "  Or WiX v4+: dotnet tool install --global wix"
        Write-Host ""
        Write-Host "  Skipping MSI build. Binary available at:"
        Write-Host "    $Binary"
        Write-Host ""
        Write-Host "  To install manually on Windows guests:"
        Write-Host "    1. Copy quantavirt-guest-agent.exe to C:\Program Files\QuantaVirt\bin\"
        Write-Host "    2. Register as service:"
        Write-Host "       sc.exe create QuantaVirtGuestAgent binPath= `"C:\Program Files\QuantaVirt\bin\quantavirt-guest-agent.exe --foreground`" start= auto"
        Write-Host "       sc.exe start QuantaVirtGuestAgent"
        Write-Host ""
        exit 0
    }
}

# Verify output
if (Test-Path $MsiFile) {
    $MsiSize = (Get-Item $MsiFile).Length / 1MB
    Write-Host ""
    Write-Host "========================================"
    Write-Host " Build complete!"
    Write-Host " MSI: $MsiFile"
    Write-Host " Size: $([math]::Round($MsiSize, 2)) MB"
    Write-Host ""
    Write-Host " Install on Windows guest VMs with:"
    Write-Host "   msiexec /i quantavirt-guest-agent-$Version-x64.msi /quiet"
    Write-Host "========================================"
} else {
    Write-Error "MSI file not found at $MsiFile"
    exit 1
}
