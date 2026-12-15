# Build and install RustBox on Windows.
# Usage: powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found; install Rust from https://rustup.rs"
}

Write-Host "Building RustBox..."
cargo build --release --bin rustbox

$Destination = Join-Path $env:LOCALAPPDATA "Programs\RustBox"
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
Copy-Item "target\release\rustbox.exe" (Join-Path $Destination "rustbox.exe") -Force
Copy-Item "packaging\rustbox.ico" (Join-Path $Destination "rustbox.ico") -Force

$StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $StartMenu "RustBox.lnk"
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = Join-Path $Destination "rustbox.exe"
$Shortcut.IconLocation = Join-Path $Destination "rustbox.ico"
$Shortcut.Description = "MikroTik Winbox-style client"
$Shortcut.Save()

if (Get-Service -Name "npcap" -ErrorAction SilentlyContinue) {
    Write-Host "Npcap service found: Layer 2 discovery available when run as Administrator."
} else {
    Write-Warning "Npcap is not installed. Install it from https://npcap.com for Layer 2 MAC discovery."
}

Write-Host "Installed RustBox to $Destination"
