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

Write-Host "Installed RustBox to $Destination"
Write-Host "Note: this Windows build has no packet-capture code and does not"
Write-Host "require Npcap/Packet.dll. Layer-2 (MAC-Telnet/RoMON raw) discovery"
Write-Host "is unavailable in the Windows build; IP-based Winbox and API"
Write-Host "connections and UDP neighbor discovery work normally."
