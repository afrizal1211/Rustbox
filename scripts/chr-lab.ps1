# Two-node RouterOS CHR lab for Windows.
# Requires qemu-system-x86_64, qemu-img, and a CHR image.
#   $env:CHR_IMG = "C:\images\chr-7.20.8.img"
# or place images\chr-<version>.img and set $env:CHR_VER (default 7.20.8).
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$ChrVer = if ($env:CHR_VER) { $env:CHR_VER } else { "7.20.8" }
$ChrImg = if ($env:CHR_IMG) { $env:CHR_IMG } else { Join-Path $Root "images\chr-$ChrVer.img" }
$Qemu = if ($env:QEMU) { $env:QEMU } else { "qemu-system-x86_64" }
$QemuImg = if ($env:QEMU_IMG) { $env:QEMU_IMG } else { "qemu-img" }
$Work = Join-Path $Root "target\chr-lab"

if (-not (Test-Path $ChrImg)) {
    throw "CHR image not found: $ChrImg (set `$env:CHR_IMG or place images\chr-$ChrVer.img)"
}
if (-not (Get-Command $Qemu -ErrorAction SilentlyContinue)) { throw "$Qemu not found" }
if (-not (Get-Command $QemuImg -ErrorAction SilentlyContinue)) { throw "$QemuImg not found" }
New-Item -ItemType Directory -Force -Path $Work | Out-Null

foreach ($node in "chr-gw", "chr-leaf") {
    $disk = Join-Path $Work "$node.qcow2"
    if (-not (Test-Path $disk)) {
        & $QemuImg create -q -f qcow2 -F raw -b $ChrImg $disk
    }
}

# Prefer WHPX when the Windows Hypervisor Platform feature is enabled.
# Any detection or startup failure falls back to TCG.
$script:Accel = @("-accel", "tcg")
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction Stop
    if ($feature.State -eq "Enabled") {
        $script:Accel = @("-accel", "whpx")
    }
} catch {
    $script:Accel = @("-accel", "tcg")
}
Write-Host "QEMU acceleration: $($script:Accel -join ' ')"

function Start-ChrNode {
    param([string[]]$Arguments, [string]$Name)

    $process = Start-Process $Qemu -ArgumentList ($script:Accel + $Arguments) -PassThru
    Start-Sleep -Seconds 2
    if ($process.HasExited) {
        Write-Warning "$Name did not start with $($script:Accel -join ' '); falling back to TCG"
        $script:Accel = @("-accel", "tcg")
        $process = Start-Process $Qemu -ArgumentList ($script:Accel + $Arguments) -PassThru
        Start-Sleep -Seconds 2
        if ($process.HasExited) {
            throw "$Name failed to start with WHPX or TCG"
        }
    }
    return $process
}

# chr-leaf is the transit listener; chr-gw connects to it.
$leafArgs = @(
    "-name", "chr-leaf", "-m", "512", "-smp", "2",
    "-drive", "file=$Work\chr-leaf.qcow2,if=ide,format=qcow2",
    "-netdev", "socket,id=transit,listen=127.0.0.1:19001",
    "-device", "e1000,netdev=transit,mac=52:54:00:12:34:12",
    "-netdev", "user,id=mgmt-leaf,hostfwd=tcp:127.0.0.1:28728-:8728,hostfwd=tcp:127.0.0.1:28291-:8291",
    "-device", "e1000,netdev=mgmt-leaf,mac=52:54:00:12:34:11",
    "-serial", "file=$Work\chr-leaf.log", "-display", "none"
)
$gwArgs = @(
    "-name", "chr-gw", "-m", "512", "-smp", "2",
    "-drive", "file=$Work\chr-gw.qcow2,if=ide,format=qcow2",
    "-netdev", "socket,id=transit,connect=127.0.0.1:19001",
    "-device", "e1000,netdev=transit,mac=52:54:00:12:34:02",
    "-netdev", "user,id=mgmt-gw,hostfwd=tcp:127.0.0.1:18728-:8728,hostfwd=tcp:127.0.0.1:18291-:8291,hostfwd=tcp:127.0.0.1:12222-:22",
    "-device", "e1000,netdev=mgmt-gw,mac=52:54:00:12:34:01",
    "-serial", "file=$Work\chr-gw.log", "-display", "none"
)

$leaf = $null
$gw = $null
try {
    $leaf = Start-ChrNode -Arguments $leafArgs -Name "chr-leaf"
    Start-Sleep -Seconds 2
    $gw = Start-ChrNode -Arguments $gwArgs -Name "chr-gw"

    Write-Host "CHR lab running (RouterOS $ChrVer)."
    Write-Host "  chr-gw   API :18728  Winbox :18291  SSH :12222"
    Write-Host "  chr-leaf API :28728  Winbox :28291"
    Write-Host "  transit  socket :19001"
    Write-Host "Press Ctrl+C to stop."

    $gw.WaitForExit()
} finally {
    if ($leaf -and -not $leaf.HasExited) { $leaf.Kill() }
    if ($gw -and -not $gw.HasExited) { $gw.Kill() }
}
