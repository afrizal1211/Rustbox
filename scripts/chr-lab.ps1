# Two-node RouterOS CHR lab for Windows.
# Requires qemu-system-x86_64 and a CHR image: $env:CHR_IMG = "C:\images\chr.img"
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$ChrImg = if ($env:CHR_IMG) { $env:CHR_IMG } else { Join-Path $Root "images\routeros-chr.img" }
$Qemu = if ($env:QEMU) { $env:QEMU } else { "qemu-system-x86_64" }
$Work = Join-Path $Root "target\chr-lab"

if (-not (Test-Path $ChrImg)) { throw "CHR image not found: $ChrImg" }
if (-not (Get-Command $Qemu -ErrorAction SilentlyContinue)) { throw "$Qemu not found" }
New-Item -ItemType Directory -Force -Path $Work | Out-Null

$common1 = @("-name","chr-lab-1","-m","512","-smp","2",
  "-drive","file=$Work\node1.qcow2,if=ide",
  "-netdev","user,id=mgmt1,hostfwd=tcp:127.0.0.1:18291-:8291,hostfwd=tcp:127.0.0.1:18728-:8728",
  "-device","e1000,netdev=mgmt1,mac=52:54:00:bb:00:01",
  "-netdev","socket,id=l2,listen=127.0.0.1:12001",
  "-device","e1000,netdev=l2,mac=52:54:00:bb:10:01",
  "-serial","file:$Work\node1.log","-display","none")
$common2 = @("-name","chr-lab-2","-m","512","-smp","2",
  "-drive","file=$Work\node2.qcow2,if=ide",
  "-netdev","user,id=mgmt2,hostfwd=tcp:127.0.0.1:18292-:8291,hostfwd=tcp:127.0.0.1:18729-:8728",
  "-device","e1000,netdev=mgmt2,mac=52:54:00:bb:00:02",
  "-netdev","socket,id=l2,connect=127.0.0.1:12001",
  "-device","e1000,netdev=l2,mac=52:54:00:bb:10:02",
  "-serial","file:$Work\node2.log","-display","none")

# Create overlays if absent.
foreach ($node in 1,2) {
    $disk = Join-Path $Work "node$node.qcow2"
    if (-not (Test-Path $disk)) {
        & qemu-img create -q -f qcow2 -F raw -b $ChrImg $disk
    }
}

$p1 = Start-Process $Qemu -ArgumentList $common1 -PassThru
Start-Sleep -Seconds 2
$p2 = Start-Process $Qemu -ArgumentList $common2 -PassThru
Write-Host "CHR lab running. Winbox :18291 / :18292. Press Ctrl+C to stop."
try { $p1.WaitForExit(); $p2.WaitForExit() } finally { $p1.Kill(); $p2.Kill() }
