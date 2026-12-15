#!/usr/bin/env sh
# Two-node RouterOS CHR lab: chr-gw and chr-leaf.
#
# Required: qemu-system-x86_64, qemu-img, and a RouterOS CHR image.
#   CHR_IMG=/path/to/chr.img scripts/chr-lab.sh
#
# Management endpoints:
#   chr-gw   Winbox 127.0.0.1:18291, API 127.0.0.1:18728
#   chr-leaf Winbox 127.0.0.1:28291, API 127.0.0.1:28728
# Transit:
#   chr-gw ether2 <-> chr-leaf ether2 over QEMU socket 127.0.0.1:19001
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CHR_IMG="${CHR_IMG:-$ROOT/images/routeros-chr.img}"
QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_IMG="${QEMU_IMG:-qemu-img}"
WORK="$ROOT/target/chr-lab"

if [ ! -f "$CHR_IMG" ]; then
    echo "error: CHR image not found: $CHR_IMG" >&2
    echo "Download a RouterOS CHR image from MikroTik and set CHR_IMG." >&2
    exit 1
fi
command -v "$QEMU" >/dev/null || { echo "error: $QEMU not found" >&2; exit 1; }
command -v "$QEMU_IMG" >/dev/null || { echo "error: $QEMU_IMG not found" >&2; exit 1; }

mkdir -p "$WORK"
for node in chr-gw chr-leaf; do
    [ -f "$WORK/$node.qcow2" ] || \
        "$QEMU_IMG" create -q -f qcow2 -F raw -b "$CHR_IMG" "$WORK/$node.qcow2"
done

# chr-gw listens on the transit socket; chr-leaf connects to it.
"$QEMU" -name chr-gw -m 512 -smp 2 \
    -drive "file=$WORK/chr-gw.qcow2,if=ide,format=qcow2" \
    -netdev "socket,id=transit,listen=127.0.0.1:19001" \
    -device "e1000,netdev=transit,mac=52:54:00:bb:10:01" \
    -netdev "user,id=mgmt-gw,hostfwd=tcp:127.0.0.1:18291-:8291,hostfwd=tcp:127.0.0.1:18728-:8728" \
    -device "e1000,netdev=mgmt-gw,mac=52:54:00:bb:00:01" \
    -serial "file:$WORK/chr-gw.log" -display none &
CHR_GW=$!

sleep 2
"$QEMU" -name chr-leaf -m 512 -smp 2 \
    -drive "file=$WORK/chr-leaf.qcow2,if=ide,format=qcow2" \
    -netdev "socket,id=transit,connect=127.0.0.1:19001" \
    -device "e1000,netdev=transit,mac=52:54:00:bb:10:02" \
    -netdev "user,id=mgmt-leaf,hostfwd=tcp:127.0.0.1:28291-:8291,hostfwd=tcp:127.0.0.1:28728-:8728" \
    -device "e1000,netdev=mgmt-leaf,mac=52:54:00:bb:00:02" \
    -serial "file:$WORK/chr-leaf.log" -display none &
CHR_LEAF=$!

trap 'kill "$CHR_GW" "$CHR_LEAF" 2>/dev/null || true' INT TERM
echo "CHR lab running."
echo "  chr-gw   API :18728  Winbox :18291"
echo "  chr-leaf API :28728  Winbox :28291"
echo "  transit  ether2 socket :19001"
echo "Ctrl+C to stop."
wait "$CHR_GW" "$CHR_LEAF"
