#!/usr/bin/env sh
# Two-node RouterOS CHR lab with management forwards and a shared L2 link.
#
# Required: qemu-system-x86_64, qemu-img, and a RouterOS CHR image.
#   CHR_IMG=/path/to/chr.img scripts/chr-lab.sh
# Management ports:
#   node1 Winbox 127.0.0.1:18291, API 127.0.0.1:18728
#   node2 Winbox 127.0.0.1:18292, API 127.0.0.1:18729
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
for node in 1 2; do
    [ -f "$WORK/node$node.qcow2" ] || \
        "$QEMU_IMG" create -q -f qcow2 -F raw -b "$CHR_IMG" "$WORK/node$node.qcow2"
done

# Shared L2 segment: node1 listens, node2 connects.
"$QEMU" -name chr-lab-1 -m 512 -smp 2 \
    -drive "file=$WORK/node1.qcow2,if=ide,format=qcow2" \
    -netdev "user,id=mgmt1,hostfwd=tcp:127.0.0.1:18291-:8291,hostfwd=tcp:127.0.0.1:18728-:8728" \
    -device "e1000,netdev=mgmt1,mac=52:54:00:bb:00:01" \
    -netdev "socket,id=l2,listen=127.0.0.1:12001" \
    -device "e1000,netdev=l2,mac=52:54:00:bb:10:01" \
    -serial "file:$WORK/node1.log" -display none &
NODE1=$!

sleep 2
"$QEMU" -name chr-lab-2 -m 512 -smp 2 \
    -drive "file=$WORK/node2.qcow2,if=ide,format=qcow2" \
    -netdev "user,id=mgmt2,hostfwd=tcp:127.0.0.1:18292-:8291,hostfwd=tcp:127.0.0.1:18729-:8728" \
    -device "e1000,netdev=mgmt2,mac=52:54:00:bb:00:02" \
    -netdev "socket,id=l2,connect=127.0.0.1:12001" \
    -device "e1000,netdev=l2,mac=52:54:00:bb:10:02" \
    -serial "file:$WORK/node2.log" -display none &
NODE2=$!

trap 'kill "$NODE1" "$NODE2" 2>/dev/null || true' INT TERM
echo "CHR lab running. Winbox: :18291 / :18292. Ctrl+C to stop."
wait "$NODE1" "$NODE2"
