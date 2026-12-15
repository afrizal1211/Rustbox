#!/usr/bin/env sh
# Grant CAP_NET_RAW to the RustBox binary so Layer 2 MAC discovery and
# MAC-Telnet raw Ethernet access work without running as root.
#
# Usage: packaging/setup-l2-caps.sh [path-to-binary]
# Default binary: target/release/rustbox-ui
# Remove with: sudo setcap -r <binary>
set -eu

BINARY="${1:-target/release/rustbox-ui}"

if [ ! -f "$BINARY" ]; then
    echo "error: $BINARY not found; build it first (cargo build --release)" >&2
    exit 1
fi

if ! command -v setcap >/dev/null 2>&1; then
    echo "error: setcap not found; install libcap / libcap-progs" >&2
    exit 1
fi

RESOLVED="$(readlink -f "$BINARY")"
sudo setcap cap_net_raw+ep "$RESOLVED"
echo "CAP_NET_RAW granted to $RESOLVED"
getcap "$RESOLVED" || true
