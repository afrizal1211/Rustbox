#!/usr/bin/env sh
# Build and install RustBox on Linux.
#
# Usage:
#   sudo packaging/install-linux.sh            # install into /usr/local
#   packaging/install-linux.sh --system       # same, using sudo for install
#   packaging/install-linux.sh --user         # install into ~/.local
#   packaging/install-linux.sh --setcap       # grant CAP_NET_RAW
#   packaging/install-linux.sh --no-setcap    # skip CAP_NET_RAW
#
# When run under sudo the build runs as $SUDO_USER so cargo comes from the
# user's ~/.cargo and target/ stays user-owned.
set -eu
umask 022

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SYSTEM=0
SETCAP=0
NO_SETCAP=0
USER_INSTALL=0

for arg in "$@"; do
    case "$arg" in
        --system) SYSTEM=1 ;;
        --user) USER_INSTALL=1 ;;
        --setcap) SETCAP=1 ;;
        --no-setcap) NO_SETCAP=1 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" -eq 0 ] || [ "$SYSTEM" -eq 1 ]; then
    SYSTEM=1
fi
if [ "$USER_INSTALL" -eq 1 ]; then
    SYSTEM=0
fi
# System installs grant CAP_NET_RAW by default; --no-setcap opts out.
if [ "$SYSTEM" -eq 1 ] && [ "$NO_SETCAP" -eq 0 ]; then
    SETCAP=1
fi
if [ "$NO_SETCAP" -eq 1 ]; then
    SETCAP=0
fi

if [ "$SYSTEM" -eq 1 ]; then
    BIN_DIR="/usr/local/bin"
    APP_DIR="/usr/local/share/applications"
    ICON_DIR="/usr/local/share/icons/hicolor/scalable/apps"
    ICON_ROOT="/usr/local/share/icons/hicolor"
else
    BIN_DIR="${HOME}/.local/bin"
    APP_DIR="${HOME}/.local/share/applications"
    ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
    ICON_ROOT="${HOME}/.local/share/icons/hicolor"
fi

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

sudo_user_home() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
        if [ -n "$home" ]; then
            printf '%s' "$home"
            return
        fi
        eval printf '%s' "~$SUDO_USER"
    else
        printf '%s' "$HOME"
    fi
}

build() {
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        user_home="$(sudo_user_home)"
        # A previous root build leaves target/ unwritable for the user.
        if [ -e "$ROOT/target" ] && [ "$(stat -c '%u' "$ROOT/target")" -eq 0 ]; then
            echo "Fixing root-owned target/ for $SUDO_USER..."
            chown -R "$SUDO_USER" "$ROOT/target"
        fi
        echo "Building as $SUDO_USER..."
        sudo -u "$SUDO_USER" -H env \
            "PATH=$user_home/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
            cargo build --manifest-path "$ROOT/Cargo.toml" --release --bin rustbox
    else
        cargo build --manifest-path "$ROOT/Cargo.toml" --release --bin rustbox
    fi
}

build

# A user-local copy shadows /usr/local/bin in most PATH setups.
if [ "$SYSTEM" -eq 1 ]; then
    stale_bin="$(sudo_user_home)/.local/bin/rustbox"
    if [ -e "$stale_bin" ]; then
        echo "Removing stale user-local copy: $stale_bin"
        as_root rm -f "$stale_bin"
    fi
fi

as_root install -d -m 755 "$BIN_DIR" "$APP_DIR" "$ICON_DIR"
as_root install -m 755 "$ROOT/target/release/rustbox" "$BIN_DIR/rustbox"
as_root install -m 644 "$ROOT/packaging/rustbox.desktop" "$APP_DIR/rustbox.desktop"
as_root install -m 644 "$ROOT/packaging/rustbox.svg" "$ICON_DIR/rustbox.svg"

# setcap/getcap often live in /usr/sbin or /sbin, which user PATH omits.
CAP_PATH="/usr/sbin:/sbin:/usr/local/sbin:${PATH}"
SETCAP_BIN="$(PATH="$CAP_PATH" command -v setcap || true)"
GETCAP_BIN="$(PATH="$CAP_PATH" command -v getcap || true)"

if [ "$SETCAP" -eq 1 ]; then
    if [ -z "$SETCAP_BIN" ] || [ -z "$GETCAP_BIN" ]; then
        echo "error: setcap/getcap not found (install libcap / libcap-progs)" >&2
        exit 1
    fi

    as_root "$SETCAP_BIN" cap_net_raw+ep "$BIN_DIR/rustbox"
    if ! as_root "$GETCAP_BIN" "$BIN_DIR/rustbox" | grep -q cap_net_raw; then
        echo "error: cap_net_raw was not applied to $BIN_DIR/rustbox." >&2
        echo "       The filesystem may not support extended attributes" >&2
        echo "       (e.g. tmpfs, FAT, or some network mounts)." >&2
        exit 1
    fi
    echo "CAP_NET_RAW granted to $BIN_DIR/rustbox"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    as_root update-desktop-database "$APP_DIR" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    as_root gtk-update-icon-cache -f -t "$ICON_ROOT" || true
fi

echo "Installed RustBox to $BIN_DIR/rustbox"
