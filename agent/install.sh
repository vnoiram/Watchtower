#!/bin/sh
# Install, upgrade or remove the Watchtower host agent.
set -eu

PREFIX=/opt/watchtower-agent
AGENT=$PREFIX/watchtower_agent.py
CONFIG_DIR=/etc/watchtower-agent
CONFIG=$CONFIG_DIR/config.json
CA_COPY=$CONFIG_DIR/ca.pem
STATE_DIR=/var/lib/watchtower-agent
UNIT_DIR=/etc/systemd/system
SERVICE=watchtower-agent.service
TIMER=watchtower-agent.timer

usage() {
    cat <<'USAGE'
Usage: install.sh [--server-url URL] [--ca-file PATH] [--allow-reboot] [--reenroll]
       install.sh --uninstall

The enrollment token is read from standard input, only when the host is not yet enrolled.
--server-url is required for the first installation. Settings that are not given are kept;
to revoke the reboot permission, edit /etc/watchtower-agent/config.json.
A unit listed in never_restart is not restarted, so when it runs outdated libraries the host
reports that a reboot is required (and reboots if that is allowed).
USAGE
}

die() {
    echo "install.sh: $*" >&2
    exit 1
}

server_url=
ca_file=
allow_reboot=0
reenroll=0
uninstall=0
while [ $# -gt 0 ]; do
    case $1 in
        --server-url)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--server-url needs a value"
            server_url=$2
            shift
            ;;
        --ca-file)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--ca-file needs a value"
            ca_file=$2
            shift
            ;;
        --allow-reboot) allow_reboot=1 ;;
        --reenroll) reenroll=1 ;;
        --uninstall) uninstall=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) die "unknown option: $1" ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || die "must be run as root"

remove_file() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        rm -f -- "$1"
        echo "removed $1"
    fi
}

remove_empty_dir() {
    if [ -d "$1" ]; then
        if rmdir -- "$1" 2>/dev/null; then
            echo "removed $1"
        else
            echo "kept $1 (it contains files this installer did not create)"
        fi
    fi
}

if [ "$uninstall" -eq 1 ]; then
    if command -v systemctl >/dev/null 2>&1; then
        if [ -e "$UNIT_DIR/$TIMER" ]; then
            systemctl disable --now "$TIMER" </dev/null || echo "could not disable $TIMER" >&2
        fi
        if [ -e "$UNIT_DIR/$SERVICE" ]; then
            systemctl stop "$SERVICE" </dev/null || echo "could not stop $SERVICE" >&2
        fi
    fi
    remove_file "$UNIT_DIR/$TIMER"
    remove_file "$UNIT_DIR/$SERVICE"
    remove_file "$AGENT"
    remove_file "$CONFIG"
    remove_file "$CA_COPY"
    remove_file "$STATE_DIR/credential"
    remove_file "$STATE_DIR/state.json"
    remove_file "$STATE_DIR/state.json.corrupt"
    remove_file "$STATE_DIR/lock"
    remove_empty_dir "$PREFIX"
    remove_empty_dir "$CONFIG_DIR"
    remove_empty_dir "$STATE_DIR"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload </dev/null || true
    fi
    echo "Uninstalled. Revoke the host on the tower as well."
    exit 0
fi

command -v python3 >/dev/null 2>&1 || die "python3 is required"
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' ||
    die "python3 3.8 or newer is required"
# The service unit runs this exact path.
[ -x /usr/bin/python3 ] || die "/usr/bin/python3 is required"
command -v systemctl >/dev/null 2>&1 || die "systemctl is required"
command -v apt-get >/dev/null 2>&1 || command -v dnf >/dev/null 2>&1 ||
    die "apt-get or dnf is required"

src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
for file in watchtower_agent.py "systemd/$SERVICE" "systemd/$TIMER"; do
    [ -f "$src/$file" ] || die "missing $src/$file"
done
if [ ! -f "$CONFIG" ] && [ -z "$server_url" ]; then
    die "--server-url is required for the first installation"
fi
if [ -n "$ca_file" ] && [ ! -r "$ca_file" ]; then
    die "cannot read CA file: $ca_file"
fi

install -d -m 0755 "$PREFIX" "$CONFIG_DIR" "$UNIT_DIR"
install -d -m 0700 "$STATE_DIR"
install -m 0644 "$src/watchtower_agent.py" "$AGENT"
install -m 0644 "$src/systemd/$SERVICE" "$UNIT_DIR/$SERVICE"
install -m 0644 "$src/systemd/$TIMER" "$UNIT_DIR/$TIMER"

set --
if [ -n "$server_url" ]; then
    set -- "$@" --server-url "$server_url"
fi
if [ -n "$ca_file" ]; then
    # Keep a private copy so the agent does not depend on the caller's path.
    if [ ! "$ca_file" -ef "$CA_COPY" ]; then
        install -m 0644 "$ca_file" "$CA_COPY"
    fi
    set -- "$@" --ca-file "$CA_COPY"
fi
if [ "$allow_reboot" -eq 1 ]; then
    set -- "$@" --allow-reboot
fi
if [ $# -gt 0 ] || [ ! -f "$CONFIG" ]; then
    python3 -I -B "$AGENT" configure "$@"
fi

if [ "$reenroll" -eq 1 ]; then
    python3 -I -B "$AGENT" enroll --force
elif [ ! -s "$STATE_DIR/credential" ]; then
    python3 -I -B "$AGENT" enroll
else
    echo "Already enrolled; keeping the existing credential."
fi

systemctl daemon-reload </dev/null
systemctl enable --now "$TIMER" </dev/null
echo "Installed. Check with: systemctl list-timers $TIMER"
