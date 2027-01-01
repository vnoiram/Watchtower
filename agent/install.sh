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
INIT_SCRIPT=/etc/init.d/watchtower-agent
RC_LOG=/var/log/watchtower-agent.log
CACHE_DIR=/var/cache/watchtower-agent

usage() {
    cat <<'USAGE'
Usage: install.sh [--server-url URL] [--ca-file PATH] [--allow-reboot] [--reenroll]
                  [--operator-key FILE --grant-group NAME] [--allow-self-update]
       install.sh --uninstall

The enrollment token is read from standard input, only when the host is not yet enrolled.
--server-url is required for the first installation. Settings that are not given are kept;
to revoke the reboot permission, edit /etc/watchtower-agent/config.json.
With --operator-key the host only changes anything when a grant signed by that key permits it
for --grant-group; to stop requiring grants, remove operator_keys and grant_group from the config.
--allow-self-update lets the tower install newer agents signed by that key; to revoke it, remove
update_agent from allow_actions in the config.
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
operator_key=
grant_group=
allow_self_update=0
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
        --operator-key)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--operator-key needs a value"
            operator_key=$2
            shift
            ;;
        --grant-group)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--grant-group needs a value"
            grant_group=$2
            shift
            ;;
        --allow-self-update) allow_self_update=1 ;;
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

# A booted systemd wins; otherwise OpenRC tools mean OpenRC.
if [ -d /run/systemd/system ]; then
    init=systemd
elif command -v rc-service >/dev/null 2>&1; then
    init=openrc
elif command -v systemctl >/dev/null 2>&1; then
    init=systemd
else
    init=
fi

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
    if [ -e "$INIT_SCRIPT" ]; then
        rc-service --ifstarted watchtower-agent stop </dev/null ||
            echo "could not stop watchtower-agent" >&2
        rc-update del watchtower-agent default </dev/null || true
    fi
    remove_file "$UNIT_DIR/$TIMER"
    remove_file "$UNIT_DIR/$SERVICE"
    remove_file "$INIT_SCRIPT"
    remove_file "$RC_LOG"
    remove_file "$AGENT"
    remove_file "$AGENT.previous"
    remove_file "$PREFIX/.watchtower_agent.new"
    remove_file "$CONFIG"
    remove_file "$CA_COPY"
    remove_file "$STATE_DIR/credential"
    remove_file "$STATE_DIR/state.json"
    remove_file "$STATE_DIR/state.json.corrupt"
    remove_file "$STATE_DIR/lock"
    remove_file "$STATE_DIR/machine-id"
    # The private pacman database: downloaded indexes and a link to the system one.
    if [ -d "$CACHE_DIR/pacman" ]; then
        rm -rf -- "$CACHE_DIR/pacman"
        echo "removed $CACHE_DIR/pacman"
    fi
    remove_empty_dir "$CACHE_DIR"
    remove_empty_dir "$PREFIX"
    remove_empty_dir "$CONFIG_DIR"
    remove_empty_dir "$STATE_DIR"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload </dev/null || true
    fi
    echo "Uninstalled. Revoke the host on the tower as well."
    exit 0
fi

# openSUSE Leap and SLES keep python3 at 3.6 and ship newer interpreters next to it.
python=
for candidate in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 \
    /usr/bin/python3.11 /usr/bin/python3.10 /usr/bin/python3.9 /usr/bin/python3.8; do
    if [ -x "$candidate" ] &&
        "$candidate" -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
        python=$candidate
        break
    fi
done
[ -n "$python" ] || die "python3 3.8 or newer is required (/usr/bin/python3*)"
[ -n "$init" ] || die "systemd or OpenRC is required"
found=
for tool in apt-get dnf zypper pacman apk; do
    if command -v "$tool" >/dev/null 2>&1; then
        found=$tool
        break
    fi
done
[ -n "$found" ] || die "apt-get, dnf, zypper, pacman or apk is required"
# zypper reports are XML, and a newer Python can outrun an unpatched libexpat.
if [ "$found" = zypper ]; then
    "$python" -I -c 'import xml.parsers.expat' 2>/dev/null ||
        die "$python cannot load its XML parser; run: zypper update libexpat1"
fi

src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$init" = systemd ]; then
    service_files="systemd/$SERVICE systemd/$TIMER"
else
    service_files=openrc/watchtower-agent
fi
# shellcheck disable=SC2086 # a list of fixed names without spaces
for file in watchtower_agent.py $service_files; do
    [ -f "$src/$file" ] || die "missing $src/$file"
done
if [ ! -f "$CONFIG" ] && [ -z "$server_url" ]; then
    die "--server-url is required for the first installation"
fi
if [ -n "$ca_file" ] && [ ! -r "$ca_file" ]; then
    die "cannot read CA file: $ca_file"
fi
if [ -n "$operator_key" ] && [ ! -r "$operator_key" ]; then
    die "cannot read operator key file: $operator_key"
fi

install -d -m 0755 "$PREFIX" "$CONFIG_DIR"
install -d -m 0700 "$STATE_DIR"
install -m 0644 "$src/watchtower_agent.py" "$AGENT"
if [ "$init" = systemd ]; then
    install -d -m 0755 "$UNIT_DIR"
    install -m 0644 "$src/systemd/$SERVICE" "$UNIT_DIR/$SERVICE"
    sed -i "s|^ExecStart=/usr/bin/python3 |ExecStart=$python |" "$UNIT_DIR/$SERVICE"
    install -m 0644 "$src/systemd/$TIMER" "$UNIT_DIR/$TIMER"
else
    install -m 0755 "$src/openrc/watchtower-agent" "$INIT_SCRIPT"
    sed -i "s|^command=/usr/bin/python3\$|command=$python|" "$INIT_SCRIPT"
fi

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
if [ -n "$operator_key" ]; then
    set -- "$@" --operator-key "$operator_key"
fi
if [ -n "$grant_group" ]; then
    set -- "$@" --grant-group "$grant_group"
fi
if [ "$allow_self_update" -eq 1 ]; then
    set -- "$@" --allow-self-update
fi
if [ $# -gt 0 ] || [ ! -f "$CONFIG" ]; then
    "$python" -I -B "$AGENT" configure "$@"
fi

if [ "$reenroll" -eq 1 ]; then
    "$python" -I -B "$AGENT" enroll --force
elif [ ! -s "$STATE_DIR/credential" ]; then
    "$python" -I -B "$AGENT" enroll
else
    echo "Already enrolled; keeping the existing credential."
fi

if [ "$init" = systemd ]; then
    systemctl daemon-reload </dev/null
    systemctl enable --now "$TIMER" </dev/null
    echo "Installed. Check with: systemctl list-timers $TIMER"
else
    rc-update add watchtower-agent default </dev/null
    rc-service --ifstarted watchtower-agent restart </dev/null
    rc-service --ifstopped watchtower-agent start </dev/null
    echo "Installed. Check with: rc-service watchtower-agent status (log: $RC_LOG)"
fi
