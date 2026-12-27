#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Runs a command against a private headless sway and D-Bus session, with scratch
# home and XDG directories and in-memory settings. Nothing of the real desktop
# session or the user's files is reachable through the environment it sets. The
# private bus stands in for the system bus too, so that the fake fprintd and
# logind of the tests are the only ones there are.
set -u

T=$(mktemp -d "${TMPDIR:-/tmp}/cipher-headless.XXXXXX") || exit 90
mkdir -m 700 "$T/run"
mkdir "$T/home" "$T/config" "$T/data" "$T/cache" "$T/state"
echo 'xwayland disable' > "$T/sway.conf"
# A bus with no service directories, so that nothing installed on the system is
# started by D-Bus activation.
cat > "$T/bus.conf" <<BUS
<busconfig>
  <type>session</type>
  <listen>unix:dir=$T/run</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
BUS

# The desktop's own value usually names the user's Flatpak exports, which GTK's
# file chooser and icon theme read.
XDG_DATA_DIRS=/usr/local/share:/usr/share
export XDG_DATA_DIRS
# Nowhere, so that sway and whatever starts before the private bus cannot reach
# the system bus either. Sway is not told of the session bus.
DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/no-system-bus"
export DBUS_SYSTEM_BUS_ADDRESS

env -u DISPLAY -u WAYLAND_DISPLAY -u SWAYSOCK -u DBUS_SESSION_BUS_ADDRESS \
    XDG_RUNTIME_DIR="$T/run" \
    HOME="$T/home" \
    WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman \
    sway -c "$T/sway.conf" >"$T/sway.log" 2>&1 &
SWAY=$!

SOCKET=
tries=0
while [ $tries -lt 100 ]; do
    for candidate in "$T"/run/wayland-*; do
        [ -S "$candidate" ] && SOCKET=${candidate##*/}
    done
    [ -n "$SOCKET" ] && break
    tries=$((tries + 1))
    sleep 0.1
done

if [ -z "$SOCKET" ]; then
    cat "$T/sway.log" >&2
    status=90
else
    env -u DISPLAY -u LANGUAGE -u LC_ALL -u LC_MESSAGES \
        -u http_proxy -u https_proxy -u all_proxy \
        -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
        CIPHER_HEADLESS="$T" LANG=en_US.UTF-8 HOME="$T/home" \
        XDG_RUNTIME_DIR="$T/run" XDG_CONFIG_HOME="$T/config" \
        XDG_DATA_HOME="$T/data" XDG_CACHE_HOME="$T/cache" XDG_STATE_HOME="$T/state" \
        WAYLAND_DISPLAY="$SOCKET" GDK_BACKEND=wayland GDK_DEBUG=no-portals \
        ADW_DISABLE_PORTAL=1 GTK_A11Y=none GSK_RENDERER=cairo \
        GSETTINGS_BACKEND=memory GIO_USE_VFS=local \
        CIPHER_PKCS11_LIB="$T/no-pkcs11.so" \
        dbus-run-session --config-file="$T/bus.conf" -- sh -c \
        'DBUS_SYSTEM_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS; export DBUS_SYSTEM_BUS_ADDRESS; exec "$@"' \
        sh "$@"
    status=$?
fi

kill "$SWAY" 2>/dev/null
wait "$SWAY" 2>/dev/null
rm -rf "$T"
exit $status
