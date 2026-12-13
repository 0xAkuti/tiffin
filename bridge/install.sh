#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dabao-bridge installer. HUMAN: review this file, then run on the board host:
#     sudo ./install.sh
# It is idempotent and never overwrites an existing gate.conf or authorized_keys.
# Undo with: sudo ./install.sh --uninstall
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
USER_NAME=dabao-bridge
GROUP_NAME=dabao
OPT=/opt/dabao-bridge
ETC=/etc/dabao-bridge
STATE=/var/lib/dabao-bridge
LOG=/var/log/dabao-bridge

die() { echo "install.sh: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"

if [ "${1:-}" = "--uninstall" ]; then
    rm -f /etc/ssh/sshd_config.d/dabao-bridge.conf
    rm -f /etc/udev/rules.d/99-dabao.rules /etc/udev/rules.d/99-dabao-hub.rules /etc/polkit-1/rules.d/99-dabao-pcsc.rules
    sshd -t && (systemctl try-reload-or-restart ssh 2>/dev/null || systemctl try-reload-or-restart sshd)
    udevadm control --reload
    userdel "$USER_NAME" 2>/dev/null || true
    groupdel "$GROUP_NAME" 2>/dev/null || true
    rm -rf "$OPT"
    echo "Removed user, rules, sshd drop-in and $OPT."
    echo "Left in place for you to inspect or delete: $ETC $STATE $LOG"
    exit 0
fi

# --- dependencies (checked, not installed: you choose how to install them) ---
missing=""
command -v python3 >/dev/null || missing="$missing python3"
# uf2send.py needs progressbar2 (it has progressbar.bar), not the old progressbar.
python3 -I -c "import serial" 2>/dev/null || missing="$missing pyserial"
python3 -I -c "import progressbar.bar" 2>/dev/null || missing="$missing progressbar2"
command -v sshd >/dev/null || [ -x /usr/sbin/sshd ] || missing="$missing openssh"
[ -z "$missing" ] || die "missing:$missing. Debian/Raspberry Pi OS: apt install python3-serial python3-progressbar2 openssh-server; Arch: pacman -S --needed python-pyserial python-progressbar openssh"
sshd_ver=$(/usr/sbin/sshd -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\.[0-9]*\).*/\1/p' | head -1)
echo "OpenSSH $sshd_ver (DisableForwarding needs 8.4 or newer)"

# --- user and group ---
getent group "$GROUP_NAME" >/dev/null || groupadd --system "$GROUP_NAME"
if ! getent passwd "$USER_NAME" >/dev/null; then
    # /bin/sh is needed because sshd runs ForceCommand via the login shell;
    # the command string is fixed by sshd_config, so the shell parses nothing
    # the client sends. Home is root-owned and not writable.
    useradd --system --gid "$GROUP_NAME" --home-dir "$OPT" \
        --no-create-home --shell /bin/sh "$USER_NAME"
fi
usermod --groups "" "$USER_NAME"      # only the primary group "dabao"
# No password login. '*' rather than passwd --lock: sshd refuses '!'-locked
# accounts even for keys when UsePAM is off.
usermod --password '*' "$USER_NAME"

# --- program files (root-owned, read-only to the bridge user) ---
install -d -o root -g root -m 0755 "$OPT" "$OPT/vendor"
install -o root -g root -m 0755 "$HERE/gate" "$OPT/gate"
install -o root -g root -m 0644 "$HERE/vendor/uf2send.py" "$OPT/vendor/uf2send.py"
install -o root -g root -m 0644 "$HERE/vendor/bio_loader.py" "$OPT/vendor/bio_loader.py"

# --- configuration (root-owned; the bridge user can read but not change it) ---
install -d -o root -g root -m 0755 "$ETC"
if [ -e "$ETC/gate.conf" ]; then
    install -o root -g root -m 0644 "$HERE/gate.conf" "$ETC/gate.conf.new"
    echo "Kept existing $ETC/gate.conf; new defaults in $ETC/gate.conf.new"
else
    install -o root -g root -m 0644 "$HERE/gate.conf" "$ETC/gate.conf"
fi
[ -e "$ETC/authorized_keys" ] || install -o root -g root -m 0644 /dev/null "$ETC/authorized_keys"

# --- state, spool, log (the only places the bridge user can write) ---
install -d -o "$USER_NAME" -g "$GROUP_NAME" -m 0700 "$STATE" "$STATE/spool"
install -d -o "$USER_NAME" -g "$GROUP_NAME" -m 0750 "$LOG"

# --- udev ---
install -o root -g root -m 0644 "$HERE/99-dabao.rules" /etc/udev/rules.d/99-dabao.rules
if [ ! -e /etc/udev/rules.d/99-dabao-hub.rules ]; then
    install -o root -g root -m 0644 "$HERE/99-dabao-hub.rules" /etc/udev/rules.d/99-dabao-hub.rules
fi
udevadm control --reload
udevadm trigger --subsystem-match=tty --subsystem-match=hidraw --action=add || true

# --- pcscd, for the `apdu` verb (optional: pcsclite, ccid, python-pyscard) ---
if [ -d /etc/polkit-1/rules.d ]; then
    install -o root -g root -m 0644 "$HERE/99-dabao-pcsc.rules" /etc/polkit-1/rules.d/99-dabao-pcsc.rules
fi
python3 -I -c "import smartcard" 2>/dev/null \
    || echo "Note: the apdu verb needs pcscd and pyscard. Arch: pacman -S --needed pcsclite ccid python-pyscard; systemctl enable --now pcscd.socket"

# --- sshd ---
install -d -m 0755 /etc/ssh/sshd_config.d
grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || die "/etc/ssh/sshd_config does not Include sshd_config.d/*.conf; add the Match block from sshd_dabao.conf by hand"
install -o root -g root -m 0644 "$HERE/sshd_dabao.conf" /etc/ssh/sshd_config.d/dabao-bridge.conf
sshd -t || die "sshd config test failed; NOT reloading. Fix, or remove /etc/ssh/sshd_config.d/dabao-bridge.conf"
# Debian names the unit ssh, Arch sshd. try-reload does nothing if sshd is stopped.
systemctl try-reload-or-restart ssh 2>/dev/null || systemctl try-reload-or-restart sshd
systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd \
    || echo "WARNING: sshd is not running. Enable it: systemctl enable --now sshd"

cat <<EOF

dabao-bridge installed.

Next steps (by hand):
 1. Add the agent's dedicated public key to $ETC/authorized_keys as ONE line:
      restrict,command="$OPT/gate" ssh-ed25519 AAAA... dabao-agent
    Revoke later by deleting that line.
 2. Plug in the Dabao, then check:  ls -l /dev/dabao   (group $GROUP_NAME, mode 0660)
 3. Optional power-cycle support: edit /etc/udev/rules.d/99-dabao-hub.rules and
    set port_disable_path in $ETC/gate.conf.
 4. Local smoke test:  sudo -u $USER_NAME env SSH_ORIGINAL_COMMAND=status $OPT/gate
EOF
