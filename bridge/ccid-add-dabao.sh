#!/bin/sh
# dabao-bridge: let pcscd's CCID driver take the Dabao's smart card reader.
#
# pcscd only gives a USB device to a driver whose Info.plist lists its vendor and product id,
# and the CCID driver's list (CCID src/supported_readers.txt) doesn't have the Dabao's yet. This
# adds them (1d50:6197, and 2c97:5011 in wallet mode) to the installed list, keeping a backup.
# A ccid package update replaces the file: run it again afterwards.
#
#   sudo ./ccid-add-dabao.sh          add the ids (again: no change)
#   sudo ./ccid-add-dabao.sh --undo   put the backup back
set -eu

PLIST=${CCID_PLIST:-/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist}
BACKUP="$PLIST.dabao-backup"

[ "$(id -u)" -eq 0 ] || { echo "run it with sudo" >&2; exit 1; }
[ -f "$PLIST" ] || { echo "no CCID driver at $PLIST (Arch: pacman -S --needed ccid)" >&2; exit 1; }

if [ "${1:-}" = "--undo" ]; then
    [ -f "$BACKUP" ] || { echo "no backup at $BACKUP: nothing to undo" >&2; exit 1; }
    cp -p "$BACKUP" "$PLIST" && rm -f "$BACKUP"
    echo "restored $PLIST"
else
    [ -f "$BACKUP" ] || cp -p "$PLIST" "$BACKUP"
    python3 - "$PLIST" <<'EOF'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as fh:
    p = plistlib.load(fh)
vids, pids, names = p["ifdVendorID"], p["ifdProductID"], p["ifdFriendlyName"]
have = {(v.lower(), q.lower()) for v, q in zip(vids, pids)}
added = 0
for vid, pid, name in (("0x1D50", "0x6197", "Baochip Dabao"), ("0x2C97", "0x5011", "Tiffin Dabao")):
    if (vid.lower(), pid.lower()) not in have:
        vids.append(vid); pids.append(pid); names.append(name)
        added += 1
if added:
    with open(path, "wb") as fh:
        plistlib.dump(p, fh)
print(f"{added} Dabao ids added to {path}" if added else f"{path} already lists the Dabao")
EOF
fi
# pcscd reads the list when it starts
systemctl try-restart pcscd.service 2>/dev/null || true
