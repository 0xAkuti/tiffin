"""APDUs to the Dabao's eth app through the development bridge, for `ledgerjs.js` (board runs of
test_eth.py): one hex APDU per line on stdin, the hex reply (data and status word) per line on
stdout.

    apdu_bridge.py frames|ledger BOARD [yes|no]

`frames`: as USB router frames to io.github.0xakuti.tiffin.eth (any firmware). `ledger`: in Ledger's HID
framing through the gate's `ledger` verb (firmware built with ledger-compat). Before each APDU
that waits for a touch, the dev console simulates one (`press`, or `press no` with `no`).
"""
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import tiffinlib  # noqa: E402

APP_ID = "io.github.0xakuti.tiffin.eth"


def needs_touch(apdu):
    cla, ins, p1 = apdu[0], apdu[1], apdu[2]
    return cla == 0xE0 and (ins in (0x04, 0x08, 0x0C) or (ins == 0x02 and p1 == 1))


def ledger_reports(apdu):
    body, out, seq = struct.pack(">H", len(apdu)) + apdu, b"", 0
    while body:
        r = b"\x01\x01\x05" + struct.pack(">H", seq) + body[:59]
        out += r + bytes(64 - len(r))
        body, seq = body[59:], seq + 1
    return out


def ledger_reply(hexline):
    raw = bytes.fromhex(hexline)
    n = struct.unpack(">H", raw[5:7])[0]
    data = raw[7:64] + b"".join(raw[i + 5:i + 64] for i in range(64, len(raw), 64))
    return data[:n]


def main():
    mode, board, answer = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "yes")
    t = tiffinlib.Transport(f"board:{board}")
    # the first console line after a boot arrives behind echoed boot output and is lost: spend
    # it on a harmless command (PROGRESS revisit 110)
    subprocess.run([board, "console", "ver"], capture_output=True, timeout=60)
    for line in sys.stdin:
        apdu = bytes.fromhex(line.strip())
        if needs_touch(apdu):
            subprocess.run([board, "console", "press"] + (["no"] if answer == "no" else []),
                           capture_output=True, timeout=60)
        if mode == "frames":
            reply = t.request(APP_ID, apdu, 60)
        else:
            p = subprocess.run([board, "ledger"], input=ledger_reports(apdu), capture_output=True, timeout=120)
            out = [l for l in p.stdout.decode().split("\n") if l.startswith("LEDGER ")]
            if not out:
                sys.exit(f"ledger verb failed: {p.stdout.decode()[-300:]}")
            reply = ledger_reply(out[0][7:])
        print(reply.hex(), flush=True)


if __name__ == "__main__":
    main()
