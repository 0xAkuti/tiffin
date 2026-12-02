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


def tx_length(b):
    """A transaction's total length from its start: a type byte below 0x80, then an RLP list."""
    t = 1 if b[0] < 0x80 else 0
    first = b[t]
    if first >= 0xf8:
        n = first - 0xf7
        return t + 1 + n + int.from_bytes(b[t + 1:t + 1 + n], "big")
    return t + 1 + first - 0xc0


class Touches:
    """Which APDUs wait for a touch: an address to confirm, EIP-712, and the chunk that completes
    a transaction or a personal message (the app answers the chunks before it at once). One
    simulated press per wait: presses add up on the device and expire 30 s after the last."""

    def __init__(self):
        self.left = 0  # bytes of the transaction or message still to come

    def needs(self, apdu):
        cla, ins, p1, data = apdu[0], apdu[1], apdu[2], apdu[5:]
        if cla != 0xE0:
            return False
        if ins in (0x02, 0x0C):
            return ins == 0x0C or p1 == 1
        if ins not in (0x04, 0x08):
            return False
        if p1 == 0:
            data = data[1 + 4 * data[0]:]
            if ins == 0x08:
                self.left, data = struct.unpack(">I", data[:4])[0], data[4:]
            else:
                self.left = tx_length(data)
        self.left -= len(data)
        return self.left <= 0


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
    touches = Touches()
    for line in sys.stdin:
        apdu = bytes.fromhex(line.strip())
        if touches.needs(apdu):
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
