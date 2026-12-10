# Ethereum: the Dabao as a Ledger

The `eth` app (tiffin-apps `apps/eth`, `io.github.0xakuti.tiffin.eth`) holds an Ethereum account and
speaks **Ledger's Ethereum app protocol**. With firmware built with `ledger-compat`, the Dabao shows
up with Ledger's USB ids and a Ledger-style HID interface. Wallets that support a Ledger then
use it without knowing it's a Dabao: MetaMask, Rabby, Ambire, Frame, Foundry (`cast --ledger`).
Every signature waits for a touch of PB1; a touch of PC1 refuses ("rejected on the device").

```sh
tools/xous-build dabao dabao-console --no-timestamp --kernel-feature debug-proc --feature usb-bao1x/ledger-compat
tools/board flash-build                          # or flash the three UF2s locally
tiffin install eth
tiffin eth accounts                              # Ledger Live's first five; --path standard for MetaMask's
# MetaMask / Rabby: add a hardware wallet, choose Ledger, pick "Tiffin Dabao"
cast wallet address --ledger                     # the account at m/44'/60'/0'/0/0
cast send --ledger --rpc-url $RPC 0x... --value 0.01ether   # touch the Dabao
```

On Linux the browser and `cast` need access to the device: Ledger's udev rules (`2c97`), or
`tiffin doctor --udev-rule` for the Dabao's own ids.

## What it answers

| APDU | Command | Here |
| --- | --- | --- |
| `B0 01` | app name and version | "Ethereum" 1.9.18 |
| `E0 06` | configuration | blind signing allowed, 1.9.18 |
| `E0 02` | address of a BIP 32 path | P1 01 ("verify on device") waits for a touch |
| `E0 04` | sign a transaction (RLP in 255-byte chunks) | legacy and typed (EIP-2718), any size up to 1 MiB (hashed as it arrives: contract creation); a touch |
| `E0 08` | sign a personal message | any size; a touch |
| `E0 0C` P2 00 | sign EIP-712 from the domain and message hashes | a touch |
| `E0 0A 12 14 16 22-32 36-3A` | token, plugin, NFT, name, network and Safe account information for clear signing | accepted, ignored (no screen) |
| others (full EIP-712, challenge, EIP-7702 authorization, ETH 2, privacy) | | `6D00`, not supported |

- **Version 1.9.18** is just below the version (1.9.19) where wallets stream whole EIP-712
  messages to the device; below it they send the two hashes.
- **`v`** is as Ledger encodes it: the parity for typed transactions; for legacy ones the low
  byte of `chainId * 2 + 35 + parity` (Ledger's client restores the full value), or 27 + parity
  without a chain id; 27 + parity for messages. Signatures are RFC 6979 with low `s`, so for the
  same key they are byte for byte a Ledger's.
- **The HID framing**: 64-byte reports with channel, tag 5, sequence and the APDU length. Replies
  go back on the request's channel (WebHID picks a random one).
- **Over USB router frames** too, one APDU per frame (`usb-frames`), on any firmware: tests and
  tools reach the same code without the Ledger interface.

## Keys

The recovery phrase's own Ethereum accounts (app 2.0 and later): the key service gives the app the
branch `m/44'/60'` of the phrase's BIP39 seed (its manifest's wallet path, `app-identity.md`, "Wallet paths"), and
the app derives the path the wallet asks for below it, up to 10 steps. Paths outside the branch
are refused. So the addresses are the ones any wallet makes from the same phrase, and the
branch stays in the app's memory.

## Accounts

Wallets that use a Ledger offer two ways to number accounts:

| Path | Account N | Used by |
| --- | --- | --- |
| Ledger Live (the default here) | `m/44'/60'/N'/0/0` | Ledger Live; "Ledger Live" in MetaMask, Rabby and others |
| Standard (BIP 44) | `m/44'/60'/0'/0/N` | MetaMask's own accounts; "BIP44" or "Legacy" in wallets' Ledger options |

Account 0 is the same on both. `tiffin eth accounts`, the TUI and the web app's Ethereum page
list them without a touch: `--path ledger|standard`, `--first N`, `--count 1-10`.

```sh
tiffin eth accounts                     # 0-4, Ledger Live
tiffin eth accounts --path standard --first 5 --count 10
```

This is Tiffin's own request on the frames interface, not Ledger's protocol (`tiffin_request` in
`tiffin-ledger-eth`): `01`, the path (1 Ledger Live, 2 standard), the first account (u32le) and
how many (1-10). The answer is a status byte, then for each account its number (u32le), path and
`0x` address (EIP-55), each with a length byte. On the board, five accounts take about 7 s
through the bridge.

## The firmware side

Built with usb-bao1x `ledger-compat` (off by default):

- USB ids `2c97:5011` (Ledger, a Nano S Plus product id: wallets read the model from the high
  byte), manufacturer "Ledger", product "Tiffin Dabao".
- Interfaces as in the default build: 0 the frames interface, here with a Ledger's report
  descriptor (usage page `0xFFA0`, interface 0 as on a Ledger), 1 FIDO, 2 the console. The USB
  controller has four IN and four OUT endpoints (its `DEVCAP` reads 4/4), all taken, so the
  Ledger framing shares the frames interface: usb-bao1x `demux.rs` sends each report from the host
  to one side (a report continuing an APDU, by channel and the next sequence; a Tiffin frame,
  followed by its header's length; a sequence-0 report with tag 5 starts an APDU, which the start
  of a frame, "BF", can't look like). Replies go out whole through the frames queue. A wallet and
  a Tiffin program using the device at the same moment would see each other's replies.
- Ledger reports go to the one running app with the `ledger-hid` permission, like the FIDO
  interface (`fido.rs` `HidPort`). Without the feature `ledger_recv` answers `Denied`; the app
  then serves frames only.
- The bridge knows the build: `2c97:5011` counts as Xous, the udev rules name its interfaces
  (`/dev/dabao-ledger` is the frames interface too), and the `ledger` verb sends one APDU in Ledger's framing.

## Tests

- `tiffin-ledger-eth` (13): BIP 32 test vector 1; the "abandon ... about" address every wallet
  derives; EIP-155's example signature (same r and s); legacy, large chain id, no chain id,
  EIP-1559 in chunks; messages; EIP-712; refusals; bad input; HID framing; EIP-55 vectors.
- `tests/eth` (9): **Ledger's own client** (`@ledgerhq/hw-app-eth`, with the HID framing of
  `@ledgerhq/hw-transport-webhid` on a random channel) against the simulator (`eth_sim`), checked
  with **eth-account**: the address matches the mnemonic, personal and EIP-712 signatures recover
  to it, and four transactions (legacy chain 1, legacy Sepolia, EIP-1559 with 768 bytes of
  calldata, EIP-2930) come back as signed transactions eth-account attributes to it; with the
  touch refused every signature is `6985`.
- The bridge's `ledger` verb (4 gate tests).

On the board (eth 2.1.0: 11/11 over Ledger's framing, with two 20 KiB contract creations;
eth 2.0.0, accounts from the device's recovery phrase): `tests/eth` 9/9 over
Ledger's framing (ledger-compat build) and over frames (default build); on a board set up with
the test phrase, the address is the one eth-account derives from it (`TIFFIN_ETH_PHRASE=abandon`). Not yet tried in a browser or with `cast`.

## Not supported

- Full EIP-712 (the struct definitions and values streamed to the device), EIP-7702
  authorizations, ETH 2 keys, privacy operations, the generic clear-signing flow (app 1.13+).
- Showing anything: a touch approves what the wallet sent.
