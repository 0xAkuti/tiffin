# Changelog

Tiffin spans four repositories: this one (CLI, bridge, docs), `tiffin-sdk`, `tiffin-apps`, and
xous-core branch `tiffin` (firmware). Dates are when the work landed; versions are the apps'.

## 2026-12-15

- **PQ Account** (`leanpq` 1.0.0, CLI 0.7.0): a post-quantum Ethereum smart account. The Dabao holds a
  leanSPHINCS key as ethereum/lean-sphincs specifies it and signs after a touch; `TiffinPqAccount` (ERC-4337,
  ERC-1271) checks it with lean-sphincs' verifier. `tiffin leanpq`, a PQ Account page in the web app and
  `tools/leanpq-demo`. The Dabao counts every signing request against the key's limit of 130,687. For test
  networks: the scheme is under audit.
- **Keccak chains of 20-byte nodes** (firmware 2026.12.15.1, tiffin-app `Keccak::run20`): a PQ Account
  signature in about 1.9 s, the key in about 11 s. On older firmware the app hashes those chains itself,
  more slowly.

## 2026-12-14

- **Apps can bring their own USB devices** (firmware 2026.12.13.6, SDK 0.3.0, CLI 0.6.0, manifest format 4):
  a keyboard, mouse, media keys, a smart card applet or a vendor HID interface, declared in the signed
  manifest and shown on the install screen. Apps built with SDK 0.2 need a rebuild. Unplug and plug in the
  Dabao after installing or removing such an app.
- **Touch for keyboard and mouse** (firmware 2026.12.13.6): a key press, click or pointer move goes out only
  within 10 s of a touch the app asked for, or while its 5-minute unlock is open. `tiffin lock` stops it.
- **New apps**: OpenPGP card and PIV card (GnuPG, OpenSC, SSH), Typer (types text or a new password after a
  touch, US layout), Mouse (draws shapes, keeps the computer awake) and Media keys.
- **USB devices** in `tiffin list`, the TUI and the web app's Dabao page: each device and the apps behind it.
- **App icons** (SDK 0.3.0, web app): an app can carry a small SVG icon and a tin colour.
- `tiffin firmware` shows the Dabao's state before checking for updates, and gives up the check after 5 s.
- **One firmware image** from 2026.12.13.2. The installed Security key and Ethereum apps select
  FIDO and Ledger support at startup. Existing signed packages work. With Ethereum installed,
  upgrading can change the USB identity of the entire Dabao. Select Tiffin Dabao again in the browser.
- The CLI and web manager show when to reconnect. Use `tiffin firmware update` for either old
  build. The separate wallet build and the CLI's `--build` option are retired.
- Bridge hosts need the updated `99-dabao.rules` for bench boards without a security key.

## 2026-12-12

- **Wallet keys stay in the key service** (firmware 2026.12.12.4, SDK, Ethereum 2.3.0, Nostr 1.1.0): apps get
  public keys, ECDSA and BIP340 signatures and ECDH from it (`wallet_public`, `wallet_sign`,
  `wallet_sign_schnorr`, `wallet_ecdh`), below a path their manifest names; no app ever holds a wallet key.
  `wallet_node` is gone, and apps built with it stop getting keys: update them. secp256k1 only so far.
- **The CLI asks before developer mode** (CLI 0.5.0): before installing firmware it asks the bootloader
  whether the Dabao is in developer mode already; if not, or if it doesn't say, you type `developer` to go
  on. `--yes` doesn't answer it. The manager already asked.
- **The Dabao's log on any build** (firmware 2026.12.12.3, CLI 0.5.0): `tiffin doctor --log` reads the
  last 8 KiB of log lines, signed by a paired computer. Release builds have no console, so this is where
  their logs go.
- **A hold for installs** (firmware 2026.12.12.2, CLI 0.5.0, web app): a new app, an update that asks for
  more permissions or wallet paths, an older version loaded into RAM, and removing an app with wallet
  paths all need a 2-second hold of PB1. An update that asks for nothing new still needs no touch. The CLI
  and web app ask for the hold before sending.
- **One app per wallet path**: the Dabao refuses to install or start an app whose wallet path is the same
  as, above or below another app's on the same curve. `tiffin-evil` also tries other apps' wallets
  (42 attacks).
- **Release and bench firmware** (firmware 2026.12.12.1): release builds have no console, no USB serial port
  and no simulated touches; a build with the console is a bench build, and the CLI, TUI and web app warn
  that it isn't for real keys. `tools/firmware-release` reads the version, build and profile from the image
  and refuses bench builds.

## 2026-12-10

- **Free memory as the Dabao counts it** (CLI 0.4.1, web app): RAM kept for running apps up to their
  declared limits no longer shows as free; the web app's bar shows it striped per app, and `tiffin usage`
  has an UP TO column. Free is what a new app could be given.
- **Check your recovery phrase** (firmware 2026.12.10.1, CLI 0.4.0): `tiffin setup verify`, "Check phrase…" in the
  TUI and "Check" in the web app. The Dabao compares the phrase with its own after a touch and only says
  whether it matches; nothing changes. Older firmware is asked to update first.
- **Firmware versions are `YYYY.MM.DD.N`**, the date and that day's build number, so two builds of one day
  can't share a version; `tools/firmware-release` refuses a version listed with other bytes.
- **Wallet paths for any app and chain** (firmware 2026.12.10, SDK): an app names up to eight branches of
  the recovery phrase in its manifest, signed with the rest, on secp256k1 (BIP32: Bitcoin, Ethereum, Nostr,
  ...), ed25519 (SLIP-10: Solana, Aptos, Sui, Stellar, NEAR, ...) or P-256 (SLIP-10: NEO, Flow, ...):
  `wallets = ["m/84'/0'", "ed25519:m/44'/501'"]`, and gets their keys with `app.wallet_node(curve, path)`.
  Any purpose and coin, 2 to 6 steps, every one hardened: new chains and standards need no firmware.
  The CLI, TUI and web install screens name each path from one list of coins and purposes
  (`Bitcoin accounts (SegWit)`, `Solana accounts`, `Derived seeds`), marked sensitive, with the path;
  paths not on it are flagged.
- **One manifest format** (format 3, 464 bytes, always with the wallet paths). The `wallet-eth` and
  `wallet-nostr` permissions are gone (eth and nostr name `m/44'/60'` and `m/44'/1237'`); apps built
  before are refused and are rebuilt, and the store starts empty once (store format 6), keys and data kept.

## 2026-12-09

- **A post-quantum account in the web app**: send ETH and call contracts (functions from Sourcify, several
  calls at once) from the Dabao's smart account on any EVM chain, with a browser wallet paying the gas and
  paid back at the chain's own prices (Sepolia by default). The contracts have the same addresses everywhere.
- **Ethereum apps with the post-quantum account** (WalletConnect, written for the page without the SDK):
  apps' transactions, batches, messages and typed data, each signed by the Dabao after a touch; messages
  checked by the account (EIP-1271, ERC-6492 before it exists).
- **On Sepolia itself**: the contracts are deployed there, and the demo, the page and an app over WalletConnect
  were run on it with the board. The wallet is now paid back 96-103% (it submits at the operation's fees).
- **A cleaner Ethereum PQ page**: the account and its balance first, Send and Apps apart. Apps are heard on
  every page of the site, wait at the top of this one, and several sends from an app can go in one operation.
- **Notifications** when the Dabao waits for a touch, or an app for an approval, while you look at another tab.
- **`tools/ethpq-demo` on any chain** (`--rpc-url`), with those contracts.
- **Post-quantum signing in less RAM** (ethpq 1.5.0): 172 KiB at most, not 192.
- **A post-quantum SSH key** (ssh 1.3.0): `ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519) beside the
  Ed25519 key, for logins and git signatures with OpenSSH 10.6 and later; `tiffin ssh-agent` lists
  both, `--key --pq` prints it, and the web app's SSH page shows it. Its own ML-DSA-44, made for little
  memory: 160K of RAM, a signature in 30-70 ms on the device.

## 2026-12-08

- **Post-quantum signatures in about 2 seconds** (ethpq 1.4.1): the app prepares half of the next 16 in its spare time.
- **4.5 seconds unprepared** (ethpq 1.3.0): three BIO cores hash
  along and do whole chains of hashes by themselves; one core reads both touch pads.
- **Fix** (ethpq 1.3.0): a signature could end up in a request made while it was being checked.
- **Fix**: a finger already on PB1 when a request comes no longer approves it. It must be let go first.

## 2026-12-07

- **Post-quantum Ethereum** (ethpq 1.1.0): leanSPHINCS signatures (EIP-8141) in about 6 seconds,
  checked on a local chain by PQAI-Accounts' contract (`docs/ethpq.md`).
- **The SHA-3 engine**: firmware does Keccak for apps on the hash engine and the CPU at once; its DMA
  stays locked. Two BIO cores hash along.
- **Fix**: an app with threads could hang after a restart or an update.

## 2026-12-01

- **More apps at once.** Kept apps run their code in place from RRAM: the key service maps an
  app's read-only pages into it (new kernel call `MapCode`), so an app takes ~80 KiB of RAM
  instead of 190-300. The app store holds up to 16 apps in 1244 KiB (variable-size entries in
  runs of pages, a second range at the top of the apps region); `tiffin list` shows the RAM left.
- **Touches.** A tap approves, a double tap refuses (CTAP `OPERATION_DENIED` for websites); age
  2.3.0 asks for a touch per file key.
- **Touch windows** (age 2.4.0, ssh 1.2.0): a 2-second hold unlocks the app for 5 minutes on the
  device; `tiffin lock`, a double tap with nothing waiting, or the app ending locks again.
  `tiffin list` and the TUI show what is unlocked (`docs/touch.md`).
- **Post-quantum age** (age 2.2.0): ML-KEM-768 + X25519 recipients (`age1pq1`), checked against
  age 1.3.2.
- **SSH**: `ecdsa-sk` keys and git signing through the security key (checked by OpenSSH); the SSH
  key app 1.0.0 (Ed25519) and `tiffin ssh-agent`.
- **Malicious-app demo**: 34 of 34 attacks stopped, including the app store, app data and faked
  touches.
- **Fixes**: an app could panic the kernel by sending a page it didn't own; the RRAM driver
  overwrote the bytes around an unaligned write (upstream bug); the stored-app list overflowed a
  USB frame from 13 apps.
- Dev console `mem` (RAM per process), `press no`; docs `security.md`, `demo.md`.
- **hmac-secret** (fido 2.4.0): secrets for disk unlock (`systemd-cryptenroll`), password
  databases and WebAuthn `prf`, after a touch (`docs/fido.md`).
- App releases: fido 2.3.0 then 2.4.0, totp 2.2.0, age 2.3.0 then 2.4.0, ssh 1.1.0 then 1.2.0.

## 2026-11-30 – 2026-12-01

- Security key: passkeys with a PIN, device-bound credentials, credential management from the CLI.
- Device setup with recovery words, sealed app data backups; pairing computers with a hold.
- RAM limits per app, restarts of kept apps; the CLI and TUI rebuilt on one core; apps declare
  their computer side (commands, screens, adapters).

## 2026-11-26 – 2026-11-29

- The bridge for remote flashing and testing; reproducible firmware builds.
- App identity (developer key + app id), the key service, boot-time lockdown of hardware an app
  could use against the others.
- age app and `age-plugin-tiffin`; TOTP; the USB router; hot install; the owner-signed app store;
  the SDK, app repositories and installs by name; the first malicious-app demo (21 of 21).
