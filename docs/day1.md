# Day-1 checks

Status of the six checks in HANDOFF B5 that decide the plan. "Source" means read in
xous-core at `96ea02190b47568068e36793f96078f8274b035a` (dev, 2026-11-23); "board" means
confirmed on hardware through the bridge.

## Board under test

Reached through the bridge on 2026-11-27 (`tools/board console audit`):

- Dabao, stepping A0, factory boot1 `v0.10.0-61-g5397e1b48`, older than the `v0.10.2` tree we
  build. Its console has no `help`, `usb_speed` or `require-pq`.
- In-system keys generated, CM7 and JTAG fused off, no revocations, paranoid mode off,
  bootwait **enabled**, ID mode `SerialNumber`, primary boot partition.
- Next stage is checked against key 2 ("beta"). We can only sign with the developer key, so
  the first boot of our image increments the one-way counter `DEVELOPER_MODE`, and from then
  on boot0 and boot1 run `erase_secrets()` on **every** boot
  (`boot0/src/main.rs`, `boot1/src/secboot.rs`, `bao1x-hal/src/sigcheck.rs`). It overwrites
  the dabao `KEY_SLOTS` (`THE_FLAG_1, ROOT_SEED, RMA_KEY, NUISANCE_KEYS_0/1, CHAFF_KEYS`) with
  a constant, and boot1 stops fixing key ACLs. Neither the counter nor the factory secrets
  can be restored. This is expected for every developer board.
- **Design consequence:** on a developer board `ROOT_SEED` is a known constant, so the Bao
  key service must not derive app keys from it. The app-key slot range (used by `AppKeyOp`)
  is not in `KEY_SLOTS` and is not erased. The key service should generate its own master
  secret there on first boot, in a slot whose ACL limits it to Fw0 (PID 3), and mix
  `DEVELOPER_MODE` into the KDF as upstream recommends. **Board test:** confirm that slot's
  ACL, and that it survives a reset.
- Confirmed after the first flash and a replug: the audit shows `Next stage: key 3/3 (dev )`,
  `Erase proof: erased` and `== IN DEVELOPER MODE ==`. The boot0 and boot1 partition hashes
  are unchanged from the factory audit, and `boot` from the boot1 console brings Xous back.
- Stock dabao-console has no reboot command. Bao's build adds `reboot` (SoC reset through
  the hal-service's suspend/resume server); with bootwait on, the board is back in boot1
  about 8 s later. With `xous_reboot_cmd = reboot` in the gate, an apps-only flash starting
  from Xous takes 42 s end to end, without anyone at the board.

| # | Check | Status | Answer so far |
| --- | --- | --- | --- |
| 1 | Build and flash OS + detached apps | **board: done** | Pinned build; 6063 blocks flashed over serial in 80 s, boots to Xous without a button |
| 2 | `MapMemory` of claimed regions | source: refused | First come, first served; claimed → `MemoryInUse` |
| 3 | BIO / DMA reach other memory | source: **likely hole** | hal-service sets BIO DMA windows for any caller |
| 4 | Key store from a Xous process | **board: PID 3 confirmed** | `keystore` is PID 3 / ASID 3; stock keystore has no caller auth |
| 5 | USB CDC from an app, sharing | source: one port, one listener | Needs the USB router; usb service also lets any app inject keystrokes |
| 6 | SRAM budget | **board: done** | 1064 KiB of 2 MiB used by stock dabao-console; ~0.9 MiB left for Bao |

## 1. Build

- The dev machine has no C compiler, and xous-core's own Dockerfile pins Rust 1.93.0, which
  is too old for current `dev` (`AtomicUsize::try_update`, rust-lang/rust#135894).
- `tools/xous-build` runs `cargo xtask` in `docker/xous-build.Dockerfile`:
  `rust:1.98.1-slim-trixie` by digest plus the `betrusted-io/rust` `1.98.1.2` Xous sysroot,
  sha256-pinned. The image also needs `git`, because signing derives the version with
  `git describe` (here `v0.10.2-229-g96ea02190`).
- `tools/xous-build dabao dabao-console --no-timestamp --kernel-feature debug-proc` succeeds:
  about 5 minutes cold, under a minute incremental.

  | Artifact | Blocks | Address range |
  | --- | --- | --- |
  | `loader.uf2` | 489 | `0x60060000`–`0x6007e800` |
  | `xous.uf2` | 4419 | `0x6009fd00`–`0x601b3f00` |
  | `apps.uf2` | 1155 | `0x602ffd00`–`0x60347f00` |

  All blocks carry family `0xa7d76373` and pass the gate's checks. Through the gate and the
  real `uf2send.py` against the simulated board, the concatenated 6063-block bundle uploads
  and boots in 63 s. Real USB timing is still to be measured.
- Detached apps: the image holds one detached app (dabao-console); a second app is next.

## 2. Mapping someone else's physical memory

`kernel/src/mem.rs` `claim_release_move()`: every page of main RAM and of each "extra
region" (the MMIO list the loader passes in) has one owner PID.

- A page owned by another PID → `MemoryInUse`. Aliasing is allowed only within the same PID.
- A free RAM page is zeroed before it's handed over (`syscall.rs`, MapMemory).
- Addresses outside the tracked regions → `BadAddress`.
- There is **no per-process policy**: any process may claim any *unclaimed* MMIO page.
  Isolation of a peripheral therefore depends on a trusted service claiming it first.
  The key service must claim everything it relies on at startup, before apps run.

**Board test (malicious app):** map `HW_COREUSER_BASE`, the RRAM key/data slot area,
`HW_BIO_BDMA_BASE` and a page another app owns; expect `MemoryInUse` for all four.

## 3. BIO and DMA

- `bao1x-hal-service` maps the BIO control page (`HW_BIO_BDMA_BASE`) and the four IMEMs at
  startup (`services/bao1x-hal-service/src/servers/bio.rs`), so apps can't map them directly.
  Apps get only FIFO pages, through core handles.
- But the hal-service is a **confused deputy**: its BIO server loads code from any client,
  and `BioOp::DmaWindows` writes any caller-supplied physical base/bounds into
  `SFR_FILTER_BASE_n` / `SFR_FILTER_BOUNDS_n` with no check of the caller or the range
  (`libs/bao1x-hal/src/bio_hw.rs:609`).
- So an app can likely load a BIO program and point BIO DMA at the keystore's RAM pages.
  This is the biggest isolation hole found so far.

**Board test:** a malicious app loads a BIO program that DMA-reads a page owned by another
process into a FIFO. If it works, the fix is a policy in the hal-service's BIO server (only
an allowlisted PID may set DMA windows, or windows are clamped to the caller's own pages).
That's an upstreamable fix, and smaller than a kernel change.

Not yet checked: UDMA. It is also owned by the hal-service and appears to target IFRAM only.

## 4. Key store

Hardware:

- Baochip-1x has a **COREUSER** block: a LUT from the CPU's current ASID (= Xous PID) to one
  of four hardware users (Boot0, Boot1, Fw0, Fw1). Key/data slot ACLs in RRAM are checked
  against that user in hardware.
- On silicon, boot1's `seal_boot1_keys()` (`bao1x-boot/boot1/src/secboot.rs`) maps
  **PID 3 → Fw0 (trusted)** and everything else → Fw1, inverts privilege so even the kernel
  is untrusted, and sets the one-way `PROTECT` bit.
- `TRUSTED_PID = 3` is meant to be the `keystore` service. So key-slot secrecy against other
  processes is enforced by silicon, not just by the MMU. Only an ASID-forging exploit in
  machine mode (kernel or bootloader) gets around it.
- (`loader/src/platform/bao1x/bao1x.rs` has a different table, but it is compiled only for
  `verilator-only` simulation, not for the board.)

Software (`services/keystore`, the baosec platform is used for dabao too):

- Opcodes: `AesOracle`, `AesKwp`, `Ephemeral`, `Get/SetFlags`, `Bootwait`, `IsDeveloper`,
  `Inc/GetOneWayCounter`, `AppKeyOp` (feature `app-keys`), `EnsureSwapEncryption`.
- **No caller authentication.** `AppKeyOp` reads and writes raw 32-byte app keys by index for
  any process; the "guard" is a constant. Any process can toggle bootwait.
- Xous gives servers an unforgeable caller identity: the kernel puts the sender PID in every
  message envelope (`kernel/src/syscall.rs:268`, `MessageSender::pid()`), and the kernel
  tracks process names from the image.

**Consequence for the design:** the Bao key service should live *in* the PID-3 trusted
process (extend or replace the keystore) rather than be another client of it. Then:

1. Hardware: only PID 3 can read slots (COREUSER).
2. Software: PID 3 derives per-app keys and answers each caller only for its own namespace,
   keyed on `msg.sender.pid()`. The PID → app id table comes from the signed app bundle.
3. Apps get handles and operations, never raw keys; the raw-key `AppKeyOp` is not exposed to apps.

**Board test:** read the boot log line `keystore: my PID is N` and confirm N == 3 on the
dabao image. If not, slot ACLs are protecting the wrong process.

## 5. USB CDC from an app

Source: done; board test pending.

- `usb-bao1x` presents one composite device (CDC serial + HID keyboard + FIDO/U2F) for all
  of Xous. There is **one CDC port and one serial listener at a time**: `SerialHookAscii`,
  `SerialHookBinary` or `SerialHookConsole`; a second hook is rejected ("Double-listener").
  By default dabao-console holds the console hook.
- So apps can't share the port directly. Bao needs the **USB router** from the plan: one
  process holds `SerialHookBinary`, speaks a framed protocol to the host CLI, and forwards
  each frame to the target app by IPC.
- **Same confused-deputy pattern:** `usb-bao1x` registers its name with unlimited
  connections and doesn't check callers. Any app can hook serial, or call
  `SendString`/`SendKeyCode` and **type keystrokes into the host**. Xous's standard
  defence is a connection limit at name registration (`register_name(name, Some(n))`) so
  that only boot-time services get a connection. Bao should do this for usb, keystore and
  hal-service, and give apps access only through the router and the key service.
- The suspend/resume server (`_Suspend/resume manager_`, in `bao1x-hal-service`) is also
  registered with unlimited connections, so any process can reset the chip
  (`RebootRequest` + `RebootSocConfirm`). That's denial of service, not key access, but it
  belongs on the same lock-down list.
- FIDO (`U2fTx`, `U2fRxDeferred`) and HIDv2 report ops exist, which helps the FIDO2 stretch.

## 6. Memory budget

Measured on the board (`tools/board console test freemem` / `test proc`, stock
`dabao dabao-console` image, 2026-11-27). SRAM is 2 MiB (`HW_SRAM_MEM_LEN`).

| PID | Process | RAM | Connections |
| --- | --- | --- | --- |
| 1 | kernel | 136 KiB | 0/32 |
| 2 | xous-ticktimer | 96 KiB | 5/32 |
| 3 | keystore | 96 KiB | 5/32 |
| 4 | xous-log | 80 KiB | 3/32 |
| 5 | xous-names | 72 KiB | 2/32 |
| 6 | usb-bao1x | 168 KiB | 7/32 |
| 7 | bao1x-hal-service | 292 KiB | 16/32 |
| 8 | dabao-console (detached app) | 124 KiB | 10/32 |
| | **total** | **1064 KiB** | |

About 0.9 MiB is left, less the loader's page tables. A minimal Rust Xous process costs
70 to 100 KiB, so Bao has room for the key service, the USB router and roughly six small
apps, or fewer if dabao-console is dropped from the release image. There is no swap on dabao.
PIDs match ASIDs, so COREUSER's PID 3 mapping applies to the keystore as built.
