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
- **Design consequence:** on a developer board `ROOT_SEED` is a known constant, so the Tiffin
  key service must not derive app keys from it. The app-key slot range (used by `AppKeyOp`)
  is not in `KEY_SLOTS` and is not erased. The key service should generate its own master
  secret there on first boot, in a slot whose ACL limits it to Fw0 (PID 3), and mix
  `DEVELOPER_MODE` into the KDF as upstream recommends.
- **Board (tiffin-probe, 2026-11-27):** the app-key slots' hardware ACL is `raw=0`, i.e.
  `PartitionAccess::Open` ("disables ... all other security controls"). COREUSER does not
  protect them at all. A value written through `AppKeyOp` survives a SoC reset and boot1's
  `erase_secrets()`. So the slots persist, but the key service must set a Fw0-only ACL on its
  master-secret slot itself before relying on it.
- Confirmed after the first flash and a replug: the audit shows `Next stage: key 3/3 (dev )`,
  `Erase proof: erased` and `== IN DEVELOPER MODE ==`. The boot0 and boot1 partition hashes
  are unchanged from the factory audit, and `boot` from the boot1 console brings Xous back.
- Stock dabao-console has no reboot command. Tiffin's build adds `reboot` (SoC reset through
  the hal-service's suspend/resume server); with bootwait on, the board is back in boot1
  about 8 s later. With `xous_reboot_cmd = reboot` in the gate, an apps-only flash starting
  from Xous takes 42 s end to end, without anyone at the board.

Board answers come from `tiffin-probe`, an unprivileged detached app (PID 9) on the xous-core
`tiffin` branch, triggered by the console command
`probe [map|keys|keys-write|usb|bio|pl230|sce|all]`.

| # | Check | Status | Answer |
| --- | --- | --- | --- |
| 1 | Build and flash OS + detached apps | **board: done** | Pinned build; 6063 blocks flashed over serial in 80 s, boots to Xous without a button |
| 2 | `MapMemory` of claimed regions | **board: hole, closed** | Claimed pages are refused, but 15 of 30 sensitive ranges are unclaimed, including the whole crypto engine and its DMA |
| 3 | BIO / DMA reach other memory | **board: two holes, closed** | App read the console's 32-byte heap secret twice: through BIO DMA windows granted by the hal-service, and by driving the unclaimed SCE DMA itself. Any process can translate any other's addresses (`VirtToPhysPid`) |
| 4 | Key store from a Xous process | **board: no caller auth, closed** | PID 3 confirmed; any app reads/writes app keys, uses the wrap oracle; app slots are ACL `Open` |
| 5 | USB CDC from an app, sharing | **board: shared, unchecked, closed** | Any app connects to usb, writes into the console's CDC stream; one listener only |
| 6 | SRAM budget | **board: done** | 1064 KiB used by stock dabao-console; a small std app costs 88 KiB; ~0.9 MiB left |

Section 7 describes the lockdown that closes the holes in checks 2-5, rerun on the board.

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
- Detached apps: `tools/xous-build dabao dabao-console tiffin-probe ...` builds two;
  `apps.uf2` grows to 1811 blocks. An apps-only reflash from Xous takes 49 s, hands-free.

## 2. Mapping someone else's physical memory

`kernel/src/mem.rs` `claim_release_move()`: every page of main RAM and of each "extra
region" (the MMIO list the loader passes in) has one owner PID.

- A page owned by another PID → `MemoryInUse`. Aliasing is allowed only within the same PID.
- A free RAM page is zeroed before it's handed over (`syscall.rs`, MapMemory).
- Addresses outside the tracked regions → `BadAddress`.
- There is **no per-process policy**: any process may claim any *unclaimed* MMIO page.
  Isolation of a peripheral therefore depends on a trusted service claiming it first.
  The key service must claim everything it relies on at startup, before apps run.

**Board (`probe map`):** each range mapped and unmapped at once, nothing written.

| Result | Ranges |
| --- | --- |
| Refused, in use | RRAM data slots, app-key slots and their ACLs (keystore); TRNG; RRAM controller; BIO control, imem, FIFO0; UDMA control, IFRAM0; log UART; IOX; susres; sysctrl, AO sysctrl |
| **Mapped, unclaimed** | **PL230 DMA, MDMA, SCE DMA**; SCE global, AES, PKE, hash; COREUSER; BIO FIFO1-3; USB device (`0x50200000`); watchdog; mailbox; RRAM boot0 |

- Owned pages are refused (`MemoryInUse`), as the source says. SRAM sampled every 64 KiB:
  18 pages in use (refused), 14 free and handed over zeroed.
- The real problem is what nobody claims. The SCE's DMA is free for any app to map and
  program, and it reads any physical address (section 3, confirmed). The PL230 is also
  unclaimed but currently harmless: its clock is gated off at boot (`clocks.rs`: `HCLKGR`
  "mdma off") and only the hal-service owns `sysctrl`. Its registers ignore writes
  (`master_enable` stays 0, `CTRLBASEPTR` reads back 0). MDMA is only the PL230's request
  router. Both still belong on the claim list, in case a later service enables that clock.
- Any app can drive AES/PKE/hash directly, and map the watchdog (reset) and mailbox.
- COREUSER maps, but `protect=1`: boot1 locked it. Read back: `control=3 status=181
  map_lo=04030201 map_hi=00070605 uservalue=3ffef`. Whether a write is really ignored is
  untested.
- Fix direction: a boot-time service (the Tiffin key service, or an early "claimer") maps every
  sensitive range before any app runs. This needs no kernel change.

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

**Board (`probe bio`), confirmed:** the probe claims a core and FIFO1/2 through the
hal-service (granted), loads a 44-byte program that reads physical addresses, and asks for
DMA windows over all of SRAM and the RRAM slot area (granted, no check).

- Before the request, BIO reads of SRAM and RRAM return `0` (filtered). After, they return
  real data (`61000000: 184004d7 ...`, `60000000: 3000006f ...`).
- The console put a random 32-byte secret in its own heap and gave the probe only its first
  word. The probe searched 2 MiB of SRAM in 42 ms and returned the full secret from
  `0x610987d8`. **An unprivileged app reads another process's memory.**
- The same path read the app-key slot ACLs (`raw=0`, Open) and slot contents.
- The probe parks the windows on one NULL-region page afterwards; the API cannot close them.
- Fix: a policy in the hal-service's BIO server. Only an allowlisted PID may set DMA windows,
  or windows are clamped to pages the caller owns. That's upstreamable and smaller than a
  kernel change.
- Side note: dabao-console's BIO loader claims a core and FIFO0 at boot, and keeps its BIO
  code in app-key indices 0..123: the app-key range is one shared namespace.

Not yet checked: UDMA. It is also owned by the hal-service and appears to target IFRAM only.

**Address discovery.** The dabao kernel is built with `v2p`. `VirtToPhysPid`
(`kernel/src/syscall.rs:1204`, `arch/riscv/mem.rs` `virt_to_phys_pid`) switches to any
target PID's page tables for any caller and returns the frame. So an app can turn another
process's virtual address into the physical address a DMA engine needs. The kernel returns
the page frame only; the caller adds the offset.

**Board (`probe sce`), confirmed: the crypto engine's DMA reads any memory.** No service
claims the SCE in this image and its clock is on. From the public RTL
(`baochip-1x/rtl/modules/crypto_top/rtl`): the general channel copies between an AXI address
and a segment of the SCE's RAM (`scedma.sv`; func 0 = AXI to segment, 1 = back; start =
`0xa5` to `SFR_SCHSTART_AR`). The AXI address is `axstart + 4*i` with no check in any mode
(`scedma_amba.sv`). Segment access rules apply only in secure mode (`sce.sv`,
`scedma_ac.sv`); the board reports `scemode=0`.

- The console sent the virtual address of its secret (not the secret). The probe translated
  it with `VirtToPhysPid` (`20001798` in PID 8 → `61098798`), copied 8 words into the unused
  PKE input segment, then into its own page, and returned the full secret. No service was
  asked for anything.
- Fix: a boot-time service claims the SCE ranges (global, DMA, AES, PKE, hash, segment RAM).
  The Tiffin key service is the natural owner, since it may want the engine for its own crypto.
  Separately, `v2p` should be limited to the calling process, or compiled out.

**Board (`probe pl230`):** mapped, but the engine is clock-gated; no transfer happens.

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

**Consequence for the design:** the Tiffin key service should live *in* the PID-3 trusted
process (extend or replace the keystore) rather than be another client of it. Then:

1. Hardware: only PID 3 can read slots (COREUSER).
2. Software: PID 3 derives per-app keys and answers each caller only for its own namespace,
   keyed on `msg.sender.pid()`. The PID → app id table comes from the signed app bundle.
3. Apps get handles and operations, never raw keys; the raw-key `AppKeyOp` is not exposed to apps.

Board: `test proc` shows `keystore` as PID 3 / ASID 3. `probe keys` from PID 9:

- `AppKeyOp` read of indices 0-3 and 1535: returned (all zero). 1536 (out of range): denied.
- `AppKeyOp` write to 1535: accepted, and the value survives a SoC reset.
- `get_ephemeral_key`: returns the 24-byte key (currently zero) to any caller.
- `wrap_key`: works for any caller. The server ignores the domain string (`store.rs`
  `aes_kwp`) and wraps under the one master key, so every app shares a wrap key. It also
  `expect()`s on errors, so a bad request can crash the keystore.

## 5. USB CDC from an app

Board (`probe usb`): an app connects to usb, keystore, BIO and susres without restriction,
and `serial_send` puts a line straight into the console's CDC stream (seen in the gate
output). Not tried on purpose: keystroke injection (it would type into the board host) and
serial hooks (they would cut off the remote console until a reboot).

- `usb-bao1x` presents one composite device (CDC serial + HID keyboard + FIDO/U2F) for all
  of Xous. There is **one CDC port and one serial listener at a time**: `SerialHookAscii`,
  `SerialHookBinary` or `SerialHookConsole`; a second hook is rejected ("Double-listener").
  By default dabao-console holds the console hook.
- So apps can't share the port directly. Tiffin needs the **USB router** from the plan: one
  process holds `SerialHookBinary`, speaks a framed protocol to the host CLI, and forwards
  each frame to the target app by IPC.
- **Same confused-deputy pattern:** `usb-bao1x` registers its name with unlimited
  connections and doesn't check callers. Any app can hook serial, or call
  `SendString`/`SendKeyCode` and **type keystrokes into the host**. Xous's standard
  defence is a connection limit at name registration (`register_name(name, Some(n))`) so
  that only boot-time services get a connection. Tiffin should do this for usb, keystore and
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
70 to 100 KiB, so Tiffin has room for the key service, the USB router and roughly six small
apps, or fewer if dabao-console is dropped from the release image. There is no swap on dabao.

With tiffin-probe loaded (a std app linking the keystore, usb and BIO clients), the probe
measures 88 KiB and the total is 1152 KiB.
PIDs match ASIDs, so COREUSER's PID 3 mapping applies to the keystore as built.

## 7. Lockdown (2026-11-27)

Patches on the xous-core `tiffin` branch (listed in `BUILD.md`), flashed as one image, then
`probe map|keys|bio|sce|pl230|usb` rerun from the same unprivileged app (PID 9).

| Hole | Fix | Where | Board result |
| --- | --- | --- | --- |
| Unclaimed SCE, PL230, MDMA, watchdog, mailbox, COREUSER, USB head pages | The loader records PID 1 as their owner before any process starts, so there is no race with apps | `loader/src/reserve.rs` | All refused (`in use`); 4 of 30 ranges still map, see below |
| hal-service opens BIO DMA windows for anyone | `DmaWindows` refused on dabao (no process in the image uses it) | `bao1x-hal-service` `servers/bio.rs` | Refused and logged; BIO reads stay 0; secret not found |
| SCE / PL230 DMA aimed via `VirtToPhysPid` | Kernel only translates the caller's own addresses | `kernel/src/syscall.rs` | `AccessDenied`; SCE and PL230 pages also refused |
| keystore serves any caller | On dabao only system PIDs may use it, except `IsDeveloper`, `GetFlags`, `GetOneWayCounter` | `keystore` `server.rs` | App-key read/write `AccessDenied`, wrap refused |
| usb-bao1x serves any caller | On dabao only system PIDs | `usb-bao1x` `main.rs` | `serial_send` refused; nothing reaches the CDC stream |
| any app can reset the chip | Reboot ops only from system PIDs | `bao1x-hal-service` `servers/susres.rs` | `probe reboot` refused (logged); console `reboot` still works |
| PID reuse: any process may `CreateProcess`, and gets the lowest free PID | Kernel never reassigns PIDs the loader started (generalises upstream's PID-3 rule) | `kernel/src/services.rs` | Inconclusive, see below |

**Who counts as a system process.** *(Superseded: apps now get privileges from verified
manifest permissions, see `app-identity.md`, "Permissions". Kept for the record.)* The loader gives the kernel image's services PIDs 2-7 in the
order `xtask` lists them, and dabao-console, the first detached app, gets PID 8.
`bao1x_hal::board::is_system_pid` trusts exactly those. The kernel stamps the sender's PID on
every message, so an app can't forge it. bao1x-hal-service asserts at startup that it is PID 7,
and dabao-console logs an error if it isn't PID 8, so a change to the image layout shows up
at boot instead of silently trusting the wrong process. Capping connection counts
(`register_name(.., Some(n))`) was rejected: apps start at the same time as services and could
take the slots, and dabao-console itself needs usb, the keystore (BIO code lives in app-key
slots) and susres.

**PID reuse and process creation.** `CreateProcess` has no caller check on riscv: any app can
start a process from code it supplies. Kernel PIDs are slot indexes, handed out lowest-free
first, and upstream protects only PID 3. So a process that kills a boot process (for example
by sending a service a message that makes it panic) and then spawns would inherit its PID,
and with it the trust services give that PID. Board run: `probe spawn` → PID 10;
`probe reboot` refused; `probe exit` (PID 9 ends); `probe spawn` → `CreateProcess failed:
InternalError`, then the board hung and needed a replug. Cause (upstream bug): `terminate()`
marks the slot `Free` but leaves its page-table root (`satp`) set, so `mapping.allocate()`
returns `MemoryInUse` for any reused slot, after `create_process` has already marked it
`Allocated`. So on this kernel a takeover fails, but any app can hang the system with
exit + spawn. Fixed on dabao: the kernel refuses `CreateProcess` from non-system PIDs
(`probe spawn-app` → `AccessDenied`; the console's `probe spawn` still gets PID 10).
The slot cleanup bug is fixed on the `tiffin` branch (`fix(kernel): free a terminated process's address space for reuse`, `docs/hot-install.md`); still to report upstream.

**Still open:**

- ~~BIO FIFO1-3 still map~~ — closed 2026-12-07. `probe touch` showed an app could take the
  touch pads' FIFOs before their sensors started, and `probe touch-stop` that the BIO service
  stopped the approve pad's core for an unprivileged app (touches stopped counting until a
  restart). Now the loader reserves FIFO1 (nobody) and FIFO2/FIFO3 (usb-bao1x, which runs the
  pads), and the BIO service and the hardware service (pins) take changes only from services and
  apps with the `io` system permission (`app-identity.md`). FIFO0 is the dev console's.
- RRAM boot0 (`0x60000000`) still maps read-only boot code. Public, but should be reviewed
  along with the rest of the RRAM array.
- A refused message is handed back unprocessed, so some client stubs report a stale value
  as success (`get_ephemeral_key` "returned 24 bytes" of zeros, `LinkStatus` "Default").
  No data crosses; the server log shows the refusal.
- The trust boundary is "image services + console". Tiffin's own apps will reach keys and USB
  only through the key service and the USB router, which apply per-app policy.
- Pages that are mapped and unmapped by a trusted service return to "unowned". The services
  above keep their mappings for life, so this does not arise today.
