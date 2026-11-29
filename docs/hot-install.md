# Hot install: loading apps without reflashing

Status: working on the board (2026-11-28). Security-critical: review line by line.

Commands now (`docs/tiffin-cli.md`): `tiffin install` keeps an app, `tiffin install --ram` loads it until
the next reboot, `tiffin remove` forgets it; `tiffin keep` / `tiffin load` / `tiffin forget` below are the
earlier names and still work.

```sh
tiffin load tiffin-evil.tfn        # start an app now; gone after a reboot
tiffin list                        # FROM column: bundle or load
tiffin unload io.github.0xakuti.tiffin.evil
tiffin install tiffin-evil.tfn     # keep it: into the signed bundle, reflash
```

The feasibility experiment is on xous-core branch `hot-install-exp` (never merge).

Today `tiffin install` (`docs/tiffin-cli.md`) rebuilds and reflashes the apps bundle, which takes
about 45 s and a reboot. The goal is an app manager that can view, install, uninstall and use
apps while the device runs, later with a UI on the host.

## What upstream Xous has

`apps/app-loader` (Precursor) loads apps at runtime:

1. A privileged process calls `CreateProcess` with a small "spawn" stub, a flat binary run
   at `0x2050_1000` (`apps/app-loader/spawn`).
2. It lends the new process the app's ELF.
3. The stub maps each `PT_LOAD` segment at its linked address, copies it, frees its server
   and jumps to the entry point. The stub process *becomes* the app.

Its README: "you can only load apps once each time the device runs since process destruction
has not been implemented in Xous yet".

## Experiment on the Dabao

Branch `hot-install-exp`: the kernel lets dabao-console (PID 8) call `CreateProcess`, and a
console command `hotload` spawns upstream's stub and hands it the `helloworld` ELF
(170 KB, embedded in the console). Dabao app ELFs load at `0x10000` and up, clear of the stub.

| Test | Result |
| --- | --- |
| First load | stub PID 11, ELF's three segments mapped, `helloworld` ran as a normal app: logging, threads, timer, then exit |
| Second load after the app exited | `CreateProcess failed: InternalError` (upstream bug, below); the system stayed up |
| With the kernel fix: load, exit, load, 11 times | all succeeded, PID 11 reused each time; other apps unaffected; no memory leak (11 × ~270 KB) |

**The kernel bug.** `Process::terminate()` released the process's pages (its pagetables
included) and marked the slot free, but kept the slot's `satp`. The next
`MemoryMapping::allocate()` saw a mapping and refused (`MemoryInUse`), and `create_process` had
already marked the slot `Allocated`, so the slot was lost for good. This is also the hang seen
earlier with `probe exit` + `probe spawn` (`docs/day1.md` section 7). Fixed: terminate clears the
mapping, and a failed allocation frees the slot again. A reused PID can't see the old
process's pages through the TLB: every address-space switch flushes it (`flush_mmu`).

So runtime loading works on this hardware and kernel. What's missing is everything that makes
it safe.

## How it works

| Piece | Where | What it does |
| --- | --- | --- |
| App manager | usb-bao1x `manager.rs`, router target `-` | Receives the image in chunks (ops begin/chunk/commit/unload), hashes it, starts the process, registers its identity, starts it; unloads |
| Runtime image | `tiffin-sign-app image`, `.tfn` `app.img` | The boot loader's form of the app: `"TFNI"`, entry point, section table, section data. Its code hash is exactly the one the developer's manifest signs |
| Identity | keystore `TiffinRegisterApp` / `TiffinUnregisterApp` (8199/8200, services only) | Verifies the manifest's signature against the hash the manager computed; refuses boot PIDs, system permissions and an identity already running |
| Kill | kernel `PlatformSpecific(KillProcess = 0x100, pid)` | Services only; never a boot PID or the caller. Same cleanup as a process exiting by itself |
| Host | `tiffin load` / `tiffin unload`, `tiffinlib.load_app` | Checks and confirms like `tiffin install`, uploads, verifies the identity the device reports |

**Starting a process without a race.** `CreateProcess` copies one block into the new process
and starts it at once. The manager lays the sections out in that block itself (copied sections
back to back in the data, NOCOPY sections zero, as the boot loader does) and appends a
9-instruction trampoline as the entry point. The trampoline waits on the server the kernel gives
every new process. The manager then registers the identity for the new PID and only then sends
"go"; the trampoline jumps to the app's entry. A reused PID therefore never runs one instruction
of new code under the previous app's identity. If registration fails, the waiting process is
killed.

**PID reuse.** Only the manager creates app processes, and it registers each new PID before the
code runs, replacing any stale entry. The keystore marks runtime PIDs in `TiffinPermissionsOf`
(arg3) and `TiffinListApps`, and `AppPermissions` doesn't cache them. The router reloads its app
table after every load and unload, and `forget(pid)` hands back a frame listen the app was
blocked in before it is killed.

**What a runtime app can't do:** get `host-console`, `reset` or `keystore-admin` (the keystore
and the manager both refuse; only the signed bundle grants them), or run beside another copy of
itself.

## Board results (2026-11-28)

| Test | Result |
| --- | --- |
| `tiffin load tiffin-evil` (100 KB image) | running as PID 12, verified, the same identity it has from the bundle; 13 s through the bridge (`frames` verb; 197 s with one SSH call per 2 KB frame) |
| Malicious-app demo against the hot-loaded tiffin-evil | 21 of 21 attacks stopped, including the MMU fault |
| `tiffin unload` | gone from the router (`noapp`); console, age and TOTP unaffected |
| Load `io.github.0xakuti.tiffin.evil2` (same code, other identity) into the reused PID 12 | its own identity `47ee6165…` and its own key (`5342fc37…`, not tiffin-evil's `214ff542…`) |
| App asking for `host-console` | refused by the CLI, and by the device when sent directly |
| Manifest changed after signing | refused by the key service; the waiting process is killed |
| Loading an app that is already running | refused |
| App crashes itself, then `tiffin unload` | stale entry removed; the slot is reused by the next load |
| Load/unload cycles | RAM in use stable (404 pages after each cycle) |

**Two kernel bugs found on the way.** Upstream's `terminate()` never released a slot's address
space, so a slot could be used only once (fixed: `fix(kernel): free a terminated process's
address space for reuse`). And the first version of `KillProcess` restored only the caller's
page tables after the cleanup, not the kernel's current-PID record; the kernel then acted for
the freed slot and the system stopped (fixed before commit: restore with `Process::activate`).

## Limits

- **Runtime apps are mapped read-write-execute in one block,** so their code isn't
  write-protected (bundle apps get per-section permissions). A loader stub inside the new
  process that maps each section with its own flags would fix it.
- **RAM only** unless kept: `tiffin keep` stores an app on the device, signed by the owner
  (`docs/app-store.md`); `tiffin install` puts it in the signed bundle.
- **Owner approval is on the host only.** Any program that can open the frames interface can
  load apps; they get only their own keys and no system permissions. A touch per load
  (`user-presence`) is the fix.
- **Names:** xous-names keeps a dead app's registered names; Tiffin apps use the router instead.
- Images up to 256 KB; the laid-out span up to 512 KB.
- **RAM.** The Dabao's 2 MiB hold the services (~1.2 MiB) and about four apps of 180-240 KB.
  Images are uploaded (and read from the store) into pages of their own, given back before the
  app runs. The manager asks the kernel how much RAM is free (platform call 0x101) and refuses
  an app (`not enough memory`) unless its block plus 128 KiB fits. Running out hangs the
  device (the kernel can't serve a page fault), so this check matters; an app that grows later
  can still run the device out (PROGRESS.md revisit 58).

## The host side: app manager and UI

The pieces exist: `tools/tiffinlib.py` (frames, transport, manifests), `tools/tiffin` (list,
install, remove) and app host tools such as `age-plugin-tiffin`. An app manager with a UI would
add:

- an index of available packages (`.tfn` plus metadata: description, the host tool or
  plugin it needs, e.g. `age-plugin-tiffin` for `io.github.0xakuti.tiffin.age`);
- "install" = runtime load (fast, until reboot) or "pin" = add to the signed bundle (reflash);
- "use" = run or install the app's host tool;
- the same checks as `tiffin install`: developer fingerprint, permissions, refusing a different
  developer under the same app id, downgrades.

## Next

1. Touch approval for loads (and the `user-presence` permission in general).
2. A loader stub for per-section memory permissions.
3. The app manager UI on top of `tools/tiffinlib.py`.
