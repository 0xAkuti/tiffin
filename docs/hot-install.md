# Hot install: loading apps without reflashing

Status: feasibility shown on the board (2026-11-28); design below, not built.
Experiment: xous-core branch `hot-install-exp` (never merge). Kernel fix from it, on `bao`:
`fix(kernel): free a terminated process's address space for reuse`.

Today `bao install` (`docs/bao-cli.md`) rebuilds and reflashes the apps bundle, which takes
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

## What a real app manager needs

| Need | Why | Plan |
| --- | --- | --- |
| A trusted loader in a service | `CreateProcess` is for services only (a new process runs code no signature covers) | The app manager lives in usb-bao1x next to the router, which already receives host frames. No new service, so no PID shifts |
| Same code hash as the boot path | The developer's manifest signs the code hash of exactly what gets mapped (`docs/app-identity.md`) | Ship the app in the loader's `IniF` form (sections + data), not as an ELF. A Bao stub maps `IniF`; the manager hashes the same bytes with `bao_manifest::code_hash` before handing them over |
| Identity for runtime apps | The keystore only knows the boot table (`BAO_APPS`) | New keystore op, callable only by the manager's service: register PID → manifest + code hash. The keystore verifies the developer signature (it already does ed25519) and refuses PIDs the loader assigned |
| No system permissions at runtime | A host program could otherwise install code with `host-console`, `reset` or `keystore-admin` | Runtime apps get `keys`, `usb-frames`, `user-presence` at most; system permissions only through the signed bundle |
| PID reuse | Permissions and identities are looked up by PID; a reused PID must not inherit the old app's | Only the manager creates app processes, and it re-registers the PID before the new process runs. Permission caches (usb-bao1x, susres) stop caching PIDs above the boot range |
| Uninstall a running app | No syscall ends another process (`TerminateProcess` is for the caller only) | New kernel call `KillProcess(pid)`, services only, reusing `terminate_process` |
| Owner approval | Any host program that can open the frames interface could install apps | First: the host tool confirms with the owner, and runtime apps get only their own keys. Better: a touch on the device (`user-presence`, the Dabao's captouch pads) per install |
| Upload | A 170 KB app is about 85 frames of 2 KB | Router ops `install-begin` / `install-chunk` / `install-commit`. Through the bridge each frame is one SSH call (minutes); a multi-frame gate verb would fix that. Directly over HID it is fast |
| Persistence | Runtime apps live in RAM and are gone after a reboot | Start RAM-only: the host pushes the app when it needs it (like Tillitis TKey). `bao install` keeps putting apps in the signed bundle for apps that must survive reboots |
| Names | xous-names keeps a dead app's registered names and refuses to register them again | Bao apps talk to the host through the router and don't need names; xous-names cleanup on process exit is upstream work |

Keys are not affected by any of this: an app gets the same keys whether it came from the bundle
or was loaded at runtime, because keys follow the identity (developer key + app id).

## The host side: app manager and UI

The pieces exist: `tools/baolib.py` (frames, transport, manifests), `tools/bao` (list,
install, remove) and app host tools such as `age-plugin-bao`. An app manager with a UI would
add:

- an index of available packages (`.baopkg` plus metadata: description, the host tool or
  plugin it needs, e.g. `age-plugin-bao` for `org.bao.age`);
- "install" = runtime load (fast, until reboot) or "pin" = add to the signed bundle (reflash);
- "use" = run or install the app's host tool;
- the same checks as `bao install`: developer fingerprint, permissions, refusing a different
  developer under the same app id, downgrades.

## Order of work

1. `KillProcess` for services, and the keystore's runtime registration op.
2. Bao stub that maps `IniF`; manager in usb-bao1x: upload, hash, verify, spawn, register.
3. `bao load PKG` / `bao unload APP` in the CLI; board tests: load, use, unload, reload, PID
   reuse with a different app (must not inherit keys or permissions), an impostor load.
4. Touch approval; then the UI.
