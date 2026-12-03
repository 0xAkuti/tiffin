# RAM for apps

Status: works on the Dabao (2026-11-30). Limits, the services' reserve, exit reasons,
restarts and the shrinking heap were tested with a test app; see Board results.

The Dabao has 2 MiB of RAM. The services take about 1.1 MiB, and the rest is shared by
the apps. Before this change, an app that used the last free page took the whole board down:
the kernel panicked in its page-fault handler (`expect("Couldn't allocate new page")`), and
nothing reported why. Now:

1. **Each app has a limit.** Its manifest declares the RAM it may hold beyond its code and data;
   the app manager adds the pages its image takes in RAM. The kernel refuses
   it pages beyond that, so it runs out on its own and doesn't starve the others.
2. **The services have a reserve.** Apps can't take the last 64 KiB, so the USB service and the
   key service can always grow.
3. **An app that ends is reported and restarted.** The kernel records why it ended. The app
   manager reports it in `tiffin list` and starts a kept app again.
4. **Apps give RAM back.** The SDK's allocator returns free heap memory to the kernel, so an app
   doesn't keep the RAM of its busiest moment for as long as it runs.

## Declaring an app's RAM

```toml
[package.metadata.tiffin]
id = "com.example.notes"
permissions = ["keys", "usb-frames"]
ram = "128K"        # heap and stacks: what the app may hold beyond its code and data
```

`ram` is required, at least two pages (a page of stack and one of heap). `cargo tiffin build` puts
it in the manifest (below). The app's code and data aren't part of it: the app manager counts the
pages of the image that take RAM on top (data and bss when the app is kept and its code runs from
the store; the whole image when it is loaded with `--ram`), so code growing in a new release
doesn't eat into the heap. To choose a size, run the app through its heaviest work and read
`tiffin list`: the number in brackets is the most the app has held since it started, code and
data included; subtract them (`cargo tiffin build` prints their size) and add some margin,
because going over the limit ends the app.

### In the manifest

The manifest (`docs/app-identity.md`) holds the app's permissions in the 16 bits at offset 8
and its RAM in 4 KiB pages (1-65535) in the 16 bits at offset 10, signed by the developer with
the rest: the RAM beyond the image (manifest format 2; format 1, which declared the whole app,
is refused, and packages built with it must be built again). Firmware apps declare theirs in `apps-dabao/NAME/tiffin.app` (`ram = 192K`); they
aren't held to it.

## In the kernel (`kernel/src/tiffin_ram.rs`)

- **Limits.** `alloc_page` refuses an app (a process started after boot) a page beyond its
  limit, or any page when 16 or fewer are free (`RESERVE_PAGES`). An app whose page fault
  can't be served ends (`PROGRAM HALT`, then terminated). A refused `MapMemory` returns
  `OutOfMemory` to the app. Processes started at boot have no limit and may take the reserve.
- **No kernel panic.** A page fault with no page left ends the faulting process instead of
  panicking the kernel. A fault the kernel takes itself is served past app limits (refusing it
  would stop the kernel). It still stops if no page is left at all, which the reserve guards.
- **Exit records.** When an app ends, the kernel keeps a record of its PID, why it ended (1
  exited, 2 crashed, 3 out of RAM, 4 unloaded by the manager), the RAM it held, and its exit
  code. "Out of RAM" means a page was refused to it before it ended. The record goes in a ring
  of 8.
- **Peak.** The most pages each app held at once.

Platform calls, for services only:

| Call | Arguments | Answer |
| --- | --- | --- |
| `0x101` FreeMemory | — | free bytes |
| `0x102` SetRamLimit | PID, bytes (0: none) | — (apps only) |
| `0x103` TakeExit | — | the oldest record, removed: PID (0: none), why, bytes held, exit code |
| `0x104` RamUsedBy | PID | bytes held, the most it held |
| `0x105` MapCode | PID, length, source, destination, executable | — (the key service: its own pages outside RAM into an app, read-only; `tiffin_code.rs`) |

## In the app manager (usb-bao1x `manager.rs`)

- **Starting an app.** Its limit is the pages of its image in RAM plus its declared RAM. It
  needs that limit free, plus what the running
  apps may still take up to their limits, plus the kernel's reserve. Otherwise the manager
  refuses with `not enough memory`, and `tiffin install` says to stop an app with
  `tiffin stop`. With declared limits, a running app can't push the others out. The limit is
  set before the app's first instruction runs.
- **Apps kept on the device run their code from the store** (`docs/app-store.md`, running in
  place): their read-only pages are mapped from RRAM and take no RAM, so only their data, bss
  and the start page count toward the limit (eth 2.1.1: 136 KiB declared; its 248 KiB of code
  and data are mostly in RRAM). Loaded with `--ram`, the whole image counts.
- **Every second** it takes the kernel's exit records. For each app that ended by itself, it
  hands back the app's frame listen, gives up its FIDO interface and touch wait, answers the
  host's pending requests to it with an error (`app`) instead of leaving them to time out,
  unregisters it from the key service, and lists it as stopped.
- **Restarts.** A kept app that crashed or ran out of RAM starts again after 2 s, 10 s, then 60 s.
  After a third failure within 10 minutes it stays stopped until the next boot, a new
  `tiffin install`, or `tiffin start` (manager op `0x2d`, also the web app's Start). An app that
  exited by itself, or one loaded with `--ram`, isn't restarted.
- **At boot** a kept app that doesn't start is listed as stopped with why (`not-started` and the
  manager status, for example "Not enough memory to start"). One that found too little RAM is
  tried again 10 s later: RAM is short for a moment while everything starts (seen with six apps:
  Nostr didn't fit at boot, and did once boot settled).

`tiffin list` shows what each app holds now, the most it has held (in brackets), and its
limit, followed by the apps that ended:

```
PID  APP                                VERSION  ...  WHERE                 RAM  PERMISSIONS
 11  io.github.0xakuti.tiffin.ramtest     1.0.0  ...  kept      180 (180) / 256  usb-frames
  -  io.github.0xakuti.tiffin.ramtest     1.0.0  ran out of RAM holding 256 KiB; starts again in 2 s
```

The router's `apps` reply carries this as `ram:HELD:LIMIT:PEAK` after each app, and
`- stopped APP_ID VERSION WHY BYTES CODE IDENTITY restart:SECONDS|-` lines.

## In the SDK: a heap that shrinks (`tiffin-dlmalloc`)

The standard library's allocator on Xous (dlmalloc) only grows the heap. `tiffin-app` makes
`tiffin_dlmalloc::Heap` the global allocator of every app (feature `heap`, on by default). It
is dlmalloc 0.2.10 with two constants changed: the heap grows and shrinks in 4 KiB pages (not
64 KiB), and once more than 64 KiB at the top of the heap is free, the allocator gives it back
with `DecreaseHeap` (the threshold was 2 MiB). `tiffin_app::HEAP.trim(0)` gives back what it
can right away. Free space below a block still in use can't go back (the heap is one region).

## Test app

`tiffin-apps/apps/ramtest` (`io.github.0xakuti.tiffin.ramtest`, `ram = "256K"`): op 1 takes N
KiB (each page written), op 2 frees everything, op 3 trims. For example
`tiffin dev send io.github.0xakuti.tiffin.ramtest 0128000000` takes 40 KiB.

## Board results (2026-11-30)

| Check | Result |
| --- | --- |
| `tiffin list` after the flash | RAM per app: console 124 KiB, fido 288, totp 248 (apps from before limits) |
| ramtest (256 KiB) with about 220 KiB free | refused, `not enough memory`; the board kept running |
| after `tiffin unload` age | ramtest runs, 180 / 256 |
| take 40 KiB, free it, trim | 220, still 220 (under the 64 KiB threshold), then 180 |
| take 200 KiB (over the limit) | ramtest ended: "ran out of RAM holding 256 KiB"; fido, totp and the console kept running |
| ramtest kept, overrun repeatedly | started again after 2 s, then 10 s and 60 s; after the third failure it stayed stopped |
| a request to an app that ends | answered `app` after about 4 s, instead of a 10 s timeout followed by a resend |
| fido 1.3.0 (336K), totp 1.2.0 (288K), age 1.1.0 (232K) kept, then a reboot | all three start from the store within their limits; the TOTP account is still there |
| FIDO suite, live age tests on them | 11/11 (+1 skipped), 10/10; peaks 296, 248, 188 KiB (most of it code and stack: these apps free little) |

## Limits

- Services have no limit. A service that grows past the reserve still stops the device.
- The limit counts every page the app holds, including its code and its 128 KiB stack as far as
  it was used.
- Memory lent or moved to an app by a service counts toward the app's RAM but isn't checked
  against its limit.
- Restart state is lost at reboot: a kept app that always fails is tried again at every boot.
