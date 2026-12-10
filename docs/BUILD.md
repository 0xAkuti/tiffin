# Build pins

Everything that goes into a device image is built from these pins. Update them together.

| Component | Pin |
| --- | --- |
| xous-core | `betrusted-io/xous-core` `dev` @ `96ea02190b47568068e36793f96078f8274b035a` (2026-11-23; includes the USB-serial fix from PR #1021), plus Tiffin's patches on branch [`tiffin`](https://github.com/0xAkuti/xous-core/tree/tiffin) of `0xAkuti/xous-core` |
| Rust | 1.98.1 (`48a229cea 2026-09-01`) |
| Builder base image | `rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7` |
| Xous sysroot | `betrusted-io/rust` release `1.98.1.2`, `riscv32imac-unknown-xous_1.98.1.zip`, sha256 `e33e056f8d2d8d7d7d86fdb960f82efa29208556f13f387138567824eca8055a` |
| Bare-metal target | `riscv32imac-unknown-none-elf` from rustup, Rust 1.98.1 |
| uf2send.py (bridge) | xous-core `bao1x-boot/uf2send.py` @ `01cf1df330a1e22026e8f5c3d866650977f7a744` |
| bio_loader.py (bridge) | `baochip/bio-loader` @ `a827a3c944c44c1b507e4eab55c76fc67871a8ca` |

## Building

No compiler is needed on the host, only Docker:

```sh
tools/xous-build dabao dabao-console --no-timestamp --kernel-feature debug-proc
# also build the isolation probe (docs/day1.md) and the malicious-app demo
# (docs/malicious-app.md; dev only), then package them to load at runtime:
tools/xous-build dabao dabao-console tiffin-probe tiffin-evil --no-timestamp --kernel-feature debug-proc
tiffin dev package tiffin-evil && tiffin install tiffin-evil.tfn --ram
```

The board's firmware has only the dev console: probe and evil take ~128 KiB of RAM all the
time, room for one more running app. They don't fit in the firmware apps image beside the
console any more (384 KiB, the rest of the apps region is the app store: `docs/app-store.md`),
so the second build stops at that check after building their ELFs, which is all
`tiffin dev package` needs. Load them instead.

Apps with an `apps-dabao/<app>/tiffin.app` file are signed with the developer key in
`.keys/tiffin-dev.key` (create it with `tiffin-sign-app keygen`; never commit it). Without the key
they build unsigned and get no identity.

The first run builds the image `tiffin-xous-build:1.98.1-2` from
`docker/xous-build.Dockerfile`. Cargo's registry is cached in the volume
`tiffin-xous-cargo-home`. Artifacts land in `../xous-core/target/riscv32imac-unknown-xous-elf/release/`.

xous-core's own `Dockerfile` pins Rust 1.93.0, which no longer builds `dev`
(`AtomicUsize::try_update` needs a newer compiler), so it is not used.

## Tiffin patches to xous-core

Kept as small commits on the `tiffin` branch of `../xous-core`, on top of the pin above:

| Commit | What |
| --- | --- |
| `feat(dabao-console): add reboot command for remote reflashing` | `reboot` resets the SoC so the board lands in boot1 (bootwait on). Dev only. |
| `feat(bao-probe): add unprivileged isolation probe app` | Unprivileged app that tests mapping, BIO DMA, keystore and USB access; console `probe` command. Dev only. |
| `feat(bao-probe): drive pl230 and sce dma directly` | Probe tests that program the PL230 and the SCE DMA from an app, aimed via `VirtToPhysPid`. Dev only. |
| `fix(kernel): limit virt_to_phys_pid to the caller's own process` | `VirtToPhysPid` on another PID returns `AccessDenied`. |
| `feat(loader): reserve unused dma and crypto mmio on dabao` | Loader marks SCE, PL230, MDMA, mailbox, watchdog, COREUSER and unused USB pages as owned by PID 1 before any process runs. |
| `feat(bao1x-hal-service): refuse bio dma windows on dabao` | BIO DMA filter windows can't be opened by any caller. |
| `feat(bao1x-hal): define trusted system pids for dabao` | `is_system_pid` (PIDs 2-8: image services + dabao-console), with startup self-checks. |
| `feat(keystore): refuse secret operations from apps on dabao` | Apps get only `IsDeveloper`, `GetFlags`, `GetOneWayCounter`. |
| `feat(usb-bao1x): serve only system processes on dabao` | No serial hooks, CDC writes or keystrokes from apps. |
| `feat(bao1x-hal-service): allow reboot only from system processes on dabao` | Reboot ops from apps are ignored. |
| `feat(tiffin-manifest): add the io system permission` | Bit 11: the BIO cores and the I/O pins. |
| `fix(keystore): turn preemption on without waiting for the hal on dabao` | The HAL server asks the keystore for app permissions, so a blocking call from the keystore would deadlock at boot. |
| `fix(loader): reserve the bio fifo pages, the touch pads' for usb-bao1x` | FIFO1 for no one; FIFO2/3 for usb-bao1x (PID 6, which asserts it). |
| `fix(bao1x-hal-service): bio cores and pins only for services and apps with io` | The BIO service's changes and the hardware service's ops need `io`; the console has it. |
| `fix(kernel): never reassign boot pids on bao1x` | `CreateProcess` skips every PID the loader started, so a dead boot process's PID (and its trust) can't be taken over. |
| `feat(bao-probe): add reboot and exit tests` | `probe reboot` (app tries a SoC reset), `probe exit` (frees PID 9). Dev only. |
| `feat(dabao-console): add probe spawn, reboot and exit` | `probe spawn` starts a 4-instruction process and reports its PID. Dev only. |
| `fix(kernel): allow create_process only from system processes on dabao` | Apps get `AccessDenied`; new processes would run code no signature covers. |
| `feat(bao-probe): test process creation from an app` | `probe spawn-app`. Dev only. |
| `fix(tools): place payloads on the page after the tags` | `XousArguments::write()` agreed with `finalize()` only while the tag header stayed under the first app's in-page offset; drops the `- 0x1000` workaround in `xous-create-detached-app`. Kernel and loader images unchanged. |
| `feat(tools): add bao app manifests and signer` | `libs/tiffin-manifest` (since `tiffin-manifest` from crates.io), `tiffin-sign-app`, `TfnA` tag, `xous-create-detached-app --manifest`. See `app-identity.md`. |
| `feat(xtask): sign detached apps that have a bao.app` | Signs with `$TIFFIN_DEV_KEY` (`tools/xous-build` mounts `.keys/`). |
| `feat(loader): pass app pids and code hashes to the keystore` | `TIFFIN_APPS` in PID 3's environment; PID cross-check; apps header page reserved for PID 3. |
| `feat(keystore-api): add bao identity wire format` | `TiffinWhoAmI` (8192) and its page layout. |
| `feat(keystore): verify bao app manifests and answer whoami` | Checks code hash and developer signature (software ed25519). |
| `feat(bao-probe): report the app identity` | `probe keys` prints `whoami`. Dev only. |
| `feat(keystore-api): add bao x25519 key operations` | `TiffinX25519Public` (8193), `TiffinX25519Agree` (8194), reserved app-key range. |
| `feat(keystore): derive per-app x25519 keys from a device master secret` | Master secret in app-key slot 1500; HKDF per identity and purpose. |
| `feat(bao-probe): check bao x25519 keys against a local computation` | Dev only. |
| `feat(tools): add system permissions to bao manifests` | `host-console`, `reset`, `keystore-admin`. |
| `feat(bao1x-hal): grant app privileges from verified manifests, not pids` | `is_service_pid`, `AppPermissions`, `TiffinPermissionsOf` (8195); usb, susres, keystore, kernel switched over; dabao-console gets a `tiffin.app`. |
| `feat(keystore): let apps ask for other apps' permissions` | `TiffinPermissionsOf` open to apps, so app servers can check their callers. |
| `feat(bao-age-api): add age app protocol and client` | `libs/tiffin-age-api`: page layout, client, Bech32 recipient. |
| `feat(bao-age): unwrap age x25519 stanzas with the key service` | `apps-dabao/tiffin-age` (`io.github.0xakuti.tiffin.age`). See `age.md`. |
| `feat(dabao-console): relay age requests to bao-age` | Console `age recipient` / `age unwrap`. |
| `feat(bao-probe): check that bao-age refuses other apps` | `probe age`. Dev only. |
| `feat(keystore): list app identities with their developer keys` | `TiffinListApps` (8196); `Identity` carries `dev_pubkey`. |
| `feat(bao-frames): add usb router frame format` | `libs/tiffin-frames`: line format, input filter, app page. See `usb-router.md`. |
| `feat(usb-bao1x): route host frames to apps by verified identity` | The USB router; `FrameListen`/`FrameReply`, `usb-frames`. |
| `refactor(dabao-console): drop the age relay` | The console no longer carries age requests. |
| `feat(bao-probe): check that the usb router refuses apps without usb-frames` | `probe age`. Dev only. |
| `feat(bao-age): serve age over usb router frames` | `tiffin-age` is no longer a Xous server; recipient reply carries its identity. |
| `feat(usb-bao1x): move the usb router to binary frames on a vendor hid interface` | Frames with CRC on a "Tiffin frames" HID interface in place of the boot keyboard; console path unchanged. |
| `fix(kernel): free a terminated process's address space for reuse` | `terminate()` cleared no mapping, so a freed slot could never be reused (and a failed reuse leaked the slot). See `hot-install.md`. |
| `feat(keystore): seal and unseal app secrets under the app identity` | `TiffinSeal`/`TiffinUnseal` (8197/8198), AES-256-GCM-SIV under a per-identity key. |
| `feat(bao-otp): add hotp and totp with rfc test vectors` | `libs/tiffin-otp`. |
| `feat(bao-totp): add a totp app on sealed secrets` | `apps-dabao/tiffin-totp` (`io.github.0xakuti.tiffin.totp`). See `totp.md`. |
| `feat(bao-probe): check that sealed blobs stay with their app` | `probe unseal <hex>`. Dev only. |
| `fix(usb-bao1x): pace frame reports by their in completions` | The frames interface is its own HID class with at most 4 reports in flight (the driver's 8-slot IN ring has no overflow check; long replies were corrupted). |
| `feat(bao-evil): add a malicious demo app` | `apps-dabao/tiffin-evil`. Dev only. See `malicious-app.md`. |
| `feat(kernel): let services end processes started at runtime` | `PlatformSpecific(KillProcess = 0x100)`. See `hot-install.md`. |
| `feat(keystore): register identities for apps loaded at runtime` | `TiffinRegisterApp`/`TiffinUnregisterApp` (8199/8200); runtime flags in `TiffinListApps`/`TiffinPermissionsOf`. |
| `feat(bao1x-hal): don't cache permissions of runtime apps` | `AppPermissions` asks again for runtime PIDs. |
| `feat(tools): export runtime app images` | `tiffin-sign-app image`. |
| `feat(usb-bao1x): load and unload apps at runtime` | The app manager (`manager.rs`). |
| `feat(loader): reserve an rram region for the bao app store` | Store at the end of the kernel region, reserved for the keystore; xtask checks the kernel stays below it. See `app-store.md`. |
| `feat(keystore): keep owner-approved apps in an rram app store` | `TiffinStore` (8201): owner key, challenge, persist, remove, list, read. |
| `feat(usb-bao1x): persist apps and start them at boot` | Manager ops 0x14-0x19; stored apps start at boot. |
| `refactor(apps): move the age and totp apps to bao-apps` | age, TOTP and `tiffin-otp` now live in the tiffin-apps repository, built with the Tiffin SDK and installed with `tiffin install` (`apps.md`). `tiffin-age-api` stays (the probe uses it). |
| `fix(keystore-api): size the owner message by its domain` | The owner message was sized for the old 13-byte domain; the keystore panicked on every store write after the rename. |
| `feat(tiffin-manifest): add the fido permission` | Bit 3, `fido`. |
| `feat(keystore): give apps p-256 keys and random bytes` | `TiffinP256Public`/`TiffinP256Sign`/`TiffinRandom` (8202-8204), software P-256 (`p256` 0.13). See `fido.md`. |
| `feat(usb-bao1x): give a fido app the fido interface and prog presses` | `FidoRecv`/`FidoSend`/`PresenceWait` (1283-1285), `fido.rs`, `presence.rs`. |
| `feat(dabao-console): add a press command for remote fido tests` | `press` simulates PROG (dev only). |
| `fix(xous-ticktimer): forget the waits of a process that ended before its pid is reused` | A restarted app's threads could hang: a wake-up went to the old process's thread, whose lock had the same address. usb-bao1x says so for each new PID (opcode 0x100). |
| `feat(bao1x-hal-service): keccak for apps, on the hash engine and the cpu` | `_Tiffin Keccak_`; the loader gives PID 7 the hash engine's page and the first page of SCE RAM. See `ethpq.md`. |
| `feat(bao1x-hal-service): chains of keccak hashes` | Opcode 1 of `_Tiffin Keccak_`: up to four hashes in a row as one job, also on the BIO cores. |

## Flashing

```sh
tools/board flash-build      # loader.uf2 + xous.uf2 + apps.uf2 in one upload
tools/board flash apps.uf2   # apps only, once loader and kernel match
```

See `bridge/README.md`.
