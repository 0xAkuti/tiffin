# SSH and git signing with the Dabao

Status: works with OpenSSH on the board (2026-12-01): a git signature made by the Dabao's
security key is accepted by `ssh-keygen -Y verify` (`tests/fido`,
`test_openssh_ecdsa_sk_key_and_git_signature`).

The security key app (`docs/fido.md`) signs with P-256, which is OpenSSH's `ecdsa-sk` key
type (OpenSSH 8.2 and later). Nothing else to install: OpenSSH talks to the Dabao as it does
to any FIDO2 security key. Every login and every signature needs a touch of the Dabao; a double
tap refuses (`docs/fido.md`).

```sh
ssh-keygen -t ecdsa-sk -f ~/.ssh/id_dabao        # touch the Dabao when it asks
cat ~/.ssh/id_dabao.pub                           # add it to a server's authorized_keys, or GitHub
ssh -i ~/.ssh/id_dabao you@server                 # touch to log in
```

Sign git commits with the same key:

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_dabao.pub
git config --global commit.gpgsign true
git commit -m "signed by a Dabao"                 # touch to sign
```

To check signatures, list who may sign (`git config gpg.ssh.allowedSignersFile`), e.g.
`you@example.com sk-ecdsa-sha2-nistp256@openssh.com AAAA…`.

## Or: the SSH key app and `tiffin ssh-agent`

For servers or tools that don't take security-key (`-sk`) keys, the SSH key app
(`io.github.0xakuti.tiffin.ssh`, tiffin-apps `apps/ssh`) holds a plain `ssh-ed25519` key, and
`tiffin ssh-agent` is an ssh-agent that asks it. Every signature still needs a touch, unless
you hold the pad for 2 s instead of tapping: then the app is unlocked for 5 minutes, so a rebase
that signs 30 commits needs one hold (`touch.md`; `tiffin lock` ends it early).

```sh
tiffin install ssh
tiffin ssh-agent --key >> ~/.ssh/authorized_keys        # on the server: the public key line
eval "$(tiffin ssh-agent &)"                            # sets SSH_AUTH_SOCK in this shell
ssh you@server                                          # touch to log in
git config --global gpg.format ssh
git config --global user.signingkey "key::$(tiffin ssh-agent --key)"   # git signs through the agent
```

The key's seed comes from the key service's X25519 key for purpose `ssh` (an agreement with a
fixed point, then HKDF), so it is the app's own on this Dabao, the same at every start, and the
recovery words bring it back. The seed stays in the app's memory (the key service has no
Ed25519); the MMU keeps it from every other process.

Frames (app id `io.github.0xakuti.tiffin.ssh`): op 1 → the public key (32) and the app's
identity (32); op 2 + data (up to 1900 bytes) → the Ed25519 signature (64), after a touch
(30 s), then (app 1.2.0) how it was approved (0 a tap, 1 a hold that unlocked the app, 2 the
open window) and the seconds left in the window (u16). Status 2 means no touch, 4 that another
app is waiting for one, 5 refused on the device. The post-quantum key (app 1.3, below): op 3 → its
public key (1344) and the app's identity; op 4 + data → after a touch, how and seconds left as
above, then the first 1242 bytes of the 2484-byte signature; op 5 + the first 32 bytes of it →
the other 1242 (a frame holds at most 2048).

The agent lists only the app's keys, signs only for them, and refuses everything else (adding keys,
locking, extensions). It pins the app's identity at start, so another app claiming the same id
can't sign in its place. Its socket is only the user's (`$XDG_RUNTIME_DIR`, mode 0600).

## Post-quantum key

Status: works on the board with OpenSSH 10.6p2 (2026-12-09): an `ssh` login to an sshd that
takes only this key type, and a git signature `ssh-keygen -Y verify` calls good; no touch and a
double tap refuse (`tests/cli/test_ssh_agent.py`, 11/11 with `TIFFIN_LIVE=1`, run in
`docker/openssh.Dockerfile`).

The SSH key app (1.3 and later) also holds an `ssh-mldsa44-ed25519` key: ML-DSA-44 (FIPS 204)
and Ed25519 together, and a signature is good only if both halves are, so it holds as long as
either does (draft-ietf-sshm-composite-sigs). OpenSSH 10.6 and later take it by default, as
user and host keys; earlier releases don't know it (10.4 and 10.5 had an experimental
`…@openssh.com` version that 10.6 doesn't take).

```sh
tiffin ssh-agent --key --pq >> ~/.ssh/authorized_keys   # on the server (OpenSSH 10.6 or later)
eval "$(tiffin ssh-agent &)"                            # lists both keys
ssh you@server                                          # touch to log in
git config --global user.signingkey "key::$(tiffin ssh-agent --key --pq)"
```

The agent lists the Ed25519 key, then the post-quantum one. An `ssh` from before 10.6 skips the
post-quantum key; a newer one offers both, and the server says which it takes before anything is
signed, so there is still one touch per login. Keep the Ed25519 key in `authorized_keys` for
servers and tools that don't know the new type.

- **Keys.** Two seeds of their own, from the same key service agreement as the Ed25519 key
  (HKDF infos `tiffin.ssh.mldsa44-ed25519.mldsa.v1` and `….ed25519.v1`), so the Ed25519 half is
  a different key from the plain `ssh-ed25519` one. The same on every start; the recovery words
  bring it back.
- **Signatures.** 2484 bytes. Both halves sign the same 127 bytes: a fixed prefix and label and
  the SHA-512 of the data. ML-DSA's randomness comes from the key service (hedged signing). The
  library is tiffin-apps `libs/tiffin-ssh-pq`, with an ML-DSA-44 of its own made for little
  memory. It gives the same bytes as the NIST test vectors (100 keys and signatures) and the
  fips204 crate, and passes the composite test vector OpenSSH tests itself with.
- **Speed.** The key is made once, at the first use after a start (about 60 ms). A signature then
  takes 30 to 70 ms on the device: about 17 ms of it is Ed25519, and each ML-DSA try about
  4.5 ms (4.25 tries on average). Keccak is the RISC-V assembly the Ethereum PQ library uses; the
  hash engine service made no difference for the short hashes ML-DSA does.
- **Memory.** Signing runs in a thread of its own (128 KiB of stack, about 56 KiB used) that ends
  afterwards; the key (about 4 KB) stays between signatures. The app holds about 100 KiB between
  signatures and 144 KiB at most; it declares 160K, against 124K before the post-quantum key.
- **Where it works.** OpenSSH 10.6 or later at both ends. GitHub doesn't take the key type yet
  (2026-12); Hugging Face does.

## What the files hold

`~/.ssh/id_dabao` is not a private key: it is the key handle the Dabao gave out at enrollment
(the credential id), which only this Dabao can turn back into the key. Without the Dabao it is
useless; without the file the Dabao can't sign for it (a key made with `-O resident` is kept on
the Dabao instead, so `ssh-keygen -K` can fetch it on another computer; that needs the PIN).

The key belongs to the security key app's identity on this Dabao (`docs/app-identity.md`):
another app can't use it, and restoring the same recovery words on another Dabao
(`docs/recovery.md`) brings it back.

## Limits

- Tested with OpenSSH's own verifier against what `ssh-keygen` sends; `ssh-keygen` itself
  hasn't run with the Dabao plugged into the same computer yet (the bridge's board is on
  another machine). The CTAP requests are the ones OpenSSH's `sk-usbhid` makes.
- `-O resident` and `ssh-keygen -K` use passkeys and credential management, tested for websites
  but not yet with OpenSSH.
- `ed25519-sk` isn't supported: the security key app signs with P-256 only (the SSH key app's
  `ssh-ed25519` key is the alternative).
- `tiffin ssh-agent` serves one Dabao and its keys; it doesn't forward other keys (run it beside
  the usual agent, or point `IdentityAgent` at it per host).
- The signature counter is always 0 (`docs/fido.md`); OpenSSH doesn't require it to grow.
