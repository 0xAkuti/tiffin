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
app is waiting for one, 5 refused on the device.

The agent lists only that key, signs only for it, and refuses everything else (adding keys,
locking, extensions). It pins the app's identity at start, so another app claiming the same id
can't sign in its place. Its socket is only the user's (`$XDG_RUNTIME_DIR`, mode 0600).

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
- `tiffin ssh-agent` serves one Dabao and one key; it doesn't forward other keys (run it beside
  the usual agent, or point `IdentityAgent` at it per host).
- The signature counter is always 0 (`docs/fido.md`); OpenSSH doesn't require it to grow.
