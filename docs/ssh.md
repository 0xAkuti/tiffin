# SSH and git signing with the Dabao

Status: works with OpenSSH on the board (2026-12-01): a git signature made by the Dabao's
security key is accepted by `ssh-keygen -Y verify` (`tests/fido`,
`test_openssh_ecdsa_sk_key_and_git_signature`).

The security key app (`docs/fido.md`) signs with P-256, which is OpenSSH's `ecdsa-sk` key
type (OpenSSH 8.2 and later). Nothing else to install: OpenSSH talks to the Dabao as it does
to any FIDO2 security key. Every login and every signature needs a touch of the Dabao.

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
- `ed25519-sk` isn't supported: the security key app signs with P-256 only.
- The signature counter is always 0 (`docs/fido.md`); OpenSSH doesn't require it to grow.
