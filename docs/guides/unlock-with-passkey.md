# Unlock a disk or a password manager with the Dabao

The Security key app answers FIDO2's `hmac-secret` extension, which browsers expose as
WebAuthn's `prf`. A program gives the Dabao a fixed input and gets back a 32-byte secret that only
this Dabao, with a touch, can produce. Programs use that secret as the key to their data.
Details: [fido.md](../fido.md#secrets-for-disk-and-database-unlock-hmac-secret-app-240).

**Tried with a Dabao:** `hmac-secret` and `prf` through python-fido2's client.
**Not yet tried:** the programs below. They use the standard extension, so they should work,
but treat them as untested until they are.

Keep another way in for each of them (a recovery key or a second key). If the Dabao is lost,
restoring your recovery phrase on another Dabao brings the same secrets back, because they are
derived from it.

## A Linux disk (LUKS) at boot

```sh
sudo systemd-cryptenroll --fido2-device=auto /dev/nvme0n1p3    # PIN and a touch
# /etc/crypttab: add fido2-device=auto to the volume's options, then rebuild the initramfs
sudo systemd-cryptenroll --recovery-key /dev/nvme0n1p3         # and keep this somewhere safe
```

At boot, the system asks for the security key's PIN and a touch instead of the passphrase. The
passphrase you had keeps working unless you remove it.

- **The PIN:** set the security key's PIN first, with `tiffin passkeys pin` or the web app's
  Security key page.
- **The touch:** `--fido2-with-user-presence=yes` (the default) asks for one. Leave it on.
- **Home directories:** `systemd-homed` can do the same, with
  `homectl update USER --fido2-device=auto`.

## Bitwarden

Bitwarden can log in with a passkey and **unlock the vault with it**, which is where `prf` comes
in. In the web vault, open Settings → Security → Login with passkey → Turn on, and choose the
Dabao when the browser asks. Pick "Use for vault encryption" if offered (that is the `prf` part).
After that, logging in with the Dabao plus a touch opens the vault without the master password.

Chrome and Edge on desktop pass `prf` to security keys; check that your browser does.

## KeePassXC: not the standard one

Stock KeePassXC's "hardware key" is YubiKey's HMAC-SHA1 challenge-response, not FIDO2. The Dabao
doesn't offer that. Forks such as **keepass-fido2-unlock** use `hmac-secret` and should work.
