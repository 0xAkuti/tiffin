# Guides: the Dabao with other programs

Most of these use standard protocols the computer already speaks, so they work **without
installing Tiffin**. Tiffin, or its web app, is needed once to set the Dabao up and install the
apps.

| Guide | You need | Tiffin software? |
| --- | --- | --- |
| [SSH logins and signed git commits](ssh-and-git.md) | the Security key app, OpenSSH 8.2+ | no (or `tiffin ssh-agent` for plain `ssh-ed25519` keys) |
| [Unlock a disk or a password manager](unlock-with-passkey.md) | the Security key app | no |
| [Nostr apps](nostr-apps.md) | the Nostr app | the web app, or `tiffin nostr signer` |
| [Ethereum wallets](../eth.md) | the Ethereum app, the wallet build of the firmware | no |
| [Smart wallets with a passkey](passkey-wallets.md) | the Security key app | no |

Each guide says what has been tried with a Dabao, and what only follows from the standards and
is still to be tried.
