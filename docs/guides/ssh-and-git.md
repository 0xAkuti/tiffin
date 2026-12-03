# SSH logins and signed git commits

The Security key app is a FIDO2 security key, and OpenSSH (8.2 and later) can use any FIDO2 key
directly. So nothing from Tiffin has to be on the computer. Every login and every signature
needs a touch of PB1.

**Tried with a Dabao:**
- A git signature made by the Dabao's key is accepted by `ssh-keygen -Y verify`.
- OpenSSH's requests were replayed against the app.

**Not yet tried:** `ssh-keygen` with the Dabao plugged into the same computer
([details](../ssh.md)).

## 1. Make a key

```sh
ssh-keygen -t ecdsa-sk -f ~/.ssh/id_dabao -C "dabao"     # touch PB1 when it asks
```

- **The key type:** use `ecdsa-sk`. `ed25519-sk` isn't supported, because the app signs with
  P-256.
- **The files:** `~/.ssh/id_dabao` holds a handle only the Dabao can use, not a private key.
  Copy it to every computer you log in from.
- **On several computers without copying files:** make a resident key instead,
  `ssh-keygen -t ecdsa-sk -O resident -f ~/.ssh/id_dabao`. On another computer,
  `ssh-keygen -K` then fetches it. Both ask for the security key's PIN.
- **macOS:** Apple's bundled `ssh` has no FIDO support. Install OpenSSH from Homebrew
  (`brew install openssh`) and use that `ssh` and `ssh-keygen`.

## 2. Log in to servers

```sh
cat ~/.ssh/id_dabao.pub        # add this line to the server's ~/.ssh/authorized_keys
ssh -i ~/.ssh/id_dabao you@server
```

GitHub and GitLab take it as an SSH key too: Settings → SSH keys → New, type
"Authentication key".

## 3. Sign git commits

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_dabao.pub
git config --global commit.gpgsign true      # every commit; or git commit -S for one
git config --global tag.gpgsign true
```

To have GitHub mark them **Verified**, add the same `.pub` line again in Settings → SSH keys,
this time as type "Signing key".

To check signatures yourself, tell git whose keys to trust:

```sh
echo "you@example.com $(cut -d' ' -f1,2 ~/.ssh/id_dabao.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git log --show-signature -1
```

## A rebase that signs 30 commits

The security key wants a touch for every signature. For long runs, use the **SSH key app**
instead: `tiffin ssh-agent` serves it, and a 2-second hold approves the next 5 minutes. This
does need the Tiffin CLI:

```sh
tiffin install ssh
eval "$(tiffin ssh-agent &)"
git config --global user.signingkey "key::$(tiffin ssh-agent --key)"
```

Its key is a plain `ssh-ed25519`, which also suits servers that don't accept `-sk` keys.
