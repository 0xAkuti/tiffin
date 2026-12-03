# Nostr apps

The Nostr app keeps your Nostr key on the Dabao. Nostr apps reach it through a **remote
signer** (NIP-46, also called a "bunker" or "Nostr Connect"). You run the signer in the Tiffin
web app or with `tiffin nostr signer`, and the app sends it what to sign through relays.

**Tried with a Dabao:** the key, signing, NIP-44 both ways, and the signer through a public relay
with a scripted client. **Not yet tried:** real Nostr apps. They speak the same NIP-46, so they
should work. Details: [nostr.md](../nostr.md).

## 1. Install the Nostr app

In the web app, open **Get apps → Nostr → Install**, or run `tiffin install nostr`.

Your Nostr key comes from your recovery phrase, as NIP-06 describes. Apps that accept a recovery
phrase make the same key.

## 2. Start the signer

- **Web app:** open **Apps → Nostr** and choose **Start**. Keep the tab open. The signer keeps
  running while you use other pages, and starts again the next time you open the site.
- **Command line:** `tiffin nostr signer`, which runs until Ctrl-C.

It shows a `bunker://…` address.

## 3. Log in to the Nostr app

In the Nostr app, choose the login that uses a remote signer: "bunker", "Nostr Connect", or
"remote signer". Then either:

- **Paste the `bunker://` address.** The app connects and asks for your public key. The address
  works for one app; the signer shows a new one for the next.
- **Or, if the app shows a `nostrconnect://` address or QR code,** copy the address and paste it
  into the web app's "Or, if the app shows a nostrconnect:// address" box, or run
  `tiffin nostr signer --connect 'nostrconnect://…'`.

## 4. Touch to sign

Each post, like, follow, relay login and direct message waits for a touch of PB1. The web app
says what it's for, for example "Sign a reaction".

- **A burst of requests:** hold PB1 for 2 seconds instead of tapping. That approves the next 5
  minutes at once.
- **Refuse:** touch PC1.
- **Lock again:** touch PC1 while nothing waits, or run `tiffin lock`.

## Good to know

- **Where the signer runs:** it needs this computer on, with the tab or command running. A Nostr
  app on your phone can use it too, as long as the computer's signer is running.
- **Removing an app's access:** in the web app, **Connected apps → Forget**. **New signer
  address** (under Relays) forgets every app.
- **Old-style DMs (NIP-04):** not supported. Apps that still use them for direct messages show
  an error for those. NIP-17 messages (NIP-44) work up to about 1.8 KB.
