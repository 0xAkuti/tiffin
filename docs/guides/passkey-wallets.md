# Smart wallets with a passkey

Some Ethereum wallets are smart contracts whose owner is a **passkey**, not a seed phrase. The
contract checks the passkey's P-256 signature itself; chains with the P-256 precompile
(RIP-7212, for example Base) make that cheap. The Security key app makes ordinary P-256
passkeys, so it can be such an owner with no Ethereum app involved. Examples are Coinbase Smart
Wallet (keys.coinbase.com) and wallets built on Safe's or ZeroDev's passkey modules.

**Not yet tried with a Dabao.** This follows from the standards (WebAuthn, ES256) and is listed
because it costs nothing to try.

## How

1. Set the security key's PIN first, with `tiffin passkeys pin` or the web app's Security key
   page. Passkey wallets make **discoverable** credentials, and those need it.
2. Create the wallet. When the browser asks where to save the passkey, choose **a security key**
   (not this device or a phone), then touch PB1.
3. Each transaction asks for the passkey: enter the PIN when asked and touch PB1.

## What to keep in mind

- **The passkey is the wallet.** Without it, and without the wallet's own recovery options, the
  funds are out of reach. Add a second owner or a recovery method if the wallet offers one.
- **Losing the Dabao:** a passkey belongs to the Security key app's identity on that Dabao.
  Restoring your recovery phrase and a backup (`tiffin backup` before, `tiffin restore` after)
  on another Dabao brings discoverable passkeys back ([recovery.md](../recovery.md)). Test that
  before trusting it with money.
- **No screen:** like the Ethereum app, the Dabao can't show what you approve. The touch approves
  what the website and browser show you.
- **The recovery phrase's own accounts:** for those, use the Ethereum app with a wallet that
  supports a Ledger ([eth.md](../eth.md)).
