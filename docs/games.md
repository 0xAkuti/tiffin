# Games the Dabao can't cheat at: dice and blackjack

Status: works on the Dabao (2026-12-03, Dice 1.0.0 and Blackjack 1.0.0, loaded with `--ram`).
- **Board:** dice rolls signed on the device and checked by the web app's code (5 rolls, 1d6 to
  10d100); four blackjack hands, each checked card by card against the deck the Dabao signed,
  and the chips kept in its storage (100 → 104).
- **Fake Dabao:** both web pages, with a stacked deck for a known hand.

Two small apps that show what a signing device adds to a game: the computer, or whoever runs
the game page, can't fake a result, and neither can the device without being caught.

- **Dice** (`io.github.0xakuti.tiffin.dice`, tiffin-apps `apps/dice`): rolls from the device's
  true random number generator, each signed with the app's P-256 key.
- **Blackjack** (`io.github.0xakuti.tiffin.blackjack`, tiffin-apps `apps/blackjack`): the device
  deals from a deck it shuffles and locks in (a signed commitment) before the first card, and
  shows after the hand.

```sh
tiffin install dice
tiffin dice roll 3 6        # 4 + 2 + 6 = 12
tiffin dice key             # the key that signs the rolls
tiffin install blackjack
tiffin blackjack chips      # 104 chips after 4 hands
```

Play both in the web app: **Apps → Dice**, **Apps → Blackjack**. The pages check every
signature and every deck themselves (each app's `page.html` in tiffin-apps, `docs/app-pages.md`), and say so. The
logic is in tiffin-apps `libs/tiffin-fair`, with host tests for both games.

## Why a roll can't be faked

Each signed roll (op 2) carries a 16-byte nonce the web page picks at random. The device signs
`"tiffin.dice.v1\0" ‖ session (8) ‖ roll number u32le ‖ sides ‖ count ‖ dice ‖ nonce length ‖
nonce` (ECDSA P-256 over SHA-256), with a key only this app on this Dabao has (`app-identity.md`).
So:

- **The computer can't make up a roll**: it has no key to sign one.
- **It can't play back an old, good roll**: the old one is signed for another nonce.
- **It can't roll again until it likes the result** without the gap showing in the roll
  numbers, which count up from 1 in a session (drawn when the app starts).

The faces are drawn by rejection sampling from TRNG bytes, so each face is equally likely. The
web page shows the key's fingerprint (the (i) next to Rolls) to compare between computers.

| Op | Request | Reply |
| --- | --- | --- |
| 1 key | - | P-256 public key (x ‖ y, 64) |
| 2 roll | count u8 (1-10), sides u8 (2-100), nonce (0-32) | session (8), roll u32le, sides, count, dice (count bytes), signature (64) |
| 3 quick roll | count u8, sides u8 | text: `3 + 5 = 8` (what `tiffin dice roll` shows) |

## Why the dealer can't cheat

Before the first card, the device:

1. shuffles one deck (Fisher-Yates, TRNG, no modulo bias),
2. commits to it: `SHA-256("tiffin.deck.v1\0" ‖ salt (16) ‖ deck (52))`,
3. signs `"tiffin.blackjack.v1\0" ‖ hand u32le ‖ the player's seed (16) ‖ commitment` with the
   app's P-256 key. The seed is 16 bytes the web page picks for each hand, so the signature is
   fresh, not one from an earlier hand.

Cards come off the deck in order: player, dealer, player, dealer (the hole card, hidden), then
the player's hits, then the dealer's draws. When the hand ends the device shows the salt and the
deck, and the web page checks that:

- the signature is the app's, for this hand and this seed,
- the salt and deck hash to the commitment,
- the deck has each of the 52 cards once,
- every card shown was the next card of that deck.

So the Dabao can't change the next card after seeing what the player does. The page shows
**Deck locked in** while the hand is played, **Fair deck** after, and the deck with the dealt
cards marked under **Show deck**. If a check fails it says which one and "Don't trust this
hand". The page can't see the hole card or the next card while the hand is played: the device
sends only the dealer's up card until the end.

What this doesn't prove: that the shuffle was random. The device sees the player's seed before it
shuffles (the seed doesn't go into the shuffle), so a dishonest app could pick a deck it likes.
It could not change the deck afterwards. Mixing the seed into a deck the device committed to
*before* seeing the seed would close that too: one more round trip per hand.

**Rules.** One deck, shuffled every hand. Dealer stands on all 17s and checks for blackjack
first. Blackjack pays 3 to 2 (rounded down), a win 1 to 1, a push returns the bet. Double down
on the first two cards. No splits, no insurance.

**Chips.** 100 to start, kept as a record in the app's storage, so no program on the computer
can change them. The bet leaves the chips when the hand is dealt, so unplugging mid-hand
doesn't undo a loss. At 0 chips, **Get 100 chips** (op 7) refills.

| Op | Request | Reply |
| --- | --- | --- |
| 1 key | - | P-256 public key (x ‖ y, 64) |
| 2 state | - | the state |
| 3 deal | bet u32le, seed (16) | the state |
| 4 hit, 5 stand, 6 double | - | the state |
| 7 refill | - (only at 0 chips) | the state |

State: chips u32le, hands dealt u32le, phase (0 none, 1 playing, 2 over), then with a hand:
hand u32le, bet u32le, outcome (0 playing, 1 win, 2 blackjack, 3 push, 4 lose), paid u32le, seed
(16), commitment (32), signature (64), player's cards (count, cards), dealer's cards (count,
cards: only the up card while playing), and when over the salt (16) and deck (52). A card is
0-51: rank `c % 13` (ace, 2-10, J, Q, K), suit `c / 13` (♠ ♥ ♦ ♣).

Statuses: 0 ok, 1 bad request, 2 a hand is being played, 3 no hand, 4 bet out of range (or not
enough chips to double), 5 storage failed, 6 the key service didn't answer (device not set up).
Dice: 0 ok, 1 bad request, 2 the key service didn't answer.
