# Ethereum PQ: a post-quantum key for an Ethereum account

The `ethpq` app (tiffin-apps `apps/ethpq`, `io.github.0xakuti.tiffin.ethpq`) holds a **leanSPHINCS**
key and signs with it after a touch. leanSPHINCS is the hash-based scheme EIP-8141 (a draft) names for
Ethereum accounts: nothing but Keccak-256, so nothing for a quantum computer to break. Today it
works with smart accounts whose contract checks the signature, such as ethlabs-org/PQAI-Accounts'
`SimpleSphincsAccount` (ERC-4337). For test networks: the scheme is a draft, the contract is an
example, and there is no screen to show what is signed.

```sh
tiffin install ethpq
tiffin ethpq                    # the public key, 32 bytes
tiffin ethpq sign 0x<hash>      # touch the Dabao; a 7,740-byte signature
```

`tiffin ethpq --fast` is about the second, [fast key](#the-fast-key), made the first time (45 seconds).

## The demo

```sh
git clone --recursive https://github.com/ethlabs-org/PQAI-Accounts && (cd PQAI-Accounts && forge build)
tools/ethpq-demo PQAI-Accounts            # needs Foundry
```

On a local chain (anvil): an account only the Dabao's key can spend from, two sends the account's
contract checks, and one with a bit of the signature changed, which it refuses. On the board
(2026-12-07): 509,934 gas for the send that creates the account, 339,070 for the next. `--fast` uses the
fast key.

## How fast

A signature is about 260,000 Keccak permutations; some of that is a search of random length, so
times vary by a second or so. Measured on the board:

| | Per permutation | Signature |
| --- | --- | --- |
| Rust | about 70 µs | 17-23 s |
| RISC-V assembly | 45 µs, now 40 | 10.5 s (at 45) |
| the SHA-3 engine alone | 68 µs | not built |
| assembly and the SHA-3 engine together | 30 µs | 7.2-8.8 s |
| and three BIO cores | 20 µs | 4.9-5.2 s |
| **and chains of hashes as one job** | **16 µs** | **4.0-4.9 s** |
| **and half of it [prepared](#prepared-signatures)** | 16 µs | **1.5-3.5 s, 2 on average** |
| the fast key | 16 µs | **1.2-2.5 s** |

For scale, nconsigny/SPHINCS- *estimates* 86 s for a comparable signature on a Ledger Nano S+; nobody
has measured it.

Why it fits here: the key's top tree (1 KiB of public nodes) is kept in app data, which halves the
work, and hundreds of hashes fit in RAM at once. The app uses up to 192 KiB.

## The SHA-3 engine

The chip's hash engine takes 68 µs for a permutation, longer than the CPU's 40, so it only pays next
to it. A server in bao1x-hal-service (`servers/keccak.rs`) takes a batch of states, gives the engine one at a
time and does the others itself meanwhile. Most of a signature is chains of hashes, each of the one before: the
server does up to four of them as one job, so states and results needn't go back and forth. Any app can use it (`tiffin_app::Keccak`, tiffin-sdk
`docs/app-abi.md`); on older firmware the app hashes by itself.

Security-critical, review line by line:

- The loader gives that service two pages that nobody had before: the hash engine's registers
  and the first page of the crypto engine's RAM. The **DMA**, which can read any memory, stays locked for
  everyone, and so do the engine's global registers and the AES and public-key engines.
- Apps still can't map the engine (tiffin-evil's step 2: refused). The server only ever starts Keccak-f,
  on the caller's own lent pages, and clears the engine's RAM before it answers: the states are secret.
- It checks the engine against the CPU at start, and works without it if they differ or it stops.

## The BIO cores

The BIO has four small RISC-V cores at 700 MHz, meant for I/O. One (3) reads both touch pads in turn
(`touch.md`); the others (0 to 2) hash for the same server, at 99 µs a permutation each (xous-core
`servers/keccak_bio.py` writes their code, `keccak_bio.rs` drives them). It was first run on the chip's published RTL in a simulator. The BIO's
registers are slow to reach, 90-160 ns, so a core keeps its last state and is sent only what differs.

Security-critical, review line by line:

- Code on any BIO core can read every BIO FIFO, and secret states pass through one. So before anyone but the USB service
  (the touch sensors) starts or stops a core, the hashing cores are stopped and cleared, until the next restart.
  Signing goes on without them (tried on the board: 2.9 s instead of 2.0 for the same message).
- Between jobs they keep the last state, and the public parts of a chain's later ones. Only bao1x-hal-service can reach their memory.
- They are checked against the CPU at first use, and done without if they differ or stop. BIO DMA stays locked.

## Prepared signatures

More than half of a reference signature doesn't depend on the message, only on which of the key's 2^26 leaves
signs. So the app makes 16 random lower trees, with what is above them, when it has nothing else to do, and
tries random values in the signature until the message picks a leaf below one of them.

| Trees left | Signature |
| --- | --- |
| 5 to 16 | 1.5-3.5 s |
| 1 to 4 (only the upper part is used) | 2.7-4.1 s |
| none | 4-5 s |

Each signature uses up a tree. It takes the app about 6 s to make a new one, 90 s for all 16. It starts once the
reference key is asked for after a restart, and pauses half of the time for the other apps. Meanwhile,
heavy computing in another app takes 1.7 times as long; short requests hardly change.

- **This is Tiffin's own variation; nobody else has reviewed it.** The public key is the same. With the same random value
  a signature is EthLib's byte for byte (tested); with no trees left it is EthLib's altogether.
- **It shouldn't cost any security**: trees are picked at random before the message is known, and each signs once at most,
  even if the touch is refused. So leaves are used as evenly as without it, and the limit stays 2^30.
- Trees are only in RAM, so a restored backup can't bring one back.
- A computer that keeps asking without a touch can use them up. Then signing is slower, nothing else.

## The fast key

A second key of the same seed, with another public key. Its signatures look like any other, so every verifier
takes them, in a third of the time. How: eight secret values from each hash instead of one, and signing
only with 2^13 of the scheme's 2^26 leaves, whose trees are made once with the key (9 KB of public nodes
in app data).

- **This is Tiffin's own variation; nobody else has reviewed it.** The reference key, EthLib's byte for byte,
  stays the default.
- **It may sign 65,536 times**, which the app counts and enforces; after that a forger's chances rise fast.
  Up to there they are below the reference's by the usual estimate (2^-158 against 2^-130; 16-byte hashes hold
  both to 2^-128).
- **The count is app data.** Removing the app with its data, or restoring an old backup, turns it back,
  so someone who does that on purpose can sign past the limit.

## The key

- The seed is Keccak-256 of an X25519 agreement between the key service's `ethpq` key and a fixed
  point. It belongs to this app on this device, and the recovery words bring it back. The X25519
  public key is never asked for, so no elliptic-curve public key is out there to break.
- It is not below the Ethereum app's accounts: `ethpq` has its own address, the smart account's.
- A key may sign 2^30 times. Signing keeps no state that lasts, so a restored backup can't reuse a one-time key.
- The app checks every signature before handing it out. That catches a wrong result, not a targeted attack: a
  well-placed fault in the reference key's upper trees can give a signature that verifies and still leaks, as with
  any SPHINCS+ signer. The fast key compares what it makes again with what it kept.

Tested against EthLib's vectors (commit f0e41b61) and Ethlabs' reference verifier.
