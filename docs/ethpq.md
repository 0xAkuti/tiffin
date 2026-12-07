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

## The demo

```sh
git clone --recursive https://github.com/ethlabs-org/PQAI-Accounts && (cd PQAI-Accounts && forge build)
tools/ethpq-demo PQAI-Accounts            # needs Foundry
```

On a local chain (anvil): an account only the Dabao's key can spend from, two sends the account's
contract checks, and one with a bit of the signature changed, which it refuses. On the board
(2026-12-07): 509,934 gas for the send that creates the account, 339,070 for the next.

## How fast

A signature is about 250,000 Keccak permutations; some of that is a search of random length, so
times vary by a second or so. Measured on the board:

| | Per permutation | Signature |
| --- | --- | --- |
| Rust | about 70 µs | 17-23 s |
| RISC-V assembly | 45 µs | 10.5 s |
| the SHA-3 engine alone | 68 µs | not built |
| **assembly and the SHA-3 engine together** | **30 µs** | **7.2-8.8 s** |

For scale, nconsigny/SPHINCS- *estimates* 86 s for a comparable signature on a Ledger Nano S+; nobody
has measured it.

Why it fits here: the key's top tree (1 KiB of public nodes) is kept in app data, which halves the
work, and a batch of 64 hashes fits in RAM at once. The app uses 136 KiB.

## The SHA-3 engine

The chip's hash engine takes 68 µs for a permutation, longer than the CPU's 45, so it only pays next
to it. A server in bao1x-hal-service (`servers/keccak.rs`) takes a batch of states, gives the engine one at a
time and does the others itself meanwhile. Any app can use it (`tiffin_app::Keccak`, tiffin-sdk
`docs/app-abi.md`); on older firmware the app hashes by itself.

Security-critical, review line by line:

- The loader gives that service two pages that nobody had before: the hash engine's registers
  and the first page of the crypto engine's RAM. The **DMA**, which can read any memory, stays locked for
  everyone, and so do the engine's global registers and the AES and public-key engines.
- Apps still can't map the engine (tiffin-evil's step 2: refused). The server only ever starts Keccak-f,
  on the caller's own lent pages, and clears the engine's RAM before it answers: the states are secret.
- It checks the engine against the CPU at start, and works without it if they differ or it stops.

## The key

- The seed is Keccak-256 of an X25519 agreement between the key service's `ethpq` key and a fixed
  point. It belongs to this app on this device, and the recovery words bring it back. The X25519
  public key is never asked for, so no elliptic-curve public key is out there to break.
- It is not below the Ethereum app's accounts: `ethpq` has its own address, the smart account's.
- A key may sign 2^30 times. Signing keeps no state, so a restored backup can't reuse a one-time key.
- The app checks every signature before handing it out, so a faulty one doesn't leave the device.

Tested against EthLib's vectors (commit f0e41b61) and Ethlabs' reference verifier.
