# Ethereum PQ: a post-quantum key for an Ethereum account

The `ethpq` app (tiffin-apps `apps/ethpq`, `io.github.0xakuti.tiffin.ethpq`) holds a **leanSPHINCS**
key and signs with it after a touch. leanSPHINCS is the hash-based scheme EIP-8141 (a draft) names for
Ethereum accounts: nothing but Keccak-256, so nothing for a quantum computer to break. Today it
works with smart accounts whose contract checks the signature, such as ethlabs-org/PQAI-Accounts'
`SimpleSphincsAccount` (ERC-4337), on any EVM chain, from the command line or the [web app](#in-the-browser). For test networks: the scheme is a draft, the contract is an
example, and there is no screen to show what is signed.

```sh
tiffin install ethpq
tiffin ethpq                    # the public key, 32 bytes
tiffin ethpq sign 0x<hash>      # touch the Dabao; a 7,740-byte signature
```

## In the browser

The web app's Ethereum PQ page (tiffin-web) uses the key with a browser wallet such as MetaMask or Rabby, on
whatever EVM chain the wallet is on; it suggests Sepolia. It shows the account's address and balance, adds
funds from the wallet, and sends ETH or calls contracts, several in one go if wanted: the Dabao signs the
operation after a touch, the wallet submits it to the EntryPoint and pays the gas, and the account pays the
wallet back. Only the Dabao's key can spend from the account; it has no elliptic-curve key.

- **Without a wallet.** The page reads the chain through a public node (publicnode.com: Sepolia first, the
  chain last shown, or one picked; Hoodi, Base Sepolia, Ethereum, OP, Base, Arbitrum): the balance, tokens,
  details and apps work, and the Dabao signs apps' messages. What sends (Send, Add funds from the wallet,
  setting a chain up, apps' transactions) asks for a wallet to pay the gas.
- **Add funds by QR code.** With a wallet or without, Add funds shows the account's address as a QR code
  (EIP-681, `ethereum:<address>@<chain id>`) for a phone's wallet to send to.

- **Contract calls.** For a contract verified on Sourcify (a proxy's implementation included) the page lists
  its functions and takes their arguments; otherwise call data in hex. The page asks sourcify.dev about each
  address typed in. Calls are tried on the chain before the touch (once the account exists), so one that
  would fail is caught; in a batch none happens if one fails. The Dabao has no screen: the page is what shows
  what is signed.
- **Tokens.** The page lists the account's ERC-20 tokens on the wallet's chain with their balances: those
  imported by address, those a transaction from the page moved to or from the account (read from its
  Transfer events), and a few well-known ones the account holds (Sepolia: USDC, WETH, UNI). The list is kept
  in the browser per chain. Send takes a token and an amount in its decimals. A contract call to a token
  (`transfer`, `approve`, `transferFrom`) takes its amount in the token's units too, with ERC-20's functions
  when the token isn't verified on Sourcify. Apps' token transfers and approvals show as "Send 5 USDC" or
  "Let 0x… spend 5 USDC".
- **Progress.** Sending, adding funds and what apps ask show their steps in the dialog they started from:
  checked on the chain, touch, signature, the wallet's confirmation, the block. Closed while it runs, the
  result comes as a notification.
- **Balance.** What operations set aside for gas and didn't use stays with the EntryPoint as the account's
  deposit, and the next operation uses it first; the page counts it in the balance.
- **Paying the wallet back.** The EntryPoint pays for the gas it measures; the operation's 7.7 KB of calldata
  it doesn't, so the page asks the chain what it charges for it (with a floor price, as on Sepolia, that
  also covers part of what is measured). The page asks the wallet to submit at the operation's own fees, which
  is what the account pays back per gas; a wallet may change them. Measured on the board: 96-103% of what the
  wallet paid, on Sepolia (2026-12-09) and on a local chain, except the first operation on Sepolia (79% on a
  fork: making the account costs 500,000 gas more there, which the EntryPoint doesn't count). On rollups the
  wallet also pays their L1 data fee, which isn't paid back.

- **Same addresses on every chain.** The contracts (EntryPoint v0.9, the leanSPHINCS verifier, the account
  factory, from PQAI-Accounts) are made through the usual CREATE2 deployer, so they, and the Dabao's account,
  have the same address everywhere. A chain without them is set up once from the page: five transactions
  from the wallet (8.2 million gas on a local chain). `tools/ethpq-contracts` makes the list from a PQAI-Accounts build;
  the contracts are GPL-3.0, and the list says where their source is. On Sepolia all of them are verified on
  Sourcify (2026-12-09, from PQAI-Accounts d4d93bc): the five, the SimpleSphincsAccount implementation and
  the SenderCreator their constructors made, and the account at 0x37E4…b08A as a proxy to the implementation.
  The build has no metadata hash, so it is a match rather than an exact match. FrameOps is Yul, which
  `forge verify-contract` sends as Solidity, so it went through Sourcify's API with the compiler's own input.
- **The wallet's account must be a plain one.** The EntryPoint takes operations only from an account
  without code, so one upgraded to a smart account (EIP-7702) can't submit them; the page says so.
- The chain needs the CREATE2 deployer (nearly all have it) and the Cancun opcodes.
- **Gas.** On Sepolia (2026-12-09): 1,007,295 for the send that makes the account, 555,928 for the next,
  578,456 for ETH and a USDC `approve` in one; most of it is the signature's 7.7 KB of calldata.

### Apps, through WalletConnect

The page connects the account to Ethereum apps with WalletConnect v2: paste the `wc:` link from the app's
connect dialog, or scan its QR code. It is WalletConnect's wallet side written for this page from the specs
and the reference code (`src/lib/tiffin/walletconnect.ts`, no SDK): pairing, the relay's JWT login with the
page's own Ed25519 key, x25519 and ChaCha20-Poly1305 envelopes, sessions (kept in the browser for a week),
requests, pings, events and disconnecting. The relay (relay.walletconnect.org) needs a project ID, free at
walletconnect.com: built in with `VITE_WC_PROJECT_ID`, or entered on the page.

Apps reach the account while Tiffin is open in the browser, on any of its pages: what they ask opens in a
sheet over whichever page is open, one at a time (closed, it waits; "N waiting" on the Ethereum PQ page opens
it again), the app gets a count in the sidebar and the tab's title, and someone on another tab or window gets
a notification. A touch and the Dabao do the rest. The page connects again after a reload, and
asks the wallet it used then (without a prompt, if it still allows the site).

- `eth_sendTransaction` and `wallet_sendCalls` (EIP-5792, a batch in one operation): sent as from the page's
  Send, by the browser wallet. The app gets the bundle transaction's hash. Several sends waiting from one app
  on one chain show together and go in one operation with one touch ("Approve 2"): if one fails, none happens.
  "One at a time" splits them.
- `personal_sign` and `eth_signTypedData_v4`: the Dabao signs the account's `replaySafeHash` of the message's
  hash (EIP-712 in the account's domain), and the app checks it with the account's `isValidSignature`
  (EIP-1271). Before the account exists on the chain the signature comes with how to make it (ERC-6492),
  which viem and universal validators take. Apps that only recover elliptic-curve signatures can't check it.
- `wallet_switchEthereumChain` switches the browser wallet (without one, the chain the page reads);
  `eth_chainId`, `eth_accounts`, `wallet_getCapabilities` and `wallet_getCallsStatus` are answered without
  asking.
- A request for another chain switches the browser wallet to it first (without one, the chain the page reads,
  if it has a public node).

Tested on Sepolia with WalletConnect's sample dapp (react-app.walletconnect.com, SDK 2.23) through the real
relay: it connects; the Dabao signs its `personal_sign`, which the dapp checks as valid with the account's
contract; it sends its `eth_sendTransaction`, and two of them in one (`e2e/walletconnect.spec.ts`).

## The demo

```sh
tools/ethpq-demo                                   # a local chain (anvil); needs Foundry
ETHPQ_DEMO_KEY=0x… tools/ethpq-demo --rpc-url https://ethereum-sepolia-rpc.publicnode.com
```

An account only the Dabao's key can spend from, two sends the account's contract checks, and one with a bit
of the signature changed, which the verifier refuses. Contracts the chain lacks are deployed first, at the
same addresses as from the web app. On a local chain, anvil's test account submits and funds; on another, the
account of `ETHPQ_DEMO_KEY` does, and gets the sent ETH (0.0001 a send) unless `--to` says otherwise. On the
board (2026-12-09): on a local chain 510,076 gas for the send that creates the account, 339,130 for the next;
on Sepolia 1,007,295 and 555,928 (it charges calldata at a floor price), each signed in 1.8-2.9 s.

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

For scale, nconsigny/SPHINCS- *estimates* 86 s for a comparable signature on a Ledger Nano S+; nobody
has measured it.

Why it fits here: the key's top tree (1 KiB of public nodes) is kept in app data, which halves the
work, and hundreds of hashes fit in RAM at once. The app uses up to 172 KiB.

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

Each signature uses up a tree. It takes the app about 6 s to make a new one, 90 s for all 16. It starts when the
Dabao is plugged in, and pauses half of the time for the other apps. Meanwhile,
heavy computing in another app takes 1.7 times as long; short requests hardly change.

- **This is Tiffin's own variation; nobody else has reviewed it.** The public key is the same. With the same random value
  a signature is EthLib's byte for byte (tested); with no trees left it is EthLib's altogether.
- **It shouldn't cost any security**: trees are picked at random before the message is known, and each signs once at most,
  even if the touch is refused. So leaves are used as evenly as without it, and the limit stays 2^30.
- Trees are only in RAM, so a restored backup can't bring one back.
- A computer that keeps asking without a touch can use them up. Then signing is slower, nothing else.

## The key

- The seed is Keccak-256 of an X25519 agreement between the key service's `ethpq` key and a fixed
  point. It belongs to this app on this device, and the recovery words bring it back. The X25519
  public key is never asked for, so no elliptic-curve public key is out there to break.
- It is not below the Ethereum app's accounts: `ethpq` has its own address, the smart account's.
- A key may sign 2^30 times. Signing keeps no state that lasts, so a restored backup can't reuse a one-time key.
- The app checks every signature before handing it out. That catches a wrong result, not a targeted attack: a
  well-placed fault in the reference key's upper trees can give a signature that verifies and still leaks, as with
  any SPHINCS+ signer.

Tested against EthLib's vectors (commit f0e41b61) and Ethlabs' reference verifier.
