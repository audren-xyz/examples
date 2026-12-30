# Audren examples

Small programs that show how to use Audren from **TypeScript, Rust, Swift and Kotlin**. Every one runs offline, needs no keys and no money, and checks its own results, so you can run it first and change it afterwards.

## Run them

They build against the Audren source, so clone it next to this repository:

```bash
git clone https://github.com/audren-xyz/audren
git clone https://github.com/audren-xyz/examples
(cd audren/packages/sdk && npx --yes pnpm@10 install --frozen-lockfile && npx --yes pnpm@10 build)  # TypeScript
(cd audren && cargo build -p audren-ffi --release)                                                   # Swift and Kotlin
```

In your own TypeScript app, `npm install @audren-xyz/sdk` is enough.

## TypeScript

```bash
cd examples/typescript
npx --yes pnpm@10 install
node examples/quickstart.mjs   # one of them
npx --yes pnpm@10 test         # all of them
```

**Start here**

| File | What it shows |
|---|---|
| `quickstart.mjs` | Prove a private payment and check the proof. Share a viewing key that its receiver can verify |
| `portfolio-recovery.mjs` | Find everything a user owns from the seed: balances, Cards, claim links, open swaps, receiving keys |
| `raw-zero-sdk.mjs` | Work with the program using only its IDL and SHA-256, without the SDK |

**Payments**

| File | What it shows |
|---|---|
| `contact-channel-recovery.mjs` | A first payment to somebody, cheaper repeat payments, and finding the channel again from the seed |
| `merchant-invoicing.mjs` | Get paid with an invoice reference, read payments with a key that cannot spend, issue a receipt |
| `bearer-notes.mjs` | Claim links: money in a link |
| `arbitrary-token2022.mjs` | Register any compatible token, and account for transfer fees |
| `gma-scanner.mjs` | Read and check the pool from any RPC, with the seed or a viewing key |

**Cards**

| File | What it shows |
|---|---|
| `spending-card.mjs` | Open a Card, pay with it, take the rest back with the seed alone |
| `card-swap.mjs` | Swap from a Card straight into the pool |

**Swaps and DeFi**

| File | What it shows |
|---|---|
| `private-swap.mjs` | Swap through Jupiter, bloXroute, Titan, DFlow, OKX, Bedrock or your own venue. `--live` uses real quotes and sends nothing |
| `custom-escrow-cpi.mjs` | Use any Solana program from the vault, in the two ways that exist |
| `kamino-private-defi.mjs` | Lend on Kamino |
| `jupiter-lend-private-defi.mjs` | Lend on Jupiter Lend. `--live` uses the real API and sends nothing |

**Proofs for others**

| File | What it shows |
|---|---|
| `holdings-proof.mjs` | Receipts, a bundle for an auditor, and a proof of "at least 100,000 USDC" that hides the balance |
| `proof-permissions.mjs` | Let one recipient ask for such a proof, for one purpose, for a limited time |

**Transactions**

| File | What it shows |
|---|---|
| `pq-txv2-readiness.mjs` | Transaction sizes today, and with post-quantum signatures |

## Rust

```bash
cd examples/rust
cargo run --release --bin quickstart
```

| Binary | What it shows |
|---|---|
| `quickstart` | Prove a private payment and check the proof |
| `shielded_transfer` | A first payment to somebody, then a cheaper repeat payment |
| `spending_card` | Open a Card, pay with it, take the rest back with the seed alone |
| `institutional_audit` | Receipts, viewing keys, and a relying party that asks for a proof of holdings on its own terms |
| `custom_escrow_cpi` | The secrets, addresses and route hashes of a private swap |

## Swift and Kotlin

```bash
(cd examples/swift/quickstart && swift run AudrenQuickstart)   # macOS 13 or iOS 15 and later
(cd examples/kotlin && gradle run --quiet)                     # JDK 21
```

Both do the same: a wallet, a Card and its payments, a claim link, a receipt, and checking a proof of holdings.

## On a real cluster

[`live-cluster-e2e.mjs`](https://github.com/audren-xyz/audren/blob/main/scripts/live-cluster-e2e.mjs) goes through deposits, payments, Cards and swaps with real transactions on devnet or mainnet. To run a relay of your own, see [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway).
