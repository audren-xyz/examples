# Audren Four-Language Examples (`PROTOCOL_VERSION = 1`)

Runnable reference examples across **Rust**, **TypeScript (`@audren-xyz/sdk@1.25.0`)**, **Swift (`AudrenSDK`)**, and **Kotlin (`xyz.audren.sdk`)** — starting with a **zero-SDK, zero-Gateway** raw Solana integration built directly from the published Codama & Anchor IDLs.

> **Prerequisites:** Clone [`audren-xyz/audren`](https://github.com/audren-xyz/audren) as a sibling directory (`../audren`) and build the local SDK and FFI crates (matching `.github/workflows/ci.yml`):
> ```bash
> (cd ../audren/packages/sdk && CI=1 npx --yes pnpm@10 install --frozen-lockfile && CI=1 npx --yes pnpm@10 build)
> (cd ../audren && cargo build -p audren-ffi --release) # required for Swift & Kotlin examples
> ```
> TypeScript applications outside this repo can also install `@audren-xyz/sdk@1.25.0` directly from npm.

## Execution Scope at a Glance

All **24** examples in this repository run **offline with reproducible assertions** (zero RPC keys, zero Gateway dependency, zero real funds required) so CI and local developers can verify real proof generation, wire encoding, PDA derivation, and recovery formats without live cluster state. `private-swap.mjs` and `jupiter-lend-private-defi.mjs` also support `--live` for live Mainnet quotes and instruction fetches (zero real funds spent). For **full on-chain execution**, see:
- **Simulated On-Chain (LiteSVM, full sBPFv3 program + mock router/hook/CPI):** `../audren/crates/audren-client/tests/litesvm_e2e.rs` and `../audren/crates/audren-ffi/tests/cross_sdk_litesvm.rs`
- **Live Devnet & Mainnet E2E (real Solana RPC + Gateway):** `../audren/scripts/live-cluster-e2e.mjs` and [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)

## 1. TypeScript (`17` Runnable Scripts)

```bash
cd typescript && CI=1 npx --yes pnpm@10 install && CI=1 npx --yes pnpm@10 test
```

| Script | Mode | Demonstrates |
|---|---|---|
| `raw-zero-sdk.mjs` | Offline Wire / IDL | **Zero-SDK, zero-Gateway** raw Solana encoding, state parsing, `LeafPage` auditor check, & raw SHA-256 Card/ClaimLink/DefiTicket recovery directly from `audren.anchor.json` & `audren.codama.json` (`22` instructions) |
| `quickstart.mjs` | Offline Real WASM Proof | Local browser/Node WASM `SmallWood+GKR` spend proof generation and verification |
| `portfolio-recovery.mjs` | Offline Seed Recovery | **One-call `recoverWalletPortfolio`** recovering Vault balances, active Spending Cards (found and reclaimed without rebuilding their signing trees), Claim Links, expired DeFi escrows, short `aud1…` address, & optional Gateway ledger pages (leaf and nullifier pages verified against roots from your RPC and covered memo/mail history prefixes verified against rolling SHA-256 heads in `PoolConfig`) |
| `spending-card.mjs` | Offline Local Crypto | Single-transaction Everyday Spending Card (`WOTS+`) signing, verification, and `576 B` cold-seed reclaim |
| `v12-card-swap-and-defi-dst.mjs` | Offline Wire / Crypto | Audren `v1.2.0` 1-TX inbound `0x03 DepositMasp` (`DEP_FLAG_HAS_DEFI_DST = 0x04`) + cold-seed `MEMO_FLAG_DEFI_DST` recovery and `0x12 CardSwap` (`CARD_FLAGS.RE_SHIELD = 0x04`) atomic swap re-shielding |
| `bearer-notes.mjs` | Offline Local Crypto | Shareable Bearer Claim Links (`audb1…`) creation, parsing, and fragment encoding |
| `custom-escrow-cpi.mjs` | Offline Wire / Context | Protocol-neutral arbitrary Solana program composition: **Direct Escrow CPI** (readonly authority + `checkDefiSettlementTxFit`) + **Seed-Derived 2-Step Disposable Signer** (`#[account(mut)] pub signer`) |
| `private-swap.mjs` | Offline + `--live` | Multi-aggregator `AudrenSwapRouter` covering **Jupiter**, **bloXroute (Blox)**, **Titan**, **DFlow**, **OKX** (WebCrypto HMAC-SHA256), **Bedrock**, `'auto'` ranked fallback, `checkDefiSettlementTxFit`, & custom adapters |
| `kamino-private-defi.mjs` | Offline Wire / Context | Optional Kamino Finance example: **KLend** 12-account Direct Escrow CPI (`depositReserveLiquidity`, `redeemReserveCollateral`, `buildRefreshReserveInstruction`) & **KVault** planning metadata (`instructionsBuilt: false`) |
| `jupiter-lend-private-defi.mjs` | Offline + `--live` | Optional **Jupiter Lend Earn** (`USDC <-> jlUSDC`) instruction planning, strict firewall validation, & seed-derived 2-step sweep (`ixRegisterAssetVault` + exact-balance `0x03 DepositMasp` + `CloseAccount`) |
| `holdings-proof.mjs` | Offline Real WASM Proof | Scoped Single-TX View Key (`audtx1…`) + Multi-TX Audit Bundle (`verifyAudrenDisclosure`, direct LeafPage RPC check) + Mode 3 Zero-TX Threshold Proof of Holdings (including post-spend rejection) |
| `proof-permissions.mjs` | Offline Real WASM Proof | 10-mode Zero-TX Proof Permissions (`audren-permission/v2`: recipient/purpose/expiry/single-use/revocation) |
| `merchant-invoicing.mjs` | Offline Local Crypto | Private merchant payment + encrypted 88-bit `invRef` via watch-only `audivk1…` + verifiable Mode 1 receipt |
| `gma-scanner.mjs` | Offline Fixture Recovery | Cold-seed & watch-only `audfvk1…` recovery over in-memory ledger page fixtures (mirroring `getMultipleAccounts` format) |
| `arbitrary-token2022.mjs` | Offline Wire / Math | Permissionless Token-2022 `AssetVault` registration & 1-hop transfer-fee accounting |
| `pq-txv2-readiness.mjs` | Offline Wire Audit | Builds & sizes Tx v1 (`4 kB`) and builds + cryptographically verifies Tx v2 `ML-DSA-44` (`8 kB` / `12 kB`) across Native SOL & SPL Deposit, CardPay, and `PinCheckpoint` |
| `contact-channel-recovery.mjs` | Offline Local Crypto | `1,166 B` X-Wing first contact + rotated `55 B` Contact Channel recovery (with encrypted `invRef`). Rotation protects earlier payments only: a leaked channel key opens later ones |

## 2. Rust (`5` Offline Native Binaries)

```bash
cd rust
for b in quickstart shielded_transfer spending_card institutional_audit custom_escrow_cpi; do
  cargo run --release --bin "$b"
done
```

| Binary | Demonstrates |
|---|---|
| `quickstart` | Native `SmallWood+GKR` spend proof generation and verification |
| `shielded_transfer` | `1,166 B` X-Wing first contact + rotated `55 B` Contact Channel repeat payment |
| `spending_card` | `sign_card_tap` (seed-derived signing randomness, tap counter stored before any signature is released), tap confirmation rule (`next_tap == tap_index + 1`), `576 B` cold-seed reclaim, Bearer Claim Link |
| `institutional_audit` | Mode 1 receipt (`is_preimage_consistent` vs `verify_on_chain`), Mode 2 viewing keys, Mode 3 Proof Permission where the relying party states its own `GrantExpectations`, registers the grant and the request it issued, and rejects a foreign relying party, an invented request and a replay |
| `custom_escrow_cpi` | Ephemeral DeFi key, `146 B` recovery bundle, per-swap escrow & Heavy-DeFi Ticket PDAs |

## 3. Swift (`iOS 15+ / macOS 13+`) & Kotlin (`Android / JVM 21`)

```bash
(cd swift/quickstart && swift run AudrenQuickstart)
(cd kotlin && gradle run --quiet)
```

Both quickstarts run the same steps through the UniFFI bindings: wallet and card derivation, a deterministic card tap bound to the wallet's persisted tap counter, cold-seed reclaim, a Claim Link, local matching of the wallet's own DeFi tickets, a Scoped Single-TX View Key checked for program and cluster, the typed ledger-read errors (`MalformedAccount` / `InconsistentSnapshot` / `StaleSnapshot`) with the read-again rule, and a relying party's `FfiGrantExpectations` refusing a grant for another cluster.
