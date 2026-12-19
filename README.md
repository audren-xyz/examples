# Audren Four-Language Examples (`PROTOCOL_VERSION = 1`)

Runnable end-to-end reference examples across **Rust**, **TypeScript (`@audren-xyz/sdk@1.15.0`)**, **Swift (`AudrenSDK`)**, and **Kotlin (`xyz.audren.sdk`)** — including a zero-SDK, zero-Gateway raw Solana integration directly from the published Codama & Anchor IDLs.

> **Prerequisites:** Clone [`audren-xyz/audren`](https://github.com/audren-xyz/audren) as a sibling directory (`../audren`) and build the local SDK and FFI crates (matching `.github/workflows/ci.yml`):
> ```bash
> (cd ../audren/packages/sdk && CI=1 npx --yes pnpm@10 install --frozen-lockfile && pnpm build)
> (cd ../audren && cargo build -p audren-ffi --release) # required for Swift & Kotlin examples
> ```
> TypeScript applications outside this repo can also install `@audren-xyz/sdk@1.15.0` directly from npm.

## 1. TypeScript (`14` Runnable Scripts)

```bash
cd typescript && CI=1 npx --yes pnpm@10 install && CI=1 npx --yes pnpm@10 test
```

| Script | Demonstrates |
|---|---|
| `raw-zero-sdk.mjs` | Zero-SDK, zero-Gateway raw Solana wire encoding directly from `audren.anchor.json` & `audren.codama.json` (`22` instructions) |
| `quickstart.mjs` | Local browser/Node WASM spend proof generation and verification |
| `spending-card.mjs` | Single-transaction Everyday Spending Card lifecycle and cold-seed reclaim |
| `private-swap.mjs` | 6-aggregator `AudrenSwapRouter` + one-time escrow & Heavy-DeFi Ticket PDAs |
| `kamino-private-defi.mjs` | Private Kamino Vault deposit planning helper (`planPrivateVaultDeposit`) via `KaminoPrivateClient` |
| `bearer-notes.mjs` | Portable Bearer Claim Links (`audb1…`) via URL fragments |
| `holdings-proof.mjs` | Mode 1 Payment Receipt + Mode 3 Zero-TX Threshold Proof of Holdings (with post-spend rejection) |
| `proof-permissions.mjs` | 10-mode Zero-TX Proof Permissions (`audren-permission/v2`: recipient/purpose/expiry/single-use/revocation) |
| `merchant-invoicing.mjs` | Private merchant payment + encrypted 88-bit `invRef` via watch-only `audivk1…` + verifiable Mode 1 receipt |
| `custom-escrow-cpi.mjs` | Custom router CPI `computeTicketOpenCtx` & `hashRouterSpec` binding |
| `gma-scanner.mjs` | Cold-seed & watch-only `audfvk1…` recovery over in-memory ledger page fixtures (mirroring `getMultipleAccounts` format) |
| `arbitrary-token2022.mjs` | Permissionless Token-2022 `AssetVault` registration & 1-hop transfer-fee accounting |
| `pq-txv2-readiness.mjs` | Solana `SIMD-0742` (`8 kB` / `12 kB`) + `SIMD-0759` (`ML-DSA-44`) wire-budget audit |
| `contact-channel-recovery.mjs` | `1,166 B` X-Wing first contact + rotated `55 B` forward-secure Contact Channel recovery (with encrypted `invRef`) |

## 2. Rust (`5` Binaries)

```bash
cd rust
for b in quickstart shielded_transfer spending_card institutional_audit custom_escrow_cpi; do
  cargo run --release --bin "$b"
done
```

## 3. Swift (`iOS 15+ / macOS 13+`) & Kotlin (`Android / JVM 21`)

```bash
(cd swift/quickstart && swift run AudrenQuickstart)
(cd kotlin && gradle run --quiet)
```
