# Audren Four-Language Examples (`PROTOCOL_VERSION = 1`)

Runnable end-to-end reference examples across **Rust**, **TypeScript (`@audren-xyz/sdk@1.14.3`)**, **Swift (`AudrenSDK`)**, and **Kotlin (`xyz.audren.sdk`)** — including a zero-SDK, zero-Gateway raw Solana integration directly from the published Codama & Anchor IDLs.

> **Prerequisite:** Clone [`audren-xyz/audren`](https://github.com/audren-xyz/audren) as a sibling directory (`../audren`) for the Rust, Swift, Kotlin, and local IDL examples (TypeScript SDK examples can also install `@audren-xyz/sdk@1.14.3` directly from npm).

## 1. TypeScript (`14` Runnable Scripts)

```bash
cd typescript && CI=1 npx --yes pnpm@10 install && CI=1 npx --yes pnpm@10 test
```

| Script | Demonstrates |
|---|---|
| `raw-zero-sdk.mjs` | Zero-SDK, zero-Gateway raw Solana wire encoding directly from `audren.anchor.json` & `audren.codama.json` (`18` instructions) |
| `quickstart.mjs` | 100% Perfect-ZK `SUITE_1IN_UNION` WASM proof (`0 B` setup) & verification |
| `spending-card.mjs` | 1-TX `1,024`-tap tweaked-SHA-256 WOTS+ Spending Card (`0x0C`/`0x0F`/`0x11` `576 B` cold-seed reclaim) |
| `private-swap.mjs` | 6-aggregator `AudrenSwapRouter` + ephemeral escrow & 2-TX Heavy-DeFi Ticket PDAs |
| `kamino-private-defi.mjs` | Private Kamino Vault / Lending CPI planning via `KaminoPrivateClient` |
| `bearer-notes.mjs` | Portable zero-KEM Bearer Claim Links (`audb1…`) via URL fragments |
| `holdings-proof.mjs` | Mode 1 Payment Receipt + Mode 3 Zero-TX Threshold Proof of Holdings (with post-spend rejection) |
| `proof-permissions.mjs` | 10-mode Zero-TX Proof Permissions (`audren-permission/v2`: recipient/purpose/expiry/single-use/revocation) |
| `merchant-invoicing.mjs` | Private X-Wing merchant payment + verifiable Mode 1 receipt |
| `custom-escrow-cpi.mjs` | Custom router CPI `computeTicketOpenCtx` & `hashRouterSpec` binding |
| `gma-scanner.mjs` | Pure-`gMA` zero-indexer `MaspPool` + `LeafPage` + `CompactMemoPage` cold-seed recovery |
| `arbitrary-token2022.mjs` | Permissionless Token-2022 `AssetVault` registration & 1-hop transfer-fee accounting |
| `pq-txv2-readiness.mjs` | Solana `SIMD-0742` (`8 kB` / `12 kB`) + `SIMD-0759` (`ML-DSA-44`) 1-TX wire audit |
| `contact-channel-recovery.mjs` | `1,155 B` X-Wing first-contact + rotated `44 B` forward-secure Contact Channel recovery |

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
