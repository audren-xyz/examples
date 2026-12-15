# Audren Four-Language Examples (`v1.0.0`)

Runnable, empirically verified examples across **Rust**, **TypeScript**, **Swift**, and **Kotlin** demonstrating every Audren capability:

- **Zero-SDK / Zero-Gateway Raw Solana (`raw-zero-sdk.mjs`):** Neutral protocol proof — parses all 22 published Anchor/Codama IDL instructions and encodes raw `0x03 OpenPage` & `0x02 Deposit` instructions directly with zero Audren SDK and zero Gateway
- **Shielded Vault (`SmallWood+GKR`, `0 B` setup):** Depth-31 `Poseidon2-KB` commitment tree, Depth-30 SHA-256 IMT, local native & WASM proving
- **Everyday `$0.001` Spending Cards (`RFC 8554 LMS_H10`):** 1-TX coffee payments (`q = 0..1023`), tamper rejection, replay protection, and lost-phone recovery
- **Hybrid Post-Quantum Contact Channels (`IETF X-Wing` + 24-bit view tags):** First-contact handshakes and `13 B` repeat memos
- **Direct Solana RPC Recovery (`gMA`):** Zero-indexer page scanning and deterministic recovery from one 32-byte seed
- **Any SPL & Token-2022 Asset (`arbitrary-token2022.mjs`):** Permissionless Vault support for arbitrary decimals, Token-2022 `TransferFeeConfig` double-hop math, `PermanentDelegate` upfront guard, atomic `CreateIdempotent` ATAs, and zero-config seeded proof buffers
- **Atomic DeFi & First-Class Proof Permissions:** 6-aggregator `AudrenSwapRouter`, Kamino Lending/Vaults, Mode 3 offline proof-of-holdings, and 10-mode `audren-permission/v1` scoped/expiring/revocable Proof Permissions

## Run All Four Languages

```bash
# Rust (5 binaries)
(cd rust && for b in quickstart shielded_transfer spending_card custom_escrow_cpi institutional_audit; do cargo +1.97.1 run --release --bin "$b"; done)

# TypeScript (12 scripts — including zero-SDK raw Solana & arbitrary Token-2022)
(cd typescript && CI=1 npx --yes pnpm@10 install && pnpm test)

# Swift (iOS / macOS)
(cd swift/quickstart && swift run AudrenQuickstart)

# Kotlin (Android / JVM · JDK 21)
(cd kotlin && JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home gradle run)
```
