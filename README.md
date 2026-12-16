# Audren Four-Language Examples (`v1.0.0`)

Runnable, empirically verified examples across **Rust**, **TypeScript**, **Swift**, and **Kotlin** demonstrating every Audren capability:

- **Zero-SDK / Zero-Gateway Raw Solana (`raw-zero-sdk.mjs`):** Neutral protocol proof — parses all 22 published Anchor/Codama IDL instructions and encodes raw `0x03 OpenPage` & `0x02 Deposit` instructions directly with zero Audren SDK and zero Gateway
- **Shielded Vault (`SmallWood+GKR`, `0 B` setup):** Depth-31 `Poseidon2-KB` commitment tree, Depth-30 SHA-256 IMT, local native & WASM proving
- **Everyday 1-TX Spending Cards (`RFC 8554 §5.1 LMS_SHA256_M32_H10`):** 1-TX coffee payments (`q = 0..1023`), tamper rejection, replay protection, and lost-phone recovery
- **Hybrid Post-Quantum Contact Channels (`IETF X-Wing` + 24-bit view tags):** First-contact handshakes and `13 B` repeat memos
- **Direct Solana RPC Recovery (`gMA`):** Zero-indexer page scanning and deterministic recovery from one 32-byte seed
- **Any SPL & Token-2022 Asset (`arbitrary-token2022.mjs`):** Permissionless Vault support for arbitrary decimals, Token-2022 `TransferFeeConfig` double-hop math, `PermanentDelegate` upfront guard, atomic `CreateIdempotent` ATAs, and zero-config seeded proof buffers
- **Atomic DeFi & First-Class Proof Permissions:** 6-aggregator `AudrenSwapRouter`, Kamino Lending/Vaults, Mode 3 offline proof-of-holdings, and 10-mode `audren-permission/v1` scoped/expiring/revocable Proof Permissions

## Prerequisites (Sibling `audren` Checkout)

These examples reference the local sibling [`audren-xyz/audren`](https://github.com/audren-xyz/audren) repository (`../audren` — `file:../../audren/packages/sdk`, `audren-client`, `audren-ffi`, and published IDLs) so all four languages stay strictly synchronized with the monorepo:

```bash
# Clone both repositories as siblings under the same parent directory:
git clone https://github.com/audren-xyz/audren.git
git clone https://github.com/audren-xyz/examples.git

# Build the local SDK & native FFI artifacts once:
(cd audren/packages/sdk && CI=1 npx --yes pnpm@10 install --frozen-lockfile && pnpm build)
(cd audren && cargo +1.97.1 build -p audren-ffi --release)
```

## Run All Four Languages

```bash
cd examples

# Rust (5 binaries)
(cd rust && for b in quickstart shielded_transfer spending_card custom_escrow_cpi institutional_audit; do cargo +1.97.1 run --release --bin "$b"; done)

# TypeScript (12 scripts — including zero-SDK raw Solana & arbitrary Token-2022)
(cd typescript && CI=1 npx --yes pnpm@10 install && pnpm test)

# Swift (iOS / macOS)
(cd swift/quickstart && swift run AudrenQuickstart)

# Kotlin (Android / JVM · JDK 21)
(cd kotlin && JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home gradle run)
```
