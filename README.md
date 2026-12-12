<p>
  <a href="https://audren.xyz">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/audren-xyz/audren/main/assets/brand/audren-wordmark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/audren-xyz/audren/main/assets/brand/audren-wordmark-light.svg" />
      <img alt="Audren — Private money on Solana" src="https://raw.githubusercontent.com/audren-xyz/audren/main/assets/brand/audren-wordmark-light.svg" height="52" />
    </picture>
  </a>
</p>

# Audren Examples

<p>
  <a href="https://github.com/audren-xyz/examples/actions/workflows/ci.yml"><img src="https://github.com/audren-xyz/examples/actions/workflows/ci.yml/badge.svg" alt="CI — 4-Language Parity" /></a>
  <a href="https://github.com/audren-xyz/audren/actions/workflows/ci.yml"><img src="https://github.com/audren-xyz/audren/actions/workflows/ci.yml/badge.svg" alt="Audren Core & SDKs CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-434039" alt="Apache-2.0 License" /></a>
  <a href="https://audren.xyz/developers/"><img src="https://img.shields.io/badge/docs-audren.xyz%2Fdevelopers-C83E2B" alt="Developers Docs" /></a>
</p>

Standardized, runnable examples across all **4 official Audren SDKs — Rust (plus `#![no_std]` `audren-cpi`), TypeScript (`@audren-xyz/sdk@2.0.31` + BLS12-381 WASM prover), Swift (iOS/macOS, `138` UniFFI exports), and Kotlin (Android/JVM, `138` UniFFI exports)**. Native SDK examples pin the `sdk-v2.0.31` git tag (`v2.0.0` remains the frozen on-chain program release tag). Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

The 4 parity quickstarts execute the exact same **6 core building blocks** (Keys, dual `aud1...` / `audpq1...` addresses & `DefiSessionKeypair`; all canonical `audren_pq1_*` PDAs including `GlobalRootHistory`, `TreeState`, `PoolGuardian`, `VaultGuard`, `KemKeyRegistry` & `RootCheckpoint`; `106 B` memos + `1,120 B` CFRG X-Wing capsules & zero-indexer `CompactWalletStore`; real `192 B` BLS12-381 Groth16 proving & 5 core instruction builders (`OpenPage` `0x11`, `Deposit` `0x12`, `RegisterKemKey` `0x13`, `Transact` `0x14`, `ArchiveRoot` `0x19`) + `ctx_hash`es — for all 10 instructions `0x10..=0x19` including `InitPool`, `ExecViaEscrow`, `SetPaused`, `UpdatePool`, and `TripSoundnessCanary`, see [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json) and the LiteSVM suites in [`audren-xyz/audren`](https://github.com/audren-xyz/audren); Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 BLS12-381 ZK Proof of Holdings (offline fixture cryptographic verification across all 4 quickstarts; see [`typescript/holdings-proof`](./typescript/holdings-proof) for live Solana RPC end-to-end verification); and Gateway / `ExecViaEscrow` helpers) and are verified in CI for **100% byte-for-byte canonical stdout parity across all 4 languages**.

For full engineering rules, toolchain pins, and all environment variables, see [`AGENTS.md`](./AGENTS.md).

- **Program ID:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` (`PROTOCOL_VERSION = 2`, `v2.0.0`)
- **Canonical Pool `#0` PDA (`audren_pq1_pool`):** `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`
- **Canonical `GlobalRootHistory` `#0` PDA (`audren_pq1_roots`):** `CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY` (`10,144 B` `AUDQRT01` dual-ring instant spendability upon confirmation, zero cranks)
- **Canonical `TreeState` `#0` PDA (`audren_pq1_tree`):** `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz` (`4,816 B` `AUDQTR01`, unified `H = 26` Regular Redundant Binary Forest, `52` peaks, `100,663,295` bundle capacity)
- **Canonical Vault Authority `#0` PDA (`audren_pq1_vault_auth`):** `L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P`
- **Core Protocol & 4 Official SDKs:** [`audren-xyz/audren`](https://github.com/audren-xyz/audren)
- **Open-Source Gateway v1 Reference (`audren-gateway/v1`, 100% optional):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) — self-hostable Cloudflare Workers reference, published runtime-agnostic [`@audren-xyz/gateway-core`](https://www.npmjs.com/package/@audren-xyz/gateway-core) (`2.0.26` on npm; Node `>= 22.13` / Bun / Deno), OpenAPI 3.1 contract, 24-check conformance CLI, and signed OFAC screening publisher. Using any Gateway is strictly optional: users can submit single-transaction Solana Transaction v1 (`0x81`, `4,096 B`) transactions directly with their own wallet or via a one-time burner wallet.
- **Empirical Scaling & Architecture Record:** [`docs/ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md)
- **Canonical Conformance Vectors:** [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json)

## Complete Runnable Examples Matrix

| Example | Language | Mode / Proof Scope | What It Demonstrates |
| --- | --- | --- | --- |
| [`rust/quickstart`](./rust/quickstart) | Rust (`audren-client`) | Conformance (real native BLS12-381 proof) | Canonical 6 building blocks (`Rust == TS == Swift == Kotlin` byte-for-byte parity) |
| [`typescript/quickstart`](./typescript/quickstart) | TypeScript (`@audren-xyz/sdk@2.0.31`) | Conformance (real WASM BLS12-381 proof) | Canonical 6 building blocks (`Rust == TS == Swift == Kotlin` byte-for-byte parity) |
| [`swift/quickstart`](./swift/quickstart) | Swift (`AudrenSDK`, `138` UniFFI exports) | Conformance (real native BLS12-381 proof) | Canonical 6 building blocks (`Rust == TS == Swift == Kotlin` byte-for-byte parity) |
| [`kotlin/quickstart`](./kotlin/quickstart) | Kotlin (`xyz.audren.sdk`, `138` UniFFI exports) | Conformance (real native BLS12-381 proof) | Canonical 6 building blocks (`Rust == TS == Swift == Kotlin` byte-for-byte parity) |
| [`typescript/custom-escrow-cpi`](./typescript/custom-escrow-cpi) | TypeScript | Offline (real WASM BLS12-381 proof) | **Vendor-neutral custom Solana program** `ExecViaEscrow` (`0x15`) + pre-prove `checkGatewayPreIxCompatibility` + Direct Self-Pay Tx v1 + mocked `202` idempotent Gateway retry |
| [`rust/custom-escrow-cpi`](./rust/custom-escrow-cpi) | Rust (`audren-client` + `audren-cpi`) | Offline (real native BLS12-381 proof) | **Vendor-neutral custom Solana program** outbound `ExecViaEscrow` (`0x15`) + inbound `#![no_std]` `audren-cpi` `Deposit` (`SEPARATE_RENT_PAYER \| DYNAMIC_MEMO \| X-Wing KEM`) |
| [`rust/shielded-transfer`](./rust/shielded-transfer) | Rust | Offline Tx v1 builder | Native SOL `Deposit` (`0x12`) + zero-crank auto-`OpenPage` (`0x11`) + Solana Transaction v1 (`0x81`) |
| [`rust/institutional-audit`](./rust/institutional-audit) | Rust | Offline (real native Mode 3 proof) | Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 BLS12-381 ZK Holdings (`>= 20 SOL`) |
| [`typescript/merchant-invoicing`](./typescript/merchant-invoicing) | TypeScript | Offline | Isolated `#2 Merchant` sub-account checkout, `audren:` URI + `106 B` AEAD memo + `1,120 B` X-Wing capsule, Mode 2 FVK reconciliation & Mode 1 receipt |
| [`typescript/bearer-notes`](./typescript/bearer-notes) | TypeScript | Offline (real WASM BLS12-381 proof) | `audren-bearer/v2` (`audb1...`, `#fragment`-only URIs, PQ-symmetric memos, decoy inspection, owner-aware `NullifierPDA` check, economy `omitNf1` claim proof) |
| [`typescript/holdings-proof`](./typescript/holdings-proof) | TypeScript | Offline WASM or **Live Solana RPC** | Mode 3 `audren-balance-proof/v2` (`>= 1`, 4-note `>= 20 SOL`, multi-asset `SOL + USDC` portfolio) verified in pure JS `@noble/curves/bls12-381` |
| [`typescript/rpc-scanner`](./typescript/rpc-scanner) | TypeScript | **Live Solana RPC & Gateway** | Zero-indexer `CompactWalletStore` + `TreeState` + `GlobalRootHistory` sync with HRW decoys + live Gateway `getInfo` & `getFeeQuote` hybrid fallback |
| [`typescript/private-swap`](./typescript/private-swap) | TypeScript | Offline or **Live Aggregator Quote** | Multi-aggregator `AudrenSwapRouter.fromEnv` (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute) reference swap planning |
| [`typescript/kamino-private-defi`](./typescript/kamino-private-defi) | TypeScript | Offline (placeholder proof wire check) | Reference Kamino Lending (`USDC <-> cUSDC`) & Kamino Prime USDC Vault `ExecViaEscrow` (`0x15`) Tx v1 wire assembly |

## Prerequisites & Quickstart

**Pinned toolchains (matching CI):** Rust `1.97.1`, Node `22+`, `pnpm 10`, JDK `21` + Gradle `9.7.1` (Kotlin; no `./gradlew` wrapper), and macOS 13+ / Swift `5.10` (Swift).

Clone `audren` beside `examples`:

```bash
git clone --branch sdk-v2.0.31 https://github.com/audren-xyz/audren.git
git clone https://github.com/audren-xyz/examples.git
```

### 1. Rust (`audren-client`)

```bash
(
  cd examples
  cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
  cargo run --release --manifest-path rust/Cargo.toml -p audren-example-quickstart
  cargo run --release --manifest-path rust/Cargo.toml -p audren-example-institutional-audit
  cargo run --manifest-path rust/Cargo.toml -p audren-example-shielded-transfer
  cargo run --release --manifest-path rust/Cargo.toml -p audren-example-custom-escrow-cpi
)
```

### 2. TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover` WASM)

```bash
pnpm --dir examples/typescript install --frozen-lockfile
pnpm --dir examples/typescript quickstart
pnpm --dir examples/typescript custom-escrow-cpi
pnpm --dir examples/typescript merchant-invoicing
pnpm --dir examples/typescript bearer-notes
pnpm --dir examples/typescript holdings-proof
pnpm --dir examples/typescript swap-plan
pnpm --dir examples/typescript kamino-defi
SOLANA_RPC_URL="https://your-solana-rpc" pnpm --dir examples/typescript scan
```

### 3. Swift (iOS 15+ / macOS 13+ — `AudrenSDK`)

```bash
(cd audren && cargo build -p audren-ffi --release)
(cd examples/swift/quickstart && swift run)
```

### 4. Kotlin (Android API 24+ / JVM 21+ — `xyz.audren.sdk`)

```bash
(cd audren && cargo build -p audren-ffi --release)
(cd examples/kotlin/quickstart && gradle run)
```

### Verify 4-Language Byte-for-Byte Stdout Parity

```bash
export AUDREN_REPO_DIR="$(pwd)/audren"
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-quickstart) > /tmp/out-rust.txt
pnpm --dir examples/typescript --silent quickstart > /tmp/out-ts.txt
(cd examples/kotlin/quickstart && gradle -q run --no-daemon) > /tmp/out-kotlin.txt
(cd examples/swift/quickstart && swift run -q 2>/dev/null || swift run) | sed -n '/^\[1\/6 KEYS\]/,$p' > /tmp/out-swift.txt  # macOS
diff -u /tmp/out-rust.txt /tmp/out-ts.txt && diff -u /tmp/out-rust.txt /tmp/out-kotlin.txt
diff -u /tmp/out-rust.txt /tmp/out-swift.txt   # macOS
```

## Scope and safety

> **Deterministic test seeds:** `quickstart` intentionally uses fixed test-vector seeds from `spec/test-vectors.json` to prove 4-language byte-for-byte parity, while offline demos use fixed deterministic demo seeds for reproducible output. Always generate wallet seeds from an OS CSPRNG (`OsRng`, `crypto.getRandomValues`, `SecRandomCopyBytes`, `SecureRandom`) in production.

**Cryptographic & post-quantum status (`v2.0.0`, `Last reviewed: 2026-12-11`):** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Audren verifies `192 B` BLS12-381 Groth16 proofs (`27,166` R1CS, unified `H = 26` Regular Redundant Binary Forest, HorizenLabs `Poseidon2(t=3)`) anchored to the public Zcash `phase1radix2m15` Powers of Tau BLS12-381 Phase 1 plus Audren's verifiable Phase-2 ceremony (`ceremony/transcript.json`), and remains pre-audit pending independent security review. Third-party recipient memos use CFRG X-Wing hybrid PQ KEM (`ML-KEM-768 + X25519`), while static self-memos and `audren-bearer/v2` bearer memos use PQ symmetric `nk`-keyed ChaCha20-Poly1305. Classical BLS12-381 spend soundness is treated as an interim curve bounded on-chain via `VaultGuard` caps, `PoolGuardian`, `PAUSE_HARD_FREEZE`, selective timelock + `UpdatePool(RotateVk)`, permissionless `TripSoundnessCanary` (`0x18`), and dual-root `ArchiveRoot` (`0x19` storing `sha256_root_32B` for future STARK cutover); see [`docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

## License

Apache-2.0 — see [LICENSE](./LICENSE).
