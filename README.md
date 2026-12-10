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

Standardized, runnable examples across all **4 official Audren SDKs — Rust, TypeScript (`@audren-xyz/sdk@2.0.14` + BLS12-381 WASM prover), Swift (iOS/macOS), and Kotlin (Android/JVM)**. Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

The 4 parity quickstarts execute the exact same **6 core building blocks** (Keys, dual `aud1...` / `audpq1...` addresses & `DefiSessionKeypair`; all canonical `audren_pq1_*` PDAs including `GlobalRootHistory`, `TreeState`, `PoolGuardian`, `VaultGuard`, `KemKeyRegistry` & `RootCheckpoint`; `106 B` memos + `1,120 B` CFRG X-Wing capsules & zero-indexer `CompactWalletStore`; real `192 B` BLS12-381 Groth16 proving & 5 core instruction builders (`OpenPage` `0x11`, `Deposit` `0x12`, `RegisterKemKey` `0x13`, `Transact` `0x14`, `ArchiveRoot` `0x19`) + `ctx_hash`es — for all 10 instructions `0x10..=0x19` including `InitPool`, `ExecViaEscrow`, `SetPaused`, `UpdatePool`, and `TripSoundnessCanary`, see [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json) and the LiteSVM suites in [`audren-xyz/audren`](https://github.com/audren-xyz/audren); Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 BLS12-381 ZK Proof of Holdings (offline fixture cryptographic verification across all 4 quickstarts; see [`typescript/holdings-proof`](./typescript/holdings-proof) for live Solana RPC end-to-end verification); and Gateway / `ExecViaEscrow` helpers) and are verified in CI for **100% byte-for-byte canonical stdout parity across all 4 languages**.

For full engineering rules, toolchain pins, and all environment variables, see [`AGENTS.md`](./AGENTS.md).

- **Program ID:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` (`PROTOCOL_VERSION = 2`, `v2.0.0`)
- **Canonical Pool `#0` PDA (`audren_pq1_pool`):** `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`
- **Canonical `GlobalRootHistory` `#0` PDA (`audren_pq1_roots`):** `CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY` (`10,144 B` `AUDQRT01` dual-ring instant spendability upon confirmation, zero cranks)
- **Canonical `TreeState` `#0` PDA (`audren_pq1_tree`):** `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz` (`4,816 B` `AUDQTR01`, unified `H = 26` Regular Redundant Binary Forest, `52` peaks, `100,663,295` bundle capacity)
- **Canonical Vault Authority `#0` PDA (`audren_pq1_vault_auth`):** `L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P`
- **Core Protocol & 4 Official SDKs:** [`audren-xyz/audren`](https://github.com/audren-xyz/audren)
- **Open-Source Gateway v1 Reference (`audren-gateway/v1`, 100% optional):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) — self-hostable Cloudflare Workers reference, published runtime-agnostic [`@audren-xyz/gateway-core`](https://www.npmjs.com/package/@audren-xyz/gateway-core) (`2.0.13` on npm; Node `>= 22.13` / Bun / Deno), OpenAPI 3.1 contract, 24-check conformance CLI, and signed OFAC screening publisher. Using any Gateway is strictly optional: users can submit single-transaction Solana Transaction v1 (`0x81`, `4,096 B`) transactions directly with their own wallet or via a one-time burner wallet.
- **Canonical Conformance Vectors:** [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json)

## Standardized 6-Building-Block Quickstarts (All 4 Languages)

| Language | Quickstart Path | Official SDK Consumed | Additional Examples |
| --- | --- | --- | --- |
| **Rust** | [`rust/quickstart`](./rust/quickstart) | `audren-client` (re-exporting `audren-core` & `audren-circuits`) | [`rust/shielded-transfer`](./rust/shielded-transfer) (offline Native SOL `Deposit` `0x12` + zero-crank auto-`OpenPage` `0x11` + Solana Transaction v1 `0x81`), [`rust/institutional-audit`](./rust/institutional-audit) (Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 BLS12-381 ZK Holdings `>= 20 SOL` offline fixture); for on-chain Solana program CPIs (`#![no_std]` Pinocchio / Anchor / `solana-program`), see [`crates/audren-cpi`](https://github.com/audren-xyz/audren/tree/main/crates/audren-cpi) and [`tests/mock-cpi-caller`](https://github.com/audren-xyz/audren/tree/main/tests/mock-cpi-caller) |
| **TypeScript** | [`typescript/quickstart`](./typescript/quickstart) | `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (BLS12-381 WASM) | [`typescript/merchant-invoicing`](./typescript/merchant-invoicing) (private merchant checkout on isolated `#2 Merchant` sub-account, `audren:` URI + `106 B` AEAD memo + `1,120 B` X-Wing capsule, Mode 2 FVK order reconciliation, Mode 1 receipt without leaking private memo text), [`typescript/bearer-notes`](./typescript/bearer-notes) (`audren-bearer/v2` portable bearer links with PQ-symmetric memos `audb1...`, `#fragment`-only URIs, decoy-padded inspection & owner-aware `0 B` `NullifierPDA` dust-griefing defense, real `192 B` BLS12-381 Groth16 economy `omitNf1` claim proof), [`typescript/holdings-proof`](./typescript/holdings-proof) (Mode 3 `audren-balance-proof/v2`: token ownership `>= 1`, 4-note `>= 20 SOL` threshold, and multi-asset `SOL + USDC` portfolio proved in WASM & verified in pure JS `@noble/curves/bls12-381` against an offline mock fixture or live Solana RPC), [`typescript/rpc-scanner`](./typescript/rpc-scanner) (zero-indexer `CompactWalletStore` + `TreeState` + `GlobalRootHistory` RPC sync with HRW decoys + live Gateway `getInfo` & `getFeeQuote` hybrid fallback inspection), [`typescript/private-swap`](./typescript/private-swap) (`ExecViaEscrow` `0x15` + multi-aggregator `AudrenSwapRouter.fromEnv` across Jupiter / DFlow / OKX / Titan / Bedrock / bloXroute), [`typescript/kamino-private-defi`](./typescript/kamino-private-defi) (Kamino Lending supply/redeem & Kamino Prime USDC Yield Vault deposit, idle withdraw, and reserve-disinvesting withdraw via `ExecViaEscrow` `0x15`) |
| **Swift (iOS / macOS)** | [`swift/quickstart`](./swift/quickstart) | `AudrenSDK` (`packages/swift` via UniFFI) | — |
| **Kotlin (Android / JVM)** | [`kotlin/quickstart`](./kotlin/quickstart) | `xyz.audren.sdk` (`packages/kotlin` via UniFFI + JNA) | — |

## Prerequisites & Quickstart

**Pinned toolchains (matching CI):** Rust `1.97.1`, Node `22+`, `pnpm 10`, JDK `21` + Gradle `9.7.1` (Kotlin; no `./gradlew` wrapper), and macOS 13+ / Swift `5.10` (Swift).

Clone `audren` beside `examples`:

```bash
git clone https://github.com/audren-xyz/audren.git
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
)
```

### 2. TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover` WASM)

```bash
pnpm --dir examples/typescript install --frozen-lockfile
pnpm --dir examples/typescript quickstart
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

**Cryptographic & post-quantum status (`v2.0.0`, `Last reviewed: 2026-12-10`):** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Audren verifies `192 B` BLS12-381 Groth16 proofs (`27,166` R1CS, unified `H = 26` Regular Redundant Binary Forest, HorizenLabs `Poseidon2(t=3)`) anchored to the public Zcash `phase1radix2m15` Powers of Tau BLS12-381 Phase 1 plus Audren's verifiable Phase-2 ceremony (`ceremony/transcript.json`), and remains pre-audit pending independent security review. Third-party recipient memos use CFRG X-Wing hybrid PQ KEM (`ML-KEM-768 + X25519`), while static self-memos and `audren-bearer/v2` bearer memos use PQ symmetric `nk`-keyed ChaCha20-Poly1305. Classical BLS12-381 spend soundness is treated as an interim curve bounded on-chain via `VaultGuard` caps, `PoolGuardian`, `PAUSE_HARD_FREEZE`, selective timelock + `UpdatePool(RotateVk)`, permissionless `TripSoundnessCanary` (`0x18`), and dual-root `ArchiveRoot` (`0x19` storing `sha256_root_32B` for future STARK cutover); see [`docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

## License

Apache-2.0 — see [LICENSE](./LICENSE).
