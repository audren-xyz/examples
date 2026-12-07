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

Standardized, runnable examples across all **4 official Audren SDKs — Rust, TypeScript (`@audren-xyz/sdk` + WASM prover), Swift (iOS/macOS), and Kotlin (Android/JVM)**. The 4 parity quickstarts execute the exact same **6 core building blocks** (Keys, BIP-350 Bech32m `aud1...` addresses & `DefiSessionKeypair`; PDAs including inline dual-ring `GlobalRootHistory`, `PoolGuardian` & `VaultGuard`, and zero-copy decoders; versioned `106 B` SoA memos & zero-indexer `CompactWalletStore`; `192 B` BN254 Groth16 & core instructions `Deposit` / `InitRootHistory` / `Transact` + `ctx_hash`es; Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 Live ZK Proof of Holdings; and Gateway / `ExecViaEscrow` helpers) and are verified in CI for **100% byte-for-byte canonical stdout parity across all 4 languages**, while specialized examples below cover zero-crank auto-`OpenPage` + Transaction v1 (`rust/shielded-transfer`), Mode 1/2/3 institutional disclosure, encrypted merchant invoicing, portable PQ bearer claim links & 1-call holdings proofs (`rust/institutional-audit`, `typescript/merchant-invoicing`, `typescript/bearer-notes`, `typescript/holdings-proof`), live ordinary-RPC scanning (`typescript/rpc-scanner`), and `ExecViaEscrow` DeFi (`typescript/private-swap`, `typescript/kamino-private-defi`).

For full engineering rules, toolchain pins, and all environment variables, see [`AGENTS.md`](./AGENTS.md).

- **Program ID:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` (`PROTOCOL_VERSION = 1`, deployed Mainnet & Devnet `v1.7.0`)
- **Canonical Pool `#0` PDA (`audren_pool`):** `5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`
- **Canonical `GlobalRootHistory` `#0` PDA (`audren_roots`):** `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7` (bump `254`, `10,216 B` `AUD1RT01` dual-ring instant spendability upon confirmation, target `~150ms` under Alpenglow, zero cranks)
- **Canonical Vault Authority `#0` PDA (`audren_vault_auth`):** `3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`
- **Canonical Pool `#0` ALTs (`73` entries, frozen):** Mainnet `CJgLKw3FTErb3MhmkphyMv28gBxmqSfjfATXypabmL3A` · Devnet `7bwvhuVsmjjXJ1ZPMw2RQpkdwnYKy7upobbdV4FKrCry`
- **Core Protocol & 4 Official SDKs:** [`audren-xyz/audren`](https://github.com/audren-xyz/audren)
- **Open-Source Gateway v1 Reference (`audren-gateway/v1`, 100% optional):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) — self-hostable Cloudflare Workers reference, published runtime-agnostic [`@audren-xyz/gateway-core`](https://www.npmjs.com/package/@audren-xyz/gateway-core) (`1.1.1` on npm; Node `>= 22.13` / Bun / Deno), OpenAPI 3.1 contract, 24-check conformance CLI, and signed OFAC screening publisher. Using any Gateway is strictly optional: users can submit directly with their own wallet or fund a one-time burner wallet via `WITHDRAW_FLAG_UNWRAP_WSOL` (or an external SOL source; the initial funding withdrawal itself requires a fee payer such as one-time Direct Self-Pay or a Gateway) to pay Solana transaction fees, priority fees, and account rent on all subsequent transactions with zero gateway involvement.
- **Canonical Conformance Vectors:** [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json)

## Standardized 6-Building-Block Quickstarts (All 4 Languages)

| Language | Quickstart Path | Official SDK Consumed | Additional Examples |
| --- | --- | --- | --- |
| **Rust** | [`rust/quickstart`](./rust/quickstart) | `audren-client` (re-exporting `audren-core` & `audren-circuits`) | [`rust/shielded-transfer`](./rust/shielded-transfer) (offline Native SOL `Deposit` Tag 3 + zero-crank auto-`OpenPage` + Transaction v1 `0x81` with tight CU limits), [`rust/institutional-audit`](./rust/institutional-audit) (Mode 1 Selective Disclosure, Mode 2 `FullViewingKey` & Mode 3 ZK Holdings `>= 20 SOL` offline fixture) |
| **TypeScript** | [`typescript/quickstart`](./typescript/quickstart) | `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (WASM) | [`typescript/merchant-invoicing`](./typescript/merchant-invoicing) (private merchant checkout on isolated `#2 Merchant` sub-account, `audren:` payment URI with encrypted `14 B` `payment_id`, read-only Mode 2 FVK order reconciliation via `store.notesByPaymentId`, and Mode 1 receipt proving amount/mint without exposing private memo text), [`typescript/bearer-notes`](./typescript/bearer-notes) (`audren-bearer/v1` portable PQ bearer links `audb1...`, `#fragment`-only URIs with fail-closed query/path parser rejection, page-0 lane padding + historical HRW decoy planning + owner-aware `0 B` `NullifierPDA` dust-griefing resistance, deterministic sender recovery, and real `192 B` Groth16 economy `omitNf1` claim proof), [`typescript/holdings-proof`](./typescript/holdings-proof) (Mode 3 ZK Proof of Holdings: token ownership `>= 1` with exact amount hidden, 4-note `>= 20 SOL` threshold, and multi-asset `SOL + USDC` portfolio proved in WASM & verified in pure JS `@noble/curves/bn254` against an offline mock fixture by default, or live Solana RPC when `SOLANA_RPC_URL` + `AUDREN_HOLDINGS_HEADER` + `AUDREN_CHALLENGE_HEX` are set), [`typescript/rpc-scanner`](./typescript/rpc-scanner) (zero-indexer `CompactWalletStore` + `GlobalRootHistory` RPC sync; defaults to `privacyMode: 'strict'` full `MemoPage` batches, with opt-in `AUDREN_PRIVACY_MODE=fast` `dataSlice` on `> 25` pages), [`typescript/private-swap`](./typescript/private-swap) (`ExecViaEscrow` Tag 6 + multi-aggregator `AudrenSwapRouter.fromEnv` across Jupiter / DFlow / OKX / Titan / Bedrock / bloXroute with automatic 64-account CPI fallback; set `LIVE_QUOTE=1` + any aggregator credential or keyless `BLOXROUTE_API_URL=https://api-dev.blox.ag` for public testing — migrate to `https://api.blox.ag` + `BLOXROUTE_AUTH_HEADER` once whitelisted — + optional `SWAP_PROVIDER=auto|jupiter|dflow|okx|titan|bedrock|bloxroute`), [`typescript/kamino-private-defi`](./typescript/kamino-private-defi) (Kamino Lending supply/redeem & Kamino Prime USDC Yield Vault deposit/withdraw via `ExecViaEscrow` Tag 6) |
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

*(Run inside a subshell in `examples/` so rustup automatically picks up `examples/rust-toolchain.toml` `1.97.1` without changing your working directory for Sections 2–4.)*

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

`examples/typescript` installs the published [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) directly from npm (upgrade anytime with `pnpm --dir examples/typescript update @audren-xyz/sdk --latest`). Note that `merchant-invoicing`, `bearer-notes`, `holdings-proof`, `swap-plan`, `kamino-defi`, and `scan` run completely standalone without cloning `audren`, while `quickstart` reads `spec/test-vectors.json` from the sibling `../audren` checkout (or `AUDREN_REPO_DIR`):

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

Bindings are already committed in `audren/packages/swift/` — build only the native Rust library:

```bash
(cd audren && cargo build -p audren-ffi --release)
(cd examples/swift/quickstart && swift run)
```

### 4. Kotlin (Android API 24+ / JVM 21+ — `xyz.audren.sdk`)

Bindings are already committed in `audren/packages/kotlin/` — build only the native Rust library (requires JDK `21` + Gradle `9.7.1`):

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

> Override the sibling `../audren` path for `spec/test-vectors.json` and Swift/Kotlin local SDK resolution with `AUDREN_REPO_DIR=/path/to/audren` (and native FFI dir with `AUDREN_FFI_LIB_DIR`; TypeScript `package.json` resolves published `@audren-xyz/sdk` from npm, and Rust examples track `audren-xyz/audren` `main` via Cargo git). See [`AGENTS.md`](./AGENTS.md#3-environment-variables-complete-reference) for all environment variables.

## Scope and safety

> **Deterministic test seeds:** `quickstart` intentionally uses fixed test-vector seeds from `spec/test-vectors.json` to prove 4-language byte-for-byte parity, while offline demos `institutional-audit`, `typescript/merchant-invoicing`, `typescript/bearer-notes`, `typescript/holdings-proof`, and `typescript/kamino-private-defi` use fixed deterministic demo seeds for reproducible output. Always generate wallet seeds from an OS CSPRNG (`OsRng`, `crypto.getRandomValues`, `SecRandomCopyBytes`, `SecureRandom`) in production.

Audren verifies proofs under the BGM17 Groth16 ceremony keys anchored to the official Hermez Perpetual Powers of Tau (54 contributions plus a beacon) plus Audren's verifiable Phase-2 ceremony (two Audren-generated contributions plus a live drand Quicknet & Solana Mainnet beacon, `ceremony/transcript.json`), and remains pre-audit with mutable upgrade authority pending independent security review. Unified deposits (`Deposit`, Tag 3, supporting Native SOL via `SyncNative` WSOL as well as Classic SPL & Token-2022 with inline `GlobalRootHistory` updates), public withdrawals (`Transact`, Tag 5, `ASSET_MODE_PUBLIC` + optional `WITHDRAW_FLAG_UNWRAP_WSOL`), external DeFi CPI calls (`ExecViaEscrow`, Tag 6), and stateful positions opened by deterministic `DefiSessionKeypair` wallets remain observable on Solana.

**Post-quantum readiness (`v1.7.0` live on Mainnet & Devnet / SDK `v1.7.4`, `Last reviewed: 2026-12-07`):** Note ownership (`spend_sk`, `spend_pk`, `nk`), commitments, nullifiers, and the Depth-20 Merkle tree are 100% hash-based (zero ECC spend keys); static self-owned deposit/change memos and static `audren-bearer/v1` (`audb1...`) portable bearer memos use PQ symmetric `nk`-keyed ChaCha20-Poly1305 (`encryptSelfNoteMemo` / `prepareBearerNote`, confidentiality independent of recipient X25519 ECDH; self-owned/bearer dynamic `AUD1DYN1`/`AUD1RFD1` outputs use `nk`-derived XOR masks stamped on-chain while third-party dynamic deposits use X25519 ECDH; send `#audb1...` links over an E2EE channel and treat like cash), strict HRW decoys key on `nk`, Groth16 proofs satisfy formal zero-knowledge relative to public tx fields with fresh 32-byte CSPRNG proving randomness, and hosted endpoints serve `TLS 1.3` with `X25519MLKEM768` preferred for supporting clients over non-P-256 `Let's Encrypt YE2` `P-384` CA chains (clearing Chrome's March 15, 2027 `P-256` CA cutoff). Classical BN254 proof soundness is bounded on-chain via pool-loss containment controls (`VaultGuard` on configured mints, `PoolGuardian`, `PAUSE_HARD_FREEZE`, and permissionless `TripSoundnessCanary` `Tag 9`), while classical third-party recipient X25519 memos, edge leaf keys, and Solana L1 Ed25519 signatures remain separate boundaries handled by client/edge/L1 migration paths. Always back up production master seeds with `PBKDF2-SHA256` + `AES-256-GCM` so recovery stays intact across future Solana PQ wallet migrations; see [`docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

## License

Apache-2.0 — see [LICENSE](./LICENSE).
