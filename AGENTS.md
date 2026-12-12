# Audren Examples — Agent & Engineering Rules (`AGENTS.md`)

Rules, toolchains, environment variables, and verification commands for maintaining runnable integrations in `audren-xyz/examples`.

## 1. Core Principles

- **Import the Real SDKs (Zero Hand-Rolled Protocol Logic):** Every example across Rust (`audren-client`), TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`) consumes the official Audren SDKs from [`audren-xyz/audren`](https://github.com/audren-xyz/audren) (SDK tag `sdk-v2.0.31`; keep `v2.0.0` for the frozen on-chain program release). Never duplicate PDA seeds, account offsets, binary decoders, CU limit constants, or `JUPITER_CPI_EXCLUDED_DEXES` (Swift/Kotlin quickstarts only carry standard Solana mint/program addresses and UniFFI enum tags such as `WSOL_MINT`, `USDC_MINT`, `OPEN_PAGE_KIND_MEMO`, and `ROOT_RING_EPOCH` where UniFFI exports functions rather than top-level constants).
- **Six Standardized Building Blocks & Byte-for-Byte 4-Language Parity:** Every language maintains a runnable offline `quickstart` covering the exact same 6 building blocks (`Keys & Dual aud1/audpq1 Addresses`, `Canonical audren_pq1_* PDAs & Layouts`, `Hybrid PQ X-Wing Memos, Self Memos & CompactWalletStore`, `BLS12-381 Groth16 Prover & Instructions 0x10..=0x19`, `Mode 1, Mode 2 & Mode 3 Disclosure & Holdings`, `Gateway & Escrow CPI`). All 4 quickstarts must emit **100% byte-for-byte identical stdout** against `spec/test-vectors.json` (`diff -u` enforced in `.github/workflows/ci.yml` on Linux & macOS).
- **Zero-Crank Architecture & Calibrated Tight CU Limits:** Use inline `GlobalRootHistory` (`audren_pq1_roots`), auto-`OpenPage` (`0x11` via `planAutoOpenPages` / `buildAutoOpenPageInstructions` / `build_auto_open_page_ixs_with_options`), and calibrated tight CU budgets (`85k` InitPool, `35k` OpenPage, `520k` Deposit / `620k` T22 Hook, `25k` RegisterKemKey, `680k` Private Transact, `200k` Full Exit, `720k` Withdraw / `800k` T22 Hook, `720k` base `ExecViaEscrow` + router CPI, `600k` RotateVk, `200k` TripSoundnessCanary, `35k` ArchiveRoot).
- **Canonical Pool `#0` Addresses:**
  - Program ID: `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` (`PROTOCOL_VERSION = 2`, `v2.0.0`)
  - `PoolState` `#0` (`audren_pq1_pool`): `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH` (`AUDQPL01`, `256 B`)
  - `GlobalRootHistory` `#0` (`audren_pq1_roots`): `CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY` (`AUDQRT01`, `10,144 B`)
  - `TreeState` `#0` (`audren_pq1_tree`): `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz` (`AUDQTR01`, `4,816 B`, unified `H = 26` Regular Redundant Binary Forest, `52` peaks, `100,663,295` bundle capacity)
  - `RentVault` `#0` (`audren_pq1_rent_vault`): `GoMg1s9FCPuybetsGzbhQDdtDPQkV3MXhxHDA1ve2Mhq` (`AUDQRV01`, `16 B`)
  - `VaultAuth` `#0` (`audren_pq1_vault_auth`): `L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P`
  - `PoolGuardian` `#0` (`audren_pq1_guardian`): `FfgzoZDVPiVBAxU24wouZMbY6sMqK1eCaWU5z9KLY9Ye` (`AUDQGD01`, `64 B`)
- **Radical Cryptographic Honesty:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. For empirical scaling, contention, rent, and Solana PQ design boundaries, read [`audren-xyz/audren/docs/ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md) and [`audren-xyz/audren/docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).
- **Solana Transaction Version 1 (`0x81`):** Build, sign, and serialize Solana transactions using Transaction Version 1 (`0x81`, `4,096 B`, inline `TransactionConfig`) — zero ALTs required.
- **Secret Hygiene:** Never commit private RPC URLs, API keys, seed phrases, or keypairs. Use deterministic seeds only in offline conformance/demo examples and OS CSPRNG / env-driven keypairs in live scripts.

## 2. Pinned Toolchains & Sibling Repo Dependency Rules

| Language | Toolchain Pin (Matched to CI) | How `audren` Is Resolved |
|---|---|---|
| **Rust** | Rust `1.97.1` (`rust-toolchain.toml`, `profile = "default"`) | `audren-client = { git = "https://github.com/audren-xyz/audren.git", tag = "sdk-v2.0.31" }` pinned in `rust/Cargo.lock` |
| **TypeScript** | Node `22+`, **`pnpm 10`** | Published [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) (`^2.0.31`) from npm (upgrade from inside `examples/` via `CI=1 npx --yes pnpm@10 --dir typescript update @audren-xyz/sdk --latest`) |
| **Swift** | Swift `5.10` on **macOS 13+** (`Darwin`) | Local `.package(path: ...)` via `AUDREN_REPO_DIR` (default `../audren`) + `AUDREN_FFI_LIB_DIR` (`cargo build -p audren-ffi --release`) |
| **Kotlin** | **JDK `21`** (Temurin) + **Gradle `9.7.1`** (no `./gradlew` wrapper) | `includeBuild` via `AUDREN_REPO_DIR` (default `../audren`) + `AUDREN_FFI_LIB_DIR` (`cargo build -p audren-ffi --release`) |

- **Rustup CWD gotcha:** Running `cargo ... --manifest-path examples/rust/Cargo.toml` from the parent directory containing `audren/` and `examples/` does **not** load `examples/rust-toolchain.toml`. `cd examples` first or ensure Rust `1.97.1` is active.
- **Syncing `rust/Cargo.lock` after `audren` pushes:** Run `cargo update --manifest-path rust/Cargo.toml -p audren-client -p audren-core -p audren-circuits`, re-run clippy & parity, and push to `main`.

## 3. Environment Variables (Complete Reference)

| Variable | Used By | Purpose |
|---|---|---|
| `AUDREN_REPO_DIR` | All 4 `quickstart`s, Swift `Package.swift`, Kotlin `settings.gradle.kts` & `build.gradle.kts` | Path to sibling `audren` checkout (default: `../audren`) |
| `AUDREN_FFI_LIB_DIR` | `audren/packages/swift/Package.swift`, `kotlin/quickstart/build.gradle.kts` | Directory containing `libaudren_ffi.{so,dylib}` (default: `$AUDREN_REPO_DIR/target/release`) |
| `SOLANA_RPC_URL` / `AUDREN_RPC_URL` | `typescript/rpc-scanner`, `typescript/holdings-proof` | Ordinary Solana JSON-RPC URL for live `CompactWalletStore` scan or live Mode 3 holdings proof verification |
| `AUDREN_KEYPAIR_PATH` | `rust/shielded-transfer` | Optional local Solana fee-payer keypair JSON path |
| `AUDREN_SEED_HEX` | `typescript/rpc-scanner`, `rust/shielded-transfer` | Optional 32-byte hex wallet seed override (defaults to OS CSPRNG ephemeral seed) |
| `AUDREN_PRIVACY_MODE` | `typescript/rpc-scanner` | `strict` (default, HRW decoy-padded pages) or `fast` (no decoys over a trusted RPC) |
| `AUDREN_MAX_ROUNDS` | `typescript/rpc-scanner` | Optional canonical positive integer (`^[1-9]\d*$`, safe integer) capping sync rounds (unset = loop until fully caught up) |
| `AUDREN_CLUSTER` | `typescript/rpc-scanner` | `mainnet` or `devnet` |
| `AUDREN_GATEWAY_URL` | `typescript/rpc-scanner` | Privacy Gateway URL override (`https://gateway.audren.xyz` on Mainnet, `https://devnet-gateway.audren.xyz` on Devnet) |
| `AUDREN_HOLDINGS_HEADER` | `typescript/holdings-proof` | Optional compact `X-Audren-Holdings-Proof` header to verify live against Solana RPC |
| `AUDREN_MINT` | `typescript/holdings-proof` | Optional expected SPL / WSOL mint address for live verification (default: `WSOL_MINT`) |
| `AUDREN_MIN_THRESHOLD` | `typescript/holdings-proof` | Optional minimum atomic balance units required in live verification (default: `1n`) |
| `AUDREN_VERIFIER_DOMAIN` | `typescript/holdings-proof` | Required exact verifier domain expected when verifying a live `AUDREN_HOLDINGS_HEADER` against `SOLANA_RPC_URL` |
| `AUDREN_CHALLENGE_HEX` | `typescript/holdings-proof` | Required 32-byte hex challenge when verifying a live `AUDREN_HOLDINGS_HEADER` against `SOLANA_RPC_URL` |
| `LIVE_QUOTE` / `SWAP_PROVIDER` | `typescript/private-swap` | Set `LIVE_QUOTE=1` with any aggregator env creds (`JUPITER_API_KEY`, `DFLOW_API_KEY`, `OKX_*`, `TITAN_API_KEY`, `BEDROCK_API_URL`, or `BLOXROUTE_API_URL`/`BLOXROUTE_AUTH_HEADER`) and optional `SWAP_PROVIDER` (`auto` \| `jupiter` \| `dflow` \| `okx` \| `titan` \| `bedrock` \| `bloxroute`) |

## 4. Exact Local Verification & 4-Language Parity Commands

```bash
export AUDREN_REPO_DIR="$(pwd)/audren"

# 1. Build native libaudren_ffi
(cd audren && cargo build -p audren-ffi --release)

# 2. Rust clippy & all 4 Rust examples
(cd examples && cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings)
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-quickstart) > /tmp/out-rust.txt
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-institutional-audit)
(cd examples && cargo run --quiet --manifest-path rust/Cargo.toml -p audren-example-shielded-transfer)
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-custom-escrow-cpi)

# 3. TypeScript examples (including BLS12-381 WASM Groth16 prover & Mode 3 holdings proof)
pnpm --dir examples/typescript install --frozen-lockfile
pnpm --dir examples/typescript --silent quickstart > /tmp/out-ts.txt
pnpm --dir examples/typescript custom-escrow-cpi
pnpm --dir examples/typescript merchant-invoicing
pnpm --dir examples/typescript bearer-notes
pnpm --dir examples/typescript holdings-proof
pnpm --dir examples/typescript swap-plan
pnpm --dir examples/typescript kamino-defi
node --check examples/typescript/rpc-scanner/index.mjs

# 4. Kotlin quickstart (JDK 21 + Gradle 9.7.1)
(cd examples/kotlin/quickstart && gradle -q run --no-daemon) > /tmp/out-kotlin.txt

# 5. Swift quickstart (macOS 13+ / Swift 5.10)
(cd examples/swift/quickstart && swift run -q 2>/dev/null || swift run) | sed -n '/^\[1\/6 KEYS\]/,$p' > /tmp/out-swift.txt

# 6. Enforce 100% byte-for-byte stdout parity across all 4 languages
diff -u /tmp/out-rust.txt /tmp/out-ts.txt
diff -u /tmp/out-rust.txt /tmp/out-kotlin.txt
diff -u /tmp/out-rust.txt /tmp/out-swift.txt   # macOS
```

## 5. Mandatory GitHub CI/CD Verification Gate

On every push to `audren-xyz/examples`, verify **100% green per-job conclusions** across both required GitHub Actions jobs (`Rust, TypeScript (WASM) & Kotlin Examples (+ Cross-SDK Parity)` and `Swift (iOS/macOS) Example (+ Rust Parity)`).
