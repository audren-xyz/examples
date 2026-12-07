# Audren Examples — Agent & Engineering Rules (`AGENTS.md`)

Rules, toolchains, environment variables, and verification commands for maintaining runnable integrations in `audren-xyz/examples`.

## 1. Core Principles

- **Import the Real SDKs (Zero Hand-Rolled Constants):** Every example across Rust (`audren-client`), TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`) consumes the official SDKs from [`audren-xyz/audren`](https://github.com/audren-xyz/audren) (`v1.7.0`, `main` branch). Never duplicate PDA seeds, account offsets, binary decoders, CU limit constants, or `JUPITER_CPI_EXCLUDED_DEXES`.
  - **Documented UniFFI quickstart exception:** `swift/quickstart` and `kotlin/quickstart` inline `ZERO_HASHES_4ARY`, standard SPL/System addresses, `ROOT_RING_EPOCH = 1`, `base58Encode32` (for dummy test-vector pubkeys), and the `4,611 B` witness binary serializer solely to reproduce the synthetic offline `spec/test-vectors.json` proof vector via `proveJoinsplitWitnessBytes` without ingesting full on-chain pages. Production Swift/Kotlin wallets should use `crates/audren-ffi`'s store-backed witness reconstruction (`compactStoreBuildWitnessesFromRootHistoryFfi`) and 1-call JoinSplit prover (`compactStoreProveJoinsplitFfi`), and everything else (keys, PDAs, decoders, memos, prover, builders, CU helpers) must call `AudrenSDK` / `xyz.audren.sdk`.
- **Six Standardized Building Blocks & Byte-for-Byte 4-Language Parity:** Every language maintains a runnable offline `quickstart` covering the exact same 6 building blocks (`Keys`, `PDAs & Layouts` including `GlobalRootHistory`, `PoolGuardian`, and `VaultGuard`, `Memos & CompactWalletStore`, `BN254 Groth16 & Instructions` including `InitRootHistory` & dual-ring `Transact`, `Mode 1, Mode 2 & Mode 3 Disclosure & Holdings`, `Gateway & Escrow CPI`). All 4 quickstarts must emit **100% byte-for-byte identical stdout** against `spec/test-vectors.json` (`diff -u` enforced in `.github/workflows/ci.yml` on Linux & macOS).
- **Zero-Crank Architecture & Calibrated Tight CU Limits:** Use inline `GlobalRootHistory` (`audren_roots`), auto-`OpenPage` (`planAutoOpenPages` / `buildAutoOpenPageInstructions` / `build_auto_open_page_ixs`), and calibrated tight CU budgets (`45k` InitPool, `75k` InitLane / InitRootHistory, `40k` OpenPage, `35k` ArchiveRoot, `75k` Deposit / `140k` T22 Hook, `165k` Full Exit w/ read-only `roots` / `TripSoundnessCanary`, `255k` Withdraw / `295k` T22 Hook, `235k` Private 2in/3out, `285k` base `ExecViaEscrow` + router CPI).
- **Canonical Addresses:** Program `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, Pool `#0` `5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`, `GlobalRootHistory` `#0` `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7` (bump `254`), Vault Authority `#0` `3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`, frozen 73-entry Pool `#0` ALTs (Mainnet `CJgLKw3FTErb3MhmkphyMv28gBxmqSfjfATXypabmL3A`, Devnet `7bwvhuVsmjjXJ1ZPMw2RQpkdwnYKy7upobbdV4FKrCry`).
- **Solana Transaction Version 1 (`0x81`):** Build, sign, and serialize Solana transactions using Transaction Version 1 (`0x81`, `4,096 B`, inline `TransactionConfig`).
- **Secret Hygiene:** Never commit private RPC URLs, API keys, seed phrases, or keypairs. Use deterministic seeds only in offline conformance/demo examples (`quickstart`, `institutional-audit`, `typescript/merchant-invoicing`, `typescript/bearer-notes`, `typescript/holdings-proof`, `typescript/kamino-private-defi`) and OS CSPRNG / env-driven keypairs in live scripts.

## 2. Pinned Toolchains & Sibling Repo Dependency Rules

| Language | Toolchain Pin (Matched to CI) | How `audren` Is Resolved |
|---|---|---|
| **Rust** | Rust `1.97.1` (`rust-toolchain.toml`, `profile = "default"`) | `audren-client = { git = "https://github.com/audren-xyz/audren.git", branch = "main" }` pinned in `rust/Cargo.lock` |
| **TypeScript** | Node `22+`, **`pnpm 10`** | Published [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) (`^1.7.3`) from npm (upgrade from inside `examples/` via `CI=1 npx --yes pnpm@10 --dir typescript update @audren-xyz/sdk --latest`) |
| **Swift** | Swift `5.10` on **macOS 13+** (`Darwin`) | Local `.package(path: ...)` via `AUDREN_REPO_DIR` (default `../audren`) + `AUDREN_FFI_LIB_DIR` (`cargo build -p audren-ffi --release`) |
| **Kotlin** | **JDK `21`** (Temurin) + **Gradle `9.7.1`** (no `./gradlew` wrapper) | `includeBuild` via `AUDREN_REPO_DIR` (default `../audren`) + `AUDREN_FFI_LIB_DIR` (`cargo build -p audren-ffi --release`) |

- **Rustup CWD gotcha:** Running `cargo ... --manifest-path examples/rust/Cargo.toml` from the parent directory containing `audren/` and `examples/` does **not** load `examples/rust-toolchain.toml` (rustup walks upward from CWD). `cd examples` first or ensure Rust `1.97.1` is active.
- **Syncing `rust/Cargo.lock` after `audren` pushes:** Run `cargo update --manifest-path rust/Cargo.toml -p audren-client -p audren-core -p audren-circuits`, re-run clippy & parity, and push to `main`.
- **Dependabot & CI protection:** `.github/dependabot.yml` groups weekly minor/patch updates and ignores `version-update:semver-major` bumps for Cargo and npm. Branch protection on `main` requires both CI jobs (`Rust, TypeScript (WASM) & Kotlin Examples (+ Cross-SDK Parity)` and `Swift (iOS/macOS) Example (+ Rust Parity)`).

## 3. Environment Variables (Complete Reference)

| Variable | Used By | Purpose |
|---|---|---|
| `AUDREN_REPO_DIR` | All 4 `quickstart`s, Swift `Package.swift`, Kotlin `settings.gradle.kts` & `build.gradle.kts` | Path to sibling `audren` checkout (default: `../audren`) |
| `AUDREN_FFI_LIB_DIR` | `audren/packages/swift/Package.swift`, `kotlin/quickstart/build.gradle.kts` | Directory containing `libaudren_ffi.{so,dylib}` (default: `$AUDREN_REPO_DIR/target/release`) |
| `SOLANA_RPC_URL` / `AUDREN_RPC_URL` | `typescript/rpc-scanner`, `typescript/holdings-proof` | Ordinary Solana JSON-RPC URL for live `CompactWalletStore` scan or live Mode 3 holdings proof verification |
| `AUDREN_KEYPAIR_PATH` | `rust/shielded-transfer` | Optional local Solana fee-payer keypair JSON path |
| `AUDREN_SEED_HEX` | `typescript/rpc-scanner` | Optional 32-byte hex wallet seed override |
| `AUDREN_PRIVACY_MODE` | `typescript/rpc-scanner` | `strict` (default, full `10,240 B` `MemoPage` batches) or `fast` (opt-in `dataSlice` on `> 25` pages) |
| `AUDREN_CLUSTER` | `typescript/rpc-scanner` | `mainnet` or `devnet` |
| `AUDREN_GATEWAY_URL` | `typescript/rpc-scanner` | Privacy Gateway URL override (defaults to `AUDREN_DEFAULT_GATEWAY_URL` = `https://gateway.audren.xyz` on Mainnet and `AUDREN_DEFAULT_DEVNET_GATEWAY_URL` = `https://devnet-gateway.audren.xyz` on Devnet) |
| `AUDREN_HOLDINGS_HEADER` | `typescript/holdings-proof` | Optional compact `X-Audren-Holdings-Proof` header to verify live against Solana RPC |
| `AUDREN_MINT` | `typescript/holdings-proof` | Optional expected SPL / WSOL mint address for live verification (default: `WSOL_MINT`) |
| `AUDREN_MIN_THRESHOLD` | `typescript/holdings-proof` | Optional minimum atomic balance units required in live verification (default: `1n` token ownership, exact amount hidden) |
| `AUDREN_VERIFIER_DOMAIN` | `typescript/holdings-proof` | Optional exact verifier domain expected in live verification |
| `AUDREN_CHALLENGE_HEX` | `typescript/holdings-proof` | Required 32-byte hex challenge when verifying a live `AUDREN_HOLDINGS_HEADER` against `SOLANA_RPC_URL` |
| `LIVE_QUOTE` / `SWAP_PROVIDER` | `typescript/private-swap` | Set `LIVE_QUOTE=1` with any aggregator env creds (`JUPITER_API_KEY`, `DFLOW_API_KEY`, `OKX_*`, `TITAN_API_KEY`, `BEDROCK_API_URL`, or `BLOXROUTE_API_URL`/`BLOXROUTE_AUTH_HEADER`) and optional `SWAP_PROVIDER` (`auto` \| `jupiter` \| `dflow` \| `okx` \| `titan` \| `bedrock` \| `bloxroute`) to plan a live `AudrenSwapRouter` swap instead of the offline plan |

## 4. Exact Local Verification & 4-Language Parity Commands

Run from the parent workspace containing sibling `audren/` and `examples/` (matching `.github/workflows/ci.yml`):

```bash
export AUDREN_REPO_DIR="$(pwd)/audren"

# 1. Build native libaudren_ffi (do NOT run build-mobile-sdks.sh bindings here; TS installs published @audren-xyz/sdk from npm)
(cd audren && cargo build -p audren-ffi --release)

# 2. Rust clippy & all 3 Rust examples (run inside examples/ so rustup loads examples/rust-toolchain.toml)
(cd examples && cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings)
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-quickstart) > /tmp/out-rust.txt
(cd examples && cargo run --release --quiet --manifest-path rust/Cargo.toml -p audren-example-institutional-audit)
(cd examples && cargo run --quiet --manifest-path rust/Cargo.toml -p audren-example-shielded-transfer)

# 3. TypeScript examples (including WASM Groth16 prover & Mode 3 holdings proof) & scanner syntax check
pnpm --dir examples/typescript install --frozen-lockfile
pnpm --dir examples/typescript --silent quickstart > /tmp/out-ts.txt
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

On every push to `audren-xyz/examples`, MUST check, wait for, and validate **100% green per-job conclusions** across both required GitHub Actions jobs (`Rust, TypeScript (WASM) & Kotlin Examples (+ Cross-SDK Parity)` and `Swift (iOS/macOS) Example (+ Rust Parity)`):

```bash
gh run list --repo audren-xyz/examples --limit 5
gh run view <run-id> --repo audren-xyz/examples --json jobs --jq '.jobs[] | {name, status, conclusion}'
```

Never consider a release or SDK update complete until both jobs report `status: "completed"` and `conclusion: "success"` with zero skipped checks.
