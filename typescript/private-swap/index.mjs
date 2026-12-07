/**
 * Audren v1 Example — Plug-and-Play Multi-Aggregator Private Swap Planning (`ExecViaEscrow`, Tag 6)
 * using `@audren-xyz/sdk`'s `AudrenSwapRouter`.
 *
 * Abstracts Jupiter, DFlow, OKX (WebCrypto HMAC-SHA256), Titan, Bedrock, bloXroute, and custom adapters
 * behind one uniform `planPrivateSwap()` call with `'auto'` parallel best-price racing,
 * `escrow` PDA binding (at quote time for OKX/Titan/bloXroute, at instruction-build time for
 * Jupiter/DFlow/Bedrock), default CPI-excluded venue filtering on adapters supporting venue exclusions,
 * automatic per-adapter 64-`AccountMeta` CPI budgeting (incl. Bedrock compact defaults, runner-up
 * `rankedQuotes` fallback, and step-down ladder), fail-closed `AUDREN_AUDITED_SWAP_ROUTERS`
 * verification, and Solana transaction-wide writability promotion.
 *
 * Run (from `typescript/`):
 *   pnpm swap-plan                                  # offline multi-aggregator escrow planning
 *   # Keyless bloXroute public testing endpoint (migrate to https://api.blox.ag + BLOXROUTE_AUTH_HEADER once whitelisted):
 *   BLOXROUTE_API_URL=https://api-dev.blox.ag SWAP_PROVIDER=bloxroute LIVE_QUOTE=1 pnpm swap-plan
 *   JUPITER_API_KEY=... LIVE_QUOTE=1 pnpm swap-plan # live Mainnet best-price race across configured keys
 *   # Also plug in any combination of DFLOW_API_KEY, OKX_API_KEY/OKX_SECRET_KEY/OKX_PASSPHRASE,
 *   # TITAN_API_KEY, BEDROCK_API_URL, or BLOXROUTE_AUTH_HEADER — `AudrenSwapRouter.fromEnv(process.env)` races all of them!
 */

import assert from 'node:assert/strict';
import {
  AUDREN_AUDITED_SWAP_ROUTERS,
  AUDREN_PROGRAM_ID,
  AudrenSwapRouter,
  CLASSIC_TOKEN_PROGRAM_ID,
  JUPITER_CPI_EXCLUDED_DEXES,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  computeSafeMaxRouterAccounts,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveRootsPdaSync,
  prepareExecViaEscrowAction,
  recommendedExecViaEscrowCuLimit,
} from '@audren-xyz/sdk';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

const { address: rootsPda } = deriveRootsPdaSync(0);
const { address: escrowShard0 } = deriveEscrowPdaSync(0, 0);
const { address: escrowUsdcAta } = deriveAssociatedTokenAddressSync(
  escrowShard0,
  USDC_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
);
const { address: escrowWsolAta } = deriveAssociatedTokenAddressSync(
  escrowShard0,
  WSOL_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
);

const router = AudrenSwapRouter.fromEnv(process.env);
const configuredProviders = router.listProviders().filter((p) => p.enabled).map((p) => p.id);
const provider = (process.env.SWAP_PROVIDER ?? 'auto').trim().toLowerCase();
const safeMaxRouterAccounts = computeSafeMaxRouterAccounts({
  distinctTokenPrograms: false,
  maxAccountsIncludesBaseAccounts: true,
});

if (process.env.LIVE_QUOTE === '1') {
  if (configuredProviders.length === 0) {
    throw new Error(
      'LIVE_QUOTE=1 requires at least one aggregator credential in env (JUPITER_API_KEY, DFLOW_API_KEY, OKX_API_KEY/OKX_SECRET_KEY/OKX_PASSPHRASE, TITAN_API_KEY, BEDROCK_API_URL, or BLOXROUTE_API_URL/BLOXROUTE_AUTH_HEADER)',
    );
  }
  // Leave `maxAccounts` omitted so `planPrivateSwap()` computes per-adapter 64-AccountMeta CPI
  // bounds automatically (including Bedrock compact defaults, runner-up fallback, and step-down ladder).
  const plan = await router.planPrivateSwap({
    provider,
    poolId: 0,
    shardId: 0,
    inputMint: USDC_MINT,
    outputMint: WSOL_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  const outerSigners = plan.prepared.routerAccounts.filter((a) => a.isSigner).length;
  assert.equal(outerSigners, 0);
  console.log('Live multi-aggregator ExecViaEscrow plan verified via AudrenSwapRouter:', {
    configuredProviders,
    winnerProvider: plan.provider,
    outAmount: plan.quote.outAmount,
    candidates: plan.candidates,
    routerProgramId: plan.instructions.swapInstruction.programId,
    rootsPda,
    escrowPda: plan.prepared.escrowPda,
    outerRouterAccountCount: plan.prepared.routerAccounts.length,
    outerSigners,
    computeUnitLimit: plan.instructions.computeUnitLimit,
    heapSize: plan.instructions.heapSize ?? null,
    intermediateEscrowAtasCount: (plan.instructions.intermediateEscrowAtas ?? []).length,
  });
} else {
  const sampleAmmUsdcVault = base58Encode(new Uint8Array(32).fill(0xaa));
  const sampleAmmWsolVault = base58Encode(new Uint8Array(32).fill(0xbb));
  assert.equal(base58Decode(sampleAmmUsdcVault).byteLength, 32);
  assert.equal(base58Decode(sampleAmmWsolVault).byteLength, 32);
  const sampleRouterAccounts = [
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: sampleAmmUsdcVault, isSigner: false, isWritable: true },
    { pubkey: escrowShard0, isSigner: true, isWritable: false },
    { pubkey: escrowWsolAta, isSigner: false, isWritable: true },
    { pubkey: sampleAmmWsolVault, isSigner: false, isWritable: true },
  ];
  const prepared = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: AUDREN_AUDITED_SWAP_ROUTERS[0],
    inputMint: USDC_MINT,
    outputMint: WSOL_MINT,
    actionAccounts: sampleRouterAccounts,
  });
  const outerSigners = prepared.routerAccounts.filter((a) => a.isSigner).length;
  assert.equal(outerSigners, 0);
  console.log('Offline ExecViaEscrow (Tag 6) multi-aggregator account mapping via @audren-xyz/sdk:');
  console.log({
    audrenProgramId: AUDREN_PROGRAM_ID,
    supportedBuiltins: router.listProviders().map((p) => p.id),
    auditedRouters: AUDREN_AUDITED_SWAP_ROUTERS,
    rootsPda,
    escrowPda: prepared.escrowPda,
    vaultAuth: prepared.vaultAuth,
    vaultInAta: prepared.vaultInAta,
    vaultOutAta: prepared.vaultOutAta,
    escrowInAta: prepared.escrowInAta,
    escrowOutAta: prepared.escrowOutAta,
    safeMaxRouterAccounts,
    outerRouterAccountCount: prepared.routerAccounts.length,
    outerSigners,
    recommendedCuLimit: recommendedExecViaEscrowCuLimit({ routerCuLimit: 600_000 }),
    heapSize: null,
    excludedDexesCount: JUPITER_CPI_EXCLUDED_DEXES.length,
  });
}
