/**
 * Audren Example — Private Kamino Lending & Yield Vaults via `ExecViaEscrow` (`Tag 0x15`).
 *
 * Hash-based note ownership, hybrid post-quantum confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Demonstrates building and verifying `ExecViaEscrow` (`0x15`) instructions through `@audren-xyz/sdk`
 * for two real Solana Mainnet single-call DeFi protocols (zero outer user signers — Audren's
 * sharded `audren_pq1_escrow` PDA signs via `invoke_signed`):
 *   1. Kamino Lending (`KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`) Main Market USDC Reserve:
 *      - Supply: `USDC -> cUSDC` (`depositReserveLiquidity` + zero-signer `refreshReserve` pre-ix)
 *      - Redeem: `cUSDC -> USDC` (`redeemReserveCollateral` + `refreshReserve` + `EXEC_FLAG_FEE_ON_OUTPUT`)
 *   2. Kamino Vaults (`KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd`) Prime USDC Vault:
 *      - Deposit: `USDC -> Prime USDC Shares` (`deposit`, remaining account `KLEND_USDC_RESERVE` writable)
 *      - Withdraw (idle): `Prime USDC Shares -> USDC` (`withdrawFromAvailable` + `EXEC_FLAG_FEE_ON_OUTPUT`)
 *      - Withdraw (disinvest): `Prime USDC Shares -> USDC` (`withdraw` + zero-signer `refreshReserve` pre-ix + `EXEC_FLAG_FEE_ON_OUTPUT`)
 *
 * Run (from `typescript/`):
 *   pnpm kamino-defi
 */

import assert from 'node:assert/strict';
import {
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  EXEC_FLAG_FEE_ON_OUTPUT,
  ROOT_RING_EPOCH,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V1_PREFIX,
  TAG_EXEC_VIA_ESCROW,
  VK_ID_DEFAULT,
  base58Decode,
  buildExecViaEscrowInstruction,
  compileV1Message,
  computeExecCtxHash,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveRootsPdaSync,
  deriveVaultAuthPdaSync,
  exportFullViewingKey,
  frToBeBytes,
  prepareDynamicSelfNoteMemo,
  prepareExecViaEscrowAction,
  recommendedExecViaEscrowCuLimit,
  serializeV1Transaction,
} from '@audren-xyz/sdk';

const POOL_ID = 0;
const SHARD_ID = 0;
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SYSVAR_INSTRUCTIONS = 'Sysvar1nstructions1111111111111111111111111';

// Kamino Lending Main Market (USDC Reserve)
const KLEND_PROGRAM_ID = 'KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD';
const KLEND_MAIN_MARKET = '7u3HeHxYDLhnCoErrtycNokbQYbWGzLs6JSDqGAv5PfF';
const KLEND_MAIN_MARKET_AUTH = '9DrvZvyWh1HuAoZxvYWMvkf2XCzryCpGgHqrMjyDWpmo';
const KLEND_SCOPE_PRICES = '3t4JZcueEzTbVP6kLxXrL3VpWx45jDer4eqysweBchNH';
const KLEND_USDC_RESERVE = 'D6q6wuQSrifJKZYpR1M8R4YawnLDtDsMmWM1NbBmgJ59';
const KLEND_USDC_SUPPLY_VAULT = 'Bgq7trRgVMeq33yt235zM2onQ4bRDBsY5EWiTetF4qw6';
const KLEND_CUSDC_MINT = 'B8V6WVjPxW1UGwVDfxH2d2r8SyT4cqn7dQRK6XneVa7D';

// Kamino Vaults (Prime USDC Vault)
const KVAULT_PROGRAM_ID = 'KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd';
const KVAULT_PRIME_USDC_STATE = '8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH';
const KVAULT_PRIME_USDC_TOKEN_VAULT = 'GnxZi2MeZ4Kp8icDGMje1SVMcT7H6q93N4nS7PRs6cj7';
const KVAULT_PRIME_USDC_AUTH = 'EYM1yuKbwvfDCEfqUTW4a9rJrpEEFg4dqtCd4mrs5kuj';
const KVAULT_PRIME_USDC_SHARES_MINT = 'FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31';
const KVAULT_PRIME_USDC_CTOKEN_VAULT = 'Gg5R7HB4WbHp7dS8Su1ozPr1XwMcUCvY6NSvyixwd32J';
const KVAULT_GLOBAL_CONFIG = 'BKyTcUe6daNG8HbgBix2ugdRHbykG2dK9hPBBqhUyoEX';
const KVAULT_EVENT_AUTH = '24tHwQyJJ9akVXxnvkekGfAoeUJXXS7mE6kQNioNySsK';

// Anchor discriminators verified against on-chain Mainnet IDLs & confirmed txs
const DISC_KLEND_REFRESH_RESERVE = Uint8Array.from([2, 218, 138, 235, 79, 201, 25, 102]);
const DISC_KLEND_DEPOSIT_RESERVE_LIQUIDITY = Uint8Array.from([169, 201, 30, 126, 6, 205, 102, 68]);
const DISC_KLEND_REDEEM_RESERVE_COLLATERAL = Uint8Array.from([234, 117, 181, 125, 185, 142, 220, 29]);
const DISC_KVAULT_DEPOSIT = Uint8Array.from([242, 35, 198, 137, 82, 225, 242, 182]);
const DISC_KVAULT_WITHDRAW_FROM_AVAILABLE = Uint8Array.from([19, 131, 112, 155, 170, 220, 34, 57]);
const DISC_KVAULT_WITHDRAW = Uint8Array.from([183, 18, 70, 156, 148, 109, 161, 34]);

const EXAMPLE_RELAYER = 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY';

function u64le(v) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
  return b;
}

function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((acc, p) => acc + p.byteLength, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

const { address: rootsPda } = deriveRootsPdaSync(POOL_ID);
const { address: vaultAuthPda } = deriveVaultAuthPdaSync(POOL_ID);
const { address: escrowPda } = deriveEscrowPdaSync(POOL_ID, SHARD_ID);

const ata = (owner, mint) =>
  deriveAssociatedTokenAddressSync(owner, mint, CLASSIC_TOKEN_PROGRAM_ID).address;

const vaultUsdcAta = ata(vaultAuthPda, USDC_MINT);
const escrowUsdcAta = ata(escrowPda, USDC_MINT);
const vaultCUsdcAta = ata(vaultAuthPda, KLEND_CUSDC_MINT);
const escrowCUsdcAta = ata(escrowPda, KLEND_CUSDC_MINT);
const vaultSharesAta = ata(vaultAuthPda, KVAULT_PRIME_USDC_SHARES_MINT);
const escrowSharesAta = ata(escrowPda, KVAULT_PRIME_USDC_SHARES_MINT);
const relayerUsdcFeeAta = ata(EXAMPLE_RELAYER, USDC_MINT);

// Deterministic offline demo wallet & distinct per-flow ephemeral secrets
// (production callers MUST use 32-byte CSPRNG secrets per tx)
const demoSeed = new Uint8Array(32).fill(0x42);
const keys = deriveKeysFromSeed(demoSeed);
const fvk = exportFullViewingKey(keys);
const makeDyn = (fillByte) => {
  const dyn = prepareDynamicSelfNoteMemo(fvk, new Uint8Array(32).fill(fillByte));
  return {
    dyn,
    outStealthOwner: dyn.stealthOwner,
    outBlinding: dyn.blinding,
  };
};

// Placeholder proof/nullifier/commitment fields for offline instruction assembly verification
const dummyProof192 = new Uint8Array(192).fill(1);
const dummyField32 = (fillByte) => {
  const b = new Uint8Array(32);
  b[31] = fillByte;
  return b;
};

const assetUsdc = frToBeBytes(deriveAssetId(base58Decode(USDC_MINT)));
const assetCUsdc = frToBeBytes(deriveAssetId(base58Decode(KLEND_CUSDC_MINT)));
const assetPrimeShares = frToBeBytes(deriveAssetId(base58Decode(KVAULT_PRIME_USDC_SHARES_MINT)));

const klendRefreshReservePreIx = {
  programId: KLEND_PROGRAM_ID,
  accounts: [
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
    { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KLEND_SCOPE_PRICES, isSigner: false, isWritable: false },
  ],
  data: new Uint8Array(DISC_KLEND_REFRESH_RESERVE),
};
assert.equal(
  klendRefreshReservePreIx.accounts.filter((a) => a.isSigner).length,
  0,
  'refreshReserve pre-instruction must require zero signers',
);
assert.equal(klendRefreshReservePreIx.data.byteLength, 8);
const klendPreWritable = klendRefreshReservePreIx.accounts
  .filter((a) => a.isWritable)
  .map((a) => a.pubkey);

function buildAndVerifyExecFlow({
  inMint,
  outMint,
  assetIn,
  assetOut,
  vaultInAta,
  vaultOutAta,
  escrowInAta,
  escrowOutAta,
  amountIn,
  minAmountOut,
  feeOnOutput,
  relayerFeeAmount,
  routerProg,
  routerIxData,
  routerAccounts,
  preInstructions = [],
  extraWritablePubkeys = [],
  ephFillByte,
}) {
  const prepared = prepareExecViaEscrowAction({
    poolId: POOL_ID,
    shardId: SHARD_ID,
    targetProgram: routerProg,
    inputMint: inMint,
    outputMint: outMint,
    actionAccounts: routerAccounts,
    payer: EXAMPLE_RELAYER,
    relayerFeeRecipient: relayerUsdcFeeAta,
    extraWritablePubkeys,
  });
  assert.equal(prepared.routerAccounts.filter((a) => a.isSigner).length, 0);
  assert.equal(prepared.vaultInAta, vaultInAta);
  assert.equal(prepared.vaultOutAta, vaultOutAta);
  assert.equal(prepared.escrowInAta, escrowInAta);
  assert.equal(prepared.escrowOutAta, escrowOutAta);

  const { dyn, outStealthOwner, outBlinding } = makeDyn(ephFillByte);
  const ctxHash = computeExecCtxHash({
    poolId: POOL_ID,
    vkId: VK_ID_DEFAULT,
    escrowShard: SHARD_ID,
    changeMask: 0,
    options: { feeOnOutput },
    assetIn,
    amountIn,
    relayerFeeAmount,
    relayerFeeKey: relayerUsdcFeeAta,
    assetOut,
    minAmountOut,
    routerProgram: routerProg,
    routerAccounts: prepared.routerAccounts,
    writableCtx: {
      payer: EXAMPLE_RELAYER,
      escrowInAta,
      escrowOutAta,
      vaultInAta,
      vaultOutAta,
      extraWritable: extraWritablePubkeys,
    },
    outStealthOwner,
    outBlinding,
    dynMemoHead: dyn.dynMemoHead,
    dynMask72: dyn.dynMask72,
    routerIxData,
    changeMemos: new Uint8Array(0),
  });

  const ix = buildExecViaEscrowInstruction({
    payer: EXAMPLE_RELAYER,
    poolId: POOL_ID,
    vkId: VK_ID_DEFAULT,
    escrowShard: SHARD_ID,
    changeMask: 0,
    options: { feeOnOutput },
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: dummyProof192,
    nf0: dummyField32(1),
    nf1: dummyField32(2),
    cm0: dummyField32(3),
    cm1: dummyField32(4),
    execPre: dummyField32(5),
    outPre: dummyField32(6),
    rfdPre: dummyField32(7),
    amountIn,
    minAmountOut,
    relayerFeeAmount,
    outStealthOwner,
    outBlinding,
    dynMemoHead: dyn.dynMemoHead,
    dynMask72: dyn.dynMask72,
    routerProgram: routerProg,
    routerIxData,
    routerAccounts: prepared.routerAccounts,
    changeMemos: [],
    mintIn: inMint,
    vaultInAta,
    escrowInSlot: escrowInAta,
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    feeInAta: feeOnOutput ? null : relayerUsdcFeeAta,
    mintOut: outMint,
    vaultOutAta,
    escrowOutSlot: escrowOutAta,
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    feeOutAta: feeOnOutput ? relayerUsdcFeeAta : null,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  });

  assert.equal(ix.data[0], TAG_EXEC_VIA_ESCROW);
  const flags = ix.data[8];
  assert.equal((flags & EXEC_FLAG_FEE_ON_OUTPUT) !== 0, feeOnOutput);
  assert.equal(
    ix.accounts.filter((a) => a.isSigner).length,
    1,
    'only the relayer fee payer may be an outer signer',
  );
  assert.equal(ix.accounts[0].pubkey, EXAMPLE_RELAYER);
  const instructions = [...preInstructions, ix];
  if (preInstructions.length > 0) {
    assert.equal(instructions[0].programId, KLEND_PROGRAM_ID, 'refreshReserve must precede ExecViaEscrow');
    assert.equal(instructions[instructions.length - 1], ix, 'ExecViaEscrow must execute after refreshReserve');
  }
  // Codex R4 M5: Prove the ordered instruction list compiles cleanly into a Solana Transaction v1 (0x81)
  const toV1Instruction = (instruction) => ({
    programId: base58Decode(instruction.programId),
    accounts: instruction.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: Boolean(a.isSigner),
      isWritable: Boolean(a.isWritable),
    })),
    data: instruction.data,
  });
  const compiledV1 = compileV1Message({
    feePayer: base58Decode(EXAMPLE_RELAYER),
    recentBlockhash: new Uint8Array(32).fill(0x11),
    instructions: instructions.map(toV1Instruction),
    config: { computeUnitLimit: recommendedExecViaEscrowCuLimit({ routerCuLimit: 360_000 }) },
  });
  assert.equal(compiledV1.messageBytes[0], SOLANA_TX_V1_PREFIX, 'compiled Kamino flow must use Transaction v1 (0x81)');
  assert.equal(compiledV1.numRequiredSignatures, 1, 'only the relayer fee payer signs the compiled v1 transaction');
  const wireTxV1 = serializeV1Transaction(compiledV1, [new Uint8Array(64)]);
  assert.ok(
    wireTxV1.byteLength <= SOLANA_TX_V1_MAX_SIZE,
    'compiled Kamino flow must fit within 4,096 B Transaction v1 limit',
  );
  return { prepared, preInstructions, instructions, ctxHash, ix, compiledV1WireBytes: wireTxV1.byteLength };
}

const applySlippage = (expectedOut, slippageBps = 100n) =>
  (expectedOut * (10_000n - slippageBps)) / 10_000n;

// 1a. Kamino Lending Supply (USDC -> cUSDC, input-leg USDC relayer fee)
const klendSupplyAmount = 2_500_000n;
const expectedKlendCUsdcOut = 2_320_000n;
const klendSupply = buildAndVerifyExecFlow({
  inMint: USDC_MINT,
  outMint: KLEND_CUSDC_MINT,
  assetIn: assetUsdc,
  assetOut: assetCUsdc,
  vaultInAta: vaultUsdcAta,
  vaultOutAta: vaultCUsdcAta,
  escrowInAta: escrowUsdcAta,
  escrowOutAta: escrowCUsdcAta,
  amountIn: klendSupplyAmount,
  minAmountOut: applySlippage(expectedKlendCUsdcOut, 100n),
  feeOnOutput: false,
  relayerFeeAmount: 200_000n,
  routerProg: KLEND_PROGRAM_ID,
  routerIxData: concatBytes(DISC_KLEND_DEPOSIT_RESERVE_LIQUIDITY, u64le(klendSupplyAmount)),
  routerAccounts: [
    { pubkey: escrowPda, isSigner: true, isWritable: false },
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
    { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
    { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
    { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: escrowCUsdcAta, isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
  ],
  preInstructions: [klendRefreshReservePreIx],
  extraWritablePubkeys: klendPreWritable,
  ephFillByte: 0x24,
});

// 1b. Kamino Lending Redeem (cUSDC -> USDC, EXEC_FLAG_FEE_ON_OUTPUT paying relayer in USDC)
const klendRedeemCollateral = 2_000_000n;
const expectedKlendUsdcOut = 2_150_000n;
const klendRedeem = buildAndVerifyExecFlow({
  inMint: KLEND_CUSDC_MINT,
  outMint: USDC_MINT,
  assetIn: assetCUsdc,
  assetOut: assetUsdc,
  vaultInAta: vaultCUsdcAta,
  vaultOutAta: vaultUsdcAta,
  escrowInAta: escrowCUsdcAta,
  escrowOutAta: escrowUsdcAta,
  amountIn: klendRedeemCollateral,
  minAmountOut: applySlippage(expectedKlendUsdcOut - 200_000n, 100n),
  feeOnOutput: true,
  relayerFeeAmount: 200_000n,
  routerProg: KLEND_PROGRAM_ID,
  routerIxData: concatBytes(DISC_KLEND_REDEEM_RESERVE_COLLATERAL, u64le(klendRedeemCollateral)),
  routerAccounts: [
    { pubkey: escrowPda, isSigner: true, isWritable: false },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
    { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
    { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
    { pubkey: escrowCUsdcAta, isSigner: false, isWritable: true },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
  ],
  preInstructions: [klendRefreshReservePreIx],
  extraWritablePubkeys: klendPreWritable,
  ephFillByte: 0x25,
});

// 2a. Kamino Prime USDC Yield Vault Deposit (USDC -> Prime USDC shares)
const vaultDepositAmount = 2_500_000n;
const expectedVaultSharesOut = 2_380_000n;
const vaultDeposit = buildAndVerifyExecFlow({
  inMint: USDC_MINT,
  outMint: KVAULT_PRIME_USDC_SHARES_MINT,
  assetIn: assetUsdc,
  assetOut: assetPrimeShares,
  vaultInAta: vaultUsdcAta,
  vaultOutAta: vaultSharesAta,
  escrowInAta: escrowUsdcAta,
  escrowOutAta: escrowSharesAta,
  amountIn: vaultDepositAmount,
  minAmountOut: applySlippage(expectedVaultSharesOut, 100n),
  feeOnOutput: false,
  relayerFeeAmount: 200_000n,
  routerProg: KVAULT_PROGRAM_ID,
  routerIxData: concatBytes(DISC_KVAULT_DEPOSIT, u64le(vaultDepositAmount)),
  routerAccounts: [
    { pubkey: escrowPda, isSigner: true, isWritable: true },
    { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
    { pubkey: KVAULT_PRIME_USDC_TOKEN_VAULT, isSigner: false, isWritable: true },
    { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PRIME_USDC_AUTH, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PRIME_USDC_SHARES_MINT, isSigner: false, isWritable: true },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: escrowSharesAta, isSigner: false, isWritable: true },
    { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
  ],
  ephFillByte: 0x26,
});

// 2b. Kamino Prime USDC Yield Vault Withdraw from idle liquidity (withdrawFromAvailable)
const vaultWithdrawShares = 2_300_000n;
const expectedVaultUsdcOut = 2_410_000n;
const kvaultWithdrawBaseAccounts = [
  { pubkey: escrowPda, isSigner: true, isWritable: false },
  { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
  { pubkey: KVAULT_GLOBAL_CONFIG, isSigner: false, isWritable: false },
  { pubkey: KVAULT_PRIME_USDC_TOKEN_VAULT, isSigner: false, isWritable: true },
  { pubkey: KVAULT_PRIME_USDC_AUTH, isSigner: false, isWritable: false },
  { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
  { pubkey: USDC_MINT, isSigner: false, isWritable: true },
  { pubkey: escrowSharesAta, isSigner: false, isWritable: true },
  { pubkey: KVAULT_PRIME_USDC_SHARES_MINT, isSigner: false, isWritable: true },
  { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
  { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
  { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
  { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
  { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
];
const vaultWithdraw = buildAndVerifyExecFlow({
  inMint: KVAULT_PRIME_USDC_SHARES_MINT,
  outMint: USDC_MINT,
  assetIn: assetPrimeShares,
  assetOut: assetUsdc,
  vaultInAta: vaultSharesAta,
  vaultOutAta: vaultUsdcAta,
  escrowInAta: escrowSharesAta,
  escrowOutAta: escrowUsdcAta,
  amountIn: vaultWithdrawShares,
  minAmountOut: applySlippage(expectedVaultUsdcOut - 200_000n, 100n),
  feeOnOutput: true,
  relayerFeeAmount: 200_000n,
  routerProg: KVAULT_PROGRAM_ID,
  routerIxData: concatBytes(DISC_KVAULT_WITHDRAW_FROM_AVAILABLE, u64le(vaultWithdrawShares)),
  routerAccounts: [
    ...kvaultWithdrawBaseAccounts,
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
  ],
  ephFillByte: 0x27,
});

// 2c. Kamino Prime USDC Yield Vault Reserve-Disinvesting Withdraw (`withdraw` + zero-signer `refreshReserve` pre-ix)
// Used when idle vault liquidity is below the withdrawal amount and funds must be disinvested from KLEND_USDC_RESERVE.
const vaultWithdrawDisinvest = buildAndVerifyExecFlow({
  inMint: KVAULT_PRIME_USDC_SHARES_MINT,
  outMint: USDC_MINT,
  assetIn: assetPrimeShares,
  assetOut: assetUsdc,
  vaultInAta: vaultSharesAta,
  vaultOutAta: vaultUsdcAta,
  escrowInAta: escrowSharesAta,
  escrowOutAta: escrowUsdcAta,
  amountIn: vaultWithdrawShares,
  minAmountOut: applySlippage(expectedVaultUsdcOut - 200_000n, 100n),
  feeOnOutput: true,
  relayerFeeAmount: 200_000n,
  routerProg: KVAULT_PROGRAM_ID,
  routerIxData: concatBytes(DISC_KVAULT_WITHDRAW, u64le(vaultWithdrawShares)),
  routerAccounts: [
    ...kvaultWithdrawBaseAccounts,
    // withdrawFromReserveAccounts
    { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KVAULT_PRIME_USDC_CTOKEN_VAULT, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
    { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
    { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
    { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
    // outer eventAuthority + program
    { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
    // remaining accounts
    { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
    { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
  ],
  preInstructions: [klendRefreshReservePreIx],
  extraWritablePubkeys: klendPreWritable,
  ephFillByte: 0x28,
});

assert.equal(klendSupply.preInstructions.length, 1);
assert.equal(klendSupply.instructions.length, 2);
assert.equal(klendRedeem.preInstructions.length, 1);
assert.equal(klendRedeem.instructions.length, 2);
assert.equal(vaultWithdrawDisinvest.preInstructions.length, 1);
assert.equal(vaultWithdrawDisinvest.instructions.length, 2);

console.log('Audren Private Kamino Lending & Yield Vault ExecViaEscrow (Tag 0x15) verified:');
console.log({
  audrenProgramId: AUDREN_PROGRAM_ID,
  rootsPda,
  escrowPda,
  kaminoLending: {
    programId: KLEND_PROGRAM_ID,
    supplyPreInstructions: klendSupply.preInstructions.length,
    supplyOrderedInstructions: klendSupply.instructions.length,
    supplyIxBytes: klendSupply.ix.data.byteLength,
    supplyTxV1WireBytes: klendSupply.compiledV1WireBytes,
    supplyAccounts: klendSupply.prepared.routerAccounts.length,
    supplyCtxHashHex: Buffer.from(frToBeBytes(klendSupply.ctxHash)).toString('hex'),
    redeemPreInstructions: klendRedeem.preInstructions.length,
    redeemOrderedInstructions: klendRedeem.instructions.length,
    redeemIxBytes: klendRedeem.ix.data.byteLength,
    redeemTxV1WireBytes: klendRedeem.compiledV1WireBytes,
    redeemAccounts: klendRedeem.prepared.routerAccounts.length,
    redeemFeeOnOutputFlagSet: (klendRedeem.ix.data[8] & EXEC_FLAG_FEE_ON_OUTPUT) !== 0,
    redeemCtxHashHex: Buffer.from(frToBeBytes(klendRedeem.ctxHash)).toString('hex'),
    recommendedCuLimit: recommendedExecViaEscrowCuLimit({ routerCuLimit: 240_000 }),
  },
  kaminoVault: {
    programId: KVAULT_PROGRAM_ID,
    vaultState: KVAULT_PRIME_USDC_STATE,
    sharesMint: KVAULT_PRIME_USDC_SHARES_MINT,
    depositIxBytes: vaultDeposit.ix.data.byteLength,
    depositTxV1WireBytes: vaultDeposit.compiledV1WireBytes,
    depositAccounts: vaultDeposit.prepared.routerAccounts.length,
    depositCtxHashHex: Buffer.from(frToBeBytes(vaultDeposit.ctxHash)).toString('hex'),
    withdrawIdleIxBytes: vaultWithdraw.ix.data.byteLength,
    withdrawIdleTxV1WireBytes: vaultWithdraw.compiledV1WireBytes,
    withdrawIdleAccounts: vaultWithdraw.prepared.routerAccounts.length,
    withdrawIdleFeeOnOutputFlagSet: (vaultWithdraw.ix.data[8] & EXEC_FLAG_FEE_ON_OUTPUT) !== 0,
    withdrawIdleCtxHashHex: Buffer.from(frToBeBytes(vaultWithdraw.ctxHash)).toString('hex'),
    withdrawDisinvestPreInstructions: vaultWithdrawDisinvest.preInstructions.length,
    withdrawDisinvestOrderedInstructions: vaultWithdrawDisinvest.instructions.length,
    withdrawDisinvestIxBytes: vaultWithdrawDisinvest.ix.data.byteLength,
    withdrawDisinvestTxV1WireBytes: vaultWithdrawDisinvest.compiledV1WireBytes,
    withdrawDisinvestAccounts: vaultWithdrawDisinvest.prepared.routerAccounts.length,
    withdrawDisinvestFeeOnOutputFlagSet:
      (vaultWithdrawDisinvest.ix.data[8] & EXEC_FLAG_FEE_ON_OUTPUT) !== 0,
    withdrawDisinvestCtxHashHex: Buffer.from(frToBeBytes(vaultWithdrawDisinvest.ctxHash)).toString('hex'),
    recommendedDepositOrIdleWithdrawCuLimit: recommendedExecViaEscrowCuLimit({ routerCuLimit: 280_000 }),
    recommendedDisinvestWithdrawCuLimit: recommendedExecViaEscrowCuLimit({ routerCuLimit: 360_000 }),
  },
});
