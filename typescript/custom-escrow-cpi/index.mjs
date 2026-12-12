/**
 * Audren Example — Vendor-Neutral Custom Solana Program CPI (`ExecViaEscrow`, Tag `0x15`)
 * with Real BLS12-381 WASM Proving, Pre-Prove Gateway Compatibility Check & `202` Idempotent Retry.
 *
 * Hash-based note ownership, hybrid post-quantum confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Demonstrates building a 1-transaction shielded CPI into ANY custom Solana program
 * (zero Jupiter/Kamino vendor coupling) using `@audren-xyz/sdk@2.0.31` + `@audren-xyz/sdk/prover`:
 *   1. Neutral `SolanaInstructionPayload` + `prepareExecViaEscrowAction` (sharded escrow PDA signing
 *      with zero outer user signers and strict Escrow Firewall separation).
 *   2. Pre-prove `checkGatewayPreIxCompatibility(info, preInstructions)` checking an operator's
 *      `/v1/info` `policy.allowedPreIxRules` BEFORE spending ~4s proving (preventing wasted proofs).
 *   3. Real `192 B` BLS12-381 Groth16 WASM proof (`AudrenWasmProver.init()`) binding exact custom
 *      CPI accounts, calldata, `minAmountOut`, and dynamic PQ self-memo (`AUDQDYN1`) into `ctx_hash`.
 *   4. Single-transaction Solana Transaction v1 (`0x81`, `<= 4,096 B`) compilation for Direct Self-Pay
 *      fallback (`compileV1Message` / `serializeV1Transaction`).
 *   5. Mocked offline `AudrenGatewayClient.submitRelayedInstruction` demonstrating `202 sent_unconfirmed`
 *      deterministic idempotent retry (reusing the exact same proof without re-proving).
 *
 * NOTE: Uses fixed deterministic demo seeds for reproducible offline CI output.
 * Always use `crypto.getRandomValues(new Uint8Array(32))` in production!
 */

import assert from 'node:assert/strict';
import {
  AUDREN_PROGRAM_ID,
  AudrenGatewayClient,
  BUNDLE_KIND_DEPOSIT,
  CLASSIC_TOKEN_PROGRAM_ID,
  ROOT_RING_SLOT,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V1_PREFIX,
  TAG_EXEC_VIA_ESCROW,
  VK_ID_DEFAULT,
  WSOL_MINT,
  RedundantForest,
  base58Decode,
  base58Encode,
  buildExecViaEscrowInstruction,
  checkGatewayPreIxCompatibility,
  compileV1Message,
  computeDepositBundle,
  computeDepositUserPre,
  computeExecCtxHash,
  computeRealNullifier,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveRefundBlinding,
  deriveStealthOwner,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  isValidSolanaTxId,
  prepareDynamicSelfNoteMemo,
  prepareExecViaEscrowAction,
  recommendedExecViaEscrowCuLimit,
  serializeV1Transaction,
  toV1Instruction,
} from '@audren-xyz/sdk';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from '@audren-xyz/sdk/prover';

const POOL_ID = 0;
const SHARD_ID = 3; // arbitrary shard in 0..16 (use pickRandomEscrowShard() in production)
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

// Arbitrary vendor-neutral custom Solana program & accounts
const CUSTOM_PROTOCOL_PROGRAM_ID = base58Encode(new Uint8Array(32).fill(0x5a));
const CUSTOM_POOL_STATE = base58Encode(new Uint8Array(32).fill(0x5b));
const CUSTOM_ORACLE_STATE = base58Encode(new Uint8Array(32).fill(0x5c));
const CUSTOM_POOL_IN_VAULT = base58Encode(new Uint8Array(32).fill(0x5d));
const CUSTOM_POOL_OUT_VAULT = base58Encode(new Uint8Array(32).fill(0x5e));
const DEMO_FEE_PAYER = base58Encode(new Uint8Array(32).fill(0x31));

const { address: escrowPda } = deriveEscrowPdaSync(POOL_ID, SHARD_ID);
const escrowWsolAta = deriveAssociatedTokenAddressSync(
  escrowPda,
  WSOL_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
).address;
const escrowUsdcAta = deriveAssociatedTokenAddressSync(
  escrowPda,
  USDC_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
).address;

// 1. Construct a custom Solana program action + zero-signer oracle refresh pre-instruction
const customRefreshPreIxBytes = Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x00, 0x00, 0x00]);
const customRefreshPreIx = {
  programId: CUSTOM_PROTOCOL_PROGRAM_ID,
  accounts: [{ pubkey: CUSTOM_ORACLE_STATE, isSigner: false, isWritable: true }],
  data: customRefreshPreIxBytes,
};
/** @type {import('@audren-xyz/sdk').SolanaInstructionPayload} */
const customRefreshPreIxWire = {
  programId: CUSTOM_PROTOCOL_PROGRAM_ID,
  accounts: customRefreshPreIx.accounts,
  data: Buffer.from(customRefreshPreIxBytes).toString('base64'),
};

const customActionDataBytes = Uint8Array.from([
  0x11, 0x22, 0x33, 0x44, 0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00,
]);
/** @type {import('@audren-xyz/sdk').SolanaInstructionPayload} */
const customProtocolAction = {
  programId: CUSTOM_PROTOCOL_PROGRAM_ID,
  accounts: [
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CUSTOM_POOL_STATE, isSigner: false, isWritable: true },
    { pubkey: CUSTOM_ORACLE_STATE, isSigner: false, isWritable: false },
    { pubkey: CUSTOM_POOL_IN_VAULT, isSigner: false, isWritable: true },
    { pubkey: CUSTOM_POOL_OUT_VAULT, isSigner: false, isWritable: true },
    { pubkey: escrowWsolAta, isSigner: false, isWritable: true },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: escrowPda, isSigner: true, isWritable: false }, // Audren signs via invoke_signed
  ],
  data: Buffer.from(customActionDataBytes).toString('base64'),
};

// 2. Plan escrow accounts & verify Gateway pre-instruction compatibility BEFORE proving
const preWritable = customRefreshPreIx.accounts.filter((a) => a.isWritable).map((a) => a.pubkey);
// Pre-prove guard: same-mint matching native-SOL mode cannot combine positive output with refundLeftover.
assert.throws(
  () =>
    prepareExecViaEscrowAction({
      poolId: POOL_ID,
      shardId: SHARD_ID,
      targetProgram: customProtocolAction.programId,
      inputMint: WSOL_MINT,
      outputMint: WSOL_MINT,
      refundLeftover: true,
      actionAccounts: customProtocolAction.accounts,
      payer: DEMO_FEE_PAYER,
      extraWritablePubkeys: preWritable,
    }),
  /same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refundLeftover/i,
);
const prepared = prepareExecViaEscrowAction({
  poolId: POOL_ID,
  shardId: SHARD_ID,
  targetProgram: customProtocolAction.programId,
  inputMint: WSOL_MINT,
  outputMint: USDC_MINT,
  refundLeftover: true,
  actionAccounts: customProtocolAction.accounts,
  payer: DEMO_FEE_PAYER,
  extraWritablePubkeys: preWritable,
});
assert.equal(prepared.routerAccounts.filter((a) => a.isSigner).length, 0);

const strictGatewayInfo = {
  policy: { allowedPreIxRules: [] },
};
const strictCheck = checkGatewayPreIxCompatibility(strictGatewayInfo, [customRefreshPreIxWire]);
assert.equal(strictCheck.compatible, false, 'stock gateway without rule must fail pre-prove check');

const customGatewayInfo = {
  policy: {
    allowedPreIxRules: [
      {
        programId: CUSTOM_PROTOCOL_PROGRAM_ID,
        discriminatorPrefixHex: 'aabbccdd',
        maxDataLen: 16,
      },
    ],
  },
};
const customCheck = checkGatewayPreIxCompatibility(customGatewayInfo, [customRefreshPreIxWire]);
assert.equal(customCheck.compatible, true, 'gateway advertising matching rule must pass pre-prove check');

// 3. Seed an offline H=26 forest with 1 owned WSOL note and build a REAL 192 B BLS12-381 WASM proof
const demoSeed = new Uint8Array(32).fill(0x71);
const keys = deriveKeysFromSeed(demoSeed);
const fvk = exportFullViewingKey(keys);

const amountIn = 100_000_000n; // 0.10 SOL
const minAmountOut = 12_000_000n; // 12 USDC floor
const assetWsolFr = deriveAssetId(base58Decode(WSOL_MINT));
const assetUsdcFr = deriveAssetId(base58Decode(USDC_MINT));
const assetWsolBe = frToBeBytes(assetWsolFr);
const assetUsdcBe = frToBeBytes(assetUsdcFr);

const depositTweak = frFromBeBytesStrict(new Uint8Array(32).fill(0x11));
const depositBlinding = frFromBeBytesStrict(new Uint8Array(32).fill(0x12));
const depositOwner = deriveStealthOwner(keys.spendPk, depositTweak);
const depositUserPre = computeDepositUserPre(depositOwner, depositBlinding);
const depositBundleLeaf = computeDepositBundle(depositUserPre, assetWsolFr, amountIn, 0n);

const forest = new RedundantForest();
forest.append(depositBundleLeaf);
const merklePath0 = forest.witness(0);
const nf0Fr = computeRealNullifier(keys.nk, depositBundleLeaf, 0);
const nf0 = frToBeBytes(nf0Fr);
const nf1 = new Uint8Array(32); // omit_nf1 = true (single-input spend)

const dyn = prepareDynamicSelfNoteMemo(fvk, new Uint8Array(32).fill(0x44));
const rfdBlinding = deriveRefundBlinding(dyn.blinding);

const ctxHashFr = computeExecCtxHash({
  poolId: POOL_ID,
  vkId: VK_ID_DEFAULT,
  escrowShard: SHARD_ID,
  changeMask: 0,
  options: { refundLeftover: true },
  assetIn: assetWsolBe,
  amountIn,
  relayerFeeAmount: 0n,
  assetOut: assetUsdcBe,
  minAmountOut,
  routerProgram: customProtocolAction.programId,
  routerAccounts: prepared.routerAccounts,
  writableCtx: {
    payer: DEMO_FEE_PAYER,
    escrowInAta: prepared.escrowInAta,
    escrowOutAta: prepared.escrowOutAta,
    vaultInAta: prepared.vaultInAta,
    vaultOutAta: prepared.vaultOutAta,
    extraWritable: preWritable,
  },
  outStealthOwner: dyn.stealthOwner,
  outBlinding: dyn.blinding,
  rfdBlinding,
  dynMemoHead: dyn.dynMemoHead,
  dynMask72: dyn.dynMask72,
  routerIxData: customActionDataBytes,
  changeMemos: new Uint8Array(0),
});

const prover = await AudrenWasmProver.init();
let proved;
const t0 = performance.now();
try {
  proved = prover.prove(
    {
      peaks: forest.peaks,
      txAssetId: assetWsolFr,
      publicAssetId: assetWsolFr,
      publicAmountOut: amountIn,
      relayerFeeAmount: 0n,
      ctxHash: ctxHashFr,
      omitNf1: true,
      execParams: {
        outAssetId: assetUsdcFr,
        outStealthOwner: frFromBeBytesStrict(dyn.stealthOwner),
        outBlinding: frFromBeBytesStrict(dyn.blinding),
        rfdBlinding: frFromBeBytesStrict(rfdBlinding),
      },
      inputs: [
        {
          spendSk: keys.spendSk,
          tweak: depositTweak,
          assetId: assetWsolFr,
          amount: amountIn,
          blinding: depositBlinding,
          isDummy: false,
          bundleKind: BUNDLE_KIND_DEPOSIT,
          slotInBundle: 0,
          bundleIndex: 0n,
          sibA: 0n,
          sibB: 0n,
          sibC: 0n,
          producerNf0: 0n,
          execOtherOutAmount: 0n,
          execOtherRfdAmount: 0n,
          merklePath: merklePath0,
        },
        dummyInputWitness(keys.spendSk, assetWsolFr, 0x5555n),
      ],
      outputs: [
        dummyOutputWitness(assetWsolFr),
        dummyOutputWitness(assetWsolFr),
        dummyOutputWitness(assetWsolFr),
      ],
    },
    new Uint8Array(32).fill(0x99),
  );
  assert.equal(proved.proof192.byteLength, 192);
  assert.equal(Buffer.from(proved.nf0).toString('hex'), Buffer.from(nf0).toString('hex'));
} finally {
  prover.dispose();
}
const proveMs = Math.round(performance.now() - t0);

// 4. Build Tag 0x15 ExecViaEscrow instruction & compile 1-tx Solana Transaction v1 (0x81)
const execIx = buildExecViaEscrowInstruction({
  payer: DEMO_FEE_PAYER,
  poolId: POOL_ID,
  vkId: VK_ID_DEFAULT,
  escrowShard: SHARD_ID,
  changeMask: 0,
  options: { refundLeftover: true },
  rootRingKind: ROOT_RING_SLOT,
  rootRingIdx: 0,
  proof192: proved.proof192,
  nf0: proved.nf0,
  nf1,
  cm0: new Uint8Array(32),
  cm1: new Uint8Array(32),
  execPre: proved.execPre,
  outPre: proved.outPre,
  rfdPre: proved.rfdPre,
  amountIn,
  minAmountOut,
  relayerFeeAmount: 0n,
  outStealthOwner: dyn.stealthOwner,
  outBlinding: dyn.blinding,
  dynMemoHead: dyn.dynMemoHead,
  dynMask72: dyn.dynMask72,
  routerProgram: customProtocolAction.programId,
  routerIxData: customActionDataBytes,
  routerAccounts: prepared.routerAccounts,
  changeMemos: [],
  mintIn: WSOL_MINT,
  vaultInAta: prepared.vaultInAta,
  escrowInSlot: prepared.escrowInAta,
  tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
  mintOut: USDC_MINT,
  vaultOutAta: prepared.vaultOutAta,
  escrowOutSlot: prepared.escrowOutAta,
  tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
  bundleSeq: 0n,
  siblingSeq: 0n,
  subrootSeq: 0n,
  memoSeq: 0n,
  nfPageSeq: 0n,
});
assert.equal(execIx.data[0], TAG_EXEC_VIA_ESCROW);

const cuLimit = recommendedExecViaEscrowCuLimit({ routerCuLimit: 250_000 });
const v1Msg = compileV1Message({
  feePayer: base58Decode(DEMO_FEE_PAYER),
  recentBlockhash: new Uint8Array(32).fill(0x21),
  instructions: [customRefreshPreIx, execIx].map(toV1Instruction),
  config: {
    computeUnitLimit: cuLimit,
    priorityFeeLamports: 2_000n,
  },
});
const v1Wire = serializeV1Transaction(v1Msg, [new Uint8Array(64).fill(0x01)]);
assert.equal(v1Msg.messageBytes[0], SOLANA_TX_V1_PREFIX);
assert.ok(v1Wire.byteLength <= SOLANA_TX_V1_MAX_SIZE, 'must fit in 1 Transaction v1');

// 5. Mocked offline AudrenGatewayClient 202 sent_unconfirmed -> paced idempotent retry helper (0 re-proves!)
//    Real gateways may keep returning HTTP 202 `sent_unconfirmed` while RPC confirmation or background
//    reconciliation settles (Cloudflare cron reconciliation waits >= 30 s before settling). Production
//    callers should pace retries (e.g., 3_000–5_000 ms backoff) and preserve `{ signature, payload }`
//    if still pending after their bounded wait window so they can poll `getSignatureStatuses` or replay
//    later without re-proving.
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function submitWithPacedIdempotentRetry(gatewayClient, submitPayload, opts = {}) {
  const maxRetries = opts.maxRetries ?? 4;
  const retryDelayMs = opts.retryDelayMs ?? 3_000;
  let attempts = 0;
  let response = await gatewayClient.submitRelayedInstruction(submitPayload);
  attempts += 1;
  const originalSignature = response.signature;

  for (let retry = 0; response.status === 'sent_unconfirmed' && retry < maxRetries; retry++) {
    if (retryDelayMs > 0) await sleep(retryDelayMs);
    response = await gatewayClient.submitRelayedInstruction(submitPayload);
    attempts += 1;
    assert.equal(
      response.signature,
      originalSignature,
      'idempotent gateway replay must preserve the original broadcast signature',
    );
  }

  if (response.status === 'sent_unconfirmed') {
    return {
      outcome: 'still_pending',
      status: response.status,
      signature: originalSignature,
      attempts,
      payload: submitPayload,
    };
  }
  return {
    outcome: 'confirmed',
    status: response.status,
    signature: originalSignature,
    attempts,
    payload: submitPayload,
  };
}

const mockSigImmediate = base58Encode(new Uint8Array(64).fill(0x87));
const mockSigDelayed = base58Encode(new Uint8Array(64).fill(0x88));
const mockSigStillPending = base58Encode(new Uint8Array(64).fill(0x89));
assert.equal(isValidSolanaTxId(mockSigDelayed), true);

function createMockGatewayFetch(signature, confirmOnCall) {
  let calls = 0;
  return async () => {
    calls += 1;
    if (confirmOnCall !== null && calls >= confirmOnCall) {
      return new Response(
        JSON.stringify({
          ok: true,
          status: 'confirmed',
          signature,
          slot: 480_600_000,
          cluster: 'mainnet',
          relayerPubkey: DEMO_FEE_PAYER,
          openedPagesCount: 0,
          feeMode: 'sponsored',
          idempotentReplay: calls > 1,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response(
      JSON.stringify({
        ok: true,
        status: 'sent_unconfirmed',
        signature,
        cluster: 'mainnet',
        relayerPubkey: DEMO_FEE_PAYER,
        openedPagesCount: 0,
        feeMode: 'sponsored',
      }),
      { status: 202, headers: { 'content-type': 'application/json' } },
    );
  };
}

const payload = {
  cluster: 'mainnet',
  instructionDataB64: Buffer.from(execIx.data).toString('base64'),
  accounts: execIx.accounts,
  preInstructions: [customRefreshPreIxWire],
  computeUnitLimit: cuLimit,
};

// Exercise all 3 real Gateway delivery outcomes against the exact same proved payload (0 re-proves):
const immediateRes = await submitWithPacedIdempotentRetry(
  new AudrenGatewayClient('https://custom-gateway.example.invalid', {
    fetch: createMockGatewayFetch(mockSigImmediate, 1),
  }),
  payload,
  { maxRetries: 3, retryDelayMs: 5 },
);
assert.equal(immediateRes.outcome, 'confirmed');
assert.equal(immediateRes.attempts, 1);

const delayedRes = await submitWithPacedIdempotentRetry(
  new AudrenGatewayClient('https://custom-gateway.example.invalid', {
    fetch: createMockGatewayFetch(mockSigDelayed, 3),
  }),
  payload,
  { maxRetries: 3, retryDelayMs: 5 },
);
assert.equal(delayedRes.outcome, 'confirmed');
assert.equal(delayedRes.attempts, 3);
assert.equal(delayedRes.signature, mockSigDelayed);

const stillPendingRes = await submitWithPacedIdempotentRetry(
  new AudrenGatewayClient('https://custom-gateway.example.invalid', {
    fetch: createMockGatewayFetch(mockSigStillPending, null),
  }),
  payload,
  { maxRetries: 3, retryDelayMs: 5 },
);
assert.equal(stillPendingRes.outcome, 'still_pending');
assert.equal(stillPendingRes.status, 'sent_unconfirmed');
assert.equal(stillPendingRes.attempts, 4);
assert.equal(stillPendingRes.signature, mockSigStillPending);
assert.strictEqual(stillPendingRes.payload, payload);

console.log('Vendor-neutral Custom ExecViaEscrow (0x15) CPI verified end-to-end (offline WASM):', {
  audrenProgramId: AUDREN_PROGRAM_ID,
  customProgramId: CUSTOM_PROTOCOL_PROGRAM_ID,
  escrowShard: SHARD_ID,
  escrowPda,
  preProveStrictGatewayCompatible: strictCheck.compatible,
  preProveCustomGatewayCompatible: customCheck.compatible,
  bls12ProofBytes: proved.proof192.byteLength,
  proveMs,
  directSelfPayTxV1Bytes: v1Wire.byteLength,
  txV1MaxBytes: SOLANA_TX_V1_MAX_SIZE,
  recommendedCuLimit: cuLimit,
  gatewayOutcomes: {
    immediate: { outcome: immediateRes.outcome, attempts: immediateRes.attempts },
    delayed: { outcome: delayedRes.outcome, attempts: delayedRes.attempts },
    stillPending: { outcome: stillPendingRes.outcome, attempts: stillPendingRes.attempts },
  },
  validTxId: isValidSolanaTxId(delayedRes.signature),
});
