/**
 * Audren v2 Canonical 6-Building-Block Quickstart (TypeScript SDK — `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` WASM).
 *
 * Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Runs completely offline (zero RPC required) against `spec/test-vectors.json` and emits
 * 100% byte-for-byte identical canonical stdout across Rust, TypeScript, Swift, and Kotlin.
 */

import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_DEFAULT_GATEWAY_URL,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  CompactWalletStore,
  JUPITER_CPI_EXCLUDED_DEXES,
  MEMO_ENTRY_WIRE_LEN,
  OPEN_PAGE_KIND_MEMO,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  VK_ID_DEFAULT,
  WSOL_MINT,
  XWING_CT_LEN,
  base58Decode,
  buildArchiveRootInstruction,
  buildDepositInstruction,
  buildOpenPageInstruction,
  buildRegisterKemKeyInstruction,
  buildTransactInstruction,
  computeDepositUserPre,
  computeSoundnessCanaryCtx,
  computeTransactCtxHash,
  decodeBalanceProofHeader,
  decodePaymentIdUtf8,
  deriveAssociatedTokenAddressSync,
  deriveBalanceProofRpcAccounts,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveGatewayHoldingsChallenge,
  deriveGuardianPdaSync,
  deriveKemKeyRegistryPdaSync,
  deriveKeysFromSeed,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveSubaccountKeys,
  deriveTreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  encodeBalanceProofHeader,
  encodePaymentId,
  encryptNoteMemoDerand,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  parseAudrenAddress,
  parseAudrenFullAddress,
  tryDecryptMemoEntry,
  verifySelectiveDisclosureAgainstOnchainBundle,
  verifyThresholdBalanceProofCrypto,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

function findVectorsPath() {
  const candidates = [
    ...(process.env.AUDREN_REPO_DIR
      ? [resolve(process.env.AUDREN_REPO_DIR, 'spec/test-vectors.json')]
      : []),
    resolve(import.meta.dirname, '../../spec/test-vectors.json'),
    resolve(import.meta.dirname, '../../../audren/spec/test-vectors.json'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error('spec/test-vectors.json not found; set AUDREN_REPO_DIR=/path/to/audren');
}

const v = JSON.parse(readFileSync(findVectorsPath(), 'utf8'));
assert.equal(v.schema, 'audren-test-vectors/v2');
const poolId = 0;

// 1. KEYS, DUAL ADDRESSES (aud1 / audpq1) & COMPLIANCE
// TEST VECTOR ONLY: never use deterministic seeds in production; use crypto.getRandomValues.
const aliceSeed = fromHex(v.alice.seed_hex);
const bobSeed = fromHex(v.bob.seed_hex);
const alice = deriveKeysFromSeed(aliceSeed);
const aliceSub1 = deriveSubaccountKeys(aliceSeed, 1);
const bob = deriveKeysFromSeed(bobSeed);
const sess0 = deriveDefiSessionKeypair(aliceSeed, 'kamino', 0n);
const aliceFvk = exportFullViewingKey(alice);
const bobFvk = exportFullViewingKey(bob);

assert.equal(alice.shortAddress, v.alice.short_address);
assert.equal(alice.fullAddress, v.alice.full_address);
const parsedShort = parseAudrenAddress(alice.shortAddress);
const parsedFull = parseAudrenFullAddress(alice.fullAddress);
assert.equal(toHex(parsedShort.spendPk), v.alice.spend_pk_hex);
assert.equal(toHex(parsedFull.xwingPk), v.alice.xwing_pk_hex);
assert.equal(sess0.pubkeyBase58, v.alice_defi_session_0.pubkey_b58);

console.log('[1/6 KEYS]');
console.log(`  Program ID    : ${AUDREN_PROGRAM_ID} (v${PROTOCOL_VERSION})`);
console.log(`  Alice aud1    : ${alice.shortAddress}`);
console.log(
  `  Alice audpq1  : ${alice.fullAddress.slice(0, 24)}... (${alice.fullAddress.length} chars, X-Wing 1,216 B)`,
);
console.log(`  Subaccount #1 : ${aliceSub1.shortAddress}`);
console.log(`  DeFi Session 0: ${sess0.pubkeyBase58}`);
console.log(`  FVK nk        : ${toHex(aliceFvk.nk)}`);

// 2. CANONICAL audren_pq1_* PDAs
const poolPda = derivePoolPdaSync(poolId).address;
const rootsPda = deriveRootsPdaSync(poolId).address;
const treePda = deriveTreePdaSync(poolId).address;
const rentVaultPda = deriveRentVaultPdaSync(poolId).address;
const vaultAuthPda = deriveVaultAuthPdaSync(poolId).address;
const escrow5Pda = deriveEscrowPdaSync(poolId, 5).address;
const guardianPda = deriveGuardianPdaSync(poolId).address;
const wsolGuardPda = deriveVaultGuardPdaSync(poolId, WSOL_MINT).address;
const bobKemHash = fromHex(v.pdas.kem_key_hash_hex);
const kemRegPda = deriveKemKeyRegistryPdaSync(bobKemHash).address;
const cpAGlobal = fromHex(v.pdas.checkpoint_a_global_hex);
const cpSha256 = fromHex(v.pdas.checkpoint_sha256_root_hex);
const checkpointPda = deriveRootCheckpointPdaSync(
  poolId,
  VK_ID_DEFAULT,
  cpAGlobal,
  cpSha256,
).address;

assert.equal(poolPda, v.pdas.pool.address);
assert.equal(rootsPda, v.pdas.roots.address);
assert.equal(treePda, v.pdas.tree.address);
assert.equal(rentVaultPda, v.pdas.rent_vault.address);
assert.equal(vaultAuthPda, v.pdas.vault_auth.address);
assert.equal(escrow5Pda, v.pdas.escrow.address);
assert.equal(guardianPda, v.pdas.guardian.address);
assert.equal(wsolGuardPda, v.pdas.vault_guard_wsol.address);
assert.equal(kemRegPda, v.pdas.kem_key_registry.address);
assert.equal(checkpointPda, v.pdas.root_checkpoint.address);

console.log('[2/6 PDAs & LAYOUTS]');
console.log(`  Pool #0 PDA   : ${poolPda}`);
console.log(`  Roots PDA     : ${rootsPda}`);
console.log(`  Tree PDA      : ${treePda}`);
console.log(`  RentVault PDA : ${rentVaultPda}`);
console.log(`  Vault Auth    : ${vaultAuthPda}`);
console.log(`  Escrow #5 PDA : ${escrow5Pda}`);
console.log(`  Guardian PDA  : ${guardianPda}`);
console.log(`  WSOL Guard PDA: ${wsolGuardPda}`);
console.log(`  KEM Registry  : ${kemRegPda}`);
console.log(`  RootCheckpoint: ${checkpointPda}`);

// 3. HYBRID PQ X-WING MEMOS, SELF MEMOS & ZERO-INDEXER COMPACT STORE
const eseed = fromHex(v.xwing_memos.kem_eseed_hex);
const wsolBytes = base58Decode(WSOL_MINT);
const paymentId = encodePaymentId('INV-2026-V2');
const xwMemo = encryptNoteMemoDerand(bob.fullAddress, 2_500_000n, wsolBytes, eseed, paymentId);
assert.equal(toHex(xwMemo.memoEntry), v.xwing_memos.xwing_memo_entry_hex);
assert.equal(toHex(xwMemo.kemCt), v.xwing_memos.kem_ct_hex);
const decXw = tryDecryptMemoEntry(bobFvk, xwMemo.memoEntry, xwMemo.kemCt, false, false);
assert.ok(decXw);
assert.equal(decXw.amount, 2_500_000n);
assert.equal(decodePaymentIdUtf8(decXw.paymentId), 'INV-2026-V2');

const selfMemoEntry = fromHex(v.xwing_memos.self_memo_entry_hex);
const decSelf = tryDecryptMemoEntry(aliceFvk, selfMemoEntry, null, false, false);
assert.ok(decSelf);
assert.equal(decSelf.amount, 750_000n);

const nfSample = fromHex(v.pdas.nullifier_hex);
const nfPda = deriveNullifierPdaSync(poolId, nfSample).address;
const unwrapPda = deriveUnwrapPdaSync(poolId, nfSample).address;
const store = new CompactWalletStore(poolId, 0n);
assert.equal(store.poolId, 0);

console.log('[3/6 X-WING MEMOS & COMPACT STORE]');
console.log(
  `  X-Wing Memo   : ${toHex(xwMemo.memoEntry).slice(0, 16)}... (${MEMO_ENTRY_WIRE_LEN} B + ${XWING_CT_LEN} B KEM) -> decrypted ${decXw.amount} lamports (INV-2026-V2)`,
);
console.log(
  `  Self Memo     : ${toHex(selfMemoEntry).slice(0, 16)}... (${MEMO_ENTRY_WIRE_LEN} B, 0 KEM) -> decrypted ${decSelf.amount} lamports`,
);
console.log(`  Nullifier PDA : ${nfPda}`);
console.log(`  Unwrap PDA    : ${unwrapPda}`);
console.log(`  CompactStore  : initialized (pool_id=${store.poolId}, indexer=none)`);

// 4. BLS12-381 GROTH16 WASM PROVER & V2 INSTRUCTIONS (0x10..=0x19)
const memos2 = new Uint8Array(MEMO_ENTRY_WIRE_LEN * 2);
memos2.set(xwMemo.memoEntry, 0);
memos2.set(selfMemoEntry, MEMO_ENTRY_WIRE_LEN);
const ctxPriv = computeTransactCtxHash({
  poolId,
  vkId: VK_ID_DEFAULT,
  outputMask: 0b011,
  kemMask: 0b001,
  assetMode: ASSET_MODE_PRIVATE,
  unwrapWsol: false,
  memosBytes: memos2,
});
assert.equal(toHex(frToBeBytes(ctxPriv)), v.context_and_instructions.transact_private_ctx_hex);

const wsolAsset = fromHex(v.poseidon2.asset_id_wsol_hex);
const ctxPub = computeTransactCtxHash({
  poolId,
  vkId: VK_ID_DEFAULT,
  outputMask: 0,
  kemMask: 0,
  assetMode: ASSET_MODE_PUBLIC,
  unwrapWsol: true,
  recipientKey: new Uint8Array(32).fill(0x77),
  relayerFeeKey: new Uint8Array(32).fill(0x88),
  publicAssetId: wsolAsset,
  publicAmountOut: 900_000n,
  relayerFeeAmount: 10_000n,
  memosBytes: new Uint8Array(0),
});
assert.equal(toHex(frToBeBytes(ctxPub)), v.context_and_instructions.transact_public_ctx_hex);

const canaryCtx = computeSoundnessCanaryCtx(poolId, VK_ID_DEFAULT);
assert.equal(toHex(canaryCtx), v.context_and_instructions.canary_ctx_hex);

// Real 192-byte BLS12-381 Groth16 proof in WASM verified byte-for-byte against spec/test-vectors.json
const prover = await AudrenWasmProver.init();
let proved;
try {
  proved = prover.proveRaw(
    fromHex(v.groth16_abi.witness_hex),
    fromHex(v.groth16_abi.prove_seed_hex),
  );
} finally {
  prover.dispose();
}
assert.equal(toHex(proved.proof192), v.groth16_abi.proof_192_hex);
assert.equal(toHex(proved.nf0), v.groth16_abi.nf0_hex);

const openIx = buildOpenPageInstruction({
  payer: sess0.pubkeyBase58,
  pageKind: OPEN_PAGE_KIND_MEMO,
  poolId,
  pageSeq: 1n,
  maxPayerDeficit: 50_000n,
});
assert.equal(toHex(openIx.data), v.context_and_instructions.open_page_memo_data_hex);

const vaultWsolAta = deriveAssociatedTokenAddressSync(
  vaultAuthPda,
  WSOL_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
).address;
const depositUserPre = frToBeBytes(
  computeDepositUserPre(
    frFromBeBytesStrict(xwMemo.stealthOwner),
    frFromBeBytesStrict(xwMemo.blinding),
  ),
);
const depIx = buildDepositInstruction({
  depositor: sess0.pubkeyBase58,
  poolId,
  mint: WSOL_MINT,
  sourceAccount: sess0.pubkeyBase58,
  vaultAta: vaultWsolAta,
  tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  amount: 2_500_000n,
  userPre: depositUserPre,
  memo106: xwMemo.memoEntry,
  kemCt: xwMemo.kemCt,
  nativeSol: true,
  feeFromAmount: false,
  dynamicMemo: false,
  bundleSeq: 0n,
  subrootSeq: 0n,
  memoSeq: 0n,
  kemSeq: 0n,
});

const regKemIx = buildRegisterKemKeyInstruction({
  payer: sess0.pubkeyBase58,
  xwingPk: bob.xwingPk,
});

// Verify the proved witness ctx_hash matches the EXACT Transact withdrawal instruction built below.
const txWithdrawCtx = computeTransactCtxHash({
  poolId,
  vkId: VK_ID_DEFAULT,
  outputMask: 0,
  kemMask: 0,
  assetMode: ASSET_MODE_PUBLIC,
  unwrapWsol: true,
  recipientKey: base58Decode(sess0.pubkeyBase58),
  relayerFeeKey: new Uint8Array(32),
  publicAssetId: wsolAsset,
  publicAmountOut: 10_000_000n,
  relayerFeeAmount: 0n,
  memosBytes: new Uint8Array(0),
});
assert.equal(
  toHex(frToBeBytes(txWithdrawCtx)),
  toHex(fromHex(v.groth16_abi.witness_hex).subarray(1744, 1776)),
  'Transact proof witness ctx_hash must match exact withdrawal instruction terms',
);

const txIx = buildTransactInstruction({
  payer: sess0.pubkeyBase58,
  poolId,
  vkId: VK_ID_DEFAULT,
  outputMask: 0,
  kemMask: 0,
  rootRingKind: ROOT_RING_EPOCH,
  rootRingIdx: 0,
  proof192: proved.proof192,
  nf0: proved.nf0,
  nf1: proved.nf1,
  cm0: proved.cm0,
  cm1: proved.cm1,
  cm2: proved.cm2,
  bInner: proved.bInner,
  publicAmountOut: 10_000_000n,
  relayerFeeAmount: 0n,
  memos: [],
  kemCts: [],
  bundleSeq: 0n,
  siblingSeq: 0n,
  subrootSeq: 0n,
  memoSeq: 0n,
  nfPageSeq: 0n,
  kemSeq: null,
  publicOutflow: {
    mint: WSOL_MINT,
    vaultAta: vaultWsolAta,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    recipient: sess0.pubkeyBase58,
    relayerFeeRecipient: null,
    unwrapWsol: true,
  },
});

const archiveIx = buildArchiveRootInstruction({
  payer: sess0.pubkeyBase58,
  poolId,
  vkId: VK_ID_DEFAULT,
  ringKind: ROOT_RING_EPOCH,
  ringIdx: 0,
  expectedAGlobal: cpAGlobal,
  expectedSha256Root: cpSha256,
});
assert.equal(toHex(archiveIx.data), v.context_and_instructions.archive_root_data_hex);

const hexTag = (b) => b.toString(16).padStart(2, '0');
console.log('[4/6 BLS12-381 GROTH16 & INSTRUCTIONS]');
console.log(`  OpenPage      : ${openIx.data.length} B (tag=0x${hexTag(openIx.data[0])}, memo page)`);
console.log(
  `  Deposit       : ${depIx.data.length} B (tag=0x${hexTag(depIx.data[0])}, native_sol=true, xwing_kem=true)`,
);
console.log(
  `  RegisterKemKey: ${regKemIx.data.length} B (tag=0x${hexTag(regKemIx.data[0])}, xwing_pk=1216 B)`,
);
console.log(
  `  Transact      : ${txIx.data.length} B (tag=0x${hexTag(txIx.data[0])}, ring=${ROOT_RING_EPOCH}:0, proof=${proved.proof192.length} B BLS12-381 Groth16, 1 Tx v1)`,
);
console.log(
  `  ArchiveRoot   : ${archiveIx.data.length} B (tag=0x${hexTag(archiveIx.data[0])}, dual-root checkpoint)`,
);
console.log(`  ctx_hash priv : ${toHex(frToBeBytes(ctxPriv))}`);
console.log(`  ctx_hash pub  : ${toHex(frToBeBytes(ctxPub))}`);
console.log(`  ctx_hash cnry : ${toHex(canaryCtx)}`);

// 5. DISCLOSURE & COMPLIANCE (MODES 1, 2, 3)
const m1Raw = JSON.parse(v.modes_1_and_3.mode1_receipt_json);
const sd = {
  recipientSpendPk: Uint8Array.from(m1Raw.recipient_spend_pk),
  mint: Uint8Array.from(m1Raw.mint),
  amount: BigInt(m1Raw.amount),
  tweak: Uint8Array.from(m1Raw.tweak),
  effectiveBlinding: Uint8Array.from(m1Raw.effective_blinding),
  stealthOwner: Uint8Array.from(m1Raw.stealth_owner),
  commitment: Uint8Array.from(m1Raw.commitment),
  bundleIndex: BigInt(m1Raw.bundle_index),
  slotInBundle: m1Raw.slot_in_bundle,
};
const leaf0 = fromHex(v.forest.inserted_leaves_hex[0]);
assert.equal(verifySelectiveDisclosureAgainstOnchainBundle(sd, leaf0, null), true);
assert.equal(
  verifySelectiveDisclosureAgainstOnchainBundle({ ...sd, amount: sd.amount + 1n }, leaf0, null),
  false,
);

const bpHeader = v.modes_1_and_3.mode3_header;
const bpProof = decodeBalanceProofHeader(bpHeader);
assert.equal(encodeBalanceProofHeader(bpProof), bpHeader);
const bpDomain = v.modes_1_and_3.mode3_verifier_domain;
const bpChallenge = deriveGatewayHoldingsChallenge(bpDomain, WSOL_MINT, 0n);
assert.equal(toHex(bpChallenge), v.modes_1_and_3.mode3_challenge_hex);
const bpSummary = verifyThresholdBalanceProofCrypto(bpProof, {
  programId: AUDREN_PROGRAM_ID,
  poolId: 0,
  expectedVkId: VK_ID_DEFAULT,
  mint: WSOL_MINT,
  minThreshold: 10_000_000n,
  verifierDomain: bpDomain,
  challenge: bpChallenge,
  nowUnix: 1_800_000_000,
  checkExpiry: true,
  requireExpiry: true,
});
const bpRpc = deriveBalanceProofRpcAccounts(bpSummary);
assert.equal(bpRpc.rootsPda, rootsPda);
assert.equal(bpRpc.nullifierPdas.length, 1);

console.log('[5/6 DISCLOSURE & COMPLIANCE]');
console.log('  Mode 1 proof  : verified against canonical test-vector bundle leaf (tampered rejected)');
console.log('  Mode 2 FVK    : read-only (spend_pk + nk + xwing_seed, zero spend authority)');
console.log(
  `  Mode 3 proof  : offline BLS12-381 ZK >= ${bpSummary.provenThreshold} lamports verified (header ${bpHeader.length} B, ${bpRpc.nullifierPdas.length} nullifier)`,
);

// 6. GATEWAY & ESCROW CPI
const escrowUsdcAta = deriveAssociatedTokenAddressSync(
  escrow5Pda,
  USDC_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
).address;
const escrowWsolAta = deriveAssociatedTokenAddressSync(
  escrow5Pda,
  WSOL_MINT,
  CLASSIC_TOKEN_PROGRAM_ID,
).address;

console.log('[6/6 GATEWAY & ESCROW CPI]');
console.log(`  Default gateway : ${AUDREN_DEFAULT_GATEWAY_URL}`);
console.log(`  Escrow #5 ATAs: usdc=${escrowUsdcAta}, wsol=${escrowWsolAta}`);
console.log(`  Excluded DEXes: ${JUPITER_CPI_EXCLUDED_DEXES.join(',')}`);
