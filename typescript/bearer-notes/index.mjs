/**
 * Audren v1 Example — Portable Post-Quantum Bearer Notes (`audren-bearer/v1`, `audb1...`)
 * using published `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (WASM).
 *
 * Demonstrates the complete zero-on-chain-change private bearer claim link lifecycle offline:
 *   1. Deterministic 32 B bearer secret derivation (`deriveBearerSeed`) & PQ symmetric memo
 *      preparation (`prepareBearerNote` — `nk`-keyed ChaCha20-Poly1305, zero X25519 HNDL).
 *   2. Canonical `audb1...` BIP-350 Bech32m encoding (`71..=85` chars) and strict `#fragment`-only
 *      claim URI generation (`buildBearerClaimUri`) with fail-closed `?query` / `/path` rejection
 *      enforced by `decodeBearerNote` / `isValidBearerNote`.
 *   3. Owner-aware decoy-padded inspection (`inspectBearerNote`: page-0 fixed lane padding plus
 *      historical HRW page decoy planning on later pages) proving:
 *      - `'unclaimed'` when `NullifierPDA` is absent OR holds 1-lamport SystemProgram dust
 *      - `'spent'` when a `0 B` `AUDREN_PROGRAM_ID`-owned `NullifierPDA` exists
 *      - Fail-closed rejection when `createSolanaRpcBatchFetcher` is passed by mistake.
 *   4. Claimability pre-flight (`checkBearerClaimability`), deterministic sender recovery
 *      (`scanPagesForBearerSecret`), and a real 192 B BN254 Groth16 WASM economy claim proof
 *      (`buildBearerClaimWitness`, `omitNf1 = true`, claiming into a shielded `aud1...` vault
 *      to preserve forward privacy).
 *
 * NOTE: Uses fixed deterministic demo seeds for reproducible offline output.
 * Always use `crypto.getRandomValues(new Uint8Array(32))` in production!
 *
 * Run (from `examples/`):
 *   pnpm --dir typescript bearer-notes
 */

import assert from 'node:assert/strict';
import {
  ASSET_MODE_PRIVATE,
  AUDREN_PROGRAM_ID,
  AudrenBearerError,
  DYN_MEMO_HEAD_LEN,
  LANE_DEPTH_4ARY,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_BUMP,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_COUNT,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_LANE_ID,
  MM_OFF_MAGIC,
  MM_OFF_PAGE_SEQ,
  MM_OFF_POOL_ID,
  MM_OFF_VIEW_TAGS,
  NUM_LANES,
  SB_OFF_BUMP,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_MAGIC,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SUBTREE_LEAVES,
  SUBTREE_LEVELS_4ARY,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  SYSTEM_PROGRAM_ID,
  VK_ID_DEFAULT,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  buildBearerClaimUri,
  buildBearerClaimWitness,
  buildHistoricalWitness4Ary,
  checkBearerClaimability,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  computeTransactCtxHash,
  createSolanaRpcBatchFetcher,
  decodeBearerNote,
  deriveAssetId,
  deriveBearerSeed,
  deriveKeysFromSeed,
  deriveMemoPdaSync,
  deriveStealthOwner,
  deriveSubtreePdaSync,
  encodeBearerNote,
  encryptSelfNoteMemo,
  inspectBearerNote,
  isValidBearerNote,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  poseidon4,
  prepareBearerNote,
  scanPagesForBearerSecret,
  toPubkeyBytes,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function buildSyntheticPages({ poolId, laneId, leafIndex, commitmentBytes, memo106 }) {
  const subSeq = leafIndex / BigInt(SUBTREE_LEAVES);
  const subSlot = Number(leafIndex % BigInt(SUBTREE_LEAVES));
  const memoSeq = leafIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const memoSlot = Number(leafIndex % BigInt(MEMO_NOTES_PER_PAGE));
  const subBump = deriveSubtreePdaSync(poolId, laneId, subSeq).bump;
  const memoBump = deriveMemoPdaSync(poolId, laneId, memoSeq).bump;

  const subPage = new Uint8Array(SUBTREE_PAGE_LEN);
  subPage.set(new TextEncoder().encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  subPage[SB_OFF_BUMP] = subBump;
  subPage[SB_OFF_LANE_ID] = laneId;
  new DataView(subPage.buffer).setUint16(SB_OFF_COUNT, subSlot + 1, true);
  new DataView(subPage.buffer).setUint32(SB_OFF_POOL_ID, poolId, true);
  new DataView(subPage.buffer).setBigUint64(SB_OFF_PAGE_SEQ, subSeq, true);
  subPage.set(commitmentBytes, SB_OFF_LEAVES + subSlot * 32);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(new TextEncoder().encode(MEMO_MAGIC), MM_OFF_MAGIC);
  memoPage[MM_OFF_BUMP] = memoBump;
  memoPage[MM_OFF_LANE_ID] = laneId;
  new DataView(memoPage.buffer).setUint16(MM_OFF_COUNT, memoSlot + 1, true);
  new DataView(memoPage.buffer).setUint32(MM_OFF_POOL_ID, poolId, true);
  new DataView(memoPage.buffer).setBigUint64(MM_OFF_PAGE_SEQ, memoSeq, true);
  memoPage.set(memo106.subarray(0, 2), MM_OFF_VIEW_TAGS + memoSlot * 2);
  memoPage.set(memo106.subarray(2, DYN_MEMO_HEAD_LEN), MM_OFF_EPHEMERAL_PKS + memoSlot * 32);
  memoPage.set(
    memo106.subarray(DYN_MEMO_HEAD_LEN, MEMO_ENTRY_WIRE_LEN),
    MM_OFF_CIPHERTEXTS + memoSlot * MEMO_CT_LEN,
  );

  return { subPage, memoPage };
}

// 1. Sender derives deterministic 32 B bearer secret (for recovery) & prepares PQ symmetric note
const senderMasterSeed = new Uint8Array(32).fill(0x51); // Demo seed; use CSPRNG in production
const bearerSecret = deriveBearerSeed(senderMasterSeed, 0);
const poolId = 0;
const laneId = 1;
const leafIndex = 3n;
const amount = 50_000_000n; // 0.05 SOL
const mintBytes = toPubkeyBytes(WSOL_MINT);
const assetId = deriveAssetId(mintBytes);

const prepared = prepareBearerNote({
  secret: bearerSecret,
  rand32: new Uint8Array(32).fill(0x71), // Demo randomness; omit in production for CSPRNG
  amount,
  mint: WSOL_MINT,
  paymentId: 'GIFT-01',
});

// 2. Encode audb1... & wrap strictly in #fragment-only claim URIs
const token = encodeBearerNote({
  network: 'mainnet',
  poolId,
  laneId,
  leafIndex,
  secret: bearerSecret,
});
const nativeUri = buildBearerClaimUri(token);
const webClaimUri = buildBearerClaimUri(token, 'https://wallet.example/claim');
assert.equal(isValidBearerNote(token), true);
assert.equal(isValidBearerNote(nativeUri), true);
assert.equal(isValidBearerNote(webClaimUri), true);
assert.equal(isValidBearerNote(`https://wallet.example/claim?token=${token}`), false);
assert.equal(isValidBearerNote(`https://wallet.example/claim/${token}`), false);

const decoded = decodeBearerNote(webClaimUri);
assert.equal(decoded.poolId, poolId);
assert.equal(decoded.laneId, laneId);
assert.equal(decoded.leafIndex, leafIndex);

// 3. Build synthetic on-chain SubtreePage & MemoPage and verify owner-aware HRW decoy inspection
const { subPage, memoPage } = buildSyntheticPages({
  poolId,
  laneId,
  leafIndex,
  commitmentBytes: prepared.commitmentBytes,
  memo106: prepared.memo106,
});
const targetSubPda = deriveSubtreePdaSync(poolId, laneId, leafIndex / BigInt(SUBTREE_LEAVES)).address;
const targetMemoPda = deriveMemoPdaSync(poolId, laneId, leafIndex / BigInt(MEMO_NOTES_PER_PAGE)).address;

const pagePlan = planBearerInspectPages(decoded, { privacyMode: 'strict', activeLanesHint: 4 });
assert.equal(pagePlan.addresses[pagePlan.targetSubtreeIndex], targetSubPda);
assert.equal(pagePlan.addresses[pagePlan.targetMemoIndex], targetMemoPda);

// Also exercise historical HRW decoy selection on a later page (leafIndex = 300 -> subSeq=1, memoSeq=3)
const laterDecoded = decodeBearerNote(
  encodeBearerNote({ network: 'mainnet', poolId, laneId, leafIndex: 300n, secret: bearerSecret }),
);
const laterPagePlan = planBearerInspectPages(laterDecoded, { privacyMode: 'strict', activeLanesHint: 4 });
assert.ok(laterPagePlan.addresses.length > pagePlan.addresses.length);

// Demonstrate fail-closed rejection of unowned createSolanaRpcBatchFetcher
await assert.rejects(
  () =>
    inspectBearerNote(webClaimUri, {
      fetchMultipleAccounts: createSolanaRpcBatchFetcher('https://rpc.invalid'),
    }),
  (err) => err instanceof AudrenBearerError && err.code === 'RPC_ERROR',
);

const makeOwnerAwareFetcher = (nfOwnerEntry) => async (addresses) =>
  addresses.map((addr) => {
    if (addr === targetSubPda) return { owner: AUDREN_PROGRAM_ID, data: subPage };
    if (addr === targetMemoPda) return { owner: AUDREN_PROGRAM_ID, data: memoPage };
    return nfOwnerEntry(addr);
  });

// 3a. Unclaimed (NullifierPDA missing)
const inspectedUnclaimed = await inspectBearerNote(webClaimUri, {
  fetchMultipleAccountsWithOwner: makeOwnerAwareFetcher(() => null),
});
assert.equal(inspectedUnclaimed.status, 'unclaimed');
assert.equal(inspectedUnclaimed.amount, amount);
assert.equal(inspectedUnclaimed.paymentIdDisplay, 'GIFT-01');

// 3b. Dust-griefing resistance: 1-lamport SystemProgram account at NullifierPDA stays 'unclaimed'
const inspectedDustResistant = await inspectBearerNote(webClaimUri, {
  fetchMultipleAccountsWithOwner: makeOwnerAwareFetcher((addr) =>
    addr === inspectedUnclaimed.nullifierPda
      ? { owner: SYSTEM_PROGRAM_ID, data: new Uint8Array(0) }
      : null,
  ),
});
assert.equal(inspectedDustResistant.status, 'unclaimed');

// 3c. Spent: 0-byte AUDREN_PROGRAM_ID-owned NullifierPDA marks the bearer note 'spent'
const inspectedSpent = await inspectBearerNote(webClaimUri, {
  fetchMultipleAccountsWithOwner: makeOwnerAwareFetcher((addr) =>
    addr === inspectedUnclaimed.nullifierPda
      ? { owner: AUDREN_PROGRAM_ID, data: new Uint8Array(0) }
      : null,
  ),
});
assert.equal(inspectedSpent.status, 'spent');

const nfPlan = planBearerInspectNullifiers(decoded, inspectedUnclaimed.nullifier, {
  privacyMode: 'strict',
});
assert.equal(nfPlan.addresses.length, 16); // 1 real + 15 deterministic decoys

// 4. Claimability pre-flight checks (sponsored 0-fee path proved below, plus self-paying/dust/cross-mint edge cases)
const sponsoredClaim = checkBearerClaimability({
  inspected: inspectedUnclaimed,
  relayerFee: 0n,
});
assert.equal(sponsoredClaim.claimable, true);
assert.equal(sponsoredClaim.netAmount, amount);

const selfPayingCheck = checkBearerClaimability({
  inspected: inspectedUnclaimed,
  relayerFee: 1_500_000n,
});
assert.equal(selfPayingCheck.claimable, true);
assert.equal(selfPayingCheck.netAmount, 48_500_000n);

const dustClaim = checkBearerClaimability({
  inspected: inspectedUnclaimed,
  relayerFee: 50_000_000n,
});
assert.equal(dustClaim.claimable, false);
assert.equal(dustClaim.shortfall, 1n);

const crossMintClaim = checkBearerClaimability({
  inspected: inspectedUnclaimed,
  relayerFee: 100_000n,
  feeMint: USDC_MINT,
});
assert.equal(crossMintClaim.claimable, false);
assert.equal(crossMintClaim.feeMintMatches, false);

const recovered = scanPagesForBearerSecret({
  secret: bearerSecret,
  poolId,
  laneId,
  subtreePageData: subPage,
  memoPageData: memoPage,
});
assert.ok(recovered !== null);
assert.equal(recovered.laneId, laneId);
assert.equal(recovered.leafIndex, leafIndex);
assert.equal(recovered.amount, amount);

// 5. Prove a real 192 B BN254 Groth16 sponsored economy claim (omitNf1 = true, relayerFee = 0n) into Bob's shielded vault
const leaves = [0n, 0n, 0n, prepared.commitment];
let laneRoot = computeSubtree256Root(leaves, SUBTREE_LEVELS_4ARY);
for (let h = SUBTREE_LEVELS_4ARY; h < LANE_DEPTH_4ARY; h++) {
  const z = ZERO_HASHES_4ARY[h];
  laneRoot = poseidon4(laneRoot, z, z, z);
}
const laneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[LANE_DEPTH_4ARY]);
laneRoots[laneId] = laneRoot;
const superRoot = computeSuperRoot4Ary(laneRoots);
const merklePath = buildHistoricalWitness4Ary({
  laneId,
  targetLeafIdx: leafIndex,
  laneRoots,
  laneLeafCount: 4n,
  finalizedSubtreeRoots: [],
  targetPageLeaves: leaves,
  frontierPageLeaves: leaves,
});

const recipientKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x99));
// Claiming into your own vault uses PQ symmetric nk-keyed ChaCha20-Poly1305 (no recipient X25519 key agreement)
const claimMemo = encryptSelfNoteMemo(
  recipientKeys.nkBytes,
  new Uint8Array(32).fill(0xaa),
  sponsoredClaim.netAmount,
  mintBytes,
);
const recipientStealth = deriveStealthOwner(recipientKeys.spendPk, claimMemo.tweak);
const ctxHash = computeTransactCtxHash({
  programId: AUDREN_PROGRAM_ID,
  poolId,
  vkId: VK_ID_DEFAULT,
  outLaneId: 0,
  outputMask: 0b001,
  assetMode: ASSET_MODE_PRIVATE,
  unwrapWsol: false,
  publicAssetId: new Uint8Array(32),
  publicAmountOut: 0n,
  relayerFeeAmount: 0n,
  memosBytes: claimMemo.memo,
});

const builtClaim = buildBearerClaimWitness({
  secret: decoded.secret,
  inspected: inspectedUnclaimed,
  merklePath,
  superRoot,
  ctxHash,
  out0: {
    stealthOwner: recipientStealth,
    assetId,
    amount: sponsoredClaim.netAmount,
    blinding: claimMemo.blinding,
  },
});
assert.equal(builtClaim.witness.omitNf1, true);

const prover = await AudrenWasmProver.init();
let proof;
try {
  proof = prover.proveJoinsplit(builtClaim.witness, new Uint8Array(32).fill(0x12));
} finally {
  prover.dispose();
}
assert.equal(proof.proof192.byteLength, 192);
assert.equal(toHex(proof.nf0), toHex(inspectedUnclaimed.nullifier));
assert.equal(toHex(proof.nf1), '00'.repeat(32));

console.log('Audren Portable PQ Bearer Notes (audren-bearer/v1) offline inspection, recovery & Groth16 proof verified:', {
  tokenLengthChars: token.length,
  nativeUriPrefix: nativeUri.slice(0, 20) + '...',
  webClaimUriPrefix: webClaimUri.slice(0, 36) + '...',
  inspectPageBatchSize: pagePlan.addresses.length,
  historicalHrwPageBatchSize: laterPagePlan.addresses.length,
  inspectNullifierBatchSize: nfPlan.addresses.length,
  dustGriefingStatus: inspectedDustResistant.status,
  programOwned0ByteStatus: inspectedSpent.status,
  recoveredLocator: { laneId: recovered.laneId, leafIndex: recovered.leafIndex.toString() },
  paymentId: inspectedUnclaimed.paymentIdDisplay,
  omitNf1: builtClaim.witness.omitNf1,
  proofBytes: proof.proof192.byteLength,
  nf0Prefix: toHex(proof.nf0).slice(0, 16) + '...',
  nf1Zeroed: toHex(proof.nf1) === '00'.repeat(32),
});
