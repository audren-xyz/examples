/**
 * Audren v2 Example — Portable Bearer Notes with PQ-Symmetric Memos (`audren-bearer/v2`, `audb1...`)
 * using `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (WASM BLS12-381).
 *
 * Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Demonstrates the complete zero-on-chain-change private bearer claim link lifecycle offline:
 *   1. Deterministic 32 B bearer secret derivation (`deriveBearerSeed`) & PQ symmetric memo
 *      preparation (`prepareBearerNote` — `nk`-keyed ChaCha20-Poly1305, zero KEM overhead).
 *   2. Canonical `audb1...` BIP-350 Bech32m encoding (`audren-bearer/v2`) and strict
 *      `#fragment`-only claim URI generation (`buildBearerClaimUri`) with fail-closed
 *      `?query` / `/path` rejection enforced by `decodeBearerNote`.
 *   3. Decoy-padded inspection planning (`planBearerInspectPages`, `planBearerInspectNullifiers`)
 *      and account-level verification (`verifyBearerNoteFromAccounts`) proving:
 *      - `'unclaimed'` when `NullifierPDA` is not owned by `AUDREN_PROGRAM_ID` (defeating
 *        1-lamport SystemProgram dust griefing)
 *      - `'spent'` when a `0 B` `AUDREN_PROGRAM_ID`-owned `NullifierPDA` exists
 *   4. Real `192 B` BLS12-381 Groth16 WASM economy claim proof (`omitNf1 = true`, claiming into
 *      Bob's shielded `audpq1...` vault via PQ symmetric self-memo to preserve forward privacy).
 *
 * NOTE: Uses fixed deterministic demo seeds for reproducible offline output.
 * Always use `crypto.getRandomValues(new Uint8Array(32))` in production!
 */

import assert from 'node:assert/strict';
import {
  ASSET_MODE_PRIVATE,
  AUDREN_PROGRAM_ID,
  BN_OFF_BUNDLES,
  BUNDLES_PER_PAGE,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  DYN_MEMO_HEAD_LEN,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  PG_OFF_BUMP,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  RedundantForest,
  VK_ID_DEFAULT,
  WSOL_MINT,
  buildBearerClaimUri,
  computeDepositBundle,
  computeDepositUserPre,
  computeTransactCtxHash,
  decodeBearerNote,
  deriveAssetId,
  deriveBearerKeys,
  deriveBearerSeed,
  deriveBundlePdaSync,
  deriveKeysFromSeed,
  deriveMemoPdaSync,
  deriveStealthOwner,
  encodeBearerNote,
  encodeMemoMeta,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  prepareBearerNote,
  toPubkeyBytes,
  verifyBearerNoteFromAccounts,
} from '@audren-xyz/sdk';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from '@audren-xyz/sdk/prover';

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function buildSyntheticPages({ poolId, bundleIndex, memoIndex, bundleLeafBe, memo106 }) {
  const bSeq = bundleIndex / BigInt(BUNDLES_PER_PAGE);
  const bSlot = Number(bundleIndex % BigInt(BUNDLES_PER_PAGE));
  const mSeq = memoIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const mSlot = Number(memoIndex % BigInt(MEMO_NOTES_PER_PAGE));
  const bBump = deriveBundlePdaSync(poolId, bSeq).bump;
  const mBump = deriveMemoPdaSync(poolId, mSeq).bump;

  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(new TextEncoder().encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bundlePage[PG_OFF_BUMP] = bBump;
  const bv = new DataView(bundlePage.buffer);
  bv.setUint16(PG_OFF_COUNT, bSlot + 1, true);
  bv.setUint32(PG_OFF_POOL_ID, poolId, true);
  bv.setBigUint64(PG_OFF_PAGE_SEQ, bSeq, true);
  bundlePage.set(bundleLeafBe, BN_OFF_BUNDLES + bSlot * 32);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(new TextEncoder().encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  memoPage[PG_OFF_BUMP] = mBump;
  const mv = new DataView(memoPage.buffer);
  mv.setUint16(PG_OFF_COUNT, mSlot + 1, true);
  mv.setUint32(PG_OFF_POOL_ID, poolId, true);
  mv.setBigUint64(PG_OFF_PAGE_SEQ, mSeq, true);
  memoPage.set(memo106.subarray(0, 2), MM_OFF_VIEW_TAGS + mSlot * 2);
  memoPage.set(memo106.subarray(2, DYN_MEMO_HEAD_LEN), MM_OFF_EPHEMERAL_PKS + mSlot * 32);
  memoPage.set(
    memo106.subarray(DYN_MEMO_HEAD_LEN, MEMO_ENTRY_WIRE_LEN),
    MM_OFF_CIPHERTEXTS + mSlot * MEMO_CT_LEN,
  );
  const metaBytes = encodeMemoMeta({
    bundleIndex: Number(bundleIndex),
    siblingIndex: MEMO_INDEX_NONE,
    kemIndex: MEMO_INDEX_NONE,
    bundleKind: BUNDLE_KIND_DEPOSIT,
    slotInBundle: 0,
    flags: 0,
    reserved: 0,
  });
  memoPage.set(metaBytes, MM_OFF_METAS + mSlot * 16);

  return { bundlePage, memoPage };
}

// 1. Sender derives deterministic 32 B bearer secret (for recovery) & prepares PQ symmetric note
const senderMasterSeed = new Uint8Array(32).fill(0x51); // Demo seed; use CSPRNG in production
const bearerSecret = deriveBearerSeed(senderMasterSeed, 0);
const bearerKeys = deriveBearerKeys(bearerSecret);
const poolId = 0;
const bundleIndex = 3n;
const memoIndex = 3n;
const amount = 50_000_000n; // 0.05 SOL
const mintBytes = toPubkeyBytes(WSOL_MINT);
const assetId = deriveAssetId(mintBytes);

const prepared = prepareBearerNote({
  secret: bearerSecret,
  amount,
  mint: WSOL_MINT,
  paymentId: 'GIFT-01',
  epkOverride32: new Uint8Array(32).fill(0x71), // Demo randomness; omit in production for CSPRNG
});
const userPreFr = computeDepositUserPre(
  frFromBeBytesStrict(prepared.stealthOwner),
  frFromBeBytesStrict(prepared.blinding),
);
const bundleLeafFr = computeDepositBundle(userPreFr, assetId, amount, bundleIndex);
const bundleLeafBe = frToBeBytes(bundleLeafFr);

// 2. Encode audb1... & wrap strictly in #fragment-only claim URIs
const token = encodeBearerNote({
  network: 'mainnet',
  poolId,
  bundleIndex,
  memoIndex,
  secret: bearerSecret,
});
const nativeUri = buildBearerClaimUri(token);
const webClaimUri = buildBearerClaimUri(token, 'https://wallet.example/claim');
assert.throws(() => decodeBearerNote(`https://wallet.example/claim?token=${token}`));
assert.throws(() => decodeBearerNote(`https://wallet.example/claim/${token}`));

const decoded = decodeBearerNote(webClaimUri);
assert.equal(decoded.poolId, poolId);
assert.equal(decoded.bundleIndex, bundleIndex);
assert.equal(decoded.memoIndex, memoIndex);

// 3. Build synthetic BundlePage & MemoPage and verify decoy-padded & dust-griefing-resistant inspection
const { bundlePage, memoPage } = buildSyntheticPages({
  poolId,
  bundleIndex,
  memoIndex,
  bundleLeafBe,
  memo106: prepared.memo106,
});

const pagePlan = planBearerInspectPages({
  decoded,
  totalBundles: 1_000n,
  totalMemos: 1_000n,
});
assert.ok(pagePlan.addresses.includes(pagePlan.targetBundlePda));
assert.ok(pagePlan.addresses.includes(pagePlan.targetMemoPda));

// 3a. Unclaimed (NullifierPDA missing or dust-griefed with SystemProgram owner -> ownedByProgram = false)
const inspectedUnclaimed = verifyBearerNoteFromAccounts({
  decoded,
  bundlePageRaw: bundlePage,
  memoPageRaw: memoPage,
  nullifierPdaOwnedByProgram: false,
});
assert.equal(inspectedUnclaimed.status, 'unclaimed');
assert.equal(inspectedUnclaimed.ownedNote.amount, amount);
assert.equal(inspectedUnclaimed.paymentIdDisplay, 'GIFT-01');

// 3b. Spent (0-byte AUDREN_PROGRAM_ID-owned NullifierPDA -> ownedByProgram = true)
const inspectedSpent = verifyBearerNoteFromAccounts({
  decoded,
  bundlePageRaw: bundlePage,
  memoPageRaw: memoPage,
  nullifierPdaOwnedByProgram: true,
});
assert.equal(inspectedSpent.status, 'spent');

const nfPlan = planBearerInspectNullifiers({
  decoded,
  nullifier32: inspectedUnclaimed.ownedNote.nullifier,
  decoyCount: 15,
});
assert.equal(nfPlan.addresses.length, 16); // 1 real + 15 deterministic decoys

// 4. Prove a real 192 B BLS12-381 Groth16 sponsored economy claim (omitNf1 = true) into Bob's shielded vault
const forest = new RedundantForest();
for (let i = 0; i < 3; i++) forest.append(BigInt(i + 1));
forest.append(bundleLeafFr);
const merklePath = forest.witness(Number(bundleIndex));

const recipientKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x99));
const recipientFvk = exportFullViewingKey(recipientKeys);
const claimMemo = encryptSelfNoteMemo(
  recipientFvk,
  amount,
  mintBytes,
  null,
  new Uint8Array(32).fill(0xaa),
);
const recipientStealth = deriveStealthOwner(
  recipientKeys.spendPk,
  frFromBeBytesStrict(claimMemo.tweak),
);
const ctxHash = computeTransactCtxHash({
  programId: AUDREN_PROGRAM_ID,
  poolId,
  vkId: VK_ID_DEFAULT,
  outputMask: 0b001,
  kemMask: 0,
  assetMode: ASSET_MODE_PRIVATE,
  unwrapWsol: false,
  memosBytes: claimMemo.memoEntry,
});

const prover = await AudrenWasmProver.init();
let proof;
try {
  proof = prover.prove(
    {
      peaks: forest.peaks,
      txAssetId: assetId,
      publicAssetId: 0n,
      publicAmountOut: 0n,
      relayerFeeAmount: 0n,
      ctxHash,
      omitNf1: true,
      execParams: null,
      inputs: [
        {
          spendSk: bearerKeys.spendSk,
          tweak: frFromBeBytesStrict(prepared.tweak),
          assetId,
          amount,
          blinding: frFromBeBytesStrict(prepared.blinding),
          isDummy: false,
          bundleKind: BUNDLE_KIND_DEPOSIT,
          slotInBundle: 0,
          bundleIndex,
          sibA: 0n,
          sibB: 0n,
          sibC: 0n,
          producerNf0: 0n,
          execOtherOutAmount: 0n,
          execOtherRfdAmount: 0n,
          merklePath,
        },
        dummyInputWitness(bearerKeys.spendSk, assetId, 0x5555n),
      ],
      outputs: [
        {
          isActive: true,
          stealthOwner: recipientStealth,
          assetId,
          amount,
          blinding: frFromBeBytesStrict(claimMemo.blinding),
        },
        dummyOutputWitness(assetId),
        dummyOutputWitness(assetId),
      ],
    },
    new Uint8Array(32).fill(0x12),
  );
} finally {
  prover.dispose();
}
assert.equal(proof.proof192.byteLength, 192);
assert.equal(toHex(proof.nf0), toHex(inspectedUnclaimed.ownedNote.nullifier));
assert.equal(toHex(proof.nf1), '00'.repeat(32));

console.log('Audren Portable Bearer Notes with PQ-Symmetric Memos (audren-bearer/v2) offline inspection & BLS12-381 Groth16 proof verified:', {
  tokenLengthChars: token.length,
  nativeUriPrefix: nativeUri.slice(0, 20) + '...',
  webClaimUriPrefix: webClaimUri.slice(0, 36) + '...',
  inspectPageBatchSize: pagePlan.addresses.length,
  inspectNullifierBatchSize: nfPlan.addresses.length,
  unclaimedStatus: inspectedUnclaimed.status,
  programOwned0ByteStatus: inspectedSpent.status,
  paymentId: inspectedUnclaimed.paymentIdDisplay,
  omitNf1: true,
  proofBytes: proof.proof192.byteLength,
  nf0Prefix: toHex(proof.nf0).slice(0, 16) + '...',
  nf1Zeroed: toHex(proof.nf1) === '00'.repeat(32),
});
