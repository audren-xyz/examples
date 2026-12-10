/**
 * Audren Example — Private Merchant Checkout, Hybrid PQ X-Wing Recipient Memos,
 * Encrypted 14 B Payment Memos (`payment_id`) & Mode 1 vs. Mode 2 Privacy Boundary.
 *
 * Hash-based note ownership, hybrid post-quantum confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Demonstrates how any merchant, payroll system, or P2P wallet reconciles private payments
 * using ONE static `audpq1...` / `aud1...` address without leaking revenue or customer links:
 *   1. Merchant derives an isolated `#2 Merchant` HD sub-account (`deriveSubaccountKeys`) and
 *      hands ONLY its read-only Mode 2 `FullViewingKey` (`exportSubaccountFullViewingKey`) to
 *      the backend scanner (zero spend authority).
 *   2. Checkout creates an `audren:<aud1...>?memo=INV-2026-0042&...` payment URI/QR payload
 *      (`buildAudrenPaymentUri`) carrying a unique 14-byte invoice reference.
 *   3. Customer wallet parses the URI (`parseAudrenPaymentUri`), resolves the merchant's
 *      `audpq1...` X-Wing public key, and encrypts the 106-byte AEAD memo + 1,120 B X-Wing KEM capsule.
 *   4. Watch-only backend ingests on-chain `BundlePage`, `MemoPage`, and `KemEnvelopePage` accounts
 *      with ONLY Mode 2 FVK (`CompactWalletStore.ingestBundlePages` + `ingestMemoPages` +
 *      `authenticateNotesWithFvk` against `TreeState` & `GlobalRootHistory`), and marks the invoice
 *      paid via `store.notesByPaymentId(encodePaymentId('INV-2026-0042'), true, usdcMintBytes)` —
 *      while strangers see only opaque ciphertext.
 *   5. Mode 1 vs. Mode 2 privacy boundary: exporting a Mode 1 `SelectiveDisclosureProof` lets
 *      an auditor verify exact mint and amount against `BundlePage` WITHOUT exposing the
 *      private `'INV-2026-0042'` memo text.
 */

import assert from 'node:assert/strict';
import {
  BN_OFF_BUNDLES,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  CompactWalletStore,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  DYN_MEMO_HEAD_LEN,
  KEM_PAGE_LEN,
  KEM_PAGE_MAGIC,
  KM_OFF_CAPSULES,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_HAS_KEM,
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
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  RedundantForest,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_BUMP,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_KEM,
  TR_OFF_NEXT_MEMO,
  TR_OFF_POOL_ID,
  TR_OFF_RENT_BUMP,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_EPOCH_ID,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  XWING_CT_LEN,
  base58Decode,
  buildAudrenPaymentUri,
  computeAGlobalCompressed,
  computeDepositBundle,
  computeDepositUserPre,
  decodeGlobalRootHistory,
  decodePaymentIdUtf8,
  deriveAssetId,
  deriveBundlePdaSync,
  deriveKemPdaSync,
  deriveKeysFromSeed,
  deriveMemoPdaSync,
  deriveSubaccountKeys,
  encodeMemoMeta,
  encodePaymentId,
  encryptNoteMemoDerand,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  exportSubaccountFullViewingKey,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  parseAudrenPaymentUri,
  parseSelectiveDisclosureProofJson,
  resolveCompactAudrenAddress,
  serializeSelectiveDisclosureProof,
  tryDecryptMemoEntry,
  verifySelectiveDisclosureAgainstOnchainBundle,
} from '@audren-xyz/sdk';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

function buildSyntheticOnChainState({ poolId, bundleLeafFr, bundleLeafBe, memo106, kemCt, slot = 500_000n }) {
  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(new TextEncoder().encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bundlePage[PG_OFF_BUMP] = deriveBundlePdaSync(poolId, 0n).bump;
  const bv = new DataView(bundlePage.buffer);
  bv.setUint16(PG_OFF_COUNT, 1, true);
  bv.setUint32(PG_OFF_POOL_ID, poolId, true);
  bv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  bundlePage.set(bundleLeafBe, BN_OFF_BUNDLES);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(new TextEncoder().encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  memoPage[PG_OFF_BUMP] = deriveMemoPdaSync(poolId, 0n).bump;
  const mv = new DataView(memoPage.buffer);
  mv.setUint16(PG_OFF_COUNT, 1, true);
  mv.setUint32(PG_OFF_POOL_ID, poolId, true);
  mv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  memoPage.set(memo106.subarray(0, 2), MM_OFF_VIEW_TAGS);
  memoPage.set(memo106.subarray(2, DYN_MEMO_HEAD_LEN), MM_OFF_EPHEMERAL_PKS);
  memoPage.set(memo106.subarray(DYN_MEMO_HEAD_LEN, MEMO_ENTRY_WIRE_LEN), MM_OFF_CIPHERTEXTS);
  memoPage.set(
    encodeMemoMeta({
      bundleIndex: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: MEMO_META_FLAG_HAS_KEM,
      reserved: 0,
    }),
    MM_OFF_METAS,
  );

  const kemPage = new Uint8Array(KEM_PAGE_LEN);
  kemPage.set(new TextEncoder().encode(KEM_PAGE_MAGIC), PG_OFF_MAGIC);
  kemPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  kemPage[PG_OFF_BUMP] = deriveKemPdaSync(poolId, 0n).bump;
  const kv = new DataView(kemPage.buffer);
  kv.setUint16(PG_OFF_COUNT, 1, true);
  kv.setUint32(PG_OFF_POOL_ID, poolId, true);
  kv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  assert.equal(kemCt.length, XWING_CT_LEN);
  kemPage.set(kemCt, KM_OFF_CAPSULES);

  const forest = new RedundantForest();
  forest.append(bundleLeafFr);
  const aGlobal = computeAGlobalCompressed(forest.peaks);
  const sha256Root = new Uint8Array(32).fill(0xaa);
  const epochId = slot / DEFAULT_ROOT_EPOCH_INTERVAL;

  const treeRaw = new Uint8Array(TREE_STATE_LEN);
  const tdv = new DataView(treeRaw.buffer);
  treeRaw.set(new TextEncoder().encode(TREE_MAGIC), TR_OFF_MAGIC);
  treeRaw[TR_OFF_VERSION] = PROTOCOL_VERSION;
  treeRaw[TR_OFF_BUMP] = 255;
  treeRaw[TR_OFF_RENT_BUMP] = 254;
  tdv.setUint32(TR_OFF_POOL_ID, poolId, true);
  tdv.setBigUint64(TR_OFF_NEXT_BUNDLE, 1n, true);
  tdv.setBigUint64(TR_OFF_NEXT_MEMO, 1n, true);
  tdv.setBigUint64(TR_OFF_NEXT_KEM, 1n, true);
  tdv.setBigUint64(TR_OFF_STABLE_EPOCH_ID, epochId, true);
  tdv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, 1n, true);
  treeRaw.set(forest.digits, TR_OFF_DIGITS);
  treeRaw.set(forest.digits, TR_OFF_STABLE_DIGITS);
  for (let i = 0; i < forest.peaks.length; i++) {
    const pb = frToBeBytes(forest.peaks[i]);
    treeRaw.set(pb, TR_OFF_LIVE_PEAKS + i * 32);
    treeRaw.set(pb, TR_OFF_STABLE_PEAKS + i * 32);
  }

  const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN);
  const rdv = new DataView(rootsRaw.buffer);
  rootsRaw.set(new TextEncoder().encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rootsRaw[RT_OFF_BUMP] = 254;
  rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT;
  rdv.setUint32(RT_OFF_POOL_ID, poolId, true);
  rdv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  rdv.setBigUint64(RT_OFF_LATEST_SLOT, slot, true);
  rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, epochId, true);
  rdv.setBigUint64(RT_OFF_STABLE_SLOT, slot, true);
  rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, DEFAULT_ROOT_EPOCH_INTERVAL, true);
  rootsRaw.set(sha256Root, RT_OFF_LATEST_SHA256_ROOT);
  rootsRaw.set(aGlobal, RT_OFF_SLOT_RING);
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, slot, true);
  rootsRaw.set(aGlobal, RT_OFF_EPOCH_RING);
  rootsRaw.set(sha256Root, RT_OFF_EPOCH_RING + 48);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, slot, true);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true);

  const rootHistory = decodeGlobalRootHistory(rootsRaw);
  assert.equal(rootHistory.epochRing[0].slot, slot);
  return { bundlePage, memoPage, kemPage, treeRaw, rootHistory };
}

function main() {
  console.log('=== Audren Private Merchant Checkout & Hybrid PQ X-Wing Payment Memo Example ===');

  // OFFLINE DEMO SEEDS ONLY: production wallets MUST use crypto.getRandomValues(new Uint8Array(32)).
  const merchantSeed = new Uint8Array(32).fill(0x21);
  const strangerSeed = new Uint8Array(32).fill(0x99);
  const kemEseed = new Uint8Array(64).fill(0x42);

  // 1. Merchant isolates checkout traffic on sub-account #2 and exports ONLY a read-only FVK
  const merchantRoot = deriveKeysFromSeed(merchantSeed);
  const merchantAccount = deriveSubaccountKeys(merchantSeed, 2);
  const merchantFvk = exportSubaccountFullViewingKey(merchantSeed, 2);
  assert.notEqual(merchantRoot.shortAddress, merchantAccount.shortAddress);
  assert.equal('spendSk' in merchantFvk, false, 'Mode 2 FVK must never carry spendSk');
  console.log(`[1/5 MERCHANT]  Isolated #2 Merchant aud1: ${merchantAccount.shortAddress}`);
  console.log('                Exported read-only Mode 2 FVK (zero spend authority)');

  // 2. Checkout generates a unique invoice payment URI for Order INV-2026-0042 (250 USDC)
  const invoiceRef = 'INV-2026-0042';
  const invoiceAmount = 250_000_000n; // 250 USDC (6 decimals)
  const paymentUri = buildAudrenPaymentUri({
    address: merchantAccount.shortAddress,
    memo: invoiceRef,
    mint: USDC_MINT,
    amount: invoiceAmount,
  });
  console.log(`[2/5 INVOICE]   Payment URI: ${paymentUri}`);

  // 3. Customer wallet parses the payment URI and seals the 106 B AEAD memo + 1,120 B X-Wing capsule
  const parsed = parseAudrenPaymentUri(paymentUri);
  assert.equal(parsed.address, merchantAccount.shortAddress);
  assert.equal(parsed.memo, invoiceRef);
  assert.equal(parsed.mint, USDC_MINT);
  assert.equal(parsed.amount, invoiceAmount);

  const usdcBytes = base58Decode(parsed.mint);
  const assetId = deriveAssetId(usdcBytes);
  const paymentId14 = encodePaymentId(parsed.memo ?? invoiceRef);
  // Simulate resolving the merchant's compact `aud1...` address via on-chain `KemKeyRegistry`
  // (verifying plain SHA-256(xwingPk) == parsed.kemKeyHash):
  const resolvedMerchant = resolveCompactAudrenAddress(parsed.address, merchantAccount.xwingPk);
  const enc = encryptNoteMemoDerand(
    resolvedMerchant.encoded,
    parsed.amount,
    usdcBytes,
    kemEseed,
    paymentId14,
  );
  const stealthFr = frFromBeBytesStrict(enc.stealthOwner);
  const blindingFr = frFromBeBytesStrict(enc.blinding);
  const bundleLeafFr = computeDepositBundle(
    computeDepositUserPre(stealthFr, blindingFr),
    assetId,
    parsed.amount,
    0n,
  );
  const bundleLeafBe = frToBeBytes(bundleLeafFr);
  console.log(
    `[3/5 CUSTOMER]  Sealed ${enc.memoEntry.length} B AEAD memo + ${enc.kemCt.length} B X-Wing KEM carrying "${invoiceRef}"`,
  );

  // 4. Watch-only backend ingests BundlePage + MemoPage + KemEnvelopePage with ONLY Mode 2 FVK
  //    and authenticates discovered notes against TreeState + GlobalRootHistory before marking PAID
  const strangerKeys = deriveKeysFromSeed(strangerSeed);
  const strangerFvk = exportFullViewingKey(strangerKeys);
  const strangerView = tryDecryptMemoEntry(strangerFvk, enc.memoEntry, enc.kemCt, false, false);
  assert.equal(strangerView, null, 'Stranger must not decrypt the X-Wing memo');

  const decrypted = tryDecryptMemoEntry(merchantFvk, enc.memoEntry, enc.kemCt, false, false);
  assert.ok(decrypted, 'Merchant Mode 2 FVK must decrypt the X-Wing memo');
  assert.equal(decodePaymentIdUtf8(decrypted.paymentId), invoiceRef);
  assert.equal(formatPaymentId(decrypted.paymentId), invoiceRef);

  // Offline simulation fixture: synthesize BundlePage, MemoPage, KemEnvelopePage, TreeState,
  // and GlobalRootHistory locally so the script runs without RPC (production backends fetch these
  // accounts directly from ordinary Solana RPC).
  const onChain = buildSyntheticOnChainState({
    poolId: 0,
    bundleLeafFr,
    bundleLeafBe,
    memo106: enc.memoEntry,
    kemCt: enc.kemCt,
  });
  const store = new CompactWalletStore(0, 0n);
  store.ingestBundlePages([{ pageSeq: 0n, data: onChain.bundlePage }], 1n);
  const discovered = store.ingestMemoPages({
    fvk: merchantFvk,
    memoPages: [{ pageSeq: 0n, data: onChain.memoPage }],
    bundlePages: [{ pageSeq: 0n, data: onChain.bundlePage }],
    siblingPages: [],
    kemPages: [{ pageSeq: 0n, data: onChain.kemPage }],
    maxMemoIndex: 1n,
  });
  assert.equal(discovered, 1, 'CompactWalletStore must discover 1 incoming note via MemoPage + KemEnvelopePage');
  const authenticated = store.authenticateNotesWithFvk(merchantFvk, onChain.treeRaw, onChain.rootHistory);
  assert.equal(authenticated, 1, 'CompactWalletStore must authenticate the note against TreeState + GlobalRootHistory');

  // Codex M17: includeSpent=true preserves historical paid-invoice reconciliation even after merchant sweeps funds
  const matched = store.notesByPaymentId(paymentId14, true, usdcBytes);
  assert.equal(matched.length, 1);
  assert.equal(matched[0].authenticated, true);
  assert.equal(matched[0].amount, invoiceAmount);
  // Prove invoice stays matched after the merchant sweeps/spends the note
  matched[0].spent = true;
  const matchedAfterSweep = store.notesByPaymentId(paymentId14, true, usdcBytes);
  assert.equal(matchedAfterSweep.length, 1, 'Paid invoice must remain reconcilable after sweep');
  assert.equal(matchedAfterSweep[0].amount, invoiceAmount);
  matched[0].spent = false;
  console.log(
    `[4/5 BACKEND]   [OFFLINE SIMULATION FIXTURE] Watch-only Mode 2 FVK matched "${formatPaymentId(matched[0].paymentId)}" -> ${Number(matched[0].amount) / 1e6} USDC PAID (synthetic local pages; stranger sees opaque ciphertext)`,
  );

  // 5. Mode 1 Selective Disclosure proves amount & mint WITHOUT exposing private payment_id text
  const receipt = exportSelectiveDisclosureProof(matched[0], merchantFvk.spendPk);
  assert.equal(verifySelectiveDisclosureAgainstOnchainBundle(receipt, bundleLeafBe, null), true);
  assert.equal('paymentId' in receipt, false, 'Mode 1 receipt must not carry paymentId field');
  // Codex R5 M13: Export canonical portable Mode 1 JSON compatible with Rust, TS, and Web Vault importers
  const receiptJson = serializeSelectiveDisclosureProof(receipt, store.poolId);
  const parsedWire = JSON.parse(receiptJson);
  for (const field of [
    'protocolVersion',
    'poolId',
    'recipientSpendPkHex',
    'mint',
    'amount',
    'tweakHex',
    'effectiveBlindingHex',
    'stealthOwnerHex',
    'commitmentHex',
    'bundleIndex',
    'slotInBundle',
  ]) {
    assert.ok(field in parsedWire, `Serialized Mode 1 receipt missing required field ${field}`);
  }
  assert.equal(receiptJson.includes('[REDACTED]'), false, 'Serialized Mode 1 receipt must not be redacted');
  assert.equal(
    receiptJson.includes(invoiceRef) || receiptJson.includes(Buffer.from(paymentId14).toString('hex')),
    false,
    'Mode 1 SelectiveDisclosureProof must not expose private payment_id memo text or bytes',
  );
  const imported = parseSelectiveDisclosureProofJson(receiptJson);
  assert.equal(imported.poolId, store.poolId);
  assert.equal(imported.proof.amount, invoiceAmount);
  assert.equal(verifySelectiveDisclosureAgainstOnchainBundle(imported.proof, bundleLeafBe, null), true);
  console.log(
    `[5/5 MODE 1]    Verified canonical Mode 1 receipt against BundlePage leaf (${Number(imported.proof.amount) / 1e6} USDC) — private memo "${invoiceRef}" NOT leaked`,
  );
}

main();
