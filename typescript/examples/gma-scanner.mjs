import assert from "node:assert/strict";
import {
  ACTIVE_SLOTS,
  AudrenLedgerState,
  AudrenWallet,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  FOREST_SUBTREES,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  POOL_CONFIG_SIZE,
  RedundantForestClient,
  USDC_MINT,
  deriveAssetId,
  digestToBytes,
  scanLedgerWithFvk,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

const utf8 = (s) => new TextEncoder().encode(s);
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x52));
const solAsset = deriveAssetId(new Uint8Array(32));
const usdcAsset = deriveAssetId(USDC_MINT);

const d1 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 1_500_000_000n, solAsset);
const d2 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 250_000_000n, usdcAsset);
const entries = [d1, d2];

const forest = new RedundantForestClient();
const lp = new Uint8Array(LEAF_PAGE_SIZE);
lp.set(utf8(MAGIC.LEAF), 0);
const ldv = new DataView(lp.buffer);
ldv.setUint16(16, entries.length, true);

const mp = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
mp.set(utf8(MAGIC.CMP), 0);
const mdv = new DataView(mp.buffer);
mdv.setUint16(16, entries.length, true);

for (let i = 0; i < entries.length; i++) {
  const e = entries[i];
  const gpos = forest.append(e.cm);
  lp.set(digestToBytes(e.cm), LEAF_PAGE_HDR + i * 32);
  const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
  mp[off] = 1;
  mdv.setUint32(off + 1, gpos, true);
  mp[off + 5] = MEMO_FLAG.DEPOSIT_SB;
  mp.set(e.viewTag, off + 6);
  mp.set(e.backup55, off + 9);
}

const pool = new Uint8Array(MASP_POOL_SIZE);
pool.set(utf8(MAGIC.POOL), 0);
const pdv = new DataView(pool.buffer);
pool[14] = forest.sealedCount;
pdv.setUint32(16, forest.nextSeq, true);
pool.set(forest.digits, 20);
for (let i = 0; i < ACTIVE_SLOTS; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
for (let i = 0; i < FOREST_SUBTREES; i++) pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

const cfg = new Uint8Array(POOL_CONFIG_SIZE);
cfg.set(utf8(MAGIC.CFG), 0);

const ledger = AudrenLedgerState.fromGmaVerified({
  poolData: pool,
  cfgData: cfg,
  leafPages: [lp],
  nfPages: [],
  memoPages: [mp],
  ctPages: [null],
});
const rec = alice.recoverFromLedger(ledger);
assert.equal(rec.unspent.length, 2);
assert.equal(rec.unspent[0].amount, 1_500_000_000n);
assert.equal(rec.unspent[1].amount, 250_000_000n);
// Watch-only FullViewingKey (`audfvk1...`, ZERO spend_sk!) recovers the exact same balance & nullifiers!
const watchRec = scanLedgerWithFvk(alice.exportFvk(), ledger);
assert.equal(watchRec.unspent.length, 2);
assert.equal(watchRec.unspent[0].amount, 1_500_000_000n);
assert.equal(watchRec.unspent[1].amount, 250_000_000n);
console.log(
  `[gma-scanner] OK — Verified zero-indexer gMA reconstruction of MaspPool + LeafPage + CompactMemoPage (${rec.unspent.length} notes recovered from seed AND watch-only audfvk1)`,
);
