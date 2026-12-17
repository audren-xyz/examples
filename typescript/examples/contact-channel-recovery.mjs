/**
 * Audren Example #14 — Seed-Recoverable, Epoch-Rotatable Outgoing Contact Channels
 *
 * Demonstrates zero-backup recovery of outgoing contact channels directly from a
 * 32-byte master seed + synced `gMA` `KemPage` & `CompactLedgerPage` records:
 *   1. Deterministic X-Wing encapsulation (`epoch = 0`) — standard 1,120 B ciphertext,
 *      zero public sender/recipient graph on-chain, zero changes to `audren.so`.
 *   2. Anonymous recipient discovery via standard `xwingDecapsulate`.
 *   3. Zero-backup sender recovery on a brand-new device: recovers active epoch,
 *      channel secret, exact `nextCounter`, and sent amounts.
 *   4. Duplicate-ciphertext protection (`needsKem: false`, 0 B KEM repeat payments).
 *   5. Explicit epoch key rotation (`epoch = 0 -> 1`) yielding a fresh independent channel.
 */

import assert from "node:assert/strict";
import {
  AudrenWallet,
  ContactChannelBook,
  USDC_MINT,
  bytesToHex,
  computeNoteCmKb,
  deriveAssetIdKb,
  deriveChannelSs,
  digestToBytes,
  encodeTxMemo,
  prepareNextOutgoingContactChannel,
  recoverOutgoingContactChannel,
  xwingDecapsulate,
} from "@audren-xyz/sdk";

const aliceSeed = new Uint8Array(32).fill(0x11);
const bobSeed = new Uint8Array(32).fill(0x22);
const alice = AudrenWallet.fromSeed(aliceSeed);
const bob = AudrenWallet.fromSeed(bobSeed);
const bobSpendPk = digestToBytes(bob.view.spendPk);
const usdcAsset = deriveAssetIdKb(USDC_MINT);

// 1. First contact: deterministic epoch=0 X-Wing ciphertext (zero public sender/recipient tags)
const first = prepareNextOutgoingContactChannel({
  senderSeed: aliceSeed,
  recipientSpendPk: bobSpendPk,
  recipientXwingPk: bob.view.xwingPk,
  kemEntries: [],
  ledgerRecords: [],
  knownAssets: [usdcAsset],
});
assert.equal(first.needsKem, true);
assert.equal(first.epoch, 0);
assert.equal(first.counter, 0);
assert.equal(first.kemCiphertext.length, 1120);

// Recipient decapsulates anonymously with standard X-Wing (zero protocol change)
const bobDerivedChannel = deriveChannelSs(xwingDecapsulate(bob.view.xwingSeed, first.kemCiphertext));
assert.deepEqual(bobDerivedChannel, first.channelSecret);

// 2. Simulate 2 payments on epoch 0 (k=0 with KEM, k=1 with 0 B KEM)
const nf0a = new Uint32Array([1, 2, 3, 4, 5, 6, 7, 8]);
const nf0b = new Uint32Array([9, 10, 11, 12, 13, 14, 15, 16]);
const tx0 = encodeTxMemo(first.channelSecret, nf0a, 0, bob.view.spendPk, usdcAsset, 25_000_000n, 0);
const tx1 = encodeTxMemo(first.channelSecret, nf0b, 0, bob.view.spendPk, usdcAsset, 10_000_000n, 1);

const kemEntries = [{ bidx: 1n, slot: 0, ct: first.kemCiphertext }];
const ledgerRecords = [
  {
    kind: "transact",
    bidx: 1n,
    nOut: 1,
    nf0: digestToBytes(nf0a),
    nf1: new Uint8Array(32),
    cms: [digestToBytes(computeNoteCmKb(tx0.stealth, usdcAsset, 25_000_000n, tx0.effBlind4))],
    memos: [tx0.memo],
  },
  {
    kind: "transact",
    bidx: 2n,
    nOut: 1,
    nf0: digestToBytes(nf0b),
    nf1: new Uint8Array(32),
    cms: [digestToBytes(computeNoteCmKb(tx1.stealth, usdcAsset, 10_000_000n, tx1.effBlind4))],
    memos: [tx1.memo],
  },
];

// 3. New device with ZERO encrypted backup recovers active channel + nextCounter=2 + sent amounts!
const freshBook = new ContactChannelBook();
const recovered = freshBook.recoverFromSeed({
  senderSeed: aliceSeed,
  recipientSpendPk: bobSpendPk,
  recipientXwingPk: bob.view.xwingPk,
  kemEntries,
  ledgerRecords,
  knownAssets: [usdcAsset],
  label: "Bob",
});
assert.equal(recovered.established, true);
assert.equal(recovered.activeEpoch, 0);
assert.equal(recovered.nextCounter, 2);
assert.deepEqual(
  recovered.payments.map((p) => p.amount),
  [25_000_000n, 10_000_000n],
);

// 4. Repeat send automatically reuses epoch 0 at k=2 with 0 B KEM
const repeat = prepareNextOutgoingContactChannel({
  senderSeed: aliceSeed,
  recipientSpendPk: bobSpendPk,
  recipientXwingPk: bob.view.xwingPk,
  kemEntries,
  ledgerRecords,
  knownAssets: [usdcAsset],
});
assert.equal(repeat.needsKem, false);
assert.equal(repeat.counter, 2);

// 5. Explicit epoch key rotation advances to epoch=1 with a fresh independent X-Wing capsule
const rotated = prepareNextOutgoingContactChannel({
  senderSeed: aliceSeed,
  recipientSpendPk: bobSpendPk,
  recipientXwingPk: bob.view.xwingPk,
  kemEntries,
  ledgerRecords,
  knownAssets: [usdcAsset],
  rotate: true,
});
assert.equal(rotated.needsKem, true);
assert.equal(rotated.rotated, true);
assert.equal(rotated.epoch, 1);
assert.notEqual(bytesToHex(rotated.channelSecret), bytesToHex(first.channelSecret));

const nf0c = new Uint32Array([17, 18, 19, 20, 21, 22, 23, 24]);
const tx2 = encodeTxMemo(rotated.channelSecret, nf0c, 0, bob.view.spendPk, usdcAsset, 42_000_000n, 0);
const afterRotate = recoverOutgoingContactChannel({
  senderSeed: aliceSeed,
  recipientSpendPk: bobSpendPk,
  recipientXwingPk: bob.view.xwingPk,
  kemEntries: [...kemEntries, { bidx: 3n, slot: 0, ct: rotated.kemCiphertext }],
  ledgerRecords: [
    ...ledgerRecords,
    {
      kind: "transact",
      bidx: 3n,
      nOut: 1,
      nf0: digestToBytes(nf0c),
      nf1: new Uint8Array(32),
      cms: [digestToBytes(computeNoteCmKb(tx2.stealth, usdcAsset, 42_000_000n, tx2.effBlind4))],
      memos: [tx2.memo],
    },
  ],
  knownAssets: [usdcAsset],
});
assert.equal(afterRotate.activeEpoch, 1);
assert.equal(afterRotate.nextCounter, 1);
assert.deepEqual(afterRotate.establishedEpochs, [0, 1]);

console.log(
  `[PASS] contact-channel-recovery: epoch 0 recovered (nextCounter=${recovered.nextCounter}, 2 payments), repeat=0 B KEM, rotated to epoch=${afterRotate.activeEpoch} (nextCounter=${afterRotate.nextCounter}).`,
);
