import assert from "node:assert/strict";
import {
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  ContactChannelBook,
  MEMO_FLAG,
  USDC_MINT,
  decodeInvRefUtf8,
  deriveAssetId,
  normalizeInvRef,
  openSelfBackupWithKey,
  receiveStealthXwing,
  recoverOutgoingContactChannel,
  sealSelfBackupRandom,
  sendFirstContact,
} from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x81));
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x82));
const usdcAsset = deriveAssetId(USDC_MINT, 6);

// 1. First contact: a 1,166 B X-Wing mail that also opens a contact channel. Every call draws a fresh salt. Alice keeps it as
//    the reference of her change note, so her seed alone finds the channel again.
const first = sendFirstContact({
  senderSeed: alice.masterSeed,
  recipient: { ownerPk: bob.ownerPk, xwingPk: bob.xwingPk },
  amount: 10_000_000n,
  assetId: usdcAsset,
  cluster: "mainnet-beta",
  invRef: "HELLO-BOB",
});
const change = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 90_000_000n, usdcAsset, first.salt);
const aliceChan = first.channel;
const book = new ContactChannelBook();
book.saveChannel(aliceChan, { label: "Bob" });

// 2. Bob cold-recovers from seed + CiphertextPage mail -> automatically derives matching Contact Channel!
const opened = receiveStealthXwing(bob.identity, first.mail1166, first.cm);
assert.ok(opened);
assert.equal(opened.note.amount, 10_000_000n);
assert.equal(decodeInvRefUtf8(opened.note.invRef), "HELLO-BOB");
const bobChan = opened.channel;

// 3. Alice rotates the channel key 3 times and sends 55 B repeat memos with encrypted invRef (0 B X-Wing overhead).
//    Rotation protects earlier payments only: a leaked channel key opens every later payment on this channel.
const payments = [];
for (let i = 0; i < 3; i++) {
  aliceChan.rotate();
  payments.push(
    aliceChan.sealPaymentRandom(
      CH_DIR_INIT_TO_RESP,
      BigInt((i + 1) * 5_000_000),
      usdcAsset,
      normalizeInvRef(`PAY-${i + 1}`),
    ),
  );
}
for (let i = 0; i < payments.length; i++) {
  const p = payments[i];
  const dec = bobChan.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, p.viewTag, p.memo55, 8, p.cm);
  assert.ok(dec, `Bob MUST recover rotated payment #${i + 1}`);
  assert.equal(dec.note.amount, BigInt((i + 1) * 5_000_000));
  assert.equal(decodeInvRefUtf8(dec.note.invRef), `PAY-${i + 1}`);
  assert.equal(dec.rotEpoch, i + 1);
}

// 4. Alice loses her phone. Her seed opens her change note, and its reference is the salt that finds the channel.
const syntheticLedger = {
  leaves: [change.cm, first.cm, ...payments.map((p) => p.cm)],
  mails: [{ globalPos: 1, mail: first.mail1166 }],
  memos: [
    { globalPos: 0, flags: MEMO_FLAG.SPEND_CHG_SB, viewTag: change.viewTag, payload: change.backup55 },
    ...payments.map((p, i) => ({ globalPos: i + 2, flags: MEMO_FLAG.CONTACT_CH, viewTag: p.viewTag, payload: p.memo55 })),
  ],
};
const openedChange = openSelfBackupWithKey(alice.selfBackupKey, alice.ownerPk, change.viewTag, change.backup55, change.cm);
assert.ok(openedChange);
const recoveredOut = recoverOutgoingContactChannel(alice.masterSeed, bob.ownerPk, bob.xwingPk, syntheticLedger, {
  // With a synced ledger: `alice.recoverFromLedger(ledger).notes.map((n) => n.invRef)`
  salts: [openedChange.invRef],
  cluster: "mainnet-beta",
});
assert.ok(recoveredOut);
assert.deepEqual(recoveredOut.salt, first.salt);
assert.equal(recoveredOut.repeatPayments.length, 3);
assert.equal(recoveredOut.nextRotEpoch, 4);

// 5. Book persistence round-trip
const restoredBook = ContactChannelBook.fromJSON(book.toJSON());
assert.equal(restoredBook.list().length, 1);
console.log(
  `[contact-channel-recovery] OK — 1,166 B seed-recoverable X-Wing first contact + 3 rotated 55 B payments recovered purely from seed (sender & recipient)`,
);
