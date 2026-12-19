import assert from "node:assert/strict";
import {
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  ContactChannelBook,
  USDC_MINT,
  deriveAssetId,
  receiveStealthXwing,
  sendStealthXwingRandom,
} from "@audren-xyz/sdk";

const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x82));
const usdcAsset = deriveAssetId(USDC_MINT);

// 1. First contact: Alice sends 1,155 B Hybrid PQ X-Wing mail to Bob -> establishes Contact Channel
const first = sendStealthXwingRandom(bob.ownerPk, bob.xwingPk, 10_000_000n, usdcAsset);
const aliceChan = first.channel;
const book = new ContactChannelBook();
book.saveChannel(aliceChan, { label: "Bob" });

// 2. Bob cold-recovers from seed + CiphertextPage mail -> automatically derives matching Contact Channel!
const opened = receiveStealthXwing(bob.identity, first.mail1155, first.cm);
assert.ok(opened);
assert.equal(opened.note.amount, 10_000_000n);
const bobChan = opened.channel;

// 3. Alice rotates forward-secure channel across 3 epochs and sends 44 B repeat memos (0 B X-Wing overhead!)
const payments = [];
for (let i = 0; i < 3; i++) {
  aliceChan.rotate();
  payments.push(aliceChan.sealPaymentRandom(CH_DIR_INIT_TO_RESP, BigInt((i + 1) * 5_000_000), usdcAsset));
}
for (let i = 0; i < payments.length; i++) {
  const p = payments[i];
  const dec = bobChan.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, p.viewTag, p.memo44, 8, p.cm);
  assert.ok(dec, `Bob MUST recover rotated payment #${i + 1}`);
  assert.equal(dec.note.amount, BigInt((i + 1) * 5_000_000));
  assert.equal(dec.rotEpoch, i + 1);
}

// 4. Book persistence round-trip
const restoredBook = ContactChannelBook.fromJSON(book.toJSON());
assert.equal(restoredBook.list().length, 1);
console.log(
  `[contact-channel-recovery] OK — 1,155 B X-Wing first contact + 3 rotated 44 B forward-secure payments recovered purely from seed`,
);
