import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  SYSTEM_PROGRAM_ID,
  ixCardPay,
  ixCardReclaim,
  ixInitSpendingCard,
  verifyCardReclaimSig,
  verifyCardSig,
} from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
const payer = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ";
const reclaimDest = payer;
const merchant = "So11111111111111111111111111111111111111112";
const terms = {
  cluster: "mainnet-beta",
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: SYSTEM_PROGRAM_ID,
  reclaimDest,
  inactivitySlots: 216_000n,
};

// 1. A new Card. It gets a random number, and its account keeps that number encrypted: the seed alone finds the Card again.
const card = alice.deriveSpendingCard(terms);
const { instruction: initIx, cardAddress } = ixInitSpendingCard({ payer, card });
assert.equal(cardAddress, card.address);
assert.equal(initIx.data.length, 157);

// 2. A payment of 0.005 SOL. Store `next` durably before you return: a tap key must never sign twice.
let storedNextTap = 0;
const payment = { recipient: merchant, amount: 5_000_000n, fee: 0n, flags: 0, expirySlot: 500n };
const { leafIdx, proof } = await card.signTapPersisted({
  ...payment,
  relayer: SYSTEM_PROGRAM_ID, // No relayer is bound, so anyone may submit it.
  persistNextTap: (next) => {
    storedNextTap = next;
  },
});
assert.equal(leafIdx, 0);
assert.equal(storedNextTap, 1);
assert.equal(proof.length, CARD_PROOF_LEN);
const signed = { ...payment, cardId: card.cardId, configHash: card.configHash, expectedRoot: card.root, leafIdx, relayer: SYSTEM_PROGRAM_ID, proof };
assert.equal(verifyCardSig(signed), true);
assert.equal(verifyCardSig({ ...signed, amount: 5_000_001n }), false);

const payIx = ixCardPay({ ...payment, payer, cardPda: card.address, assetKind: ASSET_KIND.NATIVE_SOL, leafIdx, proof });
assert.equal(payIx.data.length, 924);

// The same number and terms on another cluster are another Card, so a signature made here is worth nothing there.
const onDevnet = alice.deriveSpendingCard({ ...terms, cluster: "devnet", cardNumber: card.cardNumber });
assert.notEqual(onDevnet.address, card.address);

// 3. The phone is lost: the seed signs a reclaim that can pay only `reclaimDest`. The closed Card leaves a 16-byte marker.
const coldSig = card.signReclaim();
assert.equal(coldSig.length, CARD_RECLAIM_SIG_LEN);
assert.equal(
  verifyCardReclaimSig({ cardId: card.cardId, configHash: card.configHash, expectedRecoveryRoot: card.recoveryRoot, reclaimDest, sig: coldSig }),
  true,
);
const reclaimIx = ixCardReclaim({ payer, cardPda: card.address, assetKind: ASSET_KIND.NATIVE_SOL, reclaimDest, coldSig });
assert.equal(reclaimIx.data.length, 578);

console.log(`[spending-card] OK: Card ${card.address}, init ${initIx.data.length} B, payment ${payIx.data.length} B, reclaim ${reclaimIx.data.length} B`);
