import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  DEFAULT_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  cardPda,
  computeCardConfigHash,
  ixCardPay,
  ixCardReclaim,
  ixInitSpendingCard,
  verifyCardReclaimSig,
  verifyCardSig,
} from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
const reclaimDest = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ"; // nonzero synthetic owner (program rejects all-zero reclaim_dest)
const merchant = "So11111111111111111111111111111111111111112";
const inactivitySlots = 216_000n;

const card = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest,
  inactivitySlots,
});
const cfgHash = computeCardConfigHash({
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest,
  inactivitySlots,
});
const cPda = cardPda(DEFAULT_PROGRAM_ID, card.cardId, cfgHash).address;

const { instruction: initIx, cardAddress } = ixInitSpendingCard({
  payer: reclaimDest,
  assetKind: ASSET_KIND.NATIVE_SOL,
  cardId: card.cardId,
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest,
  inactivitySlots,
});
assert.equal(cardAddress, cPda);

// 1-TX Everyday 0.005 SOL Coffee Tap (tweaked-SHA-256 WOTS+, 1,024 taps/card)
let persistedNext = 0;
const { leafIdx, proof } = await card.signTapPersisted({
  cardPda: cPda,
  leafIdx: 0,
  recipient: merchant,
  relayer: SYSTEM_PROGRAM_ID, // zero relayer for unbound, 0-fee Card tap
  amount: 5_000_000n,
  fee: 0n,
  flags: 0,
  expirySlot: 500n,
  persistNextTap: (next) => {
    persistedNext = next;
  },
});
assert.equal(leafIdx, 0);
assert.equal(persistedNext, 1);
assert.equal(proof.length, CARD_PROOF_LEN);
assert.equal(
  verifyCardSig({
    cardId: card.cardId,
    cardPda: cPda,
    expectedRoot: card.root,
    leafIdx: 0,
    expirySlot: 500n,
    recipient: merchant,
    relayer: SYSTEM_PROGRAM_ID,
    amount: 5_000_000n,
    fee: 0n,
    flags: 0,
    proof,
  }),
  true,
);
const payIx = ixCardPay({
  payer: reclaimDest,
  cardPda: cPda,
  assetKind: ASSET_KIND.NATIVE_SOL,
  recipient: merchant,
  flags: 0,
  leafIdx: 0,
  amount: 5_000_000n,
  fee: 0n,
  expirySlot: 500n,
  proof,
});
assert.equal(payIx.data.length, 924);

// Stateless 576 B Cold-Seed Reclaim (works even if phone is lost; leaves permanent 16 B AUDRCDCL tombstone)
const reclaimSig = card.signReclaim(cPda, reclaimDest);
assert.equal(reclaimSig.length, CARD_RECLAIM_SIG_LEN);
assert.equal(
  verifyCardReclaimSig({
    cardId: card.cardId,
    cardPda: cPda,
    expectedRecoveryRoot: card.recoveryRoot,
    reclaimDest,
    sig: reclaimSig,
  }),
  true,
);
const reclaimIx = ixCardReclaim({
  payer: reclaimDest,
  cardPda: cPda,
  assetKind: ASSET_KIND.NATIVE_SOL,
  reclaimDest,
  coldSig: reclaimSig,
});
assert.equal(reclaimIx.data.length, 578);

console.log(
  `[spending-card] OK — 1-TX WOTS+ Native SOL Card=${cPda} init=${initIx.data.length} B pay=${payIx.data.length} B coldReclaim=${reclaimIx.data.length} B`,
);
