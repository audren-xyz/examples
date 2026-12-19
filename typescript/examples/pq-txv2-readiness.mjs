import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_PROOF_LEN,
  DEFAULT_PROGRAM_ID,
  cardPda,
  computeCardConfigHash,
  deriveAssetId,
  ixCardPay,
  ixDepositMasp,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

// Solana Post-Quantum Roadmap Sizing Audit (`4 kB` Today -> `8 kB` SIMD-0742 -> `12 kB` + `ML-DSA-44` SIMD-0759)
const ML_DSA_44_SIGNER_BYTES = 3_734; // 1,312 B pk + 2,420 B sig + 2 B header
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x77));
const payer = "11111111111111111111111111111111";
const merchant = "So11111111111111111111111111111111111111112";
const solAsset = deriveAssetId(new Uint8Array(32));

// 1. DepositMasp: 1 TX today (~635 B) AND 1 TX under ML-DSA-44 (~4,305 B < 8,192 B!)
const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 10_000_000n, solAsset);
const depIx = ixDepositMasp({
  depositor: payer,
  epoch: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: 10_000_000n,
  ownerPk: alice.ownerPk,
  rho: sb.rho,
  leafPageId: 0,
  sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: 0 },
});
const depWireV2Pq = depIx.data.length + 500 + ML_DSA_44_SIGNER_BYTES;
assert.ok(depWireV2Pq < 8_192, "DepositMasp MUST fit in 1 TX under SIMD-0742 + ML-DSA-44!");

// 2. WOTS+ Spending Card Tap: 1 TX today (~1,309 B) AND 1 TX under ML-DSA-44 (~4,979 B < 8,192 B!)
const card = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: payer,
  inactivitySlots: 432_000n,
});
const cfgHash = computeCardConfigHash({
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest: payer,
  inactivitySlots: 432_000n,
});
const cPda = cardPda(DEFAULT_PROGRAM_ID, card.cardId, cfgHash).address;
const proof = new Uint8Array(CARD_PROOF_LEN);
const cardIx = ixCardPay({
  payer,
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
const cardWireV2Pq = cardIx.data.length + 385 + ML_DSA_44_SIGNER_BYTES;
assert.ok(cardWireV2Pq < 8_192, "CardPay MUST fit in 1 TX under SIMD-0742 + ML-DSA-44!");

console.log(
  `[pq-txv2-readiness] OK — Deposit+ML-DSA-44=~${depWireV2Pq} B (<8kB, 1 TX), CardPay+ML-DSA-44=~${cardWireV2Pq} B (<8kB, 1 TX)`,
);
