import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_PROOF_LEN,
  DEFAULT_PROGRAM_ID,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  buildAndSignV1Transaction,
  buildAndSignV2Transaction,
  cardPda,
  computeCardConfigHash,
  createEd25519Signer,
  createMlDsa44Signer,
  deriveAssetId,
  ixCardPay,
  ixDepositMasp,
  sealSelfBackupRandom,
  verifyV2Transaction,
} from "@audren-xyz/sdk";

// Solana Post-Quantum Roadmap Sizing Audit (`4 kB` Today -> `8 kB` SIMD-0742 -> `12 kB` + `ML-DSA-44` SIMD-0759)
// Builds & cryptographically verifies REAL Tx v1 (`0x81` Ed25519) and Tx v2 (`0x82` FIPS 204 ML-DSA-44) wire bytes!
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x77));
const edSigner = createEd25519Signer(new Uint8Array(32).fill(0x41));
const pqSigner = createMlDsa44Signer(new Uint8Array(32).fill(0x42));
const recentBlockhash = "11111111111111111111111111111111";
const merchant = "So11111111111111111111111111111111111111112";
const solAsset = deriveAssetId(new Uint8Array(32));

// 1. DepositMasp: exact compiled Tx v1 (Ed25519) AND Tx v2 (FIPS 204 ML-DSA-44) wire bytes
const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 10_000_000n, solAsset);
const depIxEd = ixDepositMasp({
  depositor: edSigner.publicKey,
  epoch: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: 10_000_000n,
  ownerPk: alice.ownerPk,
  rho: sb.rho,
  leafPageId: 0,
  sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: 0 },
});
const depIxPq = ixDepositMasp({
  depositor: pqSigner.publicKey,
  epoch: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: 10_000_000n,
  ownerPk: alice.ownerPk,
  rho: sb.rho,
  leafPageId: 0,
  sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: 0 },
});
const depV1 = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [depIxEd],
  config: { computeUnitLimit: 120_000 },
});
const depV2 = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [depIxPq],
  config: { computeUnitLimit: 120_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(depV1.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE, "DepositMasp v1 must fit in 4,096 B today");
assert.ok(depV2.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742, "DepositMasp v2 (ML-DSA-44) must fit in 8,192 B");
assert.equal(verifyV2Transaction(depV2.wireBytes).ok, true, "DepositMasp ML-DSA-44 TxV2 signature must verify");

// 2. WOTS+ Spending Card Tap: exact compiled Tx v1 (Ed25519) AND Tx v2 (FIPS 204 ML-DSA-44) wire bytes
const card = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: edSigner.publicKey,
  inactivitySlots: 432_000n,
});
const cfgHash = computeCardConfigHash({
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest: edSigner.publicKey,
  inactivitySlots: 432_000n,
});
const cPda = cardPda(DEFAULT_PROGRAM_ID, card.cardId, cfgHash).address;
const proof = new Uint8Array(CARD_PROOF_LEN);
const cardIxEd = ixCardPay({
  payer: edSigner.publicKey,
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
const cardIxPq = ixCardPay({
  payer: pqSigner.publicKey,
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
const cardV1 = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [cardIxEd],
  config: { computeUnitLimit: 100_000 },
});
const cardV2 = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [cardIxPq],
  config: { computeUnitLimit: 100_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(cardV1.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE, "CardPay v1 must fit in 4,096 B today");
assert.ok(cardV2.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742, "CardPay v2 (ML-DSA-44) must fit in 8,192 B");
assert.equal(verifyV2Transaction(cardV2.wireBytes).ok, true, "CardPay ML-DSA-44 TxV2 signature must verify");

console.log(
  `[pq-txv2-readiness] OK — Exact compiled wire bytes: Deposit v1=${depV1.wireBytes.length} B / v2(ML-DSA-44)=${depV2.wireBytes.length} B (<8kB, 1 TX), CardPay v1=${cardV1.wireBytes.length} B / v2(ML-DSA-44)=${cardV2.wireBytes.length} B (<8kB, 1 TX)`,
);
