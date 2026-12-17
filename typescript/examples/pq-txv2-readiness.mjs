import assert from "node:assert/strict";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  ML_DSA_44_TYPED_SIG_LEN,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V2_PREFIX,
  SPL_TOKEN_PROGRAM_ID,
  TYPED_SIGNER_SCHEME,
  USDC_MINT,
  associatedTokenAddress,
  buildAndSignV2Transaction,
  buildCardPayData,
  buildCardPayMessage,
  cardPda,
  computeProofUploadPlan,
  createMlDsa44Signer,
  isOnEd25519Curve,
  verifyV2Transaction,
} from "@audren-xyz/sdk";

/**
 * Solana Q1 2027 Post-Quantum Readiness (SIMD-0742 8 kB + Feb 2027 12 kB + SIMD-0759 TxV2 0x82 ML-DSA-44).
 *
 * Zero changes required to frozen `audren.so` (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`):
 * - `program/src/buffers.rs` has no hardcoded chunk cap -> larger TX envelopes immediately cut Vault TX counts!
 * - `SIMD-0759` keeps exact program ABI & signer privileges -> ML-DSA-44 fee payers work transparently!
 */

// 1. Derive a SIMD-0759 FIPS 204 ML-DSA-44 typed signer (System Program off-curve PDA)
const pqFeePayer = createMlDsa44Signer(new Uint8Array(32).fill(0x59));
assert.equal(pqFeePayer.scheme, TYPED_SIGNER_SCHEME.ML_DSA_44);
assert.equal(pqFeePayer.typedSignatureLength, ML_DSA_44_TYPED_SIG_LEN);
assert.equal(isOnEd25519Curve(pqFeePayer.publicKeyBytes), false);

// 2. Build & cryptographically verify a 100%-PQ 1-TX `0x13 CardPay` (`2,509 B` LMS_H10) inside SIMD-0759 TxV2 (`0x82`)
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
const card = alice.deriveSpendingCard(0n);
const cp = cardPda(DEFAULT_PROGRAM_ID, card.lmsRoot, card.lmsI, card.recHash).address;
const cardAta = associatedTokenAddress(cp, USDC_MINT).address;
const merchantAta = associatedTokenAddress(pqFeePayer.publicKey, USDC_MINT).address;
const lmsSig = card.keypair.sign(0, buildCardPayMessage(cp, cardAta, merchantAta, 5_000_000n));
const v2 = buildAndSignV2Transaction({
  feePayer: pqFeePayer,
  recentBlockhash: DEFAULT_PROGRAM_ID,
  instructions: [
    {
      programId: DEFAULT_PROGRAM_ID,
      keys: [
        { pubkey: pqFeePayer.publicKey, isSigner: true, isWritable: true },
        { pubkey: cp, isSigner: false, isWritable: true },
        { pubkey: cardAta, isSigner: false, isWritable: true },
        { pubkey: merchantAta, isSigner: false, isWritable: true },
        { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      ],
      data: buildCardPayData(0, 5_000_000n, lmsSig),
    },
  ],
  config: { computeUnitLimit: 150_000, priorityFeeLamports: 1_000n },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.equal(v2.wireBytes[0], SOLANA_TX_V2_PREFIX);
assert.equal(verifyV2Transaction(v2.wireBytes).ok, true);

// 3. Dynamic proof chunking trajectory for a 28,874 B SW128-DB proof (zero program changes!)
const proofBytes = 28_874;
const p4k = computeProofUploadPlan({ totalBytes: proofBytes, kind: "transact", maxTxSize: SOLANA_TX_V1_MAX_SIZE });
const p8k = computeProofUploadPlan({ totalBytes: proofBytes, kind: "transact", maxTxSize: SOLANA_TX_SIZE_SIMD_0742 });
const p12kEd = computeProofUploadPlan({ totalBytes: proofBytes, kind: "transact", maxTxSize: SOLANA_TX_SIZE_12KB });
const p12kPq = computeProofUploadPlan({
  totalBytes: proofBytes,
  kind: "transact",
  maxTxSize: SOLANA_TX_SIZE_12KB,
  signerScheme: TYPED_SIGNER_SCHEME.ML_DSA_44,
});
const p12kExitEd = computeProofUploadPlan({ totalBytes: proofBytes, kind: "exit", maxTxSize: SOLANA_TX_SIZE_12KB });
assert.equal(p4k.estimatedTotalTxs, 10);
assert.equal(p8k.estimatedTotalTxs, 5);
assert.equal(p12kEd.estimatedTotalTxs, 4);
assert.equal(p12kPq.estimatedTotalTxs, 5);
assert.equal(p12kExitEd.estimatedTotalTxs, 3);

console.log(
  `[pq-txv2-readiness] OK — SIMD-0759 ML-DSA-44 TxV2 (${v2.wireBytes.length} B <= 8,192 B, PDA=${pqFeePayer.publicKey.slice(0, 12)}...) verified | Vault TXs: 4kB=${p4k.estimatedTotalTxs} -> 8kB=${p8k.estimatedTotalTxs} -> 12kB=${p12kEd.estimatedTotalTxs} (${p12kExitEd.estimatedTotalTxs} Exit) / 12kB+ML-DSA=${p12kPq.estimatedTotalTxs}`,
);
