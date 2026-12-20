import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_PROOF_LEN,
  DEFAULT_PROGRAM_ID,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  USDC_MINT,
  associatedTokenAddress,
  buildAndSignV1Transaction,
  buildAndSignV2Transaction,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  createEd25519Signer,
  createMlDsa44Signer,
  deriveAssetId,
  ixCardPay,
  ixDepositMasp,
  ixPinCheckpoint,
  sealSelfBackupRandom,
  verifyV2Transaction,
} from "@audren-xyz/sdk";

// Solana Post-Quantum Roadmap Sizing Audit (`4 kB` Today -> `8 kB` SIMD-0742 -> `12 kB` + `ML-DSA-44` SIMD-0759)
// Builds & sizes Tx v1 (`0x81` Ed25519) and builds + cryptographically verifies Tx v2 (`0x82` FIPS 204 ML-DSA-44) wire bytes!
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x77));
const edSigner = createEd25519Signer(new Uint8Array(32).fill(0x41));
const pqSigner = createMlDsa44Signer(new Uint8Array(32).fill(0x42));
const recentBlockhash = "11111111111111111111111111111111";
const merchant = "So11111111111111111111111111111111111111112";
const solAsset = deriveAssetId(new Uint8Array(32));
const usdcAsset = deriveAssetId(USDC_MINT);

// 1. Native SOL & SPL DepositMasp: exact compiled Tx v1 (Ed25519) AND Tx v2 (FIPS 204 ML-DSA-44) wire bytes
const sbSol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 10_000_000n, solAsset);
const depSolEd = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [
    ixDepositMasp({
      depositor: edSigner.publicKey,
      epoch: 0,
      assetKind: ASSET_KIND.NATIVE_SOL,
      grossAmount: 10_000_000n,
      ownerPk: alice.ownerPk,
      rho: sbSol.rho,
      leafPageId: 0,
      sb55: { viewTag: sbSol.viewTag, backup55: sbSol.backup55, memoPageId: 0 },
    }),
  ],
  config: { computeUnitLimit: 120_000 },
});
const depSolPq = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [
    ixDepositMasp({
      depositor: pqSigner.publicKey,
      epoch: 0,
      assetKind: ASSET_KIND.NATIVE_SOL,
      grossAmount: 10_000_000n,
      ownerPk: alice.ownerPk,
      rho: sbSol.rho,
      leafPageId: 0,
      sb55: { viewTag: sbSol.viewTag, backup55: sbSol.backup55, memoPageId: 0 },
    }),
  ],
  config: { computeUnitLimit: 120_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(depSolEd.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE);
assert.ok(depSolPq.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742);
assert.equal(verifyV2Transaction(depSolPq.wireBytes).ok, true);

const sbUsdc = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 10_000_000n, usdcAsset);
const depSplEd = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [
    ixDepositMasp({
      depositor: edSigner.publicKey,
      epoch: 0,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mint: USDC_MINT,
      tokenProg: SPL_TOKEN_PROGRAM_ID,
      userAta: associatedTokenAddress(edSigner.publicKey, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
      grossAmount: 10_000_000n,
      ownerPk: alice.ownerPk,
      rho: sbUsdc.rho,
      leafPageId: 0,
      sb55: { viewTag: sbUsdc.viewTag, backup55: sbUsdc.backup55, memoPageId: 0 },
    }),
  ],
  config: { computeUnitLimit: 120_000 },
});
const depSplPq = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [
    ixDepositMasp({
      depositor: pqSigner.publicKey,
      epoch: 0,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mint: USDC_MINT,
      tokenProg: SPL_TOKEN_PROGRAM_ID,
      userAta: associatedTokenAddress(pqSigner.publicKey, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
      grossAmount: 10_000_000n,
      ownerPk: alice.ownerPk,
      rho: sbUsdc.rho,
      leafPageId: 0,
      sb55: { viewTag: sbUsdc.viewTag, backup55: sbUsdc.backup55, memoPageId: 0 },
    }),
  ],
  config: { computeUnitLimit: 120_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(depSplEd.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE);
assert.ok(depSplPq.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742);
assert.equal(verifyV2Transaction(depSplPq.wireBytes).ok, true);

// 2. Native SOL & SPL WOTS+ Spending Card Tap: exact compiled Tx v1 & verified Tx v2 (ML-DSA-44) wire bytes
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
const cAta = cardAtaPda(DEFAULT_PROGRAM_ID, cPda).address;
const proof = new Uint8Array(CARD_PROOF_LEN);
const cardSolEd = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [
    ixCardPay({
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
    }),
  ],
  config: { computeUnitLimit: 100_000 },
});
const cardSolPq = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [
    ixCardPay({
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
    }),
  ],
  config: { computeUnitLimit: 100_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(cardSolEd.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE);
assert.ok(cardSolPq.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742);
assert.equal(verifyV2Transaction(cardSolPq.wireBytes).ok, true);

const cardSplEd = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [
    ixCardPay({
      payer: edSigner.publicKey,
      cardPda: cPda,
      cardAta: cAta,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mint: USDC_MINT,
      tokenProg: SPL_TOKEN_PROGRAM_ID,
      recipient: associatedTokenAddress(merchant, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
      flags: 0,
      leafIdx: 0,
      amount: 5_000_000n,
      fee: 0n,
      expirySlot: 500n,
      proof,
    }),
  ],
  config: { computeUnitLimit: 100_000 },
});
const cardSplPq = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [
    ixCardPay({
      payer: pqSigner.publicKey,
      cardPda: cPda,
      cardAta: cAta,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mint: USDC_MINT,
      tokenProg: SPL_TOKEN_PROGRAM_ID,
      recipient: associatedTokenAddress(merchant, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
      flags: 0,
      leafIdx: 0,
      amount: 5_000_000n,
      fee: 0n,
      expirySlot: 500n,
      proof,
    }),
  ],
  config: { computeUnitLimit: 100_000 },
  maxWireSize: SOLANA_TX_SIZE_12KB,
});
assert.ok(cardSplEd.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE);
assert.ok(cardSplPq.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742);
assert.ok(cardSplPq.wireBytes.length <= SOLANA_TX_SIZE_12KB);
assert.equal(verifyV2Transaction(cardSplPq.wireBytes).ok, true);

// 3. PinCheckpoint wire audit (both Tx v1 Ed25519 and Tx v2 FIPS 204 ML-DSA-44)
const pinV1 = buildAndSignV1Transaction({
  feePayer: edSigner,
  recentBlockhash,
  instructions: [ixPinCheckpoint({ epoch: 0 })],
  config: { computeUnitLimit: 30_000 },
});
const pinPq = buildAndSignV2Transaction({
  feePayer: pqSigner,
  recentBlockhash,
  instructions: [ixPinCheckpoint({ epoch: 0 })],
  config: { computeUnitLimit: 30_000 },
  maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
});
assert.ok(pinV1.wireBytes.length <= SOLANA_TX_V1_MAX_SIZE);
assert.ok(pinPq.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742);
assert.equal(verifyV2Transaction(pinPq.wireBytes).ok, true);

console.log(
  `[pq-txv2-readiness] OK — Exact compiled wire bytes: Deposit(SOL=${depSolEd.wireBytes.length}/${depSolPq.wireBytes.length} B, SPL=${depSplEd.wireBytes.length}/${depSplPq.wireBytes.length} B), CardPay(SOL=${cardSolEd.wireBytes.length}/${cardSolPq.wireBytes.length} B, SPL=${cardSplEd.wireBytes.length}/${cardSplPq.wireBytes.length} B), PinCheckpoint=${pinV1.wireBytes.length}/${pinPq.wireBytes.length} B (all <8kB & <12kB, 1 TX)`,
);
